//! `/accounts`: accounts are made by the instance (an instance admin token,
//! or the gateway for the platform), each with its own pool: `POST` with a
//! new id, `PUT /accounts/{id}` with the caller's.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use miggidns_api::types::{Account, NewAccount, PutAccount, TokenScope};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect, Set, TransactionTrait,
};
use time::OffsetDateTime;

use std::collections::BTreeMap;

use crate::{
    api::{ApiError, AppState, JsonBody, check_name},
    auth::{Principal, now_micros},
    changelog::{self, statement},
    db::entity::{account, pool},
    ids, pb,
    usage::{self, Cause},
};

/// `GET /accounts`: every account for the instance, its own for an
/// account's token.
pub async fn list(
    principal: Principal,
    State(state): State<AppState>,
) -> Result<Json<Vec<Account>>, ApiError> {
    let query = account::Entity::find()
        .order_by_asc(account::Column::CreatedAt)
        .order_by_asc(account::Column::Id);
    let rows = match &principal {
        Principal::Instance => query.all(&state.db).await?,
        Principal::Account { id, .. } => {
            query
                .filter(account::Column::Id.eq(id.as_str()))
                .all(&state.db)
                .await?
        }
    };
    let mut accounts = Vec::with_capacity(rows.len());
    for row in rows {
        accounts.push(account_json(&state.db, row).await?);
    }
    Ok(Json(accounts))
}

/// `POST /accounts` (instance only): a new account with its own pool.
pub async fn create(
    principal: Principal,
    State(state): State<AppState>,
    JsonBody(body): JsonBody<NewAccount>,
) -> Result<(StatusCode, Json<Account>), ApiError> {
    principal.instance_only()?;
    let name = check_name(&body.name, "The account name")?;
    let row = state
        .db
        .transaction::<_, account::Model, ApiError>(|tx| {
            Box::pin(async move {
                let now = now_micros();
                let row = account::ActiveModel {
                    id: Set(ids::xid()),
                    name: Set(Some(name.clone())),
                    created_at: Set(Some(now)),
                    updated_at: Set(Some(now)),
                }
                .insert(tx)
                .await?;
                own_pool(tx, &row.id, name, now).await?;
                Ok(row)
            })
        })
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(account_json(&state.db, row).await?),
    ))
}

/// `PUT /accounts/{id}` (instance only): the account `id`, made like by
/// `POST /accounts` when it is missing (201), else as it is (200); `name`,
/// if given, becomes its name either way. A platform's gateway makes its
/// accounts here, under its own ids, before their first DNS call.
pub async fn put(
    principal: Principal,
    State(state): State<AppState>,
    Path(id): Path<String>,
    JsonBody(body): JsonBody<PutAccount>,
) -> Result<(StatusCode, Json<Account>), ApiError> {
    principal.instance_only()?;
    check_id(&id)?;
    let name = body
        .name
        .as_deref()
        .map(|name| check_name(name, "The account name"))
        .transpose()?;
    // Waits in this process, not on a database connection, while the
    // account's other changes run.
    let turn = state.wakes.lock_account(&id).await?;
    let (created, row) = state
        .db
        .transaction::<_, (bool, account::Model), ApiError>(|tx| {
            Box::pin(async move {
                let now = now_micros();
                // One statement that inserts or locks and renames: a parallel
                // PUT of the same id waits for the other's commit and then
                // updates (one pool per account), and a DELETE committing
                // meanwhile makes it insert again instead of finding nothing.
                // xmax is 0 only in a row this statement inserted.
                let upserted = tx
                    .query_one_raw(statement(
                        "INSERT INTO accounts (id, name, created_at, updated_at)
                         VALUES ($1, $2, $3, $3)
                         ON CONFLICT (id) DO UPDATE SET
                             name = COALESCE(EXCLUDED.name, accounts.name),
                             updated_at = CASE
                                 WHEN EXCLUDED.name IS NULL
                                     OR EXCLUDED.name IS NOT DISTINCT FROM accounts.name
                                 THEN accounts.updated_at ELSE EXCLUDED.updated_at END
                         RETURNING xmax = 0 AS created",
                        [id.clone().into(), name.clone().into(), now.into()],
                    ))
                    .await?
                    .ok_or_else(ApiError::internal)?;
                let created: bool = upserted.try_get("", "created")?;
                if created {
                    let pool_name = name.unwrap_or_else(|| id.clone());
                    own_pool(tx, &id, pool_name, now).await?;
                }
                // Locked by the upsert: still there.
                let row = account::Entity::find_by_id(id.as_str())
                    .one(tx)
                    .await?
                    .ok_or_else(|| ApiError::not_found("Account not found"))?;
                Ok((created, row))
            })
        })
        .await?;
    drop(turn);
    if created {
        tracing::info!(account = %row.id, "created an account");
    }
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(account_json(&state.db, row).await?)))
}

/// An account id given by the caller: 1 to 64 of `a-z0-9_-`, starting
/// with a letter or digit (xids fit).
fn check_id(id: &str) -> Result<(), ApiError> {
    let bytes = id.as_bytes();
    let ok = (1..=64).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if !ok {
        return Err(ApiError::bad_request(
            "The account id must have 1 to 64 of a-z, 0-9, _ and -, starting with a letter or digit",
        ));
    }
    Ok(())
}

/// The account's own pool, named `name`, with its change log started.
async fn own_pool(
    tx: &impl ConnectionTrait,
    account: &str,
    name: String,
    now: OffsetDateTime,
) -> Result<(), ApiError> {
    let pool = pool::ActiveModel {
        id: Set(ids::xid()),
        name: Set(name),
        owner_account_id: Set(Some(account.to_owned())),
        log_seq: Set(0),
        log_hash: Set(None),
        log_floor: Set(0),
        log_floor_hash: Set(None),
        created_at: Set(now),
        updated_at: Set(Some(now)),
        nameservers: Set(Vec::new()),
    }
    .insert(tx)
    .await?;
    changelog::start_log(tx, &pool.id).await?;
    Ok(())
}

/// `GET /accounts/{account}`.
pub async fn get(
    principal: Principal,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Account>, ApiError> {
    let row = find(&state.db, &principal, &id, TokenScope::Read).await?;
    Ok(Json(account_json(&state.db, row).await?))
}

/// `DELETE /accounts/{id}` (instance only; on the platform the gateway
/// deletes an account for its owner): the account with everything in it.
/// Its zones go with their records, DNSSEC keys, stats and pool entries,
/// and the instance's pools that served them drop them; its TSIG keys, API
/// tokens, setup keys and standing go; its own pools go with their nodes and
/// logs, and the streams of those nodes end. Its usage stays.
pub async fn delete(
    principal: Principal,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    find(&state.db, &principal, &id, TokenScope::Admin).await?;
    principal.instance_only()?;
    let account = id.clone();
    // The account's row is locked first, as in every change of it: creates
    // in it wait for the delete and then find no account (404).
    let sessions = state.sessions.clone();
    let revoke = move |nodes: &Vec<String>| {
        for node in nodes {
            sessions.revoke(node);
        }
    };
    let nodes = changelog::locked(
        &state.db,
        &state.wakes,
        &id,
        move |tx| {
            Box::pin(async move {
                let one = |sql: &str| statement(sql, [account.clone().into()]);
                // The zones leave the pools that stay: the instance's.
                let served = tx
                    .query_all_raw(one("SELECT zp.pool_id, z.name FROM zone_pools zp
                     JOIN zones z ON z.id = zp.zone_id
                     JOIN pools p ON p.id = zp.pool_id
                     WHERE z.account_id = $1 AND zp.state = 'active'
                         AND p.owner_account_id IS DISTINCT FROM $1
                     ORDER BY zp.pool_id, z.name"))
                    .await?;
                let mut served_by: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for row in &served {
                    served_by
                        .entry(row.try_get("", "pool_id")?)
                        .or_default()
                        .push(row.try_get("", "name")?);
                }
                let nodes: Vec<String> = tx
                    .query_all_raw(one("SELECT id FROM nodes WHERE pool_id IN
                         (SELECT id FROM pools WHERE owner_account_id = $1)"))
                    .await?
                    .iter()
                    .map(|r| r.try_get("", "id"))
                    .collect::<Result<_, _>>()?;
                // Those pools stop running its health checks too.
                let checks = crate::health::removals(tx, &account).await?;

                const ZONES: &str = "(SELECT id FROM zones WHERE account_id = $1)";
                const POOLS: &str = "(SELECT id FROM pools WHERE owner_account_id = $1)";
                for sql in [
                    format!("DELETE FROM records WHERE zone_id IN {ZONES}"),
                    format!("DELETE FROM zone_keys WHERE zone_id IN {ZONES}"),
                    format!("DELETE FROM zone_stats_minutes WHERE zone_id IN {ZONES}"),
                    format!("DELETE FROM zone_stats_hours WHERE zone_id IN {ZONES}"),
                    // They name the account's TSIG keys, which go next.
                    format!("DELETE FROM zone_secondaries WHERE zone_id IN {ZONES}"),
                    format!("DELETE FROM zone_transfers WHERE zone_id IN {ZONES}"),
                    format!(
                        "DELETE FROM tsig_key_zones WHERE zone_id IN {ZONES} OR tsig_key_id IN
                         (SELECT id FROM tsig_keys WHERE account_id = $1)"
                    ),
                    "DELETE FROM tsig_keys WHERE account_id = $1".into(),
                    format!(
                        "DELETE FROM zone_pools WHERE zone_id IN {ZONES} OR pool_id IN {POOLS}"
                    ),
                    "DELETE FROM zones WHERE account_id = $1".into(),
                    format!("DELETE FROM setup_keys WHERE account_id = $1 OR pool_id IN {POOLS}"),
                    format!("DELETE FROM nodes WHERE pool_id IN {POOLS}"),
                    format!("DELETE FROM changes WHERE pool_id IN {POOLS}"),
                    "DELETE FROM pools WHERE owner_account_id = $1".into(),
                    "DELETE FROM api_tokens WHERE account_id = $1".into(),
                    "DELETE FROM account_standings WHERE account_id = $1".into(),
                    "DELETE FROM accounts WHERE id = $1".into(),
                ] {
                    tx.execute_raw(one(&sql)).await?;
                }
                // Its usage stays: the last change leaves it at zero.
                usage::log_change(tx, &account, Cause::AccountDelete).await?;
                // Each of those pools drops the zones it served, in pool id
                // order (the lock order of the logs).
                for (pool, zones) in &served_by {
                    let update = pb::SyncUpdate {
                        zones: zones
                            .iter()
                            .map(|name| pb::Zone {
                                update_type: pb::UpdateType::Remove as i32,
                                name: name.clone(),
                                ..pb::Zone::default()
                            })
                            .collect(),
                        health_checks: checks.clone(),
                        ..pb::SyncUpdate::default()
                    };
                    changelog::append_change(tx, pool, &update).await?;
                }
                // Woken after the commit, as changes do: the streams see the
                // entries then.
                let pools: Vec<String> = served_by.into_keys().collect();
                Ok((nodes, pools))
            })
        },
        revoke,
    )
    .await?;
    tracing::info!(account = %id, nodes = nodes.len(), "deleted an account");
    Ok(StatusCode::NO_CONTENT)
}

/// The account `id`, if `principal` may do what needs `need` in it: 404
/// for an unknown account (before anything else), then 403.
pub async fn find(
    db: &impl ConnectionTrait,
    principal: &Principal,
    id: &str,
    need: TokenScope,
) -> Result<account::Model, ApiError> {
    let row = account::Entity::find_by_id(id)
        .one(db)
        .await?
        .ok_or_else(|| ApiError::not_found("Account not found"))?;
    if !principal.may(id, need) {
        return Err(ApiError::forbidden());
    }
    Ok(row)
}

/// An account as the API shows it, with the head of its own pool's log.
async fn account_json(db: &impl ConnectionTrait, row: account::Model) -> Result<Account, ApiError> {
    let log_seq: Option<i64> = pool::Entity::find()
        .select_only()
        .column_as(pool::Column::LogSeq.max(), "log_seq")
        .filter(pool::Column::OwnerAccountId.eq(row.id.as_str()))
        .into_tuple()
        .one(db)
        .await?
        .flatten();
    Ok(Account {
        id: row.id,
        name: row.name.unwrap_or_default(),
        created_at: row.created_at.unwrap_or(OffsetDateTime::UNIX_EPOCH),
        updated_at: row.updated_at,
        owner: None,
        log_seq: Some(log_seq.unwrap_or(0).max(0) as u64),
    })
}

#[cfg(test)]
mod tests {
    use super::check_id;

    #[test]
    fn account_ids() {
        for ok in ["9m0000000000000000g0", "a", "0", "a_b-c", &"x".repeat(64)] {
            assert!(check_id(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "",
            "A",
            "-a",
            "_a",
            "a.b",
            "a b",
            "ä",
            "a/b",
            &"x".repeat(65),
        ] {
            assert!(check_id(bad).is_err(), "{bad:?}");
        }
    }
}
