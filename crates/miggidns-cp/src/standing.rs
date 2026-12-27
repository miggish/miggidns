//! What the operator allows an account (`PUT
//! /instance/accounts/{account}/standing`, instance admins): the most zones
//! and own nodes it may have, paused (no new zones or nodes at all), and
//! the zones served when serving is restricted. It also limits health
//! checks: only the oldest `health_check_limit` run
//! ([`crate::health::reconcile`]); the others are stopped (off the nodes, so
//! records that use them fail open). An account without a standing has none of
//! these limits (the instance's own still apply).
//!
//! Setting `served` takes the account's other zones off their pools' nodes:
//! their `zone_pools` rows become `suspended` (the nodes get a Remove), and
//! their names stay reserved in shared pools ([`crate::pools::activate`]).
//! A zone served again (or `served` dropped) is active again and its nodes
//! get it whole. The account's health checks leave a pool with its last
//! active zone there and come back with the first. Records of a suspended zone
//! can still be changed; they reach no node until it is served again.

use std::collections::HashSet;

use axum::{
    Json,
    extract::{Path, State},
};
use miggidns_api::types::{AccountStanding, AccountStandingEntry};
use miggidns_dns::record;
use sea_orm::{ConnectionTrait, DbErr, EntityTrait};

use crate::{
    api::{ApiError, AppState, JsonBody},
    auth::Principal,
    changelog::{self, append_change, statement},
    db::entity::{zone, zone_pool},
    health, pb, pools,
    usage::lock_account,
};

/// `account`'s standing, if it has one.
pub async fn of(
    db: &impl ConnectionTrait,
    account: &str,
) -> Result<Option<AccountStanding>, DbErr> {
    db.query_one_raw(statement(
        "SELECT zone_limit, node_limit, health_check_limit, paused, served \
         FROM account_standings WHERE account_id = $1",
        [account.into()],
    ))
    .await?
    .map(|row| standing(&row))
    .transpose()
}

fn standing(row: &sea_orm::QueryResult) -> Result<AccountStanding, DbErr> {
    let limit = |column: &str| -> Result<Option<u32>, DbErr> {
        Ok(row
            .try_get::<Option<i32>>("", column)?
            .map(|n| u32::try_from(n).unwrap_or(0)))
    };
    Ok(AccountStanding {
        zone_limit: limit("zone_limit")?,
        node_limit: limit("node_limit")?,
        health_check_limit: limit("health_check_limit")?,
        paused: row.try_get("", "paused")?,
        served: row.try_get("", "served")?,
    })
}

/// Whether `account` may have `zones` zones now (a new one counted): 402
/// while paused or beyond its zone limit.
pub async fn check_zones(
    db: &impl ConnectionTrait,
    account: &str,
    zones: u64,
) -> Result<(), ApiError> {
    let Some(standing) = of(db, account).await? else {
        return Ok(());
    };
    if standing.paused {
        return Err(ApiError::standing(
            "account_paused",
            "The account is paused: no new zones",
        ));
    }
    if let Some(limit) = standing.zone_limit
        && zones > u64::from(limit)
    {
        return Err(ApiError::standing(
            "zone_limit",
            format!("The account has reached its limit of {limit} zones"),
        ));
    }
    Ok(())
}

/// Whether `account` may have `checks` health checks now (a new one counted):
/// 402 beyond its health check limit (the ones it has stay; only the oldest
/// run, see [`crate::health::reconcile`]). A pause does not stop checks.
pub async fn check_health_checks(
    db: &impl ConnectionTrait,
    account: &str,
    checks: u64,
) -> Result<(), ApiError> {
    let Some(limit) = of(db, account)
        .await?
        .and_then(|standing| standing.health_check_limit)
    else {
        return Ok(());
    };
    if checks > u64::from(limit) {
        return Err(ApiError::standing(
            "health_check_limit",
            format!("The account has reached its limit of {limit} health checks"),
        ));
    }
    Ok(())
}

/// How [`check_nodes`]'s refusals start: the gRPC answer names them (the
/// setup key was valid), unlike a bad key.
pub const REFUSED: &str = "standing: ";

/// Whether `account`'s own pools may have `nodes` nodes now (a new one
/// counted): an error (starting with [`REFUSED`]) while paused or beyond its
/// node limit.
pub async fn check_nodes(
    db: &impl ConnectionTrait,
    account: &str,
    nodes: u64,
) -> Result<(), String> {
    let Some(standing) = of(db, account).await.map_err(|e| e.to_string())? else {
        return Ok(());
    };
    if standing.paused {
        return Err(format!("{REFUSED}the account is paused: no new nodes"));
    }
    if let Some(limit) = standing.node_limit
        && nodes > u64::from(limit)
    {
        return Err(format!(
            "{REFUSED}the account has reached its limit of {limit} own nodes"
        ));
    }
    Ok(())
}

/// `GET /instance/standings`: every account's standing, by account.
pub async fn list(
    principal: Principal,
    State(state): State<AppState>,
) -> Result<Json<Vec<AccountStandingEntry>>, ApiError> {
    principal.instance_only()?;
    let rows = state
        .db
        .query_all_raw(statement(
            "SELECT account_id, zone_limit, node_limit, health_check_limit, paused, served \
             FROM account_standings ORDER BY account_id",
            [],
        ))
        .await?;
    let mut entries = Vec::with_capacity(rows.len());
    for row in rows {
        entries.push(AccountStandingEntry {
            account_id: row.try_get("", "account_id")?,
            standing: standing(&row)?,
        });
    }
    Ok(Json(entries))
}

/// `PUT /instance/accounts/{account}/standing`: sets it (see the module) and
/// answers it. The served names are zone names (normalized); unknown ones
/// are kept (a zone made later under that name is served).
pub async fn put(
    principal: Principal,
    State(state): State<AppState>,
    Path(account): Path<String>,
    JsonBody(body): JsonBody<AccountStanding>,
) -> Result<Json<AccountStanding>, ApiError> {
    principal.instance_only()?;
    let served = body
        .served
        .as_ref()
        .map(|names| {
            names
                .iter()
                .map(|name| record::zone_name(name).map_err(ApiError::bad_request))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    let limit = |n: Option<u32>| -> Result<Option<i32>, ApiError> {
        n.map(|n| i32::try_from(n).map_err(|_| ApiError::bad_request("limit too large")))
            .transpose()
    };
    let (zone_limit, node_limit, check_limit) = (
        limit(body.zone_limit)?,
        limit(body.node_limit)?,
        limit(body.health_check_limit)?,
    );
    let owner = account.clone();
    let paused = body.paused;
    let served_rows = served.clone();
    changelog::locked(
        &state.db,
        &state.wakes,
        &account,
        move |tx| {
            Box::pin(async move {
                lock_account(tx, &owner).await?;
                // Every pool log the account is in, locked in sorted order before
                // any is appended to (shared pools: no deadlock with other accounts).
                tx.execute_raw(statement(
                    "SELECT p.id FROM pools p WHERE p.id IN (
                         SELECT zp.pool_id FROM zone_pools zp JOIN zones z ON z.id = zp.zone_id
                         WHERE z.account_id = $1) ORDER BY p.id FOR UPDATE",
                    [owner.as_str().into()],
                ))
                .await?;
                tx.execute_raw(statement(
                    "INSERT INTO account_standings \
                     (account_id, zone_limit, node_limit, health_check_limit, paused, served, updated_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, now()) \
                     ON CONFLICT (account_id) DO UPDATE SET zone_limit = excluded.zone_limit, \
                     node_limit = excluded.node_limit, \
                     health_check_limit = excluded.health_check_limit, paused = excluded.paused, \
                     served = excluded.served, updated_at = excluded.updated_at",
                    [
                        owner.as_str().into(),
                        zone_limit.into(),
                        node_limit.into(),
                        check_limit.into(),
                        paused.into(),
                        served_rows.clone().into(),
                    ],
                ))
                .await?;
                let mut pools = serve(tx, &owner, served_rows.as_deref()).await?;
                pools.extend(health::reconcile(tx, &owner).await?);
                pools.sort();
                pools.dedup();
                Ok(((), pools))
            })
        },
        |_| {},
    )
    .await?;
    Ok(Json(AccountStanding {
        zone_limit: body.zone_limit,
        node_limit: body.node_limit,
        health_check_limit: body.health_check_limit,
        paused,
        served,
    }))
}

/// Suspends `account`'s zones outside `served` in their pools and makes the
/// ones inside active again (all with `None`), appending to each pool's log
/// what its nodes must do. The pools whose logs grew.
async fn serve(
    tx: &impl ConnectionTrait,
    account: &str,
    served: Option<&[String]>,
) -> Result<Vec<String>, ApiError> {
    let served: Option<HashSet<&str>> =
        served.map(|names| names.iter().map(String::as_str).collect());
    let rows = tx
        .query_all_raw(statement(
            "SELECT zp.zone_id, zp.pool_id, zp.zone_name, zp.state FROM zone_pools zp \
             JOIN zones z ON z.id = zp.zone_id WHERE z.account_id = $1 \
             ORDER BY zp.pool_id, zp.zone_name",
            [account.into()],
        ))
        .await?;
    let mut grown = Vec::new();
    for row in rows {
        let zone_id: String = row.try_get("", "zone_id")?;
        let pool: String = row.try_get("", "pool_id")?;
        let name: String = row.try_get("", "zone_name")?;
        let state: String = row.try_get("", "state")?;
        let wanted = served
            .as_ref()
            .is_none_or(|served| served.contains(name.as_str()));
        let (to, zone) = match (state.as_str(), wanted) {
            (zone_pool::ACTIVE, false) => (
                zone_pool::SUSPENDED,
                pb::Zone {
                    update_type: pb::UpdateType::Remove as i32,
                    name: name.clone(),
                    ..pb::Zone::default()
                },
            ),
            (zone_pool::SUSPENDED, true) => {
                let Some(zone) = zone::Entity::find_by_id(zone_id.clone()).one(tx).await? else {
                    continue;
                };
                (zone_pool::ACTIVE, pools::full_zone(tx, &zone).await?)
            }
            _ => continue,
        };
        let mut update = pb::SyncUpdate {
            zones: vec![zone],
            ..pb::SyncUpdate::default()
        };
        // The pool's nodes run the account's health checks while one of its
        // zones is active there: they come with the first, go with the last.
        if to == zone_pool::ACTIVE && !health::in_pool(tx, account, &pool).await? {
            health::add_account_sync(tx, account, &mut update).await?;
        }
        tx.execute_raw(statement(
            "UPDATE zone_pools SET state = $3, updated_at = now() \
             WHERE zone_id = $1 AND pool_id = $2",
            [zone_id.into(), pool.as_str().into(), to.into()],
        ))
        .await?;
        if to == zone_pool::SUSPENDED
            && let Some(gone) = health::left_pool(tx, account, &pool).await?
        {
            update.health_checks = gone;
        }
        changelog::check_size(prost::Message::encoded_len(&update))?;
        append_change(tx, &pool, &update).await?;
        grown.push(pool);
    }
    grown.sort();
    grown.dedup();
    Ok(grown)
}
