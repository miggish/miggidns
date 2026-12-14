//! Pools: the account's own and the instance's shared ones, the zones
//! published to them, and the instance's pools with their nodes and setup
//! keys (instance admins only). Handing an account's pool over to the
//! instance keeps its nodes, its log and its zones. The zones published to
//! a pool get its name servers ([`nameservers`]).

use std::collections::HashMap;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use miggidns_api::types::{
    CreatedPool, CreatedSetupKey, InstancePool, Node, Pool, PoolHealth, PoolPatch, PromotePool,
    SetupKey,
    TokenScope::{Read, Write},
    ZonePool,
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseConnection, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, Set, TransactionTrait, prelude::Uuid,
};
use serde::Deserialize;
use time::OffsetDateTime;

use crate::{
    Error, accounts,
    api::{ApiError, AppState, JsonBody},
    audit::{self, Origin, action},
    auth::{Principal, now_micros},
    changelog::{self, Logged, statement},
    db::entity::{node, pool, setup_key, zone, zone_pool},
    ids, nameservers, nodes, pb,
    usage::{self, Cause},
    zones,
};

/// Checks `--default-pool` when the control plane starts: it must be a pool
/// of the instance.
pub async fn check_default_pool(db: &DatabaseConnection, id: &str) -> Result<(), Error> {
    let found = pool::Entity::find_by_id(id)
        .one(db)
        .await
        .map_err(|e| Error::Config(format!("--default-pool: {e}")))?;
    match found {
        None => Err(Error::Config(format!(
            "--default-pool: pool {id:?} does not exist"
        ))),
        Some(p) if p.owner_account_id.is_some() => Err(Error::Config(format!(
            "--default-pool: pool {id:?} belongs to an account, not the instance"
        ))),
        Some(_) => Ok(()),
    }
}

/// The pools a new zone of `account` is published to: the account's own
/// pools and the instance's default pool. Without a set default, an
/// instance with exactly one shared pool uses that one; with several, new
/// zones go to none of them, and an admin publishes by hand.
pub async fn new_zone_pools(
    db: &impl ConnectionTrait,
    account: &str,
    default_pool: Option<&str>,
) -> Result<Vec<String>, ApiError> {
    let mut pools: Vec<String> = pool::Entity::find()
        .select_only()
        .column(pool::Column::Id)
        .filter(pool::Column::OwnerAccountId.eq(account))
        .order_by_asc(pool::Column::Id)
        .into_tuple()
        .all(db)
        .await?;
    if let Some(default) = default_pool {
        pools.push(default.to_string());
        return Ok(pools);
    }
    let shared: Vec<String> = pool::Entity::find()
        .select_only()
        .column(pool::Column::Id)
        .filter(pool::Column::OwnerAccountId.is_null())
        .order_by_asc(pool::Column::Id)
        .limit(2)
        .into_tuple()
        .all(db)
        .await?;
    if shared.len() > 1 {
        tracing::warn!(
            account,
            "several shared pools and no --default-pool: the new zone goes to none of them"
        );
        return Ok(pools);
    }
    pools.extend(shared);
    Ok(pools)
}

/// Makes `zone` active in `pool`. A shared pool serves each name for one
/// zone only: a name another account's zone holds there is refused.
pub async fn activate(
    db: &impl ConnectionTrait,
    zone: &zone::Model,
    pool: &str,
) -> Result<(), ApiError> {
    // An account on the free tier serves only its picked zones: no other
    // one goes (back) onto a pool's nodes, by create or publish.
    if let Some(served) = crate::standing::of(db, &zone.account_id)
        .await?
        .and_then(|standing| standing.served)
        && !served.contains(&zone.name)
    {
        return Err(ApiError::new(
            StatusCode::PAYMENT_REQUIRED,
            format!(
                "Zone {} is not served while the account is on the free tier",
                zone.name
            ),
        ));
    }
    // Serialises the checks below per pool, so two accounts cannot make a
    // zone and its subzone at the same time.
    db.execute_raw(statement(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
        [pool.into()],
    ))
    .await?;
    let taken = zone_pool::Entity::find()
        .filter(zone_pool::Column::PoolId.eq(pool))
        .filter(zone_pool::Column::ZoneName.eq(zone.name.as_str()))
        // A suspended zone (its account on the free tier) keeps its name.
        .filter(zone_pool::Column::State.is_in([zone_pool::ACTIVE, zone_pool::SUSPENDED]))
        .count(db)
        .await?;
    if taken > 0 {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "Zone {} is already served by another account in a shared pool",
                zone.name
            ),
        ));
    }
    // A node answers from the most specific zone, so another account's
    // parent or child zone in the same pool would take this zone's names (or
    // lose its own). Zones of one account may nest.
    let nested = db
        .query_one_raw(statement(
            "SELECT zp.zone_name FROM zone_pools zp JOIN zones z ON z.id = zp.zone_id \
             WHERE zp.pool_id = $1 AND zp.state IN ('active', 'suspended') \
             AND z.account_id <> $2 \
             AND (right($3, length(zp.zone_name) + 1) = '.' || zp.zone_name \
             OR right(zp.zone_name, length($3) + 1) = '.' || $3) \
             LIMIT 1",
            [
                pool.into(),
                zone.account_id.as_str().into(),
                zone.name.as_str().into(),
            ],
        ))
        .await?;
    if let Some(row) = nested {
        let other: String = row.try_get("", "zone_name")?;
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "Zone {} overlaps zone {other}, which another account serves in a shared pool",
                zone.name
            ),
        ));
    }
    let now = now_micros();
    zone_pool::ActiveModel {
        zone_id: Set(zone.id.clone()),
        pool_id: Set(pool.to_string()),
        zone_name: Set(zone.name.clone()),
        state: Set(zone_pool::ACTIVE.to_string()),
        created_at: Set(now),
        updated_at: Set(Some(now)),
    }
    .insert(db)
    .await?;
    Ok(())
}

/// The pools `zone` is active in: those whose nodes serve it, and whose
/// logs its changes go to.
pub async fn active_pools(db: &impl ConnectionTrait, zone: &str) -> Result<Vec<String>, ApiError> {
    Ok(zone_pool::Entity::find()
        .select_only()
        .column(zone_pool::Column::PoolId)
        .filter(zone_pool::Column::ZoneId.eq(zone))
        .filter(zone_pool::Column::State.eq(zone_pool::ACTIVE))
        .into_tuple()
        .all(db)
        .await?)
}

/// How long after its last heartbeat a node counts as online; heartbeats
/// come every 10 s.
const NODE_ONLINE: time::Duration = time::Duration::minutes(1);

/// The nodes of each pool summed up, by pool id: never naming them.
async fn health(
    db: &impl ConnectionTrait,
    pools: &[pool::Model],
) -> Result<HashMap<String, PoolHealth>, ApiError> {
    let mut health: HashMap<String, PoolHealth> = HashMap::new();
    if pools.is_empty() {
        return Ok(health);
    }
    let heads: HashMap<&str, i64> = pools.iter().map(|p| (p.id.as_str(), p.log_seq)).collect();
    let rows = node::Entity::find()
        .filter(node::Column::PoolId.is_in(pools.iter().map(|p| p.id.clone())))
        .all(db)
        .await?;
    let now = OffsetDateTime::now_utc();
    for n in rows {
        let h = health.entry(n.pool_id.clone()).or_insert(PoolHealth {
            nodes: 0,
            online: 0,
            in_sync: 0,
        });
        h.nodes += 1;
        if n.last_seen.is_some_and(|seen| now - seen < NODE_ONLINE) {
            h.online += 1;
            if n.synced_seq >= heads.get(n.pool_id.as_str()).copied().unwrap_or(0) {
                h.in_sync += 1;
            }
        }
    }
    Ok(health)
}

fn no_nodes() -> PoolHealth {
    PoolHealth {
        nodes: 0,
        online: 0,
        in_sync: 0,
    }
}

/// `GET /accounts/{account}/pools`: the pools the account may publish its
/// zones to, its own first, then the instance's.
pub async fn list_for_account(
    principal: Principal,
    State(state): State<AppState>,
    Path(account): Path<String>,
) -> Result<Json<Vec<Pool>>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let rows = pool::Entity::find()
        .filter(
            Condition::any()
                .add(pool::Column::OwnerAccountId.eq(account.as_str()))
                .add(pool::Column::OwnerAccountId.is_null()),
        )
        .order_by_asc(pool::Column::OwnerAccountId.is_null())
        .order_by_asc(pool::Column::CreatedAt)
        .order_by_asc(pool::Column::Id)
        .all(&state.db)
        .await?;
    let health = health(&state.db, &rows).await?;
    Ok(Json(
        rows.into_iter()
            .map(|p| Pool {
                health: health.get(&p.id).cloned().unwrap_or_else(no_nodes),
                shared: p.owner_account_id.is_none(),
                log_seq: p.log_seq.max(0) as u64,
                id: p.id,
                name: p.name,
                nameservers: p.nameservers,
            })
            .collect(),
    ))
}

/// The pools zone `zone_id` is published to and its state there.
async fn zone_pools_of(
    db: &impl ConnectionTrait,
    zone_id: &str,
) -> Result<Vec<ZonePool>, ApiError> {
    let rows = db
        .query_all_raw(statement(
            "SELECT zp.pool_id, p.name, p.owner_account_id IS NULL AS shared, zp.state,
                 p.nameservers
             FROM zone_pools zp JOIN pools p ON p.id = zp.pool_id
             WHERE zp.zone_id = $1 ORDER BY p.created_at, p.id",
            [zone_id.into()],
        ))
        .await?;
    let mut pools = Vec::with_capacity(rows.len());
    for r in rows {
        pools.push(ZonePool {
            pool_id: r.try_get("", "pool_id")?,
            pool_name: r.try_get("", "name")?,
            shared: r.try_get("", "shared")?,
            state: r.try_get("", "state")?,
            nameservers: r.try_get("", "nameservers")?,
        });
    }
    Ok(pools)
}

/// `GET /accounts/{account}/zones/{zone}/pools`.
pub async fn list_for_zone(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
) -> Result<Json<Vec<ZonePool>>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let zone = zones::zone_by_name(&state.db, &account, &name).await?;
    Ok(Json(zone_pools_of(&state.db, &zone.id).await?))
}

#[derive(Deserialize)]
pub struct Publish {
    #[serde(default, rename = "poolId")]
    pool_id: String,
}

/// `POST /accounts/{account}/zones/{zone}/pools`: makes the zone active in
/// one of the account's own pools or one of the instance's. The pool's log
/// gets the zone with all its records (and the account's health checks),
/// and its nodes serve it from then on.
pub async fn publish(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
    origin: Origin,
    JsonBody(body): JsonBody<Publish>,
) -> Result<(StatusCode, Json<Vec<ZonePool>>), ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    if body.pool_id.is_empty() {
        return Err(ApiError::bad_request("poolId is required"));
    }
    let (owner, zone_name, pool_id) = (account.clone(), name.clone(), body.pool_id);
    changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            let zone = zones::zone_by_name(tx, &owner, &zone_name).await?;
            let publishable = pool::Entity::find()
                .filter(pool::Column::Id.eq(pool_id.as_str()))
                .filter(
                    Condition::any()
                        .add(pool::Column::OwnerAccountId.eq(owner.as_str()))
                        .add(pool::Column::OwnerAccountId.is_null()),
                )
                .count(tx)
                .await?;
            if publishable == 0 {
                return Err(ApiError::not_found("Pool not found"));
            }
            let published = zone_pool::Entity::find()
                .filter(zone_pool::Column::ZoneId.eq(zone.id.as_str()))
                .filter(zone_pool::Column::PoolId.eq(pool_id.as_str()))
                .count(tx)
                .await?;
            if published > 0 {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!("Zone {} is already published to this pool", zone.name),
                ));
            }
            activate(tx, &zone, &pool_id).await?;
            let entry = audit::Entry {
                account: &owner,
                zone: Some(&zone.name),
                origin: &origin,
                action: action::ZONE_PUBLISH,
                changes: serde_json::json!({ "pool": pool_id }),
            };
            audit::record(tx, &entry).await?;
            let full = full_zone(tx, &zone).await?;
            let mut update = pb::SyncUpdate {
                zones: vec![full],
                ..pb::SyncUpdate::default()
            };
            // The pool may serve none of the account's zones yet: it gets
            // the account's health checks now (nodes take them again
            // unchanged).
            crate::health::add_account_sync(tx, &owner, &mut update).await?;
            Ok((
                (),
                Some(Logged {
                    update,
                    pools: vec![pool_id],
                }),
            ))
        })
    })
    .await?;
    let zone = zones::zone_by_name(&state.db, &account, &name).await?;
    Ok((
        StatusCode::CREATED,
        Json(zone_pools_of(&state.db, &zone.id).await?),
    ))
}

/// `DELETE /accounts/{account}/zones/{zone}/pools/{pool}`: takes the zone
/// out of the pool; if it was active there, the pool's nodes drop it. The
/// zone and its records stay, and it may end up published nowhere.
pub async fn unpublish(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name, pool_id)): Path<(String, String, String)>,
    origin: Origin,
) -> Result<StatusCode, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let owner = account.clone();
    changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            let zone = zones::zone_by_name(tx, &owner, &name).await?;
            let row = zone_pool::Entity::find_by_id((zone.id.clone(), pool_id.clone()))
                .one(tx)
                .await?
                .ok_or_else(|| ApiError::not_found("Zone is not published to this pool"))?;
            zone_pool::Entity::delete_by_id((zone.id.clone(), pool_id.clone()))
                .exec(tx)
                .await?;
            let entry = audit::Entry {
                account: &owner,
                zone: Some(&zone.name),
                origin: &origin,
                action: action::ZONE_UNPUBLISH,
                changes: serde_json::json!({ "pool": pool_id }),
            };
            audit::record(tx, &entry).await?;
            if row.state != zone_pool::ACTIVE {
                // Never reached the pool's nodes.
                return Ok(((), None));
            }
            let update = pb::SyncUpdate {
                zones: vec![pb::Zone {
                    update_type: pb::UpdateType::Remove as i32,
                    name: zone.name,
                    ..pb::Zone::default()
                }],
                // The account's last zone there: its checks go too.
                health_checks: crate::health::left_pool(tx, &owner, &pool_id)
                    .await?
                    .unwrap_or_default(),
                ..pb::SyncUpdate::default()
            };
            Ok((
                (),
                Some(Logged {
                    update,
                    pools: vec![pool_id],
                }),
            ))
        })
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The zone with all its records, as a snapshot carries it.
pub(crate) async fn full_zone(
    db: &impl ConnectionTrait,
    zone: &zone::Model,
) -> Result<pb::Zone, ApiError> {
    use crate::db::entity::record;
    let rows = record::Entity::find()
        .filter(record::Column::ZoneId.eq(zone.id.as_str()))
        .order_by_asc(record::Column::Id)
        .all(db)
        .await?;
    Ok(pb::Zone {
        update_type: pb::UpdateType::Add as i32,
        name: zone.name.clone(),
        serial: zone.serial as u32,
        keys: Some(pb::ZoneKeysRef {
            version: zone.keys_version as u64,
        }),
        records: rows
            .iter()
            .map(|r| zones::record_proto(r, pb::UpdateType::Add))
            .collect(),
        settings: Some(crate::transfers::node_settings(db, &zone.id).await?),
        ..pb::Zone::default()
    })
}

/// The instance pool `id`; a pool an account owns is not found.
async fn instance_pool(db: &impl ConnectionTrait, id: &str) -> Result<pool::Model, ApiError> {
    pool::Entity::find_by_id(id)
        .filter(pool::Column::OwnerAccountId.is_null())
        .one(db)
        .await?
        .ok_or_else(|| ApiError::not_found("Instance pool not found"))
}

fn pool_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(ApiError::bad_request("the pool needs a name"));
    }
    Ok(name.to_string())
}

/// `GET /instance/pools`.
pub async fn list_instance(
    principal: Principal,
    State(state): State<AppState>,
) -> Result<Json<Vec<InstancePool>>, ApiError> {
    principal.instance_only()?;
    Ok(Json(instance_pools(&state.db).await?))
}

async fn instance_pools(db: &impl ConnectionTrait) -> Result<Vec<InstancePool>, ApiError> {
    let rows = pool::Entity::find()
        .filter(pool::Column::OwnerAccountId.is_null())
        .order_by_asc(pool::Column::CreatedAt)
        .order_by_asc(pool::Column::Id)
        .all(db)
        .await?;
    let health = health(db, &rows).await?;
    let mut pools = Vec::with_capacity(rows.len());
    for p in rows {
        let zones = zone_pool::Entity::find()
            .filter(zone_pool::Column::PoolId.eq(p.id.as_str()))
            .filter(zone_pool::Column::State.eq(zone_pool::ACTIVE))
            .count(db)
            .await?;
        pools.push(InstancePool {
            health: health.get(&p.id).cloned().unwrap_or_else(no_nodes),
            log_seq: p.log_seq.max(0) as u64,
            id: p.id,
            name: p.name,
            zones,
            nameservers: p.nameservers,
        });
    }
    Ok(pools)
}

#[derive(Deserialize)]
pub struct PoolName {
    #[serde(default)]
    name: String,
}

/// `POST /instance/pools`: an empty pool of the instance, its log started.
pub async fn create_instance(
    principal: Principal,
    State(state): State<AppState>,
    JsonBody(body): JsonBody<PoolName>,
) -> Result<(StatusCode, Json<CreatedPool>), ApiError> {
    principal.instance_only()?;
    let name = pool_name(&body.name)?;
    let id = state
        .db
        .transaction::<_, String, ApiError>(move |tx| {
            Box::pin(async move {
                let now = now_micros();
                let row = pool::ActiveModel {
                    id: Set(ids::xid()),
                    name: Set(name),
                    owner_account_id: Set(None),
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
                changelog::start_log(tx, &row.id).await?;
                Ok(row.id)
            })
        })
        .await?;
    let p = instance_pool(&state.db, &id).await?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedPool {
            id: p.id,
            name: p.name,
            log_seq: p.log_seq.max(0) as u64,
            created_at: p.created_at,
            updated_at: p.updated_at,
        }),
    ))
}

/// `PATCH /instance/pools/{pool}`: its name or name servers. New name
/// servers go to the zones of the pool without apex NS records
/// ([`nameservers::backfill`]).
pub async fn patch_instance(
    principal: Principal,
    State(state): State<AppState>,
    Path(id): Path<String>,
    JsonBody(body): JsonBody<PoolPatch>,
) -> Result<StatusCode, ApiError> {
    principal.instance_only()?;
    patch_pool(&state, &id, None, body)
        .await?
        .ok_or_else(|| ApiError::not_found("Instance pool not found"))?;
    Ok(StatusCode::NO_CONTENT)
}

/// `PATCH /accounts/{account}/pools/{pool}`: as [`patch_instance`], for one
/// of the account's own pools; the instance's are not found.
pub async fn patch_own(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, id)): Path<(String, String)>,
    JsonBody(body): JsonBody<PoolPatch>,
) -> Result<StatusCode, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    patch_pool(&state, &id, Some(&account), body)
        .await?
        .ok_or_else(|| ApiError::not_found("Pool not found"))?;
    Ok(StatusCode::NO_CONTENT)
}

/// Changes pool `id` of `owner` (`None`: the instance) as `patch` says;
/// `None` when there is no such pool. Given name servers, the pool's zones
/// without apex NS records get them.
async fn patch_pool(
    state: &AppState,
    id: &str,
    owner: Option<&str>,
    patch: PoolPatch,
) -> Result<Option<()>, ApiError> {
    let name = patch.name.as_deref().map(pool_name).transpose()?;
    let names = patch
        .nameservers
        .as_deref()
        .map(nameservers::normalize)
        .transpose()
        .map_err(ApiError::bad_request)?;
    if name.is_none() && names.is_none() {
        return Err(ApiError::bad_request(
            "nothing to change: give name or nameservers",
        ));
    }
    let mut update =
        pool::Entity::update_many().col_expr(pool::Column::UpdatedAt, now_micros().into());
    if let Some(name) = name {
        update = update.col_expr(pool::Column::Name, name.into());
    }
    let set_names = names.is_some();
    if let Some(names) = names {
        update = update.col_expr(pool::Column::Nameservers, names.into());
    }
    let owned = match owner {
        Some(account) => pool::Column::OwnerAccountId.eq(account),
        None => pool::Column::OwnerAccountId.is_null(),
    };
    let changed = update
        .filter(pool::Column::Id.eq(id))
        .filter(owned)
        .exec(&state.db)
        .await?;
    if changed.rows_affected == 0 {
        return Ok(None);
    }
    if set_names {
        let scope = nameservers::Scope {
            pool: Some(id),
            account: owner,
        };
        nameservers::backfill(
            &state.db,
            &state.wakes,
            state.limits.records_per_zone,
            state.apex_ns_backfill,
            scope,
        )
        .await
        .inspect_err(|e| tracing::error!(error = %e.message, "backfill after a pool update failed"))
        .ok();
    }
    Ok(Some(()))
}

/// `POST /instance/pools/promote`: hands an account's pool over to the
/// instance, under `name` (its own if empty). Its nodes, its log and the
/// zones active in it stay as they are, so the nodes notice nothing; from
/// then on only instance admins manage the nodes. An account left without a
/// pool gets a new, empty one, and its setup keys for the promoted pool
/// move to its first own pool. The account's own nodes are fewer from then
/// on. Answers the instance's pools.
pub async fn promote(
    principal: Principal,
    State(state): State<AppState>,
    JsonBody(body): JsonBody<PromotePool>,
) -> Result<Json<Vec<InstancePool>>, ApiError> {
    principal.instance_only()?;
    let (id, name) = (body.pool_id, body.name.trim().to_string());
    let already = || {
        ApiError::new(
            StatusCode::CONFLICT,
            "The pool already belongs to the instance",
        )
    };
    let p = pool::Entity::find_by_id(id.as_str())
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiError::not_found("Pool not found"))?;
    let owner = p.owner_account_id.ok_or_else(already)?;
    // As a change of the owner: its setup keys are made under the same
    // lock, so none can land on the pool after it changed hands.
    changelog::change(&state.db, &state.wakes, &owner.clone(), move |tx| {
        Box::pin(async move {
            let p = pool::Entity::find_by_id(id.as_str())
                .one(tx)
                .await?
                .ok_or_else(|| ApiError::not_found("Pool not found"))?;
            match &p.owner_account_id {
                None => return Err(already()),
                Some(now) if *now != owner => {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        "The pool changed hands meanwhile",
                    ));
                }
                Some(_) => {}
            }
            let name = if name.is_empty() { p.name } else { name };
            let now = now_micros();
            let moved = tx
                .execute_raw(statement(
                    "UPDATE pools SET owner_account_id = NULL, name = $2, updated_at = $4
                         WHERE id = $1 AND owner_account_id = $3",
                    [
                        id.clone().into(),
                        name.into(),
                        owner.clone().into(),
                        now.into(),
                    ],
                ))
                .await?;
            if moved.rows_affected() == 0 {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "The pool changed hands meanwhile",
                ));
            }
            let own = pool::Entity::find()
                .filter(pool::Column::OwnerAccountId.eq(owner.as_str()))
                .order_by_asc(pool::Column::CreatedAt)
                .order_by_asc(pool::Column::Id)
                .one(tx)
                .await?;
            let first = match own {
                Some(p) => p.id,
                None => {
                    let account = crate::db::entity::account::Entity::find_by_id(owner.as_str())
                        .one(tx)
                        .await?
                        .ok_or_else(|| ApiError::not_found("Account not found"))?;
                    let private = pool::ActiveModel {
                        id: Set(ids::xid()),
                        name: Set(account.name.unwrap_or_default()),
                        owner_account_id: Set(Some(owner.clone())),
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
                    changelog::start_log(tx, &private.id).await?;
                    private.id
                }
            };
            tx.execute_raw(statement(
                "UPDATE setup_keys SET pool_id = $3, updated_at = $4
                     WHERE pool_id = $1 AND account_id = $2",
                [id.into(), owner.clone().into(), first.into(), now.into()],
            ))
            .await?;
            // Its nodes are the instance's now: the account has fewer.
            usage::log_change(tx, &owner, Cause::PoolPromote).await?;
            Ok(((), None))
        })
    })
    .await
    // The owner deleted meanwhile, and its pools with it.
    .map_err(|e| match e.status {
        StatusCode::NOT_FOUND => ApiError::not_found("Pool not found"),
        _ => e,
    })?;
    Ok(Json(instance_pools(&state.db).await?))
}

/// `GET /instance/pools/{pool}/nodes`.
pub async fn list_instance_nodes(
    principal: Principal,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Vec<Node>>, ApiError> {
    principal.instance_only()?;
    instance_pool(&state.db, &id).await?;
    let rows = node::Entity::find()
        .filter(node::Column::PoolId.eq(id))
        .order_by_asc(node::Column::CreatedAt)
        .order_by_asc(node::Column::Id)
        .all(&state.db)
        .await?;
    Ok(Json(rows.into_iter().map(nodes::node_json).collect()))
}

#[derive(Deserialize)]
pub struct Location {
    location: Option<String>,
}

/// `PATCH /instance/pools/{pool}/nodes/{node}`: where it answers from.
pub async fn update_instance_node(
    principal: Principal,
    State(state): State<AppState>,
    Path((id, node_id)): Path<(String, String)>,
    JsonBody(body): JsonBody<Location>,
) -> Result<Json<Node>, ApiError> {
    principal.instance_only()?;
    let Some(location) = body.location else {
        return Err(ApiError::bad_request("location is required"));
    };
    instance_pool(&state.db, &id).await?;
    Ok(Json(
        nodes::set_location(&state.db, &node_id, &[id], &location).await?,
    ))
}

/// `DELETE /instance/pools/{pool}/nodes/{node}`: revokes it, as for an
/// account's node.
pub async fn delete_instance_node(
    principal: Principal,
    State(state): State<AppState>,
    Path((id, node_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    principal.instance_only()?;
    instance_pool(&state.db, &id).await?;
    let deleted = node::Entity::delete_many()
        .filter(node::Column::Id.eq(node_id.as_str()))
        .filter(node::Column::PoolId.eq(id))
        .exec(&state.db)
        .await?;
    if deleted.rows_affected == 0 {
        return Err(ApiError::not_found("Node not found"));
    }
    state.sessions.revoke(&node_id);
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /instance/pools/{pool}/setup-keys`.
pub async fn list_instance_setup_keys(
    principal: Principal,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Vec<SetupKey>>, ApiError> {
    principal.instance_only()?;
    instance_pool(&state.db, &id).await?;
    let rows = setup_key::Entity::find()
        .filter(setup_key::Column::PoolId.eq(id))
        .filter(setup_key::Column::AccountId.is_null())
        .order_by_asc(setup_key::Column::CreatedAt)
        .all(&state.db)
        .await?;
    Ok(Json(rows.into_iter().map(nodes::setup_key_json).collect()))
}

/// `POST /instance/pools/{pool}/setup-keys`: a key whose nodes join the
/// instance pool, with its join token; both shown only now.
pub async fn create_instance_setup_key(
    principal: Principal,
    State(state): State<AppState>,
    Path(id): Path<String>,
    JsonBody(body): JsonBody<nodes::CreateSetupKey>,
) -> Result<(StatusCode, Json<CreatedSetupKey>), ApiError> {
    principal.instance_only()?;
    instance_pool(&state.db, &id).await?;
    let made = nodes::insert_setup_key(&state.db, None, id, body).await?;
    let key = made.key.hyphenated().to_string();
    Ok((
        StatusCode::CREATED,
        Json(CreatedSetupKey {
            join_token: state.join_token(&key),
            setup_key: key,
        }),
    ))
}

/// `DELETE /instance/pools/{pool}/setup-keys/{id}`.
pub async fn delete_instance_setup_key(
    principal: Principal,
    State(state): State<AppState>,
    Path((id, key_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    principal.instance_only()?;
    let not_found = || ApiError::not_found("Setup key not found");
    let key_id = Uuid::parse_str(&key_id).map_err(|_| not_found())?;
    let deleted = setup_key::Entity::delete_many()
        .filter(setup_key::Column::PoolId.eq(id))
        .filter(setup_key::Column::AccountId.is_null())
        .filter(setup_key::Column::Id.eq(key_id))
        .exec(&state.db)
        .await?;
    if deleted.rows_affected == 0 {
        return Err(not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}
