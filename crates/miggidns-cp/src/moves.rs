//! Moving a zone to another account (instance admins only): `GET
//! /instance/accounts/{account}/zones/{zone}/move-check?to=` says what
//! stands in the way, `POST .../move` moves it. On the platform the gateway
//! asks both accounts first; the control plane only changes the owner.
//!
//! The zone keeps its id, and with it everything keyed by it: records,
//! DNSSEC keys (the DS at the parent stays valid), secondary and transfer
//! settings, stats. What belongs to the account and not the zone does not
//! cross over: a TSIG key or health check the zone uses blocks the move
//! ([`ZoneMoveBlockerKind`] has every reason) until it is unlinked.
//!
//! The zone leaves the sending account's own pools and joins the receiving
//! account's own pools (only those: unlike a new zone of it, it does not
//! join the default pool); in the instance's shared pools it stays, so
//! their nodes answer for it throughout. The serial goes up, and each
//! pool's log gets what its nodes must do.

use std::collections::BTreeMap;

use axum::{
    Json,
    extract::{Path, RawQuery, State},
    http::StatusCode,
};
use miggidns_api::types::{
    AccountStanding, TokenScope::Read, Zone, ZoneMoveBlocker, ZoneMoveBlockerKind as Kind,
    ZoneMoveCheck,
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, EntityTrait, PaginatorTrait, QueryFilter,
    QueryOrder, QuerySelect, TransactionTrait,
};
use serde::Deserialize;

use crate::{
    accounts,
    api::{ApiError, AppState, JsonBody},
    audit::{self, Origin, action},
    auth::{Principal, now_micros},
    changelog::{self, TxFuture, statement},
    db::entity::{account, pool, zone, zone_pool},
    health, limits, pb, pools, standing,
    usage::{self, Cause},
    zones,
};

#[derive(Deserialize)]
pub struct MoveBody {
    #[serde(default)]
    to: String,
}

/// `GET /instance/accounts/{account}/zones/{zone}/move-check?to=`: the
/// blockers of moving the zone to `to` now; none: the move would go
/// through. 404 for an unknown account (either) or zone.
pub async fn check(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Result<Json<ZoneMoveCheck>, ApiError> {
    principal.instance_only()?;
    let to = to_param(query.as_deref())?;
    accounts::find(&state.db, &principal, &account, Read).await?;
    let zone = zones::zone_by_name(&state.db, &account, &name).await?;
    same_account(&account, &to)?;
    if account::Entity::find_by_id(to.as_str())
        .one(&state.db)
        .await?
        .is_none()
    {
        return Err(ApiError::not_found("Account not found"));
    }
    let found = blockers(&state.db, &zone, &to, state.limits.zones_per_account).await?;
    Ok(Json(ZoneMoveCheck {
        zone: zone.name,
        from: account,
        to,
        blockers: found,
    }))
}

/// `POST /instance/accounts/{account}/zones/{zone}/move` with `{"to"}`:
/// moves the zone (see the module) and answers it as `to` has it now. 409
/// with the blockers [`check`] names, checked again under both accounts'
/// locks; 404 as there.
pub async fn move_zone(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
    origin: Origin,
    JsonBody(body): JsonBody<MoveBody>,
) -> Result<Json<Zone>, ApiError> {
    principal.instance_only()?;
    let to = body.to;
    if to.is_empty() {
        return Err(ApiError::bad_request("to is required"));
    }
    accounts::find(&state.db, &principal, &account, Read).await?;
    same_account(&account, &to)?;
    let pair = [account.clone(), to.clone()];
    let (from, max_zones) = (account, state.limits.zones_per_account);
    let moved = locked_pair(&state, pair, move |tx| {
        Box::pin(async move { move_in_tx(tx, &from, &to, &name, max_zones, &origin).await })
    })
    .await?;
    Ok(Json(zones::zone_with_nameservers(&state.db, moved).await?))
}

/// The move itself, under both accounts' row locks: the zone moved, and
/// the pools whose logs grew.
async fn move_in_tx(
    tx: &DatabaseTransaction,
    from: &str,
    to: &str,
    name: &str,
    max_zones: u64,
    origin: &Origin,
) -> Result<(zone::Model, Vec<String>), ApiError> {
    let zone = zones::zone_by_name(tx, from, name).await?;
    let found = blockers(tx, &zone, to, max_zones).await?;
    if !found.is_empty() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            refusal(&zone.name, &found),
        ));
    }
    let rows = tx
        .query_all_raw(statement(
            "SELECT zp.pool_id, zp.state, p.owner_account_id IS NOT DISTINCT FROM $2 AS own
             FROM zone_pools zp JOIN pools p ON p.id = zp.pool_id
             WHERE zp.zone_id = $1 ORDER BY zp.pool_id",
            [zone.id.as_str().into(), from.into()],
        ))
        .await?;
    let serial = zones::next_serial(zone.serial as u32);
    tx.execute_raw(statement(
        "UPDATE zones SET account_id = $2, serial = $3, updated_at = $4 WHERE id = $1",
        [
            zone.id.as_str().into(),
            to.into(),
            i64::from(serial).into(),
            now_micros().into(),
        ],
    ))
    .await?;
    let moved = zone::Entity::find_by_id(zone.id.as_str())
        .one(tx)
        .await?
        .ok_or_else(ApiError::internal)?;

    // What each pool's nodes get, by pool: in id order, the logs' lock order.
    let mut updates: BTreeMap<String, pb::SyncUpdate> = BTreeMap::new();
    // Pools the receiving account may serve none of its zones in yet.
    let mut joined = Vec::new();
    // Pools that served the zone for the sending account.
    let mut left = Vec::new();
    for row in rows {
        let pool: String = row.try_get("", "pool_id")?;
        let state: String = row.try_get("", "state")?;
        let own: bool = row.try_get("", "own")?;
        if state == zone_pool::ACTIVE {
            left.push(pool.clone());
        }
        if own {
            // The sending account's own pool: the zone leaves it.
            zone_pool::Entity::delete_by_id((zone.id.clone(), pool.clone()))
                .exec(tx)
                .await?;
            if state == zone_pool::ACTIVE {
                updates.insert(pool, zone_change(pb::UpdateType::Remove, &moved));
            }
            continue;
        }
        // A shared pool: the zone stays. Suspended for the sending account's
        // free tier, it is served again (the receiving account's served
        // zones include it, or the check refused).
        let update = if state == zone_pool::SUSPENDED {
            tx.execute_raw(statement(
                "UPDATE zone_pools SET state = $3, updated_at = $4
                 WHERE zone_id = $1 AND pool_id = $2",
                [
                    zone.id.as_str().into(),
                    pool.as_str().into(),
                    zone_pool::ACTIVE.into(),
                    now_micros().into(),
                ],
            ))
            .await?;
            pools::full_zone(tx, &moved).await?
        } else {
            zone_change(pb::UpdateType::Update, &moved).zones.remove(0)
        };
        updates.insert(
            pool.clone(),
            pb::SyncUpdate {
                zones: vec![update],
                ..pb::SyncUpdate::default()
            },
        );
        joined.push(pool);
    }
    // The receiving account's own pools (not the default pool, which a
    // new zone of it would also join: the shared pools it is in stay).
    let theirs: Vec<String> = pool::Entity::find()
        .select_only()
        .column(pool::Column::Id)
        .filter(pool::Column::OwnerAccountId.eq(to))
        .order_by_asc(pool::Column::Id)
        .into_tuple()
        .all(tx)
        .await?;
    for pool in theirs {
        pools::activate(tx, &moved, &pool).await?;
        updates.insert(
            pool.clone(),
            pb::SyncUpdate {
                zones: vec![pools::full_zone(tx, &moved).await?],
                ..pb::SyncUpdate::default()
            },
        );
        joined.push(pool);
    }
    // Health checks follow their account's zones: a pool left without the
    // sending account's zones drops its checks, one that gets the receiving
    // account's (first) zone takes its checks (nodes take them again
    // unchanged).
    for (pool, update) in updates.iter_mut() {
        if left.contains(pool)
            && let Some(gone) = health::left_pool(tx, from, pool).await?
        {
            update.health_checks.extend(gone);
        }
        if joined.contains(pool) {
            health::add_account_sync(tx, to, update).await?;
        }
    }
    for (pool, update) in &updates {
        changelog::check_size(prost::Message::encoded_len(update))?;
        changelog::append_change(tx, pool, update).await?;
    }

    usage::log_change(tx, from, Cause::ZoneMoveOut).await?;
    usage::log_change(tx, to, Cause::ZoneMoveIn).await?;
    let changes = serde_json::json!({ "zone": moved.name, "from": from, "to": to });
    for (account, action) in [(from, action::ZONE_MOVE_OUT), (to, action::ZONE_MOVE_IN)] {
        audit::record(
            tx,
            &audit::Entry {
                account,
                zone: Some(&moved.name),
                origin,
                action,
                changes: changes.clone(),
            },
        )
        .await?;
    }
    Ok((moved, updates.into_keys().collect()))
}

/// An update of the zone alone, of `kind`, with its (new) serial and no
/// records: a Remove, or an Update that only raises the serial.
fn zone_change(kind: pb::UpdateType, zone: &zone::Model) -> pb::SyncUpdate {
    let serial = match kind {
        pb::UpdateType::Remove => 0,
        _ => zone.serial as u32,
    };
    pb::SyncUpdate {
        zones: vec![pb::Zone {
            update_type: kind as i32,
            name: zone.name.clone(),
            serial,
            ..pb::Zone::default()
        }],
        ..pb::SyncUpdate::default()
    }
}

/// What [`changelog::locked`] does, for two accounts: their turns in this
/// process and their row locks, both in id order so that two moves between
/// the same accounts cannot wait for each other; an account that is not
/// there is a 404. `f` answers the pools whose logs grew, woken after the
/// commit.
async fn locked_pair<T, F>(state: &AppState, accounts: [String; 2], f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: for<'c> FnOnce(&'c DatabaseTransaction) -> TxFuture<'c, Result<(T, Vec<String>), ApiError>>
        + Send
        + 'static,
{
    let mut order = accounts;
    order.sort();
    let first = state.wakes.lock_account(&order[0]).await?;
    let second = state.wakes.lock_account(&order[1]).await?;
    let (db, wakes) = (state.db.clone(), state.wakes.clone());
    let task = tokio::spawn(async move {
        let (value, pools) = db
            .transaction::<_, _, ApiError>(move |tx| {
                Box::pin(async move {
                    for id in order {
                        let locked = tx
                            .execute_raw(statement(
                                "UPDATE accounts SET id = id WHERE id = $1",
                                [id.into()],
                            ))
                            .await?;
                        if locked.rows_affected() == 0 {
                            return Err(ApiError::not_found("Account not found"));
                        }
                    }
                    f(tx).await
                })
            })
            .await?;
        for pool in &pools {
            wakes.wake(pool);
        }
        drop((first, second));
        Ok(value)
    });
    match task.await {
        Ok(done) => done,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Err(e) => {
            tracing::error!("a zone move's task ended: {e}");
            Err(ApiError::internal())
        }
    }
}

/// Every reason `zone` cannot move to the account `to` now, in the order
/// of [`Kind`].
pub async fn blockers(
    db: &impl ConnectionTrait,
    zone: &zone::Model,
    to: &str,
    max_zones: u64,
) -> Result<Vec<ZoneMoveBlocker>, ApiError> {
    let mut found = Vec::new();
    let keys = db
        .query_all_raw(statement(
            "SELECT k.id::text AS id, k.name, u.what FROM (
                 SELECT tsig_key_id, 'update' AS what FROM tsig_key_zones WHERE zone_id = $1
                 UNION SELECT tsig_key_id, 'secondary' FROM zone_secondaries
                     WHERE zone_id = $1 AND tsig_key_id IS NOT NULL
                 UNION SELECT tsig_key_id, 'transfers' FROM zone_transfers WHERE zone_id = $1
             ) u JOIN tsig_keys k ON k.id = u.tsig_key_id
             ORDER BY k.name, k.id, u.what",
            [zone.id.as_str().into()],
        ))
        .await?;
    for row in keys {
        let name: String = row.try_get("", "name")?;
        let what: String = row.try_get("", "what")?;
        let detail = match what.as_str() {
            "update" => format!(
                "TSIG key {name} may update the zone (RFC 2136); keys stay with their account, unlink it first"
            ),
            "secondary" => format!(
                "TSIG key {name} signs the zone's transfers from its primaries; keys stay with their account, set another first"
            ),
            _ => format!(
                "TSIG key {name} signs transfers of the zone from the nodes; keys stay with their account, turn transfers off first"
            ),
        };
        found.push(ZoneMoveBlocker {
            kind: Kind::TsigKey,
            detail,
            id: Some(row.try_get("", "id")?),
        });
    }
    let checks = db
        .query_all_raw(statement(
            "SELECT h.id, h.name, count(*) AS records FROM records r
             JOIN health_checks h ON h.id = r.health_check_id
             WHERE r.zone_id = $1 GROUP BY h.id, h.name ORDER BY h.name, h.id",
            [zone.id.as_str().into()],
        ))
        .await?;
    for row in checks {
        let name: String = row.try_get("", "name")?;
        let records: i64 = row.try_get("", "records")?;
        found.push(ZoneMoveBlocker {
            kind: Kind::HealthCheck,
            detail: format!(
                "Health check {name} decides {records} record(s) of the zone; checks stay with their account, take it off the records first"
            ),
            id: Some(row.try_get("", "id")?),
        });
    }
    let theirs = zone::Entity::find()
        .filter(zone::Column::AccountId.eq(to))
        .filter(zone::Column::Name.eq(zone.name.as_str()))
        .count(db)
        .await?;
    if theirs > 0 {
        found.push(ZoneMoveBlocker {
            kind: Kind::NameTaken,
            detail: format!("The receiving account has a zone {} already", zone.name),
            id: None,
        });
    }
    let count = zone::Entity::find()
        .filter(zone::Column::AccountId.eq(to))
        .count(db)
        .await?;
    let standing = standing::of(db, to).await?;
    found.extend(standing_blockers(
        &zone.name,
        count,
        max_zones,
        standing.as_ref(),
    ));
    // As pools::activate refuses it: another account's zone of the same
    // name, a parent or a child in a pool the zone is served by afterwards
    // (the shared pools it stays in, the receiving account's own ones).
    let overlaps = db
        .query_all_raw(statement(
            "SELECT DISTINCT o.name, o.account_id FROM zone_pools zp
             JOIN zones o ON o.id = zp.zone_id
             WHERE zp.state IN ('active', 'suspended') AND o.id <> $1 AND o.account_id <> $3
                 AND zp.pool_id IN (
                     SELECT mine.pool_id FROM zone_pools mine JOIN pools p ON p.id = mine.pool_id
                     WHERE mine.zone_id = $1 AND p.owner_account_id IS DISTINCT FROM $2
                     UNION SELECT id FROM pools WHERE owner_account_id = $3)
                 AND (o.name = $4
                     OR right($4, length(o.name) + 1) = '.' || o.name
                     OR right(o.name, length($4) + 1) = '.' || $4)
             ORDER BY o.name, o.account_id",
            [
                zone.id.as_str().into(),
                zone.account_id.as_str().into(),
                to.into(),
                zone.name.as_str().into(),
            ],
        ))
        .await?;
    for row in overlaps {
        let other: String = row.try_get("", "name")?;
        let owner: String = row.try_get("", "account_id")?;
        found.push(overlap(&zone.name, &other, owner == zone.account_id));
    }
    Ok(found)
}

/// What the receiving account's standing and the instance's quota refuse,
/// given the `zones` it has now.
fn standing_blockers(
    name: &str,
    zones: u64,
    max_zones: u64,
    standing: Option<&AccountStanding>,
) -> Vec<ZoneMoveBlocker> {
    let blocker = |kind, detail: String| ZoneMoveBlocker {
        kind,
        detail,
        id: None,
    };
    let mut found = Vec::new();
    if limits::over(max_zones, zones + 1) {
        found.push(blocker(
            Kind::ZoneLimit,
            format!("The receiving account is at the instance's limit of {max_zones} zones"),
        ));
    }
    let Some(standing) = standing else {
        return found;
    };
    if let Some(limit) = standing.zone_limit
        && zones + 1 > u64::from(limit)
    {
        found.push(blocker(
            Kind::ZoneLimit,
            format!(
                "The receiving account is at its limit of {limit} zones; more need billing set up"
            ),
        ));
    }
    if standing.paused {
        found.push(blocker(
            Kind::Paused,
            "The receiving account is paused for an unpaid invoice: it takes no new zones".into(),
        ));
    }
    if let Some(served) = &standing.served
        && !served.iter().any(|s| s == name)
    {
        found.push(blocker(
            Kind::FreeTier,
            format!(
                "The receiving account is on the free tier and zone {name} is not one it serves"
            ),
        ));
    }
    found
}

/// The blocker for `other`, a zone of another account that overlaps `name`
/// in a pool; `source`: the sending account's own.
fn overlap(name: &str, other: &str, source: bool) -> ZoneMoveBlocker {
    let (kind, detail) = if source {
        (
            Kind::NestedZone,
            format!(
                "The sending account keeps zone {other}, which overlaps zone {name} in a shared pool; another account cannot serve it there"
            ),
        )
    } else {
        (
            Kind::PoolConflict,
            format!("Zone {name} overlaps zone {other}, which another account serves in a pool"),
        )
    };
    ZoneMoveBlocker {
        kind,
        detail,
        id: Some(other.to_string()),
    }
}

/// The 409's message: every blocker's detail.
fn refusal(name: &str, blockers: &[ZoneMoveBlocker]) -> String {
    let details: Vec<&str> = blockers.iter().map(|b| b.detail.as_str()).collect();
    format!(
        "Zone {name} cannot move to the other account: {}",
        details.join("; ")
    )
}

/// A 400 for a move within one account.
fn same_account(from: &str, to: &str) -> Result<(), ApiError> {
    if from == to {
        return Err(ApiError::bad_request("The zone is in that account already"));
    }
    Ok(())
}

/// The `to` of the check's query: required, once.
fn to_param(query: Option<&str>) -> Result<String, ApiError> {
    let mut to = None;
    for pair in query.unwrap_or_default().split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if audit::decode(key)? != "to" {
            continue;
        }
        if to.is_some() {
            return Err(ApiError::bad_request("to is given twice"));
        }
        to = Some(audit::decode(value)?);
    }
    to.filter(|to| !to.is_empty())
        .ok_or_else(|| ApiError::bad_request("to is required"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(found: &[ZoneMoveBlocker]) -> Vec<Kind> {
        found.iter().map(|b| b.kind).collect()
    }

    #[test]
    fn the_target_s_standing_and_quota() {
        let none = standing_blockers("a.example", 4, 0, None);
        assert!(none.is_empty());
        // The instance's quota: 5 zones, 5 there already.
        assert_eq!(
            kinds(&standing_blockers("a.example", 5, 5, None)),
            [Kind::ZoneLimit]
        );
        assert!(standing_blockers("a.example", 4, 5, None).is_empty());
        let full = AccountStanding {
            zone_limit: Some(1),
            paused: true,
            served: Some(vec!["b.example".into()]),
            ..AccountStanding::default()
        };
        assert_eq!(
            kinds(&standing_blockers("a.example", 1, 0, Some(&full))),
            [Kind::ZoneLimit, Kind::Paused, Kind::FreeTier]
        );
        // Served by name, and a free zone left: only the free tier's rule.
        let free = AccountStanding {
            served: Some(vec!["a.example".into()]),
            ..AccountStanding::default()
        };
        assert!(standing_blockers("a.example", 0, 0, Some(&free)).is_empty());
        assert_eq!(
            kinds(&standing_blockers("c.example", 0, 0, Some(&free))),
            [Kind::FreeTier]
        );
    }

    #[test]
    fn overlaps_of_the_source_are_nested_zones() {
        let mine = overlap("example.com", "sub.example.com", true);
        assert_eq!(mine.kind, Kind::NestedZone);
        assert_eq!(mine.id.as_deref(), Some("sub.example.com"));
        assert_eq!(
            overlap("example.com", "com.example", false).kind,
            Kind::PoolConflict
        );
    }

    #[test]
    fn the_refusal_names_every_blocker() {
        let found = [
            overlap("example.com", "sub.example.com", true),
            overlap("example.com", "x.example.com", false),
        ];
        let message = refusal("example.com", &found);
        assert!(message.starts_with("Zone example.com cannot move"));
        assert!(message.contains("sub.example.com") && message.contains("x.example.com"));
    }

    #[test]
    fn the_check_takes_to_once() {
        assert_eq!(to_param(Some("to=b%2D1")).unwrap(), "b-1");
        assert_eq!(to_param(Some("x=1&to=b")).unwrap(), "b");
        for bad in [None, Some(""), Some("to="), Some("x=1")] {
            assert_eq!(
                to_param(bad).unwrap_err().message,
                "to is required",
                "{bad:?}"
            );
        }
        assert_eq!(
            to_param(Some("to=a&to=b")).unwrap_err().message,
            "to is given twice"
        );
    }

    #[test]
    fn a_move_needs_another_account() {
        assert!(same_account("a", "b").is_ok());
        assert_eq!(same_account("a", "a").unwrap_err().status, 400);
    }
}
