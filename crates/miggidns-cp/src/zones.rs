//! `/accounts/{account}/zones`: zones and their records. Every change
//! raises the zone's serial and goes to the change logs of the pools the
//! zone is active in ([`changelog`]), and writes an entry of the audit log
//! ([`audit`]) in the same transaction.
//!
//! Records are checked as the nodes serve them (miggidns_dns::record): a
//! record a node could only answer with SERVFAIL is a 400, one that clashes
//! with another record of the zone a 409.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use miggidns_api::types::{Record, RecordType, UpdateZone, Zone, ZoneKind};
use miggidns_dns::{record, wire::rtype};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter,
    QueryOrder, Set,
};
use std::collections::HashSet;

use serde::Deserialize;
use time::OffsetDateTime;

use crate::{
    accounts,
    api::{ApiError, AppState, JsonBody},
    audit::{self, Origin, action},
    auth::{Principal, now_micros},
    changelog::{self, Logged, statement},
    db::entity::{record as record_row, zone},
    health, ids, limits, nameservers, pb, pools, secondary, transfers,
    usage::{self, Cause},
};
use miggidns_api::types::TokenScope::{Read, Write};

/// The TTL of a record created without one.
pub(crate) const DEFAULT_TTL: u32 = 3600;

/// The TTL of the apex NS records the control plane writes
/// ([`insert_apex_ns`]).
pub(crate) const AUTO_NS_TTL: u32 = 86_400;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateZone {
    #[serde(default)]
    name: String,
    /// `primary` (the default) or `secondary`.
    #[serde(default)]
    kind: Option<String>,
    /// A secondary zone's primaries ([`secondary`]).
    #[serde(default)]
    primaries: Option<Vec<String>>,
    /// The id of the TSIG key a secondary zone's transfers are signed with.
    #[serde(default)]
    primary_key: Option<String>,
}

#[derive(Deserialize)]
pub struct AddRecord {
    #[serde(default)]
    name: String,
    #[serde(default, rename = "type")]
    rtype: String,
    #[serde(default)]
    ttl: u32,
    #[serde(default)]
    data: String,
    /// A/AAAA: the weight in the RRset; 0: none ([`health`]).
    #[serde(default)]
    weight: u32,
    /// A/AAAA: the id of the account's health check that decides whether
    /// the record is answered; none or `""`: always.
    #[serde(default, rename = "healthCheck")]
    health_check: Option<String>,
}

/// The fields to change; those not given stay.
#[derive(Deserialize)]
pub struct UpdateRecord {
    name: Option<String>,
    #[serde(rename = "type")]
    rtype: Option<String>,
    ttl: Option<u32>,
    data: Option<String>,
    weight: Option<u32>,
    /// `""`: none.
    #[serde(rename = "healthCheck")]
    health_check: Option<String>,
}

/// A health check id as given: `""` is none.
fn check_id(given: Option<String>) -> Option<String> {
    given.filter(|id| !id.is_empty())
}

/// `GET /accounts/{account}/zones`.
pub async fn list(
    principal: Principal,
    State(state): State<AppState>,
    Path(account): Path<String>,
) -> Result<Json<Vec<Zone>>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let rows = zone::Entity::find()
        .filter(zone::Column::AccountId.eq(account))
        .order_by_asc(zone::Column::CreatedAt)
        .order_by_asc(zone::Column::Id)
        .all(&state.db)
        .await?;
    Ok(Json(zones_json(&state.db, rows).await?))
}

/// `POST /accounts/{account}/zones`: the zone, published to the account's
/// own pools and the instance's default pool, with one apex NS record per
/// name server of those pools ([`crate::nameservers`]).
pub async fn create(
    principal: Principal,
    State(state): State<AppState>,
    Path(account): Path<String>,
    origin: Origin,
    JsonBody(body): JsonBody<CreateZone>,
) -> Result<(StatusCode, Json<Zone>), ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let name = record::zone_name(&body.name).map_err(ApiError::bad_request)?;
    let secondary = match body.kind.as_deref() {
        None | Some(zone::PRIMARY) => false,
        Some(zone::SECONDARY) => true,
        Some(_) => return Err(ApiError::bad_request("kind must be primary or secondary")),
    };
    if !secondary && (body.primaries.is_some() || body.primary_key.is_some()) {
        return Err(ApiError::bad_request(
            r#"primaries and primaryKey are for secondary zones (kind "secondary")"#,
        ));
    }
    let default_pool = state.default_pool.clone();
    let owner = account.clone();
    let max_zones = state.limits.zones_per_account;
    let max_records = state.limits.records_per_zone;
    let st = state.clone();
    let row = changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            // Counted under the account's lock: concurrent creates cannot
            // both take the last place.
            let zones = zone::Entity::find()
                .filter(zone::Column::AccountId.eq(owner.as_str()))
                .count(tx)
                .await?;
            if limits::over(max_zones, zones + 1) {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!("Account is at its limit of {max_zones} zones"),
                ));
            }
            // What the gateway's billing allows (paused, the free tier).
            crate::standing::check_zones(tx, &owner, zones + 1).await?;
            let exists = zone::Entity::find()
                .filter(zone::Column::Name.eq(name.as_str()))
                .filter(zone::Column::AccountId.eq(owner.as_str()))
                .count(tx)
                .await?;
            if exists > 0 {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!("Zone {name} already exists"),
                ));
            }
            let checked = if secondary {
                let primaries = body.primaries.unwrap_or_default();
                Some(
                    secondary::check_settings(
                        tx,
                        &st,
                        &owner,
                        &primaries,
                        body.primary_key.as_deref(),
                    )
                    .await?,
                )
            } else {
                None
            };
            let now = now_micros();
            let row = zone::ActiveModel {
                id: Set(ids::xid()),
                name: Set(name.clone()),
                account_id: Set(owner.clone()),
                serial: Set(i64::from(next_serial(0))),
                created_at: Set(now),
                updated_at: Set(Some(now)),
                dnssec_algorithm: Set(0),
                keys_version: Set(0),
                kind: Set(if secondary {
                    zone::SECONDARY
                } else {
                    zone::PRIMARY
                }
                .to_string()),
                ..Default::default()
            }
            .insert(tx)
            .await?;
            let mut changes = match &checked {
                Some(checked) => {
                    secondary::insert(tx, &row, checked).await?;
                    serde_json::json!({
                        "kind": zone::SECONDARY,
                        "primaries": checked.primaries,
                        "primaryKey": checked.key.as_ref().map(|k| k.id.clone()),
                    })
                }
                None => serde_json::json!({}),
            };
            let pools = pools::new_zone_pools(tx, &owner, default_pool.as_deref()).await?;
            for pool in &pools {
                pools::activate(tx, &row, pool).await?;
            }
            // Its name servers, those of the pools it is in now: written by
            // the control plane, also into a secondary zone.
            let names = nameservers::assigned(tx, std::slice::from_ref(&row.id))
                .await?
                .remove(&row.id)
                .unwrap_or_default();
            let ns = insert_apex_ns(tx, &row, &names, max_records).await?;
            if !names.is_empty() {
                changes["nameservers"] = serde_json::json!(names);
            }
            usage::log_change(tx, &owner, Cause::ZoneCreate).await?;
            audit::record(
                tx,
                &audit::Entry {
                    account: &owner,
                    zone: Some(&row.name),
                    origin: &origin,
                    action: action::ZONE_CREATE,
                    changes,
                },
            )
            .await?;
            // A secondary zone is expired (SERVFAIL) until its first
            // transfer, and takes NOTIFY from its primaries.
            let settings = transfers::node_settings(tx, &row.id).await?;
            let mut update = pb::SyncUpdate {
                zones: vec![pb::Zone {
                    update_type: pb::UpdateType::Add as i32,
                    name: row.name.clone(),
                    serial: row.serial as u32,
                    // Timers stay unset (0): nodes apply their own defaults.
                    keys: Some(pb::ZoneKeysRef::default()),
                    records: ns
                        .iter()
                        .map(|r| record_proto(r, pb::UpdateType::Add))
                        .collect(),
                    settings: Some(settings),
                    ..pb::Zone::default()
                }],
                ..pb::SyncUpdate::default()
            };
            // The pools may serve none of the account's zones yet: they
            // get its health checks now (nodes take them again unchanged).
            health::add_account_sync(tx, &owner, &mut update).await?;
            Ok((row, Some(Logged { update, pools })))
        })
    })
    .await?;
    if row.is_secondary() {
        state.transfers.wake();
    }
    Ok((
        StatusCode::CREATED,
        Json(zone_with_nameservers(&state.db, row).await?),
    ))
}

/// Refuses changes to the records of a secondary zone (409): they come
/// from its primaries.
pub fn writable(zone: &zone::Model) -> Result<(), ApiError> {
    if zone.is_secondary() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "Zone {} is a secondary zone; its records come from its primaries",
                zone.name
            ),
        ));
    }
    Ok(())
}

/// `GET /accounts/{account}/zones/{zone}`.
pub async fn get(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
) -> Result<Json<Zone>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let zone = zone_by_name(&state.db, &account, &name).await?;
    Ok(Json(zone_with_nameservers(&state.db, zone).await?))
}

/// Which records of a zone are read-only: the apex NS records that carry one
/// of its assigned name servers ([`nameservers::assigned`]) while the zone's
/// `multi_provider` setting is off. Extra apex NS records and NS records
/// below the apex are not.
pub(crate) struct Lock {
    multi_provider: bool,
    assigned: Vec<String>,
}

impl Lock {
    pub(crate) async fn load(db: &impl ConnectionTrait, zone_id: &str) -> Result<Lock, ApiError> {
        let ids = [zone_id.to_string()];
        let multi_provider = multi_providers(db, &ids).await?.contains(zone_id);
        let assigned = if multi_provider {
            Vec::new()
        } else {
            nameservers::assigned(db, &ids)
                .await?
                .remove(zone_id)
                .unwrap_or_default()
        };
        Ok(Lock {
            multi_provider,
            assigned,
        })
    }

    pub(crate) fn locks(&self, r: &record_row::Model) -> bool {
        !self.multi_provider
            && r.name == "@"
            && r.rtype == i32::from(rtype::NS)
            && self
                .assigned
                .iter()
                .any(|n| *n == r.data.trim().trim_end_matches('.').to_ascii_lowercase())
    }

    /// 409 for a locked record: any change of it, renames and TTLs too.
    pub(crate) fn refuse(&self, r: &record_row::Model) -> Result<(), ApiError> {
        if self.locks(r) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "This NS record carries an assigned miggiDNS nameserver; turn on Multi-provider DNS (multiProvider) in the zone settings to change it",
            ));
        }
        Ok(())
    }
}

/// The ids among `ids` of the zones with `multi_provider` on.
async fn multi_providers(
    db: &impl ConnectionTrait,
    ids: &[String],
) -> Result<HashSet<String>, sea_orm::DbErr> {
    let rows = db
        .query_all_raw(statement(
            "SELECT id FROM zones WHERE id = ANY($1) AND multi_provider",
            [ids.to_vec().into()],
        ))
        .await?;
    rows.iter().map(|r| r.try_get("", "id")).collect()
}

/// `PATCH /accounts/{account}/zones/{zone}`: the given settings change
/// ([`UpdateZone`]); the answer is the zone as it is now. No new serial:
/// the records stay as they are.
pub async fn update(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
    origin: Origin,
    JsonBody(patch): JsonBody<UpdateZone>,
) -> Result<Json<Zone>, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let owner = account.clone();
    let zone = changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            let zone = zone_by_name(tx, &owner, &name).await?;
            if let Some(on) = patch.multi_provider {
                let before = multi_providers(tx, std::slice::from_ref(&zone.id))
                    .await?
                    .contains(&zone.id);
                if before != on {
                    tx.execute_raw(statement(
                        "UPDATE zones SET multi_provider = $2 WHERE id = $1",
                        [zone.id.clone().into(), on.into()],
                    ))
                    .await?;
                    audit::record(
                        tx,
                        &audit::Entry {
                            account: &owner,
                            zone: Some(&zone.name),
                            origin: &origin,
                            action: audit::action::ZONE_UPDATE,
                            changes: serde_json::json!({
                                "before": { "multiProvider": before },
                                "after": { "multiProvider": on },
                            }),
                        },
                    )
                    .await?;
                }
            }
            Ok((zone, None))
        })
    })
    .await?;
    Ok(Json(zone_with_nameservers(&state.db, zone).await?))
}

/// `DELETE /accounts/{account}/zones/{zone}` with all its records; the
/// pools it was active in drop it, and the account's health checks with it
/// where it was the account's last zone.
pub async fn delete(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
    origin: Origin,
) -> Result<StatusCode, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let owner = account.clone();
    let after = |_: &()| {};
    changelog::locked(
        &state.db,
        &state.wakes,
        &account,
        move |tx| {
            Box::pin(async move {
                let zone = zone_by_name(tx, &owner, &name).await?;
                let mut pools = pools::active_pools(tx, &zone.id).await?;
                let records = record_count(tx, &zone.id).await?;
                for sql in [
                    "DELETE FROM records WHERE zone_id = $1",
                    "DELETE FROM zone_pools WHERE zone_id = $1",
                    "DELETE FROM zone_keys WHERE zone_id = $1",
                    // TSIG keys lose the zone; a key left without zones stays.
                    "DELETE FROM tsig_key_zones WHERE zone_id = $1",
                    "DELETE FROM zones WHERE id = $1",
                ] {
                    tx.execute_raw(statement(sql, [zone.id.clone().into()]))
                        .await?;
                }
                usage::log_change(tx, &owner, Cause::ZoneDelete).await?;
                audit::record(
                    tx,
                    &audit::Entry {
                        account: &owner,
                        zone: Some(&zone.name),
                        origin: &origin,
                        action: action::ZONE_DELETE,
                        changes: serde_json::json!({ "records": records }),
                    },
                )
                .await?;
                // In the logs' lock order.
                pools.sort();
                pools.dedup();
                for pool in &pools {
                    let update = pb::SyncUpdate {
                        zones: vec![pb::Zone {
                            update_type: pb::UpdateType::Remove as i32,
                            name: zone.name.clone(),
                            ..pb::Zone::default()
                        }],
                        health_checks: health::left_pool(tx, &owner, pool)
                            .await?
                            .unwrap_or_default(),
                        ..pb::SyncUpdate::default()
                    };
                    changelog::append_change(tx, pool, &update).await?;
                }
                Ok(((), pools))
            })
        },
        after,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /accounts/{account}/zones/{zone}/records`.
pub async fn list_records(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
) -> Result<Json<Vec<Record>>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let zone = zone_by_name(&state.db, &account, &name).await?;
    let rows = record_row::Entity::find()
        .filter(record_row::Column::ZoneId.eq(zone.id.as_str()))
        .order_by_asc(record_row::Column::CreatedAt)
        .order_by_asc(record_row::Column::Id)
        .all(&state.db)
        .await?;
    let lock = Lock::load(&state.db, &zone.id).await?;
    Ok(Json(
        rows.into_iter().map(|r| record_json(r, &lock)).collect(),
    ))
}

/// `POST /accounts/{account}/zones/{zone}/records`.
pub async fn create_record(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
    origin: Origin,
    JsonBody(body): JsonBody<AddRecord>,
) -> Result<(StatusCode, Json<Record>), ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let rtype = record::type_from_name(&body.rtype)
        .ok_or_else(|| ApiError::bad_request("invalid record type"))?;
    let weight = health::weight(body.weight)?;
    let health_check_id = check_id(body.health_check);
    let owner = account.clone();
    let max_records = state.limits.records_per_zone;
    let row = changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            let zone = zone_by_name(tx, &owner, &name).await?;
            writable(&zone)?;
            if limits::over(max_records, record_count(tx, &zone.id).await? + 1) {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!(
                        "Zone {} is at its limit of {max_records} records",
                        zone.name
                    ),
                ));
            }
            let now = now_micros();
            let ttl = if body.ttl == 0 { DEFAULT_TTL } else { body.ttl };
            let row = record_row::Model {
                id: ids::xid(),
                zone_id: zone.id.clone(),
                name: stored_name(&zone.name, &body.name),
                rtype: i32::from(rtype),
                ttl: i64::from(ttl),
                data: body.data,
                created_at: now,
                updated_at: Some(now),
                weight,
                health_check_id,
            };
            check_record(tx, &zone, &row).await?;
            health::check_member(tx, &owner, &row).await?;
            let before = audit::snapshot(tx, &zone.id, [row.name.as_str()]).await?;
            let row = record_row::ActiveModel::from(row.clone())
                .insert(tx)
                .await?;
            let after = audit::snapshot(tx, &zone.id, [row.name.as_str()]).await?;
            audit::record_changes(tx, &owner, &zone.name, &origin, &before, &after).await?;
            let logged =
                zone_update(tx, &zone, vec![record_proto(&row, pb::UpdateType::Add)]).await?;
            Ok((row, Some(logged)))
        })
    })
    .await?;
    let lock = Lock::load(&state.db, &row.zone_id).await?;
    Ok((StatusCode::CREATED, Json(record_json(row, &lock))))
}

/// `GET /accounts/{account}/zones/{zone}/records/{record}`. A record id of
/// another zone or account is not found.
pub async fn get_record(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name, id)): Path<(String, String, String)>,
) -> Result<Json<Record>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let zone = zone_by_name(&state.db, &account, &name).await?;
    let lock = Lock::load(&state.db, &zone.id).await?;
    Ok(Json(record_json(
        record_of_zone(&state.db, &zone, &id).await?,
        &lock,
    )))
}

/// `PATCH /accounts/{account}/zones/{zone}/records/{record}`: the given
/// fields change; the answer is the record as stored now.
pub async fn update_record(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name, id)): Path<(String, String, String)>,
    origin: Origin,
    JsonBody(patch): JsonBody<UpdateRecord>,
) -> Result<Json<Record>, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let rtype = match &patch.rtype {
        None => None,
        Some(t) => Some(
            record::type_from_name(t)
                .ok_or_else(|| ApiError::bad_request("invalid record type"))?,
        ),
    };
    let weight = patch.weight.map(health::weight).transpose()?;
    let owner = account.clone();
    let row = changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            let zone = zone_by_name(tx, &owner, &name).await?;
            writable(&zone)?;
            let mut row = record_of_zone(tx, &zone, &id).await?;
            let lock = Lock::load(tx, &zone.id).await?;
            if patch.name.is_none()
                && rtype.is_none()
                && patch.ttl.is_none()
                && patch.data.is_none()
                && weight.is_none()
                && patch.health_check.is_none()
            {
                // Nothing to change: no new serial, no log entry.
                return Ok((row, None));
            }
            lock.refuse(&row)?;
            let old_name = row.name.clone();
            if let Some(name) = patch.name {
                row.name = name;
            }
            if let Some(t) = rtype {
                row.rtype = i32::from(t);
            }
            if let Some(ttl) = patch.ttl {
                // As on create: 0 is the default.
                row.ttl = i64::from(if ttl == 0 { DEFAULT_TTL } else { ttl });
            }
            if let Some(data) = patch.data {
                row.data = data;
            }
            if let Some(w) = weight {
                row.weight = w;
            }
            if patch.health_check.is_some() {
                row.health_check_id = check_id(patch.health_check);
            }
            row.name = stored_name(&zone.name, &row.name);
            check_record(tx, &zone, &row).await?;
            health::check_member(tx, &owner, &row).await?;
            let names = [old_name.as_str(), row.name.as_str()];
            let before = audit::snapshot(tx, &zone.id, names).await?;
            tx.execute_raw(statement(
                "UPDATE records SET name = $2, type = $3, ttl = $4, data = $5, updated_at = $6,
                     weight = $7, health_check_id = $8
                 WHERE id = $1",
                [
                    row.id.clone().into(),
                    row.name.clone().into(),
                    row.rtype.into(),
                    row.ttl.into(),
                    row.data.clone().into(),
                    now_micros().into(),
                    row.weight.into(),
                    row.health_check_id.clone().into(),
                ],
            ))
            .await?;
            let after = audit::snapshot(tx, &zone.id, names).await?;
            audit::record_changes(tx, &owner, &zone.name, &origin, &before, &after).await?;
            // Nodes upsert records by id: the changed record replaces the old.
            let logged =
                zone_update(tx, &zone, vec![record_proto(&row, pb::UpdateType::Update)]).await?;
            let stored = record_of_zone(tx, &zone, &row.id).await?;
            Ok((stored, Some(logged)))
        })
    })
    .await?;
    let lock = Lock::load(&state.db, &row.zone_id).await?;
    Ok(Json(record_json(row, &lock)))
}

/// `DELETE /accounts/{account}/zones/{zone}/records/{record}`.
pub async fn delete_record(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name, id)): Path<(String, String, String)>,
    origin: Origin,
) -> Result<StatusCode, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let owner = account.clone();
    changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            let zone = zone_by_name(tx, &owner, &name).await?;
            writable(&zone)?;
            let row = record_of_zone(tx, &zone, &id).await?;
            Lock::load(tx, &zone.id).await?.refuse(&row)?;
            let before = audit::snapshot(tx, &zone.id, [row.name.as_str()]).await?;
            let deleted = record_row::Entity::delete_many()
                .filter(record_row::Column::Id.eq(id.as_str()))
                .filter(record_row::Column::ZoneId.eq(zone.id.as_str()))
                .exec(tx)
                .await?;
            if deleted.rows_affected == 0 {
                return Err(ApiError::not_found("Record not found"));
            }
            let after = audit::snapshot(tx, &zone.id, [row.name.as_str()]).await?;
            audit::record_changes(tx, &owner, &zone.name, &origin, &before, &after).await?;
            let removed = pb::Record {
                update_type: pb::UpdateType::Remove as i32,
                id,
                ..pb::Record::default()
            };
            let logged = zone_update(tx, &zone, vec![removed]).await?;
            Ok(((), Some(logged)))
        })
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The account's zone called `name`, in any spelling ("Example.COM." finds
/// example.com); a name that is no zone name is not found. A name with a
/// (percent-encoded) slash is not a path segment the API has: the plain
/// 404 of a path no route matches.
pub async fn zone_by_name(
    db: &impl ConnectionTrait,
    account: &str,
    name: &str,
) -> Result<zone::Model, ApiError> {
    if name.contains('/') {
        return Err(ApiError::page_not_found());
    }
    let Ok(name) = record::zone_name(name) else {
        return Err(ApiError::not_found("Zone not found"));
    };
    zone::Entity::find()
        .filter(zone::Column::Name.eq(name))
        .filter(zone::Column::AccountId.eq(account))
        .one(db)
        .await?
        .ok_or_else(|| ApiError::not_found("Zone not found"))
}

async fn record_of_zone(
    db: &impl ConnectionTrait,
    zone: &zone::Model,
    id: &str,
) -> Result<record_row::Model, ApiError> {
    record_row::Entity::find_by_id(id)
        .filter(record_row::Column::ZoneId.eq(zone.id.as_str()))
        .one(db)
        .await?
        .ok_or_else(|| ApiError::not_found("Record not found"))
}

/// Refuses a record the nodes could not serve (400), or one that clashes
/// with another record of the zone or makes its RRset larger than one DNS
/// message (409); `r` itself, if stored, is left out of the comparison. The
/// name is required: the apex is written "@", so a client that leaves the
/// name out does not put a record at the apex by accident.
///
/// Only the records at `r`'s name are read: every rule between records is
/// about one name, and a big zone must not cost a full read per write.
async fn check_record(
    db: &impl ConnectionTrait,
    zone: &zone::Model,
    r: &record_row::Model,
) -> Result<(), ApiError> {
    if r.name.is_empty() {
        return Err(ApiError::bad_request(
            r#"name is required; use "@" for the zone apex"#,
        ));
    }
    let candidate = checked(r);
    record::validate(&zone.name, &candidate).map_err(ApiError::bad_request)?;
    let owner = record::owner(&zone.name, &r.name).map_err(ApiError::bad_request)?;
    let rows: Vec<record_row::Model> = records_at(db, &zone.id, [owner.as_str()])
        .await?
        .into_iter()
        .filter(|o| o.id != r.id)
        .collect();
    let others: Vec<record::Record<'_>> = rows.iter().map(checked).collect();
    let conflict = |e| ApiError::new(StatusCode::CONFLICT, e);
    record::check_set(&zone.name, &candidate, &others).map_err(conflict)?;
    let rrset = rows
        .iter()
        .filter(|o| o.rtype == r.rtype)
        .map(|o| o.data.as_str())
        .chain([r.data.as_str()]);
    limits::check_rrset(&zone.name, &owner, r.rtype as u16, rrset).map_err(conflict)
}

/// Writes one apex NS record per name server in `names` (host names as
/// [`nameservers::normalize`] leaves them) into `zone`, TTL [`AUTO_NS_TTL`],
/// as a user's records would be: within the zone's record quota (409) and
/// checked as [`create_record`] checks them, all before the first is
/// written, so a refusal leaves the zone as it was. Answers the rows; none
/// for no names. The caller logs, audits and syncs them.
pub(crate) async fn insert_apex_ns(
    db: &impl ConnectionTrait,
    zone: &zone::Model,
    names: &[String],
    max_records: u64,
) -> Result<Vec<record_row::Model>, ApiError> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let count = record_count(db, &zone.id).await? + names.len() as u64;
    if limits::over(max_records, count) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!(
                "Zone {} is at its limit of {max_records} records",
                zone.name
            ),
        ));
    }
    let now = now_micros();
    let rows: Vec<record_row::Model> = names
        .iter()
        .map(|name| record_row::Model {
            id: ids::xid(),
            zone_id: zone.id.clone(),
            name: stored_name(&zone.name, "@"),
            rtype: i32::from(rtype::NS),
            ttl: i64::from(AUTO_NS_TTL),
            data: format!("{name}."),
            created_at: now,
            updated_at: Some(now),
            weight: 0,
            health_check_id: None,
        })
        .collect();
    for row in &rows {
        check_record(db, zone, row).await?;
    }
    for row in &rows {
        record_row::ActiveModel::from(row.clone())
            .insert(db)
            .await?;
    }
    Ok(rows)
}

/// The zone's records at the names `owners` (relative, lower case, "" for
/// the apex). Names are stored that way (the API and updates write them so,
/// a migration made older ones so), the apex as "@".
pub async fn records_at<'a>(
    db: &impl ConnectionTrait,
    zone_id: &str,
    owners: impl IntoIterator<Item = &'a str>,
) -> Result<Vec<record_row::Model>, sea_orm::DbErr> {
    let mut names = Vec::new();
    for owner in owners {
        if owner.is_empty() {
            names.extend(["@", ""]);
        } else {
            names.push(owner);
        }
    }
    if names.is_empty() {
        return Ok(Vec::new());
    }
    names.sort_unstable();
    names.dedup();
    let mut rows = Vec::new();
    // Bounded statements: Postgres takes at most 65535 parameters.
    for chunk in names.chunks(10_000) {
        rows.extend(
            record_row::Entity::find()
                .filter(record_row::Column::ZoneId.eq(zone_id))
                .filter(record_row::Column::Name.is_in(chunk.iter().copied()))
                .order_by_asc(record_row::Column::CreatedAt)
                .order_by_asc(record_row::Column::Id)
                .all(db)
                .await?,
        );
    }
    Ok(rows)
}

/// How many records the zone holds.
pub async fn record_count(db: &impl ConnectionTrait, zone_id: &str) -> Result<u64, sea_orm::DbErr> {
    record_row::Entity::find()
        .filter(record_row::Column::ZoneId.eq(zone_id))
        .count(db)
        .await
}

/// A record name as it is stored: lower case, relative to the zone, "@" for
/// the apex ("WWW", "www.example.com." and "www" are one name). A name that
/// is no valid one is left as it is for [`check_record`] to refuse.
fn stored_name(zone: &str, name: &str) -> String {
    if name.is_empty() {
        return String::new();
    }
    match record::owner(zone, name) {
        Ok(owner) if owner.is_empty() => "@".to_string(),
        Ok(owner) => owner,
        Err(_) => name.to_string(),
    }
}

pub fn checked(r: &record_row::Model) -> record::Record<'_> {
    record::Record {
        name: &r.name,
        rtype: r.rtype as u16,
        ttl: r.ttl.clamp(0, i64::from(u32::MAX)) as u32,
        data: &r.data,
    }
}

/// Raises the zone's serial for a change to its records and returns the
/// update that carries them, with the pools it goes to.
pub async fn zone_update(
    db: &impl ConnectionTrait,
    zone: &zone::Model,
    records: Vec<pb::Record>,
) -> Result<Logged, ApiError> {
    zone_update_with_serial(db, zone, records, next_serial(zone.serial as u32)).await
}

/// [`zone_update`] with the zone's new serial given (a secondary zone's
/// takes its primary's).
pub async fn zone_update_with_serial(
    db: &impl ConnectionTrait,
    zone: &zone::Model,
    records: Vec<pb::Record>,
    serial: u32,
) -> Result<Logged, ApiError> {
    db.execute_raw(statement(
        "UPDATE zones SET serial = $2, updated_at = $3 WHERE id = $1",
        [
            zone.id.clone().into(),
            i64::from(serial).into(),
            now_micros().into(),
        ],
    ))
    .await?;
    let pools = pools::active_pools(db, &zone.id).await?;
    Ok(Logged {
        update: pb::SyncUpdate {
            zones: vec![pb::Zone {
                update_type: pb::UpdateType::Update as i32,
                name: zone.name.clone(),
                serial,
                records,
                ..pb::Zone::default()
            }],
            ..pb::SyncUpdate::default()
        },
        pools,
    })
}

/// The next SOA serial: today's date as YYYYMMDD00, or one more than the
/// current serial if that is not smaller.
pub fn next_serial(current: u32) -> u32 {
    serial_after(current, OffsetDateTime::now_utc().date())
}

fn serial_after(current: u32, today: time::Date) -> u32 {
    let dated = today.year() as u32 * 1_000_000
        + u32::from(u8::from(today.month())) * 10_000
        + u32::from(today.day()) * 100;
    if dated > current {
        dated
    } else {
        current.wrapping_add(1)
    }
}

pub fn record_proto(r: &record_row::Model, t: pb::UpdateType) -> pb::Record {
    pb::Record {
        update_type: t as i32,
        id: r.id.clone(),
        name: r.name.clone(),
        r#type: r.rtype as u32,
        ttl: r.ttl as u32,
        data: r.data.clone(),
        weight: r.weight.max(0) as u32,
        health_check: r.health_check_id.clone().unwrap_or_default(),
    }
}

/// The zones as the API shows them, each with its assigned name servers
/// ([`nameservers::assigned`], one query for all).
pub(crate) async fn zones_json(
    db: &impl ConnectionTrait,
    rows: Vec<zone::Model>,
) -> Result<Vec<Zone>, ApiError> {
    let ids: Vec<String> = rows.iter().map(|z| z.id.clone()).collect();
    let mut assigned = nameservers::assigned(db, &ids).await?;
    let multi = multi_providers(db, &ids).await?;
    Ok(rows
        .into_iter()
        .map(|z| {
            let names = assigned.remove(&z.id).unwrap_or_default();
            let multi_provider = multi.contains(&z.id);
            zone_json(z, names, multi_provider)
        })
        .collect())
}

/// [`zones_json`] of one zone.
pub(crate) async fn zone_with_nameservers(
    db: &impl ConnectionTrait,
    zone: zone::Model,
) -> Result<Zone, ApiError> {
    Ok(zones_json(db, vec![zone])
        .await?
        .pop()
        .expect("one zone in, one out"))
}

fn zone_json(z: zone::Model, nameservers: Vec<String>, multi_provider: bool) -> Zone {
    Zone {
        kind: if z.is_secondary() {
            ZoneKind::Secondary
        } else {
            ZoneKind::Primary
        },
        id: z.id,
        name: z.name,
        serial: z.serial as u32,
        dnssec_algorithm: z.dnssec_algorithm as u8,
        created_at: z.created_at,
        updated_at: z.updated_at,
        nameservers,
        multi_provider,
    }
}

fn record_json(r: record_row::Model, lock: &Lock) -> Record {
    Record {
        locked: lock.locks(&r),
        record_type: RecordType::from(record::type_name(r.rtype as u16)),
        id: r.id,
        name: r.name,
        ttl: r.ttl as u32,
        data: r.data,
        created_at: r.created_at,
        updated_at: r.updated_at,
        weight: r.weight.max(0) as u32,
        health_check: r.health_check_id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::date;

    #[test]
    fn serials() {
        let today = date!(2026 - 11 - 20);
        assert_eq!(serial_after(0, today), 2026112000);
        assert_eq!(serial_after(2026111999, today), 2026112000);
        assert_eq!(serial_after(2026112000, today), 2026112001);
        assert_eq!(serial_after(2026112105, today), 2026112106);
    }
}
