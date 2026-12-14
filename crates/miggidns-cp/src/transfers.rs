//! `/accounts/{account}/zones/{zone}/transfers`: who may transfer a zone
//! from the nodes (AXFR, IXFR over TCP; others are secondaries of ours) and
//! whom the control plane sends NOTIFY after each change ([`crate::notify`]).
//!
//! The settings go to the nodes in the zone's `ZoneSettings` (dns.proto):
//! the allowed addresses and the name of the TSIG key transfers must be
//! signed with. The key itself only through `GetTransferKeys`
//! ([`keys_for_pool`]), never in the change log. A key is required: an
//! address alone is too easy to borrow (a shared NAT, a spoofed TCP
//! handshake is not, but a reused address is).
//!
//! Every change of a zone's settings (these, a secondary zone's primaries,
//! its expiry, its kind) sends the nodes the whole `ZoneSettings` again
//! ([`settings_update`]); record changes leave them out (unchanged).

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use miggidns_api::types::{
    TokenScope::{Read, Write},
    TransferSettings, ZoneTransfers,
};
use sea_orm::{ConnectionTrait, DbErr, QueryResult};
use time::OffsetDateTime;

use crate::{
    accounts, addresses,
    api::{ApiError, AppState, JsonBody},
    audit::{self, Origin, action},
    auth::{Principal, now_micros},
    changelog::{self, Logged, statement},
    db::entity::zone,
    pb, pools, tsig_keys, zones,
};

/// The settings columns of a zone, for [`settings_of_row`]: `FROM zones z`
/// then [`SETTINGS_JOIN`].
pub const SETTINGS_COLUMNS: &str = "array_to_string(zs.primaries, ',') AS s_primaries,
    zs.expired AS s_expired, array_to_string(zt.allow, ',') AS t_allow,
    tk.key_name AS t_key_name";
pub const SETTINGS_JOIN: &str = "LEFT JOIN zone_secondaries zs ON zs.zone_id = z.id
    LEFT JOIN zone_transfers zt ON zt.zone_id = z.id
    LEFT JOIN tsig_keys tk ON tk.id = zt.tsig_key_id";

/// The list a comma-joined column holds.
pub fn split_list(text: Option<String>) -> Vec<String> {
    text.unwrap_or_default()
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// A zone's settings for its nodes from a row with [`SETTINGS_COLUMNS`].
pub fn settings_of_row(row: &QueryResult) -> Result<pb::ZoneSettings, DbErr> {
    let primaries = split_list(row.try_get("", "s_primaries")?);
    Ok(pb::ZoneSettings {
        expired: row
            .try_get::<Option<bool>>("", "s_expired")?
            .unwrap_or(false),
        transfer_allow: split_list(row.try_get("", "t_allow")?),
        transfer_key_name: row
            .try_get::<Option<String>>("", "t_key_name")?
            .unwrap_or_default(),
        notify_from: addresses::ips_of(&primaries),
    })
}

/// The zone's settings for its nodes, as they are now.
pub async fn node_settings(
    db: &impl ConnectionTrait,
    zone_id: &str,
) -> Result<pb::ZoneSettings, DbErr> {
    let row = db
        .query_one_raw(statement(
            &format!("SELECT {SETTINGS_COLUMNS} FROM zones z {SETTINGS_JOIN} WHERE z.id = $1"),
            [zone_id.into()],
        ))
        .await?;
    match row {
        Some(row) => settings_of_row(&row),
        None => Ok(pb::ZoneSettings::default()),
    }
}

/// The update that sends the zone's nodes its settings as they are now
/// (and its serial, unchanged).
pub async fn settings_update(
    db: &impl ConnectionTrait,
    zone: &zone::Model,
) -> Result<Logged, ApiError> {
    let settings = node_settings(db, &zone.id).await?;
    let pools = pools::active_pools(db, &zone.id).await?;
    Ok(Logged {
        update: pb::SyncUpdate {
            zones: vec![pb::Zone {
                update_type: pb::UpdateType::Update as i32,
                name: zone.name.clone(),
                serial: zone.serial as u32,
                settings: Some(settings),
                ..pb::Zone::default()
            }],
            ..pb::SyncUpdate::default()
        },
        pools,
    })
}

/// `logged` (a change of the zone's records) with the zone's settings as
/// they are now; a settings update alone if there is no such change.
pub async fn with_settings(
    db: &impl ConnectionTrait,
    zone: &zone::Model,
    logged: Option<Logged>,
) -> Result<Logged, ApiError> {
    match logged {
        Some(mut logged) => {
            let settings = node_settings(db, &zone.id).await?;
            if let Some(z) = logged.update.zones.first_mut() {
                z.settings = Some(settings);
            }
            Ok(logged)
        }
        None => settings_update(db, zone).await,
    }
}

/// `GET /accounts/{account}/zones/{zone}/transfers`; 404 while transfers
/// are off.
pub async fn get(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
) -> Result<Json<ZoneTransfers>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let zone = zones::zone_by_name(&state.db, &account, &name).await?;
    Ok(Json(load(&state.db, &zone).await?.ok_or_else(off)?))
}

fn off() -> ApiError {
    ApiError::not_found("Zone transfers are not set up for this zone")
}

/// `PUT /accounts/{account}/zones/{zone}/transfers`: replaces the zone's
/// transfer settings; the nodes get them with the next change.
pub async fn put(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
    origin: Origin,
    JsonBody(body): JsonBody<TransferSettings>,
) -> Result<Json<ZoneTransfers>, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let allow = addresses::acl(&body.allow).map_err(ApiError::bad_request)?;
    let notify = addresses::servers(
        &body.notify,
        "notify",
        addresses::MAX_NOTIFY,
        state.transfers.config.client.allow_private,
    )
    .map_err(ApiError::bad_request)?;
    if body.key.trim().is_empty() {
        return Err(ApiError::bad_request(
            "key is required: the id of the TSIG key transfers must be signed with",
        ));
    }
    let owner = account.clone();
    let shown = changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            let zone = zones::zone_by_name(tx, &owner, &name).await?;
            let key = tsig_keys::setting_key(tx, &owner, body.key.trim(), "key").await?;
            let before = load(tx, &zone).await?;
            tx.execute_raw(statement(
                "INSERT INTO zone_transfers (zone_id, allow, tsig_key_id, notify, updated_at)
                 VALUES ($1, string_to_array($2, ','), $3::uuid, string_to_array($4, ','), $5)
                 ON CONFLICT (zone_id) DO UPDATE SET allow = excluded.allow,
                     tsig_key_id = excluded.tsig_key_id, notify = excluded.notify,
                     updated_at = excluded.updated_at",
                [
                    zone.id.clone().into(),
                    allow.join(",").into(),
                    key.id.clone().into(),
                    notify.join(",").into(),
                    now_micros().into(),
                ],
            ))
            .await?;
            let after = load(tx, &zone).await?.ok_or_else(ApiError::internal)?;
            audit::record(
                tx,
                &audit::Entry {
                    account: &owner,
                    zone: Some(&zone.name),
                    origin: &origin,
                    action: action::ZONE_TRANSFERS,
                    changes: serde_json::json!({ "before": before, "after": after }),
                },
            )
            .await?;
            let logged = settings_update(tx, &zone).await?;
            Ok((after, Some(logged)))
        })
    })
    .await?;
    Ok(Json(shown))
}

/// `DELETE /accounts/{account}/zones/{zone}/transfers`: nobody may
/// transfer the zone, nobody gets NOTIFY.
pub async fn delete(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
    origin: Origin,
) -> Result<StatusCode, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let owner = account.clone();
    changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            let zone = zones::zone_by_name(tx, &owner, &name).await?;
            let before = load(tx, &zone).await?.ok_or_else(off)?;
            tx.execute_raw(statement(
                "DELETE FROM zone_transfers WHERE zone_id = $1",
                [zone.id.clone().into()],
            ))
            .await?;
            audit::record(
                tx,
                &audit::Entry {
                    account: &owner,
                    zone: Some(&zone.name),
                    origin: &origin,
                    action: action::ZONE_TRANSFERS,
                    changes: serde_json::json!({ "before": before, "after": null }),
                },
            )
            .await?;
            let logged = settings_update(tx, &zone).await?;
            Ok(((), Some(logged)))
        })
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The zone's transfer settings as the API shows them; `None`: off.
async fn load(
    db: &impl ConnectionTrait,
    zone: &zone::Model,
) -> Result<Option<ZoneTransfers>, ApiError> {
    let row = db
        .query_one_raw(statement(
            "SELECT array_to_string(t.allow, ',') AS allow, t.tsig_key_id::text AS key,
                 k.key_name, array_to_string(t.notify, ',') AS notify, t.notified_serial
             FROM zone_transfers t JOIN tsig_keys k ON k.id = t.tsig_key_id
             WHERE t.zone_id = $1",
            [zone.id.clone().into()],
        ))
        .await?;
    let Some(row) = row else { return Ok(None) };
    let key_name: String = row.try_get("", "key_name")?;
    Ok(Some(ZoneTransfers {
        allow: split_list(row.try_get("", "allow")?),
        key: row.try_get("", "key")?,
        key_name: key_name.strip_suffix('.').unwrap_or(&key_name).to_string(),
        notify: split_list(row.try_get("", "notify")?),
        notified_serial: row
            .try_get::<Option<i64>>("", "notified_serial")?
            .map(|s| s as u32),
    }))
}

/// The most zones one GetTransferKeys may ask for: as many as
/// GetZoneKeys, which shares its request size limit.
pub const MAX_KEYS_REQUEST: usize = crate::dnssec::MAX_ZONE_KEYS_REQUEST;

/// The transfer keys of the requested `zones` the pool serves (active
/// there) that have one, valid at `now`; others are left out.
pub async fn keys_for_pool(
    db: &impl ConnectionTrait,
    pool: &str,
    zones: &[String],
    now: OffsetDateTime,
) -> Result<Vec<pb::TransferKey>, ApiError> {
    if zones.is_empty() {
        return Ok(Vec::new());
    }
    let names: Vec<String> = zones
        .iter()
        .map(|z| z.strip_suffix('.').unwrap_or(z).to_ascii_lowercase())
        .filter(|z| !z.contains(','))
        .collect();
    let rows = db
        .query_all_raw(statement(
            "SELECT z.name, t.tsig_key_id::text AS key_id, z.account_id FROM zones z
             JOIN zone_pools zp ON zp.zone_id = z.id
             JOIN zone_transfers t ON t.zone_id = z.id
             WHERE zp.pool_id = $1 AND zp.state = 'active'
                 AND z.name = ANY(string_to_array($2, ','))
             ORDER BY z.name",
            [pool.into(), names.join(",").into()],
        ))
        .await?;
    let mut keys = Vec::with_capacity(rows.len());
    for row in rows {
        let zone: String = row.try_get("", "name")?;
        let account: String = row.try_get("", "account_id")?;
        let key_id: String = row.try_get("", "key_id")?;
        let Some(key) = tsig_keys::transfer_key(db, &account, &key_id).await? else {
            continue;
        };
        if !key.valid_at(now) {
            continue;
        }
        keys.push(pb::TransferKey {
            zone,
            name: key.key_name,
            algorithm: key.algorithm,
            secret: key.secret,
        });
    }
    Ok(keys)
}
