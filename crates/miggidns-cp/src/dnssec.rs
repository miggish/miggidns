//! DNSSEC of zones: `/accounts/{account}/zones/{zone}/dnssec`, the key sets
//! nodes fetch, and the life of a signed zone.
//!
//! Each signed zone has a key-signing key (KSK) that stays here and signs
//! the apex DNSKEY, CDS and CDNSKEY RRsets when a node fetches them, and a
//! zone-signing key (ZSK) that nodes get and sign everything else with.
//! Private keys are sealed with the master key ([`crate::sealer`]).
//!
//! After a zone is signed, [`maintain`] (every few minutes) moves it on:
//!
//! - The parent is asked for the zone's DS ([`crate::dsprobe`]): often while
//!   that matters (no DS yet, a mismatch, DNSSEC being turned off), seldom once
//!   the zone is secure.
//! - Every key change waits for the zone's nodes: a key counts as propagated
//!   once every online node of the zone's pools has synced past the change, and
//!   rollover waits count from then, not from the change.
//! - The ZSK is replaced every [`ZSK_LIFETIME`] by pre-publication (RFC 7583
//!   3.3.1): the new key goes into the DNSKEY RRset; once that set is out of
//!   caches it signs, and the old key stays published until the signatures it
//!   made are out of caches.
//! - Turning DNSSEC off ends once the parent has been seen without DS for the
//!   DS's TTL.
//!
//! The KSK is not rolled: that needs the owner (or a parent that reads CDS)
//! to change the DS.

use std::sync::Arc;

use axum::{
    Json,
    body::Bytes,
    extract::{Path, RawQuery, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use base64::Engine;
use miggidns_api::types::{DnssecRemoval, ParentDs, ZoneDnssec, ZoneKey as ApiZoneKey};
use miggidns_dns::{
    dnssec::{self as sig, RrsetToSign, ZoneKey},
    wire::{self, Name, rtype},
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect, Set, TransactionTrait,
};
use serde::Deserialize;
use time::{Duration, OffsetDateTime};

use crate::{
    accounts,
    api::{ApiError, AppState},
    audit::{self, Origin, action},
    auth::{Principal, now_micros},
    changelog::{self, Logged, Wakes, statement},
    db::entity::{zone, zone_key, zone_pool},
    dsprobe::{Ds, Prober},
    ids, pb, pools,
    sealer::Sealer,
    zones::zone_by_name,
};
use miggidns_api::types::TokenScope::{Read, Write};

/// The TTL of the DNSKEY, CDS and CDNSKEY RRsets.
const APEX_TTL: u32 = 3600;

/// The apex RRsets are signed when a node fetches them, valid from an hour
/// ago (clock skew) for 21 days. A key set older than [`KEY_SET_REFRESH`]
/// gets a new version, so nodes fetch fresh signatures: a node keeps valid
/// ones through a control plane outage of two weeks.
const SIG_INCEPTION: Duration = Duration::hours(1);
const SIG_VALIDITY: Duration = Duration::days(21);
const KEY_SET_REFRESH: Duration = Duration::days(7);

const DEFAULT_ALGORITHM: u8 = sig::ALG_ECDSAP256SHA256;

/// How long a ZSK signs before it is replaced.
const ZSK_LIFETIME: Duration = Duration::days(90);
/// Added to every cache wait, for clocks, slow nodes and the check interval.
const STEP_MARGIN: Duration = Duration::hours(1);
/// The least a retiring ZSK stays published after it stopped signing: it
/// covers TTLs nodes set themselves (SOA, negative answers), which the
/// control plane does not know.
const MIN_SIGNATURE_CACHE: Duration = Duration::hours(24);

/// A zone whose DS state still matters is looked up every
/// [`DS_CHECK_PENDING`], a secure one every [`DS_CHECK_SETTLED`].
const DS_CHECK_PENDING: Duration = Duration::minutes(15);
const DS_CHECK_SETTLED: Duration = Duration::hours(12);
/// How recent a lookup must be to turn signing off on it.
const DS_CHECK_FRESH: Duration = Duration::hours(1);
/// The lookups of one round at most, and how many run at once.
const DS_CHECK_BATCH: u64 = 200;
const DS_CHECK_WORKERS: usize = 8;

/// How long after its last heartbeat a node counts as online.
const NODE_ONLINE: Duration = Duration::minutes(1);

/// How often signed zones are looked after.
pub const INTERVAL: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// The zones of one GetZoneKeys call at most; nodes ask in batches.
pub const MAX_ZONE_KEYS_REQUEST: usize = 1000;

/// What the parent publishes for a signed zone ([`zone::Model::ds_state`]);
/// empty while not looked up yet, or after a failed lookup.
mod ds_state {
    /// No DS: the zone is insecure.
    pub const ABSENT: &str = "absent";
    /// A DS matches one of the zone's KSKs: the zone is secure.
    pub const VALID: &str = "valid";
    /// DS records, none matching a KSK: validating resolvers fail the zone.
    pub const MISMATCH: &str = "mismatch";
}

fn no_sealer() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "DNSSEC is not set up on this control plane",
    )
}

fn not_signed(zone: &str) -> ApiError {
    ApiError::new(StatusCode::CONFLICT, format!("Zone {zone} is not signed"))
}

/// `GET /accounts/{account}/zones/{zone}/dnssec`: state, keys and the DS
/// for the registrar.
pub async fn get(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
) -> Result<Json<ZoneDnssec>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    Ok(Json(zone_dnssec(&state.db, &account, &name).await?))
}

#[derive(Deserialize)]
struct EnableBody {
    /// 13 (ECDSAP256SHA256, the default) or 15 (ED25519).
    #[serde(default)]
    algorithm: u8,
}

/// `POST /accounts/{account}/zones/{zone}/dnssec`: signs the zone with new
/// keys, a KSK that stays here and a ZSK for the nodes. On a zone whose
/// DNSSEC is being turned off, it calls that off: the zone keeps its keys
/// and publishes its CDS again. The body is optional.
pub async fn enable(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
    origin: Origin,
    body: Bytes,
) -> Result<(StatusCode, Json<ZoneDnssec>), ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let algorithm = if body.is_empty() {
        0
    } else {
        crate::api::parse_object::<EnableBody>(&body)?.algorithm
    };
    let sealer = state.sealer.clone().ok_or_else(no_sealer)?;
    let requested = algorithm;
    let algorithm = if algorithm == 0 {
        DEFAULT_ALGORITHM
    } else {
        algorithm
    };
    if !sig::supported(algorithm) {
        return Err(ApiError::bad_request(format!(
            "algorithm {algorithm} is not supported (13 ECDSAP256SHA256 and 15 ED25519 are)"
        )));
    }
    let (owner, zone_name) = (account.clone(), name.clone());
    changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            let mut zone = zone_by_name(tx, &owner, &zone_name).await?;
            let now = now_micros();
            if zone.dnssec_algorithm != 0 && zone.dnssec_removing_since.is_some() {
                if requested != 0 && i16::from(requested) != zone.dnssec_algorithm {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        format!(
                            "Zone {} is being unsigned with algorithm {}; it keeps its keys, so algorithm {requested} cannot be used until that is finished",
                            zone.name, zone.dnssec_algorithm
                        ),
                    ));
                }
                tx.execute_raw(statement(
                    "UPDATE zones SET dnssec_removing_since = NULL, updated_at = $2 WHERE id = $1",
                    [zone.id.clone().into(), now.into()],
                ))
                .await?;
                zone.dnssec_removing_since = None;
                let changes = serde_json::json!({
                    "algorithm": zone.dnssec_algorithm,
                    "removalCancelled": true,
                });
                audit_zone(tx, &owner, &zone, &origin, action::DNSSEC_ENABLE, changes).await?;
                return Ok(((), Some(bump_keys(tx, &mut zone, now).await?)));
            }
            if zone.dnssec_algorithm != 0 {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!("Zone {} is signed already", zone.name),
                ));
            }
            // Leftovers of an earlier run would end up in the DNSKEY RRset.
            tx.execute_raw(statement(
                "DELETE FROM zone_keys WHERE zone_id = $1",
                [zone.id.clone().into()],
            ))
            .await?;
            for role in [zone_key::KSK, zone_key::ZSK] {
                new_zone_key(&sealer, &zone.id, role, algorithm, zone_key::ACTIVE, now)?
                    .insert(tx)
                    .await?;
            }
            // What the parent had for earlier keys says nothing about these.
            tx.execute_raw(statement(
                "UPDATE zones SET dnssec_algorithm = $2, dnssec_removing_since = NULL,
                     ds_state = '', ds_checked_at = NULL, ds_error = '', ds_ttl = 0,
                     ds_absent_since = NULL, updated_at = $3
                 WHERE id = $1",
                [
                    zone.id.clone().into(),
                    i16::from(algorithm).into(),
                    now.into(),
                ],
            ))
            .await?;
            zone.dnssec_algorithm = i16::from(algorithm);
            let changes = serde_json::json!({ "algorithm": algorithm });
            audit_zone(tx, &owner, &zone, &origin, action::DNSSEC_ENABLE, changes).await?;
            Ok(((), Some(bump_keys(tx, &mut zone, now).await?)))
        })
    })
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(zone_dnssec(&state.db, &account, &name).await?),
    ))
}

/// `DELETE /accounts/{account}/zones/{zone}/dnssec`: 204 when the zone is
/// unsigned now, 202 with its state while it waits for the DS to leave the
/// parent.
///
/// Unsigned answers while the parent still has a DS (or resolvers still
/// cache it) fail validation, so the zone normally stays signed for a
/// while: it publishes CDS and CDNSKEY delete records (RFC 8078), which
/// parents that scan for them act on; otherwise the owner removes the DS at
/// the registrar. Signing stops once the parent has been seen without DS
/// for the DS's TTL. A zone whose parent has no DS now and never was seen
/// with one is turned off at once, and so is any zone with `?force=true`.
pub async fn disable(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
    origin: Origin,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let force = query_value(query.as_deref().unwrap_or_default(), "force") == Some("true");
    let zone = zone_by_name(&state.db, &account, &name).await?;
    if zone.dnssec_algorithm == 0 && zone.keys_version == 0 {
        return Err(not_signed(&zone.name));
    }
    if !force
        && zone.dnssec_algorithm != 0
        && zone.ds_ttl == 0
        && let Some(prober) = &state.ds_prober
    {
        // Look now: the zone may never have had a DS.
        check_ds(&state.db, prober, &zone, now_micros()).await?;
    }

    let (owner, zone_name) = (account.clone(), name.clone());
    let removed = changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            let found = zone_by_name(tx, &owner, &zone_name).await?;
            // Its row locked as a DS check locks it: one running now
            // finishes first, and what it saw counts below.
            let mut zone = zone::Entity::find_by_id(found.id.as_str())
                .lock_exclusive()
                .one(tx)
                .await?
                .ok_or_else(|| ApiError::not_found("Zone not found"))?;
            if zone.dnssec_algorithm == 0 && zone.keys_version == 0 {
                return Err(not_signed(&zone.name));
            }
            // Decided on the zone as it is now, under the account's lock: a
            // DS check that ran meanwhile may have seen the parent's DS.
            let unsign_now = force
                || zone.dnssec_algorithm == 0
                || (zone.ds_state == ds_state::ABSENT
                    && zone.ds_error.is_empty()
                    && zone.ds_ttl == 0);
            if unsign_now {
                let changes = serde_json::json!({ "state": "unsigned" });
                audit_zone(tx, &owner, &zone, &origin, action::DNSSEC_DISABLE, changes).await?;
                return Ok((true, Some(unsign_zone(tx, &mut zone).await?)));
            }
            if zone.dnssec_removing_since.is_some() {
                return Ok((false, None)); // under way
            }
            let now = now_micros();
            tx.execute_raw(statement(
                "UPDATE zones SET dnssec_removing_since = $2, updated_at = $2 WHERE id = $1",
                [zone.id.clone().into(), now.into()],
            ))
            .await?;
            zone.dnssec_removing_since = Some(now);
            let changes = serde_json::json!({ "state": "removing" });
            audit_zone(tx, &owner, &zone, &origin, action::DNSSEC_DISABLE, changes).await?;
            Ok((false, Some(bump_keys(tx, &mut zone, now).await?)))
        })
    })
    .await?;
    if removed {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let state = zone_dnssec(&state.db, &account, &name).await?;
    Ok((StatusCode::ACCEPTED, Json(state)).into_response())
}

/// Writes the audit entry of a DNSSEC change someone made to `zone`.
/// [`maintain`]'s own steps write none (see [`crate::audit`]).
async fn audit_zone(
    tx: &impl ConnectionTrait,
    account: &str,
    zone: &zone::Model,
    origin: &Origin,
    action: &str,
    changes: serde_json::Value,
) -> Result<i64, sea_orm::DbErr> {
    let entry = audit::Entry {
        account,
        zone: Some(&zone.name),
        origin,
        action,
        changes,
    };
    audit::record(tx, &entry).await
}

/// The first value of `key` in a query string.
fn query_value<'q>(query: &'q str, key: &str) -> Option<&'q str> {
    query
        .split('&')
        .find_map(|pair| match pair.split_once('=') {
            Some((k, v)) if k == key => Some(v),
            None if pair == key => Some(""),
            _ => None,
        })
}

/// `POST /accounts/{account}/zones/{zone}/dnssec/check`: asks the parent
/// for the DS now, as after entering it at the registrar.
pub async fn check(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
) -> Result<Json<ZoneDnssec>, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let zone = zone_by_name(&state.db, &account, &name).await?;
    if zone.dnssec_algorithm == 0 {
        return Err(not_signed(&zone.name));
    }
    let prober = state.ds_prober.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "DS lookups are not set up on this control plane",
        )
    })?;
    check_ds(&state.db, prober, &zone, now_micros()).await?;
    Ok(Json(zone_dnssec(&state.db, &account, &name).await?))
}

/// `POST /accounts/{account}/zones/{zone}/dnssec/rollover`: replaces the ZSK
/// now instead of when it is due, as after a suspected key compromise. It
/// runs like a scheduled rollover: the new key is published at once and
/// signs a few hours later.
pub async fn rollover(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
    origin: Origin,
) -> Result<(StatusCode, Json<ZoneDnssec>), ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let sealer = state.sealer.clone();
    let (owner, zone_name) = (account.clone(), name.clone());
    changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            let mut zone = zone_by_name(tx, &owner, &zone_name).await?;
            if zone.dnssec_algorithm == 0 || zone.dnssec_removing_since.is_some() {
                return Err(not_signed(&zone.name));
            }
            if zone_keys(tx, &zone.id, zone_key::ZSK).await?.len() != 1 {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!("A ZSK rollover of zone {} is under way", zone.name),
                ));
            }
            let logged = publish_zsk(tx, sealer.as_deref(), &mut zone, now_micros()).await?;
            let changes = serde_json::json!({ "key": "zsk" });
            audit_zone(tx, &owner, &zone, &origin, action::DNSSEC_ROLLOVER, changes).await?;
            Ok(((), Some(logged)))
        })
    })
    .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(zone_dnssec(&state.db, &account, &name).await?),
    ))
}

/// The DNSSEC state of the account's zone `name`, as the API shows it.
async fn zone_dnssec(
    db: &DatabaseConnection,
    account: &str,
    name: &str,
) -> Result<ZoneDnssec, ApiError> {
    let zone = zone_by_name(db, account, name).await?;
    let keys = zone_key::Entity::find()
        .filter(zone_key::Column::ZoneId.eq(zone.id.as_str()))
        .order_by_asc(zone_key::Column::Role)
        .order_by_asc(zone_key::Column::CreatedAt)
        .all(db)
        .await?;
    let owner = owner_name(&zone.name)?;
    let mut out = ZoneDnssec {
        enabled: zone.dnssec_algorithm != 0,
        status: status(&zone).to_string(),
        algorithm: zone.dnssec_algorithm as u8,
        keys: Vec::with_capacity(keys.len()),
        ds: Vec::new(),
        parent: None,
        removal: None,
        next_zsk_rollover: None,
    };
    let mut rollover = false;
    for k in &keys {
        let (flags, algorithm) = (k.flags as u16, k.algorithm as u8);
        out.keys.push(ApiZoneKey {
            id: k.id.clone(),
            role: k.role.clone(),
            state: k.state.clone(),
            algorithm,
            flags,
            tag: k.tag as u16,
            dnskey: format!(
                "{flags} 3 {algorithm} {}",
                base64::engine::general_purpose::STANDARD.encode(&k.public_key)
            ),
            state_since: k.state_since,
            created_at: k.created_at,
        });
        if k.role == zone_key::ZSK && k.state != zone_key::ACTIVE {
            rollover = true;
        }
        if k.role != zone_key::KSK {
            continue;
        }
        let ds = sig::ds_rdata(
            owner.as_bytes(),
            &sig::dnskey_rdata(flags, algorithm, &k.public_key),
        );
        out.ds.push(format!(
            "{} {algorithm} {} {}",
            k.tag,
            sig::DIGEST_SHA256,
            ids::hex(&ds[4..])
        ));
    }
    if !out.enabled {
        return Ok(out);
    }
    out.parent = Some(ParentDs {
        state: zone.ds_state.clone(),
        checked_at: zone.ds_checked_at,
        error: zone.ds_error.clone(),
        ttl: zone.ds_ttl as u32,
    });
    if let Some(since) = zone.dnssec_removing_since {
        let mut removal = DnssecRemoval {
            since,
            ds_gone_since: None,
            unsign_after: None,
        };
        if zone.ds_state == ds_state::ABSENT
            && let Some(gone) = zone.ds_absent_since
        {
            removal.ds_gone_since = Some(gone);
            removal.unsign_after = Some(removable_at(&zone, gone));
        }
        out.removal = Some(removal);
    } else if !rollover {
        for k in &keys {
            if k.role == zone_key::ZSK && k.state == zone_key::ACTIVE {
                out.next_zsk_rollover = Some(k.state_since + ZSK_LIFETIME);
            }
        }
    }
    Ok(out)
}

/// The zone's DNSSEC summed up: `unsigned`, `removing`, `secure`,
/// `ds-mismatch`, or `pending-ds` (signed, the DS not at the parent or not
/// looked up yet: resolvers treat the zone as unsigned).
fn status(zone: &zone::Model) -> &'static str {
    if zone.dnssec_algorithm == 0 {
        "unsigned"
    } else if zone.dnssec_removing_since.is_some() {
        "removing"
    } else if zone.ds_state == ds_state::VALID {
        "secure"
    } else if zone.ds_state == ds_state::MISMATCH {
        "ds-mismatch"
    } else {
        "pending-ds"
    }
}

/// When a zone being turned off may stop signing: the DS left the parent
/// at `gone`, and resolvers may cache it for its TTL.
fn removable_at(zone: &zone::Model, gone: OffsetDateTime) -> OffsetDateTime {
    gone + Duration::seconds(zone.ds_ttl) + STEP_MARGIN
}

/// The zone's apex in canonical wire form.
fn owner_name(zone: &str) -> Result<Name, ApiError> {
    Name::from_text(zone)
        .map(|n| n.to_lowercase())
        .ok_or_else(|| {
            tracing::error!(zone, "zone name does not parse");
            ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
        })
}

/// A new key of the zone and its row, the private key sealed.
fn new_zone_key(
    sealer: &Sealer,
    zone: &str,
    role: &str,
    algorithm: u8,
    state: &str,
    now: OffsetDateTime,
) -> Result<zone_key::ActiveModel, ApiError> {
    let flags = if role == zone_key::KSK {
        sig::FLAGS_KSK
    } else {
        sig::FLAGS_ZSK
    };
    let (key, private) = ZoneKey::generate(algorithm, flags).map_err(|e| {
        tracing::error!("make a zone key: {e}");
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error")
    })?;
    let id = ids::xid();
    let sealed = sealer.seal(&private, &zone_key::seal_context(zone, &id));
    Ok(zone_key::ActiveModel {
        id: Set(id),
        zone_id: Set(zone.to_string()),
        role: Set(role.to_string()),
        state: Set(state.to_string()),
        algorithm: Set(i16::from(algorithm)),
        flags: Set(i32::from(flags)),
        tag: Set(i32::from(key.tag)),
        public_key: Set(key.public.clone()),
        private_key: Set(sealed),
        created_at: Set(now),
        updated_at: Set(Some(now)),
        state_since: Set(now),
        propagated_at: Set(None),
    })
}

/// A key set version after `prev`: the time in Unix nanoseconds, or
/// `prev + 1` if the clock says otherwise.
fn next_keys_version(prev: i64, now: OffsetDateTime) -> i64 {
    let v = now.unix_timestamp_nanos() as i64;
    if v <= prev { prev + 1 } else { v }
}

/// Gives the zone's key set a new version, so that its nodes fetch it, and
/// returns the change that tells them.
async fn bump_keys(
    tx: &impl ConnectionTrait,
    zone: &mut zone::Model,
    now: OffsetDateTime,
) -> Result<Logged, ApiError> {
    zone.keys_version = next_keys_version(zone.keys_version, now);
    tx.execute_raw(statement(
        "UPDATE zones SET keys_version = $2, updated_at = $3 WHERE id = $1",
        [
            zone.id.clone().into(),
            zone.keys_version.into(),
            now_micros().into(),
        ],
    ))
    .await?;
    keys_update(tx, zone).await
}

/// The change that tells the zone's nodes about its key set.
async fn keys_update(tx: &impl ConnectionTrait, zone: &zone::Model) -> Result<Logged, ApiError> {
    let pools = pools::active_pools(tx, &zone.id).await?;
    Ok(Logged {
        update: pb::SyncUpdate {
            zones: vec![pb::Zone {
                update_type: pb::UpdateType::Update as i32,
                name: zone.name.clone(),
                serial: zone.serial as u32,
                keys: Some(pb::ZoneKeysRef {
                    version: zone.keys_version as u64,
                }),
                ..pb::Zone::default()
            }],
            ..pb::SyncUpdate::default()
        },
        pools,
    })
}

/// Deletes the zone's keys: its nodes serve it unsigned.
async fn unsign_zone(
    tx: &impl ConnectionTrait,
    zone: &mut zone::Model,
) -> Result<Logged, ApiError> {
    tx.execute_raw(statement(
        "DELETE FROM zone_keys WHERE zone_id = $1",
        [zone.id.clone().into()],
    ))
    .await?;
    tx.execute_raw(statement(
        "UPDATE zones SET dnssec_algorithm = 0, keys_version = 0, dnssec_removing_since = NULL,
             ds_state = '', ds_checked_at = NULL, ds_error = '', ds_ttl = 0,
             ds_absent_since = NULL, updated_at = $2
         WHERE id = $1",
        [zone.id.clone().into(), now_micros().into()],
    ))
    .await?;
    zone.dnssec_algorithm = 0;
    zone.keys_version = 0;
    zone.dnssec_removing_since = None;
    keys_update(tx, zone).await
}

/// Starts a ZSK rollover: a new key in the DNSKEY RRset that does not sign
/// yet.
async fn publish_zsk(
    tx: &impl ConnectionTrait,
    sealer: Option<&Sealer>,
    zone: &mut zone::Model,
    now: OffsetDateTime,
) -> Result<Logged, ApiError> {
    let sealer = sealer.ok_or_else(no_sealer)?;
    let key = new_zone_key(
        sealer,
        &zone.id,
        zone_key::ZSK,
        zone.dnssec_algorithm as u8,
        zone_key::PUBLISHED,
        now,
    )?
    .insert(tx)
    .await?;
    tracing::info!(zone = %zone.name, tag = key.tag, "ZSK rollover: new key published");
    bump_keys(tx, zone, now).await
}

/// The zone's keys of `role`, oldest first.
async fn zone_keys(
    db: &impl ConnectionTrait,
    zone: &str,
    role: &str,
) -> Result<Vec<zone_key::Model>, ApiError> {
    Ok(zone_key::Entity::find()
        .filter(zone_key::Column::ZoneId.eq(zone))
        .filter(zone_key::Column::Role.eq(role))
        .order_by_asc(zone_key::Column::CreatedAt)
        .all(db)
        .await?)
}

/// The key sets of the zones called `names` that are active in `pool`, for
/// its nodes: the active ZSK with its private key, and the DNSKEY, CDS and
/// CDNSKEY RRsets signed with the KSK just now. A zone whose keys do not
/// work is left out rather than failing the call: its nodes keep what they
/// have for it, and the other zones still reach them.
pub async fn key_sets(
    db: &DatabaseConnection,
    sealer: Option<&Sealer>,
    pool: &str,
    names: Vec<String>,
) -> Result<Vec<pb::ZoneKeySet>, sea_orm::DbErr> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<String> = zone_pool::Entity::find()
        .select_only()
        .column(zone_pool::Column::ZoneId)
        .filter(zone_pool::Column::PoolId.eq(pool))
        .filter(zone_pool::Column::State.eq(zone_pool::ACTIVE))
        .filter(zone_pool::Column::ZoneName.is_in(names))
        .into_tuple()
        .all(db)
        .await?;
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let zones = zone::Entity::find()
        .filter(zone::Column::Id.is_in(ids))
        .all(db)
        .await?;
    let now = OffsetDateTime::now_utc();
    let mut sets = Vec::with_capacity(zones.len());
    for zone in zones {
        let mut set = pb::ZoneKeySet {
            zone: zone.name.clone(),
            version: zone.keys_version as u64,
            ..pb::ZoneKeySet::default()
        };
        if zone.keys_version != 0 {
            let rows = zone_key::Entity::find()
                .filter(zone_key::Column::ZoneId.eq(zone.id.as_str()))
                .order_by_asc(zone_key::Column::Role)
                .order_by_asc(zone_key::Column::CreatedAt)
                .all(db)
                .await?;
            if let Err(e) = sign_key_set(sealer, &mut set, &zone, &rows, now) {
                tracing::error!(zone = %zone.name, zone_id = %zone.id,
                    "cannot build a zone's key set; its nodes keep their current keys: {e}");
                continue;
            }
        }
        sets.push(set);
    }
    Ok(sets)
}

/// Fills `set` from the zone's key rows: the active ZSK, and the apex
/// RRsets signed with the active KSKs at `now`.
fn sign_key_set(
    sealer: Option<&Sealer>,
    set: &mut pb::ZoneKeySet,
    zone: &zone::Model,
    rows: &[zone_key::Model],
    now: OffsetDateTime,
) -> Result<(), String> {
    let sealer = sealer.ok_or("DNSSEC is not set up on this control plane")?;
    let owner = Name::from_text(&zone.name)
        .ok_or("zone name does not parse")?
        .to_lowercase();
    let mut dnskeys = Vec::with_capacity(rows.len());
    let mut ksks = Vec::new();
    for row in rows {
        let (flags, algorithm) = (row.flags as u16, row.algorithm as u8);
        dnskeys.push(sig::dnskey_rdata(flags, algorithm, &row.public_key));
        if row.state != zone_key::ACTIVE {
            continue;
        }
        let private = sealer
            .open(&row.private_key, &row.seal_context())
            .map_err(|e| format!("key {}: {e}", row.id))?;
        if row.role == zone_key::KSK {
            ksks.push(
                ZoneKey::new(flags, algorithm, row.public_key.clone(), &private)
                    .map_err(|e| format!("key {}: {e}", row.id))?,
            );
        } else if row.role == zone_key::ZSK {
            set.zsk = Some(pb::SigningKey {
                algorithm: u32::from(algorithm),
                flags: u32::from(flags),
                public_key: row.public_key.clone(),
                private_key: private,
            });
        }
    }
    if set.zsk.is_none() || ksks.is_empty() {
        return Err("signed zone without an active KSK and ZSK".into());
    }

    let (cds, cdnskey) = if zone.dnssec_removing_since.is_some() {
        // RFC 8078 4: "0 0 0 00" and "0 3 0 AA==" ask the parent to drop
        // the DS.
        (vec![vec![0, 0, 0, 0, 0]], vec![vec![0, 0, 3, 0, 0]])
    } else {
        ksks.iter()
            .map(|k| {
                let dnskey = k.dnskey_rdata();
                (sig::ds_rdata(owner.as_bytes(), &dnskey), dnskey)
            })
            .unzip()
    };

    let inception = (now - SIG_INCEPTION).unix_timestamp() as u32;
    let expiration = (now + SIG_VALIDITY).unix_timestamp() as u32;
    let labels = wire::count_labels(owner.as_bytes()) as u8;
    set.apex_ttl = APEX_TTL;
    for (rtype, rdatas) in [
        (rtype::DNSKEY, dnskeys),
        (rtype::CDS, cds),
        (rtype::CDNSKEY, cdnskey),
    ] {
        let mut rrsigs = Vec::with_capacity(ksks.len());
        for k in &ksks {
            let mut sorted = rdatas.clone();
            let rrset = RrsetToSign {
                owner: owner.as_bytes(),
                labels,
                rtype,
                ttl: APEX_TTL,
                rdatas: &mut sorted,
            };
            rrsigs.push(sig::rrsig(
                k,
                owner.as_bytes(),
                rrset,
                inception,
                expiration,
            )?);
        }
        set.apex.push(pb::ApexRRset {
            r#type: u32::from(rtype),
            rdatas,
            rrsigs,
        });
    }
    Ok(())
}

/// Looks up the zone's DS and stores what the parent said. A failed lookup
/// is stored as the error and keeps the state from before.
async fn check_ds(
    db: &DatabaseConnection,
    prober: &Prober,
    zone: &zone::Model,
    now: OffsetDateTime,
) -> Result<(), ApiError> {
    let found = prober.lookup(&zone.name).await;
    let tx = db.begin().await?;
    let Some(cur) = zone::Entity::find_by_id(zone.id.as_str())
        .lock_exclusive()
        .one(&tx)
        .await?
    else {
        return Ok(()); // deleted meanwhile
    };
    if cur.dnssec_algorithm == 0 {
        return Ok(()); // turned off meanwhile
    }
    let found = match found {
        Err(e) => {
            tx.execute_raw(statement(
                "UPDATE zones SET ds_checked_at = $2, ds_error = $3, updated_at = $4 WHERE id = $1",
                [
                    cur.id.clone().into(),
                    now.into(),
                    e.into(),
                    now_micros().into(),
                ],
            ))
            .await?;
            tx.commit().await?;
            return Ok(());
        }
        Ok(found) => found,
    };
    let mut state = ds_state::ABSENT;
    if !found.ds.is_empty() {
        let ksks = zone_keys(&tx, &cur.id, zone_key::KSK).await?;
        state = if ds_matches(&cur.name, &found.ds, &ksks) {
            ds_state::VALID
        } else {
            ds_state::MISMATCH
        };
    }
    let ttl = cur.ds_ttl.max(i64::from(found.ttl));
    let absent_since = match (state, cur.ds_absent_since) {
        (ds_state::ABSENT, None) => Some(now),
        (ds_state::ABSENT, since) => since,
        _ => None,
    };
    if state != cur.ds_state {
        tracing::info!(zone = %cur.name, parent = %found.parent, from = %cur.ds_state, to = state,
            "DS at the parent changed");
    }
    tx.execute_raw(statement(
        "UPDATE zones SET ds_checked_at = $2, ds_error = '', ds_state = $3, ds_ttl = $4,
             ds_absent_since = $5, updated_at = $6
         WHERE id = $1",
        [
            cur.id.clone().into(),
            now.into(),
            state.into(),
            ttl.into(),
            absent_since.into(),
            now_micros().into(),
        ],
    ))
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Whether a DS in `ds` is one of a KSK in `ksks`. Resolvers need one such
/// DS; others (an old key's, say) do no harm.
fn ds_matches(zone: &str, ds: &[Ds], ksks: &[zone_key::Model]) -> bool {
    let Some(owner) = Name::from_text(zone).map(|n| n.to_lowercase()) else {
        return false;
    };
    ds.iter().any(|d| {
        ksks.iter().any(|k| {
            k.tag as u16 == d.key_tag
                && k.algorithm as u8 == d.algorithm
                && sig::ds_digest(
                    owner.as_bytes(),
                    &sig::dnskey_rdata(k.flags as u16, k.algorithm as u8, &k.public_key),
                    d.digest_type,
                )
                .is_some_and(|digest| digest == d.digest)
        })
    })
}

/// Looks after signed zones until the control plane stops: asks parents for
/// DS records that are due, steps key rollovers and turn-offs, and renews
/// the signatures of key sets, every [`INTERVAL`].
pub async fn maintain(
    db: DatabaseConnection,
    wakes: Wakes,
    sealer: Option<Arc<Sealer>>,
    prober: Option<Arc<Prober>>,
) {
    let mut tick = tokio::time::interval(INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if let Some(prober) = &prober {
            match check_due_ds(&db, prober, now_micros()).await {
                Err(e) => tracing::error!("failed to look up DS records: {e}"),
                Ok(n) if n > 0 => tracing::debug!(zones = n, "looked up DS records"),
                Ok(_) => {}
            }
        }
        match step_zones(&db, &wakes, sealer.clone(), now_micros()).await {
            Err(e) => tracing::error!("DNSSEC maintenance failed: {e}"),
            Ok(n) if n > 0 => tracing::info!(zones = n, "stepped DNSSEC keys"),
            Ok(_) => {}
        }
        match refresh_key_sets(&db, &wakes, now_micros()).await {
            Err(e) => tracing::error!("failed to refresh DNSSEC key sets: {e}"),
            Ok(n) if n > 0 => tracing::info!(zones = n, "refreshed DNSSEC key sets"),
            Ok(_) => {}
        }
    }
}

/// Looks up the DS of signed zones whose last lookup is older than their
/// interval, oldest first; returns how many it looked up.
async fn check_due_ds(
    db: &DatabaseConnection,
    prober: &Arc<Prober>,
    now: OffsetDateTime,
) -> Result<usize, ApiError> {
    let rows = db
        .query_all_raw(statement(
            "SELECT id FROM zones WHERE dnssec_algorithm <> 0 AND (ds_checked_at IS NULL
                 OR (ds_checked_at < $1 AND (ds_state <> $2 OR dnssec_removing_since IS NOT NULL))
                 OR ds_checked_at < $3)
             ORDER BY ds_checked_at IS NOT NULL, ds_checked_at LIMIT $4",
            [
                (now - DS_CHECK_PENDING).into(),
                ds_state::VALID.into(),
                (now - DS_CHECK_SETTLED).into(),
                (DS_CHECK_BATCH as i64).into(),
            ],
        ))
        .await?;
    let ids: Vec<String> = rows
        .iter()
        .map(|r| r.try_get("", "id"))
        .collect::<Result<_, _>>()?;
    let zones = zone::Entity::find()
        .filter(zone::Column::Id.is_in(ids))
        .all(db)
        .await?;
    let n = zones.len();
    let workers = Arc::new(tokio::sync::Semaphore::new(DS_CHECK_WORKERS));
    let mut running = tokio::task::JoinSet::new();
    for zone in zones {
        let permit = workers.clone().acquire_owned().await.expect("never closed");
        let (db, prober) = (db.clone(), prober.clone());
        running.spawn(async move {
            if let Err(e) = check_ds(&db, &prober, &zone, now).await {
                tracing::error!(zone = %zone.name, "failed to store a zone's DS state: {e}");
            }
            drop(permit);
        });
    }
    running.join_all().await;
    Ok(n)
}

/// Moves every signed zone one step on where one is due: notes keys that
/// reached the nodes, ends a turn-off whose DS is gone, and steps ZSK
/// rollovers. Returns how many zones changed keys.
async fn step_zones(
    db: &DatabaseConnection,
    wakes: &Wakes,
    sealer: Option<Arc<Sealer>>,
    now: OffsetDateTime,
) -> Result<usize, ApiError> {
    let zones: Vec<(String, String, String)> = zone::Entity::find()
        .select_only()
        .columns([
            zone::Column::Id,
            zone::Column::AccountId,
            zone::Column::Name,
        ])
        .filter(zone::Column::DnssecAlgorithm.ne(0))
        .into_tuple()
        .all(db)
        .await?;
    let mut n = 0;
    for (id, account, name) in zones {
        let (sealer, owner) = (sealer.clone(), account.clone());
        let stepped = changelog::change(db, wakes, &account, move |tx| {
            Box::pin(async move {
                let logged = step_zone(tx, sealer.as_deref(), &owner, &id, now).await?;
                Ok((logged.is_some(), logged))
            })
        })
        .await;
        match stepped {
            Err(e) => tracing::error!(zone = %name, "DNSSEC maintenance of a zone failed: {e}"),
            Ok(true) => n += 1,
            Ok(false) => {}
        }
    }
    Ok(n)
}

/// Takes the zone's next due step, if any; returns the change when its key
/// set changed. `account` is the one whose lock the change holds: a zone
/// moved to another account meanwhile is left for the next round, under
/// its new owner's lock.
async fn step_zone(
    tx: &impl ConnectionTrait,
    sealer: Option<&Sealer>,
    account: &str,
    id: &str,
    now: OffsetDateTime,
) -> Result<Option<Logged>, ApiError> {
    let Some(mut zone) = zone::Entity::find_by_id(id).one(tx).await? else {
        return Ok(None);
    };
    if zone.account_id != account || zone.dnssec_algorithm == 0 {
        return Ok(None);
    }

    if zone.dnssec_removing_since.is_some() {
        if zone.ds_state == ds_state::ABSENT
            && zone.ds_error.is_empty()
            && let (Some(gone), Some(checked)) = (zone.ds_absent_since, zone.ds_checked_at)
            && now - checked < DS_CHECK_FRESH
            && now >= removable_at(&zone, gone)
        {
            tracing::info!(zone = %zone.name, "DS gone from the parent; zone no longer signed");
            return Ok(Some(unsign_zone(tx, &mut zone).await?));
        }
        return Ok(None);
    }

    mark_propagated(tx, &zone, now).await?;
    let zsks = zone_keys(tx, &zone.id, zone_key::ZSK).await?;
    let find = |state: &str| zsks.iter().rfind(|k| k.state == state);
    let (active, published, retired) = (
        find(zone_key::ACTIVE),
        find(zone_key::PUBLISHED),
        find(zone_key::RETIRED),
    );

    if let Some(retired) = retired {
        // Signatures by the retired key are out of caches once the largest
        // TTL has passed since every node stopped making them.
        let wait = signature_cache(tx, &zone.id).await?;
        match retired.propagated_at {
            Some(at) if now >= at + wait + STEP_MARGIN => {}
            _ => return Ok(None),
        }
        tx.execute_raw(statement(
            "DELETE FROM zone_keys WHERE id = $1",
            [retired.id.clone().into()],
        ))
        .await?;
        tracing::info!(zone = %zone.name, tag = retired.tag, "ZSK rollover done: old key removed");
        return Ok(Some(bump_keys(tx, &mut zone, now).await?));
    }

    if let (Some(published), Some(active)) = (published, active) {
        // The new key may sign once DNSKEY RRsets without it are out of
        // caches.
        match published.propagated_at {
            Some(at) if now >= at + Duration::seconds(APEX_TTL.into()) + STEP_MARGIN => {}
            _ => return Ok(None),
        }
        for (key, state) in [(published, zone_key::ACTIVE), (active, zone_key::RETIRED)] {
            tx.execute_raw(statement(
                "UPDATE zone_keys SET state = $2, state_since = $3, propagated_at = NULL,
                     updated_at = $4
                 WHERE id = $1",
                [
                    key.id.clone().into(),
                    state.into(),
                    now.into(),
                    now_micros().into(),
                ],
            ))
            .await?;
        }
        tracing::info!(zone = %zone.name, tag = published.tag, old = active.tag,
            "ZSK rollover: new key signs");
        return Ok(Some(bump_keys(tx, &mut zone, now).await?));
    }

    if let Some(active) = active
        && published.is_none()
        && now >= active.state_since + ZSK_LIFETIME
    {
        return Ok(Some(publish_zsk(tx, sealer, &mut zone, now).await?));
    }
    Ok(None)
}

/// Sets `propagated_at` on the zone's keys that lack it once every online
/// node of its pools has the current key set.
async fn mark_propagated(
    tx: &impl ConnectionTrait,
    zone: &zone::Model,
    now: OffsetDateTime,
) -> Result<(), ApiError> {
    let pending = tx
        .query_one_raw(statement(
            "SELECT EXISTS (SELECT 1 FROM zone_keys WHERE zone_id = $1 AND propagated_at IS NULL)
                 AS pending",
            [zone.id.clone().into()],
        ))
        .await?
        .map(|r| r.try_get::<bool>("", "pending"))
        .transpose()?
        .unwrap_or(false);
    if !pending || !keys_propagated(tx, zone, now).await? {
        return Ok(());
    }
    tx.execute_raw(statement(
        "UPDATE zone_keys SET propagated_at = $2, updated_at = $3
         WHERE zone_id = $1 AND propagated_at IS NULL",
        [zone.id.clone().into(), now.into(), now_micros().into()],
    ))
    .await?;
    Ok(())
}

/// Whether every online node of the zone's pools has synced past the change
/// that announced the current key set (a node fetches a key set before it
/// applies the change naming it). A change already pruned from the log is
/// old enough that any node has it or gets a snapshot.
async fn keys_propagated(
    tx: &impl ConnectionTrait,
    zone: &zone::Model,
    now: OffsetDateTime,
) -> Result<bool, ApiError> {
    // The version is the time of the change in nanoseconds; the log keeps
    // microseconds.
    let since =
        OffsetDateTime::from_unix_timestamp_nanos(i128::from(zone.keys_version) / 1000 * 1000)
            .unwrap_or(OffsetDateTime::UNIX_EPOCH);
    for pool in pools::active_pools(tx, &zone.id).await? {
        let behind = tx
            .query_one_raw(statement(
                "SELECT count(*) AS behind FROM nodes, (SELECT MIN(seq) AS seq FROM changes
                     WHERE pool_id = $1 AND created_at >= $2) c
                 WHERE c.seq IS NOT NULL AND nodes.pool_id = $1 AND nodes.last_seen >= $3
                     AND nodes.synced_seq < c.seq",
                [pool.into(), since.into(), (now - NODE_ONLINE).into()],
            ))
            .await?
            .map(|r| r.try_get::<i64>("", "behind"))
            .transpose()?
            .unwrap_or(0);
        if behind > 0 {
            return Ok(false);
        }
    }
    Ok(true)
}

/// How long a resolver may cache a signature from the zone: its largest
/// record TTL, at least [`MIN_SIGNATURE_CACHE`].
async fn signature_cache(tx: &impl ConnectionTrait, zone: &str) -> Result<Duration, ApiError> {
    let max_ttl = tx
        .query_one_raw(statement(
            "SELECT MAX(ttl) AS ttl FROM records WHERE zone_id = $1",
            [zone.into()],
        ))
        .await?
        .map(|r| r.try_get::<Option<i64>>("", "ttl"))
        .transpose()?
        .flatten()
        .unwrap_or(0);
    Ok(Duration::seconds(max_ttl).max(MIN_SIGNATURE_CACHE))
}

/// Gives every signed zone whose key set is older than [`KEY_SET_REFRESH`] a
/// new version, so that its nodes fetch fresh signatures. Returns how many
/// zones it refreshed.
async fn refresh_key_sets(
    db: &DatabaseConnection,
    wakes: &Wakes,
    now: OffsetDateTime,
) -> Result<usize, ApiError> {
    let before = (now - KEY_SET_REFRESH).unix_timestamp_nanos() as i64;
    let zones: Vec<(String, String)> = zone::Entity::find()
        .select_only()
        .columns([zone::Column::Id, zone::Column::AccountId])
        .filter(zone::Column::KeysVersion.ne(0))
        .filter(zone::Column::KeysVersion.lt(before))
        .into_tuple()
        .all(db)
        .await?;
    let mut n = 0;
    for (id, account) in zones {
        let (zone_id, owner) = (id.clone(), account.clone());
        let bumped = changelog::change(db, wakes, &account, move |tx| {
            Box::pin(async move {
                let Some(mut zone) = zone::Entity::find_by_id(zone_id).one(tx).await? else {
                    return Ok((false, None));
                };
                // Moved to another account meanwhile: the next round
                // refreshes it under its new owner's lock.
                if zone.account_id != owner {
                    return Ok((false, None));
                }
                if zone.keys_version == 0 || zone.keys_version >= before {
                    return Ok((false, None)); // changed meanwhile
                }
                Ok((true, Some(bump_keys(tx, &mut zone, now).await?)))
            })
        })
        .await;
        match bumped {
            Err(e) => tracing::error!(zone = %id, "failed to refresh a zone's key set: {e}"),
            Ok(true) => n += 1,
            Ok(false) => {}
        }
    }
    Ok(n)
}

/// Whether any zone has DNSSEC keys.
pub async fn has_zone_keys(db: &DatabaseConnection) -> Result<bool, sea_orm::DbErr> {
    Ok(zone_key::Entity::find().one(db).await?.is_some())
}

/// Opens one stored key, if there is one: a control plane started with the
/// wrong master key fails at once instead of when a node asks.
pub async fn check_sealer(db: &DatabaseConnection, sealer: &Sealer) -> Result<(), String> {
    let Some(key) = zone_key::Entity::find()
        .one(db)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(());
    };
    sealer
        .open(&key.private_key, &key.seal_context())
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn zone(alg: i16) -> zone::Model {
        zone::Model {
            id: "z".into(),
            name: "example.com".into(),
            account_id: "a".into(),
            serial: 1,
            created_at: datetime!(2026-11-20 0:00 UTC),
            updated_at: None,
            dnssec_algorithm: alg,
            keys_version: 0,
            dnssec_removing_since: None,
            ds_state: String::new(),
            ds_checked_at: None,
            ds_error: String::new(),
            ds_ttl: 0,
            ds_absent_since: None,
            kind: zone::PRIMARY.into(),
        }
    }

    #[test]
    fn statuses() {
        assert_eq!(status(&zone(0)), "unsigned");
        let mut z = zone(13);
        assert_eq!(status(&z), "pending-ds");
        z.ds_state = ds_state::ABSENT.into();
        assert_eq!(status(&z), "pending-ds");
        z.ds_state = ds_state::VALID.into();
        assert_eq!(status(&z), "secure");
        z.ds_state = ds_state::MISMATCH.into();
        assert_eq!(status(&z), "ds-mismatch");
        z.dnssec_removing_since = Some(z.created_at);
        assert_eq!(status(&z), "removing");
    }

    #[test]
    fn keys_versions() {
        let now = datetime!(2026-11-20 0:00 UTC);
        let v = now.unix_timestamp_nanos() as i64;
        assert_eq!(next_keys_version(0, now), v);
        assert_eq!(next_keys_version(v, now), v + 1);
        assert_eq!(next_keys_version(v + 5, now), v + 6);
    }

    fn key_row(role: &str, state: &str, alg: u8, sealer: &Sealer) -> zone_key::Model {
        let flags = if role == zone_key::KSK {
            sig::FLAGS_KSK
        } else {
            sig::FLAGS_ZSK
        };
        let (k, private) = ZoneKey::generate(alg, flags).unwrap();
        let id = ids::xid();
        zone_key::Model {
            private_key: sealer.seal(&private, &zone_key::seal_context("z", &id)),
            id,
            zone_id: "z".into(),
            role: role.into(),
            state: state.into(),
            algorithm: alg.into(),
            flags: flags.into(),
            tag: k.tag.into(),
            public_key: k.public.clone(),
            created_at: datetime!(2026-11-20 0:00 UTC),
            updated_at: None,
            state_since: datetime!(2026-11-20 0:00 UTC),
            propagated_at: None,
        }
    }

    #[test]
    fn signed_key_set() {
        use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

        let sealer = Sealer::new(&[3; 32]).unwrap();
        let ksk = key_row(zone_key::KSK, zone_key::ACTIVE, 13, &sealer);
        let zsk = key_row(zone_key::ZSK, zone_key::ACTIVE, 13, &sealer);
        let new = key_row(zone_key::ZSK, zone_key::PUBLISHED, 13, &sealer);
        let rows = [ksk.clone(), zsk.clone(), new.clone()];
        let mut z = zone(13);
        z.keys_version = 7;
        let now = datetime!(2026-11-20 12:00 UTC);
        let mut set = pb::ZoneKeySet::default();
        sign_key_set(Some(&sealer), &mut set, &z, &rows, now).unwrap();

        let zsk_key = set.zsk.as_ref().unwrap();
        assert_eq!(zsk_key.public_key, zsk.public_key, "the active ZSK");
        assert_eq!(set.apex_ttl, 3600);
        let types: Vec<u32> = set.apex.iter().map(|a| a.r#type).collect();
        assert_eq!(types, [48, 59, 60]);
        assert_eq!(set.apex[0].rdatas.len(), 3, "every key in DNSKEY");
        let owner = Name::from_text("example.com").unwrap();
        let ksk_dnskey = sig::dnskey_rdata(257, 13, &ksk.public_key);
        assert_eq!(
            set.apex[1].rdatas,
            [sig::ds_rdata(owner.as_bytes(), &ksk_dnskey)]
        );
        assert_eq!(set.apex[2].rdatas, [ksk_dnskey]);

        // The DNSKEY RRSIG verifies with the KSK over the canonical RRset.
        let rrsig = &set.apex[0].rrsigs[0];
        assert_eq!(&rrsig[..4], &[0, 48, 13, 2]);
        assert_eq!(wire::u32_at(rrsig, 4), 3600);
        let expiration = wire::u32_at(rrsig, 8);
        let inception = wire::u32_at(rrsig, 12);
        assert_eq!(inception as i64, (now - SIG_INCEPTION).unix_timestamp());
        assert_eq!(expiration as i64, (now + SIG_VALIDITY).unix_timestamp());
        assert_eq!(wire::u16_at(rrsig, 16) as i32, ksk.tag);
        let head = 18 + owner.wire_len();
        let mut data = rrsig[..head].to_vec();
        let mut rdatas = set.apex[0].rdatas.clone();
        rdatas.sort();
        for rd in &rdatas {
            data.extend_from_slice(owner.as_bytes());
            data.extend_from_slice(&[0, 48, 0, 1, 0, 0, 0x0e, 0x10]);
            data.extend_from_slice(&(rd.len() as u16).to_be_bytes());
            data.extend_from_slice(rd);
        }
        let mut point = vec![4];
        point.extend_from_slice(&ksk.public_key);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
            .verify(&data, &rrsig[head..])
            .unwrap();

        // Being turned off: delete records instead.
        z.dnssec_removing_since = Some(now);
        let mut set = pb::ZoneKeySet::default();
        sign_key_set(Some(&sealer), &mut set, &z, &rows, now).unwrap();
        assert_eq!(set.apex[1].rdatas, [vec![0, 0, 0, 0, 0]]);
        assert_eq!(set.apex[2].rdatas, [vec![0, 0, 3, 0, 0]]);

        // Without the master key, or with another, or without a KSK: none.
        let mut set = pb::ZoneKeySet::default();
        assert!(sign_key_set(None, &mut set, &z, &rows, now).is_err());
        let other = Sealer::new(&[4; 32]).unwrap();
        assert!(sign_key_set(Some(&other), &mut set, &z, &rows, now).is_err());
        let mut set = pb::ZoneKeySet::default();
        assert!(sign_key_set(Some(&sealer), &mut set, &z, &rows[1..], now).is_err());
    }

    #[test]
    fn ds_match() {
        let sealer = Sealer::new(&[3; 32]).unwrap();
        let ksk = key_row(zone_key::KSK, zone_key::ACTIVE, 15, &sealer);
        let owner = Name::from_text("example.com").unwrap();
        let ds = sig::ds_rdata(
            owner.as_bytes(),
            &sig::dnskey_rdata(257, 15, &ksk.public_key),
        );
        let good = Ds {
            key_tag: ksk.tag as u16,
            algorithm: 15,
            digest_type: 2,
            digest: ds[4..].to_vec(),
        };
        assert!(ds_matches(
            "Example.COM",
            std::slice::from_ref(&good),
            std::slice::from_ref(&ksk)
        ));
        let mut sha384 = good.clone();
        sha384.digest_type = 4;
        sha384.digest = sig::ds_digest(
            owner.as_bytes(),
            &sig::dnskey_rdata(257, 15, &ksk.public_key),
            4,
        )
        .unwrap();
        assert!(ds_matches(
            "example.com",
            &[sha384],
            std::slice::from_ref(&ksk)
        ));
        let mut wrong = good.clone();
        wrong.digest[0] ^= 1;
        assert!(!ds_matches(
            "example.com",
            &[wrong],
            std::slice::from_ref(&ksk)
        ));
        assert!(!ds_matches("other.com", &[good], &[ksk]));
    }
}
