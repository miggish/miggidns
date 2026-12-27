//! Secondary zones: zones whose records the control plane transfers from
//! the account's own primary servers (RFC 1034 4.3.5, RFC 1995, RFC 5936),
//! and `/accounts/{account}/zones/{zone}/secondary`, where they are set.
//!
//! A scheduler ([`run`]) checks each zone when it is due: it asks the
//! primaries, in order, for the zone's SOA (signed with the zone's TSIG key
//! if it has one), and when a primary's serial is newer than the one the
//! zone has from them, transfers the zone from it: IXFR from that serial,
//! AXFR when the IXFR fails or the zone was never transferred. The records
//! replace the zone's as an import with `replace` would
//! ([`zonefile::apply_transfer`]): checked as every write, quotas included,
//! in one transaction with an audit entry (source `secondary-transfer`).
//! DNSSEC records of the primary are dropped; the zone is signed here if
//! DNSSEC is on. The apex NS records stay ours, as with imports: the
//! zone's name servers are those of the pools it is published to.
//!
//! The zone's serial becomes the primary's when that is newer (RFC 1982)
//! than ours, so that the serial the nodes serve is the customer's; else
//! (ours moved past it, say after a DNSSEC change) the next serial of ours,
//! so that it never goes back.
//!
//! Timers come from the primary's SOA within bounds ([`Timers::clamped`]):
//! a success schedules the next check after refresh and moves the expiry
//! to now + expire; a failure retries after retry; once expire has passed
//! without a success the zone is expired: nodes answer SERVFAIL for it (as
//! for a zone never transferred), until a later success. Expiring and
//! coming back are audited (`zone.expired`).
//!
//! A NOTIFY from a primary reaches a node, which passes it on (gRPC
//! Notify, [`notified`]): the zone is due at once, or at most 10 s after
//! its last check. Several control plane processes share the work: a check
//! claims its zone (`claimed_until`, `FOR UPDATE SKIP LOCKED`), so no two
//! transfer one zone at once; a process that dies mid-check leaves it to
//! the others after [`LEASE`]. A check writes its result only while it
//! holds its claim and the zone still has the primaries it asked and the
//! account it began under ([`settle_how`]); after a change of primaries or
//! a move to another account it runs again at once.
//! A transfer may take up to [`transfer_bytes`], and all of a process's
//! running transfers together at most 256 MiB.
//!
//! Records of a secondary zone are read-only: the records API, imports
//! and RFC 2136 updates refuse them ([`crate::zones::writable`]).

use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use miggidns_api::types::{
    SecondarySettings,
    TokenScope::{Read, Write},
    ZoneSecondary,
};
use miggidns_dns::{
    wire::Name,
    xfr::{self, Limits, Soa, Step, Transfer},
    zonefile::ZoneRecord,
};
use sea_orm::{ConnectionTrait, DatabaseConnection, EntityTrait, QueryResult};
use time::OffsetDateTime;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use crate::{
    accounts, addresses,
    api::{ApiError, AppState, JsonBody},
    audit::{self, Origin, Source, action},
    auth::{Principal, now_micros},
    changelog::{self, Wakes, statement},
    db::entity::zone,
    limits, transfers, tsig_keys,
    xfrclient::XfrClient,
    zonefile, zones,
};

/// How long a claimed check may take before another process may take the
/// zone over.
pub const LEASE: Duration = Duration::from_secs(600);

/// Checks running at once in one process.
const CONCURRENCY: usize = 16;

/// SOA timers in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timers {
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
}

impl Timers {
    /// The least a primary's SOA may set: checks no more often than every
    /// minute, a retry after 30 s, an hour before a zone expires.
    pub const FLOORS: Timers = Timers {
        refresh: 60,
        retry: 30,
        expire: 3_600,
    };
    /// The most: a check at least daily, expiry after 4 weeks.
    pub const CAPS: Timers = Timers {
        refresh: 86_400,
        retry: 86_400,
        expire: 28 * 86_400,
    };
    /// A zone's timers before its first SOA: retry soon, the rest as RFC
    /// 1912 suggests.
    pub const INITIAL: Timers = Timers {
        refresh: 3_600,
        retry: 60,
        expire: 1_209_600,
    };

    /// The SOA's timers within `floors` and [`Timers::CAPS`]; expire at
    /// least refresh.
    pub fn clamped(soa: Timers, floors: Timers) -> Timers {
        let within = |v: u32, lo: u32, hi: u32| v.clamp(lo, hi.max(lo));
        let refresh = within(soa.refresh, floors.refresh, Timers::CAPS.refresh);
        let retry = within(soa.retry, floors.retry, Timers::CAPS.retry);
        let expire = within(soa.expire, floors.expire.max(refresh), Timers::CAPS.expire);
        Timers {
            refresh,
            retry,
            expire,
        }
    }

    fn of_soa(soa: &Soa) -> Timers {
        Timers {
            refresh: soa.refresh,
            retry: soa.retry,
            expire: soa.expire,
        }
    }
}

/// Where a zone's schedule goes after a check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Next {
    pub next_check: OffsetDateTime,
    pub expires_at: Option<OffsetDateTime>,
    pub expired: bool,
}

fn secs(s: u32) -> time::Duration {
    time::Duration::seconds(i64::from(s))
}

/// After a check at `now` that found the zone current (transferred, or
/// unchanged): next after refresh, expiring after expire.
pub fn after_success(now: OffsetDateTime, t: Timers) -> Next {
    Next {
        next_check: now + secs(t.refresh),
        expires_at: Some(now + secs(t.expire)),
        expired: false,
    }
}

/// After a failed check at `now`: again after retry; expired once
/// `expires_at` has passed, or while it never had data (no `expires_at`).
pub fn after_failure(
    now: OffsetDateTime,
    t: Timers,
    expires_at: Option<OffsetDateTime>,
    expired: bool,
) -> Next {
    Next {
        next_check: now + secs(t.retry),
        expires_at,
        expired: expired || expires_at.is_none_or(|at| now >= at),
    }
}

/// The zone's serial after a transfer of the primary's `primary` serial:
/// the primary's when it is newer than `ours` (RFC 1982), else `next`
/// (ours raised), so that it never goes back.
pub fn serial_for(ours: u32, primary: u32, next: u32) -> u32 {
    if xfr::serial_newer(primary, ours) {
        primary
    } else {
        next
    }
}

/// How the transfers of this process are set up (`--transfer-source` and
/// the hidden test flags).
#[derive(Clone, Debug)]
pub struct TransferConfig {
    pub client: XfrClient,
    /// The least SOA timers taken from primaries.
    pub floors: Timers,
    /// How often the scheduler looks for due zones, and the NOTIFY loop
    /// for changed ones.
    pub tick: Duration,
    /// How long after a change NOTIFY goes out: the nodes have it by then.
    pub notify_delay: Duration,
    /// How long one transfer may take.
    pub transfer_timeout: Duration,
}

impl Default for TransferConfig {
    fn default() -> TransferConfig {
        TransferConfig {
            client: XfrClient::default(),
            floors: Timers::FLOORS,
            tick: Duration::from_secs(5),
            notify_delay: Duration::from_secs(5),
            transfer_timeout: Duration::from_secs(120),
        }
    }
}

impl TransferConfig {
    /// How soon after a check a NOTIFY makes the zone due again: 10 s, or
    /// the refresh floor if that is less (tests).
    pub fn notify_floor(&self) -> Duration {
        Duration::from_secs(u64::from(self.floors.refresh)).min(NOTIFY_FLOOR)
    }
}

/// See [`TransferConfig::notify_floor`].
const NOTIFY_FLOOR: Duration = Duration::from_secs(10);

/// The bytes one transfer may take: about 2 KiB per record of the quota
/// (an IXFR carries removals and additions), at least 4 MiB, at most
/// [`MAX_TRANSFER_MIB`]; the most without a quota.
pub fn transfer_bytes(records_per_zone: u64) -> usize {
    const MIB: usize = 1 << 20;
    if records_per_zone == 0 {
        return MAX_TRANSFER_MIB * MIB;
    }
    usize::try_from(records_per_zone)
        .unwrap_or(usize::MAX)
        .saturating_mul(2 * 1024)
        .clamp(4 * MIB, MAX_TRANSFER_MIB * MIB)
}

/// The most one transfer may take, in MiB.
const MAX_TRANSFER_MIB: usize = 64;
/// What all running transfers of a process may take together, in MiB: a
/// transfer waits for its share before it starts.
const TRANSFER_BUDGET_MIB: usize = 256;

/// The transfers of this process: their settings and the scheduler's
/// state.
pub struct Transfers {
    pub config: TransferConfig,
    /// Wakes the scheduler: a zone became due.
    wake: Notify,
    /// Zones being checked in this process.
    running: Mutex<HashSet<String>>,
    /// MiB of [`TRANSFER_BUDGET_MIB`] free.
    budget: Arc<Semaphore>,
}

impl Transfers {
    pub fn new(config: TransferConfig) -> Transfers {
        Transfers {
            config,
            wake: Notify::new(),
            running: Mutex::new(HashSet::new()),
            budget: Arc::new(Semaphore::new(TRANSFER_BUDGET_MIB)),
        }
    }

    /// Tells the scheduler to look for due zones now.
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    fn running(&self) -> Vec<String> {
        let running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        running.iter().cloned().collect()
    }
}

/// A secondary zone's row.
struct Secondary {
    primaries: Vec<String>,
    key_id: Option<String>,
    primary_serial: Option<u32>,
    timers: Timers,
    last_check_at: Option<OffsetDateTime>,
    last_success_at: Option<OffsetDateTime>,
    next_check_at: OffsetDateTime,
    expires_at: Option<OffsetDateTime>,
    expired: bool,
    last_error: String,
    /// The claim of the check running, if any ([`claim`]).
    claimed_until: Option<OffsetDateTime>,
}

const SELECT: &str = "SELECT array_to_string(primaries, ',') AS primaries,
    tsig_key_id::text AS key_id, primary_serial, refresh, retry, expire, last_check_at,
    last_success_at, next_check_at, expires_at, expired, last_error, claimed_until
    FROM zone_secondaries WHERE zone_id = $1";

fn secondary_of_row(row: &QueryResult) -> Result<Secondary, sea_orm::DbErr> {
    let timer = |c: &str| row.try_get::<i32>("", c).map(|v| v.max(0) as u32);
    Ok(Secondary {
        primaries: transfers::split_list(row.try_get("", "primaries")?),
        key_id: row.try_get("", "key_id")?,
        primary_serial: row
            .try_get::<Option<i64>>("", "primary_serial")?
            .map(|s| s as u32),
        timers: Timers {
            refresh: timer("refresh")?,
            retry: timer("retry")?,
            expire: timer("expire")?,
        },
        last_check_at: row.try_get("", "last_check_at")?,
        last_success_at: row.try_get("", "last_success_at")?,
        next_check_at: row.try_get("", "next_check_at")?,
        expires_at: row.try_get("", "expires_at")?,
        expired: row.try_get("", "expired")?,
        last_error: row.try_get("", "last_error")?,
        claimed_until: row.try_get("", "claimed_until")?,
    })
}

async fn load(db: &impl ConnectionTrait, zone_id: &str) -> Result<Option<Secondary>, ApiError> {
    let row = db
        .query_one_raw(statement(SELECT, [zone_id.into()]))
        .await?;
    Ok(row.map(|r| secondary_of_row(&r)).transpose()?)
}

/// The zone's secondary settings as the API shows them.
fn shown(s: &Secondary) -> ZoneSecondary {
    ZoneSecondary {
        primaries: s.primaries.clone(),
        primary_key: s.key_id.clone(),
        primary_serial: s.primary_serial,
        refresh: s.timers.refresh,
        retry: s.timers.retry,
        expire: s.timers.expire,
        last_check: s.last_check_at,
        last_success: s.last_success_at,
        next_check: Some(s.next_check_at),
        expires_at: s.expires_at,
        expired: s.expired,
        last_error: (!s.last_error.is_empty()).then(|| s.last_error.clone()),
    }
}

/// A secondary zone's settings, checked: the primaries as stored and the
/// key.
pub struct Checked {
    pub primaries: Vec<String>,
    pub key: Option<tsig_keys::TransferKey>,
}

/// Checks `primaries` and the key `key` of a secondary zone of `account`.
pub async fn check_settings(
    db: &impl ConnectionTrait,
    state: &AppState,
    account: &str,
    primaries: &[String],
    key: Option<&str>,
) -> Result<Checked, ApiError> {
    if primaries.is_empty() {
        return Err(ApiError::bad_request(
            "primaries is required: the servers to transfer the zone from",
        ));
    }
    let primaries = addresses::servers(
        primaries,
        "primaries",
        addresses::MAX_PRIMARIES,
        state.transfers.config.client.allow_private,
    )
    .map_err(ApiError::bad_request)?;
    let key = match key.map(str::trim).filter(|k| !k.is_empty()) {
        None => None,
        Some(id) => Some(tsig_keys::setting_key(db, account, id, "primaryKey").await?),
    };
    Ok(Checked { primaries, key })
}

/// Makes `zone` (just created) a secondary zone of `checked`, due at once
/// and expired (served SERVFAIL) until its first transfer.
pub async fn insert(
    db: &impl ConnectionTrait,
    zone: &zone::Model,
    checked: &Checked,
) -> Result<(), ApiError> {
    let t = Timers::INITIAL;
    db.execute_raw(statement(
        "INSERT INTO zone_secondaries (zone_id, primaries, tsig_key_id, refresh, retry, expire,
             next_check_at, expired)
         VALUES ($1, string_to_array($2, ','), $3::uuid, $4, $5, $6, $7, true)",
        [
            zone.id.clone().into(),
            checked.primaries.join(",").into(),
            checked.key.as_ref().map(|k| k.id.clone()).into(),
            (t.refresh as i32).into(),
            (t.retry as i32).into(),
            (t.expire as i32).into(),
            now_micros().into(),
        ],
    ))
    .await?;
    Ok(())
}

/// The secondary zone called `name`, or 409 for a primary zone.
async fn secondary_zone(
    db: &impl ConnectionTrait,
    account: &str,
    name: &str,
) -> Result<(zone::Model, Secondary), ApiError> {
    let zone = zones::zone_by_name(db, account, name).await?;
    let not = || {
        ApiError::new(
            StatusCode::CONFLICT,
            format!("Zone {} is not a secondary zone", zone.name),
        )
    };
    if !zone.is_secondary() {
        return Err(not());
    }
    let s = load(db, &zone.id).await?.ok_or_else(not)?;
    Ok((zone, s))
}

/// `GET /accounts/{account}/zones/{zone}/secondary`.
pub async fn get(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
) -> Result<Json<ZoneSecondary>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let (_, s) = secondary_zone(&state.db, &account, &name).await?;
    Ok(Json(shown(&s)))
}

/// `PUT /accounts/{account}/zones/{zone}/secondary`: new primaries and key,
/// asked at once. Other primaries may have other serials: the next check
/// transfers the whole zone (AXFR).
pub async fn put(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
    origin: Origin,
    JsonBody(body): JsonBody<SecondarySettings>,
) -> Result<Json<ZoneSecondary>, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let owner = account.clone();
    let st = state.clone();
    let shown = changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            let (zone, before) = secondary_zone(tx, &owner, &name).await?;
            let checked = check_settings(
                tx,
                &st,
                &owner,
                &body.primaries,
                body.primary_key.as_deref(),
            )
            .await?;
            let key_id = checked.key.as_ref().map(|k| k.id.clone());
            let same_primaries = before.primaries == checked.primaries;
            tx.execute_raw(statement(
                "UPDATE zone_secondaries SET primaries = string_to_array($2, ','),
                     tsig_key_id = $3::uuid, next_check_at = $4, notified_at = $4,
                     primary_serial = CASE WHEN $5 THEN primary_serial END
                 WHERE zone_id = $1",
                [
                    zone.id.clone().into(),
                    checked.primaries.join(",").into(),
                    key_id.clone().into(),
                    now_micros().into(),
                    same_primaries.into(),
                ],
            ))
            .await?;
            audit::record(
                tx,
                &audit::Entry {
                    account: &owner,
                    zone: Some(&zone.name),
                    origin: &origin,
                    action: action::ZONE_SECONDARY,
                    changes: serde_json::json!({
                        "before": { "primaries": before.primaries, "primaryKey": before.key_id },
                        "after": { "primaries": checked.primaries, "primaryKey": key_id },
                    }),
                },
            )
            .await?;
            let after = load(tx, &zone.id).await?.ok_or_else(ApiError::internal)?;
            // The nodes take NOTIFY from the new primaries.
            let logged = transfers::settings_update(tx, &zone).await?;
            Ok((shown(&after), Some(logged)))
        })
    })
    .await?;
    state.transfers.wake();
    Ok(Json(shown))
}

/// `DELETE /accounts/{account}/zones/{zone}/secondary`: makes the zone a
/// primary one. Its records stay as the last transfer left them and can be
/// changed from then on; the nodes serve it again if it had expired.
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
            let (zone, before) = secondary_zone(tx, &owner, &name).await?;
            for sql in [
                "DELETE FROM zone_secondaries WHERE zone_id = $1",
                "UPDATE zones SET kind = 'primary' WHERE id = $1",
            ] {
                tx.execute_raw(statement(sql, [zone.id.clone().into()]))
                    .await?;
            }
            audit::record(
                tx,
                &audit::Entry {
                    account: &owner,
                    zone: Some(&zone.name),
                    origin: &origin,
                    action: action::ZONE_SECONDARY,
                    changes: serde_json::json!({
                        "before": { "primaries": before.primaries, "primaryKey": before.key_id },
                        "after": null,
                        "kind": zone::PRIMARY,
                    }),
                },
            )
            .await?;
            let logged = transfers::settings_update(tx, &zone).await?;
            Ok(((), Some(logged)))
        })
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /accounts/{account}/zones/{zone}/secondary/refresh`: the zone is
/// due now. Answers the settings at once; the check runs in the
/// background.
pub async fn refresh(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
) -> Result<Json<ZoneSecondary>, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let (zone, _) = secondary_zone(&state.db, &account, &name).await?;
    let now = now_micros();
    // Not more often than a NOTIFY: a zone checked moments ago is due
    // again only after the floor (else refresh in a loop would make the
    // control plane query the primaries at the API's request rate).
    let last = load(&state.db, &zone.id)
        .await?
        .ok_or_else(ApiError::internal)?
        .last_check_at;
    let due = notify_due(now, last, state.transfers.config.notify_floor());
    state
        .db
        .execute_raw(statement(
            "UPDATE zone_secondaries SET next_check_at = LEAST(next_check_at, $3),
                 notified_at = $2
             WHERE zone_id = $1",
            [zone.id.clone().into(), now.into(), due.into()],
        ))
        .await?;
    state.transfers.wake();
    let s = load(&state.db, &zone.id)
        .await?
        .ok_or_else(ApiError::internal)?;
    Ok(Json(shown(&s)))
}

/// A NOTIFY a node of `pool` took for `zone` from `source` (gRPC Notify):
/// makes the zone due if it is a secondary zone the pool serves and
/// `source` is one of its primaries. A `serial` (0: none) that is not
/// newer than the one the zone has is ignored: a burst of NOTIFYs for one
/// change makes one check. Whether the zone became due.
pub async fn notified(
    db: &DatabaseConnection,
    transfers: &Transfers,
    pool: &str,
    zone: &str,
    serial: u32,
    source: &str,
) -> Result<bool, ApiError> {
    let name = zone.strip_suffix('.').unwrap_or(zone).to_ascii_lowercase();
    let Ok(source) = addresses::server(source, "source", true) else {
        return Ok(false);
    };
    let source = source.ip().to_string();
    let row = db
        .query_one_raw(statement(
            "SELECT z.id, array_to_string(s.primaries, ',') AS primaries, s.primary_serial,
                 s.last_check_at
             FROM zones z JOIN zone_pools zp ON zp.zone_id = z.id
             JOIN zone_secondaries s ON s.zone_id = z.id
             WHERE zp.pool_id = $1 AND zp.state = 'active' AND z.name = $2
                 AND z.kind = 'secondary'",
            [pool.into(), name.into()],
        ))
        .await?;
    let Some(row) = row else { return Ok(false) };
    let primaries = transfers::split_list(row.try_get("", "primaries")?);
    if !addresses::ips_of(&primaries).contains(&source) {
        return Ok(false);
    }
    let ours = row
        .try_get::<Option<i64>>("", "primary_serial")?
        .map(|s| s as u32);
    if let Some(ours) = ours
        && serial != 0
        && !xfr::serial_newer(serial, ours)
    {
        return Ok(false);
    }
    let id: String = row.try_get("", "id")?;
    let now = now_micros();
    // NOTIFYs without a serial pass the filter above: a zone checked
    // moments ago is due again only after the floor.
    let last: Option<OffsetDateTime> = row.try_get("", "last_check_at")?;
    let due = notify_due(now, last, transfers.config.notify_floor());
    db.execute_raw(statement(
        "UPDATE zone_secondaries SET next_check_at = LEAST(next_check_at, $3), notified_at = $2
         WHERE zone_id = $1",
        [id.into(), now.into(), due.into()],
    ))
    .await?;
    transfers.wake();
    Ok(true)
}

/// When a zone a NOTIFY came for at `now` is due: at once, unless it was
/// checked less than `floor` ago, then `floor` after that check.
pub fn notify_due(
    now: OffsetDateTime,
    last_check: Option<OffsetDateTime>,
    floor: Duration,
) -> OffsetDateTime {
    let floor = time::Duration::try_from(floor).unwrap_or(time::Duration::ZERO);
    match last_check {
        Some(last) if last + floor > now => last + floor,
        _ => now,
    }
}

/// What a check needs besides the zone.
#[derive(Clone)]
pub struct Scheduler {
    pub db: DatabaseConnection,
    pub wakes: Wakes,
    pub transfers: Arc<Transfers>,
    pub limits: limits::Limits,
}

/// Checks due secondary zones until the process ends, [`CONCURRENCY`] at
/// once.
pub async fn run(s: Scheduler) {
    let permits = Arc::new(Semaphore::new(CONCURRENCY));
    loop {
        tokio::select! {
            () = tokio::time::sleep(s.transfers.config.tick) => {}
            () = s.transfers.wake.notified() => {}
        }
        let free = permits.available_permits();
        if free == 0 {
            continue;
        }
        let due = match claim(&s.db, &s.transfers.running(), free).await {
            Ok(due) => due,
            Err(e) => {
                tracing::error!("failed to look for due secondary zones: {e}");
                continue;
            }
        };
        for (zone_id, lease) in due {
            let Ok(permit) = permits.clone().acquire_owned().await else {
                return;
            };
            {
                let mut running = s
                    .transfers
                    .running
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                running.insert(zone_id.clone());
            }
            let s = s.clone();
            tokio::spawn(async move {
                if let Err(e) = check(&s, &zone_id, lease).await {
                    tracing::error!(zone = %zone_id, "secondary zone check failed: {e}");
                }
                let mut running = s
                    .transfers
                    .running
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                running.remove(&zone_id);
                drop(permit);
            });
        }
    }
}

/// Claims up to `n` due zones that this process is not checking already
/// and no other process has claimed: sets their `claimed_until`
/// [`LEASE`] ahead, which is also the claim's token ([`settle`] writes
/// only while it holds). The claim is a column of its own, so a NOTIFY
/// that makes a zone due during its check does not end the claim.
async fn claim(
    db: &DatabaseConnection,
    running: &[String],
    n: usize,
) -> Result<Vec<(String, OffsetDateTime)>, sea_orm::DbErr> {
    let now = now_micros();
    let lease = now + time::Duration::try_from(LEASE).unwrap_or(time::Duration::MINUTE);
    let rows = db
        .query_all_raw(statement(
            "UPDATE zone_secondaries SET claimed_until = $2 WHERE zone_id IN (
                 SELECT s.zone_id FROM zone_secondaries s JOIN zones z ON z.id = s.zone_id
                 WHERE s.next_check_at <= $1 AND z.kind = 'secondary'
                     AND (s.claimed_until IS NULL OR s.claimed_until < $1)
                     AND NOT (s.zone_id = ANY(string_to_array($3, ',')))
                 ORDER BY s.next_check_at LIMIT $4
                 FOR UPDATE OF s SKIP LOCKED)
             RETURNING zone_id, claimed_until",
            [
                now.into(),
                lease.into(),
                running.join(",").into(),
                (n as i64).into(),
            ],
        ))
        .await?;
    rows.iter()
        .map(|r| Ok((r.try_get("", "zone_id")?, r.try_get("", "claimed_until")?)))
        .collect()
}

/// What asking the primaries found.
enum Found {
    /// The zone is current: the primary's serial is not newer.
    Current { soa: Soa },
    /// The primary's whole zone.
    Full {
        soa: Soa,
        records: Vec<xfr::Record>,
        skipped: usize,
        method: &'static str,
    },
    /// The primary's changes since `from`.
    Changes {
        from: u32,
        soa: Soa,
        steps: Vec<Step>,
        skipped: usize,
    },
    /// No primary answered with the zone.
    Failed(String),
}

/// Checks one claimed zone: asks the primaries, applies what they have and
/// schedules the next check.
async fn check(s: &Scheduler, zone_id: &str, lease: OffsetDateTime) -> Result<(), ApiError> {
    let started = now_micros();
    let Some(zone) = zone::Entity::find_by_id(zone_id).one(&s.db).await? else {
        return Ok(());
    };
    let Some(sec) = load(&s.db, zone_id).await? else {
        return Ok(());
    };
    if !zone.is_secondary() {
        return Ok(());
    }
    let mut budget = None;
    let found = ask(s, &zone, &sec, &mut budget).await;
    let account = zone.account_id.clone();
    let timers = sec.timers;
    let run = Run {
        zone_id: zone_id.to_string(),
        account: account.clone(),
        started,
        lease,
        primaries: sec.primaries,
    };
    let scheduler = s.clone();
    let settled = changelog::change(&s.db, &s.wakes, &account, move |tx| {
        Box::pin(async move {
            let logged = settle(tx, &scheduler, &run, found).await?;
            Ok(((), logged))
        })
    })
    .await;
    drop(budget);
    if settled.is_err() {
        // Not settled: its claim ends, so that the zone is not stuck until
        // the lease runs out. Checked again after the retry time, as after
        // any failure: what could not be stored would be transferred over
        // and over.
        let now = now_micros();
        s.db.execute_raw(statement(
            "UPDATE zone_secondaries SET claimed_until = NULL,
                 next_check_at = CASE WHEN notified_at >= $3 THEN LEAST($5, $4) ELSE $4 END
             WHERE zone_id = $1 AND claimed_until = $2",
            [
                zone_id.into(),
                lease.into(),
                started.into(),
                (now + secs(timers.retry)).into(),
                // A NOTIFY (or refresh) during the check: again soon.
                notify_due(now, Some(now), s.transfers.config.notify_floor()).into(),
            ],
        ))
        .await?;
    }
    settled
}

/// One check of a zone, as it began.
struct Run {
    zone_id: String,
    /// The account whose lock it settles under: the zone's when it began.
    account: String,
    started: OffsetDateTime,
    /// Its claim ([`claim`]).
    lease: OffsetDateTime,
    /// The primaries it asked.
    primaries: Vec<String>,
}

/// What [`settle`] does with a check's result, given the zone's row now.
#[derive(Debug, PartialEq, Eq)]
pub enum Settle {
    /// Write it.
    Apply,
    /// The settings changed meanwhile (other primaries), or the zone moved
    /// to another account, whose lock the check does not hold: drop it,
    /// check again now.
    Again,
    /// The claim was lost (it outlived its lease and another check took
    /// the zone): drop it, touch nothing.
    Drop,
}

/// [`Settle`] for a check that began at `started` holding `lease`, asking
/// `asked`, when the row holds `claimed_until`, `last_check_at` and
/// `primaries`; `moved` when the zone belongs to another account than the
/// one whose lock the check took.
pub fn settle_how(
    started: OffsetDateTime,
    lease: OffsetDateTime,
    asked: &[String],
    claimed_until: Option<OffsetDateTime>,
    last_check_at: Option<OffsetDateTime>,
    primaries: &[String],
    moved: bool,
) -> Settle {
    if claimed_until != Some(lease) || last_check_at.is_some_and(|at| at > started) {
        Settle::Drop
    } else if moved || asked != primaries {
        Settle::Again
    } else {
        Settle::Apply
    }
}

/// Asks the primaries in order; the first that answers decides. A
/// transfer's share of the byte budget goes to `held`.
async fn ask(
    s: &Scheduler,
    zone: &zone::Model,
    sec: &Secondary,
    held: &mut Option<OwnedSemaphorePermit>,
) -> Found {
    let config = &s.transfers.config;
    let key = match &sec.key_id {
        None => None,
        Some(id) => match tsig_keys::transfer_key(&s.db, &zone.account_id, id).await {
            Ok(Some(k)) if k.valid_at(now_micros()) => match k.tsig() {
                Ok(k) => Some(k),
                Err(e) => return Found::Failed(format!("TSIG key: {e}")),
            },
            Ok(Some(_)) => return Found::Failed("the TSIG key has expired".into()),
            Ok(None) => return Found::Failed("the TSIG key is gone".into()),
            Err(e) => return Found::Failed(format!("TSIG key: {e}")),
        },
    };
    let Some(name) = Name::from_text(&zone.name) else {
        return Found::Failed(format!("zone name {} does not parse", zone.name));
    };
    let max_records = match s.limits.records_per_zone {
        0 => 1_000_000,
        n => usize::try_from(n)
            .unwrap_or(usize::MAX)
            .saturating_add(1_000),
    };
    let limits = Limits {
        // Twice the quota: an IXFR carries removals and additions.
        max_records: max_records.saturating_mul(2),
        max_bytes: transfer_bytes(s.limits.records_per_zone),
    };
    let mib = limits.max_bytes.div_ceil(1 << 20).min(TRANSFER_BUDGET_MIB) as u32;
    let mut errors = Vec::new();
    for primary in &sec.primaries {
        let addr = match addresses::server(primary, "primary", true) {
            Ok(a) => a,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        let soa = match config.client.soa(addr, &name, key.as_ref()).await {
            Ok(soa) => soa,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        if let Some(ours) = sec.primary_serial
            && !xfr::serial_newer(soa.serial, ours)
        {
            return Found::Current { soa };
        }
        // Its share of the process's budget, held (by the caller) until the
        // transfer is applied. Taken once per check and kept for the next
        // primary: asking for a second share while holding the first could
        // leave every check waiting for shares the others hold.
        if held.is_none() {
            let Ok(budget) = s.transfers.budget.clone().acquire_many_owned(mib).await else {
                return Found::Failed("shutting down".into());
            };
            *held = Some(budget);
        }
        let client = &config.client;
        let timeout = config.transfer_timeout;
        let mut transfer = client
            .transfer(
                addr,
                &name,
                key.as_ref(),
                sec.primary_serial,
                limits,
                timeout,
            )
            .await;
        if let Ok((Transfer::UpToDate { serial }, _)) = &transfer {
            // Its SOA said newer, its IXFR says not: take the zone whole.
            tracing::info!(zone = %zone.name, primary = %addr, soa = soa.serial, ixfr = serial,
                "IXFR answered up to date after a newer SOA, trying AXFR");
            transfer = client
                .transfer(addr, &name, key.as_ref(), None, limits, timeout)
                .await;
        }
        match transfer {
            Err(e) => errors.push(e),
            Ok((Transfer::UpToDate { serial }, _)) => errors.push(format!(
                "{addr}: the zone's SOA has serial {} but its transfer {serial}",
                soa.serial
            )),
            Ok((
                Transfer::Full {
                    soa,
                    records,
                    skipped,
                },
                method,
            )) => {
                return Found::Full {
                    soa,
                    records,
                    skipped: skipped.len(),
                    method: method.as_str(),
                };
            }
            Ok((
                Transfer::Incremental {
                    from,
                    to,
                    steps,
                    skipped,
                },
                _,
            )) => {
                return Found::Changes {
                    from,
                    soa: to,
                    steps,
                    skipped: skipped.len(),
                };
            }
        }
    }
    Found::Failed(errors.join("; "))
}

/// The xfr records as the zone stores them; names outside it are dropped.
fn stored(zone: &str, records: &[xfr::Record]) -> Vec<ZoneRecord> {
    records
        .iter()
        .filter_map(|r| {
            let owner = miggidns_dns::record::owner(zone, &r.name).ok()?;
            Some(ZoneRecord {
                line: 0,
                name: if owner.is_empty() { "@".into() } else { owner },
                ttl: r.ttl,
                rtype: r.rtype,
                data: r.data.clone(),
            })
        })
        .collect()
}

/// Writes what a check found, in the account's change: the records, the
/// schedule, the expiry; returns the update for the nodes. A check whose
/// claim was lost, or that asked primaries the zone no longer has, writes
/// nothing ([`settle_how`]).
async fn settle(
    tx: &impl ConnectionTrait,
    s: &Scheduler,
    run: &Run,
    found: Found,
) -> Result<Option<changelog::Logged>, ApiError> {
    let (zone_id, started) = (run.zone_id.as_str(), run.started);
    let Some(zone) = zone::Entity::find_by_id(zone_id).one(tx).await? else {
        return Ok(None);
    };
    let Some(sec) = load(tx, zone_id).await? else {
        return Ok(None);
    };
    if !zone.is_secondary() {
        return Ok(None);
    }
    match settle_how(
        started,
        run.lease,
        &run.primaries,
        sec.claimed_until,
        sec.last_check_at,
        &sec.primaries,
        zone.account_id != run.account,
    ) {
        Settle::Apply => {}
        Settle::Drop => {
            tracing::info!(zone = %zone.name, "secondary zone check dropped: its claim ran out");
            return Ok(None);
        }
        Settle::Again => {
            tx.execute_raw(statement(
                "UPDATE zone_secondaries SET claimed_until = NULL, next_check_at = $2
                 WHERE zone_id = $1",
                [zone_id.into(), now_micros().into()],
            ))
            .await?;
            s.transfers.wake();
            return Ok(None);
        }
    }
    let floors = s.transfers.config.floors;
    let origin = Origin::new(Source::SecondaryTransfer);
    let applied: Result<(Soa, Option<changelog::Logged>), String> = match found {
        Found::Failed(why) => Err(why),
        Found::Current { soa } => Ok((soa, None)),
        Found::Full {
            soa,
            records,
            skipped,
            method,
        } => {
            let records = stored(&zone.name, &records);
            let serial = serial_for(
                zone.serial as u32,
                soa.serial,
                zones::next_serial(zone.serial as u32),
            );
            match zonefile::apply_transfer(
                tx,
                &zone.account_id,
                &zone,
                records,
                s.limits.records_per_zone,
                &origin,
                serial,
            )
            .await?
            {
                Ok(done) => {
                    tracing::info!(zone = %zone.name, serial = soa.serial, method,
                        added = done.added, changed = done.changed, removed = done.removed,
                        skipped, "transferred a secondary zone");
                    Ok((soa, done.logged))
                }
                Err(why) => Err(format!("serial {}: {why}", soa.serial)),
            }
        }
        Found::Changes {
            from,
            soa,
            steps,
            skipped,
        } => {
            if sec.primary_serial != Some(from) {
                // Another check applied something meanwhile: ask again.
                Err("the zone changed during the transfer".into())
            } else {
                let existing = zonefile::zone_records(tx, &zone.id).await?;
                let (name, count) = (zone.name.clone(), steps.len());
                // CPU in proportion to the zone and the changes: not on
                // the async runtime.
                let records = tokio::task::spawn_blocking(move || {
                    zonefile::with_steps(&name, &existing, &steps)
                })
                .await
                .map_err(|e| {
                    tracing::error!(zone = %zone.name, "IXFR steps failed: {e}");
                    ApiError::internal()
                })?;
                let serial = serial_for(
                    zone.serial as u32,
                    soa.serial,
                    zones::next_serial(zone.serial as u32),
                );
                match zonefile::apply_transfer(
                    tx,
                    &zone.account_id,
                    &zone,
                    records,
                    s.limits.records_per_zone,
                    &origin,
                    serial,
                )
                .await?
                {
                    Ok(done) => {
                        tracing::info!(zone = %zone.name, from, serial = soa.serial,
                            method = "IXFR", steps = count, added = done.added,
                            changed = done.changed, removed = done.removed, skipped,
                            "transferred a secondary zone");
                        Ok((soa, done.logged))
                    }
                    Err(why) => Err(format!("serial {}: {why}", soa.serial)),
                }
            }
        }
    };
    let now = now_micros();
    let (next, timers, primary_serial, error, logged) = match applied {
        Ok((soa, logged)) => {
            let timers = Timers::clamped(Timers::of_soa(&soa), floors);
            (
                after_success(now, timers),
                timers,
                Some(soa.serial),
                String::new(),
                logged,
            )
        }
        Err(why) => {
            tracing::warn!(zone = %zone.name, "secondary zone check failed: {why}");
            (
                after_failure(now, sec.timers, sec.expires_at, sec.expired),
                sec.timers,
                sec.primary_serial,
                why,
                None,
            )
        }
    };
    let success = error.is_empty();
    tx.execute_raw(statement(
        "UPDATE zone_secondaries SET primary_serial = $2, refresh = $3, retry = $4, expire = $5,
             last_check_at = $6,
             last_success_at = CASE WHEN $7 THEN $8 ELSE last_success_at END,
             next_check_at = CASE WHEN notified_at >= $6 THEN LEAST($13, $9) ELSE $9 END,
             expires_at = $10, expired = $11, last_error = $12, claimed_until = NULL
         WHERE zone_id = $1",
        [
            zone.id.clone().into(),
            primary_serial.map(i64::from).into(),
            (timers.refresh as i32).into(),
            (timers.retry as i32).into(),
            (timers.expire as i32).into(),
            started.into(),
            success.into(),
            now.into(),
            next.next_check.into(),
            next.expires_at.into(),
            next.expired.into(),
            truncate(&error, 2_000).into(),
            // A NOTIFY (or refresh) during the check: again soon.
            notify_due(now, Some(now), s.transfers.config.notify_floor()).into(),
        ],
    ))
    .await?;
    if next.expired == sec.expired {
        return Ok(logged);
    }
    // Expired, or back: the nodes answer SERVFAIL, or the records again.
    if next.expired {
        tracing::warn!(zone = %zone.name, "secondary zone expired: no primary answered within its expire time");
    } else {
        tracing::info!(zone = %zone.name, "secondary zone served again");
    }
    let changes = if next.expired {
        serde_json::json!({ "expired": true, "reason": error })
    } else {
        serde_json::json!({ "expired": false, "serial": primary_serial })
    };
    audit::record(
        tx,
        &audit::Entry {
            account: &zone.account_id,
            zone: Some(&zone.name),
            origin: &origin,
            action: action::ZONE_EXPIRED,
            changes,
        },
    )
    .await?;
    // The serial may have moved with the records.
    let zone = zone::Entity::find_by_id(zone.id.as_str())
        .one(tx)
        .await?
        .unwrap_or(zone);
    Ok(Some(transfers::with_settings(tx, &zone, logged).await?))
}

/// `s` cut to at most `max` bytes, on a character boundary.
fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    const T0: OffsetDateTime = datetime!(2026-11-28 12:00 UTC);

    #[test]
    fn timers_are_bounded() {
        let soa = |refresh, retry, expire| Timers {
            refresh,
            retry,
            expire,
        };
        let floors = Timers::FLOORS;
        // Within bounds: as given.
        assert_eq!(
            Timers::clamped(soa(7_200, 900, 1_209_600), floors),
            soa(7_200, 900, 1_209_600)
        );
        // Too eager: the floors; expire at least an hour.
        assert_eq!(Timers::clamped(soa(1, 1, 1), floors), soa(60, 30, 3_600));
        // Too lazy: the caps.
        assert_eq!(
            Timers::clamped(soa(u32::MAX, u32::MAX, u32::MAX), floors),
            soa(86_400, 86_400, 28 * 86_400)
        );
        // Expire never before refresh.
        assert_eq!(
            Timers::clamped(soa(86_400, 60, 7_200), floors),
            soa(86_400, 60, 86_400)
        );
        // Test floors of 1 s let a primary's short timers through.
        assert_eq!(
            Timers::clamped(
                soa(2, 1, 3),
                Timers {
                    refresh: 1,
                    retry: 1,
                    expire: 1
                }
            ),
            soa(2, 1, 3)
        );
    }

    #[test]
    fn success_moves_the_expiry() {
        let t = Timers::INITIAL;
        let next = after_success(T0, t);
        assert_eq!(next.next_check, T0 + secs(3_600));
        assert_eq!(next.expires_at, Some(T0 + secs(1_209_600)));
        assert!(!next.expired);
    }

    #[test]
    fn failures_expire_the_zone_after_expire() {
        let t = Timers {
            refresh: 60,
            retry: 30,
            expire: 600,
        };
        let ok = after_success(T0, t);
        // A failure before the expiry: retry, still served.
        let later = T0 + secs(300);
        let failed = after_failure(later, t, ok.expires_at, ok.expired);
        assert_eq!(failed.next_check, later + secs(30));
        assert_eq!(failed.expires_at, ok.expires_at);
        assert!(!failed.expired);
        // At the expiry: expired.
        let at = T0 + secs(600);
        let expired = after_failure(at, t, failed.expires_at, failed.expired);
        assert!(expired.expired);
        // Stays expired through further failures...
        let again = after_failure(at + secs(30), t, expired.expires_at, expired.expired);
        assert!(again.expired);
        // ...until a success.
        let back = after_success(at + secs(60), t);
        assert!(!back.expired);
        assert_eq!(back.expires_at, Some(at + secs(660)));
    }

    #[test]
    fn a_zone_never_transferred_stays_expired() {
        let failed = after_failure(T0, Timers::INITIAL, None, true);
        assert!(failed.expired);
        assert_eq!(failed.expires_at, None);
        assert_eq!(failed.next_check, T0 + secs(60));
    }

    #[test]
    fn serials_follow_the_primary_forward_only() {
        // The primary's when newer.
        assert_eq!(serial_for(2026112800, 2026112805, 2026112801), 2026112805);
        // Ours raised when the primary's is older or the same.
        assert_eq!(serial_for(2026112800, 5, 2026112801), 2026112801);
        assert_eq!(serial_for(2026112800, 2026112800, 2026112801), 2026112801);
        // RFC 1982: a wrap counts as newer.
        assert_eq!(serial_for(u32::MAX - 1, 3, u32::MAX), 3);
    }

    #[test]
    fn results_are_written_only_by_their_claim() {
        let primaries = vec!["192.0.2.1".to_string()];
        let lease = T0 + secs(600);
        let how = |claimed, last, now_primaries: &[String]| {
            settle_how(T0, lease, &primaries, claimed, last, now_primaries, false)
        };
        assert_eq!(how(Some(lease), None, &primaries), Settle::Apply);
        assert_eq!(
            how(Some(lease), Some(T0 - secs(60)), &primaries),
            Settle::Apply
        );
        // Other primaries since the check began: again, now.
        let other = vec!["192.0.2.2".to_string()];
        assert_eq!(how(Some(lease), None, &other), Settle::Again);
        // The claim ran out and another check took it, or settled after it.
        assert_eq!(how(Some(lease + secs(1)), None, &primaries), Settle::Drop);
        assert_eq!(how(None, None, &primaries), Settle::Drop);
        assert_eq!(
            how(Some(lease), Some(T0 + secs(1)), &primaries),
            Settle::Drop
        );
    }

    #[test]
    fn results_of_a_moved_zone_are_checked_again() {
        let primaries = vec!["192.0.2.1".to_string()];
        let lease = T0 + secs(600);
        let how =
            |claimed, moved| settle_how(T0, lease, &primaries, claimed, None, &primaries, moved);
        // Moved to another account since the check began: its lock is
        // not the one held, so again, now (under the new owner's).
        assert_eq!(how(Some(lease), true), Settle::Again);
        assert_eq!(how(Some(lease), false), Settle::Apply);
        // A lost claim still touches nothing.
        assert_eq!(how(None, true), Settle::Drop);
    }

    #[test]
    fn notifies_wait_for_the_floor() {
        let floor = Duration::from_secs(10);
        assert_eq!(notify_due(T0, None, floor), T0);
        assert_eq!(notify_due(T0, Some(T0 - secs(60)), floor), T0);
        assert_eq!(notify_due(T0, Some(T0 - secs(3)), floor), T0 + secs(7));
        let tests = TransferConfig {
            floors: Timers {
                refresh: 1,
                retry: 1,
                expire: 1,
            },
            ..TransferConfig::default()
        };
        assert_eq!(tests.notify_floor(), Duration::from_secs(1));
        assert_eq!(TransferConfig::default().notify_floor(), floor);
    }

    #[test]
    fn transfer_sizes_follow_the_quota() {
        const MIB: usize = 1 << 20;
        assert_eq!(transfer_bytes(10_000), 10_000 * 2048);
        assert_eq!(transfer_bytes(10), 4 * MIB);
        assert_eq!(transfer_bytes(1_000_000), 64 * MIB);
        assert_eq!(transfer_bytes(0), 64 * MIB);
    }

    #[test]
    fn errors_are_cut_on_a_char_boundary() {
        assert_eq!(truncate("abc", 5), "abc");
        assert_eq!(truncate("aéb", 2), "a");
    }
}
