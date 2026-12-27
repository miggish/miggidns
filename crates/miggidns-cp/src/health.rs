//! Health checks and failover: `/accounts/{account}/health-checks`, the
//! nodes' views of them (ReportHealth), and the state the control plane
//! decides from those views.
//!
//! A check (HTTP(S) or TCP) belongs to an account. Every node of every pool
//! that serves one of the account's zones runs every check of the account
//! (no bookkeeping of which pool has records using which check). The checks go
//! to the nodes through the change log (`SyncUpdate.health_checks`): added,
//! changed and removed with the check, all of an account's with each zone that
//! comes to a pool (a create or a publish), and removed from a pool when the
//! account's last zone leaves it. A snapshot carries every check of the
//! accounts whose zones the pool serves.
//!
//! Nodes report their view of each check (after `threshold` equal results)
//! with ReportHealth; the control plane keeps each node's last view and
//! decides the check's state by majority ([`decide`]): views reported in the
//! last three intervals (at least 90 seconds) count, healthy wins a tie
//! (fail open), and with no such view the last decision stays. A change of
//! the decision goes to the logs of the account's pools
//! (`SyncUpdate.health_states`), so that every node answers alike and a node
//! that resumes gets it, with an audit entry (source `health`). Decisions are
//! made under the account's lock and only when something changes, so two
//! control plane processes never write one twice; a sweep every
//! [`SWEEP`] lets views of nodes that went quiet age out.
//!
//! Records use a check with `healthCheck` and weigh in with `weight` (A and
//! AAAA only); the nodes leave unhealthy records out of answers (all of an
//! RRset when every one is unhealthy: fail open) and pick one record by
//! weight when the RRset has weights. A check that records use cannot be
//! deleted (409).

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
    time::Duration,
};

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use miggidns_api::types::{
    HealthCheck as CheckJson, HealthCheckKind, HealthCheckState, HealthView,
    TokenScope::{Read, Write},
};
use miggidns_dns::wire::rtype;
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DbBackend, DbErr, QueryResult, Statement,
    TransactionTrait, Value,
};
use serde::Deserialize;
use time::OffsetDateTime;

use crate::{
    accounts,
    api::{ApiError, AppState, JsonBody},
    audit::{self, Origin, Source, action},
    auth::{Principal, now_micros},
    changelog::{self, Logged, Wakes, statement},
    db::entity::record as record_row,
    ids, limits, pb,
    usage::{self, Cause},
};

/// What the control plane takes from health checks beyond the quota.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// The shortest interval a check may have, in seconds (30; the hidden
    /// `--health-min-interval` lowers it for tests).
    pub min_interval: u32,
    /// Takes targets that are not public addresses (hidden
    /// `--allow-private-health-targets`, for tests).
    pub allow_private: bool,
}

impl Settings {
    pub const DEFAULT_MIN_INTERVAL: u32 = 30;
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            min_interval: Settings::DEFAULT_MIN_INTERVAL,
            allow_private: false,
        }
    }
}

/// The longest interval, in seconds.
pub const MAX_INTERVAL: u32 = 3600;
/// The longest timeout, in seconds.
pub const MAX_TIMEOUT: u32 = 30;
/// The most equal results in a row a check may want.
pub const MAX_THRESHOLD: u32 = 10;
/// The largest weight of a record.
pub const MAX_WEIGHT: u32 = 1000;
/// The longest body text a check may expect, in bytes.
const MAX_EXPECT_BODY: usize = 256;
/// The longest name, in characters, and target, in bytes.
const MAX_NAME: usize = 100;
const MAX_TARGET: usize = 1024;
/// What a check made without them gets.
const DEFAULT_INTERVAL: u32 = 60;
const DEFAULT_TIMEOUT: u32 = 10;
const DEFAULT_THRESHOLD: u32 = 3;
/// The most results one ReportHealth may carry.
pub const MAX_REPORT: usize = 1000;
/// The longest error kept of a result, in bytes.
const MAX_ERROR: usize = 256;
/// Views count for three intervals, and at least this long: nodes send
/// every view again each minute.
const MIN_FRESH: time::Duration = time::Duration::seconds(90);
/// How often every check is decided again, so that views age out.
pub const SWEEP: Duration = Duration::from_secs(30);
/// How many checks one sweep reads at once.
const SWEEP_BATCH: usize = 500;

/// A health check as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub id: String,
    pub account_id: String,
    pub name: String,
    pub spec: Spec,
    pub created_at: OffsetDateTime,
    pub updated_at: Option<OffsetDateTime>,
    /// Taken off the nodes for the account's health check limit
    /// ([`reconcile`]).
    pub stopped: bool,
}

/// What a check does: everything the nodes get.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spec {
    /// "http", "https" or "tcp".
    pub kind: String,
    pub target: String,
    pub expect_status: u32,
    pub expect_body: String,
    pub interval: u32,
    pub timeout: u32,
    pub threshold: u32,
}

impl Spec {
    /// Whether `other` checks something else: its results say nothing
    /// about this one's.
    fn other_target(&self, other: &Spec) -> bool {
        self.kind != other.kind
            || self.target != other.target
            || self.expect_status != other.expect_status
            || self.expect_body != other.expect_body
    }
}

impl Check {
    /// The check as nodes get it.
    pub fn proto(&self, t: pb::UpdateType) -> pb::HealthCheck {
        pb::HealthCheck {
            update_type: t as i32,
            id: self.id.clone(),
            kind: self.spec.kind.clone(),
            target: self.spec.target.clone(),
            expect_status: self.spec.expect_status,
            expect_body: self.spec.expect_body.clone(),
            interval: self.spec.interval,
            timeout: self.spec.timeout,
            threshold: self.spec.threshold,
        }
    }

    /// The check as audit entries show it.
    fn audited(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "name": self.name,
            "kind": self.spec.kind,
            "target": self.spec.target,
            "expectStatus": self.spec.expect_status,
            "expectBody": self.spec.expect_body,
            "interval": self.spec.interval,
            "timeout": self.spec.timeout,
            "threshold": self.spec.threshold,
        })
    }
}

const SELECT: &str = "SELECT hc.id, hc.account_id, hc.name, hc.kind, hc.target, hc.expect_status,
    hc.expect_body, hc.interval_s, hc.timeout_s, hc.threshold, hc.created_at, hc.updated_at, hc.stopped
    FROM health_checks hc";

fn check_of_row(row: &QueryResult) -> Result<Check, DbErr> {
    let n = |col: &str| -> Result<u32, DbErr> {
        Ok(row.try_get::<i32>("", col)?.clamp(0, i32::MAX) as u32)
    };
    Ok(Check {
        id: row.try_get("", "id")?,
        account_id: row.try_get("", "account_id")?,
        name: row.try_get("", "name")?,
        spec: Spec {
            kind: row.try_get("", "kind")?,
            target: row.try_get("", "target")?,
            expect_status: n("expect_status")?,
            expect_body: row.try_get("", "expect_body")?,
            interval: n("interval_s")?,
            timeout: n("timeout_s")?,
            threshold: n("threshold")?,
        },
        created_at: row.try_get("", "created_at")?,
        updated_at: row.try_get("", "updated_at")?,
        stopped: row.try_get("", "stopped")?,
    })
}

/// The account's check `id`, if it has one.
async fn find(db: &impl ConnectionTrait, account: &str, id: &str) -> Result<Option<Check>, DbErr> {
    db.query_one_raw(statement(
        &format!("{SELECT} WHERE hc.account_id = $1 AND hc.id = $2"),
        [account.into(), id.into()],
    ))
    .await?
    .map(|r| check_of_row(&r))
    .transpose()
}

fn not_found() -> ApiError {
    ApiError::not_found("Health check not found")
}

// ---------------------------------------------------------------------------
// Validation

/// Fills in the defaults of a new check's spec (0: the default) and checks
/// it.
fn with_defaults(mut spec: Spec, s: Settings) -> Result<Spec, String> {
    if spec.interval == 0 {
        spec.interval = DEFAULT_INTERVAL.max(s.min_interval);
    }
    if spec.timeout == 0 {
        spec.timeout = DEFAULT_TIMEOUT.min(spec.interval);
    }
    if spec.threshold == 0 {
        spec.threshold = DEFAULT_THRESHOLD;
    }
    validate(spec, s)
}

/// Checks a spec; answers it with the target in its stored form (the
/// scheme in lower case).
fn validate(mut spec: Spec, s: Settings) -> Result<Spec, String> {
    let tcp = match spec.kind.as_str() {
        "http" | "https" => false,
        "tcp" => true,
        _ => return Err("kind must be http, https or tcp".into()),
    };
    spec.target = target(&spec.kind, spec.target.trim(), s.allow_private)?;
    if tcp && (spec.expect_status != 0 || !spec.expect_body.is_empty()) {
        return Err("expectStatus and expectBody are for http and https checks".into());
    }
    if spec.expect_status != 0 && !(100..=599).contains(&spec.expect_status) {
        return Err("expectStatus must be 0 (any 2xx or 3xx) or 100 to 599".into());
    }
    if spec.expect_body.len() > MAX_EXPECT_BODY {
        return Err(format!(
            "expectBody must be at most {MAX_EXPECT_BODY} bytes"
        ));
    }
    if spec.expect_body.chars().any(char::is_control) {
        return Err("expectBody must not contain control characters".into());
    }
    if !(s.min_interval..=MAX_INTERVAL).contains(&spec.interval) {
        return Err(format!(
            "interval must be {} to {MAX_INTERVAL} seconds",
            s.min_interval
        ));
    }
    let max_timeout = spec.interval.min(MAX_TIMEOUT);
    if !(1..=max_timeout).contains(&spec.timeout) {
        return Err(format!(
            "timeout must be 1 to {max_timeout} seconds (at most the interval and {MAX_TIMEOUT})"
        ));
    }
    if !(1..=MAX_THRESHOLD).contains(&spec.threshold) {
        return Err(format!("threshold must be 1 to {MAX_THRESHOLD}"));
    }
    Ok(spec)
}

/// A check's name: 1 to 100 characters, trimmed.
fn check_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME {
        return Err(format!("name must be 1 to {MAX_NAME} characters"));
    }
    if name.chars().any(char::is_control) {
        return Err("name must not contain control characters".into());
    }
    Ok(name.to_string())
}

/// The target of a check of `kind` as stored: an http(s) URL with a host
/// (name or IP address) and optional port and path, or `host:port` for tcp.
/// An IP address must be public unless `allow_private`; names are resolved
/// by the nodes, which hold them to the same rule.
fn target(kind: &str, target: &str, allow_private: bool) -> Result<String, String> {
    if target.is_empty() {
        return Err("target is required".into());
    }
    if target.len() > MAX_TARGET {
        return Err(format!("target must be at most {MAX_TARGET} bytes"));
    }
    if !target.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(
            "target must be printable ASCII without spaces (percent-encode the rest)".into(),
        );
    }
    if kind == "tcp" {
        host_port(target, true, allow_private).map_err(|e| format!("target {target:?}: {e}"))?;
        return Ok(target.to_string());
    }
    let scheme = format!("{kind}://");
    let rest = target
        .get(..scheme.len())
        .filter(|s| s.eq_ignore_ascii_case(&scheme))
        .map(|_| &target[scheme.len()..])
        .ok_or_else(|| format!("target {target:?}: want a URL {scheme}host[:port][/path]"))?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    if authority.contains('@') {
        return Err(format!("target {target:?}: no user or password in the URL"));
    }
    host_port(authority, false, allow_private).map_err(|e| format!("target {target:?}: {e}"))?;
    Ok(format!("{scheme}{authority}{path}"))
}

/// Checks `host[:port]` (`[v6]` in brackets); the port is required when
/// `need_port`.
fn host_port(text: &str, need_port: bool, allow_private: bool) -> Result<(), String> {
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (v6, after) = rest
            .split_once(']')
            .ok_or("an IPv6 address needs its closing bracket")?;
        let ip: std::net::Ipv6Addr = v6.parse().map_err(|_| "not an IPv6 address")?;
        public(IpAddr::V6(ip), allow_private)?;
        match after {
            "" => (None, None),
            p => (
                None,
                Some(p.strip_prefix(':').ok_or("want [address]:port")?),
            ),
        }
    } else {
        match text.split_once(':') {
            Some((h, p)) if !p.contains(':') => (Some(h), Some(p)),
            Some(_) => return Err("an IPv6 address goes in brackets: [2001:db8::1]:80".into()),
            None => (Some(text), None),
        }
    };
    if let Some(host) = host {
        match host.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => public(IpAddr::V4(ip), allow_private)?,
            Err(_) => host_name(host)?,
        }
    }
    match port {
        Some(p) => {
            p.parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or("the port must be 1 to 65535")?;
        }
        None if need_port => return Err("want host:port".into()),
        None => {}
    }
    Ok(())
}

fn public(ip: IpAddr, allow_private: bool) -> Result<(), String> {
    if !allow_private && !crate::addresses::is_global(ip) {
        return Err(format!(
            "{ip} is not a public address (loopback, private, link-local, documentation and \
             other special ranges are refused)"
        ));
    }
    Ok(())
}

/// A host name: labels of letters, digits, `-` and `_`, not all digits.
fn host_name(host: &str) -> Result<(), String> {
    let name = host.strip_suffix('.').unwrap_or(host);
    let bad = || format!("{host:?} is not a host name or IP address");
    if name.is_empty() || name.len() > 253 {
        return Err(bad());
    }
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(bad());
        }
    }
    if name
        .split('.')
        .all(|l| l.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(bad());
    }
    Ok(())
}

/// Refuses a weight or check on a record that cannot have one (400): only
/// A and AAAA records do, with a weight of at most [`MAX_WEIGHT`] and a
/// check of the zone's account.
pub async fn check_member(
    db: &impl ConnectionTrait,
    account: &str,
    r: &record_row::Model,
) -> Result<(), ApiError> {
    if r.weight == 0 && r.health_check_id.is_none() {
        return Ok(());
    }
    let t = r.rtype as u16;
    if t != rtype::A && t != rtype::AAAA {
        return Err(ApiError::bad_request(
            "weight and healthCheck are for A and AAAA records only",
        ));
    }
    if !(0..=MAX_WEIGHT as i32).contains(&r.weight) {
        return Err(ApiError::bad_request(format!(
            "weight must be 0 to {MAX_WEIGHT}"
        )));
    }
    if let Some(id) = &r.health_check_id
        && find(db, account, id).await?.is_none()
    {
        return Err(ApiError::bad_request(format!(
            "healthCheck {id:?}: no such health check in this account"
        )));
    }
    Ok(())
}

/// A weight as the API gives it, for the record row.
pub fn weight(w: u32) -> Result<i32, ApiError> {
    if w > MAX_WEIGHT {
        return Err(ApiError::bad_request(format!(
            "weight must be 0 to {MAX_WEIGHT}"
        )));
    }
    Ok(w as i32)
}

// ---------------------------------------------------------------------------
// Decisions

/// A node's view as decisions read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct View {
    pub healthy: bool,
    /// When the node last ran the check (its clock); `None`: never.
    pub checked_at: Option<OffsetDateTime>,
    /// When the control plane got the view (its clock).
    pub reported_at: OffsetDateTime,
}

/// How far ahead of its report a node's clock may put a check.
const CLOCK_SLACK: time::Duration = time::Duration::seconds(30);

impl View {
    /// How old the view is, as decisions judge it: by when the check ran,
    /// not when it was reported (a node whose checks stalled may keep
    /// sending its last view), and never later than the report, give or
    /// take [`CLOCK_SLACK`] of the node's clock. `None` without a check.
    /// The node chooses the check time, up to the last one there is, so
    /// adding to it must not overflow.
    fn seen_at(&self) -> Option<OffsetDateTime> {
        self.checked_at
            .map(|checked| checked.saturating_add(CLOCK_SLACK).min(self.reported_at))
    }
}

/// `t` without its fraction of a second.
fn whole_seconds(t: OffsetDateTime) -> OffsetDateTime {
    t.replace_nanosecond(0).expect("0 is a valid nanosecond")
}

/// Logs, at most once a minute, a view whose check time is ahead of its
/// report by more than [`CLOCK_SLACK`]: the node's clock is off. (One that
/// is behind cannot be told from a check that ran long ago.)
fn warn_skew(node: &str, checked_at: Option<OffsetDateTime>, reported_at: OffsetDateTime) {
    static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
    let Some(checked) = checked_at else { return };
    if checked <= reported_at + CLOCK_SLACK {
        return;
    }
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if last.is_some_and(|at| at.elapsed() < Duration::from_secs(60)) {
        return;
    }
    *last = Some(std::time::Instant::now());
    tracing::warn!(
        node,
        ahead_s = (checked - reported_at).whole_seconds(),
        "a node reports health checks run in the future: its clock is off"
    );
}

/// A check's decided state, with the views it was decided from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    pub healthy: bool,
    pub healthy_nodes: u32,
    pub unhealthy_nodes: u32,
}

/// How long a view of a check with `interval` counts.
pub fn fresh_for(interval: u32) -> time::Duration {
    time::Duration::seconds(i64::from(interval) * 3).max(MIN_FRESH)
}

/// The state of a check of `interval`, whose target last changed at
/// `retargeted`, by the views of its nodes at `now`.
///
/// Fresh views count: those whose check ran within [`fresh_for`]
/// ([`View::seen_at`]). Of them, those run before the target changed are
/// of the old target (`checked_at` is in whole seconds, so the change time
/// is too): they never count, and while they are as many as the views of
/// the new target or more, nothing is decided. So after a change a
/// majority of the nodes that report must have run the new target before
/// it decides; one node's first probe cannot decide for all.
///
/// The check is healthy when at least as many counting views see it
/// healthy as unhealthy (a tie is healthy: fail open). `None` when nothing
/// is decided: the last decision stays.
pub fn decide(
    views: &[View],
    interval: u32,
    retargeted: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> Option<Decision> {
    let (mut healthy, mut unhealthy, mut old) = (0u32, 0u32, 0u32);
    for v in views {
        match counts(v, interval, retargeted, now) {
            Counts::No => {}
            Counts::Old => old += 1,
            Counts::Sees(true) => healthy += 1,
            Counts::Sees(false) => unhealthy += 1,
        }
    }
    (healthy + unhealthy > old).then_some(Decision {
        healthy: healthy >= unhealthy,
        healthy_nodes: healthy,
        unhealthy_nodes: unhealthy,
    })
}

/// What a view adds to [`decide`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Counts {
    /// Nothing: stale, or no check run.
    No,
    /// Fresh, but of the target before it changed.
    Old,
    /// Fresh: the check seen healthy or not.
    Sees(bool),
}

fn counts(
    v: &View,
    interval: u32,
    retargeted: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> Counts {
    let (Some(checked), Some(seen)) = (v.checked_at, v.seen_at()) else {
        return Counts::No;
    };
    if seen < now - fresh_for(interval) {
        Counts::No
    } else if retargeted.is_some_and(|r| checked < whole_seconds(r)) {
        Counts::Old
    } else {
        Counts::Sees(v.healthy)
    }
}

/// A stored state: the decision, and when it was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stored {
    decision: Decision,
    changed_at: OffsetDateTime,
}

/// What to write for `decided` over `stored`: nothing (`None`), the new
/// counts only (`Some(false)`), or a new state (`Some(true)`), which goes
/// to the nodes. A first decision that is healthy is no change for the
/// nodes: undecided counts as healthy.
fn change(stored: Option<&Stored>, decided: Option<Decision>) -> Option<bool> {
    let d = decided?;
    match stored {
        None => Some(!d.healthy),
        Some(s) if s.decision.healthy != d.healthy => Some(true),
        Some(s) if s.decision != d => Some(false),
        Some(_) => None,
    }
}

/// What a decision reads of a check.
struct Decidable {
    id: String,
    account: String,
    name: String,
    interval: u32,
    /// When the check's target last changed.
    retargeted: Option<OffsetDateTime>,
    stored: Option<Stored>,
    views: Vec<View>,
}

impl Decidable {
    fn decide(&self, now: OffsetDateTime) -> Option<Decision> {
        decide(&self.views, self.interval, self.retargeted, now)
    }
}

/// The checks `ids` (those that still exist), with their states and views.
async fn decidable(db: &impl ConnectionTrait, ids: &[String]) -> Result<Vec<Decidable>, DbErr> {
    let list = ids.join(",");
    let rows = db
        .query_all_raw(statement(
            "SELECT hc.id, hc.account_id, hc.name, hc.interval_s, hc.target_changed_at, s.healthy,
                 s.changed_at, s.healthy_nodes, s.unhealthy_nodes
             FROM health_checks hc LEFT JOIN health_states s ON s.check_id = hc.id
             WHERE NOT hc.stopped AND hc.id = ANY(string_to_array($1, ',')) ORDER BY hc.id",
            [list.clone().into()],
        ))
        .await?;
    let mut views: HashMap<String, Vec<View>> = HashMap::new();
    for v in db
        .query_all_raw(statement(
            "SELECT check_id, healthy, checked_at, reported_at FROM health_views
             WHERE check_id = ANY(string_to_array($1, ','))",
            [list.into()],
        ))
        .await?
    {
        views
            .entry(v.try_get("", "check_id")?)
            .or_default()
            .push(View {
                healthy: v.try_get("", "healthy")?,
                checked_at: v.try_get("", "checked_at")?,
                reported_at: v.try_get("", "reported_at")?,
            });
    }
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let id: String = r.try_get("", "id")?;
        let healthy: Option<bool> = r.try_get("", "healthy")?;
        let stored = match healthy {
            None => None,
            Some(healthy) => Some(Stored {
                decision: Decision {
                    healthy,
                    healthy_nodes: r.try_get::<i32>("", "healthy_nodes")?.max(0) as u32,
                    unhealthy_nodes: r.try_get::<i32>("", "unhealthy_nodes")?.max(0) as u32,
                },
                changed_at: r.try_get("", "changed_at")?,
            }),
        };
        out.push(Decidable {
            views: views.remove(&id).unwrap_or_default(),
            id,
            account: r.try_get("", "account_id")?,
            name: r.try_get("", "name")?,
            interval: r.try_get::<i32>("", "interval_s")?.max(1) as u32,
            retargeted: r.try_get("", "target_changed_at")?,
            stored,
        });
    }
    Ok(out)
}

/// Decides the checks `ids` again and writes what changed: each account's
/// under its lock, where the decision is made again from what is stored
/// then, so that two processes never write one change twice. Checks whose
/// decision stays are not written at all. An account that fails is logged
/// and left to the next sweep; the others are decided all the same.
pub async fn evaluate(
    db: &DatabaseConnection,
    wakes: &Wakes,
    ids: &[String],
) -> Result<(), ApiError> {
    if ids.is_empty() {
        return Ok(());
    }
    let now = OffsetDateTime::now_utc();
    let mut due: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for c in decidable(db, ids).await? {
        if change(c.stored.as_ref(), c.decide(now)).is_some() {
            due.entry(c.account).or_default().push(c.id);
        }
    }
    for (account, ids) in due {
        let owner = account.clone();
        let result = changelog::locked(
            db,
            wakes,
            &account,
            move |tx| Box::pin(async move { decide_locked(tx, &owner, &ids).await }),
            |_| {},
        )
        .await;
        match result {
            Ok(()) => {}
            // Deleted meanwhile: nothing to decide.
            Err(e) if e.status == StatusCode::NOT_FOUND => {}
            Err(e) => {
                tracing::error!(
                    account,
                    "health checks: failed to decide the account's: {e}"
                );
            }
        }
    }
    Ok(())
}

/// [`evaluate`]'s writes for one account's checks, under its lock: new
/// counts, new states with their audit entries, and the states that
/// changed to the logs of the account's pools.
async fn decide_locked(
    tx: &impl ConnectionTrait,
    account: &str,
    ids: &[String],
) -> Result<((), Vec<String>), ApiError> {
    let now = OffsetDateTime::now_utc();
    let mut states = Vec::new();
    for c in decidable(tx, ids).await? {
        if c.account != account {
            continue;
        }
        let decided = c.decide(now);
        let Some(goes_out) = change(c.stored.as_ref(), decided) else {
            continue;
        };
        let d = decided.expect("a change has a decision");
        let changed_at = match &c.stored {
            Some(s) if !goes_out => s.changed_at,
            _ => now_micros(),
        };
        tx.execute_raw(statement(
            "INSERT INTO health_states (check_id, healthy, changed_at, healthy_nodes,
                 unhealthy_nodes) VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (check_id) DO UPDATE SET healthy = $2, changed_at = $3,
                 healthy_nodes = $4, unhealthy_nodes = $5",
            [
                c.id.clone().into(),
                d.healthy.into(),
                changed_at.into(),
                (d.healthy_nodes as i32).into(),
                (d.unhealthy_nodes as i32).into(),
            ],
        ))
        .await?;
        if !goes_out {
            continue;
        }
        tracing::info!(check = %c.id, account, healthy = d.healthy,
            healthy_nodes = d.healthy_nodes, unhealthy_nodes = d.unhealthy_nodes,
            "health check state changed");
        audit::record(
            tx,
            &audit::Entry {
                account,
                zone: None,
                origin: &Origin::new(Source::Health),
                action: action::HEALTH_STATE,
                changes: serde_json::json!({
                    "check": c.id,
                    "name": c.name,
                    "healthy": d.healthy,
                    "healthyNodes": d.healthy_nodes,
                    "unhealthyNodes": d.unhealthy_nodes,
                }),
            },
        )
        .await?;
        states.push(pb::HealthState {
            check_id: c.id,
            healthy: d.healthy,
        });
    }
    if states.is_empty() {
        return Ok(((), Vec::new()));
    }
    let update = pb::SyncUpdate {
        health_states: states,
        ..pb::SyncUpdate::default()
    };
    // Sorted: the lock order of the logs.
    let pools = account_pools(tx, account).await?;
    for pool in &pools {
        changelog::append_change(tx, pool, &update).await?;
    }
    Ok(((), pools))
}

/// Runs the account's oldest checks, as many as its standing's health check
/// limit (as with zones over a limit: those beyond stop, and come back when
/// the limit goes), and stops the rest: `stopped` is set, they and their states
/// and views go (the nodes get a Remove; a record using one answers as with no
/// check: fail open), and a stopped one that has room again is added
/// (undecided, so healthy until the nodes report). Oldest by `created_at`, then
/// id. No limit: every check runs. Called under the account's lock, wherever
/// the limit or the set of checks changes. The pools whose logs grew.
pub async fn reconcile(tx: &impl ConnectionTrait, account: &str) -> Result<Vec<String>, ApiError> {
    let limit = crate::standing::of(tx, account)
        .await?
        .and_then(|standing| standing.health_check_limit);
    let checks: Vec<Check> = tx
        .query_all_raw(statement(
            &format!("{SELECT} WHERE hc.account_id = $1 ORDER BY hc.created_at, hc.id"),
            [account.into()],
        ))
        .await?
        .iter()
        .map(check_of_row)
        .collect::<Result<_, _>>()?;
    let mut update = pb::SyncUpdate::default();
    for (i, check) in checks.iter().enumerate() {
        let stop = limit.is_some_and(|limit| i >= limit as usize);
        if stop == check.stopped {
            continue;
        }
        tx.execute_raw(statement(
            "UPDATE health_checks SET stopped = $2 WHERE id = $1",
            [check.id.clone().into(), stop.into()],
        ))
        .await?;
        for table in ["health_states", "health_views"] {
            tx.execute_raw(statement(
                &format!("DELETE FROM {table} WHERE check_id = $1"),
                [check.id.clone().into()],
            ))
            .await?;
        }
        if stop {
            update
                .health_checks
                .push(check.proto(pb::UpdateType::Remove));
        } else {
            update.health_checks.push(check.proto(pb::UpdateType::Add));
        }
    }
    if update.health_checks.is_empty() {
        return Ok(Vec::new());
    }
    changelog::check_size(prost::Message::encoded_len(&update))?;
    let pools = account_pools(tx, account).await?;
    for pool in &pools {
        changelog::append_change(tx, pool, &update).await?;
    }
    Ok(pools)
}

/// Decides every check again every [`SWEEP`], so that the views of nodes
/// that stopped reporting age out.
pub async fn run(db: DatabaseConnection, wakes: Wakes) {
    let mut tick = tokio::time::interval(SWEEP);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let ids: Vec<String> = match db
            .query_all_raw(statement("SELECT id FROM health_checks ORDER BY id", []))
            .await
            .and_then(|rows| rows.iter().map(|r| r.try_get("", "id")).collect())
        {
            Ok(ids) => ids,
            Err(e) => {
                tracing::error!("health checks: failed to read them: {e}");
                continue;
            }
        };
        for batch in ids.chunks(SWEEP_BATCH) {
            if let Err(e) = evaluate(&db, &wakes, batch).await {
                tracing::error!("health checks: failed to decide: {e}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Nodes

/// Why a report is refused.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error("at most {MAX_REPORT} results per report")]
    TooMany,
    #[error(transparent)]
    Db(#[from] DbErr),
}

/// Stores a node's views (ReportHealth) of the checks its pool runs; others
/// (removed meanwhile, or never the pool's) are ignored. Answers the ids of
/// the checks whose decision the views may change: those the node had no
/// view of, or whose view counts differently now ([`counts`]: it flipped,
/// was stale or was of the old target). A view sent again unchanged is
/// stored only; the [`SWEEP`] decides those checks again anyway.
pub async fn report(
    db: &DatabaseConnection,
    node: &str,
    pool: &str,
    results: Vec<pb::HealthResult>,
) -> Result<Vec<String>, ReportError> {
    if results.len() > MAX_REPORT {
        return Err(ReportError::TooMany);
    }
    // The last of each check; ids that are none of ours are dropped before
    // they go into the list.
    let mut by_id: BTreeMap<String, pb::HealthResult> = BTreeMap::new();
    for r in results {
        if !r.check_id.is_empty()
            && r.check_id.len() <= 64
            && r.check_id.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            by_id.insert(r.check_id.clone(), r);
        }
    }
    if by_id.is_empty() {
        return Ok(Vec::new());
    }
    let list = by_id.keys().cloned().collect::<Vec<_>>().join(",");
    let ours: BTreeSet<String> = db
        .query_all_raw(statement(
            "SELECT hc.id FROM health_checks hc
             WHERE NOT hc.stopped AND hc.id = ANY(string_to_array($1, ',')) AND EXISTS (
                 SELECT 1 FROM zones z JOIN zone_pools zp ON zp.zone_id = z.id
                 WHERE z.account_id = hc.account_id AND zp.pool_id = $2
                     AND zp.state = 'active')",
            [list.into(), pool.into()],
        ))
        .await?
        .iter()
        .map(|r| r.try_get("", "id"))
        .collect::<Result<_, _>>()?;
    let now = now_micros();
    let rows: Vec<(String, pb::HealthResult)> = by_id
        .into_iter()
        .filter(|(id, _)| ours.contains(id))
        .collect();
    let checked_at = |r: &pb::HealthResult| {
        (r.checked_at > 0)
            .then(|| {
                OffsetDateTime::from_unix_timestamp(r.checked_at.min(i64::MAX as u64) as i64).ok()
            })
            .flatten()
    };
    // A few statements of many rows each, in one transaction.
    let tx = db.begin().await?;
    // What the node's views were, and how they counted.
    let ids = rows
        .iter()
        .map(|(id, _)| id.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let mut before: HashMap<String, (View, u32, Option<OffsetDateTime>)> = HashMap::new();
    for v in tx
        .query_all_raw(statement(
            "SELECT v.check_id, v.healthy, v.checked_at, v.reported_at, hc.interval_s,
                 hc.target_changed_at
             FROM health_views v JOIN health_checks hc ON hc.id = v.check_id
             WHERE v.node_id = $1 AND v.check_id = ANY(string_to_array($2, ','))",
            [node.into(), ids.into()],
        ))
        .await?
    {
        before.insert(
            v.try_get("", "check_id")?,
            (
                View {
                    healthy: v.try_get("", "healthy")?,
                    checked_at: v.try_get("", "checked_at")?,
                    reported_at: v.try_get("", "reported_at")?,
                },
                v.try_get::<i32>("", "interval_s")?.max(1) as u32,
                v.try_get("", "target_changed_at")?,
            ),
        );
    }
    let decides = |id: &str, r: &pb::HealthResult| {
        let Some((old, interval, retargeted)) = before.get(id) else {
            return true;
        };
        let new = View {
            healthy: r.healthy,
            checked_at: checked_at(r),
            reported_at: now,
        };
        counts(old, *interval, *retargeted, now) != counts(&new, *interval, *retargeted, now)
    };
    let changed: Vec<String> = rows
        .iter()
        .filter(|(id, r)| decides(id, r))
        .map(|(id, _)| id.clone())
        .collect();
    for chunk in rows.chunks(VIEWS_PER_STATEMENT) {
        let mut values: Vec<Value> = Vec::with_capacity(chunk.len() * VIEW_COLUMNS);
        for (id, r) in chunk {
            let checked_at = checked_at(r);
            warn_skew(node, checked_at, now);
            values.extend([
                id.clone().into(),
                node.into(),
                r.healthy.into(),
                checked_at.into(),
                truncated(&r.error, MAX_ERROR).into(),
                (r.latency_ms.min(i32::MAX as u32) as i32).into(),
                now.into(),
            ]);
        }
        tx.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            upsert_views_sql(chunk.len()),
            values,
        ))
        .await?;
    }
    tx.commit().await?;
    Ok(changed)
}

/// The columns of a view a report writes, and the views per statement:
/// well below Postgres' 65535 parameters.
const VIEW_COLUMNS: usize = 7;
const VIEWS_PER_STATEMENT: usize = 250;

/// The upsert of `n` views, `VIEW_COLUMNS` parameters each in
/// [`report`]'s order.
fn upsert_views_sql(n: usize) -> String {
    let rows: Vec<String> = (0..n)
        .map(|i| {
            let p: Vec<String> = (1..=VIEW_COLUMNS)
                .map(|c| format!("${}", i * VIEW_COLUMNS + c))
                .collect();
            format!("({})", p.join(", "))
        })
        .collect();
    format!(
        "INSERT INTO health_views (check_id, node_id, healthy, checked_at, error, latency_ms,
             reported_at) VALUES {}
         ON CONFLICT (check_id, node_id) DO UPDATE SET healthy = EXCLUDED.healthy,
             checked_at = EXCLUDED.checked_at, error = EXCLUDED.error,
             latency_ms = EXCLUDED.latency_ms, reported_at = EXCLUDED.reported_at",
        rows.join(", ")
    )
}

/// `s` cut to at most `max` bytes, at a character boundary, without
/// control characters.
fn truncated(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars().map(|c| if c.is_control() { ' ' } else { c }) {
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out
}

// ---------------------------------------------------------------------------
// Sync

/// The pools whose nodes run the account's checks: those an active zone of
/// the account is in, sorted.
pub async fn account_pools(db: &impl ConnectionTrait, account: &str) -> Result<Vec<String>, DbErr> {
    db.query_all_raw(statement(
        "SELECT DISTINCT zp.pool_id FROM zone_pools zp JOIN zones z ON z.id = zp.zone_id
         WHERE z.account_id = $1 AND zp.state = 'active' ORDER BY zp.pool_id",
        [account.into()],
    ))
    .await?
    .iter()
    .map(|r| r.try_get("", "pool_id"))
    .collect()
}

/// Every check of the account (as additions: nodes upsert them) and every
/// decided state, for a pool that gets the account's zones.
pub async fn account_sync(
    db: &impl ConnectionTrait,
    account: &str,
) -> Result<(Vec<pb::HealthCheck>, Vec<pb::HealthState>), DbErr> {
    sync_of(db, "hc.account_id = $1", account).await
}

/// Every check a pool runs and every decided state of them, for a
/// snapshot.
pub async fn pool_sync(
    db: &impl ConnectionTrait,
    pool: &str,
) -> Result<(Vec<pb::HealthCheck>, Vec<pb::HealthState>), DbErr> {
    sync_of(
        db,
        "hc.account_id IN (SELECT z.account_id FROM zones z
             JOIN zone_pools zp ON zp.zone_id = z.id
             WHERE zp.pool_id = $1 AND zp.state = 'active')",
        pool,
    )
    .await
}

async fn sync_of(
    db: &impl ConnectionTrait,
    condition: &str,
    value: &str,
) -> Result<(Vec<pb::HealthCheck>, Vec<pb::HealthState>), DbErr> {
    let checks: Vec<Check> = db
        .query_all_raw(statement(
            &format!("{SELECT} WHERE NOT hc.stopped AND {condition} ORDER BY hc.id"),
            [value.into()],
        ))
        .await?
        .iter()
        .map(check_of_row)
        .collect::<Result<_, _>>()?;
    let states = db
        .query_all_raw(statement(
            &format!(
                "SELECT s.check_id, s.healthy FROM health_states s
                 JOIN health_checks hc ON hc.id = s.check_id
                 WHERE NOT hc.stopped AND {condition} ORDER BY s.check_id"
            ),
            [value.into()],
        ))
        .await?
        .iter()
        .map(|r| {
            Ok(pb::HealthState {
                check_id: r.try_get("", "check_id")?,
                healthy: r.try_get("", "healthy")?,
            })
        })
        .collect::<Result<_, DbErr>>()?;
    Ok((
        checks
            .iter()
            .map(|c| c.proto(pb::UpdateType::Add))
            .collect(),
        states,
    ))
}

/// Puts the account's checks and states into `update`, for pools that
/// (may) get the account's first zone.
pub async fn add_account_sync(
    db: &impl ConnectionTrait,
    account: &str,
    update: &mut pb::SyncUpdate,
) -> Result<(), DbErr> {
    let (checks, states) = account_sync(db, account).await?;
    update.health_checks.extend(checks);
    update.health_states.extend(states);
    Ok(())
}

/// Whether a zone of the account is active in the pool: its nodes run the
/// account's checks.
pub async fn in_pool(db: &impl ConnectionTrait, account: &str, pool: &str) -> Result<bool, DbErr> {
    let active = db
        .query_one_raw(statement(
            "SELECT 1 AS one FROM zone_pools zp JOIN zones z ON z.id = zp.zone_id
             WHERE z.account_id = $1 AND zp.pool_id = $2 AND zp.state = 'active' LIMIT 1",
            [account.into(), pool.into()],
        ))
        .await?;
    Ok(active.is_some())
}

/// The removals of every check of the account, for a pool none of its
/// zones is active in any more (`None` while one is).
pub async fn left_pool(
    db: &impl ConnectionTrait,
    account: &str,
    pool: &str,
) -> Result<Option<Vec<pb::HealthCheck>>, DbErr> {
    if in_pool(db, account, pool).await? {
        return Ok(None);
    }
    Ok(Some(removals(db, account).await?))
}

/// The removals of every check of the account.
pub async fn removals(
    db: &impl ConnectionTrait,
    account: &str,
) -> Result<Vec<pb::HealthCheck>, DbErr> {
    db.query_all_raw(statement(
        "SELECT id FROM health_checks WHERE account_id = $1 ORDER BY id",
        [account.into()],
    ))
    .await?
    .iter()
    .map(|r| {
        Ok(pb::HealthCheck {
            update_type: pb::UpdateType::Remove as i32,
            id: r.try_get("", "id")?,
            ..pb::HealthCheck::default()
        })
    })
    .collect()
}

// ---------------------------------------------------------------------------
// HTTP

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewCheck {
    #[serde(default)]
    name: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    expect_status: u32,
    #[serde(default)]
    expect_body: String,
    #[serde(default)]
    interval: u32,
    #[serde(default)]
    timeout: u32,
    #[serde(default)]
    threshold: u32,
}

/// The fields to change; those not given stay.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckPatch {
    name: Option<String>,
    kind: Option<String>,
    target: Option<String>,
    expect_status: Option<u32>,
    expect_body: Option<String>,
    interval: Option<u32>,
    timeout: Option<u32>,
    threshold: Option<u32>,
}

/// `GET /accounts/{account}/health-checks`, oldest first, with states and
/// without views.
pub async fn list(
    principal: Principal,
    State(state): State<AppState>,
    Path(account): Path<String>,
) -> Result<Json<Vec<CheckJson>>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let rows = state
        .db
        .query_all_raw(statement(
            &format!("{SELECT} WHERE hc.account_id = $1 ORDER BY hc.created_at, hc.id"),
            [account.into()],
        ))
        .await?;
    let mut checks = Vec::with_capacity(rows.len());
    for row in rows {
        let check = check_of_row(&row)?;
        let state = state_json(&state.db, &check.id).await?;
        checks.push(check_json(check, state, Vec::new()));
    }
    Ok(Json(checks))
}

/// `POST /accounts/{account}/health-checks`; 409 at the account's quota.
pub async fn create(
    principal: Principal,
    State(state): State<AppState>,
    Path(account): Path<String>,
    origin: Origin,
    JsonBody(body): JsonBody<NewCheck>,
) -> Result<(StatusCode, Json<CheckJson>), ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let name = check_name(&body.name).map_err(ApiError::bad_request)?;
    let spec = with_defaults(
        Spec {
            kind: body.kind.to_ascii_lowercase(),
            target: body.target,
            expect_status: body.expect_status,
            expect_body: body.expect_body,
            interval: body.interval,
            timeout: body.timeout,
            threshold: body.threshold,
        },
        state.health,
    )
    .map_err(ApiError::bad_request)?;
    let max = state.limits.health_checks_per_account;
    let owner = account.clone();
    let check = changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            // Counted under the account's lock: concurrent creates cannot
            // both take the last place.
            let count: i64 = tx
                .query_one_raw(statement(
                    "SELECT count(*) AS n FROM health_checks WHERE account_id = $1",
                    [owner.clone().into()],
                ))
                .await?
                .map(|r| r.try_get("", "n"))
                .transpose()?
                .unwrap_or(0);
            if limits::over(max, count.max(0) as u64 + 1) {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!("Account is at its limit of {max} health checks"),
                ));
            }
            crate::standing::check_health_checks(tx, &owner, count.max(0) as u64 + 1).await?;
            let now = now_micros();
            let check = Check {
                id: ids::xid(),
                account_id: owner.clone(),
                name,
                spec,
                created_at: now,
                updated_at: Some(now),
                stopped: false,
            };
            tx.execute_raw(statement(
                "INSERT INTO health_checks (id, account_id, name, kind, target, expect_status,
                     expect_body, interval_s, timeout_s, threshold, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11)",
                [
                    check.id.clone().into(),
                    owner.clone().into(),
                    check.name.clone().into(),
                    check.spec.kind.clone().into(),
                    check.spec.target.clone().into(),
                    (check.spec.expect_status as i32).into(),
                    check.spec.expect_body.clone().into(),
                    (check.spec.interval as i32).into(),
                    (check.spec.timeout as i32).into(),
                    (check.spec.threshold as i32).into(),
                    now.into(),
                ],
            ))
            .await?;
            usage::log_change(tx, &owner, Cause::HealthCheckCreate).await?;
            audit::record(
                tx,
                &audit::Entry {
                    account: &owner,
                    zone: None,
                    origin: &origin,
                    action: action::HEALTH_CHECK_CREATE,
                    changes: check.audited(),
                },
            )
            .await?;
            let update = pb::SyncUpdate {
                health_checks: vec![check.proto(pb::UpdateType::Add)],
                ..pb::SyncUpdate::default()
            };
            let pools = account_pools(tx, &owner).await?;
            Ok((check, Some(Logged { update, pools })))
        })
    })
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(check_json(check, undecided(), Vec::new())),
    ))
}

/// `GET /accounts/{account}/health-checks/{id}`, with each node's view.
pub async fn get(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, id)): Path<(String, String)>,
) -> Result<Json<CheckJson>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let check = find(&state.db, &account, &id)
        .await?
        .ok_or_else(not_found)?;
    let views = state
        .db
        .query_all_raw(statement(
            "SELECT node_id, healthy, checked_at, error, latency_ms, reported_at
             FROM health_views WHERE check_id = $1 ORDER BY node_id",
            [check.id.clone().into()],
        ))
        .await?
        .iter()
        .map(|r| {
            Ok(HealthView {
                node: r.try_get("", "node_id")?,
                healthy: r.try_get("", "healthy")?,
                checked_at: r.try_get("", "checked_at")?,
                error: r.try_get("", "error")?,
                latency_ms: r.try_get::<i32>("", "latency_ms")?.max(0) as u32,
                reported_at: r.try_get("", "reported_at")?,
            })
        })
        .collect::<Result<Vec<_>, DbErr>>()?;
    let s = state_json(&state.db, &check.id).await?;
    Ok(Json(check_json(check, s, views)))
}

/// `PATCH /accounts/{account}/health-checks/{id}`: the given fields
/// change. A new kind, target or expectation starts the check afresh: its
/// state goes (the nodes count it healthy again until decided), and the
/// nodes' views of the old target no longer count ([`decide`]).
pub async fn update(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, id)): Path<(String, String)>,
    origin: Origin,
    JsonBody(patch): JsonBody<CheckPatch>,
) -> Result<Json<CheckJson>, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let name = patch
        .name
        .as_deref()
        .map(check_name)
        .transpose()
        .map_err(ApiError::bad_request)?;
    let settings = state.health;
    let owner = account.clone();
    let check = changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            let before = find(tx, &owner, &id).await?.ok_or_else(not_found)?;
            let mut after = before.clone();
            if let Some(name) = name {
                after.name = name;
            }
            let s = &mut after.spec;
            if let Some(kind) = patch.kind {
                s.kind = kind.to_ascii_lowercase();
            }
            if let Some(target) = patch.target {
                s.target = target;
            }
            if let Some(v) = patch.expect_status {
                s.expect_status = v;
            }
            if let Some(v) = patch.expect_body {
                s.expect_body = v;
            }
            if let Some(v) = patch.interval {
                s.interval = if v == 0 {
                    DEFAULT_INTERVAL.max(settings.min_interval)
                } else {
                    v
                };
            }
            if let Some(v) = patch.timeout {
                s.timeout = if v == 0 {
                    DEFAULT_TIMEOUT.min(s.interval)
                } else {
                    v
                };
            }
            if let Some(v) = patch.threshold {
                s.threshold = if v == 0 { DEFAULT_THRESHOLD } else { v };
            }
            after.spec = validate(after.spec, settings).map_err(ApiError::bad_request)?;
            if after == before {
                return Ok((after, None));
            }
            let now = now_micros();
            after.updated_at = Some(now);
            tx.execute_raw(statement(
                "UPDATE health_checks SET name = $3, kind = $4, target = $5, expect_status = $6,
                     expect_body = $7, interval_s = $8, timeout_s = $9, threshold = $10,
                     updated_at = $11
                 WHERE account_id = $1 AND id = $2",
                [
                    owner.clone().into(),
                    after.id.clone().into(),
                    after.name.clone().into(),
                    after.spec.kind.clone().into(),
                    after.spec.target.clone().into(),
                    (after.spec.expect_status as i32).into(),
                    after.spec.expect_body.clone().into(),
                    (after.spec.interval as i32).into(),
                    (after.spec.timeout as i32).into(),
                    (after.spec.threshold as i32).into(),
                    now.into(),
                ],
            ))
            .await?;
            let mut update = pb::SyncUpdate::default();
            if after.spec.other_target(&before.spec) {
                // What the nodes saw was of something else: their views
                // stay, as the old target's, until each runs the new one
                // ([`decide`] waits for a majority of them).
                tx.execute_raw(statement(
                    "UPDATE health_checks SET target_changed_at = $2 WHERE id = $1",
                    [after.id.clone().into(), now.into()],
                ))
                .await?;
                let reset = tx
                    .execute_raw(statement(
                        "DELETE FROM health_states WHERE check_id = $1",
                        [after.id.clone().into()],
                    ))
                    .await?;
                if reset.rows_affected() > 0 {
                    update.health_states.push(pb::HealthState {
                        check_id: after.id.clone(),
                        healthy: true,
                    });
                }
            }
            audit::record(
                tx,
                &audit::Entry {
                    account: &owner,
                    zone: None,
                    origin: &origin,
                    action: action::HEALTH_CHECK_UPDATE,
                    changes: serde_json::json!({
                        "id": after.id,
                        "before": before.audited(),
                        "after": after.audited(),
                    }),
                },
            )
            .await?;
            if after.stopped {
                // Off the nodes: they get it when the account limit permits.
                return Ok((after, None));
            }
            update.health_checks = vec![after.proto(pb::UpdateType::Update)];
            let pools = account_pools(tx, &owner).await?;
            Ok((after, Some(Logged { update, pools })))
        })
    })
    .await?;
    let s = state_json(&state.db, &check.id).await?;
    Ok(Json(check_json(check, s, Vec::new())))
}

/// `DELETE /accounts/{account}/health-checks/{id}`; 409 while records use
/// it, naming them.
pub async fn delete(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, id)): Path<(String, String)>,
    origin: Origin,
) -> Result<StatusCode, ApiError> {
    accounts::find(&state.db, &principal, &account, Write).await?;
    let owner = account.clone();
    changelog::change(&state.db, &state.wakes, &account, move |tx| {
        Box::pin(async move {
            let check = find(tx, &owner, &id).await?.ok_or_else(not_found)?;
            let users = tx
                .query_all_raw(statement(
                    "SELECT r.name, r.type, z.name AS zone FROM records r
                     JOIN zones z ON z.id = r.zone_id
                     WHERE r.health_check_id = $1 ORDER BY z.name, r.name, r.type LIMIT 11",
                    [check.id.clone().into()],
                ))
                .await?;
            if !users.is_empty() {
                let mut names = Vec::new();
                for u in users.iter().take(10) {
                    let name: String = u.try_get("", "name")?;
                    let zone: String = u.try_get("", "zone")?;
                    let t: i32 = u.try_get("", "type")?;
                    let fqdn = if name == "@" || name.is_empty() {
                        zone
                    } else {
                        format!("{name}.{zone}")
                    };
                    names.push(format!(
                        "{fqdn} {}",
                        miggidns_dns::record::type_name(t as u16)
                    ));
                }
                names.dedup();
                if users.len() > 10 {
                    names.push("…".into());
                }
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!(
                        "Health check is in use by records: {}; take it off them first",
                        names.join(", ")
                    ),
                ));
            }
            tx.execute_raw(statement(
                "DELETE FROM health_checks WHERE account_id = $1 AND id = $2",
                [owner.clone().into(), check.id.clone().into()],
            ))
            .await?;
            usage::log_change(tx, &owner, Cause::HealthCheckDelete).await?;
            audit::record(
                tx,
                &audit::Entry {
                    account: &owner,
                    zone: None,
                    origin: &origin,
                    action: action::HEALTH_CHECK_DELETE,
                    changes: serde_json::json!({ "id": check.id, "name": check.name }),
                },
            )
            .await?;
            let update = pb::SyncUpdate {
                health_checks: vec![check.proto(pb::UpdateType::Remove)],
                ..pb::SyncUpdate::default()
            };
            let pools = account_pools(tx, &owner).await?;
            // A stopped check may run in its place.
            reconcile(tx, &owner).await?;
            Ok(((), Some(Logged { update, pools })))
        })
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn undecided() -> HealthCheckState {
    HealthCheckState {
        healthy: None,
        changed_at: None,
        healthy_nodes: 0,
        unhealthy_nodes: 0,
    }
}

async fn state_json(db: &impl ConnectionTrait, id: &str) -> Result<HealthCheckState, DbErr> {
    let row = db
        .query_one_raw(statement(
            "SELECT healthy, changed_at, healthy_nodes, unhealthy_nodes FROM health_states
             WHERE check_id = $1",
            [id.into()],
        ))
        .await?;
    let Some(r) = row else {
        return Ok(undecided());
    };
    Ok(HealthCheckState {
        healthy: Some(r.try_get("", "healthy")?),
        changed_at: Some(r.try_get("", "changed_at")?),
        healthy_nodes: r.try_get::<i32>("", "healthy_nodes")?.max(0) as u32,
        unhealthy_nodes: r.try_get::<i32>("", "unhealthy_nodes")?.max(0) as u32,
    })
}

fn check_json(c: Check, state: HealthCheckState, views: Vec<HealthView>) -> CheckJson {
    CheckJson {
        kind: match c.spec.kind.as_str() {
            "https" => HealthCheckKind::Https,
            "tcp" => HealthCheckKind::Tcp,
            _ => HealthCheckKind::Http,
        },
        id: c.id,
        name: c.name,
        target: c.spec.target,
        expect_status: c.spec.expect_status.min(u32::from(u16::MAX)) as u16,
        expect_body: c.spec.expect_body,
        interval: c.spec.interval,
        timeout: c.spec.timeout,
        threshold: c.spec.threshold,
        state,
        stopped: c.stopped,
        views,
        created_at: c.created_at,
        updated_at: c.updated_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-11-29 12:00 UTC);

    /// A view checked and reported `ago` seconds before [`NOW`].
    fn view(healthy: bool, ago: i64) -> View {
        let at = NOW - time::Duration::seconds(ago);
        View {
            healthy,
            checked_at: Some(at),
            reported_at: at,
        }
    }

    fn decision(healthy: bool, h: u32, u: u32) -> Option<Decision> {
        Some(Decision {
            healthy,
            healthy_nodes: h,
            unhealthy_nodes: u,
        })
    }

    #[test]
    fn majority_decides() {
        let v = [view(true, 1), view(false, 2), view(false, 3)];
        assert_eq!(decide(&v, 30, None, NOW), decision(false, 1, 2));
        let v = [view(true, 1), view(true, 2), view(false, 3)];
        assert_eq!(decide(&v, 30, None, NOW), decision(true, 2, 1));
        // A tie is healthy: fail open.
        let v = [view(true, 1), view(false, 2)];
        assert_eq!(decide(&v, 30, None, NOW), decision(true, 1, 1));
        assert_eq!(
            decide(&[view(false, 0)], 30, None, NOW),
            decision(false, 0, 1)
        );
    }

    #[test]
    fn stale_views_do_not_count() {
        // Three intervals, at least 90 s.
        assert_eq!(fresh_for(10), time::Duration::seconds(90));
        assert_eq!(fresh_for(60), time::Duration::seconds(180));
        // Two nodes that went quiet saw it fail; the one left sees it pass.
        let v = [view(false, 91), view(false, 500), view(true, 5)];
        assert_eq!(decide(&v, 30, None, NOW), decision(true, 1, 0));
        let v = [view(false, 179), view(true, 181)];
        assert_eq!(decide(&v, 60, None, NOW), decision(false, 0, 1));
        // No view counts: no decision, the last one stays.
        assert_eq!(decide(&[view(false, 100)], 30, None, NOW), None);
        assert_eq!(decide(&[], 30, None, NOW), None);
    }

    #[test]
    fn what_a_view_counts_as() {
        // What report compares to tell whether a view may change a
        // decision: a fresh view sent again counts the same.
        let at = |v: View| counts(&v, 30, Some(NOW - time::Duration::seconds(60)), NOW);
        assert_eq!(at(view(true, 5)), Counts::Sees(true));
        assert_eq!(at(view(true, 50)), Counts::Sees(true));
        assert_eq!(at(view(false, 5)), Counts::Sees(false));
        // Before the target changed, or stale.
        assert_eq!(at(view(true, 61)), Counts::Old);
        assert_eq!(at(view(true, 91)), Counts::No);
    }

    #[test]
    fn freshness_is_when_the_check_ran() {
        let s = time::Duration::seconds;
        // Reported just now, but the check last ran 200 s ago: a node whose
        // checks stalled resending its last view does not count.
        let stalled = View {
            healthy: false,
            checked_at: Some(NOW - s(200)),
            reported_at: NOW,
        };
        assert_eq!(decide(&[stalled], 30, None, NOW), None);
        // A view without a check never counts.
        let never = View {
            checked_at: None,
            ..stalled
        };
        assert_eq!(decide(&[never], 30, None, NOW), None);
        // A node clock ahead counts no later than the report; one a little
        // behind (within the slack) as reported.
        let ahead = View {
            healthy: false,
            checked_at: Some(NOW + s(3600)),
            reported_at: NOW - s(100),
        };
        assert_eq!(ahead.seen_at(), Some(NOW - s(100)));
        assert_eq!(decide(&[ahead], 30, None, NOW), None);
        let behind = View {
            healthy: false,
            checked_at: Some(NOW - s(110)),
            reported_at: NOW - s(85),
        };
        assert_eq!(behind.seen_at(), Some(NOW - s(85)));
        assert_eq!(decide(&[behind], 30, None, NOW), decision(false, 0, 1));
    }

    /// The check time is the node's to choose: the latest one a report can
    /// carry must not overflow, as a panic stops the control plane.
    #[test]
    fn the_latest_check_time_counts_as_reported() {
        let last = OffsetDateTime::from_unix_timestamp(253_402_300_799).unwrap();
        assert!(OffsetDateTime::from_unix_timestamp(last.unix_timestamp() + 1).is_err());
        let v = View {
            healthy: false,
            checked_at: Some(last),
            reported_at: NOW,
        };
        assert_eq!(v.seen_at(), Some(NOW));
        assert_eq!(decide(&[v], 30, None, NOW), decision(false, 0, 1));
    }

    #[test]
    fn views_before_a_change_do_not_count() {
        let s = time::Duration::seconds;
        let changed = Some(NOW - s(10));
        // Three nodes saw the old target; one ran the new one: its single
        // probe does not decide for all.
        let v = [view(true, 20), view(true, 15), view(false, 5)];
        assert_eq!(decide(&v, 30, changed, NOW), None);
        // Two of three ran the new target: they decide, the old view does
        // not count.
        let v = [view(true, 20), view(false, 6), view(false, 5)];
        assert_eq!(decide(&v, 30, changed, NOW), decision(false, 0, 2));
        // A tie of old and new views waits too.
        let v = [view(true, 20), view(false, 5)];
        assert_eq!(decide(&v, 30, changed, NOW), None);
        // Old views that went stale no longer hold it up.
        let v = [view(true, 200), view(false, 5)];
        assert_eq!(decide(&v, 30, changed, NOW), decision(false, 0, 1));
        // Without a change every fresh view counts.
        let v = [view(true, 20), view(true, 15), view(false, 5)];
        assert_eq!(decide(&v, 30, None, NOW), decision(true, 2, 1));
        // Check times are whole seconds: a check in the second of the
        // change counts as after it.
        let in_second = Some(NOW - s(10) + time::Duration::milliseconds(700));
        assert_eq!(
            decide(&[view(false, 10)], 30, in_second, NOW),
            decision(false, 0, 1)
        );
        assert_eq!(decide(&[view(false, 11)], 30, in_second, NOW), None);
    }

    #[test]
    fn views_are_written_in_batches() {
        let one = upsert_views_sql(1);
        assert!(
            one.contains("VALUES ($1, $2, $3, $4, $5, $6, $7)\n"),
            "{one}"
        );
        let two = upsert_views_sql(2);
        assert!(
            two.contains("($1, $2, $3, $4, $5, $6, $7), ($8, $9, $10, $11, $12, $13, $14)"),
            "{two}"
        );
        assert!(two.contains("ON CONFLICT (check_id, node_id) DO UPDATE"));
        // A full report fits a few statements, each far below the
        // parameter limit.
        const {
            assert!(VIEWS_PER_STATEMENT * VIEW_COLUMNS < 65_535);
            assert!(MAX_REPORT.div_ceil(VIEWS_PER_STATEMENT) <= 4);
        }
    }

    #[test]
    fn only_changes_are_written() {
        let stored = |healthy, h, u| Stored {
            decision: Decision {
                healthy,
                healthy_nodes: h,
                unhealthy_nodes: u,
            },
            changed_at: NOW,
        };
        // Undecided counts as healthy: a first healthy decision is stored
        // but goes to no node; a first unhealthy one does.
        assert_eq!(change(None, decision(true, 3, 0)), Some(false));
        assert_eq!(change(None, decision(false, 0, 3)), Some(true));
        assert_eq!(change(None, None), None);
        let s = stored(true, 3, 0);
        assert_eq!(change(Some(&s), decision(true, 3, 0)), None);
        assert_eq!(change(Some(&s), decision(true, 2, 1)), Some(false));
        assert_eq!(change(Some(&s), decision(false, 1, 2)), Some(true));
        // No view counts any more: the state stays as it is.
        assert_eq!(change(Some(&stored(false, 0, 3)), None), None);
    }

    fn spec(kind: &str, target: &str) -> Spec {
        Spec {
            kind: kind.into(),
            target: target.into(),
            expect_status: 0,
            expect_body: String::new(),
            interval: 0,
            timeout: 0,
            threshold: 0,
        }
    }

    #[test]
    fn defaults() {
        let s = with_defaults(spec("http", "HTTP://example.com/up"), Settings::default()).unwrap();
        assert_eq!((s.interval, s.timeout, s.threshold), (60, 10, 3));
        assert_eq!(s.target, "http://example.com/up");
        // A short interval caps the default timeout.
        let fast = Settings {
            min_interval: 2,
            allow_private: false,
        };
        let s = with_defaults(
            Spec {
                interval: 2,
                ..spec("tcp", "example.com:443")
            },
            fast,
        )
        .unwrap();
        assert_eq!((s.interval, s.timeout), (2, 2));
    }

    #[test]
    fn validation() {
        let ok = |s: Spec| with_defaults(s, Settings::default());
        for good in [
            spec("http", "http://example.com"),
            spec("http", "http://example.com:8080/health?x=1"),
            spec("https", "https://[2a00:1450:4001::1]/"),
            spec("https", "https://8.8.8.8:443/"),
            spec("tcp", "db.example.com:5432"),
            spec("tcp", "[2a00:1450:4001::1]:443"),
            spec("tcp", "8.8.8.8:53"),
            Spec {
                expect_status: 204,
                expect_body: "ok".into(),
                interval: 3600,
                timeout: 30,
                threshold: 10,
                ..spec("http", "http://example.com/")
            },
        ] {
            assert!(ok(good.clone()).is_ok(), "{good:?}: {:?}", ok(good.clone()));
        }
        for bad in [
            spec("ping", "example.com"),
            spec("http", ""),
            spec("http", "https://example.com/"),
            spec("http", "ftp://example.com/"),
            spec("http", "http://"),
            spec("http", "http://user:pw@example.com/"),
            spec("http", "http://exa mple.com/"),
            spec("http", "http://example.com:0/"),
            spec("http", "http://example.com:99999/"),
            spec("http", "http://127.0.0.1/"),
            spec("http", "http://10.1.2.3/"),
            spec("https", "https://[::1]/"),
            spec("https", "https://[fe80::1]:443/"),
            spec("http", "http://2001:db8::1/"),
            spec("http", "http://1.2.3/"),
            spec("tcp", "example.com"),
            spec("tcp", "192.168.1.1:22"),
            spec("tcp", "http://example.com:80"),
            Spec {
                expect_status: 200,
                ..spec("tcp", "example.com:80")
            },
            Spec {
                expect_status: 99,
                ..spec("http", "http://example.com/")
            },
            Spec {
                expect_status: 600,
                ..spec("http", "http://example.com/")
            },
            Spec {
                expect_body: "x".repeat(257),
                ..spec("http", "http://example.com/")
            },
            Spec {
                interval: 29,
                ..spec("http", "http://example.com/")
            },
            Spec {
                interval: 3601,
                ..spec("http", "http://example.com/")
            },
            Spec {
                interval: 30,
                timeout: 31,
                ..spec("http", "http://example.com/")
            },
            Spec {
                interval: 60,
                timeout: 31,
                ..spec("http", "http://example.com/")
            },
            Spec {
                threshold: 11,
                ..spec("http", "http://example.com/")
            },
        ] {
            assert!(ok(bad.clone()).is_err(), "{bad:?} passed");
        }
        // Private addresses with the test flag.
        let private = Settings {
            min_interval: 1,
            allow_private: true,
        };
        assert!(with_defaults(spec("http", "http://127.0.0.1:8080/"), private).is_ok());
        assert!(with_defaults(spec("tcp", "[::1]:22"), private).is_ok());
        assert!(check_name("").is_err());
        assert!(check_name(&"x".repeat(101)).is_err());
        assert_eq!(check_name("  web ").unwrap(), "web");
    }

    #[test]
    fn weights() {
        assert_eq!(weight(0).unwrap(), 0);
        assert_eq!(weight(1000).unwrap(), 1000);
        assert_eq!(weight(1001).unwrap_err().status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn errors_are_cut() {
        assert_eq!(truncated("short", 256), "short");
        assert_eq!(truncated("a\nb", 256), "a b");
        assert_eq!(truncated(&"é".repeat(200), 5), "éé");
        assert_eq!(truncated(&"x".repeat(300), 256).len(), 256);
    }

    #[test]
    fn retargeting_starts_afresh() {
        let a = spec("http", "http://example.com/");
        let longer = Spec {
            interval: 90,
            ..a.clone()
        };
        assert!(!a.other_target(&longer));
        assert!(a.other_target(&spec("http", "http://example.org/")));
        assert!(a.other_target(&Spec {
            expect_status: 204,
            ..a.clone()
        }));
    }
}
