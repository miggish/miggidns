//! The audit log: one entry per change of an account's DNS data, written
//! in the change's own transaction, so that a change that rolls back leaves
//! no entry and one that commits always has one. `GET
//! /accounts/{account}/audit` (and per zone) reads it; it is also the feed a
//! platform's gateway follows (by seq) to send webhooks.
//!
//! An entry says when, what (`action`, `changes`), and who as far as the
//! control plane knows: the source (the API, an RFC 2136 update with its
//! TSIG key, ...), the API token, and the actor the caller names in
//! `X-Miggidns-Actor` ([`auth::actor`]), which is stored as given and never
//! read. The control plane has no users.
//!
//! Writing an entry ([`record`], [`record_changes`]) belongs inside
//! [`changelog::change`] (or [`changelog::locked`]), after the account's row
//! is locked: the seq is taken then, so the entries of one account are
//! committed in seq order, and a follower that reads `after` the last seq
//! it saw misses none. Across accounts that does not hold (a lower seq of
//! another account may commit later): the feed is per account.
//!
//! What is not logged: the DNSSEC upkeep that runs by itself
//! ([`crate::dnssec::maintain`]: key rollovers when due, the end of an
//! unsigning once the parent dropped its DS) and DS checks; they are the
//! control plane's own work, not a change someone made. Instance work
//! (pools, nodes, accounts) is not an account's DNS data either.
//!
//! Entries older than `--audit-retention` are pruned ([`prune`]); those of a
//! deleted account go with it (a foreign key with `ON DELETE CASCADE`).
//!
//! [`changelog::change`]: crate::changelog::change
//! [`changelog::locked`]: crate::changelog::locked

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Json,
    extract::{FromRequestParts, Path, RawQuery, State},
    http::request::Parts,
};
use miggidns_api::types::{
    AuditEntry, AuditPage, RecordType, RrData, RrsetChange, TokenScope::Read,
};
use miggidns_dns::record as dns_record;
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, DbErr, Statement, Value};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    accounts,
    api::{ApiError, AppState},
    auth::{self, Principal, now_micros},
    changelog::statement,
    db::entity::record as record_row,
    zones,
};

/// What made a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The HTTP API.
    Api,
    /// An RFC 2136 update, signed with a TSIG key.
    DnsUpdate,
    /// A zone file import.
    Import,
    /// A transfer from a secondary zone's primary.
    SecondaryTransfer,
    /// A health check's state change.
    Health,
    /// The control plane itself.
    System,
}

impl Source {
    const ALL: [Source; 6] = [
        Source::Api,
        Source::DnsUpdate,
        Source::Import,
        Source::SecondaryTransfer,
        Source::Health,
        Source::System,
    ];

    /// The source as entries show it.
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Api => "api",
            Source::DnsUpdate => "dns-update",
            Source::Import => "import",
            Source::SecondaryTransfer => "secondary-transfer",
            Source::Health => "health",
            Source::System => "system",
        }
    }

    fn parse(s: &str) -> Option<Source> {
        Source::ALL.into_iter().find(|source| source.as_str() == s)
    }
}

/// The actions entries have. Later ones keep the `<thing>.<verb>` form.
pub mod action {
    /// Records added, changed or removed: `{"rrsets": [...]}` with every
    /// changed RRset before and after ([`super::record_changes`]).
    pub const RECORDS_CHANGE: &str = "records.change";
    pub const ZONE_CREATE: &str = "zone.create";
    /// A zone setting changed: `{"before": {"multiProvider"}, "after":
    /// {"multiProvider"}}`, only the changed settings.
    pub const ZONE_UPDATE: &str = "zone.update";
    /// `{"records": <how many went with it>}`.
    pub const ZONE_DELETE: &str = "zone.delete";
    /// `{"pool": <id>}`.
    pub const ZONE_PUBLISH: &str = "zone.publish";
    /// `{"pool": <id>}`.
    pub const ZONE_UNPUBLISH: &str = "zone.unpublish";
    /// In the log of the account the zone left (instance admins moved it,
    /// [`crate::moves`]): `{"zone", "from", "to"}`, the account ids.
    pub const ZONE_MOVE_OUT: &str = "zone.move_out";
    /// In the log of the account that got the zone: `{"zone", "from",
    /// "to"}`, as [`ZONE_MOVE_OUT`].
    pub const ZONE_MOVE_IN: &str = "zone.move_in";
    /// `{"algorithm": <n>}`, with `"removalCancelled": true` when it ended
    /// an unsigning under way.
    pub const DNSSEC_ENABLE: &str = "dnssec.enable";
    /// `{"state": "unsigned" | "removing"}`.
    pub const DNSSEC_DISABLE: &str = "dnssec.disable";
    /// `{"key": "zsk"}`.
    pub const DNSSEC_ROLLOVER: &str = "dnssec.rollover";
    /// The key as the API shows it, without its secret; no zone.
    pub const TSIG_KEY_CREATE: &str = "tsig_key.create";
    /// `{"id", "keyName"}`; no zone.
    pub const TSIG_KEY_DELETE: &str = "tsig_key.delete";
    /// A secondary zone's primaries or key changed: `{"before", "after"}`,
    /// each `{"primaries", "primaryKey"}`; `"after": null, "kind":
    /// "primary"` when it became a primary zone.
    pub const ZONE_SECONDARY: &str = "zone.secondary";
    /// The zone's transfer settings changed: `{"before", "after"}`, each
    /// as the API shows them, `null` when off.
    pub const ZONE_TRANSFERS: &str = "zone.transfers";
    /// A secondary zone expired (`{"expired": true, "reason"}`: the nodes
    /// answer SERVFAIL) or is served again (`{"expired": false,
    /// "serial"}`). Source `secondary-transfer`.
    pub const ZONE_EXPIRED: &str = "zone.expired";
    /// The check as the API shows it, without state; no zone.
    pub const HEALTH_CHECK_CREATE: &str = "health_check.create";
    /// `{"id", "before", "after"}`, each the check as the API shows it,
    /// without state; no zone.
    pub const HEALTH_CHECK_UPDATE: &str = "health_check.update";
    /// `{"id", "name"}`; no zone.
    pub const HEALTH_CHECK_DELETE: &str = "health_check.delete";
    /// The decided state of a check changed: `{"check", "name", "healthy",
    /// "healthyNodes", "unhealthyNodes"}`. Source `health`; no zone.
    pub const HEALTH_STATE: &str = "health.state";
}

/// Who made a change, as far as the control plane knows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    pub source: Source,
    /// The TSIG key of an RFC 2136 update, without the trailing dot.
    pub key_name: Option<String>,
    /// What the caller sent in `X-Miggidns-Actor`, as it was.
    pub actor: Option<String>,
    /// The id of the API token that made the call.
    pub token_id: Option<String>,
}

impl Origin {
    /// `source`, with nobody named.
    pub fn new(source: Source) -> Origin {
        Origin {
            source,
            key_name: None,
            actor: None,
            token_id: None,
        }
    }

    /// An RFC 2136 update signed with the key `key_name`.
    pub fn dns_update(key_name: &str) -> Origin {
        Origin {
            key_name: Some(key_name.strip_suffix('.').unwrap_or(key_name).to_string()),
            ..Origin::new(Source::DnsUpdate)
        }
    }
}

/// An API request's origin: its token and actor; a 400 for a bad actor.
/// Put it after [`Principal`], so that a caller without a token gets 401
/// first.
impl<S: Send + Sync> FromRequestParts<S> for Origin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        Ok(Origin {
            actor: auth::actor(&parts.headers)?,
            token_id: auth::token_id(&parts.headers),
            ..Origin::new(Source::Api)
        })
    }
}

/// One entry to write.
pub struct Entry<'a> {
    pub account: &'a str,
    /// The zone's name; `None` for a change of the account.
    pub zone: Option<&'a str>,
    pub origin: &'a Origin,
    /// One of [`action`].
    pub action: &'a str,
    /// Details, an object.
    pub changes: serde_json::Value,
}

/// Writes `entry`; returns its seq. Call it in the change's transaction,
/// after the account's row is locked (see the module's doc).
pub async fn record(db: &impl ConnectionTrait, entry: &Entry<'_>) -> Result<i64, DbErr> {
    let o = entry.origin;
    let row = db
        .query_one_raw(statement(
            "INSERT INTO audit_log (account_id, zone, created_at, source, key_name, actor,
                 token_id, action, changes)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb) RETURNING seq",
            [
                entry.account.into(),
                entry.zone.map(str::to_string).into(),
                now_micros().into(),
                o.source.as_str().into(),
                o.key_name.clone().into(),
                o.actor.clone().into(),
                o.token_id.clone().into(),
                entry.action.into(),
                entry.changes.to_string().into(),
            ],
        ))
        .await?
        .ok_or(DbErr::RecordNotInserted)?;
    row.try_get("", "seq")
}

/// Writes a [`action::RECORDS_CHANGE`] entry for the RRsets that differ
/// between `before` and `after` (records of the zone, from [`snapshot`]
/// before and after the change, in its transaction). When none differs it
/// writes nothing and answers `None`.
pub async fn record_changes(
    db: &impl ConnectionTrait,
    account: &str,
    zone: &str,
    origin: &Origin,
    before: &[record_row::Model],
    after: &[record_row::Model],
) -> Result<Option<i64>, DbErr> {
    let rrsets = rrset_changes(before, after);
    if rrsets.is_empty() {
        return Ok(None);
    }
    let entry = Entry {
        account,
        zone: Some(zone),
        origin,
        action: action::RECORDS_CHANGE,
        changes: serde_json::json!({ "rrsets": rrsets }),
    };
    record(db, &entry).await.map(Some)
}

/// The zone's records at `names` (as records have them: relative, `@` or
/// "" for the apex), every type: what [`record_changes`] compares. Take it
/// for the same names before and after the change. A change of a whole
/// zone (an import that replaces it, a transfer) takes all its records
/// instead; [`rrset_changes`] compares any two sets of records.
pub async fn snapshot<'a>(
    db: &impl ConnectionTrait,
    zone_id: &str,
    names: impl IntoIterator<Item = &'a str>,
) -> Result<Vec<record_row::Model>, DbErr> {
    let owners = names
        .into_iter()
        .map(|name| if name == "@" { "" } else { name });
    zones::records_at(db, zone_id, owners).await
}

/// The RRsets (name and type) whose records differ between `before` and
/// `after`, each with all its records then and now, sorted, in name and
/// type order. Which rows hold them does not matter, only their TTLs, data,
/// weights and health checks.
pub fn rrset_changes(
    before: &[record_row::Model],
    after: &[record_row::Model],
) -> Vec<RrsetChange> {
    type Sets = BTreeMap<(String, i32), Vec<RrData>>;
    let group = |rows: &[record_row::Model]| {
        let mut sets = Sets::new();
        for r in rows {
            let name = if r.name.is_empty() { "@" } else { &r.name };
            sets.entry((name.to_string(), r.rtype))
                .or_default()
                .push(RrData {
                    ttl: r.ttl.clamp(0, i64::from(u32::MAX)) as u32,
                    data: r.data.clone(),
                    weight: r.weight.max(0) as u32,
                    health_check: r.health_check_id.clone(),
                });
        }
        for set in sets.values_mut() {
            set.sort();
        }
        sets
    };
    let (mut before, mut after) = (group(before), group(after));
    let keys: BTreeSet<(String, i32)> = before.keys().chain(after.keys()).cloned().collect();
    keys.into_iter()
        .filter_map(|key| {
            let was = before.remove(&key).unwrap_or_default();
            let is = after.remove(&key).unwrap_or_default();
            (was != is).then(|| RrsetChange {
                name: key.0,
                record_type: RecordType::from(dns_record::type_name(key.1 as u16)),
                before: was,
                after: is,
            })
        })
        .collect()
}

/// Entries deleted per statement when pruning, unless the hidden
/// `--audit-prune-batch` says otherwise.
pub const PRUNE_BATCH: u64 = 10_000;

/// Deletes the entries made before `before`, `batch` (at least 1) per
/// statement; returns how many went.
pub async fn prune(
    db: &DatabaseConnection,
    before: OffsetDateTime,
    batch: u64,
) -> Result<u64, DbErr> {
    let batch = batch.max(1);
    let mut pruned = 0;
    loop {
        let n = db
            .execute_raw(statement(
                "DELETE FROM audit_log WHERE seq IN
                     (SELECT seq FROM audit_log WHERE created_at < $1 LIMIT $2)",
                [before.into(), (batch as i64).into()],
            ))
            .await?
            .rows_affected();
        pruned += n;
        if n < batch {
            return Ok(pruned);
        }
    }
}

/// `GET /accounts/{account}/audit`: a page of the account's entries; see
/// [`Filter`] for the query.
pub async fn list(
    principal: Principal,
    State(state): State<AppState>,
    Path(account): Path<String>,
    RawQuery(query): RawQuery,
) -> Result<Json<AuditPage>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let filter = Filter::parse(query.as_deref())?;
    Ok(Json(page(&state.db, &account, &filter).await?))
}

/// `GET /accounts/{account}/zones/{zone}/audit`: the entries of the zone
/// called `zone`, also of one deleted since; the query as [`list`]'s (its
/// `zone` is ignored).
pub async fn list_zone(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, zone)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Result<Json<AuditPage>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    if zone.contains('/') {
        return Err(ApiError::page_not_found());
    }
    let zone = dns_record::zone_name(&zone).map_err(|_| ApiError::not_found("Zone not found"))?;
    let mut filter = Filter::parse(query.as_deref())?;
    filter.zone = Some(zone);
    Ok(Json(page(&state.db, &account, &filter).await?))
}

/// Entries per page unless the query says.
const DEFAULT_LIMIT: u64 = 100;
/// The most entries per page.
const MAX_LIMIT: u64 = 1000;

/// What a page holds: `after=<seq>` (oldest first from there, the feed) or
/// newest first, `before=<seq>` to go on; `limit` (1 to 1000, default 100);
/// `zone`, `source`, `action`; `since` (included) and `until` (not), RFC
/// 3339. Values are percent-decoded; `+` stays `+`.
#[derive(Debug, Default, PartialEq)]
struct Filter {
    after: Option<i64>,
    before: Option<i64>,
    limit: u64,
    zone: Option<String>,
    source: Option<Source>,
    action: Option<String>,
    since: Option<OffsetDateTime>,
    until: Option<OffsetDateTime>,
}

impl Filter {
    fn parse(query: Option<&str>) -> Result<Filter, ApiError> {
        let mut f = Filter {
            limit: DEFAULT_LIMIT,
            ..Filter::default()
        };
        let mut seen = BTreeSet::new();
        for pair in query.unwrap_or_default().split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let (key, value) = (decode(key)?, decode(value)?);
            if !matches!(
                key.as_str(),
                "after" | "before" | "limit" | "zone" | "source" | "action" | "since" | "until"
            ) {
                continue;
            }
            if !seen.insert(key.clone()) {
                return Err(ApiError::bad_request(format!("{key} is given twice")));
            }
            if value.is_empty() {
                continue;
            }
            let seq = |what: &str| {
                value
                    .parse::<i64>()
                    .ok()
                    .filter(|n| *n >= 0)
                    .ok_or_else(|| ApiError::bad_request(format!("{what} must be a seq")))
            };
            let time = |what: &str| {
                OffsetDateTime::parse(&value, &Rfc3339).map_err(|_| {
                    ApiError::bad_request(format!(
                        "{what} must be an RFC 3339 time, e.g. 2026-11-28T12:00:00Z"
                    ))
                })
            };
            match key.as_str() {
                "after" => f.after = Some(seq("after")?),
                "before" => f.before = Some(seq("before")?),
                "limit" => {
                    f.limit = value
                        .parse::<u64>()
                        .ok()
                        .filter(|n| (1..=MAX_LIMIT).contains(n))
                        .ok_or_else(|| {
                            ApiError::bad_request(format!("limit must be 1 to {MAX_LIMIT}"))
                        })?;
                }
                "zone" => {
                    f.zone = Some(dns_record::zone_name(&value).map_err(|_| {
                        ApiError::bad_request(format!("zone {value:?} is not a zone name"))
                    })?);
                }
                "source" => {
                    f.source = Some(Source::parse(&value).ok_or_else(|| {
                        let all: Vec<&str> = Source::ALL.iter().map(|s| s.as_str()).collect();
                        ApiError::bad_request(format!("source must be one of {}", all.join(", ")))
                    })?);
                }
                "action" => f.action = Some(value),
                "since" => f.since = Some(time("since")?),
                "until" => f.until = Some(time("until")?),
                _ => unreachable!("keys are checked above"),
            }
        }
        if f.after.is_some() && f.before.is_some() {
            return Err(ApiError::bad_request("after and before cannot go together"));
        }
        Ok(f)
    }
}

/// A percent-encoded query key or value; `+` stays as it is (RFC 3339
/// offsets have it).
pub(crate) fn decode(s: &str) -> Result<String, ApiError> {
    let invalid = || ApiError::bad_request("invalid query");
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3).ok_or_else(invalid)?;
            out.push(u8::from_str_radix(hex, 16).map_err(|_| invalid())?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let text = String::from_utf8(out).map_err(|_| invalid())?;
    if text.contains('\0') {
        return Err(invalid());
    }
    Ok(text)
}

/// The account's entries `f` asks for, with the cursor of the next page.
async fn page(db: &DatabaseConnection, account: &str, f: &Filter) -> Result<AuditPage, ApiError> {
    let mut sql = String::from(
        "SELECT seq, account_id, zone, created_at, source, key_name, actor, token_id, action,
             changes::text AS changes
         FROM audit_log WHERE account_id = $1",
    );
    let mut values: Vec<Value> = vec![account.into()];
    let mut and = |condition: &str, value: Value| {
        values.push(value);
        sql.push_str(&format!(" AND {condition} ${}", values.len()));
    };
    if let Some(zone) = &f.zone {
        and("zone =", zone.clone().into());
    }
    if let Some(source) = f.source {
        and("source =", source.as_str().into());
    }
    if let Some(action) = &f.action {
        and("action =", action.clone().into());
    }
    if let Some(since) = f.since {
        and("created_at >=", since.into());
    }
    if let Some(until) = f.until {
        and("created_at <", until.into());
    }
    let ascending = f.after.is_some();
    if let Some(after) = f.after {
        and("seq >", after.into());
    }
    if let Some(before) = f.before {
        and("seq <", before.into());
    }
    // One more than asked for: whether there is a next page.
    sql.push_str(&format!(
        " ORDER BY seq {} LIMIT {}",
        if ascending { "ASC" } else { "DESC" },
        f.limit + 1
    ));
    let rows = db
        .query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            values,
        ))
        .await?;
    let mut entries = Vec::with_capacity(rows.len());
    for row in rows.iter().take(f.limit as usize) {
        let seq: i64 = row.try_get("", "seq")?;
        let changes: String = row.try_get("", "changes")?;
        let changes = serde_json::from_str(&changes).map_err(|e| {
            tracing::error!(seq, "audit_log.changes: {e}");
            ApiError::internal()
        })?;
        entries.push(AuditEntry {
            seq: seq as u64,
            time: row.try_get("", "created_at")?,
            account: row.try_get("", "account_id")?,
            zone: row.try_get("", "zone")?,
            source: row.try_get("", "source")?,
            key_name: row.try_get("", "key_name")?,
            actor: row.try_get("", "actor")?,
            token_id: row.try_get("", "token_id")?,
            action: row.try_get("", "action")?,
            changes,
        });
    }
    let next = (rows.len() as u64 > f.limit)
        .then(|| entries.last().map(|e| e.seq))
        .flatten();
    Ok(AuditPage { entries, next })
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn row(id: &str, name: &str, rtype: u16, ttl: i64, data: &str) -> record_row::Model {
        record_row::Model {
            id: id.into(),
            zone_id: "z".into(),
            name: name.into(),
            rtype: i32::from(rtype),
            ttl,
            data: data.into(),
            created_at: datetime!(2026-11-28 12:00 UTC),
            updated_at: None,
            weight: 0,
            health_check_id: None,
        }
    }

    fn rr(ttl: u32, data: &str) -> RrData {
        RrData {
            ttl,
            data: data.into(),
            weight: 0,
            health_check: None,
        }
    }

    #[test]
    fn only_changed_rrsets_whole() {
        let before = [
            row("1", "www", 1, 300, "192.0.2.1"),
            row("2", "www", 1, 300, "192.0.2.2"),
            row("3", "@", 16, 300, "\"v=spf1 -all\""),
            row("4", "mail", 1, 60, "192.0.2.9"),
        ];
        // www A: one record removed; the apex TXT now under another id and
        // spelled "" (the same RRset); mail A gone; new AAAA.
        let after = [
            row("1", "www", 1, 300, "192.0.2.1"),
            row("5", "", 16, 300, "\"v=spf1 -all\""),
            row("6", "www", 28, 300, "2001:db8::1"),
        ];
        let changes = rrset_changes(&before, &after);
        assert_eq!(
            changes,
            [
                RrsetChange {
                    name: "mail".into(),
                    record_type: RecordType::A,
                    before: vec![rr(60, "192.0.2.9")],
                    after: vec![],
                },
                RrsetChange {
                    name: "www".into(),
                    record_type: RecordType::A,
                    before: vec![rr(300, "192.0.2.1"), rr(300, "192.0.2.2")],
                    after: vec![rr(300, "192.0.2.1")],
                },
                RrsetChange {
                    name: "www".into(),
                    record_type: RecordType::Aaaa,
                    before: vec![],
                    after: vec![rr(300, "2001:db8::1")],
                },
            ]
        );
        // A TTL change is a change; the same records in another order not.
        let ttl = rrset_changes(&before[..1], &[row("1", "www", 1, 60, "192.0.2.1")]);
        assert_eq!(ttl[0].after, [rr(60, "192.0.2.1")]);
        let mut reversed = before.to_vec();
        reversed.reverse();
        assert!(rrset_changes(&before, &reversed).is_empty());
        // So is a new weight or health check.
        let member = record_row::Model {
            weight: 3,
            health_check_id: Some("c1".into()),
            ..before[0].clone()
        };
        let failover = rrset_changes(&before[..1], std::slice::from_ref(&member));
        assert_eq!(failover[0].after[0].weight, 3);
        assert_eq!(failover[0].after[0].health_check.as_deref(), Some("c1"));
        assert_eq!(failover[0].before, [rr(300, "192.0.2.1")]);
    }

    #[test]
    fn filters() {
        let ok = |q: &str| Filter::parse(Some(q)).unwrap();
        assert_eq!(
            Filter::parse(None).unwrap(),
            Filter {
                limit: DEFAULT_LIMIT,
                ..Filter::default()
            }
        );
        let f = ok("after=12&limit=1000&zone=Example.COM.&source=dns-update\
                    &action=records.change&since=2026-11-28T12:00:00%2B01:00\
                    &until=2026-11-29T00:00:00Z&other=x");
        assert_eq!(f.after, Some(12));
        assert_eq!(f.limit, 1000);
        assert_eq!(f.zone.as_deref(), Some("example.com"));
        assert_eq!(f.source, Some(Source::DnsUpdate));
        assert_eq!(f.action.as_deref(), Some("records.change"));
        assert_eq!(f.since, Some(datetime!(2026-11-28 11:00 UTC)));
        assert_eq!(f.until, Some(datetime!(2026-11-29 00:00 UTC)));
        // A literal + in an offset stays one.
        assert_eq!(
            ok("since=2026-11-28T12:00:00+01:00").since,
            Some(datetime!(2026-11-28 11:00 UTC))
        );
        assert_eq!(ok("before=5&zone=").before, Some(5));
        assert_eq!(ok("before=5&zone=").zone, None);
        for bad in [
            "after=1&before=2",
            "after=-1",
            "after=x",
            "limit=0",
            "limit=1001",
            "source=web",
            "zone=not_a..zone",
            "since=yesterday",
            "after=1&after=2",
            "action=%zz",
            "action=%ff",
            "action=a%00",
        ] {
            let err = Filter::parse(Some(bad)).unwrap_err();
            assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST, "{bad}");
        }
    }

    #[test]
    fn origins() {
        let o = Origin::dns_update("k-1.tsig.miggidns.");
        assert_eq!(o.source.as_str(), "dns-update");
        assert_eq!(o.key_name.as_deref(), Some("k-1.tsig.miggidns"));
        for source in Source::ALL {
            assert_eq!(Source::parse(source.as_str()), Some(source));
        }
    }
}
