//! Query stats: the counters nodes report once a minute (ReportStats), and
//! `/accounts/{account}/stats`, `/accounts/{account}/zones/{zone}/stats` and
//! `/instance/stats` that read them.
//!
//! Three tables, times in Unix seconds:
//!
//! - `zone_stats_minutes`: one zone's queries in one minute, summed over every
//!   node; kept 48 hours.
//! - `zone_stats_hours`: one zone's queries in one hour on one node, the split
//!   by location; kept 90 days. The node id stays when the node goes.
//! - `node_stats_minutes`: one node's answers no zone gave, the packets it did
//!   not answer and its times; kept 48 hours.
//!
//! Only zones that got queries have rows. Rows add up column by column, so a
//! report that meets an existing row adds to it. Time histograms are 24
//! counts each (`<prefix>t00` ... `t23`): `tNN` counts times below
//! 512 ns << NN and, for NN > 0, not below 512 ns << (NN - 1); t23 (from
//! about 2.1 s on) has no upper bound.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::LazyLock,
};

use axum::{
    Json,
    extract::{Path, RawQuery, State},
};
use miggidns_api::types::{
    InstanceStats, Latency, LocationStats, NameCount, NodeStats, NodeStatsPoint, Stats,
    StatsCounts, StatsPoint, StatsTotals, ZoneQueries,
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DbErr, EntityTrait, QueryFilter, QueryOrder,
    QueryResult, TransactionTrait, Value,
};
use time::{Duration, OffsetDateTime};

use crate::{
    accounts,
    api::{ApiError, AppState},
    auth::Principal,
    changelog::statement,
    db::entity::{node, zone, zone_pool},
    pb,
    zones::zone_by_name,
};
use miggidns_api::types::TokenScope::Read;

/// How long minute and hour buckets are kept.
const MINUTE_RETENTION: Duration = Duration::hours(48);
const HOUR_RETENTION: Duration = Duration::days(90);

/// The buckets of one report at most; a node keeps 60.
const MAX_BUCKETS: usize = 120;
/// The points of one series at most.
const MAX_POINTS: i64 = 2000;
/// The latest time (Unix seconds, the end of year 9999) a range may name.
const MAX_TIME: i64 = 253_402_300_799;

/// Rows per INSERT.
const BATCH: usize = 200;

/// The counts of a time histogram.
const TIME_BUCKETS: usize = 24;

/// The query types nodes count separately, by their columns and the names
/// the API gives them; any other type goes to q_other.
const QTYPES: [(u32, &str, &str); 16] = [
    (1, "q_a", "A"),
    (28, "q_aaaa", "AAAA"),
    (5, "q_cname", "CNAME"),
    (15, "q_mx", "MX"),
    (16, "q_txt", "TXT"),
    (2, "q_ns", "NS"),
    (6, "q_soa", "SOA"),
    (12, "q_ptr", "PTR"),
    (33, "q_srv", "SRV"),
    (257, "q_caa", "CAA"),
    (65, "q_https", "HTTPS"),
    (64, "q_svcb", "SVCB"),
    (43, "q_ds", "DS"),
    (48, "q_dnskey", "DNSKEY"),
    (255, "q_any", "ANY"),
    (0, "q_other", "other"),
];

/// Where the counters are in a row of [`QUERY_COLUMNS`].
mod q {
    pub const QUERIES: usize = 0;
    pub const ANSWERED: usize = 1;
    pub const NODATA: usize = 2;
    pub const NXDOMAIN: usize = 3;
    pub const REFERRAL: usize = 4;
    pub const SERVFAIL: usize = 5;
    pub const OTHER: usize = 6;
    /// The 16 query types, in the order of `QTYPES`.
    pub const QTYPES: usize = 7;
    pub const TCP: usize = 23;
    pub const DNSSEC_OK: usize = 24;
    pub const TRUNCATED: usize = 25;
    pub const BYTES_IN: usize = 26;
    pub const BYTES_OUT: usize = 27;
    pub const ANSWER_TIME: usize = 28;
}

/// Where the counters are in a row of [`NODE_COLUMNS`].
mod n {
    pub const REFUSED: usize = 0;
    pub const FORMERR: usize = 1;
    pub const NOTIMP: usize = 2;
    pub const OTHER: usize = 3;
    pub const DROPPED: usize = 4;
    pub const UPDATES_FORWARDED: usize = 5;
    pub const UPDATES_FAILED: usize = 6;
    pub const ANSWER_TIME: usize = 7;
    pub const UPDATE_FORWARD_TIME: usize = 31;
    pub const CONTROL_PLANE_RTT: usize = 55;
    pub const TCP_RTT: usize = 79;
}

fn time_columns(prefix: &str) -> impl Iterator<Item = String> + '_ {
    (0..TIME_BUCKETS).map(move |i| format!("{prefix}t{i:02}"))
}

/// The columns of a zone's counters.
static QUERY_COLUMNS: LazyLock<Vec<String>> = LazyLock::new(|| {
    let mut cols: Vec<String> = [
        "queries",
        "answered",
        "no_data",
        "nx_domain",
        "referral",
        "serv_fail",
        "other",
    ]
    .map(String::from)
    .to_vec();
    cols.extend(QTYPES.iter().map(|(_, c, _)| c.to_string()));
    cols.extend(["tcp", "dnssec_ok", "truncated", "bytes_in", "bytes_out"].map(String::from));
    cols.extend(time_columns("answer_"));
    cols
});

/// The columns of a node's own counters.
static NODE_COLUMNS: LazyLock<Vec<String>> = LazyLock::new(|| {
    let mut cols: Vec<String> = [
        "refused",
        "form_err",
        "not_imp",
        "other",
        "dropped",
        "updates_forwarded",
        "updates_failed",
    ]
    .map(String::from)
    .to_vec();
    for prefix in [
        "answer_",
        "update_forward_",
        "control_plane_rtt_",
        "tcp_rtt_",
    ] {
        cols.extend(time_columns(prefix));
    }
    cols
});

/// The most one counter of a node takes for a minute: as bytes, 580 Gbit/s.
/// A report may hold any number, and one that is not capped would turn
/// negative or keep the sums of a zone's other nodes from being stored, as
/// they do not fit a BIGINT.
const MAX_COUNT: i64 = 1 << 42;

/// Adds a reported count to a counter, up to [`MAX_COUNT`].
fn add_count(counter: &mut i64, count: u64) {
    let count = i64::try_from(count).unwrap_or(i64::MAX);
    *counter = counter.saturating_add(count).min(MAX_COUNT);
}

/// Adds reported histogram counts at `at`; counts past the last bucket (from
/// a node with more buckets) go to the last.
fn add_times(row: &mut [i64], at: usize, counts: &[u64]) {
    for (i, c) in counts.iter().enumerate() {
        add_count(&mut row[at + i.min(TIME_BUCKETS - 1)], *c);
    }
}

fn add(a: &mut [i64], b: &[i64]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x = x.saturating_add(*y);
    }
}

/// A zone's counters from a report.
fn zone_counters(z: &pb::ZoneStats) -> Vec<i64> {
    let mut c = vec![0; QUERY_COLUMNS.len()];
    for (i, v) in [
        z.queries, z.answered, z.nodata, z.nxdomain, z.referral, z.servfail, z.other,
    ]
    .into_iter()
    .enumerate()
    {
        add_count(&mut c[i], v);
    }
    add_count(&mut c[q::TCP], z.tcp);
    add_count(&mut c[q::DNSSEC_OK], z.dnssec_ok);
    add_count(&mut c[q::TRUNCATED], z.truncated);
    add_count(&mut c[q::BYTES_IN], z.bytes_in);
    add_count(&mut c[q::BYTES_OUT], z.bytes_out);
    add_times(&mut c, q::ANSWER_TIME, &z.answer_time);
    for (t, count) in &z.qtypes {
        let i = QTYPES
            .iter()
            .position(|(code, _, _)| code == t && *t != 0)
            .unwrap_or(QTYPES.len() - 1);
        add_count(&mut c[q::QTYPES + i], *count);
    }
    c
}

/// Why a report was not stored.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    /// Another report of the node was stored meanwhile; the node sends its
    /// buckets again and the stored ones are skipped.
    #[error("another stats report of the node was stored meanwhile")]
    Race,
    #[error(transparent)]
    Db(#[from] DbErr),
}

/// Stores the buckets of a node's report: per zone and minute summed over
/// the nodes, per zone, hour and node, and the node's own counters. Buckets
/// the node reported before, ones older than the minute retention and ones
/// from the future are skipped; so are zones not active in the node's pool
/// (deleted meanwhile).
pub async fn record(
    db: &DatabaseConnection,
    node_id: &str,
    mut buckets: Vec<pb::StatsBucket>,
    now: OffsetDateTime,
) -> Result<(), ReportError> {
    if buckets.len() > MAX_BUCKETS {
        buckets.drain(..buckets.len() - MAX_BUCKETS);
    }
    let node = node::Entity::find_by_id(node_id)
        .one(db)
        .await?
        .ok_or_else(|| DbErr::RecordNotFound(format!("node {node_id}")))?;

    let oldest = (now - MINUTE_RETENTION).unix_timestamp();
    let newest = (now + Duration::minutes(5)).unix_timestamp();
    let mut last = node.stats_minute;
    let mut keep = Vec::new();
    let mut names: HashSet<String> = HashSet::new();
    for b in buckets {
        if b.minute % 60 != 0 || b.minute <= last || b.minute > newest {
            continue;
        }
        last = b.minute;
        if b.minute < oldest {
            continue;
        }
        for z in &b.zones {
            if !names.contains(&z.zone) {
                names.insert(z.zone.clone());
            }
        }
        keep.push(b);
    }
    if last == node.stats_minute {
        return Ok(());
    }

    let mut zone_ids: HashMap<String, String> = HashMap::new();
    let names: Vec<String> = names.into_iter().collect();
    // Bounded statements: Postgres takes at most 65535 parameters.
    for chunk in names.chunks(10_000) {
        for r in zone_pool::Entity::find()
            .filter(zone_pool::Column::PoolId.eq(node.pool_id.as_str()))
            .filter(zone_pool::Column::State.eq(zone_pool::ACTIVE))
            .filter(zone_pool::Column::ZoneName.is_in(chunk.iter().map(String::as_str)))
            .all(db)
            .await?
        {
            zone_ids.insert(r.zone_name, r.zone_id);
        }
    }

    let mut minutes: Vec<(Vec<Value>, Vec<i64>)> = Vec::new();
    let mut hours: BTreeMap<(String, i64), Vec<i64>> = BTreeMap::new();
    let mut node_rows: Vec<(Vec<Value>, Vec<i64>)> = Vec::new();
    for b in &keep {
        let hour = b.minute / 3600 * 3600;
        // The node's answer times: every zone's, served here still or not.
        let mut answers = vec![0i64; TIME_BUCKETS];
        for z in &b.zones {
            add_times(&mut answers, 0, &z.answer_time);
            let Some(id) = zone_ids.get(&z.zone).filter(|_| z.queries > 0) else {
                continue;
            };
            let c = zone_counters(z);
            minutes.push((vec![id.clone().into(), b.minute.into()], c.clone()));
            add(
                hours
                    .entry((id.clone(), hour))
                    .or_insert_with(|| vec![0; QUERY_COLUMNS.len()]),
                &c,
            );
        }
        if b.node.is_some() || answers.iter().any(|&a| a != 0) {
            let mut c = vec![0i64; NODE_COLUMNS.len()];
            c[n::ANSWER_TIME..n::ANSWER_TIME + TIME_BUCKETS].copy_from_slice(&answers);
            if let Some(ns) = &b.node {
                for (i, v) in [
                    ns.refused,
                    ns.formerr,
                    ns.notimp,
                    ns.other,
                    ns.dropped,
                    ns.updates_forwarded,
                    ns.updates_failed,
                ]
                .into_iter()
                .enumerate()
                {
                    add_count(&mut c[i], v);
                }
                add_times(&mut c, n::ANSWER_TIME, &ns.answer_time);
                add_times(&mut c, n::UPDATE_FORWARD_TIME, &ns.update_forward_time);
                add_times(&mut c, n::CONTROL_PLANE_RTT, &ns.control_plane_rtt);
                add_times(&mut c, n::TCP_RTT, &ns.tcp_rtt);
            }
            node_rows.push((vec![node_id.into(), b.minute.into()], c));
        }
    }
    let hour_rows: Vec<(Vec<Value>, Vec<i64>)> = hours
        .into_iter()
        .map(|((zone, hour), c)| (vec![zone.into(), hour.into(), node_id.into()], c))
        .collect();

    let tx = db.begin().await?;
    // First, so that a concurrent report of the same node waits on the row
    // lock and then finds the position moved.
    let moved = tx
        .execute_raw(statement(
            "UPDATE nodes SET stats_minute = $3, updated_at = $4 WHERE id = $1 AND stats_minute = $2",
            [
                node_id.into(),
                node.stats_minute.into(),
                last.into(),
                crate::auth::now_micros().into(),
            ],
        ))
        .await?;
    if moved.rows_affected() == 0 {
        return Err(ReportError::Race);
    }
    insert_adding(
        &tx,
        "zone_stats_minutes",
        &["zone_id", "minute"],
        &QUERY_COLUMNS,
        &minutes,
    )
    .await?;
    insert_adding(
        &tx,
        "zone_stats_hours",
        &["zone_id", "hour", "node_id"],
        &QUERY_COLUMNS,
        &hour_rows,
    )
    .await?;
    insert_adding(
        &tx,
        "node_stats_minutes",
        &["node_id", "minute"],
        &NODE_COLUMNS,
        &node_rows,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Inserts `rows` (keys, counters) into `table`; a row that exists gets the
/// counters added.
async fn insert_adding(
    tx: &impl ConnectionTrait,
    table: &str,
    keys: &[&str],
    cols: &[String],
    rows: &[(Vec<Value>, Vec<i64>)],
) -> Result<(), DbErr> {
    let width = keys.len() + cols.len();
    let set: Vec<String> = cols
        .iter()
        .map(|c| format!("{c} = {table}.{c} + excluded.{c}"))
        .collect();
    for chunk in rows.chunks(BATCH) {
        let mut values = Vec::with_capacity(chunk.len() * width);
        let mut tuples = Vec::with_capacity(chunk.len());
        for (k, c) in chunk {
            let start = values.len();
            values.extend(k.iter().cloned());
            values.extend(c.iter().map(|&v| Value::from(v)));
            tuples.push(format!(
                "({})",
                (start + 1..=start + width)
                    .map(|i| format!("${i}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let sql = format!(
            "INSERT INTO {table} ({}, {}) VALUES {} ON CONFLICT ({}) DO UPDATE SET {}",
            keys.join(", "),
            cols.join(", "),
            tuples.join(", "),
            keys.join(", "),
            set.join(", ")
        );
        tx.execute_raw(sea_orm::Statement::from_sql_and_values(
            sea_orm::DbBackend::Postgres,
            sql,
            values,
        ))
        .await?;
    }
    Ok(())
}

/// Drops buckets past their retention; returns how many.
pub async fn prune(db: &DatabaseConnection, now: OffsetDateTime) -> Result<u64, DbErr> {
    let minute = (now - MINUTE_RETENTION).unix_timestamp();
    let hour = (now - HOUR_RETENTION).unix_timestamp();
    let mut total = 0;
    for (sql, before) in [
        ("DELETE FROM zone_stats_minutes WHERE minute < $1", minute),
        ("DELETE FROM node_stats_minutes WHERE minute < $1", minute),
        ("DELETE FROM zone_stats_hours WHERE hour < $1", hour),
    ] {
        total += db
            .execute_raw(statement(sql, [before.into()]))
            .await?
            .rows_affected();
    }
    Ok(total)
}

/// The range of a stats request: `[from, to)` in Unix seconds, one point
/// per `step` seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Range {
    from: i64,
    to: i64,
    step: i64,
}

impl Range {
    /// Whether the hour buckets answer it.
    fn hourly(self) -> bool {
        self.step % 3600 == 0
    }

    /// `?from=&to=` (Unix seconds) and `?step=` (seconds), with defaults:
    /// the last 24 hours, a step that gives at most a few hundred points. A
    /// step under an hour needs minute buckets, so only the last 48 hours
    /// have them; the range is clipped to that.
    fn parse(query: Option<&str>, now: OffsetDateTime) -> Result<Range, ApiError> {
        let get = |key: &str| -> Option<String> {
            query?.split('&').find_map(|p| match p.split_once('=') {
                Some((k, v)) if k == key => Some(v.to_string()),
                None if p == key => Some(String::new()),
                _ => None,
            })
        };
        let (from, to, step) = (get("from"), get("to"), get("step"));
        let number = |s: Option<String>, default: i64| -> Result<i64, ApiError> {
            match s.filter(|s| !s.is_empty()) {
                None => Ok(default),
                Some(s) => leading_number(&s)
                    .ok_or_else(|| ApiError::bad_request(format!("bad number {s:?}"))),
            }
        };
        let in_range = |name: &str, t: i64| {
            if (0..=MAX_TIME).contains(&t) {
                Ok(t)
            } else {
                Err(ApiError::bad_request(format!("{name} is out of range")))
            }
        };
        let to = in_range("to", number(to, now.unix_timestamp())?)?;
        let from = in_range("from", number(from, (to - 86400).max(0))?)?;
        let mut step = number(step, 0)?;
        if from >= to {
            return Err(ApiError::bad_request("from must be before to"));
        }
        if step == 0 {
            step = match to - from {
                span if span <= 6 * 3600 => 60,
                span if span <= 48 * 3600 => 300,
                span if span <= 14 * 86400 => 3600,
                _ => 86400,
            };
        }
        if step < 60 || step % 60 != 0 {
            return Err(ApiError::bad_request(
                "step must be a multiple of 60 seconds",
            ));
        }
        let mut r = Range { from, to, step };
        if !r.hourly() {
            r.from = r.from.max((now - MINUTE_RETENTION).unix_timestamp());
        }
        // Whole steps, so that a point is never a partial bucket.
        r.from = r.from.div_euclid(step) * step;
        r.to =
            r.to.checked_add(step - 1)
                .and_then(|t| t.div_euclid(step).checked_mul(step))
                .ok_or_else(|| ApiError::bad_request("step is out of range"))?;
        if r.from >= r.to {
            return Err(ApiError::bad_request(
                "range is older than the minute buckets kept (48 hours); use a step of 3600 or more",
            ));
        }
        if (r.to - r.from) / step > MAX_POINTS {
            return Err(ApiError::bad_request(format!(
                "more than {MAX_POINTS} points; use a larger step"
            )));
        }
        Ok(r)
    }

    /// The table, its time column, and the start of the step a bucket
    /// falls in, in SQL.
    fn source(self) -> (&'static str, &'static str, String) {
        let (table, col) = if self.hourly() {
            ("zone_stats_hours", "hour")
        } else {
            ("zone_stats_minutes", "minute")
        };
        (table, col, format!("({col} / {s}) * {s}", s = self.step))
    }
}

/// A whole number at the start of `s`, after spaces, as a stats parameter
/// is read: "60s" is 60.
fn leading_number(s: &str) -> Option<i64> {
    let s = s.trim_start();
    let end = s
        .char_indices()
        .find(|&(i, c)| !(c.is_ascii_digit() || (i == 0 && (c == '-' || c == '+'))))
        .map_or(s.len(), |(i, _)| i);
    s[..end].parse().ok()
}

/// Percentiles of a time histogram, in microseconds; `None` without counts.
/// Within a bucket (a factor of two wide) times are taken to spread evenly
/// on a log scale; one in the last bucket, which has no upper bound, reads
/// as that bucket's lower bound (about 2.15 s).
fn latency(counts: &[i64]) -> Option<Latency> {
    let total = counts.iter().fold(0i64, |sum, &n| sum.saturating_add(n));
    if total == 0 {
        return None;
    }
    let percentile = |p: f64| -> f64 {
        let rank = p * total as f64;
        let mut below = 0i64;
        for (i, &n) in counts.iter().enumerate() {
            if n == 0 || (below.saturating_add(n) as f64) < rank {
                below = below.saturating_add(n);
                continue;
            }
            let frac = (rank - below as f64) / n as f64;
            let upper = 512.0 * (i as f64).exp2();
            let ns = match i {
                0 => upper * frac,
                i if i == TIME_BUCKETS - 1 => upper / 2.0,
                _ => upper / 2.0 * frac.exp2(),
            };
            return (ns / 10.0).round() / 100.0;
        }
        0.0
    };
    Some(Latency {
        count: total as u64,
        p50: percentile(0.5),
        p90: percentile(0.9),
        p99: percentile(0.99),
    })
}

fn counts(c: &[i64]) -> StatsCounts {
    let u = |i: usize| c[i] as u64;
    StatsCounts {
        queries: u(q::QUERIES),
        answered: u(q::ANSWERED),
        nodata: u(q::NODATA),
        nxdomain: u(q::NXDOMAIN),
        referral: u(q::REFERRAL),
        servfail: u(q::SERVFAIL),
        other: u(q::OTHER),
        bytes_out: u(q::BYTES_OUT),
        answer_time: latency(&c[q::ANSWER_TIME..q::ANSWER_TIME + TIME_BUCKETS]),
    }
}

/// `SUM(c) AS c` for each column, at most the largest BIGINT.
fn sums(cols: &[String]) -> String {
    cols.iter()
        .map(|c| format!("LEAST(SUM({c}), {})::bigint AS {c}", i64::MAX))
        .collect::<Vec<_>>()
        .join(", ")
}

fn row_counters(row: &QueryResult, cols: &[String]) -> Result<Vec<i64>, DbErr> {
    cols.iter()
        .map(|c| {
            row.try_get::<Option<i64>>("", c)
                .map(Option::unwrap_or_default)
        })
        .collect()
}

/// `zone_id IN ($n, ...)` for `ids`, numbering from `first`.
fn ids_in(ids: &[String], first: usize) -> (String, Vec<Value>) {
    let marks: Vec<String> = (first..first + ids.len())
        .map(|i| format!("${i}"))
        .collect();
    (
        format!("zone_id IN ({})", marks.join(", ")),
        ids.iter().map(|id| Value::from(id.clone())).collect(),
    )
}

fn raw(sql: String, values: Vec<Value>) -> sea_orm::Statement {
    sea_orm::Statement::from_sql_and_values(sea_orm::DbBackend::Postgres, sql, values)
}

/// The stats of the zones `ids` together.
async fn zone_stats(db: &DatabaseConnection, ids: &[String], r: Range) -> Result<Stats, DbErr> {
    let mut s = Stats {
        from: r.from,
        to: r.to,
        step: r.step,
        series: Vec::new(),
        totals: StatsTotals::default(),
        locations: Vec::new(),
        zones: None,
    };
    if ids.is_empty() {
        return Ok(s);
    }
    let (table, col, bucket) = r.source();
    let (zones_in, mut values) = ids_in(ids, 3);
    values.splice(0..0, [Value::from(r.from), Value::from(r.to)]);
    let rows = db
        .query_all_raw(raw(
            format!(
                "SELECT {bucket} AS t, {} FROM {table}
                 WHERE {zones_in} AND {col} >= $1 AND {col} < $2 GROUP BY t ORDER BY t",
                sums(&QUERY_COLUMNS)
            ),
            values,
        ))
        .await?;
    let mut total = vec![0i64; QUERY_COLUMNS.len()];
    for row in rows {
        let c = row_counters(&row, &QUERY_COLUMNS)?;
        s.series.push(StatsPoint {
            t: row.try_get("", "t")?,
            counts: counts(&c),
        });
        add(&mut total, &c);
    }
    let u = |i: usize| total[i] as u64;
    let mut qtypes: Vec<NameCount> = QTYPES
        .iter()
        .enumerate()
        .filter(|(i, _)| total[q::QTYPES + i] > 0)
        .map(|(i, (_, _, name))| NameCount {
            name: name.to_string(),
            queries: u(q::QTYPES + i),
        })
        .collect();
    qtypes.sort_by_key(|q| std::cmp::Reverse(q.queries));
    s.totals = StatsTotals {
        counts: counts(&total),
        tcp: u(q::TCP),
        dnssec_ok: u(q::DNSSEC_OK),
        truncated: u(q::TRUNCATED),
        bytes_in: u(q::BYTES_IN),
        qtypes,
    };

    // Locations: hour buckets that overlap the range.
    let times: Vec<String> = time_columns("answer_").collect();
    let mut cols = vec!["queries".to_string()];
    cols.extend(times.iter().cloned());
    let (zones_in, mut values) = ids_in(ids, 3);
    values.splice(
        0..0,
        [
            Value::from(r.from.div_euclid(3600) * 3600),
            Value::from(r.to),
        ],
    );
    let by_node = db
        .query_all_raw(raw(
            format!(
                "SELECT node_id, {} FROM zone_stats_hours
                 WHERE {zones_in} AND hour >= $1 AND hour < $2 GROUP BY node_id",
                sums(&cols)
            ),
            values,
        ))
        .await?;
    if !by_node.is_empty() {
        let mut node_ids = Vec::with_capacity(by_node.len());
        for row in &by_node {
            node_ids.push(row.try_get::<String>("", "node_id")?);
        }
        let located: HashMap<String, String> = node::Entity::find()
            .filter(node::Column::Id.is_in(node_ids.clone()))
            .all(db)
            .await?
            .into_iter()
            .map(|n| (n.id, n.location.trim().to_string()))
            .collect();
        let mut by_location: BTreeMap<String, Vec<i64>> = BTreeMap::new();
        for (row, id) in by_node.iter().zip(&node_ids) {
            let c = row_counters(row, &cols)?;
            let l = located.get(id).cloned().unwrap_or_default();
            add(
                by_location.entry(l).or_insert_with(|| vec![0; cols.len()]),
                &c,
            );
        }
        s.locations = by_location
            .into_iter()
            .map(|(location, c)| LocationStats {
                location,
                queries: c[0] as u64,
                answer_time: latency(&c[1..]),
            })
            .collect();
        s.locations.sort_by(|a, b| {
            b.queries
                .cmp(&a.queries)
                .then_with(|| a.location.cmp(&b.location))
        });
    }
    Ok(s)
}

/// `GET /accounts/{account}/zones/{zone}/stats`: the zone's queries.
pub async fn zone(
    principal: Principal,
    State(state): State<AppState>,
    Path((account, name)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Result<Json<Stats>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let r = Range::parse(query.as_deref(), OffsetDateTime::now_utc())?;
    let zone = zone_by_name(&state.db, &account, &name).await?;
    Ok(Json(zone_stats(&state.db, &[zone.id], r).await?))
}

/// `GET /accounts/{account}/stats`: all the account's zones together, and
/// each zone's queries, the busiest first.
pub async fn account(
    principal: Principal,
    State(state): State<AppState>,
    Path(account): Path<String>,
    RawQuery(query): RawQuery,
) -> Result<Json<Stats>, ApiError> {
    accounts::find(&state.db, &principal, &account, Read).await?;
    let r = Range::parse(query.as_deref(), OffsetDateTime::now_utc())?;
    let zones = zone::Entity::find()
        .filter(zone::Column::AccountId.eq(account.as_str()))
        .all(&state.db)
        .await?;
    let ids: Vec<String> = zones.iter().map(|z| z.id.clone()).collect();
    let mut s = zone_stats(&state.db, &ids, r).await?;
    if ids.is_empty() {
        return Ok(Json(s));
    }
    let names: HashMap<&str, &str> = zones
        .iter()
        .map(|z| (z.id.as_str(), z.name.as_str()))
        .collect();
    let (table, col, _) = r.source();
    let (zones_in, mut values) = ids_in(&ids, 3);
    values.splice(0..0, [Value::from(r.from), Value::from(r.to)]);
    let rows = state
        .db
        .query_all_raw(raw(
            format!(
                "SELECT zone_id, {} FROM {table}
                 WHERE {zones_in} AND {col} >= $1 AND {col} < $2 GROUP BY zone_id",
                sums(&["queries".to_string()])
            ),
            values,
        ))
        .await?;
    let mut per_zone = Vec::with_capacity(rows.len());
    for row in rows {
        let id: String = row.try_get("", "zone_id")?;
        per_zone.push(ZoneQueries {
            zone: names
                .get(id.as_str())
                .copied()
                .unwrap_or_default()
                .to_string(),
            queries: row.try_get::<i64>("", "queries")? as u64,
        });
    }
    per_zone.sort_by(|a, b| b.queries.cmp(&a.queries).then_with(|| a.zone.cmp(&b.zone)));
    // No zone with queries: left out, as an empty list.
    s.zones = (!per_zone.is_empty()).then_some(per_zone);
    Ok(Json(s))
}

/// `GET /instance/stats` (instance only): every zone's queries together,
/// and each node's answers outside any zone. Node counters exist only as
/// minute buckets: a range older than 48 hours has none.
pub async fn instance(
    principal: Principal,
    State(state): State<AppState>,
    RawQuery(query): RawQuery,
) -> Result<Json<InstanceStats>, ApiError> {
    principal.instance_only()?;
    let r = Range::parse(query.as_deref(), OffsetDateTime::now_utc())?;
    let db = &state.db;
    let mut out = InstanceStats {
        from: r.from,
        to: r.to,
        step: r.step,
        series: Vec::new(),
        answer_time: None,
        nodes: Vec::new(),
    };

    let (table, col, bucket) = r.source();
    let rows = db
        .query_all_raw(statement(
            &format!(
                "SELECT {bucket} AS t, {} FROM {table} WHERE {col} >= $1 AND {col} < $2
                 GROUP BY t ORDER BY t",
                sums(&QUERY_COLUMNS)
            ),
            [r.from.into(), r.to.into()],
        ))
        .await?;
    let mut all = vec![0i64; TIME_BUCKETS];
    for row in rows {
        let c = row_counters(&row, &QUERY_COLUMNS)?;
        add(&mut all, &c[q::ANSWER_TIME..q::ANSWER_TIME + TIME_BUCKETS]);
        out.series.push(StatsPoint {
            t: row.try_get("", "t")?,
            counts: counts(&c),
        });
    }
    out.answer_time = latency(&all);

    let nodes = node::Entity::find()
        .order_by_asc(node::Column::CreatedAt)
        .order_by_asc(node::Column::Id)
        .all(db)
        .await?;
    let rows = db
        .query_all_raw(statement(
            &format!(
                "SELECT node_id, (minute / {s}) * {s} AS t, {} FROM node_stats_minutes
                 WHERE minute >= $1 AND minute < $2 GROUP BY node_id, t ORDER BY t",
                sums(&NODE_COLUMNS),
                s = r.step
            ),
            [r.from.into(), r.to.into()],
        ))
        .await?;
    let mut series: HashMap<String, Vec<NodeStatsPoint>> = HashMap::new();
    let mut totals: HashMap<String, Vec<i64>> = HashMap::new();
    for row in rows {
        let id: String = row.try_get("", "node_id")?;
        let c = row_counters(&row, &NODE_COLUMNS)?;
        add(
            totals
                .entry(id.clone())
                .or_insert_with(|| vec![0; NODE_COLUMNS.len()]),
            &c,
        );
        series
            .entry(id)
            .or_default()
            .push(node_point(row.try_get("", "t")?, &c));
    }
    for n in nodes {
        let total = totals
            .remove(&n.id)
            .unwrap_or_else(|| vec![0; NODE_COLUMNS.len()]);
        out.nodes.push(NodeStats {
            series: series.remove(&n.id).unwrap_or_default(),
            totals: node_point(r.from, &total),
            id: n.id,
            name: n.name,
            pool_id: n.pool_id,
            location: n.location,
        });
    }
    Ok(Json(out))
}

fn node_point(t: i64, c: &[i64]) -> NodeStatsPoint {
    let u = |i: usize| c[i] as u64;
    let times = |at: usize| latency(&c[at..at + TIME_BUCKETS]);
    NodeStatsPoint {
        t,
        refused: u(n::REFUSED),
        formerr: u(n::FORMERR),
        notimp: u(n::NOTIMP),
        other: u(n::OTHER),
        dropped: u(n::DROPPED),
        updates_forwarded: u(n::UPDATES_FORWARDED),
        updates_failed: u(n::UPDATES_FAILED),
        answer_time: times(n::ANSWER_TIME),
        update_forward_time: times(n::UPDATE_FORWARD_TIME),
        control_plane_rtt: times(n::CONTROL_PLANE_RTT),
        tcp_rtt: times(n::TCP_RTT),
    }
}

/// How long the change log keeps an entry: a node offline for less resumes
/// where it stopped, one offline for longer gets a snapshot.
const CHANGE_RETENTION: Duration = Duration::days(7);

/// Trims the change log, the query stats and the audit log (entries older
/// than `audit_retention`, `audit_batch` per statement; `None` keeps them),
/// computes the recent usage days and prunes usage, now and then every hour
/// until the control plane stops.
pub async fn prune_loop(
    db: DatabaseConnection,
    audit_retention: Option<std::time::Duration>,
    audit_batch: u64,
) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let now = OffsetDateTime::now_utc();
        match crate::changelog::prune(&db, now - CHANGE_RETENTION).await {
            Err(e) => tracing::error!("failed to prune the change log: {e}"),
            Ok(n) if n > 0 => tracing::info!(entries = n, "pruned the change log"),
            Ok(_) => {}
        }
        match prune(&db, now).await {
            Err(e) => tracing::error!("failed to prune query stats: {e}"),
            Ok(n) if n > 0 => tracing::info!(rows = n, "pruned query stats"),
            Ok(_) => {}
        }
        if let Some(retention) = audit_retention {
            match crate::audit::prune(&db, now - retention, audit_batch).await {
                Err(e) => tracing::error!("failed to prune the audit log: {e}"),
                Ok(n) if n > 0 => tracing::info!(entries = n, "pruned the audit log"),
                Ok(_) => {}
            }
        }
        crate::usage::job(&db, now).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn columns() {
        assert_eq!(QUERY_COLUMNS.len(), 52);
        assert_eq!(QUERY_COLUMNS[q::TCP], "tcp");
        assert_eq!(QUERY_COLUMNS[q::BYTES_OUT], "bytes_out");
        assert_eq!(QUERY_COLUMNS[q::ANSWER_TIME], "answer_t00");
        assert_eq!(NODE_COLUMNS.len(), 103);
        assert_eq!(NODE_COLUMNS[n::UPDATE_FORWARD_TIME], "update_forward_t00");
        assert_eq!(NODE_COLUMNS[n::CONTROL_PLANE_RTT], "control_plane_rtt_t00");
        assert_eq!(NODE_COLUMNS[n::TCP_RTT + 23], "tcp_rtt_t23");
    }

    #[test]
    fn counters_from_a_report() {
        let z = pb::ZoneStats {
            zone: "example.com".into(),
            queries: 5,
            answered: 4,
            nxdomain: 1,
            qtypes: [(1, 3), (28, 1), (99, 1), (0, 0)].into(),
            answer_time: vec![0; 30].into_iter().chain([2]).collect(),
            ..pb::ZoneStats::default()
        };
        let c = zone_counters(&z);
        assert_eq!(c[q::QUERIES], 5);
        assert_eq!(c[q::QTYPES], 3, "A");
        assert_eq!(c[q::QTYPES + 1], 1, "AAAA");
        assert_eq!(c[q::QTYPES + 15], 1, "other");
        assert_eq!(c[q::ANSWER_TIME + 23], 2, "past the last bucket");
    }

    /// Counts no node can have reach neither a negative number nor the end
    /// of a BIGINT, however often they are given.
    #[test]
    fn counters_are_capped() {
        let huge = pb::ZoneStats {
            zone: "example.com".into(),
            queries: u64::MAX,
            bytes_out: i64::MAX as u64 + 1,
            qtypes: [(1, u64::MAX), (99, u64::MAX), (98, u64::MAX)].into(),
            answer_time: vec![u64::MAX; 100],
            ..pb::ZoneStats::default()
        };
        let mut c = zone_counters(&huge);
        assert!(c.iter().all(|n| (0..=MAX_COUNT).contains(n)), "{c:?}");
        assert_eq!(c[q::BYTES_OUT], MAX_COUNT);
        assert_eq!(c[q::QTYPES + 15], MAX_COUNT);
        assert_eq!(c[q::ANSWER_TIME + 23], MAX_COUNT);
        let mut sum = vec![i64::MAX - 1; c.len()];
        add(&mut sum, &c);
        assert_eq!(sum[q::QUERIES], i64::MAX);
        c.fill(i64::MAX);
        assert_eq!(latency(&c[..TIME_BUCKETS]).unwrap().count, i64::MAX as u64);
    }

    #[test]
    fn percentiles() {
        assert_eq!(latency(&[0; 24]), None);
        let mut h = [0i64; 24];
        h[0] = 10;
        // All in [0, 512 ns): the median at half of 512 ns.
        assert_eq!(latency(&h).unwrap().p50, 0.26);
        h[0] = 0;
        h[11] = 100; // [524 us, 1.05 ms)
        let l = latency(&h).unwrap();
        assert_eq!(l.count, 100);
        assert!(l.p50 > 524.0 && l.p50 < 1049.0, "{l:?}");
        h[11] = 0;
        h[23] = 1;
        assert_eq!(latency(&h).unwrap().p99, 2_147_483.65);
    }

    #[test]
    fn ranges() {
        let now = datetime!(2026-11-20 12:00:30 UTC);
        let t = now.unix_timestamp();
        let r = Range::parse(None, now).unwrap();
        assert_eq!(r.step, 300);
        assert_eq!(r.to, (t + 299) / 300 * 300);
        assert_eq!(r.from, (t - 86400) / 300 * 300);
        let r = Range::parse(Some("step=3600&from=0&to=7200"), now).unwrap();
        assert_eq!((r.from, r.to, r.step), (0, 7200, 3600));
        for (q, msg) in [
            ("from=10&to=5", "from must be before to"),
            ("step=90", "step must be a multiple of 60 seconds"),
            ("from=x", "bad number \"x\""),
            ("to=9223372036854775807", "to is out of range"),
            ("to=-9223372036854775808", "to is out of range"),
            ("from=-9223372036854775808&to=10", "from is out of range"),
            (
                "from=0&to=253402300799&step=9223372036854775800",
                "step is out of range",
            ),
            (
                "from=0&to=600&step=60",
                "range is older than the minute buckets kept (48 hours); use a step of 3600 or more",
            ),
            (
                "from=0&to=999999999&step=3600",
                "more than 2000 points; use a larger step",
            ),
        ] {
            assert_eq!(Range::parse(Some(q), now).unwrap_err().message, msg, "{q}");
        }
        assert_eq!(leading_number(" 60s"), Some(60));
    }
}
