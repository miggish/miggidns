//! What billing counts: an account's zones, its own nodes (the nodes of
//! the pools it owns) and its health checks.
//!
//! Every write that changes either count appends the counts after it to
//! `account_count_changes`, in the write's transaction and under the
//! account's row lock ([`log_change`]): the log knows each account's counts
//! at any time. Per UTC day, `account_usage_days` has the highest counts of
//! each account that had any, a pure function of that log ([`recompute`]).
//! The hourly job keeps the last days current ([`RECENT_DAYS`]); older days
//! are never computed again. `GET /instance/usage` answers the days.

use std::collections::{BTreeMap, HashMap};

use axum::{
    Json,
    extract::{RawQuery, State},
};
use miggidns_api::types::{UsageDay, UsageDays};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbErr, TransactionTrait, Value};
use time::{Date, Duration, Month, OffsetDateTime};

use crate::{
    api::{ApiError, AppState},
    auth::{Principal, now_micros},
    changelog::statement,
};

/// How many days back from today the job and the route compute again:
/// today and the three days before it. Older days stay as they are.
pub const RECENT_DAYS: i64 = 3;

/// Days kept: day rows older than that go, and so do change rows, but each
/// account's newest change older than that, which carries its counts into
/// the days kept. Also the most days one request may ask for.
pub const RETENTION_DAYS: i64 = 400;

/// Key of the advisory lock that runs computations of days one at a time.
const RECOMPUTE_LOCK: i64 = 0x7573_6167_6564_6179;

/// Rows per INSERT.
const BATCH: usize = 200;

/// Why an account's counts changed, as `account_count_changes.cause` has it.
/// (The migration's first row of each account is `seed`.)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    ZoneCreate,
    ZoneDelete,
    NodeRegister,
    NodeDelete,
    PoolPromote,
    AccountDelete,
    HealthCheckCreate,
    HealthCheckDelete,
    /// A zone moved to another account ([`crate::moves`]): one fewer.
    ZoneMoveOut,
    /// A zone moved in from another account: one more.
    ZoneMoveIn,
}

impl Cause {
    pub fn as_str(self) -> &'static str {
        match self {
            Cause::ZoneCreate => "zone_create",
            Cause::ZoneDelete => "zone_delete",
            Cause::NodeRegister => "node_register",
            Cause::NodeDelete => "node_delete",
            Cause::PoolPromote => "pool_promote",
            Cause::AccountDelete => "account_delete",
            Cause::HealthCheckCreate => "health_check_create",
            Cause::HealthCheckDelete => "health_check_delete",
            Cause::ZoneMoveOut => "zone_move_out",
            Cause::ZoneMoveIn => "zone_move_in",
        }
    }
}

/// Locks the account's row until the transaction ends, as every change of
/// the account does first: changes of one account run one at a time, so
/// each logs the counts it left.
pub async fn lock_account(db: &impl ConnectionTrait, account: &str) -> Result<(), DbErr> {
    db.execute_raw(statement(
        "UPDATE accounts SET id = id WHERE id = $1",
        [account.into()],
    ))
    .await?;
    Ok(())
}

/// Appends the account's counts as they are now to the log, with why they
/// changed. Call it in the transaction that changed them, after the change,
/// holding the account's row lock ([`lock_account`]).
pub async fn log_change(
    db: &impl ConnectionTrait,
    account: &str,
    cause: Cause,
) -> Result<(), DbErr> {
    db.execute_raw(statement(
        "INSERT INTO account_count_changes
             (account_id, at, zones, own_nodes, health_checks, cause)
         SELECT $1, $2,
             (SELECT count(*) FROM zones WHERE account_id = $1),
             (SELECT count(*) FROM nodes n JOIN pools p ON p.id = n.pool_id
              WHERE p.owner_account_id = $1),
             (SELECT count(*) FROM health_checks WHERE account_id = $1),
             $3",
        [account.into(), now_micros().into(), cause.as_str().into()],
    ))
    .await?;
    Ok(())
}

/// One row of the log: an account's counts after a change.
#[derive(Clone, Debug)]
pub struct Change {
    pub id: i64,
    pub at: OffsetDateTime,
    pub zones: i32,
    pub own_nodes: i32,
    pub health_checks: i32,
}

/// An account's highest counts of a day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DayMax {
    pub day: Date,
    pub zones: i32,
    pub own_nodes: i32,
    pub health_checks: i32,
}

/// A day's highest counts as stored: zones, own nodes, health checks.
type Maxima = (i32, i32, i32);

/// 00:00 UTC of `day`.
fn midnight(day: Date) -> OffsetDateTime {
    day.midnight().assume_utc()
}

/// The days `from..=to` of one account from its changes: each day's highest
/// counts are those of its last change before the day (by id, whatever the
/// times say), or none, and those of every change in the day. Only days with
/// a count above zero; a missing day is zero.
pub fn day_maxima(changes: &[Change], from: Date, to: Date) -> Vec<DayMax> {
    let mut by_id: Vec<&Change> = changes.iter().collect();
    by_id.sort_by_key(|c| c.id);
    let mut days = Vec::new();
    let mut day = from;
    while day <= to {
        let (start, end) = (midnight(day), midnight(day) + Duration::days(1));
        let before = by_id.iter().rev().find(|c| c.at < start);
        let (mut zones, mut own_nodes, mut health_checks) =
            before.map_or((0, 0, 0), |c| (c.zones, c.own_nodes, c.health_checks));
        for c in by_id.iter().filter(|c| c.at >= start && c.at < end) {
            zones = zones.max(c.zones);
            own_nodes = own_nodes.max(c.own_nodes);
            health_checks = health_checks.max(c.health_checks);
        }
        if zones > 0 || own_nodes > 0 || health_checks > 0 {
            days.push(DayMax {
                day,
                zones,
                own_nodes,
                health_checks,
            });
        }
        day += Duration::days(1);
    }
    days
}

/// Computes the days `from..=to` (UTC) again for every account with changes
/// up to then and stores them: rows that changed are replaced, rows now at
/// zero go. Running it again gives the same rows. Returns how many rows it
/// wrote or deleted.
pub async fn recompute(db: &DatabaseConnection, from: Date, to: Date) -> Result<u64, DbErr> {
    let (start, end) = (midnight(from), midnight(to) + Duration::days(1));
    let tx = db.begin().await?;
    tx.query_one_raw(statement(
        "SELECT pg_advisory_xact_lock($1)",
        [RECOMPUTE_LOCK.into()],
    ))
    .await?;

    // The changes in the days, and each account's last one before them.
    let rows = tx
        .query_all_raw(statement(
            "SELECT id, account_id, at, zones, own_nodes, health_checks
             FROM account_count_changes
             WHERE at >= $1 AND at < $2
             UNION ALL
             (SELECT DISTINCT ON (account_id) id, account_id, at, zones, own_nodes, health_checks
              FROM account_count_changes WHERE at < $1
              ORDER BY account_id, id DESC)",
            [start.into(), end.into()],
        ))
        .await?;
    let mut changes: BTreeMap<String, Vec<Change>> = BTreeMap::new();
    for row in rows {
        changes
            .entry(row.try_get("", "account_id")?)
            .or_default()
            .push(Change {
                id: row.try_get("", "id")?,
                at: row.try_get("", "at")?,
                zones: row.try_get("", "zones")?,
                own_nodes: row.try_get("", "own_nodes")?,
                health_checks: row.try_get("", "health_checks")?,
            });
    }
    let mut want: BTreeMap<(String, Date), Maxima> = BTreeMap::new();
    for (account, changes) in &changes {
        for d in day_maxima(changes, from, to) {
            want.insert(
                (account.clone(), d.day),
                (d.zones, d.own_nodes, d.health_checks),
            );
        }
    }

    let mut stored: HashMap<(String, Date), Maxima> = HashMap::new();
    for row in tx
        .query_all_raw(statement(
            "SELECT account_id, day, zones_max, own_nodes_max, health_checks_max
             FROM account_usage_days WHERE day >= $1 AND day <= $2",
            [from.into(), to.into()],
        ))
        .await?
    {
        stored.insert(
            (row.try_get("", "account_id")?, row.try_get("", "day")?),
            (
                row.try_get("", "zones_max")?,
                row.try_get("", "own_nodes_max")?,
                row.try_get("", "health_checks_max")?,
            ),
        );
    }

    let mut touched = 0;
    for (account, day) in stored.keys().filter(|k| !want.contains_key(*k)) {
        touched += tx
            .execute_raw(statement(
                "DELETE FROM account_usage_days WHERE account_id = $1 AND day = $2",
                [account.clone().into(), (*day).into()],
            ))
            .await?
            .rows_affected();
    }
    let changed: Vec<_> = want
        .iter()
        .filter(|(k, v)| stored.get(*k) != Some(*v))
        .collect();
    let now = now_micros();
    for chunk in changed.chunks(BATCH) {
        let mut tuples = Vec::with_capacity(chunk.len());
        let mut values: Vec<Value> = Vec::with_capacity(chunk.len() * 6);
        for ((account, day), (zones, own_nodes, health_checks)) in chunk {
            let n = values.len();
            tuples.push(format!(
                "(${}, ${}, ${}, ${}, ${}, ${})",
                n + 1,
                n + 2,
                n + 3,
                n + 4,
                n + 5,
                n + 6
            ));
            values.extend([
                account.clone().into(),
                (*day).into(),
                (*zones).into(),
                (*own_nodes).into(),
                (*health_checks).into(),
                now.into(),
            ]);
        }
        let sql = format!(
            "INSERT INTO account_usage_days
                 (account_id, day, zones_max, own_nodes_max, health_checks_max, computed_at)
             VALUES {} ON CONFLICT (account_id, day) DO UPDATE SET
                 zones_max = excluded.zones_max, own_nodes_max = excluded.own_nodes_max,
                 health_checks_max = excluded.health_checks_max,
                 computed_at = excluded.computed_at",
            tuples.join(", ")
        );
        touched += tx
            .execute_raw(sea_orm::Statement::from_sql_and_values(
                sea_orm::DbBackend::Postgres,
                sql,
                values,
            ))
            .await?
            .rows_affected();
    }
    tx.commit().await?;
    Ok(touched)
}

/// The days the job and the route compute again: from [`RECENT_DAYS`]
/// before `today` to `today`.
pub fn recent(today: Date) -> (Date, Date) {
    (today - Duration::days(RECENT_DAYS), today)
}

/// The oldest day kept on `today` ([`RETENTION_DAYS`]).
fn cutoff(today: Date) -> Date {
    today - Duration::days(RETENTION_DAYS)
}

/// Deletes day rows before the cutoff, and change rows before it but each
/// account's newest of them: without it an account whose counts did not
/// change since then would compute as zero. Returns how many rows went.
pub async fn prune(db: &DatabaseConnection, today: Date) -> Result<u64, DbErr> {
    let cutoff = cutoff(today);
    let tx = db.begin().await?;
    let days = tx
        .execute_raw(statement(
            "DELETE FROM account_usage_days WHERE day < $1",
            [cutoff.into()],
        ))
        .await?
        .rows_affected();
    let changes = tx
        .execute_raw(statement(
            "DELETE FROM account_count_changes c WHERE c.at < $1
                 AND c.id < (SELECT max(k.id) FROM account_count_changes k
                             WHERE k.account_id = c.account_id AND k.at < $1)",
            [midnight(cutoff).into()],
        ))
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(days + changes)
}

/// Computes the recent days again and prunes, for the hourly job.
pub async fn job(db: &DatabaseConnection, now: OffsetDateTime) {
    let today = now.date();
    let (from, to) = recent(today);
    match recompute(db, from, to).await {
        Err(e) => tracing::error!("failed to compute the usage days: {e}"),
        Ok(n) if n > 0 => tracing::info!(rows = n, "computed usage days"),
        Ok(_) => {}
    }
    match prune(db, today).await {
        Err(e) => tracing::error!("failed to prune usage: {e}"),
        Ok(n) if n > 0 => tracing::info!(rows = n, "pruned usage"),
        Ok(_) => {}
    }
}

/// `GET /instance/usage?from=YYYY-MM-DD&to=YYYY-MM-DD` (instance only): the
/// highest counts of each account per UTC day, both days included, deleted
/// accounts too, by day and account. The recent days among them are
/// computed again first, so today's row is current; `final` says the day is
/// over.
pub async fn days(
    principal: Principal,
    State(state): State<AppState>,
    RawQuery(query): RawQuery,
) -> Result<Json<UsageDays>, ApiError> {
    principal.instance_only()?;
    let today = OffsetDateTime::now_utc().date();
    let (from, to) = parse_range(query.as_deref())?;
    let (recent_from, recent_to) = recent(today);
    let (a, b) = (from.max(recent_from), to.min(recent_to));
    if a <= b {
        recompute(&state.db, a, b).await?;
    }
    let rows = state
        .db
        .query_all_raw(statement(
            "SELECT account_id, day, zones_max, own_nodes_max, health_checks_max
             FROM account_usage_days
             WHERE day >= $1 AND day <= $2 ORDER BY day, account_id",
            [from.into(), to.into()],
        ))
        .await?;
    let mut days = Vec::with_capacity(rows.len());
    for row in rows {
        let day: Date = row.try_get("", "day")?;
        let count =
            |col: &str| -> Result<u32, DbErr> { Ok(row.try_get::<i32>("", col)?.max(0) as u32) };
        days.push(UsageDay {
            account_id: row.try_get("", "account_id")?,
            day: format_date(day),
            zones_max: count("zones_max")?,
            own_nodes_max: count("own_nodes_max")?,
            health_checks_max: count("health_checks_max")?,
            is_final: day < today,
        });
    }
    Ok(Json(UsageDays { days }))
}

/// `?from=&to=`: both required, `from` not after `to`, at most
/// [`RETENTION_DAYS`] days.
fn parse_range(query: Option<&str>) -> Result<(Date, Date), ApiError> {
    let get = |key: &str| -> Option<&str> {
        query?.split('&').find_map(|p| match p.split_once('=') {
            Some((k, v)) if k == key => Some(v),
            None if p == key => Some(""),
            _ => None,
        })
    };
    let date = |key: &'static str| -> Result<Date, ApiError> {
        get(key)
            .and_then(parse_date)
            .ok_or_else(|| ApiError::bad_request(format!("{key} must be a date (YYYY-MM-DD)")))
    };
    let (from, to) = (date("from")?, date("to")?);
    if from > to {
        return Err(ApiError::bad_request("from must not be after to"));
    }
    if (to - from).whole_days() + 1 > RETENTION_DAYS {
        return Err(ApiError::bad_request(format!(
            "more than {RETENTION_DAYS} days; ask for fewer"
        )));
    }
    Ok((from, to))
}

/// `YYYY-MM-DD`, exactly.
fn parse_date(s: &str) -> Option<Date> {
    let b = s.as_bytes();
    let digits = |r: std::ops::Range<usize>| -> Option<u32> {
        b[r].iter().try_fold(0u32, |n, c| {
            c.is_ascii_digit().then(|| n * 10 + u32::from(c - b'0'))
        })
    };
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let (year, month, day) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let month = Month::try_from(u8::try_from(month).ok()?).ok()?;
    Date::from_calendar_date(year as i32, month, u8::try_from(day).ok()?).ok()
}

/// `YYYY-MM-DD`.
fn format_date(day: Date) -> String {
    format!(
        "{:04}-{:02}-{:02}",
        day.year(),
        u8::from(day.month()),
        day.day()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::{date, datetime};

    fn change(id: i64, at: OffsetDateTime, zones: i32, own_nodes: i32) -> Change {
        Change {
            id,
            at,
            zones,
            own_nodes,
            health_checks: 0,
        }
    }

    fn day(day: Date, zones: i32, own_nodes: i32) -> DayMax {
        DayMax {
            day,
            zones,
            own_nodes,
            health_checks: 0,
        }
    }

    #[test]
    fn health_checks_count_like_the_other_counts() {
        let checks = |id, at, health_checks| Change {
            health_checks,
            ..change(id, at, 0, 0)
        };
        let max = |on, health_checks| DayMax {
            health_checks,
            ..day(on, 0, 0)
        };
        // 6 checks carried in, a peak of 9 inside the 20th, then 2; all
        // deleted on the 22nd: counted that day, gone after.
        let changes = [
            checks(1, datetime!(2026-11-18 12:00 UTC), 6),
            checks(2, datetime!(2026-11-20 08:00 UTC), 9),
            checks(3, datetime!(2026-11-20 09:00 UTC), 2),
            checks(4, datetime!(2026-11-22 10:00 UTC), 0),
        ];
        assert_eq!(
            day_maxima(&changes, date!(2026 - 11 - 19), date!(2026 - 11 - 23)),
            [
                max(date!(2026 - 11 - 19), 6),
                max(date!(2026 - 11 - 20), 9),
                max(date!(2026 - 11 - 21), 2),
                max(date!(2026 - 11 - 22), 2),
            ]
        );
    }

    #[test]
    fn the_count_before_midnight_carries_in() {
        let changes = [change(1, datetime!(2026-11-19 23:59:59 UTC), 3, 1)];
        assert_eq!(
            day_maxima(&changes, date!(2026 - 11 - 19), date!(2026 - 11 - 21)),
            [
                day(date!(2026 - 11 - 19), 3, 1),
                day(date!(2026 - 11 - 20), 3, 1),
                day(date!(2026 - 11 - 21), 3, 1),
            ]
        );
        // A change at 00:00 belongs to that day, not the one before.
        let changes = [change(1, datetime!(2026-11-20 00:00 UTC), 2, 0)];
        assert_eq!(
            day_maxima(&changes, date!(2026 - 11 - 19), date!(2026 - 11 - 20)),
            [day(date!(2026 - 11 - 20), 2, 0)]
        );
    }

    #[test]
    fn a_peak_inside_a_day_counts() {
        let changes = [
            change(1, datetime!(2026-11-18 12:00 UTC), 1, 0),
            change(2, datetime!(2026-11-20 08:00 UTC), 5, 0),
            change(3, datetime!(2026-11-20 09:00 UTC), 1, 2),
            change(4, datetime!(2026-11-20 10:00 UTC), 1, 0),
        ];
        assert_eq!(
            day_maxima(&changes, date!(2026 - 11 - 19), date!(2026 - 11 - 21)),
            [
                day(date!(2026 - 11 - 19), 1, 0),
                day(date!(2026 - 11 - 20), 5, 2),
                day(date!(2026 - 11 - 21), 1, 0),
            ]
        );
    }

    #[test]
    fn zero_days_are_left_out() {
        assert!(day_maxima(&[], date!(2026 - 11 - 19), date!(2026 - 11 - 21)).is_empty());
        // Deleted on the 20th: counted that day, gone after.
        let changes = [
            change(1, datetime!(2026-11-18 12:00 UTC), 2, 1),
            change(2, datetime!(2026-11-20 12:00 UTC), 0, 0),
        ];
        assert_eq!(
            day_maxima(&changes, date!(2026 - 11 - 19), date!(2026 - 11 - 21)),
            [
                day(date!(2026 - 11 - 19), 2, 1),
                day(date!(2026 - 11 - 20), 2, 1)
            ]
        );
        // Changes after the days do not count.
        let later = [change(1, datetime!(2026-11-22 00:00 UTC), 4, 4)];
        assert!(day_maxima(&later, date!(2026 - 11 - 19), date!(2026 - 11 - 21)).is_empty());
    }

    #[test]
    fn the_last_change_before_a_day_is_the_one_with_the_highest_id() {
        // The clock went back: id 2 is the later change though its time is
        // earlier.
        let changes = [
            change(2, datetime!(2026-11-19 10:00 UTC), 1, 0),
            change(1, datetime!(2026-11-19 11:00 UTC), 7, 3),
        ];
        assert_eq!(
            day_maxima(&changes, date!(2026 - 11 - 20), date!(2026 - 11 - 20)),
            [day(date!(2026 - 11 - 20), 1, 0)]
        );
    }

    /// The change rows [`prune`] keeps: those since the cutoff and each
    /// account's newest before it.
    fn kept(changes: &[Change], cutoff: Date) -> Vec<Change> {
        let start = midnight(cutoff);
        let newest_before = changes.iter().filter(|c| c.at < start).map(|c| c.id).max();
        changes
            .iter()
            .filter(|c| c.at >= start || Some(c.id) == newest_before)
            .cloned()
            .collect()
    }

    #[test]
    fn pruning_keeps_the_days_since_the_cutoff() {
        let today = date!(2026 - 11 - 22);
        let cutoff = cutoff(today);
        assert_eq!(cutoff, date!(2025 - 10 - 18));
        let start = midnight(cutoff);
        // Stable for more than a year, then one change.
        let changes = [
            change(1, start - Duration::days(500), 10, 0),
            change(2, start - Duration::days(450), 30, 2),
            change(3, start + Duration::days(300), 31, 2),
        ];
        let kept = kept(&changes, cutoff);
        assert_eq!(kept.iter().map(|c| c.id).collect::<Vec<_>>(), [2, 3]);
        assert_eq!(
            day_maxima(&kept, cutoff, today),
            day_maxima(&changes, cutoff, today)
        );
        // Without the newest change before the cutoff the account would
        // count as zero until its next change.
        let without: Vec<Change> = kept.into_iter().filter(|c| c.id != 2).collect();
        assert!(day_maxima(&without, cutoff, cutoff).is_empty());
    }

    #[test]
    fn ranges() {
        let ok = |q| parse_range(Some(q)).unwrap();
        assert_eq!(
            ok("from=2026-11-01&to=2026-11-21"),
            (date!(2026 - 11 - 01), date!(2026 - 11 - 21))
        );
        assert_eq!(
            ok("to=2026-11-21&from=2026-11-21"),
            (date!(2026 - 11 - 21), date!(2026 - 11 - 21))
        );
        assert_eq!(
            ok("from=2025-10-18&to=2026-11-21"),
            (date!(2025 - 10 - 18), date!(2026 - 11 - 21)),
            "400 days"
        );
        for (q, msg) in [
            ("", "from must be a date (YYYY-MM-DD)"),
            ("to=2026-11-21", "from must be a date (YYYY-MM-DD)"),
            ("from=2026-11-21", "to must be a date (YYYY-MM-DD)"),
            ("from=2026-11-21&to=", "to must be a date (YYYY-MM-DD)"),
            (
                "from=2026-11-1&to=2026-11-21",
                "from must be a date (YYYY-MM-DD)",
            ),
            (
                "from=2026-02-30&to=2026-11-21",
                "from must be a date (YYYY-MM-DD)",
            ),
            (
                "from=2026-11-21&to=2026-13-01",
                "to must be a date (YYYY-MM-DD)",
            ),
            (
                "from=+026-11-21&to=2026-11-21",
                "from must be a date (YYYY-MM-DD)",
            ),
            ("from=2026-11-22&to=2026-11-21", "from must not be after to"),
            (
                "from=2025-10-17&to=2026-11-21",
                "more than 400 days; ask for fewer",
            ),
        ] {
            assert_eq!(parse_range(Some(q)).unwrap_err().message, msg, "{q}");
        }
        assert_eq!(
            parse_range(None).unwrap_err().message,
            "from must be a date (YYYY-MM-DD)"
        );
        assert_eq!(format_date(date!(2026 - 01 - 05)), "2026-01-05");
    }

    #[test]
    fn causes() {
        assert_eq!(Cause::NodeRegister.as_str(), "node_register");
        assert_eq!(Cause::AccountDelete.as_str(), "account_delete");
        assert_eq!(Cause::HealthCheckCreate.as_str(), "health_check_create");
        assert_eq!(Cause::HealthCheckDelete.as_str(), "health_check_delete");
        assert_eq!(Cause::ZoneMoveOut.as_str(), "zone_move_out");
        assert_eq!(Cause::ZoneMoveIn.as_str(), "zone_move_in");
    }
}
