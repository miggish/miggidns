//! What billing counts, from the outside: every change of an account's
//! zones, own nodes and health checks is logged with the counts after it,
//! and
//! `GET /instance/usage` answers each account's highest counts per UTC day, for
//! instance admins only. Deleted accounts keep theirs; old rows are pruned
//! but each account's last count before the cutoff.
//!
//! The day counts of past days come from change rows written here with past
//! times: the control plane computes them from its log alone.

use std::time::Duration;

use miggidns_api::types::{
    HealthCheckKind, NewHealthCheck, NewSetupKey, NewZone, PromotePool, UsageDay,
};
use miggidns_e2e::{ControlPlane, Instance, Node, Session, TestDb, api_error, require_direct};
use time::{Date, OffsetDateTime};

/// Today, UTC.
fn today() -> Date {
    OffsetDateTime::now_utc().date()
}

/// `n` days before today.
fn days_ago(n: i64) -> Date {
    today() - time::Duration::days(n)
}

/// The change rows of `account`, oldest first: (cause, zones, own nodes).
async fn changes(db: &TestDb, account: &str) -> Vec<(String, i32, i32)> {
    db.client()
        .await
        .query(
            "SELECT cause, zones, own_nodes FROM account_count_changes
             WHERE account_id = $1 ORDER BY id",
            &[&account],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect()
}

/// Appends a change row of `account` at `at` (`YYYY-MM-DD HH:MM`, UTC).
async fn log(db: &TestDb, account: &str, at: &str, zones: i32, own_nodes: i32) {
    db.client()
        .await
        .execute(
            "INSERT INTO account_count_changes (account_id, at, zones, own_nodes, cause)
             VALUES ($1, ($2::text || ':00+00')::timestamptz, $3, $4, 'zone_create')",
            &[&account, &at, &zones, &own_nodes],
        )
        .await
        .unwrap();
}

/// The day rows of `account` as the route answers them from `from` to today:
/// (day, zones, own nodes, final).
async fn usage(instance: &Instance, account: &str, from: Date) -> Vec<(String, u32, u32, bool)> {
    instance
        .instance_admin
        .usage(&from.to_string(), &today().to_string())
        .await
        .unwrap()
        .days
        .into_iter()
        .filter(|d| d.account_id == account)
        .map(|d| (d.day, d.zones_max, d.own_nodes_max, d.is_final))
        .collect()
}

/// Today's row of `account`: (zones, own nodes).
async fn today_of(instance: &Instance, account: &str) -> (u32, u32) {
    let days = usage(instance, account, today()).await;
    assert_eq!(days.len(), 1, "{days:?}");
    assert_eq!(days[0].0, today().to_string());
    assert!(!days[0].3, "today is not final");
    (days[0].1, days[0].2)
}

/// Someone's account `other` and a join token for its own pool.
async fn account_with_key(cp: &ControlPlane, instance: &Instance) -> (Session, String, String) {
    let (bea, other) = instance.other_account(cp, "bea", "other").await;
    let token = bea
        .client
        .create_setup_key(
            &other.id,
            &NewSetupKey {
                name: "e2e".into(),
                ..NewSetupKey::default()
            },
        )
        .await
        .unwrap()
        .join_token;
    (bea, other.id, token)
}

async fn create_zone(session: &Session, account: &str, name: &str) {
    session
        .client
        .create_zone(account, &NewZone { name: name.into() })
        .await
        .unwrap();
}

/// A new node registered with `token` (not started: registered nodes count).
fn register(token: &str, name: &str) -> Node {
    let node = Node::new();
    node.register(token, name);
    node
}

#[tokio::test(flavor = "multi_thread")]
async fn zones_and_nodes_are_counted() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (bea, account, token) = account_with_key(&cp, &instance).await;

    create_zone(&bea, &account, "a.example").await;
    create_zone(&bea, &account, "b.example").await;
    bea.client.delete_zone(&account, "a.example").await.unwrap();
    // The day keeps the most zones, not the last count.
    assert_eq!(today_of(&instance, &account).await, (2, 0));

    let one = register(&token, "rs1");
    let two = register(&token, "rs2");
    bea.client.delete_node(&account, &one.id()).await.unwrap();
    // Another account's node is not found and logs nothing.
    assert_eq!(
        api_error(
            instance
                .admin
                .client
                .delete_node(&instance.account.id, &two.id())
                .await
        ),
        (404, "Node not found".into())
    );
    assert_eq!(
        changes(&db, &account).await,
        [
            ("zone_create".into(), 1, 0),
            ("zone_create".into(), 2, 0),
            ("zone_delete".into(), 1, 0),
            ("node_register".into(), 1, 1),
            ("node_register".into(), 1, 2),
            ("node_delete".into(), 1, 1),
        ]
    );
    assert_eq!(today_of(&instance, &account).await, (2, 2));
    // The account main had no zone and no node: no change, no day row.
    assert!(changes(&db, &instance.account.id).await.is_empty());
    assert!(
        usage(&instance, &instance.account.id, days_ago(3))
            .await
            .is_empty()
    );

    // Asking again changes nothing, not even when the rows were computed.
    let rows = || async {
        db.client()
            .await
            .query(
                "SELECT account_id, day::text, zones_max, own_nodes_max, computed_at::text
                 FROM account_usage_days ORDER BY account_id, day",
                &[],
            )
            .await
            .unwrap()
            .iter()
            .map(|r| {
                let row: (String, String, i32, i32, String) =
                    (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4));
                row
            })
            .collect::<Vec<_>>()
    };
    let before = rows().await;
    assert_eq!(before.len(), 1, "{before:?}");
    let answer = instance
        .instance_admin
        .usage(&days_ago(3).to_string(), &today().to_string())
        .await
        .unwrap();
    assert_eq!(rows().await, before);
    assert_eq!(
        instance
            .instance_admin
            .usage(&days_ago(3).to_string(), &today().to_string())
            .await
            .unwrap(),
        answer
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn promoting_a_pool_takes_its_nodes_off_the_account() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (bea, account, token) = account_with_key(&cp, &instance).await;
    create_zone(&bea, &account, "example.com").await;
    let _node = register(&token, "rs1");
    let own = bea.client.list_pools(&account).await.unwrap()[0].id.clone();
    instance
        .instance_admin
        .promote_pool(&PromotePool {
            pool_id: own,
            name: "shared-1".into(),
        })
        .await
        .unwrap();
    assert_eq!(
        changes(&db, &account).await,
        [
            ("zone_create".into(), 1, 0),
            ("node_register".into(), 1, 1),
            ("pool_promote".into(), 1, 0),
        ]
    );
    // A node of the instance's pool counts for nobody: the key moved to the
    // account's new pool, so the next one counts again.
    let _late = register(&token, "rs2");
    assert_eq!(
        changes(&db, &account).await.last().unwrap(),
        &("node_register".into(), 1, 1)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_account_keeps_its_usage() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (bea, account, token) = account_with_key(&cp, &instance).await;
    create_zone(&bea, &account, "example.com").await;
    let _node = register(&token, "rs1");
    instance
        .instance_admin
        .delete_account(&account)
        .await
        .unwrap();
    assert_eq!(
        changes(&db, &account).await,
        [
            ("zone_create".into(), 1, 0),
            ("node_register".into(), 1, 1),
            ("account_delete".into(), 0, 0),
        ]
    );
    // Counted today still; from tomorrow on nothing.
    assert_eq!(today_of(&instance, &account).await, (1, 1));
}

/// The change rows of `account` with its health checks, oldest first:
/// (cause, health checks).
async fn check_changes(db: &TestDb, account: &str) -> Vec<(String, i32)> {
    db.client()
        .await
        .query(
            "SELECT cause, health_checks FROM account_count_changes
             WHERE account_id = $1 ORDER BY id",
            &[&account],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn health_checks_are_counted() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (bea, account, _token) = account_with_key(&cp, &instance).await;
    let check = |name: &str| NewHealthCheck {
        name: name.into(),
        kind: HealthCheckKind::Http,
        target: "http://health.example.com/".into(),
        expect_status: 0,
        expect_body: String::new(),
        interval: 0,
        timeout: 0,
        threshold: 0,
    };
    let web = bea
        .client
        .create_health_check(&account, &check("web"))
        .await
        .unwrap();
    bea.client
        .create_health_check(&account, &check("api"))
        .await
        .unwrap();
    bea.client
        .delete_health_check(&account, &web.id)
        .await
        .unwrap();
    assert_eq!(
        check_changes(&db, &account).await,
        [
            ("health_check_create".into(), 1),
            ("health_check_create".into(), 2),
            ("health_check_delete".into(), 1),
        ]
    );
    // The day keeps the most checks; an account with checks alone has a row.
    let days: Vec<UsageDay> = instance
        .instance_admin
        .usage(&today().to_string(), &today().to_string())
        .await
        .unwrap()
        .days
        .into_iter()
        .filter(|d| d.account_id == account)
        .collect();
    assert_eq!(days.len(), 1, "{days:?}");
    assert_eq!(
        (
            days[0].zones_max,
            days[0].own_nodes_max,
            days[0].health_checks_max
        ),
        (0, 0, 2)
    );
    // A deleted account's checks go with it: its last change counts none.
    instance
        .instance_admin
        .delete_account(&account)
        .await
        .unwrap();
    assert_eq!(
        check_changes(&db, &account).await.last(),
        Some(&("account_delete".into(), 0))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn days_come_from_the_log() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let account = "acct-from-the-log";
    let at = |n: i64, time: &str| format!("{} {time}", days_ago(n));
    // Before the days computed again: carried into them.
    log(&db, account, &at(5, "12:00"), 4, 0).await;
    // A peak, then down again.
    log(&db, account, &at(2, "10:00"), 9, 1).await;
    log(&db, account, &at(2, "11:00"), 2, 0).await;
    // The clock went back: the later change (by id) has the earlier time,
    // and it is the count carried into today.
    log(&db, account, &at(1, "23:00"), 6, 0).await;
    log(&db, account, &at(1, "22:00"), 3, 0).await;
    // Stored rows the log does not back are replaced or go: a wrong count
    // in a recent day, and a row of an account at zero. Older days stay.
    let pg = db.client().await;
    for (who, n, zones) in [(account, 2, 99), ("acct-stray", 1, 5), ("acct-stray", 6, 5)] {
        pg.execute(
            "INSERT INTO account_usage_days (account_id, day, zones_max, own_nodes_max, computed_at)
             VALUES ($1, $2::text::date, $3, 0, now())",
            &[&who, &days_ago(n).to_string(), &zones],
        )
        .await
        .unwrap();
    }
    let day = |n: i64, zones: u32, nodes: u32| (days_ago(n).to_string(), zones, nodes, n > 0);
    assert_eq!(
        usage(&instance, "acct-stray", days_ago(10)).await,
        [day(6, 5, 0)]
    );
    assert_eq!(
        usage(&instance, account, days_ago(10)).await,
        [
            // Days before today - 3 are never computed again (here: never
            // computed at all).
            day(3, 4, 0),
            day(2, 9, 1),
            day(1, 6, 0),
            day(0, 3, 0),
        ]
    );
    // A change today replaces today's row.
    log(&db, account, &format!("{} 00:00", today()), 8, 0).await;
    assert_eq!(today_of(&instance, account).await, (8, 0));
    // Only the days asked for, ordered by day, then account.
    log(&db, "acct-a", &at(5, "12:00"), 1, 0).await;
    let answer = instance
        .instance_admin
        .usage(&days_ago(2).to_string(), &days_ago(1).to_string())
        .await
        .unwrap()
        .days;
    let keys: Vec<(&str, &str)> = answer
        .iter()
        .map(|d: &UsageDay| (d.day.as_str(), d.account_id.as_str()))
        .collect();
    let (two, one) = (days_ago(2).to_string(), days_ago(1).to_string());
    assert_eq!(
        keys,
        [
            (two.as_str(), "acct-a"),
            (two.as_str(), account),
            (one.as_str(), "acct-a"),
            (one.as_str(), account),
        ]
    );
    assert!(answer.iter().all(|d| d.is_final));
}

#[tokio::test(flavor = "multi_thread")]
async fn old_rows_are_pruned_but_the_last_count() {
    require_direct();
    let db = TestDb::new().await;
    let mut cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let at = |n: i64| format!("{} 12:00", days_ago(n));
    // Stable for more than a year at 7 zones.
    log(&db, "acct-old", &at(500), 1, 0).await;
    log(&db, "acct-old", &at(450), 7, 2).await;
    log(&db, "acct-recent", &at(10), 2, 0).await;
    let pg = db.client().await;
    for n in [402, 401, 400, 399] {
        pg.execute(
            "INSERT INTO account_usage_days (account_id, day, zones_max, own_nodes_max, computed_at)
             VALUES ('acct-old', $1::text::date, 7, 2, now())",
            &[&days_ago(n).to_string()],
        )
        .await
        .unwrap();
    }
    // The job runs when the control plane starts, then every hour.
    cp.restart().await;
    let count = || async {
        pg.query_one(
            "SELECT count(*) FROM account_count_changes WHERE account_id = 'acct-old'",
            &[],
        )
        .await
        .unwrap()
        .get::<_, i64>(0)
    };
    let started = std::time::Instant::now();
    while count().await != 1 {
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "not pruned:\n{}",
            cp.log()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        changes(&db, "acct-old").await,
        [("zone_create".into(), 7, 2)]
    );
    assert_eq!(
        changes(&db, "acct-recent").await,
        [("zone_create".into(), 2, 0)]
    );
    let days: Vec<String> = pg
        .query(
            "SELECT day::text FROM account_usage_days
             WHERE account_id = 'acct-old' AND day < $1::text::date ORDER BY day",
            &[&days_ago(3).to_string()],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(days, [days_ago(400).to_string(), days_ago(399).to_string()]);
    // Still counted: the last count before the cutoff carries in.
    assert_eq!(today_of(&instance, "acct-old").await, (7, 2));
}

#[tokio::test(flavor = "multi_thread")]
async fn instance_only_and_bad_ranges() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let range = (today().to_string(), today().to_string());
    assert_eq!(
        api_error(instance.admin.client.usage(&range.0, &range.1).await),
        (403, "Forbidden".into())
    );
    let (status, body) = cp
        .get_as("/instance/usage?from=x", &instance.admin.token)
        .await
        .unwrap();
    assert_eq!(
        (status, body.as_str()),
        (403, r#"{"error":{"message":"Forbidden","status":403}}"#)
    );
    let (status, _) = cp.get("/instance/usage").await.unwrap();
    assert_eq!(status, 401);

    let admin = &instance.instance_admin;
    for (from, to, message) in [
        ("", "2026-11-21", "from must be a date (YYYY-MM-DD)"),
        ("2026-11-21", "21.11.2026", "to must be a date (YYYY-MM-DD)"),
        ("2026-11-22", "2026-11-21", "from must not be after to"),
        (
            "2025-10-17",
            "2026-11-21",
            "more than 400 days; ask for fewer",
        ),
    ] {
        assert_eq!(
            api_error(admin.usage(from, to).await),
            (400, message.into()),
            "{from} {to}"
        );
    }
    let token = cp.admin_token().await;
    let (status, body) = cp.get_as("/api/instance/usage", &token).await.unwrap();
    assert_eq!(
        (status, body.as_str()),
        (
            400,
            r#"{"error":{"message":"from must be a date (YYYY-MM-DD)","status":400}}"#
        )
    );
    // 400 days is fine, and an empty answer is an empty list.
    let (status, body) = cp
        .get_as("/instance/usage?from=2020-01-01&to=2021-02-03", &token)
        .await
        .unwrap();
    assert_eq!((status, body.as_str()), (200, r#"{"days":[]}"#));
}

/// The migration starts every account there is with its counts: its zones,
/// and the nodes of the pools it owns, not those of the instance's pools.
#[tokio::test(flavor = "multi_thread")]
async fn the_migration_seeds_every_account() {
    require_direct();
    let db = TestDb::baseline().await;
    db.client()
        .await
        .batch_execute(
            "INSERT INTO users (id, email) VALUES ('u1', 'u1@e2e.test');
             INSERT INTO accounts (id, name, created_at, owner_id)
                 VALUES ('acc-a', 'a', now(), 'u1'), ('acc-b', 'b', now(), 'u1');
             INSERT INTO pools (id, name, owner_account_id, created_at)
                 VALUES ('pool-a', 'a', 'acc-a', now()), ('pool-b', 'b', 'acc-b', now()),
                        ('pool-shared', 'shared', NULL, now());
             INSERT INTO nodes (id, name, pool_id, created_at)
                 VALUES ('n1', 'n1', 'pool-a', now()), ('n2', 'n2', 'pool-shared', now());
             INSERT INTO zones (id, name, account_id, serial, created_at)
                 VALUES ('z1', 'a.example', 'acc-a', 1, now()),
                        ('z2', 'b.example', 'acc-a', 1, now());",
        )
        .await
        .unwrap();
    let cp = ControlPlane::start(&db).await;
    assert_eq!(changes(&db, "acc-a").await, [("seed".into(), 2, 1)]);
    assert_eq!(changes(&db, "acc-b").await, [("seed".into(), 0, 0)]);
    let admin = cp.client().with_token(cp.admin_token().await);
    let days = admin
        .usage(&today().to_string(), &today().to_string())
        .await
        .unwrap()
        .days;
    assert_eq!(days.len(), 1, "no row for an account at zero: {days:?}");
    assert_eq!(
        (
            days[0].account_id.as_str(),
            days[0].zones_max,
            days[0].own_nodes_max
        ),
        ("acc-a", 2, 1)
    );
}
