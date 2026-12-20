//! The control plane starts on production's schema and on an empty
//! database, and leaves both with production's schema.

use miggidns_e2e::{ControlPlane, Schema, TestDb};

/// Lines of production's schema the control plane may drop, rename or add:
/// the drift m20261120_234826 cleans up, and its own migrations
/// (bookkeeping, API tokens, no users, usage, the records index). Everything
/// else must be exactly as production has it.
fn known_drift(line: &str) -> bool {
    schema_drift(line)
        // sea-orm-migration's table.
        || line.contains("seaql_migrations")
        // m20261120_234827: API tokens.
        || line.contains("api_tokens")
        || without_users(line)
        // m20261122_121440: the accounts' count changes and usage days.
        || line.contains("account_count_changes")
        || line.contains("account_usage_days")
        // m20261127_121500: records by zone and name.
        || line.contains("idx_records_zone_id_name")
        // m20261128_120000: the audit log.
        || line.contains("audit_log")
        // m20261128_150000: secondary zones and zone transfers.
        || line.contains("zone_secondaries")
        || line.contains("zone_transfers")
        || line.starts_with("column zones.kind ")
        || line.contains("zones_kind_not_null")
        // m20261129_090000: the accounts' standings.
        || line.contains("account_standings")
        // m20261129_093000_health: health checks, weights and checks of records.
        || line.contains("health_checks")
        || line.contains("health_states")
        || line.contains("health_views")
        || line.starts_with("column records.weight ")
        || line.starts_with("column records.health_check_id ")
        || line.contains("records_weight_not_null")
        || line.contains("idx_records_health_check_id")
        // m20261212_230000: the pools' name servers.
        || line.starts_with("column pools.nameservers ")
        || line.contains("pools_nameservers_not_null")
        // m20261213_120000: zones.multi_provider.
        || line.starts_with("column zones.multi_provider ")
        || line.contains("zones_multi_provider_not_null")
}

/// What m20261120_235913 removes: the tables of users, their sessions, links,
/// invites, the sign-up setting and members, and the accounts' owners (all the
/// API gateway's).
fn without_users(line: &str) -> bool {
    const TABLES: [&str; 6] = [
        "account_users",
        "email_tokens",
        "instance_settings",
        "invites",
        "sessions",
        "users",
    ];
    TABLES.iter().any(|t| {
        line.starts_with(&format!("column {t}."))
            || line.starts_with(&format!("constraint {t} "))
            || line.contains(&format!(" ON public.{t} "))
    }) || line.starts_with("sequence instance_settings_id_seq ")
        || line.starts_with("column accounts.owner_id ")
        || line.starts_with("constraint accounts fk_accounts_owner ")
        || line.starts_with("constraint accounts accounts_owner_id_not_null ")
}

/// What production's schema has and a new database does not get
/// (m20261120_234826 removes it).
fn schema_drift(line: &str) -> bool {
    // A column older databases still have; no code reads or writes it.
    line.starts_with("column nodes.connection_ip ")
        // changes.account_id became pool_id; Postgres kept the NOT NULL
        // constraint's old name (changes_account_id_not_null).
        || (line.starts_with("constraint changes ") && line.ends_with(" NOT NULL pool_id"))
}

/// The control plane answers `/healthz` under `prefix` (the root or `/api`),
/// and no `/instance` (it has no users: the gateway answers that).
async fn assert_answers(cp: &ControlPlane, prefix: &str) {
    let (status, body) = cp.get(&format!("{prefix}/healthz")).await.unwrap();
    assert_eq!(status, 200, "{body}");
    assert!(body.starts_with(r#"{"ok":true,"version":""#), "{body}");
    let (status, body) = cp.get(&format!("{prefix}/instance")).await.unwrap();
    assert_eq!((status, body.as_str()), (404, "404 page not found\n"));
}

fn assert_production_schema(got: &Schema, baseline: &Schema) {
    let missing: Vec<&str> = baseline
        .minus(got)
        .into_iter()
        .filter(|l| !known_drift(l))
        .collect();
    let extra: Vec<&str> = got
        .minus(baseline)
        .into_iter()
        .filter(|l| !known_drift(l))
        .collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "schema differs from production's\nmissing:\n  {}\nextra:\n  {}",
        missing.join("\n  "),
        extra.join("\n  ")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn starts_on_production_schema_and_again() {
    let db = TestDb::baseline().await;
    let baseline = db.schema().await;
    assert!(
        baseline.0.len() > 100,
        "baseline has {} lines",
        baseline.0.len()
    );

    let mut cp = ControlPlane::start(&db).await;
    assert_answers(&cp, "").await;

    cp.restart().await;
    assert_answers(&cp, "/api").await;
    assert_production_schema(&db.schema().await, &baseline);
    // m20261120_235913 drops the users and sessions tables.
    let left: Vec<String> = db
        .schema()
        .await
        .0
        .into_iter()
        .filter(|l| without_users(l))
        .collect();
    assert!(left.is_empty(), "left of the users' tables: {left:?}");
    assert!(
        baseline.0.iter().filter(|l| without_users(l)).count() > 20,
        "production's schema has them"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn makes_production_schema_on_empty_database() {
    let db = TestDb::empty().await;
    let cp = ControlPlane::start(&db).await;
    assert_answers(&cp, "/api").await;

    let baseline = TestDb::baseline().await.schema().await;
    assert_production_schema(&db.schema().await, &baseline);
}

/// Production's database and an empty one end up with the same schema: what
/// the control plane migrates and what it makes agree, its own migrations
/// included (only the drift m20261120_234826 removes may differ).
#[tokio::test(flavor = "multi_thread")]
async fn same_schema_from_production_and_from_empty() {
    let (from_production, from_empty) = (TestDb::baseline().await, TestDb::empty().await);
    let pg = from_production.client().await;
    pg.batch_execute(
        "INSERT INTO users (id) VALUES ('owner');
         INSERT INTO accounts (id, owner_id) VALUES ('account', 'owner');
         INSERT INTO zones (id, name, account_id, serial, created_at)
             VALUES ('zone', 'example.com', 'account', 42, now());
         INSERT INTO records (id, zone_id, name, type, ttl, data, created_at) VALUES
             ('apex', 'zone', 'Example.COM.', 1, 300, '192.0.2.1', now()),
             ('host', 'zone', 'WWW.Example.COM.', 1, 600, '192.0.2.2', now());",
    )
    .await
    .unwrap();
    let _a = ControlPlane::start(&from_production).await;
    let _b = ControlPlane::start(&from_empty).await;
    async fn migrations(db: &TestDb) -> Vec<String> {
        db.client()
            .await
            .query("SELECT version FROM seaql_migrations ORDER BY version", &[])
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.get(0))
            .collect()
    }
    let fresh = migrations(&from_empty).await;
    assert!(!fresh.is_empty());
    assert_eq!(migrations(&from_production).await, fresh);

    // Legacy absolute names become relative, preserving record identity and
    // data.
    let rows = pg
        .query(
            "SELECT r.id, r.name, r.ttl, r.data FROM records r
             JOIN zones z ON z.id = r.zone_id JOIN accounts a ON a.id = z.account_id
             WHERE a.id = 'account' AND z.id = 'zone' AND z.name = 'example.com'
                 AND z.serial = 42 AND r.type = 1 ORDER BY r.id",
            &[],
        )
        .await
        .unwrap();
    let records: Vec<(&str, &str, i64, &str)> = rows
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
        .collect();
    assert_eq!(
        records,
        [
            ("apex", "@", 300, "192.0.2.1"),
            ("host", "www", 600, "192.0.2.2")
        ]
    );
    let (a, b) = (from_production.schema().await, from_empty.schema().await);
    let differ = |x: &Schema, y: &Schema| -> Vec<String> {
        x.minus(y)
            .into_iter()
            .filter(|l| !schema_drift(l))
            .map(String::from)
            .collect()
    };
    let (only_a, only_b) = (differ(&a, &b), differ(&b, &a));
    assert!(
        only_a.is_empty() && only_b.is_empty(),
        "only from production:\n  {}\nonly from empty:\n  {}",
        only_a.join("\n  "),
        only_b.join("\n  ")
    );
}

/// A database that recorded the first migrations under their numbered names
/// (m0001 to m0005) starts, and has their timestamped names after, each once.
#[tokio::test(flavor = "multi_thread")]
async fn renames_numbered_migrations() {
    let db = TestDb::empty().await;
    let mut cp = ControlPlane::start(&db).await;
    cp.stop().await;
    let pg = db.client().await;
    let count = || async {
        pg.query_one("SELECT count(*) FROM seaql_migrations", &[])
            .await
            .unwrap()
            .get::<_, i64>(0)
    };
    let before = count().await;
    pg.batch_execute(
        "UPDATE seaql_migrations SET version = 'm0001_baseline'
             WHERE version = 'm20261120_234825_baseline';
         UPDATE seaql_migrations SET version = 'm0002_schema_drift'
             WHERE version = 'm20261120_234826_schema_drift';
         UPDATE seaql_migrations SET version = 'm0003_api_tokens'
             WHERE version = 'm20261120_234827_api_tokens';
         UPDATE seaql_migrations SET version = 'm0004_without_users'
             WHERE version = 'm20261120_235913_without_users';
         UPDATE seaql_migrations SET version = 'm0005_usage'
             WHERE version = 'm20261122_121440_usage'",
    )
    .await
    .unwrap();

    cp.start_again().await;
    assert_answers(&cp, "/api").await;
    let numbered = pg
        .query(
            "SELECT version FROM seaql_migrations WHERE version LIKE 'm000%'",
            &[],
        )
        .await
        .unwrap();
    assert!(numbered.is_empty(), "numbered names left");
    let renamed = pg
        .query_one(
            "SELECT count(*) FROM seaql_migrations WHERE version IN (
                 'm20261120_234825_baseline', 'm20261120_234826_schema_drift',
                 'm20261120_234827_api_tokens', 'm20261120_235913_without_users',
                 'm20261122_121440_usage')",
            &[],
        )
        .await
        .unwrap()
        .get::<_, i64>(0);
    assert_eq!(renamed, 5);
    assert_eq!(count().await, before, "no migration ran again");
}

/// `/healthz` says whether the control plane's database answers.
#[tokio::test(flavor = "multi_thread")]
async fn healthz_follows_the_database() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    db.allow_connections(false).await;
    let started = std::time::Instant::now();
    let (status, body) = cp.get("/healthz").await.unwrap();
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("the database does not answer"), "{body}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "answered after {:?}",
        started.elapsed()
    );
    assert!(
        cp.log()
            .contains("health check: the database does not answer")
    );
    assert!(cp.log().contains("postgres_probe_us="));
    db.allow_connections(true).await;
    let (status, body) = cp.get("/api/healthz").await.unwrap();
    assert_eq!(status, 200, "{body}");
}
