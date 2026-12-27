//! Concurrent writes of one account against each other and against the
//! deletion of the account: they run one at a time, a write that comes
//! after the delete is a 404, never a 500, and nothing of the account is
//! left behind. One account's burst of writes does not hold up another
//! account or the health check.

use std::time::{Duration, Instant};

use miggidns_api::{
    Error,
    types::{
        NewApiToken, NewRecord, NewSetupKey, NewTsigKey, NewZone, PromotePool, RecordType,
        TokenScope,
    },
};
use miggidns_e2e::{ControlPlane, Instance, Node, TestDb};
use tokio::task::JoinSet;

/// The status of an answer: 200 for any success, else the error's status.
/// No answer at all fails the test.
fn status<T>(what: &str, result: &Result<T, Error>) -> u16 {
    match result {
        Ok(_) => 200,
        Err(Error::Api { status, .. }) => *status,
        Err(e) => panic!("{what}: no answer: {e}"),
    }
}

/// Fails on any 5xx in `results`, naming what got it.
#[track_caller]
fn no_server_errors(results: &[(String, u16)]) {
    let bad: Vec<_> = results.iter().filter(|(_, s)| *s >= 500).collect();
    assert!(bad.is_empty(), "server errors: {bad:?}");
}

/// Deleting an account while zones, records, TSIG keys, setup keys and API
/// tokens are being made in it: the delete goes through, each create
/// either lands before it (and goes with the account) or is a 404 after
/// it.
#[tokio::test(flavor = "multi_thread")]
async fn account_delete_racing_creates() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = instance.instance_admin.clone();
    let pg = db.client().await;

    for round in 0..8 {
        let account = admin
            .create_account_for(&format!("del{round}"))
            .await
            .unwrap()
            .id;
        let zone = format!("d{round}.example");
        admin
            .create_zone(&account, &NewZone { name: zone.clone() })
            .await
            .unwrap();
        let mut jobs: JoinSet<(String, u16)> = JoinSet::new();
        for i in 0..12 {
            let (c, a, z) = (admin.clone(), account.clone(), zone.clone());
            jobs.spawn(async move {
                let name = format!("n{i}.{z}");
                let r = c.create_zone(&a, &NewZone { name }).await;
                ("zone".into(), status("zone", &r))
            });
            let (c, a, z) = (admin.clone(), account.clone(), zone.clone());
            jobs.spawn(async move {
                let record = NewRecord {
                    name: format!("w{i}"),
                    record_type: RecordType::A,
                    ttl: 60,
                    data: "192.0.2.1".into(),
                    weight: 0,
                    health_check: None,
                };
                let r = c.create_record(&a, &z, &record).await;
                ("record".into(), status("record", &r))
            });
            let (c, a, z) = (admin.clone(), account.clone(), zone.clone());
            jobs.spawn(async move {
                let key = NewTsigKey {
                    name: format!("k{i}"),
                    zones: vec![z],
                    ..NewTsigKey::default()
                };
                let r = c.create_tsig_key(&a, &key).await;
                ("tsig key".into(), status("tsig key", &r))
            });
            let (c, a) = (admin.clone(), account.clone());
            jobs.spawn(async move {
                let key = NewSetupKey {
                    name: format!("s{i}"),
                    ..NewSetupKey::default()
                };
                let r = c.create_setup_key(&a, &key).await;
                ("setup key".into(), status("setup key", &r))
            });
            let (c, a) = (admin.clone(), account.clone());
            jobs.spawn(async move {
                let token = NewApiToken {
                    name: format!("t{i}"),
                    scope: TokenScope::Read,
                };
                let r = c.create_token(&a, &token).await;
                ("token".into(), status("token", &r))
            });
            if i == 6 {
                let (c, a) = (admin.clone(), account.clone());
                jobs.spawn(async move {
                    let r = c.delete_account(&a).await;
                    ("delete".into(), status("delete", &r))
                });
            }
        }
        let results = jobs.join_all().await;
        no_server_errors(&results);
        for (what, s) in &results {
            assert!(matches!(s, 200 | 404), "{what}: {s}");
        }
        assert!(
            results.contains(&("delete".to_string(), 200)),
            "{results:?}"
        );
        for table in [
            "SELECT count(*) FROM accounts WHERE id = $1",
            "SELECT count(*) FROM zones WHERE account_id = $1",
            "SELECT count(*) FROM tsig_keys WHERE account_id = $1",
            "SELECT count(*) FROM setup_keys WHERE account_id = $1",
            "SELECT count(*) FROM api_tokens WHERE account_id = $1",
            "SELECT count(*) FROM pools WHERE owner_account_id = $1",
        ] {
            let n: i64 = pg.query_one(table, &[&account]).await.unwrap().get(0);
            assert_eq!(n, 0, "{table}");
        }
    }
}

/// Handing an account's pool to the instance while setup keys are being
/// made in the account: every account key ends up on a pool of the
/// account, none on the now shared pool.
#[tokio::test(flavor = "multi_thread")]
async fn promote_racing_setup_keys() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = instance.instance_admin.clone();
    let pg = db.client().await;

    for round in 0..6 {
        let account = admin
            .create_account_for(&format!("pr{round}"))
            .await
            .unwrap()
            .id;
        let own = admin
            .list_pools(&account)
            .await
            .unwrap()
            .into_iter()
            .find(|p| !p.shared)
            .unwrap()
            .id;
        let mut jobs: JoinSet<(String, u16)> = JoinSet::new();
        for i in 0..30 {
            let (c, a) = (admin.clone(), account.clone());
            jobs.spawn(async move {
                let key = NewSetupKey {
                    name: format!("k{i}"),
                    ..NewSetupKey::default()
                };
                let r = c.create_setup_key(&a, &key).await;
                ("setup key".into(), status("setup key", &r))
            });
            if i == 15 {
                let (c, pool) = (admin.clone(), own.clone());
                jobs.spawn(async move {
                    let promote = PromotePool {
                        pool_id: pool,
                        name: format!("promoted{round}"),
                    };
                    let r = c.promote_pool(&promote).await;
                    ("promote".into(), status("promote", &r))
                });
            }
        }
        let results = jobs.join_all().await;
        no_server_errors(&results);
        let stray: i64 = pg
            .query_one(
                "SELECT count(*) FROM setup_keys k JOIN pools p ON p.id = k.pool_id
                 WHERE k.account_id = $1 AND p.owner_account_id IS DISTINCT FROM $1",
                &[&account],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(stray, 0, "account setup keys on another pool");
    }
}

/// An account's setup key that points at a pool of the instance (what the
/// race above could leave) does not register a node into that pool.
#[tokio::test(flavor = "multi_thread")]
async fn account_key_on_shared_pool_is_refused() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let account = &instance.account.id;
    let shared = admin.create_instance_pool("edge").await.unwrap().id;
    let created = admin
        .create_setup_key(
            account,
            &NewSetupKey {
                name: "stray".into(),
                ..NewSetupKey::default()
            },
        )
        .await
        .unwrap();
    db.client()
        .await
        .execute(
            "UPDATE setup_keys SET pool_id = $1 WHERE key::text = $2",
            &[&shared, &created.setup_key],
        )
        .await
        .unwrap();

    let node = Node::new();
    let out = node.register_output(&created.join_token, "stray");
    assert!(
        !out.status.success(),
        "registered: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        admin
            .list_instance_pool_nodes(&shared)
            .await
            .unwrap()
            .is_empty()
    );
}

/// `PUT /accounts/{id}` racing `DELETE` of the same id: each PUT answers
/// the account (made again if it was gone), never a 404.
#[tokio::test(flavor = "multi_thread")]
async fn put_account_racing_delete() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = instance.instance_admin.clone();

    for round in 0..15 {
        let id = format!("put-{round}");
        let mut jobs: JoinSet<(String, u16)> = JoinSet::new();
        for i in 0..24 {
            let (c, put_id) = (admin.clone(), id.clone());
            let name = format!("n{}", i % 3);
            jobs.spawn(async move {
                let r = c.put_account(&put_id, Some(&name)).await;
                ("put".into(), status("put", &r))
            });
            if i % 8 == 4 {
                let (c, delete_id) = (admin.clone(), id.clone());
                jobs.spawn(async move {
                    let r = c.delete_account(&delete_id).await;
                    ("delete".into(), status("delete", &r))
                });
            }
        }
        let results = jobs.join_all().await;
        no_server_errors(&results);
        for (what, s) in &results {
            match what.as_str() {
                "put" => assert_eq!(*s, 200, "PUT: {results:?}"),
                _ => assert!(matches!(s, 200 | 404), "{what}: {s}"),
            }
        }
    }
}

/// A burst of writes to one account: they wait their turn without taking
/// the database from everyone else, so another account's reads and the
/// health check stay quick, and none of the writes fails.
#[tokio::test(flavor = "multi_thread")]
async fn one_accounts_burst_does_not_starve_others() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = instance.instance_admin.clone();
    let busy = instance.account.id.clone();
    let quiet = admin.create_account_for("quiet").await.unwrap().id;
    for (account, zone) in [(&busy, "busy.example"), (&quiet, "quiet.example")] {
        admin
            .create_zone(account, &NewZone { name: zone.into() })
            .await
            .unwrap();
    }

    let mut burst: JoinSet<(String, u16)> = JoinSet::new();
    for i in 0..400 {
        let (c, a) = (admin.clone(), busy.clone());
        burst.spawn(async move {
            let record = NewRecord {
                name: format!("w{i}"),
                record_type: RecordType::A,
                ttl: 60,
                data: "192.0.2.1".into(),
                weight: 0,
                health_check: None,
            };
            let r = c.create_record(&a, "busy.example", &record).await;
            ("record".into(), status("record", &r))
        });
    }
    // Let the burst queue up first.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut slowest = Duration::ZERO;
    for _ in 0..10 {
        let start = Instant::now();
        admin.list_zones(&quiet).await.unwrap();
        let (code, body) = cp.get("/healthz").await.unwrap();
        assert_eq!(code, 200, "{body}");
        slowest = slowest.max(start.elapsed());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let results = burst.join_all().await;
    no_server_errors(&results);
    assert!(
        slowest < Duration::from_millis(1000),
        "another account waited {slowest:?}"
    );
}

/// Trimming the change log never holds one lock while it waits for another:
/// neither writes that lock several pools nor an account's deletion, which
/// locks the entries before the pools, can end in a deadlock with it.
#[tokio::test(flavor = "multi_thread")]
async fn trimming_the_change_log_holds_no_other_lock() {
    const WITHIN: Duration = Duration::from_secs(20);
    let db = TestDb::new().await;
    let mut cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = instance.instance_admin.clone();
    let other = admin.create_account_for("other").await.unwrap().id;
    let accounts = [instance.account.id.clone(), other];
    let (mut writer, pg) = (db.client().await, db.client().await);
    let pools: Vec<String> = pg
        .query("SELECT id FROM pools ORDER BY id", &[])
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(pools.len(), 2, "one of each account");

    // Whichever pool the trimming comes to last, one round holds that one.
    // It runs when the control plane starts.
    for (round, held) in pools.iter().enumerate() {
        for account in &accounts {
            let name = format!("r{round}.{account}.example");
            admin.create_zone(account, &NewZone { name }).await.unwrap();
        }
        cp.stop().await;
        pg.execute(
            "UPDATE changes SET created_at = now() - interval '30 days'",
            &[],
        )
        .await
        .unwrap();
        let tx = writer.transaction().await.unwrap();
        tx.execute("SELECT id FROM pools WHERE id = $1 FOR UPDATE", &[held])
            .await
            .unwrap();
        cp.restart().await;
        let deadline = Instant::now() + WITHIN;
        while pg
            .query_one(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
                     AND wait_event_type = 'Lock' AND query LIKE '%SET log_floor%'",
                &[],
            )
            .await
            .unwrap()
            .get::<_, i64>(0)
            == 0
        {
            assert!(Instant::now() < deadline, "the trimming never waited");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tx.execute("SELECT id FROM pools FOR UPDATE NOWAIT", &[])
            .await
            .unwrap_or_else(|e| panic!("round {round}: the trimming holds a pool: {e:?}"));
        tx.commit().await.unwrap();
        trimmed(&pg, "", WITHIN).await;
    }

    // As an account's deletion does: the entries of a pool, then the pool.
    let held = &pools[0];
    for account in &accounts {
        let name = format!("last.{account}.example");
        admin.create_zone(account, &NewZone { name }).await.unwrap();
    }
    cp.stop().await;
    pg.execute(
        "UPDATE changes SET created_at = now() - interval '30 days'",
        &[],
    )
    .await
    .unwrap();
    let tx = writer.transaction().await.unwrap();
    tx.execute("DELETE FROM changes WHERE pool_id = $1", &[held])
        .await
        .unwrap();
    cp.restart().await;
    // Done with both pools: the floors are set, the other's entries gone.
    trimmed(&pg, held, WITHIN).await;
    tx.execute(
        "SELECT id FROM pools WHERE id = $1 FOR UPDATE NOWAIT",
        &[held],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// Waits until every pool's floor is its newest entry and no entry is left
/// but those of the pool `except`.
async fn trimmed(pg: &tokio_postgres::Client, except: &str, within: Duration) {
    let deadline = Instant::now() + within;
    loop {
        let left: i64 = pg
            .query_one(
                "SELECT (SELECT count(*) FROM pools WHERE log_floor < log_seq)
                     + (SELECT count(*) FROM changes WHERE pool_id <> $1)",
                &[&except],
            )
            .await
            .unwrap()
            .get(0);
        if left == 0 {
            return;
        }
        assert!(Instant::now() < deadline, "not trimmed: {left} left");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
