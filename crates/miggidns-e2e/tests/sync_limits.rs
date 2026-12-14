//! Sync beyond the size of one gRPC message, and a node that cannot apply
//! what it gets: a zone change and a snapshot larger than either side's
//! message limit still reach the nodes (they come in parts), and a node
//! stuck on an update backs off and keeps sending heartbeats.

use std::time::{Duration, Instant};

use miggidns_api::types::{NewRecord, NewSetupKey, NewZone, RecordType};
use miggidns_e2e::{ControlPlane, Instance, Node, Options, TestDb};

/// A control plane without the record quota (the zones here are large on
/// purpose), an instance with example.com (www A 192.0.2.1) and a join
/// token for the account's pool.
async fn fixture() -> (TestDb, ControlPlane, Instance, String) {
    let db = TestDb::new().await;
    let cp = ControlPlane::start_with(
        &db,
        Options {
            extra_args: vec!["--max-records-per-zone=0".into()],
            ..Options::default()
        },
    )
    .await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    for zone in ["example.com", "big.test"] {
        client
            .create_zone(account, &NewZone { name: zone.into() })
            .await
            .unwrap();
    }
    add_a(&instance, "example.com", "www", "192.0.2.1").await;
    add_a(&instance, "big.test", "probe", "192.0.2.77").await;
    let key = client
        .create_setup_key(
            account,
            &NewSetupKey {
                name: "e2e".into(),
                ..NewSetupKey::default()
            },
        )
        .await
        .unwrap();
    (db, cp, instance, key.join_token)
}

async fn add_a(instance: &Instance, zone: &str, name: &str, addr: &str) {
    instance
        .admin
        .client
        .create_record(
            &instance.account.id,
            zone,
            &NewRecord {
                name: name.into(),
                record_type: RecordType::A,
                ttl: 60,
                data: addr.into(),
                weight: 0,
                health_check: None,
            },
        )
        .await
        .unwrap();
}

/// Fills big.test with `n` TXT records of 2000 bytes each, straight into
/// the control plane's database: the API would take minutes for as many.
/// Nothing reaches the nodes until the zone is published again.
async fn fill_big_zone(db: &TestDb, n: i32) {
    let pg = db.client().await;
    let inserted = pg
        .execute(
            "INSERT INTO records (id, zone_id, name, type, ttl, data, created_at)
             SELECT 'big' || i, z.id, 't' || i, 16, 300, repeat('x', 2000), now()
             FROM zones z, generate_series(1, $1) i WHERE z.name = 'big.test'",
            &[&n],
        )
        .await
        .unwrap();
    assert_eq!(inserted, n as u64);
}

/// Takes big.test out of its pool and publishes it again: the pool's log
/// gets the whole zone as one change.
async fn republish_big_zone(instance: &Instance) {
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let pools = client.list_zone_pools(account, "big.test").await.unwrap();
    let pool = &pools[0].pool_id;
    client
        .unpublish_zone(account, "big.test", pool)
        .await
        .unwrap();
    client
        .publish_zone(account, "big.test", pool)
        .await
        .unwrap();
}

fn start_node(token: &str, name: &str) -> Node {
    let mut node = Node::new();
    node.register(token, name);
    node.start();
    node
}

/// A zone change of about 12 MB (more than the control plane's 10 MiB
/// message limit, and the node's former 4 MiB) reaches a running node and
/// later changes still follow it; a node that joins afterwards gets the same
/// in its snapshot.
#[tokio::test(flavor = "multi_thread")]
async fn larger_than_one_message() {
    let (db, _cp, instance, token) = fixture().await;
    let node = start_node(&token, "n1");
    node.eventually("probe.big.test.", "192.0.2.77", Duration::from_secs(15))
        .await;

    fill_big_zone(&db, 6000).await;
    republish_big_zone(&instance).await;
    add_a(&instance, "example.com", "after", "192.0.2.2").await;
    node.eventually("after.example.com.", "192.0.2.2", Duration::from_secs(60))
        .await;
    node.eventually("probe.big.test.", "192.0.2.77", Duration::from_secs(5))
        .await;
    assert_eq!(txt_count(&node), 6000);

    let fresh = start_node(&token, "n2");
    fresh
        .eventually("after.example.com.", "192.0.2.2", Duration::from_secs(60))
        .await;
    fresh
        .eventually("probe.big.test.", "192.0.2.77", Duration::from_secs(5))
        .await;
    assert_eq!(txt_count(&fresh), 6000);
}

/// The TXT records of big.test in the node's database.
fn txt_count(node: &Node) -> i64 {
    let db = rusqlite::Connection::open_with_flags(
        node.db_path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.query_row(
        "SELECT COUNT(*) FROM records WHERE zone_name = 'big.test' AND type = 16",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

/// The longest wait before a reconnect in the node's log ("Sync stream
/// ended ... retry_in=1.5s").
fn longest_retry(node: &Node) -> Duration {
    node.log()
        .lines()
        .filter(|l| l.contains("Sync stream ended"))
        .filter_map(|l| l.split("retry_in=").nth(1)?.split_whitespace().next())
        .filter_map(|d| {
            let (n, unit) = d.split_at(d.find(|c: char| c.is_alphabetic() || c == 'µ')?);
            let n: f64 = n.parse().ok()?;
            Some(Duration::from_secs_f64(match unit {
                "s" => n,
                "ms" => n / 1e3,
                _ => 0.0,
            }))
        })
        .max()
        .unwrap_or_default()
}

/// A node that cannot apply an update (its database stays locked, as a
/// full disk would) reconnects with a growing backoff instead of every
/// second, keeps sending heartbeats meanwhile, and catches up once it can.
#[tokio::test(flavor = "multi_thread")]
async fn stuck_node_backs_off_and_keeps_beating() {
    let (_db, _cp, instance, token) = fixture().await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let mut node = Node::new();
    node.heartbeat = Some(1);
    node.register(&token, "n1");
    node.start();
    node.eventually("www.example.com.", "192.0.2.1", Duration::from_secs(15))
        .await;
    let id = node.id();

    // Every write of the node fails after its 5 s busy timeout.
    let lock = rusqlite::Connection::open(node.db_path()).unwrap();
    lock.execute_batch("BEGIN EXCLUSIVE").unwrap();
    add_a(&instance, "example.com", "stuck", "192.0.2.3").await;

    let deadline = Instant::now() + Duration::from_secs(60);
    let mut backed_off: Option<Instant> = None;
    let (mut seen, mut changed, mut longest_gap) = (None, Instant::now(), Duration::ZERO);
    // Until the node waits 3 s or more before a reconnect, and 4 s into
    // that wait.
    while backed_off.is_none_or(|at| at.elapsed() < Duration::from_secs(4)) {
        let nodes = client.list_nodes(account).await.unwrap();
        let last_seen = nodes.iter().find(|n| n.id == id).unwrap().last_seen;
        if seen != Some(last_seen) {
            longest_gap = longest_gap.max(changed.elapsed());
            (seen, changed) = (Some(last_seen), Instant::now());
        }
        if backed_off.is_none() && longest_retry(&node) >= Duration::from_secs(3) {
            backed_off = Some(Instant::now());
        }
        assert!(
            Instant::now() < deadline,
            "the stuck node does not back off: longest retry {:?}",
            longest_retry(&node)
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    longest_gap = longest_gap.max(changed.elapsed());
    assert!(
        longest_gap < Duration::from_secs(4),
        "no heartbeat for {longest_gap:?} while stuck"
    );

    lock.execute_batch("COMMIT").unwrap();
    node.eventually("stuck.example.com.", "192.0.2.3", Duration::from_secs(30))
        .await;
}

/// Two nodes with one identity take the sync stream from each other; each
/// says so and backs off instead of reconnecting every second.
#[tokio::test(flavor = "multi_thread")]
async fn one_identity_on_two_nodes_backs_off() {
    let (_db, _cp, _instance, token) = fixture().await;
    let first = start_node(&token, "n1");
    first
        .eventually("www.example.com.", "192.0.2.1", Duration::from_secs(15))
        .await;
    let mut second = Node::new();
    for file in ["state.json", "identity.pem", "ca.pem"] {
        std::fs::copy(first.dir().join(file), second.dir().join(file)).unwrap();
    }
    second.start();

    let deadline = Instant::now() + Duration::from_secs(45);
    let took_over = "took over the sync stream";
    while !(first.log().contains(took_over) || second.log().contains(took_over))
        || longest_retry(&first).max(longest_retry(&second)) < Duration::from_secs(3)
    {
        assert!(
            Instant::now() < deadline,
            "no backoff for a shared identity: longest retry {:?} / {:?}",
            longest_retry(&first),
            longest_retry(&second)
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}
