//! Health checks, failover and weighted records: the checks API (limits,
//! quota, records that use a check), nodes that run the checks against
//! local HTTP servers and report their views, the control plane deciding
//! by majority and every node answering alike (unhealthy records left out,
//! all of them answered when all fail), weights, TTLs capped at 60 s, and a
//! restarted node keeping the decided state without the control plane.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

use hickory_proto::rr::{RData, RecordType as DnsType};
use miggidns_api::{
    Client,
    types::{
        AccountStanding, AuditQuery, HealthCheck, HealthCheckKind, HealthCheckPatch,
        NewHealthCheck, NewRecord, NewSetupKey, NewZone, RecordPatch, RecordType,
    },
};
use miggidns_e2e::{ControlPlane, Instance, Node, Options, TestDb, api_error, dns};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};

const ZONE: &str = "example.com";

/// What a [`Target`] does with a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Mode {
    /// 200 with the body `ok`.
    Up = 0,
    /// 500.
    Failing = 1,
    /// Closes the connection without an answer.
    Closed = 2,
}

/// An HTTP server on 127.0.0.1 a check targets, answering as its mode says.
struct Target {
    port: u16,
    mode: Arc<AtomicU8>,
    task: JoinHandle<()>,
}

impl Target {
    async fn start() -> Target {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mode = Arc::new(AtomicU8::new(Mode::Up as u8));
        let m = mode.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    continue;
                };
                let mode = m.load(Ordering::SeqCst);
                tokio::spawn(async move {
                    if mode == Mode::Closed as u8 {
                        return;
                    }
                    let mut buf = Vec::new();
                    let mut chunk = [0; 1024];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let status = if mode == Mode::Up as u8 {
                        "200 OK"
                    } else {
                        "500 Internal Server Error"
                    };
                    let answer = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    );
                    let _ = socket.write_all(answer.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        Target { port, mode, task }
    }

    fn set(&self, mode: Mode) {
        self.mode.store(mode as u8, Ordering::SeqCst);
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/health", self.port)
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn record(name: &str, record_type: RecordType, ttl: u32, data: &str) -> NewRecord {
    NewRecord {
        name: name.into(),
        record_type,
        ttl,
        data: data.into(),
        weight: 0,
        health_check: None,
    }
}

fn http_check(name: &str, target: &str) -> NewHealthCheck {
    NewHealthCheck {
        name: name.into(),
        kind: HealthCheckKind::Http,
        target: target.into(),
        expect_status: 0,
        expect_body: String::new(),
        interval: 0,
        timeout: 0,
        threshold: 0,
    }
}

/// A control plane taking checks of 127.0.0.1 every second.
async fn start_cp(db: &TestDb, extra: &[&str]) -> ControlPlane {
    let mut extra_args: Vec<String> = [
        "--allow-private-health-targets",
        "--health-min-interval",
        "1s",
    ]
    .map(String::from)
    .to_vec();
    extra_args.extend(extra.iter().map(|s| s.to_string()));
    ControlPlane::start_with(
        db,
        Options {
            extra_args,
            ..Options::default()
        },
    )
    .await
}

/// The instance with the zone example.com and `n` nodes of the account's
/// pool, which may check 127.0.0.1 every second, running.
async fn with_nodes(cp: &ControlPlane, n: usize) -> (Instance, Vec<Node>) {
    let instance = Instance::set_up(cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    client
        .create_zone(account, &NewZone { name: ZONE.into() })
        .await
        .unwrap();
    let key = client
        .create_setup_key(
            account,
            &NewSetupKey {
                name: "health".into(),
                ..NewSetupKey::default()
            },
        )
        .await
        .unwrap();
    let mut nodes = Vec::new();
    for i in 0..n {
        let mut node = Node::new();
        node.allow_private_health_targets();
        node.health_min_interval(1);
        node.register(&key.join_token, &format!("n{i}"));
        node.start();
        nodes.push(node);
    }
    (instance, nodes)
}

/// The A records `node` answers for `name`, sorted.
async fn answers(node: &Node, name: &str) -> Vec<String> {
    let mut got: Vec<String> = node
        .answer(name)
        .await
        .split(',')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    got.sort();
    got
}

/// Waits until every node answers `name` with exactly `want`.
#[track_caller]
fn all_answer<'a>(
    nodes: &'a [Node],
    name: &'a str,
    want: &'a [&'a str],
    within: Duration,
) -> impl Future<Output = ()> + 'a {
    let caller = std::panic::Location::caller();
    async move {
        let deadline = Instant::now() + within;
        'wait: loop {
            for node in nodes {
                let got = answers(node, name).await;
                if got != want {
                    if Instant::now() > deadline {
                        panic!("{caller}: {name}: a node answers {got:?}, want {want:?}");
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue 'wait;
                }
            }
            return;
        }
    }
}

/// Waits until the check's decided state is `healthy`.
async fn state_is(client: &Client, account: &str, id: &str, healthy: bool) -> HealthCheck {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let check = client.get_health_check(account, id).await.unwrap();
        if check.state.healthy == Some(healthy) {
            return check;
        }
        assert!(
            Instant::now() < deadline,
            "check {id}: state {:?}, want healthy {healthy}",
            check.state
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// The checks API: limits, the quota, records that use a check, the audit
/// log and exports. No node runs them.
#[tokio::test(flavor = "multi_thread")]
async fn checks_api() {
    let db = TestDb::new().await;
    // The API's own minimum interval, and public targets only.
    let cp = ControlPlane::start_with(
        &db,
        Options {
            extra_args: vec!["--max-health-checks-per-account".into(), "3".into()],
            ..Options::default()
        },
    )
    .await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, instance.account.id.as_str());
    client
        .create_zone(account, &NewZone { name: ZONE.into() })
        .await
        .unwrap();

    for (bad, why) in [
        (
            NewHealthCheck {
                interval: 10,
                ..http_check("web", "http://health.example.com/")
            },
            "interval must be 30 to 3600 seconds",
        ),
        (
            http_check("web", "http://127.0.0.1:8080/"),
            "127.0.0.1 is not a public address",
        ),
        (
            NewHealthCheck {
                kind: HealthCheckKind::Tcp,
                ..http_check("db", "db.example.com")
            },
            "want host:port",
        ),
        (
            NewHealthCheck {
                expect_status: 99,
                ..http_check("web", "http://health.example.com/")
            },
            "expectStatus must be 0",
        ),
        (
            NewHealthCheck {
                interval: 60,
                timeout: 31,
                ..http_check("web", "http://health.example.com/")
            },
            "timeout must be 1 to 30 seconds",
        ),
        (http_check("", "http://health.example.com/"), "name must be"),
    ] {
        let (status, message) = api_error(client.create_health_check(account, &bad).await);
        assert_eq!(status, 400, "{bad:?}: {message}");
        assert!(message.contains(why), "{message}");
    }

    let web = client
        .create_health_check(account, &http_check("web", "HTTP://health.example.com/up"))
        .await
        .unwrap();
    assert_eq!(web.target, "http://health.example.com/up");
    assert_eq!((web.interval, web.timeout, web.threshold), (60, 10, 3));
    assert_eq!(web.state.healthy, None);
    let db_check = client
        .create_health_check(
            account,
            &NewHealthCheck {
                kind: HealthCheckKind::Tcp,
                interval: 30,
                timeout: 5,
                threshold: 1,
                ..http_check("db", "db.example.com:5432")
            },
        )
        .await
        .unwrap();
    let got = client.get_health_check(account, &web.id).await.unwrap();
    assert_eq!((got.name.as_str(), got.views.len()), ("web", 0));
    let listed = client.list_health_checks(account).await.unwrap();
    assert_eq!(
        listed.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
        [web.id.as_str(), db_check.id.as_str()]
    );
    let patched = client
        .update_health_check(
            account,
            &db_check.id,
            &HealthCheckPatch {
                threshold: Some(2),
                ..HealthCheckPatch::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(patched.threshold, 2);

    // The quota: three checks.
    client
        .create_health_check(account, &http_check("third", "http://health.example.com/"))
        .await
        .unwrap();
    let (status, message) = api_error(
        client
            .create_health_check(account, &http_check("fourth", "http://health.example.com/"))
            .await,
    );
    assert_eq!(
        (status, message.as_str()),
        (409, "Account is at its limit of 3 health checks")
    );

    // Records: weights and checks on A and AAAA only, checks of the account.
    let member = client
        .create_record(
            account,
            ZONE,
            &NewRecord {
                weight: 5,
                health_check: Some(web.id.clone()),
                ..record("www", RecordType::A, 300, "192.0.2.1")
            },
        )
        .await
        .unwrap();
    assert_eq!(
        (member.weight, member.health_check.as_deref()),
        (5, Some(web.id.as_str()))
    );
    let got = client.get_record(account, ZONE, &member.id).await.unwrap();
    assert_eq!(got, member);
    for (bad, why) in [
        (
            NewRecord {
                weight: 1,
                ..record("txt", RecordType::Txt, 300, "\"x\"")
            },
            "weight and healthCheck are for A and AAAA records only",
        ),
        (
            NewRecord {
                health_check: Some(web.id.clone()),
                ..record("txt", RecordType::Txt, 300, "\"x\"")
            },
            "weight and healthCheck are for A and AAAA records only",
        ),
        (
            NewRecord {
                health_check: Some("nope".into()),
                ..record("www", RecordType::A, 300, "192.0.2.2")
            },
            "no such health check",
        ),
        (
            NewRecord {
                weight: 1001,
                ..record("www", RecordType::A, 300, "192.0.2.2")
            },
            "weight must be 0 to 1000",
        ),
    ] {
        let (status, message) = api_error(client.create_record(account, ZONE, &bad).await);
        assert_eq!(status, 400, "{bad:?}: {message}");
        assert!(message.contains(why), "{message}");
    }
    // A record with a weight cannot become a TXT record.
    let (status, _) = api_error(
        client
            .update_record(
                account,
                ZONE,
                &member.id,
                &RecordPatch {
                    record_type: Some(RecordType::Txt),
                    data: Some("\"x\"".into()),
                    ..RecordPatch::default()
                },
            )
            .await,
    );
    assert_eq!(status, 400);

    // A check in use stays.
    let (status, message) = api_error(client.delete_health_check(account, &web.id).await);
    assert_eq!(status, 409, "{message}");
    assert!(message.contains("www.example.com A"), "{message}");

    // Exports write the records plain, with a note.
    let exported = client.export_zone(account, ZONE).await.unwrap();
    assert!(
        exported.contains("; These RRsets have weights or health checks"),
        "{exported}"
    );
    assert!(exported.contains(";   www A\n"), "{exported}");

    // Taken off the record, the check can go.
    let plain = client
        .update_record(
            account,
            ZONE,
            &member.id,
            &RecordPatch {
                weight: Some(0),
                health_check: Some(String::new()),
                ..RecordPatch::default()
            },
        )
        .await
        .unwrap();
    assert_eq!((plain.weight, plain.health_check), (0, None));
    client.delete_health_check(account, &web.id).await.unwrap();
    let (status, _) = api_error(client.get_health_check(account, &web.id).await);
    assert_eq!(status, 404);

    // The audit log has the checks and the members' weights and checks.
    let page = client
        .list_audit(account, &AuditQuery::default())
        .await
        .unwrap();
    let actions: Vec<&str> = page.entries.iter().map(|e| e.action.as_str()).collect();
    for want in [
        "health_check.create",
        "health_check.update",
        "health_check.delete",
    ] {
        assert!(actions.contains(&want), "{actions:?}");
    }
    let added = page
        .entries
        .iter()
        .rev()
        .find(|e| e.action == "records.change")
        .unwrap();
    let after = &added.rrsets()[0].after[0];
    assert_eq!(
        (after.weight, after.health_check.as_deref()),
        (5, Some(web.id.as_str()))
    );
}

/// Three nodes run two checks of local HTTP servers: a failing target's
/// record leaves the answers of every node, both are answered when both
/// fail, the decisions are audited, TTLs are capped, and a node restarted
/// while the control plane is down keeps answering as decided.
#[tokio::test(flavor = "multi_thread")]
async fn failover_across_nodes() {
    let db = TestDb::new().await;
    let mut cp = start_cp(&db, &[]).await;
    let (instance, mut nodes) = with_nodes(&cp, 3).await;
    let (client, account) = (&instance.admin.client, instance.account.id.as_str());
    let (a, b) = (Target::start().await, Target::start().await);
    let fast = |name: &str, target: &Target| NewHealthCheck {
        interval: 1,
        timeout: 1,
        threshold: 2,
        ..http_check(name, &target.url())
    };
    let check_a = client
        .create_health_check(account, &fast("a", &a))
        .await
        .unwrap();
    let check_b = client
        .create_health_check(account, &fast("b", &b))
        .await
        .unwrap();
    for (data, check) in [("192.0.2.1", &check_a), ("192.0.2.2", &check_b)] {
        client
            .create_record(
                account,
                ZONE,
                &NewRecord {
                    health_check: Some(check.id.clone()),
                    ..record("www", RecordType::A, 3600, data)
                },
            )
            .await
            .unwrap();
    }
    client
        .create_record(
            account,
            ZONE,
            &record("plain", RecordType::A, 3600, "192.0.2.9"),
        )
        .await
        .unwrap();
    let within = Duration::from_secs(60);
    all_answer(
        &nodes,
        "www.example.com",
        &["192.0.2.1", "192.0.2.2"],
        within,
    )
    .await;
    // Decided healthy, from the views of all three nodes once each has
    // reported.
    let deadline = Instant::now() + within;
    loop {
        let up = state_is(client, account, &check_a.id, true).await;
        if up.state.healthy_nodes == 3 {
            break;
        }
        assert!(Instant::now() < deadline, "{:?}", up.state);
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    // A fails: every node leaves it out.
    a.set(Mode::Failing);
    all_answer(&nodes, "www.example.com", &["192.0.2.2"], within).await;
    // Decided by the majority: all three, once the last one reported.
    let deadline = Instant::now() + within;
    let down = loop {
        let down = state_is(client, account, &check_a.id, false).await;
        if down.state.unhealthy_nodes == 3 {
            break down;
        }
        assert!(Instant::now() < deadline, "{:?}", down.state);
        tokio::time::sleep(Duration::from_millis(300)).await;
    };
    assert_eq!(down.state.healthy_nodes, 0, "{:?}", down.state);
    assert_eq!(down.views.len(), 3);
    assert!(down.views.iter().all(|v| !v.healthy), "{:?}", down.views);

    // Failover RRsets are answered with at most 60 s; others as they are.
    let r = dns::query(nodes[0].dns_addr(), "www.example.com", DnsType::A, false)
        .await
        .unwrap();
    assert!(!r.answers.is_empty());
    assert!(r.answers.iter().all(|rr| rr.ttl <= 60), "{:?}", r.answers);
    let r = dns::query(nodes[0].dns_addr(), "plain.example.com", DnsType::A, false)
        .await
        .unwrap();
    assert_eq!(r.answers[0].ttl, 3600);

    // Both fail: both are answered (fail open).
    b.set(Mode::Closed);
    state_is(client, account, &check_b.id, false).await;
    all_answer(
        &nodes,
        "www.example.com",
        &["192.0.2.1", "192.0.2.2"],
        within,
    )
    .await;

    // A is back.
    a.set(Mode::Up);
    all_answer(&nodes, "www.example.com", &["192.0.2.1"], within).await;

    // Each decision has an audit entry, source health.
    let page = client
        .list_audit(
            account,
            &AuditQuery {
                source: Some("health".into()),
                ..AuditQuery::default()
            },
        )
        .await
        .unwrap();
    let decided: Vec<(String, bool)> = page
        .entries
        .iter()
        .rev()
        .map(|e| {
            assert_eq!(
                (e.action.as_str(), e.zone.as_deref()),
                ("health.state", None)
            );
            (
                e.changes["check"].as_str().unwrap().to_string(),
                e.changes["healthy"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        decided,
        [
            (check_a.id.clone(), false),
            (check_b.id.clone(), false),
            (check_a.id.clone(), true),
        ]
    );

    // Without the control plane, a restarted node answers as decided: from
    // its own database, not from its own checks (A is down again).
    cp.stop().await;
    a.set(Mode::Failing);
    nodes[0].stop().await;
    nodes[0].start();
    nodes[0]
        .eventually("www.example.com", "192.0.2.1", Duration::from_secs(15))
        .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(answers(&nodes[0], "www.example.com").await, ["192.0.2.1"]);
}

/// A weighted RRset (weights 1 and 3, no checks): each answer has one of
/// its records, about three in four the heavier one.
#[tokio::test(flavor = "multi_thread")]
async fn weighted_answers() {
    let db = TestDb::new().await;
    let cp = start_cp(&db, &[]).await;
    let (instance, nodes) = with_nodes(&cp, 1).await;
    let (client, account) = (&instance.admin.client, instance.account.id.as_str());
    for (data, weight) in [("192.0.2.10", 1), ("192.0.2.11", 3)] {
        client
            .create_record(
                account,
                ZONE,
                &NewRecord {
                    weight,
                    ..record("w", RecordType::A, 3600, data)
                },
            )
            .await
            .unwrap();
    }
    let node = &nodes[0];
    // Synced once both records have been answered: each answer is one
    // record, and anything else (REFUSED before the zone arrives) is not
    // an address.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut seen = BTreeSet::new();
    while seen.len() < 2 {
        assert!(
            Instant::now() < deadline,
            "the node never answered both records: {seen:?}"
        );
        let got = node.answer("w.example.com").await;
        if got == "192.0.2.10" || got == "192.0.2.11" {
            seen.insert(got);
        } else {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    for _ in 0..400 {
        let r = dns::query(node.dns_addr(), "w.example.com", DnsType::A, false)
            .await
            .unwrap();
        assert_eq!(r.answers.len(), 1, "{:?}", r.answers);
        assert!(r.answers[0].ttl <= 60);
        let RData::A(addr) = &r.answers[0].data else {
            panic!("not an A record: {:?}", r.answers[0]);
        };
        *counts.entry(addr.0.to_string()).or_default() += 1;
    }
    let heavy = f64::from(counts.get("192.0.2.11").copied().unwrap_or(0)) / 400.0;
    // 0.75 expected; the bounds are more than four standard deviations off.
    assert!((0.65..=0.85).contains(&heavy), "{counts:?}");
}

/// Each check of the account by name, with what the API says of its `stopped`
/// (the list and a get of each agree).
async fn api_stopped(client: &Client, account: &str) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    for c in client.list_health_checks(account).await.unwrap() {
        let one = client.get_health_check(account, &c.id).await.unwrap();
        assert_eq!(
            one.stopped, c.stopped,
            "list and get disagree on {}",
            c.name
        );
        out.insert(c.name, c.stopped);
    }
    out
}

/// The `stopped` flag of each of the account's checks, oldest first.
async fn stopped(db: &TestDb) -> Vec<bool> {
    db.client()
        .await
        .query(
            "SELECT stopped FROM health_checks ORDER BY created_at, id",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect()
}

/// An account with a reduced limit runs only its oldest checks (the
/// standing's `health_check_limit`): the others are taken off the nodes and
/// their records answer as with no check (fail open), no new ones are made
/// beyond the limit (402), a deleted check lets the next one run, and a
/// raised or dropped limit brings them back.
#[tokio::test(flavor = "multi_thread")]
async fn checks_beyond_the_limit_stop_and_come_back() {
    let db = TestDb::new().await;
    let cp = start_cp(&db, &[]).await;
    let (instance, nodes) = with_nodes(&cp, 1).await;
    let (client, account) = (&instance.admin.client, instance.account.id.as_str());
    let admin = &instance.instance_admin;
    let (up, down) = (Target::start().await, Target::start().await);
    down.set(Mode::Failing);
    let fast = |name: &str, target: &Target| NewHealthCheck {
        interval: 1,
        timeout: 1,
        threshold: 2,
        ..http_check(name, &target.url())
    };
    // Oldest first: an unused check, the one up, the one down.
    let unused = client
        .create_health_check(account, &fast("unused", &up))
        .await
        .unwrap();
    let c_up = client
        .create_health_check(account, &fast("up", &up))
        .await
        .unwrap();
    let c_down = client
        .create_health_check(account, &fast("down", &down))
        .await
        .unwrap();
    for (data, check) in [("192.0.2.1", &c_up), ("192.0.2.2", &c_down)] {
        client
            .create_record(
                account,
                ZONE,
                &NewRecord {
                    health_check: Some(check.id.clone()),
                    ..record("www", RecordType::A, 3600, data)
                },
            )
            .await
            .unwrap();
    }
    let within = Duration::from_secs(60);
    // No limit: the one down is left out.
    all_answer(&nodes, "www.example.com", &["192.0.2.1"], within).await;
    assert_eq!(stopped(&db).await, [false, false, false]);
    assert_eq!(
        api_stopped(client, account).await,
        BTreeMap::from([
            ("unused".into(), false),
            ("up".into(), false),
            ("down".into(), false)
        ])
    );

    // Two run: the youngest stops, its record is answered again.
    let limit = |n| AccountStanding {
        health_check_limit: Some(n),
        ..AccountStanding::default()
    };
    let put = admin.put_standing(account, &limit(2)).await.unwrap();
    assert_eq!(put.health_check_limit, Some(2));
    assert_eq!(stopped(&db).await, [false, false, true]);
    assert_eq!(
        api_stopped(client, account).await,
        BTreeMap::from([
            ("unused".into(), false),
            ("up".into(), false),
            ("down".into(), true)
        ])
    );
    // A node that joins now gets a snapshot without the stopped check.
    let key = client
        .create_setup_key(
            account,
            &NewSetupKey {
                name: "late".into(),
                ..NewSetupKey::default()
            },
        )
        .await
        .unwrap();
    let mut late = Node::new();
    late.allow_private_health_targets();
    late.health_min_interval(1);
    late.register(&key.join_token, "late");
    late.start();
    late.wait_log("Applied snapshot", 1, Duration::from_secs(10))
        .await;
    let node_checks: i64 = rusqlite::Connection::open_with_flags(
        late.db_path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap()
    .query_row("SELECT COUNT(*) FROM health_checks", [], |r| r.get(0))
    .unwrap();
    assert_eq!(node_checks, 2, "the stopped check is not in the snapshot");
    all_answer(
        &nodes,
        "www.example.com",
        &["192.0.2.1", "192.0.2.2"],
        within,
    )
    .await;
    // Nothing new beyond the limit; the stopped one can still be changed.
    let error = client
        .create_health_check(account, &fast("more", &up))
        .await
        .unwrap_err();
    assert_eq!(error.status(), Some(402));
    assert_eq!(error.code(), Some("health_check_limit"));
    client
        .update_health_check(
            account,
            &c_down.id,
            &HealthCheckPatch {
                name: Some("down again".into()),
                ..HealthCheckPatch::default()
            },
        )
        .await
        .unwrap();
    all_answer(
        &nodes,
        "www.example.com",
        &["192.0.2.1", "192.0.2.2"],
        within,
    )
    .await;

    // The oldest is deleted: the next one runs, and is down again.
    client
        .delete_health_check(account, &unused.id)
        .await
        .unwrap();
    assert_eq!(stopped(&db).await, [false, false]);
    assert_eq!(
        api_stopped(client, account).await,
        BTreeMap::from([("up".into(), false), ("down again".into(), false)])
    );
    all_answer(&nodes, "www.example.com", &["192.0.2.1"], within).await;

    // One runs: the one down stops again; dropped, it runs again.
    admin.put_standing(account, &limit(1)).await.unwrap();
    assert_eq!(stopped(&db).await, [false, true]);
    assert_eq!(
        api_stopped(client, account).await,
        BTreeMap::from([("up".into(), false), ("down again".into(), true)])
    );
    all_answer(
        &nodes,
        "www.example.com",
        &["192.0.2.1", "192.0.2.2"],
        within,
    )
    .await;
    admin
        .put_standing(account, &AccountStanding::default())
        .await
        .unwrap();
    assert_eq!(stopped(&db).await, [false, false]);
    assert_eq!(
        api_stopped(client, account).await,
        BTreeMap::from([("up".into(), false), ("down again".into(), false)])
    );
    all_answer(&nodes, "www.example.com", &["192.0.2.1"], within).await;
}

/// The ids of the checks the node has, sorted.
fn node_checks(node: &Node) -> Vec<String> {
    let db = rusqlite::Connection::open_with_flags(
        node.db_path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let mut rows = db.prepare("SELECT id FROM health_checks").unwrap();
    let ids = rows.query_map([], |r| r.get(0)).unwrap();
    let mut ids: Vec<String> = ids.map(Result::unwrap).collect();
    ids.sort();
    ids
}

/// Waits until the node has exactly the checks `want`.
#[track_caller]
fn node_has<'a>(node: &'a Node, want: &[&HealthCheck]) -> impl Future<Output = ()> + 'a {
    let caller = std::panic::Location::caller();
    let mut want: Vec<String> = want.iter().map(|c| c.id.clone()).collect();
    want.sort();
    async move {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let got = node_checks(node);
            if got == want {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{caller}: the node has {got:?}, want {want:?}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// The nodes run an account's checks while its standing serves one of its
/// zones there: they drop them with the last one, and get them, with those
/// made in the meantime, with the first one served again.
#[tokio::test(flavor = "multi_thread")]
async fn checks_follow_the_served_zones() {
    let db = TestDb::new().await;
    let cp = start_cp(&db, &[]).await;
    let (instance, nodes) = with_nodes(&cp, 1).await;
    let (client, account) = (&instance.admin.client, instance.account.id.as_str());
    let admin = &instance.instance_admin;
    client
        .create_zone(
            account,
            &NewZone {
                name: "other.example".into(),
            },
        )
        .await
        .unwrap();
    let (up, down) = (Target::start().await, Target::start().await);
    down.set(Mode::Failing);
    let add = async |name: &str, target: &Target, data: &str| {
        let check = NewHealthCheck {
            interval: 1,
            timeout: 1,
            threshold: 2,
            ..http_check(name, &target.url())
        };
        let check = client.create_health_check(account, &check).await.unwrap();
        let www = NewRecord {
            health_check: Some(check.id.clone()),
            ..record("www", RecordType::A, 3600, data)
        };
        client.create_record(account, ZONE, &www).await.unwrap();
        check
    };
    let serve = async |zones: &[&str]| {
        let standing = AccountStanding {
            served: Some(zones.iter().map(|z| z.to_string()).collect()),
            ..AccountStanding::default()
        };
        admin.put_standing(account, &standing).await.unwrap();
    };
    let within = Duration::from_secs(60);
    let c_up = add("up", &up, "192.0.2.1").await;
    all_answer(&nodes, "www.example.com", &["192.0.2.1"], within).await;
    node_has(&nodes[0], &[&c_up]).await;

    // One zone still served: the checks stay. None: they go.
    serve(&["other.example"]).await;
    all_answer(&nodes, "www.example.com", &["REFUSED"], within).await;
    node_has(&nodes[0], &[&c_up]).await;
    serve(&[]).await;
    node_has(&nodes[0], &[]).await;

    // A check made while nothing is served runs once a zone is.
    let c_down = add("down", &down, "192.0.2.2").await;
    serve(&[ZONE]).await;
    node_has(&nodes[0], &[&c_up, &c_down]).await;
    all_answer(&nodes, "www.example.com", &["192.0.2.1"], within).await;

    // The zone served changes to one that sorts after it: the pool is
    // without any in between, and has the checks in the end.
    serve(&["other.example"]).await;
    node_has(&nodes[0], &[&c_up, &c_down]).await;
}

/// An account whose decisions cannot be stored does not keep the checks of
/// the others from being decided.
#[tokio::test(flavor = "multi_thread")]
async fn one_accounts_failure_does_not_stop_the_others() {
    let db = TestDb::new().await;
    let cp = start_cp(&db, &[]).await;
    let (instance, nodes) = with_nodes(&cp, 0).await;
    assert!(nodes.is_empty());
    let (bea, other) = instance.other_account(&cp, "bea", "other").await;
    // A node that is registered but does not run: its views are written
    // below, for both accounts at once, so that one sweep decides them.
    let key = instance
        .admin
        .client
        .create_setup_key(
            &instance.account.id,
            &NewSetupKey {
                name: "views".into(),
                ..NewSetupKey::default()
            },
        )
        .await
        .unwrap();
    Node::new().register(&key.join_token, "views");
    let mut accounts = [
        (&instance.admin.client, instance.account.id.as_str()),
        (&bea.client, other.id.as_str()),
    ];
    // The sweep takes the accounts by id: the first one is to fail.
    accounts.sort_by_key(|(_, id)| *id);
    let mut checks = Vec::new();
    for (client, account) in accounts {
        let check = NewHealthCheck {
            interval: 60,
            ..http_check("web", "http://127.0.0.1:9/")
        };
        checks.push(client.create_health_check(account, &check).await.unwrap());
    }
    let pg = db.client().await;
    pg.batch_execute(&format!(
        "BEGIN;
         ALTER TABLE audit_log ADD CONSTRAINT reject_first
             CHECK (action <> 'health.state' OR account_id <> '{}');
         INSERT INTO health_views
             (check_id, node_id, healthy, checked_at, error, latency_ms, reported_at)
             SELECT c.id, n.id, false, now(), '', 1, now() FROM health_checks c, nodes n;
         COMMIT;",
        accounts[0].1
    ))
    .await
    .unwrap();

    state_is(accounts[1].0, accounts[1].1, &checks[1].id, false).await;
    let failed = accounts[0]
        .0
        .get_health_check(accounts[0].1, &checks[0].id)
        .await
        .unwrap();
    assert_eq!(failed.state.healthy, None);
}
