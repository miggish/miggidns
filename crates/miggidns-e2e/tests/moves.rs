//! Moving a zone to another account (instance admins only): the zone keeps
//! its records and DNSSEC keys, the shared pool's nodes answer for it
//! throughout, the accounts' own pools hand it over, and everything that
//! belongs to the sending account (TSIG keys, health checks), the receiving
//! account's standing and overlapping zones in shared pools refuse it. A
//! zone the sending account's free tier kept off a shared pool is served
//! there again, and the accounts' health checks follow their zones.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use miggidns_api::{
    Client,
    types::{
        AccountStanding, AuditQuery, HealthCheck, HealthCheckKind, NewHealthCheck, NewRecord,
        NewSetupKey, NewTsigKey, NewZone, RecordPatch, RecordType, TransferSettings,
        ZoneMoveBlockerKind as Kind,
    },
};
use miggidns_e2e::{ControlPlane, Instance, Node, Options, TestDb, api_error, require_direct};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};

fn zone(name: &str) -> NewZone {
    NewZone { name: name.into() }
}

async fn add_a(client: &Client, account: &str, zone: &str, name: &str, addr: &str) -> String {
    client
        .create_record(
            account,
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
        .unwrap()
        .id
}

/// A node that joined with `token` as `name`, started.
fn start_node(token: &str, name: &str) -> Node {
    let mut node = Node::new();
    node.heartbeat = Some(1);
    node.register(token, name);
    node.start();
    node
}

/// The join token of a setup key of `account`'s own pool.
async fn account_key(client: &Client, account: &str) -> String {
    client
        .create_setup_key(
            account,
            &NewSetupKey {
                name: "e2e".into(),
                ..NewSetupKey::default()
            },
        )
        .await
        .unwrap()
        .join_token
}

/// The cause and zone count of `account`'s last usage change.
async fn last_count(db: &TestDb, account: &str) -> (String, i32) {
    let row = db
        .client()
        .await
        .query_one(
            "SELECT cause, zones FROM account_count_changes WHERE account_id = $1
             ORDER BY id DESC LIMIT 1",
            &[&account],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1))
}

/// The kinds of the blockers the check finds for moving `zone`.
async fn blocked(admin: &Client, from: &str, zone: &str, to: &str) -> Vec<Kind> {
    let check = admin.zone_move_check(from, zone, to).await.unwrap();
    assert_eq!((check.from.as_str(), check.to.as_str()), (from, to));
    assert_eq!(check.zone, zone);
    check.blockers.iter().map(|b| b.kind).collect()
}

/// The move is refused with 409 and a message naming each blocker the
/// check found; the zone stays where it was.
async fn refused(admin: &Client, from: &str, zone: &str, to: &str) {
    let check = admin.zone_move_check(from, zone, to).await.unwrap();
    assert!(!check.blockers.is_empty(), "{zone}: no blockers");
    let (status, message) = api_error(admin.move_zone(from, zone, to).await);
    assert_eq!(status, 409, "{message}");
    for b in &check.blockers {
        assert!(message.contains(&b.detail), "{message} lacks {}", b.detail);
    }
    admin.get_zone(from, zone).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_zone_moves_with_its_records_and_keys() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let (client, main) = (&instance.admin.client, instance.account.id.as_str());
    // One shared pool: new zones go to it and to their account's own pool.
    let edge = admin.create_instance_pool("edge").await.unwrap().id;
    let key = admin
        .create_instance_pool_setup_key(
            &edge,
            &NewSetupKey {
                name: "e2e".into(),
                ..NewSetupKey::default()
            },
        )
        .await
        .unwrap();
    let shared = start_node(&key.join_token, "edge1");
    let (bea, other) = instance.other_account(&cp, "bea", "other").await;
    let other = other.id.as_str();
    let mains = start_node(&account_key(client, main).await, "main1");
    let beas = start_node(&account_key(&bea.client, other).await, "bea1");

    client
        .create_zone(main, &zone("example.com"))
        .await
        .unwrap();
    add_a(client, main, "example.com", "www", "192.0.2.1").await;
    let dnssec = client.enable_dnssec(main, "example.com", 0).await.unwrap();
    assert!(!dnssec.ds.is_empty());
    let before = client.get_zone(main, "example.com").await.unwrap();
    let records = client.list_records(main, "example.com").await.unwrap();
    for node in [&shared, &mains] {
        node.eventually("www.example.com.", "192.0.2.1", Duration::from_secs(10))
            .await;
    }
    // bea's node may still be starting: it serves no zone of main's, so it
    // refuses once it answers at all.
    beas.eventually("www.example.com.", "REFUSED", Duration::from_secs(10))
        .await;

    // Instance admins only: the accounts' own tokens may not, nobody
    // without a token may.
    for token in [client, &bea.client] {
        assert_eq!(
            api_error(token.zone_move_check(main, "example.com", other).await).0,
            403
        );
        assert_eq!(
            api_error(token.move_zone(main, "example.com", other).await).0,
            403
        );
    }
    let anon = cp.client();
    assert_eq!(
        api_error(anon.move_zone(main, "example.com", other).await).0,
        401
    );
    // Unknown accounts and zones, and no move within an account.
    for (from, name, to, want) in [
        (main, "example.com", "nobody", "Account not found"),
        ("nobody", "example.com", other, "Account not found"),
        (main, "example.org", other, "Zone not found"),
    ] {
        assert_eq!(
            api_error(admin.zone_move_check(from, name, to).await),
            (404, want.to_string())
        );
        assert_eq!(
            api_error(admin.move_zone(from, name, to).await),
            (404, want.to_string())
        );
    }
    assert_eq!(
        api_error(admin.move_zone(main, "example.com", main).await).0,
        400
    );

    assert!(blocked(admin, main, "example.com", other).await.is_empty());
    let moved = admin
        .with_actor("user:42 (owner)")
        .move_zone(main, "Example.COM.", other)
        .await
        .unwrap();
    // The shared pool's node never lost it.
    assert_eq!(shared.answer("www.example.com.").await, "192.0.2.1");
    assert_eq!(moved.id, before.id);
    assert_eq!(moved.name, "example.com");
    assert!(moved.serial > before.serial, "{moved:?}");

    // The zone is the other account's, records and keys as they were.
    assert_eq!(
        api_error(client.get_zone(main, "example.com").await),
        (404, "Zone not found".into())
    );
    assert_eq!(
        bea.client.get_zone(other, "example.com").await.unwrap(),
        moved
    );
    assert_eq!(
        bea.client.list_records(other, "example.com").await.unwrap(),
        records
    );
    let after = bea.client.zone_dnssec(other, "example.com").await.unwrap();
    assert_eq!(after.ds, dnssec.ds, "the DS at the parent stays valid");
    assert_eq!(after.keys, dnssec.keys);
    let pools = bea
        .client
        .list_zone_pools(other, "example.com")
        .await
        .unwrap();
    assert_eq!(pools.len(), 2, "{pools:?}");
    assert!(pools.iter().all(|p| p.state == "active"), "{pools:?}");
    assert!(pools.iter().any(|p| p.pool_id == edge));

    // The account pools' nodes hand it over; the shared one keeps it, and
    // the new owner's changes reach it.
    beas.eventually("www.example.com.", "192.0.2.1", Duration::from_secs(10))
        .await;
    mains
        .eventually("www.example.com.", "REFUSED", Duration::from_secs(10))
        .await;
    add_a(&bea.client, other, "example.com", "new", "192.0.2.2").await;
    for node in [&shared, &beas] {
        node.eventually("new.example.com.", "192.0.2.2", Duration::from_secs(10))
            .await;
    }

    // Both accounts' audit logs and usage have it.
    for (account, action) in [(main, "zone.move_out"), (other, "zone.move_in")] {
        let page = admin
            .list_audit(
                account,
                &AuditQuery {
                    action: Some(action.into()),
                    ..AuditQuery::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(page.entries.len(), 1, "{account}: {page:?}");
        let entry = &page.entries[0];
        assert_eq!(entry.zone.as_deref(), Some("example.com"));
        assert_eq!(entry.actor.as_deref(), Some("user:42 (owner)"));
        assert_eq!(
            entry.changes,
            serde_json::json!({ "zone": "example.com", "from": main, "to": other })
        );
    }
    assert_eq!(last_count(&db, main).await, ("zone_move_out".into(), 0));
    assert_eq!(last_count(&db, other).await, ("zone_move_in".into(), 1));

    // And back: the same primitive the other way.
    admin.move_zone(other, "example.com", main).await.unwrap();
    mains
        .eventually("new.example.com.", "192.0.2.2", Duration::from_secs(10))
        .await;
    beas.eventually("www.example.com.", "REFUSED", Duration::from_secs(10))
        .await;
    assert_eq!(shared.answer("www.example.com.").await, "192.0.2.1");
}

#[tokio::test(flavor = "multi_thread")]
async fn what_belongs_to_the_account_or_overlaps_refuses_a_move() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let (client, main) = (&instance.admin.client, instance.account.id.as_str());
    let edge = admin.create_instance_pool("edge").await.unwrap().id;
    let (bea, other) = instance.other_account(&cp, "bea", "other").await;
    let other = other.id.as_str();
    let (carol, third) = instance.other_account(&cp, "carol", "third").await;
    let third = third.id.as_str();

    for name in [
        "keyed.example",
        "checked.example",
        "taken.example",
        "example.com",
        "sub.example.com",
        "plain.example",
        "legacy.example",
    ] {
        client.create_zone(main, &zone(name)).await.unwrap();
    }
    // Two accounts have one name only where one of them is not in the
    // shared pool.
    client
        .unpublish_zone(main, "taken.example", &edge)
        .await
        .unwrap();
    bea.client
        .create_zone(other, &zone("taken.example"))
        .await
        .unwrap();

    // A TSIG key for updates and for transfers from the nodes.
    let key = client
        .create_tsig_key(
            main,
            &NewTsigKey {
                name: "updates".into(),
                zones: vec!["keyed.example".into()],
                ..NewTsigKey::default()
            },
        )
        .await
        .unwrap()
        .key;
    client
        .set_zone_transfers(
            main,
            "keyed.example",
            &TransferSettings {
                allow: vec!["192.0.2.0/24".into()],
                key: key.id.clone(),
                notify: Vec::new(),
            },
        )
        .await
        .unwrap();
    let check = admin
        .zone_move_check(main, "keyed.example", other)
        .await
        .unwrap();
    assert_eq!(check.blockers.len(), 2, "{check:?}");
    assert!(
        check
            .blockers
            .iter()
            .all(|b| b.kind == Kind::TsigKey && b.id.as_deref() == Some(key.id.as_str())),
        "{check:?}"
    );
    refused(admin, main, "keyed.example", other).await;

    // A record decided by a health check.
    let health = client
        .create_health_check(
            main,
            &NewHealthCheck {
                name: "web".into(),
                kind: HealthCheckKind::Http,
                target: "http://health.example.com/".into(),
                expect_status: 0,
                expect_body: String::new(),
                interval: 0,
                timeout: 0,
                threshold: 0,
            },
        )
        .await
        .unwrap();
    let record = client
        .create_record(
            main,
            "checked.example",
            &NewRecord {
                name: "www".into(),
                record_type: RecordType::A,
                ttl: 60,
                data: "192.0.2.10".into(),
                weight: 0,
                health_check: Some(health.id.clone()),
            },
        )
        .await
        .unwrap();
    let check = admin
        .zone_move_check(main, "checked.example", other)
        .await
        .unwrap();
    assert_eq!(check.blockers.len(), 1, "{check:?}");
    assert_eq!(check.blockers[0].kind, Kind::HealthCheck);
    assert_eq!(check.blockers[0].id.as_deref(), Some(health.id.as_str()));
    refused(admin, main, "checked.example", other).await;

    // The receiving account has the name already.
    assert_eq!(
        blocked(admin, main, "taken.example", other).await,
        [Kind::NameTaken]
    );
    refused(admin, main, "taken.example", other).await;

    // The sending account keeps a subzone in the shared pool.
    let check = admin
        .zone_move_check(main, "example.com", other)
        .await
        .unwrap();
    assert_eq!(check.blockers.len(), 1, "{check:?}");
    assert_eq!(check.blockers[0].kind, Kind::NestedZone);
    assert_eq!(check.blockers[0].id.as_deref(), Some("sub.example.com"));
    refused(admin, main, "example.com", other).await;
    // The other way round too: the subzone may not go without its parent.
    assert_eq!(
        blocked(admin, main, "sub.example.com", other).await,
        [Kind::NestedZone]
    );

    // A third account's overlapping zone in the shared pool, from before
    // the pool refused overlaps (the API cannot make one any more).
    carol
        .client
        .create_zone(third, &zone("x.legacy.example"))
        .await
        .unwrap_err();
    // Its zone in the shared pool, renamed in the database as if made then.
    carol
        .client
        .create_zone(third, &zone("y.other.example"))
        .await
        .unwrap();
    let pg = db.client().await;
    for sql in [
        "UPDATE zone_pools SET zone_name = 'x.legacy.example'
         WHERE zone_id IN (SELECT id FROM zones WHERE account_id = $1)",
        "UPDATE zones SET name = 'x.legacy.example' WHERE account_id = $1",
    ] {
        pg.execute(sql, &[&third]).await.unwrap();
    }
    let shared = pg
        .query_one(
            "SELECT count(*) FROM zone_pools zp JOIN zones z ON z.id = zp.zone_id
             WHERE zp.pool_id = $1 AND z.account_id = $2",
            &[&edge, &third],
        )
        .await
        .unwrap()
        .get::<_, i64>(0);
    assert_eq!(shared, 1, "carol's zone is in the shared pool");
    let check = admin
        .zone_move_check(main, "legacy.example", other)
        .await
        .unwrap();
    assert_eq!(check.blockers.len(), 1, "{check:?}");
    assert_eq!(check.blockers[0].kind, Kind::PoolConflict);
    assert_eq!(check.blockers[0].id.as_deref(), Some("x.legacy.example"));
    refused(admin, main, "legacy.example", other).await;

    // The receiving account's standing: at its limit, paused, on the free
    // tier with another zone; a moved zone counts at once.
    let standing = AccountStanding {
        zone_limit: Some(1),
        paused: true,
        served: Some(vec!["taken.example".into()]),
        ..AccountStanding::default()
    };
    admin.put_standing(other, &standing).await.unwrap();
    assert_eq!(
        blocked(admin, main, "plain.example", other).await,
        [Kind::ZoneLimit, Kind::Paused, Kind::FreeTier]
    );
    refused(admin, main, "plain.example", other).await;
    let free = AccountStanding {
        served: Some(vec!["taken.example".into()]),
        ..AccountStanding::default()
    };
    admin.put_standing(other, &free).await.unwrap();
    assert_eq!(
        blocked(admin, main, "plain.example", other).await,
        [Kind::FreeTier]
    );
    refused(admin, main, "plain.example", other).await;
    // Its free zone may be the moved one.
    let both = AccountStanding {
        served: Some(vec!["taken.example".into(), "plain.example".into()]),
        ..AccountStanding::default()
    };
    admin.put_standing(other, &both).await.unwrap();
    admin.move_zone(main, "plain.example", other).await.unwrap();
    admin
        .put_standing(other, &AccountStanding::default())
        .await
        .unwrap();

    // Each blocker gone, the move goes through.
    client
        .update_record(
            main,
            "checked.example",
            &record.id,
            &RecordPatch {
                health_check: Some(String::new()),
                ..RecordPatch::default()
            },
        )
        .await
        .unwrap();
    admin
        .move_zone(main, "checked.example", other)
        .await
        .unwrap();
    client.delete_zone(main, "sub.example.com").await.unwrap();
    admin.move_zone(main, "example.com", other).await.unwrap();
    // Listed by when they were made, which a move does not change.
    let theirs: Vec<String> = bea
        .client
        .list_zones(other)
        .await
        .unwrap()
        .into_iter()
        .map(|z| z.name)
        .collect();
    assert_eq!(
        theirs,
        [
            "checked.example",
            "example.com",
            "plain.example",
            "taken.example"
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_zone_off_a_shared_pool_for_the_free_tier_is_served_there_again() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let (client, main) = (&instance.admin.client, instance.account.id.as_str());
    let edge = admin.create_instance_pool("edge").await.unwrap().id;
    let key = admin
        .create_instance_pool_setup_key(
            &edge,
            &NewSetupKey {
                name: "e2e".into(),
                ..NewSetupKey::default()
            },
        )
        .await
        .unwrap();
    let shared = start_node(&key.join_token, "edge1");
    let (bea, other) = instance.other_account(&cp, "bea", "other").await;
    let other = other.id.as_str();

    for name in ["kept.example", "free.example"] {
        client.create_zone(main, &zone(name)).await.unwrap();
    }
    add_a(client, main, "free.example", "www", "192.0.2.1").await;
    shared
        .eventually("www.free.example.", "192.0.2.1", Duration::from_secs(10))
        .await;
    // The sending account's free tier serves the other zone only: this one
    // is suspended in the shared pool, off its node.
    let free = AccountStanding {
        served: Some(vec!["kept.example".into()]),
        ..AccountStanding::default()
    };
    admin.put_standing(main, &free).await.unwrap();
    shared
        .eventually("www.free.example.", "REFUSED", Duration::from_secs(10))
        .await;
    let pools = client.list_zone_pools(main, "free.example").await.unwrap();
    let state = |pools: &[miggidns_api::types::ZonePool]| {
        pools
            .iter()
            .find(|p| p.pool_id == edge)
            .map(|p| p.state.clone())
    };
    assert_eq!(state(&pools).as_deref(), Some("suspended"), "{pools:?}");

    // The receiving account has no free tier: the zone is active in the
    // shared pool again, and its node gets it whole.
    assert!(blocked(admin, main, "free.example", other).await.is_empty());
    admin.move_zone(main, "free.example", other).await.unwrap();
    let pools = bea
        .client
        .list_zone_pools(other, "free.example")
        .await
        .unwrap();
    assert_eq!(state(&pools).as_deref(), Some("active"), "{pools:?}");
    shared
        .eventually("www.free.example.", "192.0.2.1", Duration::from_secs(10))
        .await;
    // The sending account's served zone stays on it.
    add_a(client, main, "kept.example", "www", "192.0.2.3").await;
    shared
        .eventually("www.kept.example.", "192.0.2.3", Duration::from_secs(10))
        .await;
}

/// An HTTP server on 127.0.0.1 a health check targets: 200 when up, 500
/// otherwise; it counts the connections it gets.
struct Target {
    port: u16,
    hits: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Target {
    async fn start(up: bool) -> Target {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = hits.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    continue;
                };
                counted.fetch_add(1, Ordering::SeqCst);
                let status = if up {
                    "200 OK"
                } else {
                    "500 Internal Server Error"
                };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0; 1024];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let answer = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    );
                    let _ = socket.write_all(answer.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        Target { port, hits, task }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    /// A check of it every second, decided by two views.
    fn check(&self, name: &str) -> NewHealthCheck {
        NewHealthCheck {
            name: name.into(),
            kind: HealthCheckKind::Http,
            target: format!("http://127.0.0.1:{}/health", self.port),
            expect_status: 0,
            expect_body: String::new(),
            interval: 1,
            timeout: 1,
            threshold: 2,
        }
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Waits until the check is decided `healthy` by one node.
async fn decided(client: &Client, account: &str, id: &str, healthy: bool) -> HealthCheck {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let check = client.get_health_check(account, id).await.unwrap();
        let nodes = check.state.healthy_nodes + check.state.unhealthy_nodes;
        if check.state.healthy == Some(healthy) && nodes == 1 {
            return check;
        }
        assert!(
            Instant::now() < deadline,
            "check {id}: state {:?}, want healthy {healthy} by one node",
            check.state
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn health_checks_follow_the_accounts_zones() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start_with(
        &db,
        Options {
            extra_args: [
                "--allow-private-health-targets",
                "--health-min-interval",
                "1s",
            ]
            .map(String::from)
            .to_vec(),
            ..Options::default()
        },
    )
    .await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let (client, main) = (&instance.admin.client, instance.account.id.as_str());
    let edge = admin.create_instance_pool("edge").await.unwrap().id;
    let key = admin
        .create_instance_pool_setup_key(
            &edge,
            &NewSetupKey {
                name: "e2e".into(),
                ..NewSetupKey::default()
            },
        )
        .await
        .unwrap();
    // The only node anywhere: what it runs is what decides the checks.
    let mut shared = Node::new();
    shared.heartbeat = Some(1);
    shared.allow_private_health_targets();
    shared.health_min_interval(1);
    shared.register(&key.join_token, "edge1");
    shared.start();
    let (bea, other) = instance.other_account(&cp, "bea", "other").await;
    let other = other.id.as_str();

    // The sending account's only zone in the shared pool, and a check of
    // it no record uses (it does not block the move): the node runs it.
    client
        .create_zone(main, &zone("moved.example"))
        .await
        .unwrap();
    let theirs = Target::start(true).await;
    let mains = client
        .create_health_check(main, &theirs.check("main"))
        .await
        .unwrap();
    decided(client, main, &mains.id, true).await;

    // The receiving account has no zone yet, so the node has none of its
    // checks: one that fails and one that passes.
    let (down, up) = (Target::start(false).await, Target::start(true).await);
    let failing = bea
        .client
        .create_health_check(other, &down.check("down"))
        .await
        .unwrap();
    let passing = bea
        .client
        .create_health_check(other, &up.check("up"))
        .await
        .unwrap();
    assert_eq!(down.hits() + up.hits(), 0, "no node runs them yet");

    admin.move_zone(main, "moved.example", other).await.unwrap();

    // The receiving account's checks reached the node with the zone: it
    // runs them, and a record of each answers as decided.
    for (data, check) in [("192.0.2.1", &failing), ("192.0.2.2", &passing)] {
        bea.client
            .create_record(
                other,
                "moved.example",
                &NewRecord {
                    name: "www".into(),
                    record_type: RecordType::A,
                    ttl: 60,
                    data: data.into(),
                    weight: 0,
                    health_check: Some(check.id.clone()),
                },
            )
            .await
            .unwrap();
    }
    decided(&bea.client, other, &failing.id, false).await;
    decided(&bea.client, other, &passing.id, true).await;
    shared
        .eventually("www.moved.example.", "192.0.2.2", Duration::from_secs(10))
        .await;

    // The sending account has no zone left in the pool: the node dropped
    // its check and runs it no more.
    let before = theirs.hits();
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(theirs.hits(), before, "the node still runs main's check");
    assert!(down.hits() > 0 && up.hits() > 0);
}
