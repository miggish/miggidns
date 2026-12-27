//! Secondary DNS: zones the control plane transfers from the customer's
//! primaries (a fake primary with hickory-proto, [`Primary`]), NOTIFY to
//! the nodes, expiry; and zones others transfer from the nodes (BIND's
//! `dig` as the secondary) and get NOTIFY for ([`NotifyListener`]).

use std::{
    net::SocketAddr,
    process::Command,
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use hickory_proto::{
    op::{Message, OpCode, Query, UpdateMessage},
    rr::{
        DNSClass, RData, Record, RecordType, TSigner,
        rdata::{A, SOA, tsig::TsigAlgorithm},
    },
};
use miggidns_api::{
    Client,
    types::{
        AuditQuery, CreatedTsigKey, NewRecord, NewSecondaryZone, NewSetupKey, NewTsigKey, NewZone,
        RecordType as ApiType, SecondarySettings, TransferSettings, ZoneImport, ZoneKind,
        ZoneSecondary,
    },
};
use miggidns_e2e::{
    ControlPlane, Instance, Node, Options, TestDb, api_error, dns,
    primary::{IxfrMode, NotifyListener, Primary, name},
};
use tokio::net::UdpSocket;

const ZONE: &str = "sec.example";
const SECRETARY: &str = "Zone sec.example is a secondary zone; its records come from its primaries";

/// The control plane with transfers to and from 127.0.0.1 and quick
/// timers.
async fn start_cp(db: &TestDb) -> ControlPlane {
    let extra_args = [
        "--allow-private-transfer-addresses",
        "--secondary-timer-floor",
        "1s",
        "--secondary-tick",
        "200ms",
        "--notify-delay",
        "300ms",
    ]
    .map(String::from)
    .to_vec();
    ControlPlane::start_with(
        db,
        Options {
            extra_args,
            ..Options::default()
        },
    )
    .await
}

/// The zone records of sec.example's primary at version `v`: www gets
/// 192.0.2.<v>.
fn version(v: u8) -> Vec<String> {
    vec![
        "sec.example. 3600 NS ns.primary.example.".into(),
        format!("www.sec.example. 300 A 192.0.2.{v}"),
        "sec.example. 300 MX 10 mail.sec.example.".into(),
        "mail.sec.example. 300 A 192.0.2.100".into(),
        format!("v{v}.sec.example. 60 TXT \"version {v}\""),
    ]
}

fn strs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

/// A TSIG key of the account for `zones`.
async fn new_key(client: &Client, account: &str, zones: &[&str]) -> CreatedTsigKey {
    client
        .create_tsig_key(
            account,
            &NewTsigKey {
                name: "transfers".into(),
                zones: zones.iter().map(|z| z.to_string()).collect(),
                ..NewTsigKey::default()
            },
        )
        .await
        .unwrap()
}

/// What signs with `key`, for hickory.
fn signer(key: &CreatedTsigKey) -> TSigner {
    TSigner::new(
        STANDARD.decode(&key.secret).unwrap(),
        TsigAlgorithm::from_name(name(&key.key.algorithm)),
        name(&format!("{}.", key.key.key_name)),
        300,
    )
    .unwrap()
}

/// The zone's records as `name type ttl data`, sorted.
async fn records(client: &Client, account: &str, zone: &str) -> Vec<String> {
    let mut rows: Vec<String> = client
        .list_records(account, zone)
        .await
        .unwrap()
        .into_iter()
        .map(|r| format!("{} {} {} {}", r.name, r.record_type, r.ttl, r.data))
        .collect();
    rows.sort();
    rows
}

/// Polls the zone's secondary state until `done` holds.
#[track_caller]
fn wait_secondary<'a>(
    client: &'a Client,
    account: &'a str,
    zone: &'a str,
    what: &'a str,
    done: impl Fn(&ZoneSecondary) -> bool + 'a,
) -> impl Future<Output = ZoneSecondary> + 'a {
    let caller = std::panic::Location::caller();
    async move {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let s = client.zone_secondary(account, zone).await.unwrap();
            if done(&s) {
                return s;
            }
            assert!(
                Instant::now() < deadline,
                "{caller}: {what} did not happen: {s:?}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

async fn create_secondary(
    client: &Client,
    account: &str,
    primary: &Primary,
    key: Option<&CreatedTsigKey>,
) {
    let zone = client
        .create_secondary_zone(
            account,
            &NewSecondaryZone {
                name: ZONE.into(),
                kind: ZoneKind::Secondary,
                primaries: vec![primary.addr().to_string()],
                primary_key: key.map(|k| k.key.id.clone()),
            },
        )
        .await
        .unwrap();
    assert_eq!(zone.kind, ZoneKind::Secondary);
}

/// A node of the account's pool, started.
async fn start_node(client: &Client, account: &str) -> Node {
    let token = client
        .create_setup_key(
            account,
            &NewSetupKey {
                name: "e2e".into(),
                ..NewSetupKey::default()
            },
        )
        .await
        .unwrap()
        .join_token;
    let mut node = Node::new();
    node.register(&token, "sec1");
    node.start();
    node
}

#[tokio::test(flavor = "multi_thread")]
async fn private_addresses_need_the_test_flag() {
    let db = TestDb::new().await;
    // Without --allow-private-transfer-addresses.
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    for primary in ["127.0.0.1", "10.0.0.1:5353", "[::1]:53", "192.0.2.1"] {
        let (status, message) = api_error(
            client
                .create_secondary_zone(
                    account,
                    &NewSecondaryZone {
                        name: ZONE.into(),
                        kind: ZoneKind::Secondary,
                        primaries: vec![primary.into()],
                        primary_key: None,
                    },
                )
                .await,
        );
        assert_eq!(status, 400, "{primary}: {message}");
        assert!(message.contains("not a public address"), "{message}");
    }
    client
        .create_zone(
            account,
            &NewZone {
                name: "out.example".into(),
            },
        )
        .await
        .unwrap();
    let key = new_key(client, account, &["out.example"]).await;
    let (status, message) = api_error(
        client
            .set_zone_transfers(
                account,
                "out.example",
                &TransferSettings {
                    allow: vec!["192.0.2.0/24".into()],
                    key: key.key.id.clone(),
                    notify: vec!["127.0.0.1".into()],
                },
            )
            .await,
    );
    assert_eq!(status, 400);
    assert!(message.contains("not a public address"), "{message}");
}

#[tokio::test(flavor = "multi_thread")]
async fn secondary_zones_are_read_only() {
    let db = TestDb::new().await;
    let cp = start_cp(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let primary = Primary::start("sec.example.", 2099010101, &strs(&version(1))).await;

    // Bad requests.
    let bad = |kind: &str, body: serde_json::Value| (kind.to_string(), body);
    for (what, body) in [
        bad("kind", serde_json::json!({"name": ZONE, "kind": "stub"})),
        bad(
            "no primaries",
            serde_json::json!({"name": ZONE, "kind": "secondary"}),
        ),
        bad(
            "primaries of a primary zone",
            serde_json::json!({"name": ZONE, "primaries": ["127.0.0.1"]}),
        ),
        bad(
            "unknown key",
            serde_json::json!({"name": ZONE, "kind": "secondary",
                "primaries": [primary.addr().to_string()],
                "primaryKey": "00000000-0000-4000-8000-000000000000"}),
        ),
        bad(
            "a name",
            serde_json::json!({"name": ZONE, "kind": "secondary", "primaries": ["ns1.example"]}),
        ),
    ] {
        let (status, body) = cp
            .request_as(
                "POST",
                &format!("/accounts/{account}/zones"),
                &body.to_string(),
                &instance.admin.token,
            )
            .await
            .unwrap();
        assert_eq!(status, 400, "{what}: {body}");
    }

    create_secondary(client, account, &primary, None).await;
    let s = wait_secondary(client, account, ZONE, "the first transfer", |s| {
        s.primary_serial == Some(2099010101)
    })
    .await;
    assert!(!s.expired && s.last_error.is_none(), "{s:?}");
    assert_eq!(s.primaries, [primary.addr().to_string()]);
    let zone = client.get_zone(account, ZONE).await.unwrap();
    assert_eq!(zone.serial, 2099010101, "the primary's serial");
    assert_eq!(zone.kind, ZoneKind::Secondary);
    // The primary's apex NS is not taken: the zone's name servers are ours.
    assert_eq!(
        records(client, account, ZONE).await,
        [
            "@ MX 300 10 mail.sec.example.",
            "mail A 300 192.0.2.100",
            "v1 TXT 60 version 1",
            "www A 300 192.0.2.1",
        ]
    );

    // The records API, imports and RFC 2136 updates refuse to change them.
    let conflict = (409, SECRETARY.to_string());
    let new = NewRecord {
        name: "x".into(),
        record_type: ApiType::A,
        ttl: 60,
        data: "192.0.2.7".into(),
        weight: 0,
        health_check: None,
    };
    assert_eq!(
        api_error(client.create_record(account, ZONE, &new).await),
        conflict
    );
    let www = client
        .list_records(account, ZONE)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.name == "www")
        .unwrap();
    assert_eq!(
        api_error(client.delete_record(account, ZONE, &www.id).await),
        conflict
    );
    let import = ZoneImport {
        zone: "$ORIGIN sec.example.\nx 60 A 192.0.2.7\n".into(),
        ..ZoneImport::default()
    };
    assert_eq!(
        api_error(client.import_zone(account, ZONE, &import).await),
        conflict
    );
    let key = new_key(client, account, &[ZONE]).await;
    assert_eq!(update_rcode(&cp, ZONE, &key).await, "REFUSED");
    assert_eq!(records(client, account, ZONE).await.len(), 4);

    // Settings: other primaries, a key that does not exist.
    let (status, message) = api_error(
        client
            .set_zone_secondary(
                account,
                ZONE,
                &SecondarySettings {
                    primaries: vec![primary.addr().to_string()],
                    primary_key: Some("nope".into()),
                },
            )
            .await,
    );
    assert_eq!(status, 400, "{message}");
    // A primary zone has no secondary settings.
    client
        .create_zone(
            account,
            &NewZone {
                name: "out.example".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        api_error(client.zone_secondary(account, "out.example").await),
        (409, "Zone out.example is not a secondary zone".to_string())
    );

    // Transfer settings: checked; their key cannot be deleted.
    let transfers = |allow: &[&str], key: &str| TransferSettings {
        allow: allow.iter().map(|a| a.to_string()).collect(),
        key: key.into(),
        notify: Vec::new(),
    };
    for (allow, k) in [
        (&["0.0.0.0/0"][..], key.key.id.as_str()),
        (&["::/0"][..], key.key.id.as_str()),
        (&["10.0.0.0/7"][..], key.key.id.as_str()),
        (&[][..], key.key.id.as_str()),
        (&["192.0.2.1"][..], ""),
        (&["192.0.2.1"][..], "00000000-0000-4000-8000-000000000000"),
    ] {
        let (status, message) = api_error(
            client
                .set_zone_transfers(account, ZONE, &transfers(allow, k))
                .await,
        );
        assert_eq!(status, 400, "{allow:?} {k:?}: {message}");
    }
    let set = client
        .set_zone_transfers(
            account,
            ZONE,
            &transfers(&["192.0.2.77/24", "127.0.0.1"], &key.key.id),
        )
        .await
        .unwrap();
    assert_eq!(set.allow, ["192.0.2.0/24", "127.0.0.1"]);
    assert_eq!(set.key_name, key.key.key_name);
    assert_eq!(client.zone_transfers(account, ZONE).await.unwrap(), set);
    let (status, message) = api_error(client.delete_tsig_key(account, &key.key.id).await);
    assert_eq!(status, 409, "{message}");
    client.delete_zone_transfers(account, ZONE).await.unwrap();
    assert_eq!(api_error(client.zone_transfers(account, ZONE).await).0, 404);

    // The audit log has the zone's story.
    let page = client
        .list_zone_audit(account, ZONE, &AuditQuery::default())
        .await
        .unwrap();
    let seen: Vec<(String, String)> = page
        .entries
        .iter()
        .map(|e| (e.action.clone(), e.source.clone()))
        .collect();
    for want in [
        ("zone.create", "api"),
        ("records.change", "secondary-transfer"),
        ("zone.expired", "secondary-transfer"),
        ("zone.transfers", "api"),
    ] {
        assert!(
            seen.iter().any(|(a, s)| (a.as_str(), s.as_str()) == want),
            "{want:?} not in {seen:?}"
        );
    }

    // Made a primary zone: the records stay and can be changed.
    client.delete_zone_secondary(account, ZONE).await.unwrap();
    let zone = client.get_zone(account, ZONE).await.unwrap();
    assert_eq!(zone.kind, ZoneKind::Primary);
    client.create_record(account, ZONE, &new).await.unwrap();
    assert_eq!(records(client, account, ZONE).await.len(), 5);
}

/// The rcode of an RFC 2136 update adding `x.<zone> A`, signed with
/// `key`, sent to the control plane's update listener.
async fn update_rcode(cp: &ControlPlane, zone: &str, key: &CreatedTsigKey) -> String {
    let mut update = Message::query();
    update.metadata.op_code = OpCode::Update;
    update.metadata.recursion_desired = false;
    let mut q = Query::new();
    q.set_name(name(&format!("{zone}.")))
        .set_query_class(DNSClass::IN)
        .set_query_type(RecordType::SOA);
    update.add_zone(q);
    let record = Record::from_rdata(
        name(&format!("x.{zone}.")),
        60,
        RData::A(A::new(192, 0, 2, 7)),
    );
    update.add_update(record);
    update.finalize(&signer(key), unix_now()).unwrap();
    let answer = dns::exchange_udp(cp.dns_update_addr(), &update.to_vec().unwrap())
        .await
        .unwrap();
    dns::rcode_name(Message::from_vec(&answer).unwrap().metadata.response_code)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test(flavor = "multi_thread")]
async fn transfers_from_primaries() {
    let db = TestDb::new().await;
    let cp = start_cp(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    // Transfer-only keys: they may update no zone.
    let key = new_key(client, account, &[]).await;
    let primary = Primary::start("sec.example.", 100, &strs(&version(1))).await;
    primary.set_key(Some(signer(&key)));

    // The first transfer is an AXFR, signed.
    create_secondary(client, account, &primary, Some(&key)).await;
    wait_secondary(client, account, ZONE, "the first transfer", |s| {
        s.primary_serial == Some(100)
    })
    .await;
    let log = primary.take_log();
    assert!(log.iter().any(|i: &String| i == "SOA signed"), "{log:?}");
    assert!(log.iter().any(|i: &String| i == "AXFR signed"), "{log:?}");
    assert!(!log.iter().any(|q| q.starts_with("IXFR")), "{log:?}");
    // Our serial was higher than the primary's 100: ours goes on.
    let first = client.get_zone(account, ZONE).await.unwrap().serial;
    assert!(first > 100);

    // A change: IXFR.
    primary.set(101, &strs(&version(2)));
    client.refresh_zone_secondary(account, ZONE).await.unwrap();
    wait_secondary(client, account, ZONE, "the IXFR", |s| {
        s.primary_serial == Some(101)
    })
    .await;
    let log = primary.take_log();
    assert!(log.iter().any(|i: &String| i == "IXFR signed"), "{log:?}");
    assert!(!log.iter().any(|q| q.starts_with("AXFR")), "{log:?}");
    let rows = records(client, account, ZONE).await;
    assert!(
        rows.iter().any(|i: &String| i == "www A 300 192.0.2.2"),
        "{rows:?}"
    );
    assert!(
        rows.iter().any(|i: &String| i == "v2 TXT 60 version 2"),
        "{rows:?}"
    );
    assert!(!rows.iter().any(|r| r.starts_with("v1 ")), "{rows:?}");
    assert!(client.get_zone(account, ZONE).await.unwrap().serial > first);

    // A primary without IXFR, and one that ends an IXFR after its SOA:
    // AXFR after the IXFR; also after an IXFR that says nothing changed
    // though the SOA said otherwise.
    for (mode, serial, v) in [
        (IxfrMode::Refuse, 102, 3),
        (IxfrMode::Stale, 103, 6),
        (IxfrMode::SoaThenClose, 104, 4),
    ] {
        primary.set_ixfr(mode);
        primary.set(serial, &strs(&version(v)));
        client.refresh_zone_secondary(account, ZONE).await.unwrap();
        wait_secondary(client, account, ZONE, "the AXFR fallback", |s| {
            s.primary_serial == Some(serial)
        })
        .await;
        let log = primary.take_log();
        assert!(
            log.iter().any(|i: &String| i == "IXFR signed"),
            "{mode:?}: {log:?}"
        );
        assert!(
            log.iter().any(|i: &String| i == "AXFR signed"),
            "{mode:?}: {log:?}"
        );
        let rows = records(client, account, ZONE).await;
        assert!(
            rows.contains(&format!("www A 300 192.0.2.{v}")),
            "{mode:?}: {rows:?}"
        );
    }
    primary.set_ixfr(IxfrMode::Incremental);

    // The primary takes another key: the check fails, the zone keeps its
    // records.
    let other = new_key(client, account, &[]).await;
    primary.set_key(Some(signer(&other)));
    primary.set(105, &strs(&version(5)));
    let before = records(client, account, ZONE).await;
    client.refresh_zone_secondary(account, ZONE).await.unwrap();
    let s = wait_secondary(client, account, ZONE, "a TSIG error", |s| {
        s.last_error.is_some()
    })
    .await;
    assert_eq!(s.primary_serial, Some(104), "{s:?}");
    assert!(!s.expired, "{s:?}");
    assert_eq!(records(client, account, ZONE).await, before);
    // The zone's key changed to it: transfers go on.
    client
        .set_zone_secondary(
            account,
            ZONE,
            &SecondarySettings {
                primaries: vec![primary.addr().to_string()],
                primary_key: Some(other.key.id.clone()),
            },
        )
        .await
        .unwrap();
    let s = wait_secondary(
        client,
        account,
        ZONE,
        "the transfer with the new key",
        |s| s.primary_serial == Some(105),
    )
    .await;
    assert!(s.last_error.is_none(), "{s:?}");
    assert!(
        records(client, account, ZONE)
            .await
            .iter()
            .any(|i: &String| i == "www A 300 192.0.2.5")
    );

    // Every transfer is in the audit log.
    let page = client
        .list_zone_audit(
            account,
            ZONE,
            &AuditQuery {
                source: Some("secondary-transfer".into()),
                action: Some("records.change".into()),
                ..AuditQuery::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(page.entries.len(), 6, "{:?}", page.entries);
}

/// A transfer the database does not store is not asked for again before the
/// retry time; a refresh asks at once.
#[tokio::test(flavor = "multi_thread")]
async fn unsaved_transfers_wait_for_the_retry() {
    let db = TestDb::new().await;
    let cp = start_cp(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let sql = db.client().await;
    sql.batch_execute(
        "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS
             $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$;
         CREATE TRIGGER refuse BEFORE INSERT ON records
             FOR EACH ROW EXECUTE FUNCTION refuse();",
    )
    .await
    .unwrap();
    let primary = Primary::start("sec.example.", 100, &strs(&version(1))).await;
    create_secondary(client, account, &primary, None).await;

    // The scheduler looks for due zones every 200 ms.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let log = primary.take_log();
    let transfers = log.iter().filter(|q| q.starts_with("AXFR")).count();
    assert_eq!(transfers, 1, "{log:?}");

    sql.batch_execute("DROP TRIGGER refuse ON records")
        .await
        .unwrap();
    client.refresh_zone_secondary(account, ZONE).await.unwrap();
    wait_secondary(client, account, ZONE, "the transfer", |s| {
        s.primary_serial == Some(100)
    })
    .await;
}

/// Sends a NOTIFY for sec.example at `serial` to `server` from `from`;
/// the answer's rcode.
async fn send_notify(server: SocketAddr, from: [u8; 4], serial: u32) -> String {
    let mut m = Message::query();
    m.metadata.op_code = OpCode::Notify;
    m.metadata.authoritative = true;
    m.metadata.recursion_desired = false;
    m.add_query(Query::query(name("sec.example."), RecordType::SOA));
    m.add_answer(Record::from_rdata(
        name("sec.example."),
        300,
        RData::SOA(SOA::new(
            name("ns.primary.example."),
            name("hostmaster.primary.example."),
            serial,
            3600,
            60,
            1_209_600,
            300,
        )),
    ));
    let socket = UdpSocket::bind(SocketAddr::from((from, 0))).await.unwrap();
    socket.send_to(&m.to_vec().unwrap(), server).await.unwrap();
    let mut buf = vec![0; 4096];
    match tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buf)).await {
        Ok(Ok(n)) => dns::rcode_name(Message::from_vec(&buf[..n]).unwrap().metadata.response_code),
        _ => "no answer".into(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn notify_and_expiry_on_nodes() {
    let db = TestDb::new().await;
    let cp = start_cp(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let primary = Primary::start("sec.example.", 10, &strs(&version(1))).await;
    let node = start_node(client, account).await;

    create_secondary(client, account, &primary, None).await;
    node.eventually("www.sec.example.", "192.0.2.1", Duration::from_secs(20))
        .await;

    // A NOTIFY from the primary's address reaches the control plane through
    // the node: the change arrives without waiting for the refresh (an
    // hour).
    primary.set(11, &strs(&version(2)));
    primary.take_log();
    assert_eq!(
        send_notify(node.dns_addr(), [127, 0, 0, 1], 11).await,
        "NOERROR"
    );
    node.eventually("www.sec.example.", "192.0.2.2", Duration::from_secs(10))
        .await;
    // From elsewhere: refused, nothing asked.
    primary.set(12, &strs(&version(3)));
    primary.take_log();
    assert_eq!(
        send_notify(node.dns_addr(), [127, 0, 0, 2], 12).await,
        "REFUSED"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(primary.take_log().is_empty());
    assert_eq!(node.answer("www.sec.example.").await, "192.0.2.2");

    // Short timers: expired once the primary is gone for longer than
    // expire, served again when it is back.
    primary.set_timers(1, 1, 4);
    primary.set(13, &strs(&version(4)));
    assert_eq!(
        send_notify(node.dns_addr(), [127, 0, 0, 1], 13).await,
        "NOERROR"
    );
    node.eventually("www.sec.example.", "192.0.2.4", Duration::from_secs(10))
        .await;
    primary.set_down(true);
    node.eventually("www.sec.example.", "SERVFAIL", Duration::from_secs(20))
        .await;
    let s = client.zone_secondary(account, ZONE).await.unwrap();
    assert!(s.expired && s.last_error.is_some(), "{s:?}");
    primary.set_down(false);
    node.eventually("www.sec.example.", "192.0.2.4", Duration::from_secs(20))
        .await;
    let s = client.zone_secondary(account, ZONE).await.unwrap();
    assert!(!s.expired, "{s:?}");
    let page = client
        .list_zone_audit(
            account,
            ZONE,
            &AuditQuery {
                action: Some("zone.expired".into()),
                ..AuditQuery::default()
            },
        )
        .await
        .unwrap();
    let states: Vec<bool> = page
        .entries
        .iter()
        .map(|e| e.changes["expired"].as_bool().unwrap())
        .collect();
    // Served after the first transfer, expired, served again (newest
    // first).
    assert_eq!(states, [false, true, false], "{:?}", page.entries);
}

/// `dig` asking `server` for an AXFR of `zone`, with `args` before; its
/// output.
fn dig_axfr(server: SocketAddr, zone: &str, args: &[&str]) -> String {
    dig(server, zone, "AXFR", args)
}

/// `dig` asking `server` for `zone`'s `qtype`, with `args` before; its
/// output.
fn dig(server: SocketAddr, zone: &str, qtype: &str, args: &[&str]) -> String {
    let out = Command::new("dig")
        .args(args)
        .args([
            &format!("@{}", server.ip()),
            "-p",
            &server.port().to_string(),
            zone,
            qtype,
            "+time=2",
            "+tries=1",
        ])
        .output()
        .expect("run dig");
    String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
}

#[tokio::test(flavor = "multi_thread")]
async fn transfers_to_secondaries() {
    let db = TestDb::new().await;
    let cp = start_cp(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let zone = "out.example";
    client
        .create_zone(account, &NewZone { name: zone.into() })
        .await
        .unwrap();
    client
        .create_record(
            account,
            zone,
            &NewRecord {
                name: "www".into(),
                record_type: ApiType::A,
                ttl: 300,
                data: "192.0.2.80".into(),
                weight: 0,
                health_check: None,
            },
        )
        .await
        .unwrap();
    // Transfer-only keys: `zones: []`; left out is a 400.
    let (status, body) = cp
        .request_as(
            "POST",
            &format!("/accounts/{account}/tsig-keys"),
            r#"{"name":"k"}"#,
            &instance.admin.token,
        )
        .await
        .unwrap();
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("zones is required"), "{body}");
    let key = new_key(client, account, &[]).await;
    assert!(key.key.zones.is_empty());
    let wrong = new_key(client, account, &[]).await;
    // It may update no zone.
    assert_eq!(update_rcode(&cp, zone, &key).await, "NOTAUTH");
    assert!(
        client
            .list_records(account, zone)
            .await
            .unwrap()
            .iter()
            .all(|r| r.name != "x")
    );
    client
        .set_zone_transfers(
            account,
            zone,
            &TransferSettings {
                allow: vec!["127.0.0.1".into()],
                key: key.key.id.clone(),
                notify: Vec::new(),
            },
        )
        .await
        .unwrap();
    let node = start_node(client, account).await;
    node.eventually("www.out.example.", "192.0.2.80", Duration::from_secs(20))
        .await;
    let server = node.dns_addr();
    let y = |k: &CreatedTsigKey| format!("hmac-sha256:{}:{}", k.key.key_name, k.secret);

    // The allowed address with the key: the whole zone, its TSIG checked
    // by dig.
    let deadline = Instant::now() + Duration::from_secs(10);
    let full = loop {
        let out = dig_axfr(server, zone, &["-y", &y(&key)]);
        if out.contains("192.0.2.80") || Instant::now() > deadline {
            break out;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert!(full.contains("www.out.example."), "{full}");
    assert!(full.contains("192.0.2.80"), "{full}");
    assert!(!full.contains("failed"), "{full}");
    assert!(!full.contains("Couldn't verify"), "{full}");

    // A secondary asks for the SOA first, signed with the same key: signed
    // answers over UDP and TCP, checked by dig. A key the nodes do not have
    // still gets an answer, which dig says is not signed.
    for proto in ["+notcp", "+tcp"] {
        let soa = dig(server, zone, "SOA", &["-y", &y(&key), proto]);
        assert!(soa.contains("status: NOERROR"), "{proto}: {soa}");
        assert!(soa.contains("ANSWER: 1,"), "{proto}: {soa}");
        assert!(soa.contains("TSIG PSEUDOSECTION"), "{proto}: {soa}");
        assert!(!soa.contains("Couldn't verify"), "{proto}: {soa}");
        let soa = dig(server, zone, "SOA", &["-y", &y(&wrong), proto]);
        assert!(soa.contains("status: NOERROR"), "{proto}: {soa}");
        assert!(soa.contains("expected a TSIG"), "{proto}: {soa}");
        // A clock an hour behind: BADTIME, signed, so dig knows the reason.
        let behind = format!("+fuzztime={}", unix_now() - 3600);
        let soa = dig(server, zone, "SOA", &["-y", &y(&key), proto, &behind]);
        assert!(soa.contains("status: NOTAUTH"), "{proto}: {soa}");
        assert!(soa.contains("BADTIME"), "{proto}: {soa}");
        assert!(soa.contains("clocks are unsynchronized"), "{proto}: {soa}");
    }

    // Without the key, with another, from another address: no zone.
    for (what, args) in [
        ("no key", vec![]),
        ("another key", vec!["-y".to_string(), y(&wrong)]),
        (
            "another address",
            vec![
                "-b".to_string(),
                "127.0.0.2".to_string(),
                "-y".to_string(),
                y(&key),
            ],
        ),
    ] {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = dig_axfr(server, zone, &args);
        assert!(!out.contains("192.0.2.80"), "{what}: {out}");
        assert!(out.contains("failed"), "{what}: {out}");
    }

    // Over UDP: refused.
    let mut m = Message::query();
    m.add_query(Query::query(name("out.example."), RecordType::AXFR));
    m.finalize(&signer(&key), unix_now()).unwrap();
    let answer = dns::exchange_udp(server, &m.to_vec().unwrap())
        .await
        .unwrap();
    let answer = Message::from_vec(&answer).unwrap();
    assert_eq!(dns::rcode_name(answer.metadata.response_code), "REFUSED");
}

#[tokio::test(flavor = "multi_thread")]
async fn notify_to_secondaries() {
    let db = TestDb::new().await;
    let cp = start_cp(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let zone = "out.example";
    client
        .create_zone(account, &NewZone { name: zone.into() })
        .await
        .unwrap();
    let key = new_key(client, account, &[zone]).await;
    let listener = NotifyListener::start(signer(&key)).await;
    client
        .set_zone_transfers(
            account,
            zone,
            &TransferSettings {
                allow: vec!["127.0.0.1".into()],
                key: key.key.id.clone(),
                notify: vec![listener.addr().to_string()],
            },
        )
        .await
        .unwrap();
    // The serial it has now: told at once.
    let serial = client.get_zone(account, zone).await.unwrap().serial;
    let got = listener.wait_for(serial, Duration::from_secs(10)).await;
    assert_eq!(got.zone, "out.example.");
    assert!(got.signed, "{got:?}");

    // A change: told again, with the new serial.
    client
        .create_record(
            account,
            zone,
            &NewRecord {
                name: "www".into(),
                record_type: ApiType::A,
                ttl: 300,
                data: "192.0.2.81".into(),
                weight: 0,
                health_check: None,
            },
        )
        .await
        .unwrap();
    let serial = client.get_zone(account, zone).await.unwrap().serial;
    let got = listener.wait_for(serial, Duration::from_secs(10)).await;
    assert!(got.signed, "{got:?}");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let t = client.zone_transfers(account, zone).await.unwrap();
        if t.notified_serial == Some(serial) {
            break;
        }
        assert!(Instant::now() < deadline, "{t:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Once per serial.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let count = listener
        .got()
        .iter()
        .filter(|n| n.serial == Some(serial))
        .count();
    assert_eq!(count, 1, "{:?}", listener.got());
}
