//! The pools' name servers and the apex NS records they give zones: set
//! on a pool (`PATCH /instance/pools/{pool}`, `PATCH
//! /accounts/{account}/pools/{pool}`), shown on pools and zones, written as
//! apex NS records into new zones (secondary ones too) and, once a pool's
//! names are set or the control plane starts, into zones that have no apex
//! NS records (`--apex-ns-backfill`). The control plane's own API only:
//! the gateway has no route for an account's pool.

use std::time::{Duration, Instant};

use hickory_proto::rr::{RData, RecordType};
use miggidns_api::{
    Client,
    types::{
        AuditQuery, ImportMode, NewRecord, NewSecondaryZone, NewSetupKey, NewZone, PoolPatch,
        RecordPatch, RecordType as ApiType, UpdateZone, Zone, ZoneImport, ZoneKind,
    },
};
use miggidns_e2e::{
    ControlPlane, Instance, Node, Options, TestDb, api_error, dns, primary::Primary, require_direct,
};

fn names(list: &[&str]) -> PoolPatch {
    PoolPatch {
        name: None,
        nameservers: Some(list.iter().map(|n| n.to_string()).collect()),
    }
}

fn new_zone(name: &str) -> NewZone {
    NewZone { name: name.into() }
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

/// The zone's apex NS records as [`records`] shows them.
async fn apex_ns(client: &Client, account: &str, zone: &str) -> Vec<String> {
    records(client, account, zone)
        .await
        .into_iter()
        .filter(|r| r.starts_with("@ NS "))
        .collect()
}

/// The account's own pool (the one that is not shared).
async fn own_pool(client: &Client, account: &str) -> String {
    client
        .list_pools(account)
        .await
        .unwrap()
        .into_iter()
        .find(|p| !p.shared)
        .expect("the account's own pool")
        .id
}

/// A node of the account's own pool, started.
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
    node.register(&token, "ns1");
    node.start();
    node
}

/// The NS names the node answers for `name`, sorted, or the response code.
async fn answer_ns(node: &Node, name: &str) -> Vec<String> {
    let Ok(m) = dns::query(node.dns_addr(), name, RecordType::NS, false).await else {
        return vec!["no answer".into()];
    };
    let mut got: Vec<String> = m
        .answers
        .iter()
        .filter_map(|rr| match &rr.data {
            RData::NS(ns) => Some(ns.0.to_string()),
            _ => None,
        })
        .collect();
    if got.is_empty() {
        got.push(dns::rcode_name(m.metadata.response_code));
    }
    got.sort();
    got
}

/// Waits until the node answers `name` with the NS names `want`.
#[track_caller]
fn eventually_ns<'a>(
    node: &'a Node,
    name: &'a str,
    want: &'a [&'a str],
) -> impl Future<Output = ()> + 'a {
    let caller = std::panic::Location::caller();
    async move {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let got = answer_ns(node, name).await;
            if got == want {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{caller}: {name} NS: {got:?}, want {want:?}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pools_have_name_servers() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let edge = admin.create_instance_pool("edge").await.unwrap().id;
    assert!(
        admin.list_instance_pools().await.unwrap()[0]
            .nameservers
            .is_empty()
    );

    // Trimmed, lower case, without the trailing dot, the first of
    // duplicates kept, in their order.
    admin
        .patch_instance_pool(
            &edge,
            &names(&[
                " NS2.Edge.EXAMPLE. ",
                "ns1.edge.example",
                "ns2.edge.example",
            ]),
        )
        .await
        .unwrap();
    let pools = admin.list_instance_pools().await.unwrap();
    assert_eq!(
        pools[0].nameservers,
        ["ns2.edge.example", "ns1.edge.example"]
    );

    // Refused: no host name, too many, nothing to change, no such pool.
    for bad in [
        "ns_1.edge.example",
        "localhost",
        "192.0.2.1",
        "ns1..edge.example",
        "",
    ] {
        let (status, message) = api_error(admin.patch_instance_pool(&edge, &names(&[bad])).await);
        assert_eq!(status, 400, "{bad}: {message}");
        assert!(message.contains("is not a host name"), "{bad}: {message}");
    }
    let nine: Vec<String> = (1..=9).map(|i| format!("ns{i}.edge.example")).collect();
    let nine: Vec<&str> = nine.iter().map(String::as_str).collect();
    assert_eq!(
        api_error(admin.patch_instance_pool(&edge, &names(&nine)).await),
        (400, "a pool has at most 8 name servers, got 9".to_string())
    );
    assert_eq!(
        api_error(
            admin
                .patch_instance_pool(&edge, &PoolPatch::default())
                .await
        ),
        (400, "nothing to change: give name or nameservers".into())
    );
    assert_eq!(
        api_error(admin.patch_instance_pool("nope", &names(&[])).await),
        (404, "Instance pool not found".into())
    );
    // A rename keeps the names, and the names stayed as they were.
    admin.rename_instance_pool(&edge, "edge-eu").await.unwrap();
    let pools = admin.list_instance_pools().await.unwrap();
    assert_eq!(
        (pools[0].name.as_str(), pools[0].nameservers.clone()),
        (
            "edge-eu",
            vec!["ns2.edge.example".to_string(), "ns1.edge.example".into()]
        )
    );

    // An account sets its own pool's names, not the instance's or another
    // account's; the instance route does not take an account's pool.
    let own = own_pool(client, account).await;
    client
        .patch_pool(account, &own, &names(&["NS1.Main.example"]))
        .await
        .unwrap();
    assert_eq!(
        api_error(
            client
                .patch_pool(account, &edge, &names(&["ns.x.example"]))
                .await
        ),
        (404, "Pool not found".into())
    );
    assert_eq!(
        api_error(
            admin
                .patch_instance_pool(&own, &names(&["ns.x.example"]))
                .await
        ),
        (404, "Instance pool not found".into())
    );
    let (other, other_account) = instance.other_account(&cp, "bea", "other").await;
    let theirs = own_pool(&other.client, &other_account.id).await;
    assert_eq!(
        api_error(
            client
                .patch_pool(account, &theirs, &names(&["ns.x.example"]))
                .await
        ),
        (404, "Pool not found".into())
    );
    assert_eq!(
        api_error(
            client
                .patch_pool(&other_account.id, &theirs, &names(&["ns.x.example"]))
                .await
        )
        .0,
        403
    );
    assert_eq!(
        api_error(
            client
                .patch_pool(account, &own, &names(&["bad_name.example"]))
                .await
        )
        .0,
        400
    );
    // The account renames its own pool too.
    client
        .patch_pool(
            account,
            &own,
            &PoolPatch {
                name: Some(" mine ".into()),
                nameservers: None,
            },
        )
        .await
        .unwrap();
    let pools = client.list_pools(account).await.unwrap();
    let shown: Vec<(&str, bool, Vec<String>)> = pools
        .iter()
        .map(|p| (p.name.as_str(), p.shared, p.nameservers.clone()))
        .collect();
    assert_eq!(
        shown,
        [
            ("mine", false, vec!["ns1.main.example".to_string()]),
            (
                "edge-eu",
                true,
                vec!["ns2.edge.example".to_string(), "ns1.edge.example".into()]
            ),
        ]
    );
    assert!(
        other.client.list_pools(&other_account.id).await.unwrap()[0]
            .nameservers
            .is_empty()
    );

    // An empty list clears them.
    admin.patch_instance_pool(&edge, &names(&[])).await.unwrap();
    assert!(
        admin.list_instance_pools().await.unwrap()[0]
            .nameservers
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn new_zones_get_apex_ns_records() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let node = start_node(client, account).await;
    let edge = admin.create_instance_pool("edge").await.unwrap().id;
    let own = own_pool(client, account).await;

    // Without names: no records, and the zone's JSON has no nameservers.
    let plain = client
        .create_zone(account, &new_zone("plain.example"))
        .await
        .unwrap();
    assert!(plain.nameservers.is_empty());
    assert!(records(client, account, "plain.example").await.is_empty());
    let (status, body) = cp
        .get_as(
            &format!("/accounts/{account}/zones/plain.example"),
            &instance.admin.token,
        )
        .await
        .unwrap();
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("nameservers"), "{body}");

    // The instance's pool first, then the account's own; one name once.
    client
        .patch_pool(
            account,
            &own,
            &names(&["ns1.main.example", "ns1.edge.example"]),
        )
        .await
        .unwrap();
    admin
        .patch_instance_pool(&edge, &names(&["ns1.edge.example", "ns2.edge.example"]))
        .await
        .unwrap();
    // plain.example got those of its pools when the first names were set
    // (it had no apex NS records), and kept them on the second.
    assert_eq!(
        apex_ns(client, account, "plain.example").await,
        [
            "@ NS 86400 ns1.edge.example.",
            "@ NS 86400 ns1.main.example.",
        ]
    );
    let assigned = ["ns1.edge.example", "ns2.edge.example", "ns1.main.example"];
    let zone = client
        .create_zone(account, &new_zone("example.com"))
        .await
        .unwrap();
    assert_eq!(zone.nameservers, assigned);
    assert_eq!(
        records(client, account, "example.com").await,
        [
            "@ NS 86400 ns1.edge.example.",
            "@ NS 86400 ns1.main.example.",
            "@ NS 86400 ns2.edge.example.",
        ]
    );
    assert_eq!(
        client
            .get_zone(account, "example.com")
            .await
            .unwrap()
            .nameservers,
        assigned
    );
    let listed = client.list_zones(account).await.unwrap();
    assert!(
        listed.iter().all(|z| z.nameservers == assigned),
        "{listed:?}"
    );
    let zone_pools = client
        .list_zone_pools(account, "example.com")
        .await
        .unwrap();
    let by_pool: Vec<(bool, Vec<String>)> = zone_pools
        .iter()
        .map(|p| (p.shared, p.nameservers.clone()))
        .collect();
    assert_eq!(
        by_pool,
        [
            (
                false,
                vec!["ns1.main.example".to_string(), "ns1.edge.example".into()]
            ),
            (
                true,
                vec!["ns1.edge.example".to_string(), "ns2.edge.example".into()]
            ),
        ]
    );

    // In the zone's create entry of the audit log.
    let created = client
        .list_zone_audit(
            account,
            "example.com",
            &AuditQuery {
                action: Some("zone.create".into()),
                ..AuditQuery::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        created.entries[0].changes["nameservers"],
        serde_json::json!(assigned)
    );

    // The node serves them.
    let mut want = assigned.map(|n| format!("{n}."));
    want.sort();
    let want: Vec<&str> = want.iter().map(String::as_str).collect();
    eventually_ns(&node, "example.com.", &want).await;

    // Locked while multi_provider is off ([`assigned_ns_records_are_locked`]);
    // on, they are records like others: changed and deleted by the account.
    set_multi_provider(&cp, &instance.admin.token, account, "example.com", true).await;
    let rows = client.list_records(account, "example.com").await.unwrap();
    let main = rows.iter().find(|r| r.data == "ns1.main.example.").unwrap();
    client
        .update_record(
            account,
            "example.com",
            &main.id,
            &RecordPatch {
                data: Some("ns.elsewhere.example.".into()),
                ..RecordPatch::default()
            },
        )
        .await
        .unwrap();
    let edge2 = rows.iter().find(|r| r.data == "ns2.edge.example.").unwrap();
    client
        .delete_record(account, "example.com", &edge2.id)
        .await
        .unwrap();
    eventually_ns(
        &node,
        "example.com.",
        &["ns.elsewhere.example.", "ns1.edge.example."],
    )
    .await;
    // The zone's assigned name servers stay those of its pools.
    assert_eq!(
        client
            .get_zone(account, "example.com")
            .await
            .unwrap()
            .nameservers,
        assigned
    );
    // Setting a pool's names again leaves a zone with apex NS records alone.
    admin
        .patch_instance_pool(&edge, &names(&["ns1.edge.example", "ns2.edge.example"]))
        .await
        .unwrap();
    assert_eq!(
        apex_ns(client, account, "example.com").await,
        [
            "@ NS 86400 ns.elsewhere.example.",
            "@ NS 86400 ns1.edge.example.",
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn apex_ns_records_count_towards_the_quota() {
    require_direct();
    let db = TestDb::new().await;
    let options = Options {
        extra_args: vec!["--max-records-per-zone".into(), "3".into()],
        ..Options::default()
    };
    let cp = ControlPlane::start_with(&db, options).await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let own = own_pool(client, account).await;

    // full.example has 2 records: 2 name servers would make 4.
    client
        .create_zone(account, &new_zone("full.example"))
        .await
        .unwrap();
    for (name, addr) in [("a", "192.0.2.1"), ("b", "192.0.2.2")] {
        client
            .create_record(
                account,
                "full.example",
                &NewRecord {
                    name: name.into(),
                    record_type: ApiType::A,
                    ttl: 60,
                    data: addr.into(),
                    weight: 0,
                    health_check: None,
                },
            )
            .await
            .unwrap();
    }
    client
        .create_zone(account, &new_zone("empty.example"))
        .await
        .unwrap();
    client
        .patch_pool(
            account,
            &own,
            &names(&["ns1.main.example", "ns2.main.example"]),
        )
        .await
        .unwrap();
    assert_eq!(apex_ns(client, account, "empty.example").await.len(), 2);
    assert!(apex_ns(client, account, "full.example").await.is_empty());
    assert!(cp.log().contains("apex NS backfill skips the zone"));

    // A new zone with more name servers than its quota is not made.
    let four = [
        "ns1.main.example",
        "ns2.main.example",
        "ns3.main.example",
        "ns4.main.example",
    ];
    client
        .patch_pool(account, &own, &names(&four))
        .await
        .unwrap();
    assert_eq!(
        api_error(client.create_zone(account, &new_zone("example.com")).await),
        (409, "Zone example.com is at its limit of 3 records".into())
    );
    assert!(
        client
            .list_zones(account)
            .await
            .unwrap()
            .iter()
            .all(|z| z.name != "example.com")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn secondary_zones_get_and_keep_apex_ns_records() {
    require_direct();
    let db = TestDb::new().await;
    let extra_args = [
        "--allow-private-transfer-addresses",
        "--secondary-timer-floor",
        "1s",
        "--secondary-tick",
        "200ms",
    ]
    .map(String::from)
    .to_vec();
    let cp = ControlPlane::start_with(
        &db,
        Options {
            extra_args,
            ..Options::default()
        },
    )
    .await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let own = own_pool(client, account).await;
    client
        .patch_pool(
            account,
            &own,
            &names(&["ns1.main.example", "ns2.main.example"]),
        )
        .await
        .unwrap();
    let version = |v: u8| {
        vec![
            "sec.example. 3600 NS ns.primary.example.".to_string(),
            format!("www.sec.example. 300 A 192.0.2.{v}"),
        ]
    };
    let (v1, v2) = (version(1), version(2));
    let primary = Primary::start("sec.example.", 2099010101, &strs(&v1)).await;
    let zone = client
        .create_secondary_zone(
            account,
            &NewSecondaryZone {
                name: "sec.example".into(),
                kind: ZoneKind::Secondary,
                primaries: vec![primary.addr().to_string()],
                primary_key: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(zone.nameservers, ["ns1.main.example", "ns2.main.example"]);
    let ours = [
        "@ NS 86400 ns1.main.example.",
        "@ NS 86400 ns2.main.example.",
    ];
    assert_eq!(records(client, account, "sec.example").await, ours);

    // Transfers keep them and skip the primary's apex NS.
    let transferred = |serial: u32| async move {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let s = client.zone_secondary(account, "sec.example").await.unwrap();
            if s.primary_serial == Some(serial) {
                return;
            }
            assert!(Instant::now() < deadline, "no transfer of {serial}: {s:?}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    transferred(2099010101).await;
    let mut want: Vec<String> = ours.iter().map(|s| s.to_string()).collect();
    want.push("www A 300 192.0.2.1".into());
    assert_eq!(records(client, account, "sec.example").await, want);
    primary.set(2099010102, &strs(&v2));
    client
        .refresh_zone_secondary(account, "sec.example")
        .await
        .unwrap();
    transferred(2099010102).await;
    want[2] = "www A 300 192.0.2.2".into();
    assert_eq!(records(client, account, "sec.example").await, want);
}

#[tokio::test(flavor = "multi_thread")]
async fn backfill_at_start_dry_run_and_off() {
    require_direct();
    let db = TestDb::new().await;
    let start = |mode: &str| {
        let options = Options {
            extra_args: vec![format!("--apex-ns-backfill={mode}")],
            ..Options::default()
        };
        ControlPlane::start_with(&db, options)
    };
    let mut cp = start("dry-run").await;
    let instance = Instance::set_up(&cp).await;
    let (token, account) = (instance.admin.token.clone(), instance.account.id.clone());
    let client = &instance.admin.client;
    let own = own_pool(client, &account).await;
    client
        .create_zone(&account, &new_zone("bare.example"))
        .await
        .unwrap();
    client
        .create_zone(&account, &new_zone("custom.example"))
        .await
        .unwrap();
    client
        .create_record(
            &account,
            "custom.example",
            &NewRecord {
                name: "@".into(),
                record_type: ApiType::Ns,
                ttl: 3600,
                data: "ns.custom.example.".into(),
                weight: 0,
                health_check: None,
            },
        )
        .await
        .unwrap();

    // Dry run: counted and logged, nothing written.
    client
        .patch_pool(&account, &own, &names(&["ns1.main.example"]))
        .await
        .unwrap();
    assert!(apex_ns(client, &account, "bare.example").await.is_empty());
    let dry = "apex NS backfill, dry run: this many zones without apex NS records would get them";
    let log = cp.log();
    assert!(
        log.lines()
            .any(|l| l.contains(dry) && l.contains("zones=1")),
        "{log}"
    );
    // New zones get their records all the same.
    client
        .create_zone(&account, &new_zone("new.example"))
        .await
        .unwrap();
    assert_eq!(
        apex_ns(client, &account, "new.example").await,
        ["@ NS 86400 ns1.main.example."]
    );
    cp.stop().await;

    // Off: nothing at start.
    let mut cp = start("off").await;
    let client = cp.client().with_token(token.clone());
    assert!(apex_ns(&client, &account, "bare.example").await.is_empty());
    assert!(!cp.log().contains("apex NS backfill"), "{}", cp.log());
    cp.stop().await;

    // On (the default): bare.example gets them at start, custom.example
    // keeps its own, once.
    let mut cp = ControlPlane::start(&db).await;
    let client = cp.client().with_token(token.clone());
    assert_eq!(
        apex_ns(&client, &account, "bare.example").await,
        ["@ NS 86400 ns1.main.example."]
    );
    assert_eq!(
        apex_ns(&client, &account, "custom.example").await,
        ["@ NS 3600 ns.custom.example."]
    );
    let done = "apex NS backfill: added apex NS records to this many zones without them";
    assert!(
        cp.log()
            .lines()
            .any(|l| l.contains(done) && l.contains("zones=1")),
        "{}",
        cp.log()
    );
    let entries = client
        .list_zone_audit(
            &account,
            "bare.example",
            &AuditQuery {
                action: Some("records.change".into()),
                ..AuditQuery::default()
            },
        )
        .await
        .unwrap()
        .entries;
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].source, "system");
    assert_eq!(entries[0].rrsets()[0].after.len(), 1);
    cp.restart().await;
    assert!(
        cp.log()
            .lines()
            .any(|l| l.contains(done) && l.contains("zones=0")),
        "{}",
        cp.log()
    );
    assert_eq!(
        apex_ns(&client_of(&cp, &token), &account, "bare.example")
            .await
            .len(),
        1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn backfill_when_pool_names_are_set() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let node = start_node(client, account).await;
    let edge = admin.create_instance_pool("edge").await.unwrap().id;
    // Made before any pool had names: none of them has apex NS records.
    client
        .create_zone(account, &new_zone("a.example"))
        .await
        .unwrap();
    client
        .create_zone(account, &new_zone("b.example"))
        .await
        .unwrap();
    let (other, other_account) = instance.other_account(&cp, "bea", "other").await;
    other
        .client
        .create_zone(&other_account.id, &new_zone("c.example"))
        .await
        .unwrap();
    // b.example has its own.
    client
        .create_record(
            account,
            "b.example",
            &NewRecord {
                name: "@".into(),
                record_type: ApiType::Ns,
                ttl: 3600,
                data: "ns.custom.example.".into(),
                weight: 0,
                health_check: None,
            },
        )
        .await
        .unwrap();
    eventually_ns(&node, "a.example.", &["NOERROR"]).await;
    let serial = client.get_zone(account, "a.example").await.unwrap().serial;

    // The instance's pool gets names: every zone of it without apex NS
    // records gets them, of every account; the node serves them.
    admin
        .patch_instance_pool(&edge, &names(&["ns1.edge.example", "ns2.edge.example"]))
        .await
        .unwrap();
    let edge_ns = [
        "@ NS 86400 ns1.edge.example.",
        "@ NS 86400 ns2.edge.example.",
    ];
    assert_eq!(apex_ns(client, account, "a.example").await, edge_ns);
    assert_eq!(
        apex_ns(&other.client, &other_account.id, "c.example").await,
        edge_ns
    );
    assert_eq!(
        apex_ns(client, account, "b.example").await,
        ["@ NS 3600 ns.custom.example."]
    );
    assert!(client.get_zone(account, "a.example").await.unwrap().serial > serial);
    eventually_ns(
        &node,
        "a.example.",
        &["ns1.edge.example.", "ns2.edge.example."],
    )
    .await;
    let entries = client
        .list_zone_audit(account, "a.example", &AuditQuery::default())
        .await
        .unwrap()
        .entries;
    assert_eq!(
        (entries[0].action.as_str(), entries[0].source.as_str()),
        ("records.change", "system")
    );

    // Again, or more names: zones with apex NS records stay as they are.
    admin
        .patch_instance_pool(
            &edge,
            &names(&["ns1.edge.example", "ns2.edge.example", "ns3.edge.example"]),
        )
        .await
        .unwrap();
    assert_eq!(apex_ns(client, account, "a.example").await, edge_ns);
    // A zone whose apex NS records were deleted gets them again with the
    // next change of its pools' names.
    set_multi_provider(&cp, &instance.admin.token, account, "a.example", true).await;
    for r in client.list_records(account, "a.example").await.unwrap() {
        client
            .delete_record(account, "a.example", &r.id)
            .await
            .unwrap();
    }
    let own = own_pool(client, account).await;
    client
        .patch_pool(account, &own, &names(&["ns1.main.example"]))
        .await
        .unwrap();
    assert_eq!(
        apex_ns(client, account, "a.example").await,
        [
            "@ NS 86400 ns1.edge.example.",
            "@ NS 86400 ns1.main.example.",
            "@ NS 86400 ns2.edge.example.",
            "@ NS 86400 ns3.edge.example.",
        ]
    );
}

fn client_of(cp: &ControlPlane, token: &str) -> Client {
    cp.client().with_token(token.to_string())
}

fn strs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

/// Turns the zone's multi_provider setting on or off; answers the zone.
async fn set_multi_provider(
    cp: &ControlPlane,
    token: &str,
    account: &str,
    zone: &str,
    on: bool,
) -> Zone {
    client_of(cp, token)
        .update_zone(
            account,
            zone,
            &UpdateZone {
                multi_provider: Some(on),
            },
        )
        .await
        .unwrap()
}

const LOCKED: &str = "This NS record carries an assigned miggiDNS nameserver; turn on Multi-provider DNS (multiProvider) in the zone settings to change it";

fn ns(name: &str, data: &str) -> NewRecord {
    NewRecord {
        name: name.into(),
        record_type: ApiType::Ns,
        ttl: 3600,
        data: data.into(),
        weight: 0,
        health_check: None,
    }
}

/// Which records of the zone are locked, as `name data`, sorted.
async fn locked(client: &Client, account: &str, zone: &str) -> Vec<String> {
    let mut rows: Vec<String> = client
        .list_records(account, zone)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.locked)
        .map(|r| format!("{} {}", r.name, r.data))
        .collect();
    rows.sort();
    rows
}

#[tokio::test(flavor = "multi_thread")]
async fn assigned_ns_records_are_locked() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let token = &instance.admin.token;
    let edge = admin.create_instance_pool("edge").await.unwrap().id;
    admin
        .patch_instance_pool(&edge, &names(&["ns1.edge.example", "ns2.edge.example"]))
        .await
        .unwrap();
    let zone = client
        .create_zone(account, &new_zone("example.com"))
        .await
        .unwrap();
    assert!(!zone.multi_provider);
    let (status, body) = cp
        .get_as(&format!("/accounts/{account}/zones/example.com"), token)
        .await
        .unwrap();
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("multiProvider"), "{body}");
    assert_eq!(
        locked(client, account, "example.com").await,
        ["@ ns1.edge.example.", "@ ns2.edge.example."]
    );
    let rows = client.list_records(account, "example.com").await.unwrap();
    let ns1 = rows.iter().find(|r| r.data == "ns1.edge.example.").unwrap();
    let ns2 = rows.iter().find(|r| r.data == "ns2.edge.example.").unwrap();
    assert!(
        client
            .get_record(account, "example.com", &ns1.id)
            .await
            .unwrap()
            .locked
    );

    // Locked: every change and the delete are refused (409), the TTL, a
    // rename and a retype too; nothing changed.
    let patches = [
        RecordPatch {
            data: Some("ns.elsewhere.example.".into()),
            ..RecordPatch::default()
        },
        RecordPatch {
            ttl: Some(300),
            ..RecordPatch::default()
        },
        RecordPatch {
            name: Some("sub".into()),
            ..RecordPatch::default()
        },
        RecordPatch {
            record_type: Some(ApiType::Txt),
            data: Some("x".into()),
            ..RecordPatch::default()
        },
    ];
    for patch in &patches {
        let (status, message) = api_error(
            client
                .update_record(account, "example.com", &ns1.id, patch)
                .await,
        );
        assert_eq!((status, message.as_str()), (409, LOCKED), "{patch:?}");
    }
    let (status, message) = api_error(client.delete_record(account, "example.com", &ns2.id).await);
    assert_eq!((status, message.as_str()), (409, LOCKED));
    assert_eq!(
        apex_ns(client, account, "example.com").await,
        [
            "@ NS 86400 ns1.edge.example.",
            "@ NS 86400 ns2.edge.example."
        ]
    );
    // A change of nothing is no change.
    client
        .update_record(account, "example.com", &ns1.id, &RecordPatch::default())
        .await
        .unwrap();

    // Extra apex NS records (another provider's) and NS records below the
    // apex are free, and not locked.
    let extra = client
        .create_record(account, "example.com", &ns("@", "ns1.other.example."))
        .await
        .unwrap();
    assert!(!extra.locked);
    let sub = client
        .create_record(account, "example.com", &ns("sub", "ns1.edge.example."))
        .await
        .unwrap();
    assert!(!sub.locked);
    for id in [&extra.id, &sub.id] {
        let patched = client
            .update_record(
                account,
                "example.com",
                id,
                &RecordPatch {
                    ttl: Some(600),
                    ..RecordPatch::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(patched.ttl, 600);
    }
    client
        .delete_record(account, "example.com", &extra.id)
        .await
        .unwrap();
    client
        .delete_record(account, "example.com", &sub.id)
        .await
        .unwrap();
    assert_eq!(locked(client, account, "example.com").await.len(), 2);

    // On: the assigned records are free; the setting is in the zone and in
    // the audit log, and the serial stays.
    let serial = client
        .get_zone(account, "example.com")
        .await
        .unwrap()
        .serial;
    let set = set_multi_provider(&cp, token, account, "example.com", true).await;
    assert!(set.multi_provider);
    let zone = client.get_zone(account, "example.com").await.unwrap();
    assert!(zone.multi_provider);
    assert_eq!(zone.serial, serial);
    assert!(locked(client, account, "example.com").await.is_empty());
    let audit = client
        .list_zone_audit(
            account,
            "example.com",
            &AuditQuery {
                action: Some("zone.update".into()),
                ..AuditQuery::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(audit.entries.len(), 1);
    assert_eq!(
        audit.entries[0].changes,
        serde_json::json!({
            "before": { "multiProvider": false },
            "after": { "multiProvider": true },
        })
    );
    // The same again writes no entry.
    set_multi_provider(&cp, token, account, "example.com", true).await;
    let audit = client
        .list_zone_audit(
            account,
            "example.com",
            &AuditQuery {
                action: Some("zone.update".into()),
                ..AuditQuery::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(audit.entries.len(), 1);
    client
        .update_record(
            account,
            "example.com",
            &ns1.id,
            &RecordPatch {
                ttl: Some(300),
                ..RecordPatch::default()
            },
        )
        .await
        .unwrap();
    client
        .delete_record(account, "example.com", &ns2.id)
        .await
        .unwrap();

    // Off again: the rows still there are locked, the deleted one is not
    // added again.
    set_multi_provider(&cp, token, account, "example.com", false).await;
    assert!(
        !client
            .get_zone(account, "example.com")
            .await
            .unwrap()
            .multi_provider
    );
    assert_eq!(
        locked(client, account, "example.com").await,
        ["@ ns1.edge.example."]
    );
    assert_eq!(
        apex_ns(client, account, "example.com").await,
        ["@ NS 300 ns1.edge.example."]
    );
    let (status, message) = api_error(
        client
            .update_record(account, "example.com", &ns1.id, &patches[0])
            .await,
    );
    assert_eq!((status, message.as_str()), (409, LOCKED));

    // An unknown zone is not found.
    let (status, _) = cp
        .request_as(
            "PATCH",
            &format!("/accounts/{account}/zones/nope.example"),
            r#"{"multiProvider": true}"#,
            token,
        )
        .await
        .unwrap();
    assert_eq!(status, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_migration_turns_multi_provider_on_for_edited_zones() {
    require_direct();
    let db = TestDb::new().await;
    let mut cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let edge = admin.create_instance_pool("edge").await.unwrap().id;
    admin
        .patch_instance_pool(&edge, &names(&["ns1.edge.example", "ns2.edge.example"]))
        .await
        .unwrap();
    for zone in ["kept.example", "edited.example", "primary.example"] {
        client.create_zone(account, &new_zone(zone)).await.unwrap();
    }
    // edited.example lost one assigned name (while the setting was not
    // there yet), kept.example has both and one extra.
    client
        .create_record(account, "kept.example", &ns("@", "ns1.other.example."))
        .await
        .unwrap();
    let rows = client
        .list_records(account, "edited.example")
        .await
        .unwrap();
    let gone = rows.iter().find(|r| r.data == "ns2.edge.example.").unwrap();
    set_multi_provider(&cp, &instance.admin.token, account, "edited.example", true).await;
    client
        .delete_record(account, "edited.example", &gone.id)
        .await
        .unwrap();

    // As before the migration: no column, the migration not run.
    cp.stop().await;
    let pg = db.client().await;
    pg.batch_execute(
        "ALTER TABLE zones DROP COLUMN multi_provider;
         DELETE FROM seaql_migrations WHERE version = 'm20261213_120000_zone_multi_provider'",
    )
    .await
    .unwrap();
    cp.start_again().await;

    let on = |zone: &'static str| {
        let (client, account) = (client.clone(), account.clone());
        async move {
            client
                .get_zone(&account, zone)
                .await
                .unwrap()
                .multi_provider
        }
    };
    assert!(on("edited.example").await);
    assert!(!on("kept.example").await);
    assert!(!on("primary.example").await);
}

/// An import never touches the apex NS records (the file's are skipped, the
/// zone's stay, even in replace mode), so it cannot get around the lock.
#[tokio::test(flavor = "multi_thread")]
async fn imports_keep_assigned_ns_records_either_way() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let token = &instance.admin.token;
    let edge = admin.create_instance_pool("edge").await.unwrap().id;
    admin
        .patch_instance_pool(&edge, &names(&["ns1.edge.example", "ns2.edge.example"]))
        .await
        .unwrap();
    client
        .create_zone(account, &new_zone("example.com"))
        .await
        .unwrap();
    let want = [
        "@ NS 86400 ns1.edge.example.",
        "@ NS 86400 ns2.edge.example.",
    ];
    for on in [false, true] {
        set_multi_provider(&cp, token, account, "example.com", on).await;
        let import = ZoneImport {
            zone: "$TTL 300\nwww A 192.0.2.1\n@ 60 NS ns1.edge.example.\n".into(),
            mode: ImportMode::Replace,
            dry_run: false,
        };
        client
            .import_zone(account, "example.com", &import)
            .await
            .unwrap();
        assert_eq!(apex_ns(client, account, "example.com").await, want);
    }
}
