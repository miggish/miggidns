//! The node counts its answers and reports them at the end of each minute;
//! the control plane serves them per zone and per node. Waits for up to two
//! minute boundaries. Read through the API, not the database.

use std::time::{Duration, Instant};

use hickory_proto::rr::RecordType;
use miggidns_api::types::{
    NewRecord, NewSetupKey, NewZone, RecordType as ApiType, StatsRange, ZoneQueries,
};
use miggidns_e2e::{ControlPlane, Instance, Node, TestDb, dns};

#[tokio::test(flavor = "multi_thread")]
async fn node_reports_stats() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    client
        .create_zone(
            account,
            &NewZone {
                name: "example.com".into(),
            },
        )
        .await
        .unwrap();
    client
        .create_record(
            account,
            "example.com",
            &NewRecord {
                name: "www".into(),
                record_type: ApiType::A,
                ttl: 60,
                data: "192.0.2.1".into(),
                weight: 0,
                health_check: None,
            },
        )
        .await
        .unwrap();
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
    node.heartbeat = Some(1);
    node.register(&token, "rs1");
    node.start();
    node.eventually("www.example.com.", "192.0.2.1", Duration::from_secs(10))
        .await;

    for _ in 0..3 {
        node.answer("www.example.com.").await;
    }
    for _ in 0..2 {
        assert_eq!(node.answer("nope.example.com.").await, "NXDOMAIN");
    }
    assert_eq!(node.answer("example.org.").await, "REFUSED");
    // One over TCP: the node counts the connection's round trip when it ends.
    dns::query_tcp(node.dns_addr(), "www.example.com.", RecordType::A)
        .await
        .expect("TCP query");

    let id = node.id();
    let deadline = Instant::now() + Duration::from_secs(125);
    let (zone, own) = loop {
        let zone = client
            .zone_stats(account, "example.com", StatsRange::default())
            .await
            .unwrap();
        let instance_stats = instance
            .instance_admin
            .instance_stats(StatsRange::default())
            .await
            .unwrap();
        let own = instance_stats.nodes.into_iter().find(|n| n.id == id);
        let done = own.as_ref().is_some_and(|n| {
            let t = &n.totals;
            t.refused >= 1
                && t.control_plane_rtt.as_ref().is_some_and(|l| l.count >= 1)
                && t.tcp_rtt.as_ref().is_some_and(|l| l.count == 1)
        }) && zone.totals.counts.nxdomain == 2
            && zone.totals.counts.answered >= 4;
        if done {
            break (zone, own.unwrap());
        }
        assert!(
            Instant::now() < deadline,
            "stats after two minutes: zone {:?}, node {own:?}",
            zone.totals
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    };

    // The zone's results and types add up; one answer time per answer.
    let counts = &zone.totals.counts;
    assert_eq!(
        counts.queries,
        counts.answered + counts.nxdomain,
        "{counts:?}"
    );
    let a_queries: u64 = zone
        .totals
        .qtypes
        .iter()
        .filter(|q| q.name == "A")
        .map(|q| q.queries)
        .sum();
    assert_eq!(a_queries, counts.queries, "{:?}", zone.totals.qtypes);
    assert_eq!(
        counts.answer_time.as_ref().map(|l| l.count),
        Some(counts.queries),
        "{counts:?}"
    );
    // The node's answer times include the zone's and the refused one.
    let node_timed = own.totals.answer_time.as_ref().map_or(0, |l| l.count);
    assert!(
        node_timed >= counts.queries + own.totals.refused,
        "node {:?}, zone {counts:?}",
        own.totals
    );
    assert_eq!(own.name, "rs1");

    // The account sums its zones; the node has no location yet.
    let whole = client
        .account_stats(account, StatsRange::default())
        .await
        .unwrap();
    assert_eq!(whole.totals, zone.totals);
    assert_eq!(
        whole.zones,
        Some(vec![ZoneQueries {
            zone: "example.com".into(),
            queries: counts.queries,
        }])
    );
    assert_eq!(zone.locations.len(), 1, "{:?}", zone.locations);
    assert_eq!(zone.locations[0].location, "");
    assert_eq!(zone.locations[0].queries, counts.queries);

    // Hour buckets too (a step of an hour reads them).
    let hours = client
        .zone_stats(
            account,
            "example.com",
            StatsRange {
                step: Some(3600),
                ..StatsRange::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(hours.step, 3600);
    assert_eq!(
        hours.totals.counts.queries, counts.queries,
        "{:?}",
        hours.totals
    );
}

/// Ranges the API refuses, and stats without queries.
#[tokio::test(flavor = "multi_thread")]
async fn stats_api() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);

    // No zones: nothing, and no zone list.
    let empty = client
        .account_stats(account, StatsRange::default())
        .await
        .unwrap();
    assert!(empty.series.is_empty() && empty.locations.is_empty() && empty.zones.is_none());
    assert_eq!(empty.step, 300);
    // The last 24 hours in whole steps of 5 minutes.
    assert!(
        [86400, 86700].contains(&(empty.to - empty.from)),
        "{empty:?}"
    );

    client
        .create_zone(
            account,
            &NewZone {
                name: "example.com".into(),
            },
        )
        .await
        .unwrap();
    let quiet = client
        .zone_stats(
            account,
            "example.com",
            StatsRange {
                step: Some(3600),
                ..StatsRange::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(quiet.step, 3600);
    assert!(quiet.series.is_empty() && quiet.totals.qtypes.is_empty());
    assert_eq!(quiet.totals.counts.answer_time, None);
    let none = client
        .account_stats(account, StatsRange::default())
        .await
        .unwrap();
    assert_eq!(none.zones, None, "zones without queries are left out");
    assert_eq!(
        miggidns_e2e::api_error(
            client
                .zone_stats(account, "nope.example", StatsRange::default())
                .await
        ),
        (404, "Zone not found".into())
    );

    for (query, message) in [
        ("from=10&to=5", "from must be before to"),
        ("step=90", "step must be a multiple of 60 seconds"),
        ("from=x", "bad number \\\"x\\\""),
        (
            "from=0&to=600&step=60",
            "range is older than the minute buckets kept (48 hours); use a step of 3600 or more",
        ),
        (
            "from=0&to=999999999&step=3600",
            "more than 2000 points; use a larger step",
        ),
    ] {
        for path in [
            format!("/api/accounts/{account}/stats?{query}"),
            format!("/api/accounts/{account}/zones/example.com/stats?{query}"),
        ] {
            let (status, body) = cp.get_as(&path, &instance.admin.token).await.unwrap();
            assert_eq!(status, 400, "{path}: {body}");
            assert!(body.contains(message), "{path}: {body}");
        }
    }

    // Two nodes' counts whose sum is no BIGINT: capped, not an error.
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    db.client()
        .await
        .execute(
            "INSERT INTO zone_stats_hours (zone_id, hour, node_id, queries, answer_t03)
             SELECT z.id, $1, n, 9223372036854775807, 9223372036854775807
             FROM zones z, unnest(ARRAY['n1', 'n2']) n",
            &[&(now / 3600 * 3600)],
        )
        .await
        .unwrap();
    let range = || StatsRange {
        step: Some(3600),
        ..StatsRange::default()
    };
    let max = i64::MAX as u64;
    let huge = client.account_stats(account, range()).await.unwrap();
    assert_eq!(huge.totals.counts.queries, max);
    assert_eq!(huge.locations[0].queries, max);
    assert_eq!(huge.zones.unwrap()[0].queries, max);
    let all = instance.instance_admin.instance_stats(range()).await;
    assert_eq!(all.unwrap().series[0].counts.queries, max);
}
