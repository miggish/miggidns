//! Zones and records through miggidns-api's client, on either control
//! plane: names normalized, records checked, serials raised, another
//! account's data out of reach.

use miggidns_api::types::{NewRecord, NewZone, Record, RecordPatch, RecordType, Zone};
use miggidns_e2e::{ControlPlane, Instance, TestDb, api_error, cp_kind};
use time::OffsetDateTime;

/// `(status, message)` as [`api_error`] returns it.
fn err(status: u16, message: &str) -> (u16, String) {
    (status, message.to_owned())
}

/// `t` as Postgres stores it: microseconds.
fn micros(t: OffsetDateTime) -> OffsetDateTime {
    t.replace_nanosecond(t.nanosecond() / 1_000 * 1_000)
        .unwrap()
}

/// A created zone as every later read answers it: a create may answer the
/// times it had in memory (nanoseconds), every read answers what Postgres
/// stored (microseconds).
fn stored_zone(mut zone: Zone) -> Zone {
    zone.created_at = micros(zone.created_at);
    zone.updated_at = zone.updated_at.map(micros);
    zone
}

/// A created record as every later read answers it (see [`stored_zone`]).
fn stored_record(mut record: Record) -> Record {
    record.created_at = micros(record.created_at);
    record.updated_at = record.updated_at.map(micros);
    record
}

/// A record to create.
fn new_record(name: &str, record_type: impl Into<RecordType>, ttl: u32, data: &str) -> NewRecord {
    NewRecord {
        name: name.into(),
        record_type: record_type.into(),
        ttl,
        data: data.into(),
        weight: 0,
        health_check: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn zones_and_records() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let client = &instance.admin.client;
    let account = &instance.account.id;
    let zone_name = "example.com";

    // Someone else's account and zone.
    let (bea, other) = instance.other_account(&cp, "bea", "other").await;
    let other_account = other.id;
    let other_zone = bea
        .client
        .create_zone(
            &other_account,
            &NewZone {
                name: "other.example".into(),
            },
        )
        .await
        .unwrap()
        .name;

    // Accounts.
    let accounts = client.list_accounts().await.unwrap();
    assert_eq!(accounts.len(), 1, "{accounts:?}");
    assert_eq!(accounts[0].id, *account);
    assert_eq!(accounts[0].name, "main");
    if cp_kind().has_users() {
        assert_eq!(accounts[0].owner.as_ref(), Some(instance.admin.user()));
    } else {
        assert_eq!(accounts[0].owner, None, "the control plane has no users");
    }
    // The same alone. logSeq is the control plane's: the gateway's accounts
    // have none (the head is on the account's pools).
    let one = client.get_account(account).await.unwrap();
    assert_eq!(one, accounts[0]);
    assert_eq!(one.log_seq.is_some(), !cp_kind().has_users());
    assert!(miggidns_e2e::log_head(client, account).await > 0);
    let forbidden = err(403, "Forbidden");
    assert_eq!(
        api_error(client.get_account(&other_account).await),
        forbidden
    );
    assert_eq!(
        api_error(client.get_account("unknown").await),
        err(404, "Account not found")
    );
    assert_eq!(
        api_error(client.get_zone(&other_account, &other_zone).await),
        forbidden
    );
    assert_eq!(
        api_error(client.list_records(&other_account, &other_zone).await),
        forbidden
    );

    // Zones: names are normalized, routes take any spelling.
    assert!(client.list_zones(account).await.unwrap().is_empty());
    let zone = client
        .create_zone(
            account,
            &NewZone {
                name: "Example.COM.".into(),
            },
        )
        .await
        .unwrap();
    let zone = stored_zone(zone);
    assert_eq!(zone.name, zone_name);
    assert!(zone.serial > 0 && zone.dnssec_algorithm == 0, "{zone:?}");
    assert_eq!(
        api_error(
            client
                .create_zone(
                    account,
                    &NewZone {
                        name: zone_name.into()
                    }
                )
                .await
        ),
        err(409, "Zone example.com already exists")
    );
    let got = client.get_zone(account, zone_name).await.unwrap();
    assert_eq!(got, zone);
    for spelling in ["Example.COM", "example.com.", "Example.COM."] {
        assert_eq!(
            client.get_zone(account, spelling).await.unwrap(),
            got,
            "{spelling}"
        );
    }
    let zone_not_found = err(404, "Zone not found");
    assert_eq!(
        api_error(client.get_zone(account, "localhost").await),
        zone_not_found
    );
    assert_eq!(
        api_error(client.get_zone(account, "nope.example").await),
        zone_not_found
    );
    // A slash is percent-encoded; the router does not match it.
    assert_eq!(
        api_error(client.get_zone(account, "a b/c").await),
        err(404, "404 page not found")
    );
    assert_eq!(client.list_zones(account).await.unwrap(), [got]);

    // Records.
    assert!(
        client
            .list_records(account, zone_name)
            .await
            .unwrap()
            .is_empty()
    );
    let a = client
        .create_record(
            account,
            zone_name,
            &new_record("@", RecordType::A, 0, "192.0.2.1"),
        )
        .await
        .unwrap();
    let a = stored_record(a);
    assert_eq!(
        (a.name.as_str(), &a.record_type, a.ttl, a.data.as_str()),
        ("@", &RecordType::A, 3600, "192.0.2.1"),
        "TTL 0 is the default"
    );
    let mx = client
        .create_record(
            account,
            zone_name,
            &new_record("@", RecordType::Mx, 300, "10 mail.example.com."),
        )
        .await
        .unwrap();
    let mx = stored_record(mx);
    assert_eq!((mx.ttl, mx.data.as_str()), (300, "10 mail.example.com."));
    let caa = client
        .create_record(
            account,
            zone_name,
            &new_record("@", RecordType::Caa, 600, "0 issue \"letsencrypt.org\""),
        )
        .await
        .unwrap();
    let caa = stored_record(caa);
    assert_eq!(caa.data, "0 issue \"letsencrypt.org\"");
    let txt = client
        .create_record(
            account,
            zone_name,
            &new_record("www", RecordType::Txt, 60, "\"hello world\""),
        )
        .await
        .unwrap();
    let txt = stored_record(txt);
    assert_eq!(
        (txt.name.as_str(), &txt.record_type),
        ("www", &RecordType::Txt)
    );

    assert_eq!(
        api_error(
            client
                .create_record(account, zone_name, &new_record("@", "a", 0, "192.0.2.2"))
                .await
        ),
        err(400, "invalid record type")
    );
    assert_eq!(
        api_error(
            client
                .create_record(
                    account,
                    zone_name,
                    &new_record("", RecordType::A, 0, "192.0.2.2")
                )
                .await
        ),
        err(400, "name is required; use \"@\" for the zone apex")
    );
    assert_eq!(
        api_error(
            client
                .create_record(
                    account,
                    "nope.example",
                    &new_record("@", RecordType::A, 0, "192.0.2.2")
                )
                .await
        ),
        zone_not_found
    );

    let record_not_found = err(404, "Record not found");
    assert_eq!(
        client.get_record(account, zone_name, &a.id).await.unwrap(),
        a
    );
    assert_eq!(
        api_error(client.get_record(account, zone_name, "unknown").await),
        record_not_found
    );
    let zone_after = client.get_zone(account, zone_name).await.unwrap();
    assert!(zone_after.serial > zone.serial, "records raise the serial");
    let records = client.list_records(account, "EXAMPLE.COM.").await.unwrap();
    assert_eq!(records.len(), 4, "{records:?}");
    for created in [&a, &mx, &caa, &txt] {
        assert!(records.contains(created), "{created:?}");
    }

    // Update: only the given fields change; the answer is the stored record.
    let patch = RecordPatch {
        ttl: Some(120),
        data: Some("192.0.2.10".into()),
        ..RecordPatch::default()
    };
    let updated = client
        .update_record(account, zone_name, &a.id, &patch)
        .await
        .unwrap();
    assert_eq!(
        (
            updated.ttl,
            updated.data.as_str(),
            updated.name.as_str(),
            &updated.record_type
        ),
        (120, "192.0.2.10", "@", &RecordType::A)
    );
    assert_eq!(
        client.get_record(account, zone_name, &a.id).await.unwrap(),
        updated
    );
    assert!(a.updated_at.is_some() && updated.updated_at > a.updated_at);
    let zero_ttl = RecordPatch {
        ttl: Some(0),
        ..RecordPatch::default()
    };
    let zeroed = client
        .update_record(account, zone_name, &a.id, &zero_ttl)
        .await
        .unwrap();
    assert_eq!(
        (zeroed.ttl, zeroed.data.as_str()),
        (3600, "192.0.2.10"),
        "TTL 0 is the default"
    );
    assert_eq!(
        client.get_record(account, zone_name, &a.id).await.unwrap(),
        zeroed
    );
    let retype = RecordPatch {
        name: Some("@".into()),
        record_type: Some(RecordType::Aaaa),
        data: Some("2001:db8::1".into()),
        ..RecordPatch::default()
    };
    let retyped = client
        .update_record(account, zone_name, &txt.id, &retype)
        .await
        .unwrap();
    assert_eq!(
        (&retyped.record_type, retyped.name.as_str(), retyped.ttl),
        (&RecordType::Aaaa, "@", 60)
    );
    let bad_data = RecordPatch {
        data: Some("not an address".into()),
        ..RecordPatch::default()
    };
    assert_eq!(
        api_error(
            client
                .update_record(account, zone_name, &a.id, &bad_data)
                .await
        ),
        err(400, "A data: \"not an address\" is not an IPv4 address")
    );
    assert_eq!(
        api_error(
            client
                .update_record(account, zone_name, "unknown", &RecordPatch::default())
                .await
        ),
        record_not_found
    );

    // Delete.
    client
        .delete_record(account, zone_name, &mx.id)
        .await
        .unwrap();
    assert_eq!(
        api_error(client.get_record(account, zone_name, &mx.id).await),
        record_not_found
    );
    assert_eq!(
        api_error(client.delete_record(account, zone_name, &mx.id).await),
        record_not_found
    );
    assert_eq!(
        client.list_records(account, zone_name).await.unwrap().len(),
        3
    );
    client.delete_zone(account, "Example.COM.").await.unwrap();
    assert_eq!(
        api_error(client.get_zone(account, zone_name).await),
        zone_not_found
    );
    assert_eq!(
        api_error(client.delete_zone(account, zone_name).await),
        zone_not_found
    );
    assert!(client.list_zones(account).await.unwrap().is_empty());

    // The other account's zone is untouched.
    assert_eq!(
        bea.client.list_zones(&other_account).await.unwrap().len(),
        1
    );
}

/// Every change to a zone lands in the change log of the pools it is active
/// in, one entry each, chained: hash = SHA-256(previous hash, seq big
/// endian, update), the first one from an empty previous hash. Read from the
/// database, so the same check holds for the log either control plane
/// writes (and one continues the other's).
#[tokio::test(flavor = "multi_thread")]
async fn changes_are_logged_and_chained() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let client = &instance.admin.client;
    let account = &instance.account.id;

    let pg = db.client().await;
    let own_pool: String = pg
        .query_one(
            "SELECT id FROM pools WHERE owner_account_id = $1",
            &[account],
        )
        .await
        .unwrap()
        .get(0);
    let head = || async {
        let row = pg
            .query_one(
                "SELECT log_seq, log_hash FROM pools WHERE id = $1",
                &[&own_pool],
            )
            .await
            .unwrap();
        (row.get::<_, i64>(0), row.get::<_, Option<Vec<u8>>>(1))
    };
    assert_eq!(head().await.0, 1, "a new account's pool starts its log");

    client
        .create_zone(
            account,
            &NewZone {
                name: "example.com".into(),
            },
        )
        .await
        .unwrap();
    let a = client
        .create_record(
            account,
            "example.com",
            &new_record("@", RecordType::A, 0, "192.0.2.1"),
        )
        .await
        .unwrap();
    client
        .create_record(
            account,
            "example.com",
            &new_record("www", RecordType::Cname, 0, "example.net."),
        )
        .await
        .unwrap();
    let patch = RecordPatch {
        data: Some("192.0.2.2".into()),
        ..RecordPatch::default()
    };
    client
        .update_record(account, "example.com", &a.id, &patch)
        .await
        .unwrap();
    client
        .delete_record(account, "example.com", &a.id)
        .await
        .unwrap();
    // A refused change logs nothing.
    let clash = new_record("www", RecordType::A, 0, "192.0.2.3");
    assert_eq!(
        api_error(client.create_record(account, "example.com", &clash).await).0,
        409
    );
    client.delete_zone(account, "example.com").await.unwrap();

    let rows = pg
        .query(
            "SELECT seq, hash, update FROM changes WHERE pool_id = $1 ORDER BY seq",
            &[&own_pool],
        )
        .await
        .unwrap();
    // Start, zone, two records, update, delete, zone gone.
    assert_eq!(rows.len(), 7);
    let mut prev: Vec<u8> = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let (seq, hash, update): (i64, Vec<u8>, Vec<u8>) = (row.get(0), row.get(1), row.get(2));
        assert_eq!(seq, i as i64 + 1, "seqs follow each other");
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        ctx.update(&prev);
        ctx.update(&(seq as u64).to_be_bytes());
        ctx.update(&update);
        assert_eq!(hash, ctx.finish().as_ref(), "hash of seq {seq}");
        prev = hash;
    }
    assert_eq!(
        head().await,
        (7, Some(prev)),
        "the pool's head is the last entry"
    );
}

/// Values a record or zone cannot be served with are refused with a 400
/// that says why, instead of being stored as something else.
#[tokio::test(flavor = "multi_thread")]
async fn refuses_unservable_data() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let client = &instance.admin.client;
    let account = &instance.account.id;

    for name in ["1.2.3.4", "-a1.test", "a1-.test"] {
        let (status, message) = api_error(
            client
                .create_zone(account, &NewZone { name: name.into() })
                .await,
        );
        assert_eq!(status, 400, "{name}: {message}");
        assert!(message.contains("zone name"), "{message}");
    }
    client
        .create_zone(
            account,
            &NewZone {
                name: "example.com".into(),
            },
        )
        .await
        .unwrap();

    for (name, record_type, data, message) in [
        ("@", "CAA", "256 issue \"x\"", "0 to 255"),
        ("@", "CAA", "384 issue \"x\"", "0 to 255"),
        ("@", "HTTPS", "65537 dns.example.net", "0 to 65535"),
        ("@", "SVCB", "65536 dns.example.net", "0 to 65535"),
        ("c1", "CNAME", "192.0.2.1", "is an IP address"),
        ("n1", "NS", "192.0.2.1", "is an IP address"),
        ("m1", "MX", "10 192.0.2.1", "is an IP address"),
        ("c2", "CNAME", "-bad.example.net", "hyphen"),
        ("-bad", "A", "192.0.2.1", "hyphen"),
        (
            "www",
            "CNAME",
            "www.example.com.",
            "cannot point at its own name",
        ),
        ("t1", "TXT", "abc\\", "trailing backslash"),
        ("t2", "TXT", "big \\999 escape", "above"),
    ] {
        let (status, got) = api_error(
            client
                .create_record(
                    account,
                    "example.com",
                    &new_record(name, record_type, 0, data),
                )
                .await,
        );
        assert_eq!(status, 400, "{record_type} {data}: {got}");
        assert!(got.contains(message), "{record_type} {data}: {got}");
    }
    assert!(
        client
            .list_records(account, "example.com")
            .await
            .unwrap()
            .is_empty(),
        "nothing was stored"
    );
}

/// Record names are stored lower case, relative to the zone, "@" for the
/// apex, however they are written; TXT data may be quoted as zone files
/// write it.
#[tokio::test(flavor = "multi_thread")]
async fn normalises_record_names_and_takes_quoted_txt() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let client = &instance.admin.client;
    let account = &instance.account.id;
    client
        .create_zone(
            account,
            &NewZone {
                name: "example.com".into(),
            },
        )
        .await
        .unwrap();
    let add = |name: &str, record_type: RecordType, data: &str| NewRecord {
        name: name.into(),
        record_type,
        ttl: 60,
        data: data.into(),
        weight: 0,
        health_check: None,
    };
    for (written, stored, data) in [
        ("WWW", "www", "192.0.2.1"),
        ("api.example.com.", "api", "192.0.2.2"),
        ("Deep.Sub.EXAMPLE.com.", "deep.sub", "192.0.2.3"),
        ("example.com.", "@", "192.0.2.4"),
        ("@", "@", "192.0.2.5"),
    ] {
        let r = client
            .create_record(account, "example.com", &add(written, RecordType::A, data))
            .await
            .unwrap();
        assert_eq!(r.name, stored, "{written}");
    }
    let r = client
        .create_record(
            account,
            "example.com",
            &add("t", RecordType::Txt, "\"v=spf1 -all\" \"more\""),
        )
        .await
        .unwrap();
    let patched = client
        .update_record(
            account,
            "example.com",
            &r.id,
            &RecordPatch {
                name: Some("T2.Example.com.".into()),
                ..RecordPatch::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(patched.name, "t2");
    // The same record under two spellings is the same record.
    let (status, _) = api_error(
        client
            .create_record(
                account,
                "example.com",
                &add("WWW.example.com.", RecordType::A, "192.0.2.1"),
            )
            .await,
    );
    assert_eq!(status, 409);
    let (status, message) = api_error(
        client
            .create_record(
                account,
                "example.com",
                &add("t3", RecordType::Txt, "\"unclosed"),
            )
            .await,
    );
    assert_eq!(status, 400, "{message}");
}
