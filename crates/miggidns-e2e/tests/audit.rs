//! The audit log (`GET /accounts/{account}/audit` and per zone): every
//! change of an account's DNS data leaves one entry, with the RRsets before
//! and after, who made it (source, API token, the actor the caller names,
//! the TSIG key of an RFC 2136 update), and none for a change that was
//! refused. Paged by seq both ways, filtered, out of another account's
//! reach, and gone with the account.

use std::{
    io::Write,
    process::{Command, Stdio},
};

use miggidns_api::{
    Client,
    types::{
        AuditEntry, AuditPage, AuditQuery, NewRecord, NewTsigKey, NewZone, RecordPatch, RecordType,
        RrData,
    },
};
use miggidns_e2e::{ControlPlane, Instance, Options, TestDb, api_error};
use time::{Duration, OffsetDateTime};

/// The actor the tests' changes are made for.
const ACTOR: &str = "user:42 Zoë";

fn rr(ttl: u32, data: &str) -> Vec<RrData> {
    vec![RrData {
        ttl,
        data: data.into(),
        weight: 0,
        health_check: None,
    }]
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

/// Every entry of the account (of `zone` if given) that matches `query`,
/// oldest first, read as a follower does: `after` the last seq seen, page
/// by page of `limit`.
async fn follow(
    client: &Client,
    account: &str,
    zone: Option<&str>,
    query: AuditQuery,
) -> Vec<AuditEntry> {
    let mut all = Vec::new();
    let mut query = AuditQuery {
        after: Some(query.after.unwrap_or(0)),
        ..query
    };
    loop {
        let page = match zone {
            Some(zone) => client.list_zone_audit(account, zone, &query).await,
            None => client.list_audit(account, &query).await,
        }
        .unwrap();
        let more = page.next;
        if let Some(next) = more {
            assert_eq!(Some(next), page.entries.last().map(|e| e.seq));
        }
        all.extend(page.entries);
        match more {
            Some(next) => query.after = Some(next),
            None => return all,
        }
    }
}

fn actions(entries: &[AuditEntry]) -> Vec<&str> {
    entries.iter().map(|e| e.action.as_str()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_through_the_api_are_audited() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let account = &instance.account.id;
    let token_id = instance.admin.token["miggidns_".len()..][..16].to_string();
    let client = instance.admin.client.with_actor(ACTOR);
    let started = OffsetDateTime::now_utc() - Duration::seconds(1);

    client
        .create_zone(
            account,
            &NewZone {
                name: "Example.COM".into(),
            },
        )
        .await
        .unwrap();
    let one = client
        .create_record(
            account,
            "example.com",
            &record("www", RecordType::A, 300, "192.0.2.1"),
        )
        .await
        .unwrap();
    let two = client
        .create_record(
            account,
            "example.com",
            &record("WWW.example.com.", RecordType::A, 300, "192.0.2.2"),
        )
        .await
        .unwrap();
    // The second record's TTL, then its name: one RRset, then two.
    let ttl = RecordPatch {
        ttl: Some(60),
        ..RecordPatch::default()
    };
    client
        .update_record(account, "example.com", &two.id, &ttl)
        .await
        .unwrap();
    let rename = RecordPatch {
        name: Some("api".into()),
        ..RecordPatch::default()
    };
    client
        .update_record(account, "example.com", &two.id, &rename)
        .await
        .unwrap();
    client
        .delete_record(account, "example.com", &one.id)
        .await
        .unwrap();

    // Changes that change nothing or are refused leave no entry: a PATCH
    // without fields, a CNAME next to other data, a record of a zone that
    // is not there, a bad actor header.
    client
        .update_record(account, "example.com", &two.id, &RecordPatch::default())
        .await
        .unwrap();
    let (status, _) = api_error(
        client
            .create_record(
                account,
                "example.com",
                &record("api", RecordType::Cname, 300, "example.net."),
            )
            .await,
    );
    assert_eq!(status, 409);
    let (status, _) = api_error(
        client
            .create_record(
                account,
                "nowhere.example",
                &record("www", RecordType::A, 300, "192.0.2.3"),
            )
            .await,
    );
    assert_eq!(status, 404);
    let body = r#"{"name":"bad","type":"A","ttl":60,"data":"192.0.2.4"}"#;
    let path = format!("/api/accounts/{account}/zones/example.com/records");
    let auth = format!("Bearer {}", instance.admin.token);
    let long = "a".repeat(257);
    for actor in ["a\tb", long.as_str()] {
        let (status, text) = cp
            .request_with_headers(
                "POST",
                &path,
                &[("Authorization", &auth), ("X-Miggidns-Actor", actor)],
                body,
            )
            .await
            .unwrap();
        assert_eq!(status, 400, "{text}");
    }
    let names: Vec<String> = client
        .list_records(account, "example.com")
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.name)
        .collect();
    assert_eq!(names, ["api"]);

    let feed = follow(&client, account, None, AuditQuery::default()).await;
    assert_eq!(
        actions(&feed),
        [
            "zone.create",
            "records.change",
            "records.change",
            "records.change",
            "records.change",
            "records.change",
        ]
    );
    for (i, e) in feed.iter().enumerate() {
        assert_eq!(e.account, *account);
        assert_eq!(e.zone.as_deref(), Some("example.com"));
        assert_eq!(e.source, "api");
        assert_eq!(e.actor.as_deref(), Some(ACTOR));
        assert_eq!(e.token_id.as_deref(), Some(token_id.as_str()));
        assert_eq!(e.key_name, None);
        assert!(e.time >= started && e.time <= OffsetDateTime::now_utc());
        if i > 0 {
            assert!(e.seq > feed[i - 1].seq && e.time >= feed[i - 1].time);
        }
    }
    let rrsets: Vec<_> = feed[1..].iter().map(AuditEntry::rrsets).collect();
    // Created: www A from nothing.
    assert_eq!(rrsets[0].len(), 1);
    assert_eq!(
        (rrsets[0][0].name.as_str(), &rrsets[0][0].record_type),
        ("www", &RecordType::A)
    );
    assert!(rrsets[0][0].before.is_empty());
    assert_eq!(rrsets[0][0].after, rr(300, "192.0.2.1"));
    // Another record of the RRset: the whole RRset before and after.
    let both = [rr(300, "192.0.2.1"), rr(300, "192.0.2.2")].concat();
    assert_eq!(rrsets[1][0].before, rr(300, "192.0.2.1"));
    assert_eq!(rrsets[1][0].after, both);
    // A TTL.
    assert_eq!(rrsets[2][0].before, both);
    assert_eq!(
        rrsets[2][0].after,
        [rr(60, "192.0.2.2"), rr(300, "192.0.2.1")].concat()
    );
    // A rename: two RRsets, in name order.
    assert_eq!(rrsets[3].len(), 2);
    assert_eq!(rrsets[3][0].name, "api");
    assert!(rrsets[3][0].before.is_empty());
    assert_eq!(rrsets[3][0].after, rr(60, "192.0.2.2"));
    assert_eq!(rrsets[3][1].name, "www");
    assert_eq!(rrsets[3][1].after, rr(300, "192.0.2.1"));
    // The last of www: gone.
    assert_eq!(rrsets[4][0].before, rr(300, "192.0.2.1"));
    assert!(rrsets[4][0].after.is_empty());

    // Newest first by default; `before` goes on from `next`.
    let newest = client
        .list_audit(
            account,
            &AuditQuery {
                limit: Some(4),
                ..AuditQuery::default()
            },
        )
        .await
        .unwrap();
    let seqs: Vec<u64> = feed.iter().rev().map(|e| e.seq).collect();
    assert_eq!(
        newest.entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
        seqs[..4]
    );
    assert_eq!(newest.next, Some(seqs[3]));
    let older = client
        .list_audit(
            account,
            &AuditQuery {
                limit: Some(4),
                before: newest.next,
                ..AuditQuery::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        older.entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
        seqs[4..]
    );
    assert_eq!(older.next, None);
    // The feed page by page reads the same as at once.
    let paged = follow(
        &client,
        account,
        None,
        AuditQuery {
            limit: Some(2),
            ..AuditQuery::default()
        },
    )
    .await;
    assert_eq!(paged, feed);
    let after_third = follow(
        &client,
        account,
        None,
        AuditQuery {
            after: Some(feed[2].seq),
            ..AuditQuery::default()
        },
    )
    .await;
    assert_eq!(after_third, feed[3..]);

    // More: zones, a TSIG key, DNSSEC, by another actor.
    let bob = instance.admin.client.with_actor("bob");
    bob.create_zone(
        account,
        &NewZone {
            name: "other.example".into(),
        },
    )
    .await
    .unwrap();
    bob.create_record(
        account,
        "other.example",
        &record("@", RecordType::Txt, 0, "\"hello\""),
    )
    .await
    .unwrap();
    let key = bob
        .create_tsig_key(
            account,
            &NewTsigKey {
                name: "k".into(),
                zones: vec!["other.example".into()],
                ..NewTsigKey::default()
            },
        )
        .await
        .unwrap();
    bob.enable_dnssec(account, "other.example", 0)
        .await
        .unwrap();
    bob.disable_dnssec(account, "other.example", true)
        .await
        .unwrap();
    bob.delete_tsig_key(account, &key.key.id).await.unwrap();
    // No actor at all.
    instance
        .admin
        .client
        .delete_zone(account, "other.example")
        .await
        .unwrap();

    let more = follow(
        &client,
        account,
        None,
        AuditQuery {
            after: Some(feed.last().unwrap().seq),
            ..AuditQuery::default()
        },
    )
    .await;
    assert_eq!(
        actions(&more),
        [
            "zone.create",
            "records.change",
            "tsig_key.create",
            "dnssec.enable",
            "dnssec.disable",
            "tsig_key.delete",
            "zone.delete",
        ]
    );
    assert_eq!(more[1].rrsets()[0].name, "@");
    let txt = &more[1].rrsets()[0];
    assert_eq!(
        (txt.record_type.clone(), txt.after.len()),
        (RecordType::Txt, 1)
    );
    assert_eq!(txt.after[0].ttl, 3600, "the default TTL, as stored");
    assert_eq!(more[2].zone, None);
    assert_eq!(more[2].changes["keyName"], key.key.key_name.as_str());
    assert_eq!(more[2].changes["zones"][0], "other.example");
    assert!(more[2].changes.get("secret").is_none());
    assert_eq!(more[3].changes["algorithm"], 13);
    assert_eq!(more[4].changes["state"], "unsigned");
    assert_eq!(more[5].changes["id"], key.key.id.as_str());
    assert_eq!(more[6].changes["records"], 1);
    assert!(more[..6].iter().all(|e| e.actor.as_deref() == Some("bob")));
    assert_eq!(more[6].actor, None);
    assert_eq!(more[6].token_id.as_deref(), Some(token_id.as_str()));

    // Filters.
    let filtered = |query: AuditQuery| follow(&client, account, None, query);
    let of_zone = filtered(AuditQuery {
        zone: Some("Other.Example.".into()),
        ..AuditQuery::default()
    })
    .await;
    assert_eq!(of_zone.len(), 5);
    let per_zone = follow(
        &client,
        account,
        Some("other.example"),
        AuditQuery::default(),
    )
    .await;
    assert_eq!(
        per_zone, of_zone,
        "the per-zone route, of a zone deleted since"
    );
    let creates = filtered(AuditQuery {
        action: Some("zone.create".into()),
        ..AuditQuery::default()
    })
    .await;
    assert_eq!(creates.len(), 2);
    assert_eq!(
        filtered(AuditQuery {
            source: Some("api".into()),
            ..AuditQuery::default()
        })
        .await
        .len(),
        feed.len() + more.len()
    );
    assert!(
        filtered(AuditQuery {
            source: Some("dns-update".into()),
            ..AuditQuery::default()
        })
        .await
        .is_empty()
    );
    let since = more[0].time;
    assert_eq!(
        filtered(AuditQuery {
            since: Some(since),
            ..AuditQuery::default()
        })
        .await
        .first()
        .map(|e| e.seq),
        Some(more[0].seq)
    );
    assert!(
        filtered(AuditQuery {
            until: Some(started),
            ..AuditQuery::default()
        })
        .await
        .is_empty()
    );
    assert!(
        filtered(AuditQuery {
            since: Some(OffsetDateTime::now_utc() + Duration::hours(1)),
            ..AuditQuery::default()
        })
        .await
        .is_empty()
    );
    for bad in [
        AuditQuery {
            limit: Some(0),
            ..AuditQuery::default()
        },
        AuditQuery {
            after: Some(1),
            before: Some(2),
            ..AuditQuery::default()
        },
        AuditQuery {
            source: Some("web".into()),
            ..AuditQuery::default()
        },
    ] {
        let (status, _) = api_error(client.list_audit(account, &bad).await);
        assert_eq!(status, 400, "{bad:?}");
    }

    // Someone else's account: its own log is empty, ours out of reach.
    let (bea, other) = instance.other_account(&cp, "bea", "other").await;
    let theirs: AuditPage = bea
        .client
        .list_audit(&other.id, &AuditQuery::default())
        .await
        .unwrap();
    assert!(theirs.entries.is_empty() && theirs.next.is_none());
    let (status, _) = api_error(bea.client.list_audit(account, &AuditQuery::default()).await);
    assert_eq!(status, 403);
    let (status, _) = api_error(
        bea.client
            .list_zone_audit(account, "example.com", &AuditQuery::default())
            .await,
    );
    assert_eq!(status, 403);
    let (status, _) = api_error(
        cp.client()
            .list_audit(account, &AuditQuery::default())
            .await,
    );
    assert_eq!(status, 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_updates_are_audited_with_their_key() {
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
            &record("www", RecordType::A, 60, "192.0.2.1"),
        )
        .await
        .unwrap();
    let key = client
        .create_tsig_key(
            account,
            &NewTsigKey {
                name: "nsupdate".into(),
                zones: vec!["example.com".into()],
                ..NewTsigKey::default()
            },
        )
        .await
        .unwrap();
    let before = follow(client, account, None, AuditQuery::default()).await;

    // BIND's nsupdate: an A more at www and a new TXT, in one update.
    let addr = cp.dns_update_addr();
    let script = format!(
        "server {} {}\nkey hmac-sha256:{} {}\nzone example.com.\n\
         update add www.example.com. 60 IN A 192.0.2.2\n\
         update add txt.example.com. 120 IN TXT \"hi there\"\nsend\n",
        addr.ip(),
        addr.port(),
        key.key.key_name,
        key.secret,
    );
    let mut nsupdate = Command::new("nsupdate")
        .args(["-v", "-t", "5"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run nsupdate (BIND's dnsutils)");
    let mut stdin = nsupdate.stdin.take().unwrap();
    stdin.write_all(script.as_bytes()).unwrap();
    drop(stdin);
    let out = nsupdate.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "nsupdate: {}\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let after = follow(
        client,
        account,
        None,
        AuditQuery {
            after: Some(before.last().unwrap().seq),
            ..AuditQuery::default()
        },
    )
    .await;
    assert_eq!(actions(&after), ["records.change"], "one update, one entry");
    let e = &after[0];
    assert_eq!(e.source, "dns-update");
    assert_eq!(e.key_name.as_deref(), Some(key.key.key_name.as_str()));
    assert_eq!((e.actor.as_deref(), e.token_id.as_deref()), (None, None));
    assert_eq!(e.zone.as_deref(), Some("example.com"));
    let rrsets = e.rrsets();
    assert_eq!(rrsets.len(), 2);
    assert_eq!(rrsets[0].name, "txt");
    assert_eq!(rrsets[0].record_type, RecordType::Txt);
    assert!(rrsets[0].before.is_empty());
    assert_eq!(rrsets[0].after.len(), 1);
    assert_eq!(rrsets[1].name, "www");
    assert_eq!(rrsets[1].before, rr(60, "192.0.2.1"));
    assert_eq!(
        rrsets[1].after,
        [rr(60, "192.0.2.1"), rr(60, "192.0.2.2")].concat()
    );
    let by_source = follow(
        client,
        account,
        Some("example.com"),
        AuditQuery {
            source: Some("dns-update".into()),
            ..AuditQuery::default()
        },
    )
    .await;
    assert_eq!(by_source, after);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_log_goes_with_its_account() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (bea, other) = instance.other_account(&cp, "bea", "other").await;
    for (client, account) in [
        (&instance.admin.client, &instance.account.id),
        (&bea.client, &other.id),
    ] {
        client
            .create_zone(
                account,
                &NewZone {
                    name: "example.com".into(),
                },
            )
            .await
            .unwrap();
    }
    let pg = db.client().await;
    let count = |account: String| {
        let pg = &pg;
        async move {
            let row = pg
                .query_one(
                    "SELECT count(*) FROM audit_log WHERE account_id = $1",
                    &[&account],
                )
                .await
                .unwrap();
            row.get::<_, i64>(0)
        }
    };
    assert_eq!(count(other.id.clone()).await, 1);
    instance
        .instance_admin
        .delete_account(&other.id)
        .await
        .unwrap();
    assert_eq!(count(other.id.clone()).await, 0);
    assert_eq!(count(instance.account.id.clone()).await, 1);
    let (status, _) = api_error(
        instance
            .instance_admin
            .list_audit(&other.id, &AuditQuery::default())
            .await,
    );
    assert_eq!(status, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn old_entries_are_pruned_in_batches() {
    let db = TestDb::new().await;
    // An hour's retention, 2 entries per statement: 5 old ones take three.
    let options = Options {
        extra_args: ["--audit-retention", "1h", "--audit-prune-batch", "2"]
            .map(String::from)
            .to_vec(),
        ..Options::default()
    };
    let mut cp = ControlPlane::start_with(&db, options).await;
    let instance = Instance::set_up(&cp).await;
    let account = &instance.account.id;
    instance
        .admin
        .client
        .create_zone(
            account,
            &NewZone {
                name: "example.com".into(),
            },
        )
        .await
        .unwrap();

    // Entries as if written long ago, and one just inside the retention.
    let pg = db.client().await;
    for (age, action) in [
        ("2 hours", "old.1"),
        ("3 hours", "old.2"),
        ("1 day", "old.3"),
        ("30 days", "old.4"),
        ("61 minutes", "old.5"),
        ("59 minutes", "kept"),
    ] {
        pg.execute(
            "INSERT INTO audit_log (account_id, zone, created_at, source, action, changes)
             VALUES ($1, 'example.com', now() - $2::text::interval, 'api', $3, '{}')",
            &[account, &age, &action],
        )
        .await
        .unwrap();
    }

    // The prune loop runs once at start, then hourly.
    cp.restart().await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !cp.log().contains("pruned the audit log entries=5") {
        assert!(
            std::time::Instant::now() < deadline,
            "no prune of 5 entries logged:\n{}",
            cp.log()
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let left: Vec<String> = pg
        .query(
            "SELECT action FROM audit_log WHERE account_id = $1 ORDER BY seq",
            &[account],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(left, ["zone.create", "kept"]);
    let feed = follow(&instance.admin.client, account, None, AuditQuery::default()).await;
    assert_eq!(actions(&feed), ["zone.create", "kept"]);
}

/// Fail at the audit insert, after the API has accepted a valid record.
#[tokio::test(flavor = "multi_thread")]
async fn record_and_audit_commit_together() {
    let db = TestDb::empty().await;
    let mut cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let client = &instance.admin.client;
    let account = &instance.account.id;
    let zone = "example.com";
    client
        .create_zone(account, &NewZone { name: zone.into() })
        .await
        .unwrap();
    let serial = client.get_zone(account, zone).await.unwrap().serial;
    let www = record("www", RecordType::A, 300, "192.0.2.1");
    let pg = db.client().await;
    pg.batch_execute(
        "ALTER TABLE audit_log ADD CONSTRAINT reject_record_audit
         CHECK (action <> 'records.change')",
    )
    .await
    .unwrap();
    let (status, _) = api_error(client.create_record(account, zone, &www).await);
    assert_eq!(status, 500);
    assert!(client.list_records(account, zone).await.unwrap().is_empty());
    assert_eq!(client.get_zone(account, zone).await.unwrap().serial, serial);
    let feed = || follow(client, account, Some(zone), AuditQuery::default());
    assert_eq!(actions(&feed().await), ["zone.create"]);

    pg.batch_execute("ALTER TABLE audit_log DROP CONSTRAINT reject_record_audit")
        .await
        .unwrap();
    let created = client.create_record(account, zone, &www).await.unwrap();
    cp.restart().await;
    let records = client.list_records(account, zone).await.unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].id, created.id);
    assert_ne!(client.get_zone(account, zone).await.unwrap().serial, serial);
    assert_eq!(actions(&feed().await), ["zone.create", "records.change"]);
}
