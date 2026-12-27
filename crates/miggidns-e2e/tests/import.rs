//! Zone files: `GET /accounts/{account}/zones/{zone}/export` and `POST
//! .../import`. An export imports back without a change, into the same zone
//! and into a new one; merge and replace work on RRsets; a dry run changes
//! nothing; a file with errors is refused whole with every error's line;
//! the apex SOA and NS and DNSSEC records are skipped with warnings; an
//! import is one audit entry (source `import`) and reaches the nodes; a
//! big one is written in parts.

use std::time::Duration;

use miggidns_api::{
    Client,
    types::{
        AuditQuery, ImportMode, ImportResult, NewRecord, NewSecondaryZone, NewSetupKey, NewZone,
        RecordType, ZoneImport, ZoneKind,
    },
};
use miggidns_e2e::{ControlPlane, Instance, Node, Options, TestDb, api_error, primary::Primary};

const ZONE: &str = "example.com";
const ACTOR: &str = "user:7 import";

/// 64 hex digits: a SHA-256 digest.
const SHA256_HEX: &str = "8cc2d9e2c94c2e3c4b4b5a2e4d8f0a2b6c1d9e0f7a3b5c2d4e6f8a0b1c3d5e7f";

/// A control plane, an instance and the zone example.com.
async fn fixture(args: &[&str]) -> (TestDb, ControlPlane, Instance) {
    let db = TestDb::new().await;
    let options = Options {
        extra_args: args.iter().map(|a| a.to_string()).collect(),
        ..Options::default()
    };
    let cp = ControlPlane::start_with(&db, options).await;
    let instance = Instance::set_up(&cp).await;
    create_zone(&instance.admin.client, &instance.account.id).await;
    (db, cp, instance)
}

async fn create_zone(client: &Client, account: &str) {
    client
        .create_zone(account, &NewZone { name: ZONE.into() })
        .await
        .unwrap();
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

/// A record of every type the zones hold, in the spellings the API takes.
fn every_type() -> Vec<NewRecord> {
    let long_txt = format!("\"{}\"", "x".repeat(300));
    vec![
        record("@", RecordType::A, 300, "192.0.2.1"),
        record("@", RecordType::Aaaa, 300, "2001:DB8:0::1"),
        record("@", RecordType::Mx, 3600, "10 mail.example.com"),
        record("@", RecordType::Mx, 3600, "20 Backup.Example.net."),
        record("@", RecordType::Txt, 300, "\"v=spf1 -all\""),
        record("@", RecordType::Caa, 600, "0 issue \"letsencrypt.org\""),
        record("@", RecordType::Https, 300, "1 . alpn=h2,h3"),
        record("www", RecordType::Cname, 300, "example.com."),
        record("*.dev", RecordType::A, 60, "192.0.2.2"),
        record("sub", RecordType::Ns, 86400, "ns1.example.net."),
        record("ptr", RecordType::Ptr, 300, "host.example.net"),
        record(
            "_sip._tcp",
            RecordType::Srv,
            300,
            "0 5 5060 sip.example.net.",
        ),
        record("long", RecordType::Txt, 300, &long_txt),
        record("empty", RecordType::Txt, 300, "\"\""),
        record(
            "_443._tcp",
            RecordType::Tlsa,
            300,
            &format!("3 1 1 {SHA256_HEX}"),
        ),
        record("host", RecordType::Sshfp, 300, &format!("4 2 {SHA256_HEX}")),
        record("svc", RecordType::Svcb, 300, "0 svc.example.net."),
        record("app", RecordType::Alias, 300, "app.example.net."),
    ]
}

fn import(zone: &str, mode: ImportMode, dry_run: bool) -> ZoneImport {
    ZoneImport {
        zone: zone.into(),
        mode,
        dry_run,
    }
}

/// `name type ttl data` of each added record.
fn added(r: &ImportResult) -> Vec<String> {
    r.added
        .iter()
        .map(|r| format!("{} {} {} {}", r.name, r.record_type, r.ttl, r.data))
        .collect()
}

fn removed(r: &ImportResult) -> Vec<String> {
    r.removed
        .iter()
        .map(|r| format!("{} {} {} {}", r.name, r.record_type, r.ttl, r.data))
        .collect()
}

/// `name type ttl` of the zone's records, sorted.
async fn records(client: &Client, account: &str) -> Vec<String> {
    let mut rows: Vec<String> = client
        .list_records(account, ZONE)
        .await
        .unwrap()
        .into_iter()
        .map(|r| format!("{} {} {} {}", r.name, r.record_type, r.ttl, r.data))
        .collect();
    rows.sort();
    rows
}

async fn serial(client: &Client, account: &str) -> u32 {
    client.get_zone(account, ZONE).await.unwrap().serial
}

async fn audit_count(client: &Client, account: &str) -> usize {
    client
        .list_zone_audit(account, ZONE, &AuditQuery::default())
        .await
        .unwrap()
        .entries
        .len()
}

/// The file without its SOA serial line, which every change raises.
fn without_serial(file: &str) -> String {
    file.lines()
        .filter(|l| !l.ends_with("; serial"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `--soa-mname` and `--soa-rname` name the SOA of an export.
#[tokio::test(flavor = "multi_thread")]
async fn export_soa_names_from_the_flags() {
    let (_db, _cp, instance) = fixture(&[
        "--soa-mname",
        "ns1.example.net",
        "--soa-rname",
        "hostmaster@example.net",
    ])
    .await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let file = client.export_zone(account, ZONE).await.unwrap();
    assert!(
        file.contains("\tSOA\tns1.example.net. hostmaster.example.net. ("),
        "{file}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn export_imports_back_without_a_change() {
    let (_db, cp, instance) = fixture(&[]).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let all = every_type();
    for r in &all {
        client.create_record(account, ZONE, r).await.unwrap();
    }

    // The export: a text/dns attachment, its SOA with the zone's serial.
    let path = format!("/api/accounts/{account}/zones/Example.COM./export");
    let auth = format!("Bearer {}", instance.admin.token);
    let (status, head, file) = cp
        .request_raw("GET", &path, &[("Authorization", &auth)], "")
        .await
        .unwrap();
    assert_eq!(status, 200, "{file}");
    let head = head.to_ascii_lowercase();
    assert!(head.contains("content-type: text/dns\r\n"), "{head}");
    assert!(
        head.contains("content-disposition: attachment; filename=\"example.com.zone\""),
        "{head}"
    );
    let zone_serial = serial(client, account).await;
    assert!(
        file.contains(&format!("{zone_serial:<10} ; serial")),
        "{file}"
    );
    assert!(file.contains("$ORIGIN example.com.\n"), "{file}");
    assert_eq!(client.export_zone(account, ZONE).await.unwrap(), file);

    // Into the same zone: nothing to do, nothing written.
    let entries = audit_count(client, account).await;
    let before = records(client, account).await;
    let same = client
        .import_zone(account, ZONE, &import(&file, ImportMode::Replace, false))
        .await
        .unwrap();
    assert!(
        same.added.is_empty() && same.changed.is_empty() && same.removed.is_empty(),
        "{same:?}"
    );
    assert_eq!(same.unchanged, all.len() as u64);
    assert!(!same.dry_run);
    // Only the SOA is skipped.
    assert_eq!(same.warnings.len(), 1, "{:?}", same.warnings);
    assert!(same.warnings[0].message.starts_with("SOA record skipped"));
    assert_eq!(serial(client, account).await, zone_serial);
    assert_eq!(audit_count(client, account).await, entries);
    assert_eq!(records(client, account).await, before);

    // Into a new zone of the same name: every record, exported the same.
    client.delete_zone(account, ZONE).await.unwrap();
    create_zone(client, account).await;
    let fresh = client
        .import_zone(account, ZONE, &import(&file, ImportMode::Merge, false))
        .await
        .unwrap();
    assert_eq!(fresh.added.len(), all.len(), "{fresh:?}");
    assert_eq!(fresh.unchanged, 0);
    let again = client.export_zone(account, ZONE).await.unwrap();
    assert_eq!(without_serial(&again), without_serial(&file));
    let same = client
        .import_zone(account, ZONE, &import(&again, ImportMode::Merge, false))
        .await
        .unwrap();
    assert!(same.added.is_empty() && same.changed.is_empty() && same.removed.is_empty());
    assert_eq!(same.unchanged, all.len() as u64);

    // Export needs read, import write: another account's zone is a 403.
    let (_, other) = instance.other_account(&cp, "other", "other").await;
    let (status, _) = api_error(client.export_zone(&other.id, ZONE).await);
    assert_eq!(status, 403);
    let (status, _) = api_error(
        client
            .import_zone(&other.id, ZONE, &import(&file, ImportMode::Merge, true))
            .await,
    );
    assert_eq!(status, 403);
    let (status, _) = api_error(client.export_zone(account, "nowhere.example").await);
    assert_eq!(status, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn merge_replace_and_dry_runs() {
    let (_db, cp, instance) = fixture(&[]).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    for r in [
        record("@", RecordType::Ns, 3600, "ns1.example.net."),
        record("www", RecordType::A, 300, "192.0.2.1"),
        record("www", RecordType::A, 300, "192.0.2.2"),
        record("mail", RecordType::A, 300, "192.0.2.9"),
        record("@", RecordType::Mx, 300, "10 mail.example.com"),
    ] {
        client.create_record(account, ZONE, &r).await.unwrap();
    }
    let file = "$TTL 300\n\
                www A 192.0.2.1\n\
                www A 192.0.2.3\n\
                @ 60 MX 10 mail\n";
    let start = records(client, account).await;
    let start_serial = serial(client, account).await;
    let entries = audit_count(client, account).await;

    // A dry run answers the diff and changes nothing.
    let dry = client
        .import_zone(account, ZONE, &import(file, ImportMode::Merge, true))
        .await
        .unwrap();
    assert!(dry.dry_run);
    assert_eq!(added(&dry), ["www A 300 192.0.2.3"]);
    assert_eq!(removed(&dry), ["www A 300 192.0.2.2"]);
    assert_eq!(dry.changed.len(), 1);
    assert_eq!(
        (dry.changed[0].before.ttl, dry.changed[0].after.ttl),
        (300, 60)
    );
    assert_eq!(dry.changed[0].after.data, "10 mail.example.com");
    // www A .1, the apex NS and mail A.
    assert_eq!(dry.unchanged, 3);
    assert_eq!(records(client, account).await, start);
    assert_eq!(serial(client, account).await, start_serial);
    assert_eq!(audit_count(client, account).await, entries);

    let dry_replace = client
        .import_zone(account, ZONE, &import(file, ImportMode::Replace, true))
        .await
        .unwrap();
    assert_eq!(
        removed(&dry_replace),
        ["mail A 300 192.0.2.9", "www A 300 192.0.2.2"]
    );
    // The apex NS stays: the zone's name servers are not the file's.
    assert_eq!(dry_replace.unchanged, 2);

    // The file as text/dns with the query, as a dry run.
    let path = format!("/api/accounts/{account}/zones/{ZONE}/import?mode=replace&dryRun=true");
    let auth = format!("Bearer {}", instance.admin.token);
    let (status, _, body) = cp
        .request_raw(
            "POST",
            &path,
            &[("Authorization", &auth), ("Content-Type", "text/dns")],
            file,
        )
        .await
        .unwrap();
    assert_eq!(status, 200, "{body}");
    let raw: ImportResult = serde_json::from_str(&body).unwrap();
    assert_eq!(raw, dry_replace);
    // The body and the query must not disagree.
    let path = format!("/api/accounts/{account}/zones/{ZONE}/import?dryRun=false");
    let json = serde_json::json!({ "zone": file, "dryRun": true }).to_string();
    let (status, _, body) = cp
        .request_raw(
            "POST",
            &path,
            &[
                ("Authorization", &auth),
                ("Content-Type", "application/json"),
            ],
            &json,
        )
        .await
        .unwrap();
    assert_eq!(status, 400, "{body}");
    assert_eq!(records(client, account).await, start);

    // Merge: the file's RRsets replace ours, the others stay.
    let merged = client
        .import_zone(account, ZONE, &import(file, ImportMode::Merge, false))
        .await
        .unwrap();
    assert_eq!(
        (
            merged.added.clone(),
            merged.removed.clone(),
            merged.changed.clone()
        ),
        (dry.added.clone(), dry.removed.clone(), dry.changed.clone())
    );
    assert!(!merged.dry_run);
    assert_eq!(
        records(client, account).await,
        [
            "@ MX 60 10 mail.example.com",
            "@ NS 3600 ns1.example.net.",
            "mail A 300 192.0.2.9",
            "www A 300 192.0.2.1",
            "www A 300 192.0.2.3",
        ]
    );
    assert!(serial(client, account).await > start_serial);

    // Replace: what the file does not have goes, the apex NS aside.
    let replaced = client
        .import_zone(account, ZONE, &import(file, ImportMode::Replace, false))
        .await
        .unwrap();
    assert_eq!(removed(&replaced), ["mail A 300 192.0.2.9"]);
    assert!(replaced.added.is_empty() && replaced.changed.is_empty());
    assert_eq!(
        records(client, account).await,
        [
            "@ MX 60 10 mail.example.com",
            "@ NS 3600 ns1.example.net.",
            "www A 300 192.0.2.1",
            "www A 300 192.0.2.3",
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn files_with_errors_are_refused_whole() {
    let (_db, cp, instance) = fixture(&["--max-records-per-zone=3"]).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    client
        .create_record(
            account,
            ZONE,
            &record("www", RecordType::A, 300, "192.0.2.1"),
        )
        .await
        .unwrap();
    let start = records(client, account).await;
    let start_serial = serial(client, account).await;
    let entries = audit_count(client, account).await;
    let unchanged = || async {
        assert_eq!(records(client, account).await, start);
        assert_eq!(serial(client, account).await, start_serial);
        assert_eq!(audit_count(client, account).await, entries);
    };

    // Every syntax error, unsupported types included, with its line.
    let file = "$TTL 300\n\
                ok A 192.0.2.1\n\
                bad A 192.0.2\n\
                n NAPTR 100 10 \"S\" \"SIP+D2U\" \"\" _sip._udp.example.com.\n\
                ok2 A 192.0.2.2\n\
                t TXT \"not closed\n";
    let (status, message) = api_error(
        client
            .import_zone(account, ZONE, &import(file, ImportMode::Merge, false))
            .await,
    );
    assert_eq!(status, 400, "{message}");
    assert!(
        message.starts_with("The zone file has 3 errors:"),
        "{message}"
    );
    for line in ["line 3: ", "line 4: ", "line 6: "] {
        assert!(message.contains(line), "{line}: {message}");
    }
    assert!(message.contains("NAPTR"), "{message}");
    // The body lists them too.
    let path = format!("/api/accounts/{account}/zones/{ZONE}/import");
    let auth = format!("Bearer {}", instance.admin.token);
    let (status, _, body) = cp
        .request_raw(
            "POST",
            &path,
            &[("Authorization", &auth), ("Content-Type", "text/dns")],
            file,
        )
        .await
        .unwrap();
    assert_eq!(status, 400);
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    let lines: Vec<u64> = body["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["line"].as_u64().unwrap())
        .collect();
    assert_eq!(lines, [3, 4, 6], "{body}");
    assert_eq!(body["error"]["status"], 400);
    unchanged().await;

    // A CNAME next to the A the merge keeps: 409, nothing written.
    let (status, message) = api_error(
        client
            .import_zone(
                account,
                ZONE,
                &import(
                    "$TTL 300\nnew A 192.0.2.5\nwww CNAME example.net.\n",
                    ImportMode::Merge,
                    false,
                ),
            )
            .await,
    );
    assert_eq!(status, 409, "{message}");
    assert!(
        message.contains("line 3: www already has A records"),
        "{message}"
    );
    unchanged().await;
    // Data the nodes could not serve is a 400 with its line.
    let (status, message) = api_error(
        client
            .import_zone(
                account,
                ZONE,
                &import(
                    "$TTL 300\nnew A 192.0.2.5\n@ CNAME example.net.\n",
                    ImportMode::Merge,
                    false,
                ),
            )
            .await,
    );
    assert_eq!(status, 400, "{message}");
    assert!(
        message.contains("line 3: a CNAME cannot be at the zone apex"),
        "{message}"
    );
    unchanged().await;

    // Over the quota (3): refused before anything is written.
    let (status, message) = api_error(
        client
            .import_zone(
                account,
                ZONE,
                &import(
                    "$TTL 300\na A 192.0.2.1\nb A 192.0.2.2\nc A 192.0.2.3\n",
                    ImportMode::Merge,
                    false,
                ),
            )
            .await,
    );
    assert_eq!(
        (status, message.as_str()),
        (
            409,
            "Zone example.com would hold 4 records, more than its limit of 3"
        )
    );
    unchanged().await;
    // Replace makes room: the same file fits.
    let replaced = client
        .import_zone(
            account,
            ZONE,
            &import(
                "$TTL 300\na A 192.0.2.1\nb A 192.0.2.2\nc A 192.0.2.3\n",
                ImportMode::Replace,
                false,
            ),
        )
        .await
        .unwrap();
    assert_eq!(replaced.added.len(), 3);
    assert_eq!(removed(&replaced), ["www A 300 192.0.2.1"]);

    // Bad bodies.
    for (body, want) in [
        (r#"{"mode":"merge"}"#, "zone is required"),
        (
            r#"{"zone":"a A 192.0.2.1","mode":"all"}"#,
            "mode must be merge or replace",
        ),
        (r#"{"zone":"  \n"}"#, "the zone file is empty"),
    ] {
        let (status, text) = cp
            .request_as("POST", &path, body, &instance.admin.token)
            .await
            .unwrap();
        assert_eq!(status, 400, "{body}: {text}");
        assert!(text.contains(want), "{body}: {text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn skipped_records_and_the_audit_entry() {
    let (_db, _cp, instance) = fixture(&[]).await;
    let account = &instance.account.id;
    let client = instance.admin.client.with_actor(ACTOR);
    let token_id = instance.admin.token["miggidns_".len()..][..16].to_string();
    // A Cloudflare-style export: SOA, apex NS, TTL 1, DNSSEC records.
    let file = ";; Domain:     example.com.\n\
                example.com.\t3600\tIN\tSOA\tns.cloudflare.com. dns.cloudflare.com. 2 10000 2400 604800 3600\n\
                example.com.\t86400\tIN\tNS\tada.ns.cloudflare.com.\n\
                example.com.\t1\tIN\tA\t192.0.2.10 ; cf_tags=cf-proxied:false\n\
                www.example.com.\t300\tIN\tA\t192.0.2.11\n\
                example.com.\t3600\tIN\tDNSKEY\t257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==\n\
                www.example.com.\t300\tIN\tRRSIG\tA 13 3 300 20261201000000 20261101000000 2371 example.com. abcd\n";
    let result = client
        .import_zone(account, ZONE, &import(file, ImportMode::Merge, false))
        .await
        .unwrap();
    assert_eq!(
        added(&result),
        ["@ A 3600 192.0.2.10", "www A 300 192.0.2.11"]
    );
    let lines: Vec<u32> = result.warnings.iter().map(|w| w.line).collect();
    assert_eq!(lines, [2, 3, 4, 6, 7], "{:?}", result.warnings);
    assert!(result.warnings[2].message.contains("TTL 1"));
    assert!(
        result.warnings[3]
            .message
            .starts_with("DNSKEY record skipped")
    );

    let page = client
        .list_zone_audit(account, ZONE, &AuditQuery::default())
        .await
        .unwrap();
    let entry = &page.entries[0];
    assert_eq!(entry.action, "records.change");
    assert_eq!(entry.source, "import");
    assert_eq!(entry.actor.as_deref(), Some(ACTOR));
    assert_eq!(entry.token_id.as_deref(), Some(token_id.as_str()));
    let rrsets = entry.rrsets();
    let names: Vec<&str> = rrsets.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["@", "www"]);
    assert!(rrsets.iter().all(|r| r.before.is_empty()));
    // The import is one entry; the zone's creation is the other.
    assert_eq!(page.entries.len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn nodes_serve_imported_records() {
    let (_db, _cp, instance) = fixture(&[]).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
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
    let mut node = Node::new();
    node.register(&key.join_token, "imp1");
    node.start();
    node.eventually("imp.example.com.", "NXDOMAIN", Duration::from_secs(10))
        .await;
    client
        .import_zone(
            account,
            ZONE,
            &import("$TTL 60\nimp A 192.0.2.77\n", ImportMode::Merge, false),
        )
        .await
        .unwrap();
    node.eventually("imp.example.com.", "192.0.2.77", Duration::from_secs(10))
        .await;
    client
        .import_zone(
            account,
            ZONE,
            &import("$TTL 60\nother A 192.0.2.1\n", ImportMode::Replace, false),
        )
        .await
        .unwrap();
    node.eventually("imp.example.com.", "NXDOMAIN", Duration::from_secs(10))
        .await;
    node.eventually("other.example.com.", "192.0.2.1", Duration::from_secs(10))
        .await;
    node.stop().await;

    // Replay a replacement made while disconnected, including its deletions.
    client
        .import_zone(
            account,
            ZONE,
            &import(
                "$TTL 60\nback AAAA 2001:db8::77\n",
                ImportMode::Replace,
                false,
            ),
        )
        .await
        .unwrap();
    node.start();
    node.eventually("other.example.com.", "NXDOMAIN", Duration::from_secs(10))
        .await;
    let addr = node.dns_addr();
    let out = std::process::Command::new("dig")
        .args([
            "-r",
            &format!("@{}", addr.ip()),
            "-p",
            &addr.port().to_string(),
            "+short",
            "back.example.com.",
            "AAAA",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim(),
        "2001:db8::77"
    );
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn big_imports() {
    let (_db, _cp, instance) = fixture(&[]).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let mut file = String::from("$ORIGIN example.com.\n$TTL 300\n");
    for i in 0..2_500 {
        file.push_str(&format!(
            "h{i} A 10.{}.{}.{}\nh{i} TXT \"record {i}\"\n",
            i / 65_536,
            (i / 256) % 256,
            i % 256
        ));
    }
    let result = client
        .import_zone(account, ZONE, &import(&file, ImportMode::Merge, false))
        .await
        .unwrap();
    assert_eq!(result.added.len(), 5_000);
    assert_eq!(
        client.list_records(account, ZONE).await.unwrap().len(),
        5_000
    );
    // The export parses back to the same records.
    let export = client.export_zone(account, ZONE).await.unwrap();
    let same = client
        .import_zone(account, ZONE, &import(&export, ImportMode::Replace, true))
        .await
        .unwrap();
    assert!(same.added.is_empty() && same.changed.is_empty() && same.removed.is_empty());
    assert_eq!(same.unchanged, 5_000);
    // A TTL change of every record, and a replace that removes half.
    let ttl = file.replace("$TTL 300", "$TTL 600");
    let changed = client
        .import_zone(account, ZONE, &import(&ttl, ImportMode::Merge, false))
        .await
        .unwrap();
    assert_eq!(changed.changed.len(), 5_000);
    let only_a: String = ttl
        .lines()
        .filter(|l| !l.contains("TXT"))
        .map(|l| format!("{l}\n"))
        .collect();
    let replaced = client
        .import_zone(account, ZONE, &import(&only_a, ImportMode::Replace, false))
        .await
        .unwrap();
    assert_eq!(replaced.removed.len(), 2_500);
    assert_eq!(replaced.unchanged, 2_500);
    assert_eq!(
        client.list_records(account, ZONE).await.unwrap().len(),
        2_500
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn other_accounts_and_secondary_zones() {
    let (_db, cp, instance) = fixture(&["--allow-private-transfer-addresses"]).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let before = records(client, account).await;

    // Another account's admin can neither import into nor export our zone.
    let (bea, _other) = instance.other_account(&cp, "bea", "other").await;
    let file = "$ORIGIN example.com.\nx 60 A 192.0.2.7\n";
    let (status, _) = api_error(
        bea.client
            .import_zone(account, ZONE, &import(file, ImportMode::Merge, false))
            .await,
    );
    assert_eq!(status, 403);
    let (status, _) = api_error(bea.client.export_zone(account, ZONE).await);
    assert_eq!(status, 403);
    assert_eq!(records(client, account).await, before);

    // A secondary zone's records come from its primaries.
    let primary = Primary::start("sec.example.", 2099010101, &[]).await;
    client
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
    let (status, _) = api_error(
        client
            .import_zone(
                account,
                "sec.example",
                &import(
                    "$ORIGIN sec.example.\nx 60 A 192.0.2.7\n",
                    ImportMode::Merge,
                    false,
                ),
            )
            .await,
    );
    assert_eq!(status, 409);
}
