//! The types against JSON the control plane really sends.
//!
//! The fixtures in `fixtures/` were captured from the control plane, except
//! `prod-*.json`: those are written by hand in the shape production answers
//! have (Postgres keeps microseconds; times in the server's zone).
//! `accounts.json`, `record-patched.json` and `records.json` were edited by
//! hand to what the control plane answers (owner in the list, PATCH answers
//! the stored record, PATCH TTL 0 is the default).

use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use time::macros::datetime;

use super::*;

/// Decodes `json` as `T`, encodes it again and checks that the JSON is the
/// same, so that a type neither drops nor adds nor reshapes a field.
#[track_caller]
fn round_trip<T: Serialize + DeserializeOwned>(json: &str) -> T {
    let value: T = serde_json::from_str(json).expect("decode");
    let again = serde_json::to_value(&value).expect("encode");
    let original: Value = serde_json::from_str(json).expect("parse");
    assert_eq!(again, original);
    value
}

#[test]
fn user() {
    let user: User = round_trip(include_str!("../../fixtures/user.json"));
    assert_eq!(user.email, "owner@example.com");
    assert!(user.instance_admin);
    assert_eq!(
        user.created_at,
        datetime!(2026-11-17 12:25:11.877284941 +01:00)
    );
    assert!(user.email_verified_at.is_some());
}

#[test]
fn accounts_list_has_the_owner() {
    let accounts: Vec<Account> = round_trip(include_str!("../../fixtures/accounts.json"));
    assert_eq!(accounts.len(), 1);
    let user: User = round_trip(include_str!("../../fixtures/user.json"));
    assert_eq!(accounts[0].owner, Some(user));
    assert_eq!(accounts[0].log_seq, Some(1));
}

#[test]
fn zero_time_round_trips() {
    // The zero time, 0001-01-01T00:00:00Z, as an unset time arrives.
    let json = r#"{"id":"","email":"","name":"","instanceAdmin":false,"emailVerifiedAt":null,"createdAt":"0001-01-01T00:00:00Z","updatedAt":null}"#;
    let user: User = round_trip(json);
    assert_eq!(user.created_at, datetime!(0001-01-01 0:00 UTC));
}

#[test]
fn account() {
    let account: Account = round_trip(include_str!("../../fixtures/account.json"));
    assert_eq!(account.name, "main");
    assert_eq!(account.owner.as_ref().unwrap().email, "owner@example.com");

    let prod: Account = round_trip(include_str!("../../fixtures/prod-account.json"));
    assert_eq!(prod.log_seq, Some(u64::MAX));
    assert_eq!(prod.updated_at, None);
}

#[test]
fn zones() {
    let zones: Vec<Zone> = round_trip(include_str!("../../fixtures/zones.json"));
    assert_eq!(zones[0].name, "example.com");
    assert_eq!(zones[0].serial, 2026111700);
    let empty: Vec<Zone> = round_trip(include_str!("../../fixtures/zones-empty.json"));
    assert!(empty.is_empty());

    let created: Zone = round_trip(include_str!("../../fixtures/zone-created.json"));
    let later: Zone = round_trip(include_str!("../../fixtures/zone.json"));
    assert_eq!(created.id, later.id);
    assert!(later.serial > created.serial);
    assert_eq!(later.dnssec_algorithm, 0);
}

#[test]
fn records() {
    let records: Vec<Record> = round_trip(include_str!("../../fixtures/records.json"));
    let types: Vec<_> = records.iter().map(|r| r.record_type.clone()).collect();
    assert_eq!(types, [RecordType::A, RecordType::Caa, RecordType::Aaaa]);
    assert_eq!(records[1].data, r#"0 issue "letsencrypt.org""#);
    // Patched with TTL 0, which is the default.
    assert_eq!(records[0].ttl, 3600);

    let created: Record = round_trip(include_str!("../../fixtures/record-created.json"));
    assert_eq!(created.name, "@");
    assert_eq!(created.ttl, 3600);
    let patched: Record = round_trip(include_str!("../../fixtures/record-patched.json"));
    assert_eq!(patched.data, "192.0.2.10");
    assert_eq!(patched.created_at, created.created_at);
    assert!(patched.updated_at > created.updated_at);
}

#[test]
fn records_in_production_shape() {
    let records: Vec<Record> = round_trip(include_str!("../../fixtures/prod-records.json"));
    assert_eq!(
        records[0].created_at,
        datetime!(2026-06-01 10:15:30.123456 +02:00)
    );
    assert_eq!(records[0].updated_at, None);
    assert_eq!(records[1].record_type, RecordType::Tlsa);
    assert_eq!(records[1].created_at, datetime!(2025-12-31 23:59:59 UTC));
    // The control plane sends "" for a type it cannot name.
    assert_eq!(records[2].record_type, RecordType::Other(String::new()));
}

#[test]
fn zero_offset_parses() {
    // "+00:00" (a zone at offset 0 that is not UTC) comes back as "Z", the
    // same instant.
    let json = r#"{"id":"x","name":"z.example","serial":1,"dnssecAlgorithm":13,
        "createdAt":"2026-01-02T03:04:05+00:00","updatedAt":null}"#;
    let zone: Zone = serde_json::from_str(json).unwrap();
    assert_eq!(zone.created_at, datetime!(2026-01-02 03:04:05 UTC));
    let again = serde_json::to_value(&zone).unwrap();
    assert_eq!(again["createdAt"], "2026-01-02T03:04:05Z");
}

#[test]
fn errors() {
    for (json, message, status) in [
        (
            include_str!("../../fixtures/error-login.json"),
            "Invalid email or password",
            401,
        ),
        (
            include_str!("../../fixtures/error-forbidden.json"),
            "Forbidden",
            403,
        ),
        (
            include_str!("../../fixtures/error-record-data.json"),
            r#"A data: "not an address" is not an IPv4 address"#,
            400,
        ),
    ] {
        let body: ErrorBody = round_trip(json);
        assert_eq!(body.error.message, message);
        assert_eq!(body.error.status, status);
    }
}

#[test]
fn record_type_names() {
    for name in [
        "A", "AAAA", "ALIAS", "CAA", "CNAME", "HTTPS", "MX", "NS", "PTR", "SOA", "SRV", "SSHFP",
        "SVCB", "TLSA", "TXT",
    ] {
        let t = RecordType::from(name);
        assert!(!matches!(t, RecordType::Other(_)), "{name}");
        assert_eq!(t.as_str(), name);
        assert_eq!(t.to_string(), name);
        assert_eq!(serde_json::to_string(&t).unwrap(), format!("\"{name}\""));
    }
    // Case-sensitive like the control plane, which refuses "a".
    assert_eq!(RecordType::from("a"), RecordType::Other("a".into()));
    assert_eq!(
        "DS".parse::<RecordType>(),
        Ok(RecordType::Other("DS".into()))
    );
    assert_eq!(RecordType::from(String::from("MX")), RecordType::Mx);
    let other: RecordType = serde_json::from_str(r#""NAPTR""#).unwrap();
    assert_eq!(serde_json::to_string(&other).unwrap(), r#""NAPTR""#);
}

#[test]
fn request_bodies() {
    let record = NewRecord {
        name: "@".into(),
        record_type: RecordType::Https,
        ttl: 0,
        data: "1 . alpn=h2,h3".into(),
        weight: 0,
        health_check: None,
    };
    // No weight and no check: left out.
    assert_eq!(
        serde_json::to_string(&record).unwrap(),
        r#"{"name":"@","type":"HTTPS","ttl":0,"data":"1 . alpn=h2,h3"}"#
    );
    let member = NewRecord {
        record_type: RecordType::A,
        data: "192.0.2.1".into(),
        weight: 3,
        health_check: Some("c1".into()),
        ..record
    };
    assert_eq!(
        serde_json::to_string(&member).unwrap(),
        r#"{"name":"@","type":"A","ttl":0,"data":"192.0.2.1","weight":3,"healthCheck":"c1"}"#
    );
    let clear = RecordPatch {
        weight: Some(0),
        health_check: Some(String::new()),
        ..RecordPatch::default()
    };
    assert_eq!(
        serde_json::to_string(&clear).unwrap(),
        r#"{"weight":0,"healthCheck":""}"#
    );
    // A patch sends only what it changes.
    assert_eq!(
        serde_json::to_string(&RecordPatch::default()).unwrap(),
        "{}"
    );
    let patch = RecordPatch {
        record_type: Some(RecordType::Cname),
        ttl: Some(0),
        ..RecordPatch::default()
    };
    assert_eq!(
        serde_json::to_string(&patch).unwrap(),
        r#"{"type":"CNAME","ttl":0}"#
    );
    assert_eq!(
        serde_json::to_string(&NewZone {
            name: "example.com".into()
        })
        .unwrap(),
        r#"{"name":"example.com"}"#
    );
}

#[cfg(feature = "gateway")]
#[test]
fn login_body() {
    let login = Login {
        email: "me@example.com".into(),
        password: "secret".into(),
    };
    assert_eq!(
        serde_json::to_string(&login).unwrap(),
        r#"{"email":"me@example.com","password":"secret"}"#
    );
    assert!(!format!("{login:?}").contains("secret"));
}

#[test]
fn stats_decode_as_the_control_plane_writes_them() {
    let json = r#"{"from":1794900000,"to":1794903600,"step":60,
        "series":[{"t":1794900060,"queries":12,"answered":10,"nodata":1,"nxdomain":1,
                   "referral":0,"servfail":0,"other":0,"bytesOut":900,
                   "answerTime":{"count":12,"p50":180.5,"p90":400,"p99":900}}],
        "totals":{"queries":12,"answered":10,"nodata":1,"nxdomain":1,"referral":0,
                  "servfail":0,"other":0,"bytesOut":900,"tcp":1,"dnssecOk":3,
                  "truncated":0,"bytesIn":600,"qtypes":[{"name":"A","queries":9}]},
        "locations":[{"location":"fra","queries":12}],
        "zones":[{"zone":"example.com","queries":12}]}"#;
    let stats: Stats = serde_json::from_str(json).unwrap();
    assert_eq!(stats.series[0].counts.bytes_out, 900);
    assert_eq!(
        stats.series[0].counts.answer_time.as_ref().unwrap().p50,
        180.5
    );
    assert_eq!(stats.totals.dnssec_ok, 3);
    assert_eq!(stats.totals.counts.queries, 12);
    assert_eq!(stats.zones.unwrap()[0].zone, "example.com");
    // A zone without traffic: null series, no zones.
    let empty: Stats = serde_json::from_str(
        r#"{"from":0,"to":60,"step":60,"series":null,"totals":{"queries":0,"answered":0,
            "nodata":0,"nxdomain":0,"referral":0,"servfail":0,"other":0,"bytesOut":0,
            "tcp":0,"dnssecOk":0,"truncated":0,"bytesIn":0,"qtypes":null},"locations":null}"#,
    )
    .unwrap();
    assert!(empty.series.is_empty() && empty.locations.is_empty());
    assert!(empty.totals.qtypes.is_empty() && empty.zones.is_none());
}

#[cfg(feature = "gateway")]
#[test]
fn invites() {
    // As the control plane writes them: createdBy only while preloaded,
    // usedAt null while open.
    let created: CreatedInvite = round_trip(
        r#"{"invite":{"id":"d4k0","email":"b@example.com","createdBy":{"id":"u1",
            "email":"a@example.com","name":"A","instanceAdmin":true,
            "emailVerifiedAt":"2026-11-19T10:00:00Z","createdAt":"2026-11-19T10:00:00Z",
            "updatedAt":null},"createdAt":"2026-11-19T10:00:00.123456789Z",
            "expiresAt":"2026-11-26T10:00:00.123456789Z","usedAt":null},
            "link":"http://localhost:3000/register?invite=Ab-_9z"}"#,
    );
    assert_eq!(created.token(), Some("Ab-_9z"));
    assert_eq!(created.invite.created_by.as_ref().unwrap().id, "u1");
    assert!(created.mail_error.is_none() && created.invite.used_at.is_none());
    let used: Invite = round_trip(
        r#"{"id":"d4k1","email":"","createdAt":"2026-11-19T10:00:00Z",
            "expiresAt":"2026-11-26T10:00:00Z","usedAt":"2026-11-19T11:00:00Z"}"#,
    );
    assert_eq!(used.used_at, Some(datetime!(2026-11-19 11:00 UTC)));
    let failed: CreatedInvite = round_trip(
        r#"{"invite":{"id":"d4k2","email":"c@example.com","createdAt":"2026-11-19T10:00:00Z",
            "expiresAt":"2026-11-26T10:00:00Z","usedAt":null},
            "link":"https://dash.example/register?x=1&invite=tok","mailError":"no mail"}"#,
    );
    assert_eq!(failed.token(), Some("tok"));
    for link in [
        "https://dash.example/register",
        "https://dash.example/register?invite=",
    ] {
        let mut no_token = failed.clone();
        no_token.link = link.into();
        assert_eq!(no_token.token(), None, "{link}");
    }
}

#[cfg(feature = "gateway")]
#[test]
fn secrets_stay_out_of_debug() {
    let setup = InstanceSetup {
        email: "a@example.com".into(),
        password: "hunter2-hunter2".into(),
        name: "A".into(),
    };
    let register = Register {
        password: "hunter2-hunter2".into(),
        invite: "invite-token".into(),
        ..Default::default()
    };
    let created: CreatedInvite = serde_json::from_str(
        r#"{"invite":{"id":"i","email":"","createdAt":"2026-11-19T10:00:00Z",
            "expiresAt":"2026-11-26T10:00:00Z","usedAt":null},
            "link":"https://x/register?invite=invite-token"}"#,
    )
    .unwrap();
    for text in [
        format!("{setup:?}"),
        format!("{register:?}"),
        format!("{created:?}"),
    ] {
        assert!(
            !text.contains("hunter2") && !text.contains("invite-token"),
            "{text}"
        );
    }
}

#[test]
fn tsig_keys() {
    let created: CreatedTsigKey = serde_json::from_str(
        r#"{"id":"7d0c","name":"stalwart","keyName":"k-7d0c.tsig.miggidns",
            "algorithm":"hmac-sha256","zones":["example.com"],"expiresAt":null,
            "lastUsed":null,"createdAt":"2026-11-19T10:00:00.123456Z",
            "secret":"c2VjcmV0LXNlY3JldA=="}"#,
    )
    .unwrap();
    assert_eq!(created.key.key_name, "k-7d0c.tsig.miggidns");
    assert_eq!(created.key.zones, ["example.com"]);
    assert_eq!(created.key.expires_at, None);
    assert!(!format!("{created:?}").contains("c2VjcmV0"));
    let key: TsigKey = round_trip(
        r#"{"id":"7d0c","name":"stalwart","keyName":"k-7d0c.tsig.miggidns",
            "algorithm":"hmac-sha512","zones":["a.example","b.example"],
            "expiresAt":"2027-01-01T00:00:00Z","lastUsed":"2026-11-19T11:00:00Z",
            "createdAt":"2026-11-19T10:00:00Z"}"#,
    );
    assert!(key.expires_at.is_some() && key.last_used.is_some());
    assert_eq!(
        serde_json::to_string(&NewTsigKey {
            name: "stalwart".into(),
            zones: vec!["example.com".into()],
            ..NewTsigKey::default()
        })
        .unwrap(),
        r#"{"name":"stalwart","algorithm":"","zones":["example.com"],"expiresAt":null}"#
    );
}

#[test]
fn pools() {
    let pools: Vec<Pool> = round_trip(
        r#"[{"id":"acc1","name":"main","logSeq":12,"shared":false,
             "health":{"nodes":2,"online":1,"inSync":1},"nameservers":[]},
            {"id":"d4c","name":"edge","logSeq":3,"shared":true,
             "health":{"nodes":0,"online":0,"inSync":0},
             "nameservers":["ns1.example.net","ns2.example.net"]}]"#,
    );
    assert_eq!(pools[0].health.in_sync, 1);
    assert!(pools[1].shared);
    assert_eq!(pools[1].nameservers, ["ns1.example.net", "ns2.example.net"]);
    // A control plane before pool name servers sends none.
    let old: Pool = serde_json::from_str(
        r#"{"id":"acc1","name":"main","logSeq":12,"shared":false,
            "health":{"nodes":2,"online":1,"inSync":1}}"#,
    )
    .unwrap();
    assert!(old.nameservers.is_empty());
    let instance: Vec<InstancePool> = round_trip(
        r#"[{"id":"d4c","name":"edge","logSeq":3,
             "health":{"nodes":1,"online":1,"inSync":1},"zones":4,
             "nameservers":["ns1.example.net"]}]"#,
    );
    assert_eq!(instance[0].zones, 4);
    assert_eq!(instance[0].nameservers, ["ns1.example.net"]);
    let created: CreatedPool = round_trip(
        r#"{"id":"d4c","name":"edge","logSeq":1,
            "createdAt":"2026-11-19T10:00:00.123456Z","updatedAt":null}"#,
    );
    assert_eq!(created.log_seq, 1);
    let zone_pools: Vec<ZonePool> = round_trip(
        r#"[{"poolId":"acc1","poolName":"main","shared":false,"state":"active",
             "nameservers":["ns1.example.net"]}]"#,
    );
    assert_eq!(zone_pools[0].state, "active");
    assert_eq!(zone_pools[0].nameservers, ["ns1.example.net"]);
    let old: Vec<ZonePool> = serde_json::from_str(
        r#"[{"poolId":"acc1","poolName":"main","shared":false,"state":"active"}]"#,
    )
    .unwrap();
    assert!(old[0].nameservers.is_empty());
    // Fields not given are left out: they stay as they are.
    assert_eq!(
        serde_json::to_string(&PoolPatch {
            name: Some("edge".into()),
            nameservers: None,
        })
        .unwrap(),
        r#"{"name":"edge"}"#
    );
    let patch: PoolPatch = round_trip(r#"{"nameservers":[]}"#);
    assert_eq!(patch.nameservers.as_deref(), Some(&[][..]));
    assert_eq!(patch.name, None);
    assert_eq!(
        serde_json::to_string(&PromotePool {
            pool_id: "acc1".into(),
            name: String::new(),
        })
        .unwrap(),
        r#"{"poolId":"acc1","name":""}"#
    );
    assert_eq!(
        serde_json::to_string(&NodePatch {
            location: "Frankfurt".into()
        })
        .unwrap(),
        r#"{"location":"Frankfurt"}"#
    );
}

#[cfg(feature = "gateway")]
#[test]
fn password_change_body() {
    let change = PasswordChange {
        current_password: "old-secret-123".into(),
        new_password: "new-secret-456".into(),
    };
    assert_eq!(
        serde_json::to_string(&change).unwrap(),
        r#"{"currentPassword":"old-secret-123","newPassword":"new-secret-456"}"#
    );
    assert!(!format!("{change:?}").contains("secret"));
}

#[test]
fn usage_days_are_snake_case() {
    let usage: UsageDays = round_trip(
        r#"{"days":[{"account_id":"9m0000000000000000g0","day":"2026-11-21",
                      "zones_max":3,"own_nodes_max":0,"health_checks_max":0,"final":true},
                     {"account_id":"9m0000000000000000g0","day":"2026-11-22",
                      "zones_max":2,"own_nodes_max":1,"health_checks_max":7,
                      "final":false}]}"#,
    );
    assert_eq!(usage.days.len(), 2);
    assert!(usage.days[0].is_final && !usage.days[1].is_final);
    assert_eq!(usage.days[1].own_nodes_max, 1);
    assert_eq!(usage.days[1].health_checks_max, 7);
    // A control plane from before health checks were counted: 0.
    let old: UsageDays = serde_json::from_str(
        r#"{"days":[{"account_id":"a","day":"2026-11-21","zones_max":3,
                     "own_nodes_max":0,"final":true}]}"#,
    )
    .unwrap();
    assert_eq!(old.days[0].health_checks_max, 0);
    let none: UsageDays = serde_json::from_str(r#"{"days":null}"#).unwrap();
    assert!(none.days.is_empty());
}

#[test]
fn audit_pages() {
    let page: AuditPage = round_trip(
        r#"{"entries":[
            {"seq":7,"time":"2026-11-28T12:00:00.123456Z","account":"a1","zone":"example.com",
             "source":"api","keyName":null,"actor":"user:42","tokenId":"0123456789abcdef",
             "action":"records.change",
             "changes":{"rrsets":[{"name":"www","type":"A",
                 "before":[{"ttl":300,"data":"192.0.2.1"}],
                 "after":[{"ttl":300,"data":"192.0.2.1"},{"ttl":300,"data":"192.0.2.2"}]}]}},
            {"seq":5,"time":"2026-11-28T11:00:00Z","account":"a1","zone":null,
             "source":"api","keyName":null,"actor":null,"tokenId":null,
             "action":"tsig_key.create","changes":{"keyName":"k-1.tsig.miggidns"}}
         ],"next":5}"#,
    );
    assert_eq!(page.next, Some(5));
    let rrsets = page.entries[0].rrsets();
    assert_eq!(rrsets.len(), 1);
    assert_eq!(rrsets[0].record_type, RecordType::A);
    assert_eq!(rrsets[0].after[1].data, "192.0.2.2");
    assert!(page.entries[1].rrsets().is_empty());
    assert_eq!(page.entries[1].zone, None);
    let empty: AuditPage = serde_json::from_str(r#"{"entries":null,"next":null}"#).unwrap();
    assert!(empty.entries.is_empty());
}

#[test]
fn imports() {
    let import = ZoneImport {
        zone: "www 300 IN A 192.0.2.1\n".into(),
        mode: ImportMode::Replace,
        dry_run: true,
    };
    assert_eq!(
        serde_json::to_string(&import).unwrap(),
        r#"{"zone":"www 300 IN A 192.0.2.1\n","mode":"replace","dryRun":true}"#
    );
    assert_eq!(ImportMode::default(), ImportMode::Merge);
    assert_eq!(ImportMode::Merge.as_str(), "merge");

    let result: ImportResult = round_trip(
        r#"{"added":[{"name":"www","type":"A","ttl":300,"data":"192.0.2.1"}],
            "changed":[{"before":{"name":"@","type":"MX","ttl":60,"data":"10 mail.example.com"},
                        "after":{"name":"@","type":"MX","ttl":300,"data":"10 mail.example.com"}}],
            "removed":[{"name":"old","type":"TXT","ttl":3600,"data":"\"bye\""}],
            "unchanged":4,
            "warnings":[{"line":1,"message":"SOA record skipped"}],
            "dryRun":false}"#,
    );
    assert_eq!(result.added[0].record_type, RecordType::A);
    assert_eq!(result.changed[0].after.ttl, 300);
    assert_eq!(result.removed[0].name, "old");
    assert_eq!(result.unchanged, 4);
    assert_eq!(result.warnings[0].line, 1);
    assert!(!result.dry_run);
    let empty: ImportResult = serde_json::from_str(
        r#"{"added":null,"changed":null,"removed":null,"unchanged":0,"warnings":null,"dryRun":true}"#,
    )
    .unwrap();
    assert!(empty.added.is_empty() && empty.warnings.is_empty() && empty.dry_run);
}

#[test]
fn health_checks() {
    let check: HealthCheck = round_trip(
        r#"{"id":"c1","name":"web","kind":"https","target":"https://example.com/health",
            "expectStatus":0,"expectBody":"ok","interval":60,"timeout":10,"threshold":3,
            "state":{"healthy":false,"changedAt":"2026-11-29T12:00:00Z","healthyNodes":1,
                     "unhealthyNodes":2},
                     "stopped":false,
            "views":[{"node":"n1","healthy":false,"checkedAt":"2026-11-29T12:00:00Z",
                      "error":"status 500","latencyMs":12,"reportedAt":"2026-11-29T12:00:05Z"}],
            "createdAt":"2026-11-29T11:00:00Z","updatedAt":null}"#,
    );
    assert_eq!(check.kind, HealthCheckKind::Https);
    assert_eq!(check.state.healthy, Some(false));
    assert_eq!(check.views[0].latency_ms, 12);
    let undecided: HealthCheck = serde_json::from_str(
        r#"{"id":"c1","name":"db","kind":"tcp","target":"192.0.2.1:5432","expectStatus":0,
            "expectBody":"","interval":30,"timeout":5,"threshold":1,
            "state":{"healthy":null,"changedAt":null,"healthyNodes":0,"unhealthyNodes":0},
            "views":null,"createdAt":"2026-11-29T11:00:00Z","updatedAt":null}"#,
    )
    .unwrap();
    assert!(undecided.state.healthy.is_none() && undecided.views.is_empty() && !undecided.stopped);
    let stopped: HealthCheck = round_trip(
        r#"{"id":"c2","name":"old","kind":"tcp","target":"192.0.2.1:25","expectStatus":0,
            "expectBody":"","interval":30,"timeout":5,"threshold":1,
            "state":{"healthy":null,"changedAt":null,"healthyNodes":0,"unhealthyNodes":0},
            "stopped":true,"views":[],"createdAt":"2026-11-29T11:00:00Z","updatedAt":null}"#,
    );
    assert!(stopped.stopped && stopped.state.healthy.is_none());
    let new = NewHealthCheck {
        name: "db".into(),
        kind: HealthCheckKind::Tcp,
        target: "192.0.2.1:5432".into(),
        expect_status: 0,
        expect_body: String::new(),
        interval: 0,
        timeout: 0,
        threshold: 0,
    };
    assert_eq!(
        serde_json::to_string(&new).unwrap(),
        r#"{"name":"db","kind":"tcp","target":"192.0.2.1:5432","expectStatus":0,"expectBody":"","interval":0,"timeout":0,"threshold":0}"#
    );
    let patch = HealthCheckPatch {
        expect_status: Some(204),
        ..HealthCheckPatch::default()
    };
    assert_eq!(
        serde_json::to_string(&patch).unwrap(),
        r#"{"expectStatus":204}"#
    );
    // Weights and checks in records and audit entries; left out when unset.
    let record: Record = round_trip(
        r#"{"id":"r1","name":"www","type":"A","ttl":300,"data":"192.0.2.1",
            "createdAt":"2026-11-29T11:00:00Z","updatedAt":null,"weight":2,"healthCheck":"c1"}"#,
    );
    assert_eq!(
        (record.weight, record.health_check.as_deref()),
        (2, Some("c1"))
    );
    let rr: RrData = round_trip(r#"{"ttl":300,"data":"192.0.2.1","weight":2,"healthCheck":"c1"}"#);
    assert_eq!(rr.weight, 2);
    let plain: RrData = round_trip(r#"{"ttl":300,"data":"192.0.2.1"}"#);
    assert_eq!((plain.weight, plain.health_check), (0, None));
}

#[test]
fn secondary_zones() {
    // A primary zone's JSON has no kind; a secondary zone's has.
    let primary: Zone = round_trip(include_str!("../../fixtures/zone.json"));
    assert_eq!(primary.kind, ZoneKind::Primary);
    let zone: Zone = round_trip(
        r#"{"id":"z","name":"sec.example","serial":7,"dnssecAlgorithm":0,
            "createdAt":"2026-11-28T12:00:00Z","updatedAt":null,"kind":"secondary"}"#,
    );
    assert_eq!(zone.kind, ZoneKind::Secondary);
    assert_eq!(ZoneKind::Secondary.as_str(), "secondary");
    // Its name servers, when it has any; none is left out.
    assert!(primary.nameservers.is_empty());
    let named: Zone = round_trip(
        r#"{"id":"z","name":"sec.example","serial":7,"dnssecAlgorithm":0,
            "createdAt":"2026-11-28T12:00:00Z","updatedAt":null,"kind":"secondary",
            "nameservers":["ns1.example.net","ns2.example.net"]}"#,
    );
    assert_eq!(named.nameservers, ["ns1.example.net", "ns2.example.net"]);

    let new: NewSecondaryZone = round_trip(
        r#"{"name":"sec.example","kind":"secondary","primaries":["192.0.2.1"],
            "primaryKey":"k1"}"#,
    );
    assert_eq!(new.primary_key.as_deref(), Some("k1"));
    let s: ZoneSecondary = round_trip(
        r#"{"primaries":["192.0.2.1","[2001:db8::1]:5353"],"primaryKey":null,
            "primarySerial":42,"refresh":3600,"retry":60,"expire":1209600,
            "lastCheck":"2026-11-28T12:00:00Z","lastSuccess":null,
            "nextCheck":"2026-11-28T13:00:00Z","expiresAt":null,"expired":true,
            "lastError":"192.0.2.1:53: no answer"}"#,
    );
    assert_eq!(s.primary_serial, Some(42));
    assert!(s.expired && s.last_success.is_none());
    let t: ZoneTransfers = round_trip(
        r#"{"allow":["192.0.2.0/24"],"key":"k1","keyName":"k-1.tsig.miggidns",
            "notify":["192.0.2.2:5353"],"notifiedSerial":null}"#,
    );
    assert_eq!(t.allow, ["192.0.2.0/24"]);
    let put: TransferSettings =
        serde_json::from_str(r#"{"allow":["192.0.2.1"],"key":"k1"}"#).unwrap();
    assert!(put.notify.is_empty());
}
