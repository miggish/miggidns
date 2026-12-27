//! DNSSEC turned on through the API reaches the node: it fetches the zone's
//! keys, signs DNSKEY and CDS with the KSK and everything else with the ZSK,
//! and the KSK matches the DS the API shows for the registrar. Checked here
//! with hickory's verifier and, independently, with BIND's delv. The end of
//! a ZSK rollover needs time to pass and is not here.

use std::{
    net::SocketAddr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use hickory_proto::{
    dnssec::{
        DigestType, Verifier,
        rdata::{DNSKEY, DNSSECRData},
    },
    op::{Message, ResponseCode},
    rr::{DNSClass, Name, RData, Record, RecordType},
};
use miggidns_api::types::{NewRecord, NewSetupKey, NewZone, RecordType as ApiType};
use miggidns_e2e::{ControlPlane, Instance, Node, TestDb, api_error, dns};

const ZONE: &str = "example.com";
const FLAGS_KSK: u16 = 257;
const FLAGS_ZSK: u16 = 256;

/// Asks the node with the DO bit.
async fn ask(node: &Node, name: &str, qtype: RecordType) -> Message {
    dns::query(node.dns_addr(), name, qtype, true)
        .await
        .unwrap_or_else(|e| panic!("{name} {qtype}: {e}"))
}

/// The DNSKEYs among `records`.
fn dnskeys(records: &[Record]) -> Vec<DNSKEY> {
    records
        .iter()
        .filter_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::DNSKEY(k)) => Some(k.clone()),
            _ => None,
        })
        .collect()
}

/// Checks that the `typ` RRset in `records` is covered by an RRSIG of one of
/// `keys` that verifies and is valid now; returns that key.
#[track_caller]
fn verify_rrset(records: &[Record], typ: RecordType, keys: &[DNSKEY]) -> DNSKEY {
    let set: Vec<&Record> = records.iter().filter(|r| r.record_type() == typ).collect();
    let sigs: Vec<_> = records
        .iter()
        .filter_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::RRSIG(sig)) if sig.input().type_covered == typ => Some(sig),
            _ => None,
        })
        .collect();
    assert!(
        !set.is_empty() && !sigs.is_empty(),
        "{typ}: {} records, {} RRSIGs in {records:?}",
        set.len(),
        sigs.len()
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    for sig in sigs {
        let input = sig.input();
        for key in keys {
            if key.calculate_key_tag().unwrap() != input.key_tag {
                continue;
            }
            key.verify_rrsig(&set[0].name, DNSClass::IN, sig, set.iter().copied())
                .unwrap_or_else(|e| {
                    panic!("{typ}: RRSIG by key {} does not verify: {e}", input.key_tag)
                });
            assert!(
                input.sig_inception.get() <= now && now <= input.sig_expiration.get(),
                "{typ}: RRSIG not valid now"
            );
            return key.clone();
        }
    }
    panic!("{typ}: no RRSIG by any of the zone's keys");
}

/// Waits until the node serves `want` DNSKEYs, signed; returns them.
async fn wait_dnskeys(node: &Node, want: usize) -> Vec<DNSKEY> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let r = ask(node, "example.com.", RecordType::DNSKEY).await;
        let keys = dnskeys(&r.answers);
        if keys.len() == want {
            verify_rrset(&r.answers, RecordType::DNSKEY, &keys);
            return keys;
        }
        assert!(
            Instant::now() < deadline,
            "{} DNSKEYs, want {want}",
            keys.len()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The DS of `ksk` as the API shows it: `<tag> <algorithm> 2 <hex digest>`.
fn ds_text(ksk: &DNSKEY, algorithm: u8) -> String {
    let digest = ksk
        .to_digest(
            &Name::from_ascii("example.com.").unwrap(),
            DigestType::SHA256,
        )
        .unwrap();
    let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("{} {algorithm} 2 {hex}", ksk.calculate_key_tag().unwrap())
}

/// Runs delv against the node with `ds` (API form) as the only trust
/// anchor and wants `want` in its verdict.
fn delv_validates(server: SocketAddr, ds: &str, name: &str, qtype: &str, want: &str) {
    let dir = tempfile::tempdir().unwrap();
    let anchors = dir.path().join("anchors.conf");
    let fields: Vec<&str> = ds.split(' ').collect();
    std::fs::write(
        &anchors,
        format!(
            "trust-anchors {{\n\texample.com. static-ds {} {} {} \"{}\";\n}};\n",
            fields[0], fields[1], fields[2], fields[3]
        ),
    )
    .unwrap();
    let out = std::process::Command::new("delv")
        .arg(format!("@{}", server.ip()))
        .args(["-p", &server.port().to_string(), "-a"])
        .arg(&anchors)
        .args(["+root=example.com.", "+nortrace", name, qtype])
        .output()
        .expect("delv (BIND's bind-tools) must be installed");
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && text.contains(&format!("; {want}")),
        "delv {name} {qtype}:\n{text}"
    );
}

/// Rows in the node's own zone_keys table.
fn stored_key_sets(node: &Node) -> i64 {
    let db = rusqlite::Connection::open_with_flags(
        node.db_path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.query_row("SELECT COUNT(*) FROM zone_keys", [], |r| r.get(0))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn dnssec() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    client
        .create_zone(account, &NewZone { name: ZONE.into() })
        .await
        .unwrap();
    for (name, record_type, data) in [
        ("www", ApiType::A, "192.0.2.1"),
        ("dangling", ApiType::Cname, "nope.example.com."),
    ] {
        client
            .create_record(
                account,
                ZONE,
                &NewRecord {
                    name: name.into(),
                    record_type,
                    ttl: 60,
                    data: data.into(),
                    weight: 0,
                    health_check: None,
                },
            )
            .await
            .unwrap();
    }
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
    node.register(&token, "rs1");
    node.start();
    node.eventually("www.example.com.", "192.0.2.1", Duration::from_secs(10))
        .await;

    // Unsigned: an answer without signatures, also with DO.
    let r = ask(&node, "www.example.com.", RecordType::A).await;
    assert_eq!(r.answers.len(), 1, "{r:?}");
    let state = client.zone_dnssec(account, ZONE).await.unwrap();
    assert!(!state.enabled && state.status == "unsigned", "{state:?}");

    // On: a KSK and a ZSK; the KSK signs the DNSKEY RRset.
    let state = client.enable_dnssec(account, ZONE, 0).await.unwrap();
    assert!(state.enabled && state.algorithm == 13, "{state:?}");
    assert_eq!(state.keys.len(), 2, "{state:?}");
    let keys = wait_dnskeys(&node, 2).await;
    let r = ask(&node, "example.com.", RecordType::DNSKEY).await;
    let ksk = verify_rrset(&r.answers, RecordType::DNSKEY, &keys);
    assert_eq!(ksk.flags(), FLAGS_KSK, "DNSKEY RRset signed by the KSK");

    // The DS for the registrar is the KSK's.
    let ds = ds_text(&ksk, 13);
    assert_eq!(
        client.zone_dnssec(account, ZONE).await.unwrap().ds,
        std::slice::from_ref(&ds)
    );

    // CDS (RFC 7344): the same DS, signed by the KSK.
    let r = ask(&node, "example.com.", RecordType::CDS).await;
    assert_eq!(
        verify_rrset(&r.answers, RecordType::CDS, &keys).flags(),
        FLAGS_KSK
    );
    let cds = r
        .answers
        .iter()
        .find_map(|rr| match &rr.data {
            RData::DNSSEC(DNSSECRData::CDS(c)) => Some(c.clone()),
            _ => None,
        })
        .expect("a CDS");
    assert_eq!(cds.key_tag(), ksk.calculate_key_tag().unwrap());
    let hex: String = cds.digest().iter().map(|b| format!("{b:02x}")).collect();
    assert!(ds.ends_with(&hex), "CDS digest {hex}, DS {ds}");

    // Everything else: the ZSK.
    let r = ask(&node, "www.example.com.", RecordType::A).await;
    assert_eq!(
        verify_rrset(&r.answers, RecordType::A, &keys).flags(),
        FLAGS_ZSK
    );
    // Black lies: a missing name is NODATA with an NSEC, not NXDOMAIN.
    let r = ask(&node, "nope.example.com.", RecordType::A).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert!(r.answers.is_empty(), "{r:?}");
    verify_rrset(&r.authorities, RecordType::NSEC, &keys);
    verify_rrset(&r.authorities, RecordType::SOA, &keys);
    // A CNAME to a missing name: the denial is of its target.
    let r = ask(&node, "dangling.example.com.", RecordType::A).await;
    verify_rrset(&r.answers, RecordType::CNAME, &keys);
    verify_rrset(&r.authorities, RecordType::NSEC, &keys);
    verify_rrset(&r.authorities, RecordType::SOA, &keys);
    assert!(
        r.authorities
            .iter()
            .any(|rr| rr.record_type() == RecordType::NSEC
                && rr.name.to_string() == "nope.example.com."),
        "{r:?}"
    );
    // NODATA at the apex: the bitmap lists the apex's RRsets.
    let r = ask(&node, "example.com.", RecordType::TXT).await;
    verify_rrset(&r.authorities, RecordType::NSEC, &keys);
    let nsec = r
        .authorities
        .iter()
        .find_map(|rr| match &rr.data {
            RData::DNSSEC(DNSSECRData::NSEC(n)) => Some(n.clone()),
            _ => None,
        })
        .expect("an NSEC");
    let types: Vec<RecordType> = nsec.type_bit_maps().collect();
    for want in [RecordType::DNSKEY, RecordType::CDS, RecordType::CDNSKEY] {
        assert!(
            types.contains(&want),
            "apex NSEC bitmap {types:?} lacks {want}"
        );
    }

    // A real validator agrees, with the DS as its trust anchor.
    delv_validates(
        node.dns_addr(),
        &ds,
        "www.example.com.",
        "A",
        "fully validated",
    );
    delv_validates(
        node.dns_addr(),
        &ds,
        "nope.example.com.",
        "A",
        "negative response, fully validated",
    );

    // The key set is stored: a restart resumes and signs without fetching.
    assert_eq!(stored_key_sets(&node), 1);
    assert_eq!(node.log().matches("Fetched zone keys").count(), 1);
    node.stop().await;
    node.start();
    // The first start took a snapshot; this one resumes.
    node.wait_log("Resumed", 1, Duration::from_secs(10)).await;
    let r = ask(&node, "www.example.com.", RecordType::A).await;
    verify_rrset(&r.answers, RecordType::A, &keys);
    assert_eq!(
        node.log().matches("Fetched zone keys").count(),
        1,
        "key fetches after the restart"
    );

    // ZSK rollover: the new key is published first, the old one still signs.
    let state = client.rollover_zsk(account, ZONE).await.unwrap();
    assert_eq!(state.keys.len(), 3, "{state:?}");
    assert!(
        state.next_zsk_rollover.is_none(),
        "no next rollover while one runs"
    );
    let keys = wait_dnskeys(&node, 3).await;
    let r = ask(&node, "www.example.com.", RecordType::A).await;
    let signer = verify_rrset(&r.answers, RecordType::A, &keys);
    assert_eq!(signer.flags(), FLAGS_ZSK);
    let published: Vec<_> = state
        .keys
        .iter()
        .filter(|k| k.state == "published")
        .collect();
    assert_eq!(published.len(), 1, "{state:?}");
    assert_ne!(
        published[0].tag,
        signer.calculate_key_tag().unwrap(),
        "the new ZSK does not sign yet"
    );
    delv_validates(
        node.dns_addr(),
        &ds,
        "www.example.com.",
        "A",
        "fully validated",
    );

    // Off, not forced: no DS lookups are possible here, so it waits for good;
    // the zone stays signed and asks the parent to drop the DS with a CDS
    // delete record (RFC 8078).
    let removing = client.disable_dnssec(account, ZONE, false).await.unwrap();
    let removing = removing.expect("202: waits for the DS to leave the parent");
    assert!(
        removing.removal.is_some() && removing.status == "removing",
        "{removing:?}"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let r = loop {
        let r = ask(&node, "example.com.", RecordType::CDS).await;
        let delete = r.answers.iter().any(|rr| {
            matches!(&rr.data, RData::DNSSEC(DNSSECRData::CDS(c))
                if c.key_tag() == 0 && c.algorithm().is_none() && u8::from(c.digest_type()) == 0)
        });
        if delete {
            break r;
        }
        assert!(Instant::now() < deadline, "no CDS delete record: {r:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(
        verify_rrset(&r.answers, RecordType::CDS, &keys).flags(),
        FLAGS_KSK
    );
    delv_validates(
        node.dns_addr(),
        &ds,
        "www.example.com.",
        "A",
        "fully validated",
    );

    // Off, forced: unsigned again, the stored keys gone.
    assert!(
        client
            .disable_dnssec(account, ZONE, true)
            .await
            .unwrap()
            .is_none()
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let r = ask(&node, "example.com.", RecordType::DNSKEY).await;
        if r.metadata.response_code == ResponseCode::NoError && r.answers.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "DNSKEY still answered after turning off: {r:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let r = ask(&node, "www.example.com.", RecordType::A).await;
    assert_eq!(r.answers.len(), 1, "unsigned A: {r:?}");
    assert_eq!(stored_key_sets(&node), 0);
    assert!(!client.zone_dnssec(account, ZONE).await.unwrap().enabled);
}

/// The API around DNSSEC without a node: algorithms, conflicts, a DS check
/// that cannot reach a resolver, and zones of other accounts.
#[tokio::test(flavor = "multi_thread")]
async fn dnssec_api() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    client
        .create_zone(account, &NewZone { name: ZONE.into() })
        .await
        .unwrap();
    let err = |status: u16, message: &str| (status, message.to_owned());

    // Unsigned: nothing to check, roll or turn off.
    assert_eq!(
        api_error(client.check_dnssec(account, ZONE).await),
        err(409, "Zone example.com is not signed")
    );
    assert_eq!(
        api_error(client.rollover_zsk(account, ZONE).await),
        err(409, "Zone example.com is not signed")
    );
    assert_eq!(
        api_error(client.disable_dnssec(account, ZONE, true).await),
        err(409, "Zone example.com is not signed")
    );
    assert_eq!(
        api_error(client.enable_dnssec(account, ZONE, 8).await),
        err(
            400,
            "algorithm 8 is not supported (13 ECDSAP256SHA256 and 15 ED25519 are)"
        )
    );
    assert_eq!(
        api_error(client.zone_dnssec(account, "nope.example").await),
        err(404, "Zone not found")
    );

    // Ed25519, in any spelling of the zone's name.
    let state = client
        .enable_dnssec(account, "Example.COM.", 15)
        .await
        .unwrap();
    assert!(state.enabled && state.algorithm == 15, "{state:?}");
    assert_eq!(state.status, "pending-ds");
    let roles: Vec<(&str, &str, u16)> = state
        .keys
        .iter()
        .map(|k| (k.role.as_str(), k.state.as_str(), k.flags))
        .collect();
    assert_eq!(
        roles,
        [("ksk", "active", FLAGS_KSK), ("zsk", "active", FLAGS_ZSK)]
    );
    for k in &state.keys {
        assert_eq!(k.algorithm, 15);
        assert!(
            k.dnskey.starts_with(&format!("{} 3 15 ", k.flags)),
            "{}",
            k.dnskey
        );
    }
    let ksk = &state.keys[0];
    assert_eq!(state.ds.len(), 1);
    assert!(
        state.ds[0].starts_with(&format!("{} 15 2 ", ksk.tag)) && state.ds[0].len() > 64,
        "{:?}",
        state.ds
    );
    let parent = state.parent.as_ref().expect("parent while signed");
    assert!(
        parent.state.is_empty() && parent.checked_at.is_none(),
        "{parent:?}"
    );
    let next = state.next_zsk_rollover.expect("next ZSK rollover");
    let in_90_days = state.keys[1].state_since + time::Duration::days(90);
    assert_eq!(next, in_90_days);
    assert_eq!(
        api_error(client.enable_dnssec(account, ZONE, 0).await),
        err(409, "Zone example.com is signed already")
    );

    // The resolver of the tests answers nobody: the lookup fails, the state
    // stays unknown.
    let state = client.check_dnssec(account, ZONE).await.unwrap();
    let parent = state.parent.as_ref().unwrap();
    assert!(
        parent.state.is_empty() && parent.checked_at.is_some() && !parent.error.is_empty(),
        "{parent:?}"
    );
    assert_eq!(state.status, "pending-ds");

    // One rollover at a time.
    let state = client.rollover_zsk(account, ZONE).await.unwrap();
    assert_eq!(state.keys.len(), 3);
    assert_eq!(
        api_error(client.rollover_zsk(account, ZONE).await),
        err(409, "A ZSK rollover of zone example.com is under way")
    );

    // Turning off waits for the DS; turning on again calls that off and
    // keeps the keys.
    let removing = client
        .disable_dnssec(account, ZONE, false)
        .await
        .unwrap()
        .expect("202");
    assert_eq!(removing.status, "removing");
    let removal = removing.removal.as_ref().unwrap();
    assert!(removal.ds_gone_since.is_none(), "{removal:?}");
    assert_eq!(
        api_error(client.rollover_zsk(account, ZONE).await),
        err(409, "Zone example.com is not signed")
    );
    let again = client
        .disable_dnssec(account, ZONE, false)
        .await
        .unwrap()
        .expect("still 202");
    assert_eq!(again.removal, removing.removal, "under way already");
    let state = client.enable_dnssec(account, ZONE, 0).await.unwrap();
    assert!(
        state.removal.is_none() && state.algorithm == 15,
        "{state:?}"
    );
    let ids = |s: &miggidns_api::types::ZoneDnssec| -> Vec<String> {
        s.keys.iter().map(|k| k.id.clone()).collect()
    };
    assert_eq!(ids(&state), ids(&removing));

    // Forced off: no keys, no DS; a new start makes new keys.
    assert!(
        client
            .disable_dnssec(account, ZONE, true)
            .await
            .unwrap()
            .is_none()
    );
    let off = client.zone_dnssec(account, ZONE).await.unwrap();
    assert!(
        !off.enabled
            && off.status == "unsigned"
            && off.keys.is_empty()
            && off.ds.is_empty()
            && off.parent.is_none(),
        "{off:?}"
    );
    let state = client.enable_dnssec(account, ZONE, 13).await.unwrap();
    assert!(state.keys.iter().all(|k| !ids(&removing).contains(&k.id)));
    assert_eq!(
        client
            .get_zone(account, ZONE)
            .await
            .unwrap()
            .dnssec_algorithm,
        13
    );

    // Another account sees none of it.
    let (bea, other) = instance.other_account(&cp, "bea", "other").await;
    assert_eq!(
        api_error(bea.client.zone_dnssec(&other.id, ZONE).await),
        err(404, "Zone not found")
    );
}

/// A zone being unsigned keeps its keys: asking for another algorithm is a
/// 409, not a silent 201 with the old one.
#[tokio::test(flavor = "multi_thread")]
async fn enable_while_removing_checks_the_algorithm() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    client
        .create_zone(account, &NewZone { name: ZONE.into() })
        .await
        .unwrap();
    client.enable_dnssec(account, ZONE, 15).await.unwrap();
    client
        .disable_dnssec(account, ZONE, false)
        .await
        .unwrap()
        .expect("202");
    let (status, message) = api_error(client.enable_dnssec(account, ZONE, 13).await);
    assert_eq!(status, 409, "{message}");
    assert!(message.contains("algorithm 15"), "{message}");
    assert_eq!(
        client.zone_dnssec(account, ZONE).await.unwrap().status,
        "removing"
    );
    // The same algorithm, or none, calls the removal off.
    let state = client.enable_dnssec(account, ZONE, 15).await.unwrap();
    assert!(
        state.removal.is_none() && state.algorithm == 15,
        "{state:?}"
    );
}
