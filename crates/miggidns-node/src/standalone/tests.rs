use super::*;
use crate::{
    dnssec::KeyStore,
    engine::{self, SoaConfig},
    zone::Index,
};
use time::macros::date;

struct TempDir(std::path::PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp() -> TempDir {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "miggidns-standalone-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    TempDir(d)
}

/// A store on a new database in dir, making serials on 2026-12-14.
fn store(dir: &TempDir) -> Store {
    let mut s = Store::new(db::connect(&dir.0.join("dns.db"), true).unwrap()).unwrap();
    s.today = Some(date!(2026 - 12 - 14));
    s
}

fn words(s: &[&str]) -> Vec<String> {
    s.iter().map(|w| w.to_string()).collect()
}

fn records(s: &Store, zone: &str) -> String {
    list_records(s.conn(), zone, true).unwrap()
}

fn serial(s: &Store, zone: &str) -> u32 {
    s.zone(zone).unwrap().serial
}

#[test]
fn serials() {
    let today = date!(2026 - 11 - 20);
    assert_eq!(serial_after(0, today), 2026112000);
    assert_eq!(serial_after(2026111999, today), 2026112000);
    assert_eq!(serial_after(2026112000, today), 2026112001);
    assert_eq!(serial_after(2026112105, today), 2026112106);
}

#[test]
fn spec_one_line_or_words() {
    let line = |w: &[&str]| Spec::parse(&words(w)).unwrap().line;
    assert_eq!(line(&["www 300 IN A 192.0.2.1"]), "www 300 IN A 192.0.2.1");
    assert_eq!(line(&["www", "A", "192.0.2.1"]), "www A 192.0.2.1");
    assert_eq!(
        line(&["www", "IN", "300", "MX", "10", "mail"]),
        "www IN 300 MX 10 mail"
    );
    // TXT words are one string, quotes and backslashes kept as typed.
    assert_eq!(
        line(&["@", "TXT", "v=spf1", "-all"]),
        "@ TXT \"v=spf1 -all\""
    );
    assert_eq!(
        line(&["@", "txt", "say \"hi\" \\o/"]),
        "@ txt \"say \\\"hi\\\" \\\\o/\""
    );
    // Quoted words are zone-file strings already.
    assert_eq!(line(&["@", "TXT", "\"a\"", "\"b\""]), "@ TXT \"a\" \"b\"");
    // Data in one word, as the shell leaves a quoted one.
    assert_eq!(line(&["@", "MX", "10 mail"]), "@ MX 10 mail");

    let s = Spec::parse(&words(&["www", "A"])).unwrap();
    assert_eq!(
        s,
        Spec {
            line: "www A".into(),
            owner: "www".into(),
            rtype: "A".into(),
            has_data: false,
            has_ttl: false,
            note: None,
            target: None,
        }
    );
    assert!(!Spec::parse(&words(&[" www 300 AAAA "])).unwrap().has_data);
    // One line keeps zone-file rules, with a warning for unquoted TXT
    // words.
    let s = Spec::parse(&words(&["@ TXT v=spf1 -all"])).unwrap();
    assert_eq!(s.line, "@ TXT v=spf1 -all");
    assert!(s.note.unwrap().contains("2 strings, joined without spaces"));
    assert!(
        Spec::parse(&words(&["@ TXT \"v=spf1 -all\""]))
            .unwrap()
            .note
            .is_none()
    );
    assert!(
        Spec::parse(&words(&["@", "TXT", "v=spf1", "-all"]))
            .unwrap()
            .note
            .is_none()
    );
    for bad in [&[][..], &["www"], &["www 300"], &["www", "300", "IN"]] {
        let e = Spec::parse(&words(bad)).unwrap_err();
        assert!(e.contains("want <name>"), "{bad:?}: {e}");
    }
}

#[test]
fn relative_targets_get_a_note() {
    let d = temp();
    let mut s = store(&d);
    s.add_zone("example.com", &[]).unwrap();
    let add = |s: &mut Store, w: &[&str]| s.add_record("example.com", &words(w), Some(300));
    // Dots but no trailing dot: relative to the zone, with a note.
    let out = add(&mut s, &["@", "MX", "20", "mx.example.net"]).unwrap();
    assert!(out.text.contains("mx.example.net.example.com."), "{out:?}");
    assert_eq!(out.warnings.len(), 1, "{out:?}");
    assert!(
        out.warnings[0].contains("write \"mx.example.net.\""),
        "{out:?}"
    );
    let out = s
        .remove_record("example.com", &words(&["@ MX 20 mx.example.net"]))
        .unwrap();
    assert_eq!(out.warnings.len(), 1, "{out:?}");
    // No note for an absolute name, a bare label or a name in the zone
    // (the parser notes that one).
    for w in [
        &["@", "MX", "20", "mx.example.net."][..],
        &["www", "CNAME", "web"],
        &["_sip._tcp", "SRV", "10", "5", "5060", "sip.example.com"],
    ] {
        let out = add(&mut s, w).unwrap();
        assert!(
            !out.warnings.iter().any(|w| w.contains("no trailing dot")),
            "{out:?}"
        );
    }
}

#[test]
fn records_in_either_syntax() {
    let d = temp();
    let mut s = store(&d);
    let out = s
        .add_zone(
            "Example.COM.",
            &words(&["ns1.example.net", "ns2.example.net."]),
        )
        .unwrap();
    assert_eq!(
        out.text,
        "+ example.com.\t86400\tIN\tNS\tns1.example.net.\n\
             + example.com.\t86400\tIN\tNS\tns2.example.net.\n\
             example.com.: added, serial 2026121400\n"
    );
    let add =
        |s: &mut Store, w: &[&str], ttl: u32| s.add_record("example.com", &words(w), Some(ttl));
    add(&mut s, &["www 300 IN A 192.0.2.1"], DEFAULT_TTL).unwrap();
    add(&mut s, &["www", "A", "192.0.2.2"], 300).unwrap();
    // Absolute names, and one that spells out the zone (with a note).
    add(&mut s, &["mail.example.com.", "A", "192.0.2.25"], 300).unwrap();
    let out = add(&mut s, &["@", "MX", "10", "mail.example.com"], 300).unwrap();
    assert_eq!(out.warnings.len(), 1, "{out:?}");
    assert!(out.warnings[0].contains("already ends in"), "{out:?}");
    add(&mut s, &["@", "TXT", "v=spf1", "mx", "-all"], DEFAULT_TTL).unwrap();
    add(&mut s, &["_sip._tcp 60 SRV 10 5 5060 sip"], DEFAULT_TTL).unwrap();
    add(&mut s, &["@", "CAA", "0", "issue", "letsencrypt.org"], 300).unwrap();
    assert_eq!(
        records(&s, "example.com"),
        "example.com.\t86400\tIN\tNS\tns1.example.net.\n\
             example.com.\t86400\tIN\tNS\tns2.example.net.\n\
             example.com.\t300\tIN\tMX\t10 mail.example.com.\n\
             example.com.\t3600\tIN\tTXT\t\"v=spf1 mx -all\"\n\
             example.com.\t300\tIN\tCAA\t0 issue \"letsencrypt.org\"\n\
             _sip._tcp.example.com.\t60\tIN\tSRV\t10 5 5060 sip.example.com.\n\
             mail.example.com.\t300\tIN\tA\t192.0.2.25\n\
             www.example.com.\t300\tIN\tA\t192.0.2.1\n\
             www.example.com.\t300\tIN\tA\t192.0.2.2\n"
    );
    // Every change a new serial.
    assert_eq!(serial(&s, "example.com"), 2026121407);

    // The checks of the control plane.
    let e = add(&mut s, &["www", "A", "192.0.2.1"], 300).unwrap_err();
    assert!(e.contains("already has this A record"), "{e}");
    let e = add(&mut s, &["www", "CNAME", "elsewhere.example.net."], 300).unwrap_err();
    assert!(e.contains("CNAME must be the only record"), "{e}");
    let e = add(&mut s, &["@", "CNAME", "elsewhere.example.net."], 300).unwrap_err();
    assert!(e.contains("cannot be at the zone apex"), "{e}");
    let e = add(&mut s, &["x", "A", "192.0.2.300"], 300).unwrap_err();
    assert!(e.contains("A data"), "{e}");
    let e = add(&mut s, &["x.example.org.", "A", "192.0.2.3"], 300).unwrap_err();
    assert!(e.contains("outside the zone"), "{e}");
    let e = add(&mut s, &["@ SOA a. b. 1 2 3 4 5"], 300).unwrap_err();
    assert!(e.contains("SOA"), "{e}");
    let e = add(&mut s, &["@", "DNSKEY", "257 3 13 AAAA"], 300).unwrap_err();
    assert!(e.contains("DNSKEY record skipped"), "{e}");
    let e = add(&mut s, &["www", "A"], 300).unwrap_err();
    assert!(e.contains("no record data"), "{e}");
    let e = s
        .add_record("example.org", &words(&["www", "A", "192.0.2.1"]), Some(300))
        .unwrap_err();
    assert!(e.contains("no zone example.org"), "{e}");
    assert_eq!(serial(&s, "example.com"), 2026121407);

    // One record by its data, in any spelling; the TTL does not matter.
    let rm = |s: &mut Store, w: &[&str]| s.remove_record("example.com", &words(w));
    let out = rm(&mut s, &["www.example.com. 60 IN A 192.0.2.2"]).unwrap();
    assert_eq!(
        out.text,
        "- www.example.com.\t300\tIN\tA\t192.0.2.2\nexample.com.: serial 2026121408\n"
    );
    rm(&mut s, &["@", "TXT", "v=spf1", "mx", "-all"]).unwrap();
    rm(&mut s, &["@", "MX", "10", "MAIL.example.com."]).unwrap();
    // A whole RRset by name and type.
    let out = rm(&mut s, &["@", "NS"]).unwrap();
    assert_eq!(out.text.matches("- example.com.\t86400\tIN\tNS").count(), 2);
    rm(&mut s, &["mail.example.com", "a"]).unwrap();
    let e = rm(&mut s, &["www", "A", "192.0.2.2"]).unwrap_err();
    assert!(e.contains("has no record"), "{e}");
    let e = rm(&mut s, &["www", "AAAA"]).unwrap_err();
    assert!(e.contains("has no record"), "{e}");
    let e = rm(&mut s, &["www", "SOA"]).unwrap_err();
    assert!(e.contains("SOA"), "{e}");
    assert_eq!(
        records(&s, "example.com"),
        "example.com.\t300\tIN\tCAA\t0 issue \"letsencrypt.org\"\n\
             _sip._tcp.example.com.\t60\tIN\tSRV\t10 5 5060 sip.example.com.\n\
             www.example.com.\t300\tIN\tA\t192.0.2.1\n"
    );
    assert_eq!(serial(&s, "example.com"), 2026121412);

    // The next day starts again from its date.
    s.today = Some(date!(2026 - 12 - 15));
    add(&mut s, &["v6", "AAAA", "2001:db8::1"], 300).unwrap();
    assert_eq!(serial(&s, "example.com"), 2026121500);
}

#[test]
fn zones() {
    let d = temp();
    let mut s = store(&d);
    s.add_zone("example.com", &[]).unwrap();
    let e = s.add_zone("example.com.", &[]).unwrap_err();
    assert!(e.contains("exists"), "{e}");
    let e = s.add_zone("com", &[]).unwrap_err();
    assert!(e.contains("want a domain"), "{e}");
    let e = s
        .add_zone("example.net", &words(&["bad name"]))
        .unwrap_err();
    assert!(e.starts_with("--ns bad name:"), "{e}");
    let e = s
        .add_zone(
            "example.net",
            &words(&["ns1.example.com", "NS1.example.com."]),
        )
        .unwrap_err();
    assert!(e.contains("already has this NS record"), "{e}");
    assert!(zone_row(s.conn(), "example.net").unwrap().is_none());
    s.add_zone("example.net", &[]).unwrap();
    s.add_record("example.net", &words(&["www", "A", "192.0.2.1"]), Some(300))
        .unwrap();

    let soa = SoaConfig::default();
    assert_eq!(
        list_zones(s.conn(), &soa).unwrap(),
        "example.com.\t300\tIN\tSOA\tns1.example. hostmaster.example. 2026121400 86400 7200 1209600 300\n\
             example.net.\t300\tIN\tSOA\tns1.example. hostmaster.example. 2026121401 86400 7200 1209600 300\n"
    );
    let out = s.remove_zone("example.net").unwrap();
    assert_eq!(out.text, "example.net.: removed with its 1 record\n");
    let e = s.remove_zone("example.net").unwrap_err();
    assert!(e.contains("no zone example.net"), "{e}");
    assert!(
        db::zone_records(s.conn(), "example.net")
            .unwrap()
            .is_empty()
    );
    // Added again, it starts afresh.
    s.add_zone("example.net", &[]).unwrap();
    assert!(records(&s, "example.net").is_empty());
}

#[test]
fn edge_nodes_refuse_writes() {
    let d = temp();
    let db = d.0.join("dns.db");
    let c = Config {
        db: db.clone(),
        ..Config::default()
    };
    let e = Store::open(&c, Path::new("/etc/miggidns/miggidns.toml"), LOCK_WAIT)
        .err()
        .unwrap();
    assert!(
        e.contains("edge mode")
            && e.contains("mode = \"standalone\" in /etc/miggidns/miggidns.toml"),
        "{e}"
    );
    // Nothing is created.
    assert!(!db.exists());
    // A standalone node's database is created on the first write.
    let c = Config {
        mode: "standalone".into(),
        ..c
    };
    Store::open(&c, Path::new("miggidns.toml"), LOCK_WAIT)
        .unwrap()
        .add_zone("example.com", &[])
        .unwrap();
    assert!(db.exists());
    // Reads work in either mode, on a database opened read only.
    let conn = db::open_read_only(&db).unwrap();
    assert!(
        list_zones(&conn, &SoaConfig::default())
            .unwrap()
            .starts_with("example.com.")
    );
    assert!(db::open_read_only(&d.0.join("missing.db")).is_err());
}

const FILE: &str = "$ORIGIN example.com.
$TTL 300
@ IN SOA ns1.example.com. hostmaster.example.com. 7 3600 600 86400 60
@ IN NS ns1.example.net.
@ IN NS ns2.example.net.
@ 1 IN A 192.0.2.1
www IN CNAME @
www IN CNAME example.com.
mail IN A 192.0.2.25
@ IN MX 10 mail
@ IN TXT \"v=spf1 mx -all\"
@ IN DNSKEY 257 3 13 AAAA
";

#[test]
fn import_and_export() {
    let d = temp();
    let mut s = store(&d);
    // A dry run of a zone the node does not have writes nothing.
    let out = import_dry_run(Some(s.conn()), "example.com", FILE, false).unwrap();
    assert!(out.text.ends_with(
            "example.com.: new zone, 7 to add, 0 to change, 0 to remove, 0 unchanged (dry run, nothing written)\n"
        ), "{}", out.text);
    assert!(
        out.text
            .contains("+ www.example.com.\t300\tIN\tCNAME\texample.com.\n")
    );
    assert!(zone_row(s.conn(), "example.com").unwrap().is_none());

    let out = s.import("example.com", FILE, false).unwrap();
    assert_eq!(
        out.text,
        "example.com.: new zone, 7 added, 0 changed, 0 removed, 0 unchanged, serial 2026121400\n"
    );
    assert_eq!(
        out.warnings,
        [
            "line 3: SOA record skipped: the node makes the zone's SOA from its config",
            "line 6: TTL 1 (automatic) set to the default TTL, 3600",
            "line 8: duplicate of the record at line 7: skipped",
            "line 12: DNSKEY record skipped: miggiDNS makes the DNSSEC records when it signs the zone",
        ]
    );
    // The apex NS records are the zone's: imported.
    assert!(records(&s, "example.com").contains("example.com.\t300\tIN\tNS\tns2.example.net.\n"));

    // The export has the node's SOA and reads back to the same records.
    let soa = SoaConfig {
        minimum: 120,
        ..SoaConfig::default()
    };
    let text = export(s.conn(), &soa, "example.com", true).unwrap();
    assert!(
        text.contains(
            "@\t120\tIN\tSOA\tns1.example. hostmaster.example. (\n\t\t\t\t2026121400 ; serial\n"
        ),
        "{text}"
    );
    let back = zonefile::parse("example.com", &text, zonefile::Limits::default()).unwrap();
    assert_eq!(back.records.len(), 7);
    assert_eq!(back.soa.unwrap().serial, 2026121400);

    // The same file again changes nothing, and writes nothing.
    let out = s.import("example.com", &text, false).unwrap();
    assert_eq!(
        out.text,
        "example.com.: 0 added, 0 changed, 0 removed, 7 unchanged, nothing written\n"
    );
    assert_eq!(serial(&s, "example.com"), 2026121400);

    // merge replaces the file's RRsets and keeps the zone's others.
    s.add_record("example.com", &words(&["extra", "TXT", "x"]), Some(300))
        .unwrap();
    let file = "$TTL 600\nwww A 192.0.2.80\n@ 300 A 192.0.2.1\n@ 600 TXT \"v=spf1 mx -all\"\n";
    let e = s.import("example.com", file, false).unwrap_err();
    assert!(
        e.starts_with("the zone file has 1 error:\n  line 2: www has a CNAME"),
        "{e}"
    );
    let file = "$TTL 600\n@ 300 A 192.0.2.1\n@ 300 A 192.0.2.2\n@ 600 TXT \"v=spf1 mx -all\"\n";
    let out = s.import("example.com", file, false).unwrap();
    assert_eq!(
        out.text,
        "example.com.: 1 added, 2 changed, 0 removed, 6 unchanged, serial 2026121402\n"
    );
    let list = records(&s, "example.com");
    assert!(
        list.contains("example.com.\t300\tIN\tA\t192.0.2.2\n"),
        "{list}"
    );
    assert!(
        list.contains("example.com.\t600\tIN\tTXT\t\"v=spf1 mx -all\"\n"),
        "{list}"
    );
    assert!(list.contains("extra.example.com."), "{list}");

    // replace removes the RRsets the file does not have, but the apex
    // NS records while the file has none.
    let out = import_dry_run(Some(s.conn()), "example.com", file, true).unwrap();
    assert!(
        out.text
            .contains("- extra.example.com.\t300\tIN\tTXT\t\"x\"\n"),
        "{}",
        out.text
    );
    let out = s.import("example.com", file, true).unwrap();
    assert_eq!(
        out.text,
        "example.com.: 0 added, 0 changed, 4 removed, 5 unchanged, serial 2026121403\n"
    );
    assert!(out.warnings.is_empty(), "{out:?}");
    assert_eq!(
        records(&s, "example.com"),
        "example.com.\t300\tIN\tA\t192.0.2.1\n\
             example.com.\t300\tIN\tA\t192.0.2.2\n\
             example.com.\t300\tIN\tNS\tns1.example.net.\n\
             example.com.\t300\tIN\tNS\tns2.example.net.\n\
             example.com.\t600\tIN\tTXT\t\"v=spf1 mx -all\"\n"
    );
    // The file's apex NS records replace the zone's, with a warning.
    let file = "@ 3600 NS ns3.example.net.\n";
    let out = s.import("example.com", file, true).unwrap();
    assert_eq!(
        out.warnings,
        [
            "the zone's apex NS records change from ns1.example.net. ns2.example.net. to ns3.example.net.: the file's apex NS records replace the zone's"
        ]
    );
    assert_eq!(
        records(&s, "example.com"),
        "example.com.\t3600\tIN\tNS\tns3.example.net.\n"
    );

    // Files with errors change nothing.
    let e = s
        .import("example.com", "www A 192.0.2.1\n$INCLUDE x\n", false)
        .unwrap_err();
    assert!(
        e.starts_with("the zone file has 2 errors:\n  line 1: no TTL"),
        "{e}"
    );
    assert!(e.contains("\n  line 2: $INCLUDE is not supported"), "{e}");
    assert!(s.import("example.com", " \n", false).is_err());
    assert_eq!(serial(&s, "example.com"), 2026121404);
}

#[test]
fn running_node_reloads_on_commit() {
    let d = temp();
    let path = d.0.join("dns.db");
    let mut s = store(&d);
    let conn = db::connect(&path, true).unwrap();
    let version = data_version(&conn).unwrap();
    let engine = Arc::new(Engine::new(
        db::load_index(&conn).unwrap(),
        engine::Config {
            nsid: Vec::new(),
            dnssec: false,
            soa: SoaConfig::default(),
            forward: None,
        },
        KeyStore::new("/nonexistent"),
        None,
    ));
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let watcher = {
        let engine = engine.clone();
        std::thread::spawn(move || watch(conn, engine, version, stop_rx))
    };
    let zones = |e: &Engine| {
        let index: Arc<Index> = e.index.load_full();
        index.zones.len()
    };
    let wait = |n: usize| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while zones(&engine) != n {
            assert!(Instant::now() < deadline, "the zones were not reloaded");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    s.add_zone("example.com", &[]).unwrap();
    wait(1);
    s.add_zone("example.net", &[]).unwrap();
    wait(2);
    s.remove_zone("example.com").unwrap();
    wait(1);
    stop_tx.send(true).unwrap();
    watcher.join().unwrap();
}

#[test]
fn unquoted_semicolons_are_refused() {
    let parse = |w: &[&str]| Spec::parse(&words(w));
    for bad in [
        &["@ CAA 0 issue letsencrypt.org; validationmethods=dns-01"][..],
        &[
            "@",
            "CAA",
            "0",
            "issue",
            "letsencrypt.org;",
            "validationmethods=dns-01",
        ],
        &[
            "@",
            "CAA",
            "0 issue letsencrypt.org; validationmethods=dns-01",
        ],
        &["@ TXT v=DMARC1; p=none"],
        &["@ TXT \"a\" b;c"],
    ] {
        let e = parse(bad).unwrap_err();
        assert!(
            e.contains("starts a zone-file comment") && e.contains("double quotes"),
            "{bad:?}: {e}"
        );
    }
    // Quoted, escaped, or TXT words (which become one quoted string).
    for good in [
        &["@ CAA 0 issue \"letsencrypt.org; validationmethods=dns-01\""][..],
        &[
            "@",
            "CAA",
            "0",
            "issue",
            "\"letsencrypt.org; validationmethods=dns-01\"",
        ],
        &["@ TXT \"v=DMARC1; p=none\""],
        &["@", "TXT", "v=DMARC1;", "p=none"],
        &["@ TXT \"say \\\"; \\\"\""],
        &["@ TXT a\\;b"],
    ] {
        assert!(parse(good).is_ok(), "{good:?}");
    }
}

#[test]
fn targets_in_one_data_word_get_a_note() {
    let d = temp();
    let mut s = store(&d);
    s.add_zone("example.com", &[]).unwrap();
    let out = s
        .add_record(
            "example.com",
            &words(&["@", "MX", "10 mx.example.net"]),
            None,
        )
        .unwrap();
    assert!(
        out.warnings.iter().any(|w| w.contains("no trailing dot")),
        "{out:?}"
    );
    let out = s
        .add_record(
            "example.com",
            &words(&["_sip._tcp", "SRV", "10 5 5060 sip.example.net"]),
            None,
        )
        .unwrap();
    assert!(
        out.warnings.iter().any(|w| w.contains("no trailing dot")),
        "{out:?}"
    );
}

#[test]
fn records_join_their_rrset_ttl() {
    let d = temp();
    let mut s = store(&d);
    s.add_zone("example.com", &[]).unwrap();
    let add = |s: &mut Store, w: &[&str], ttl: Option<u32>| {
        s.add_record("example.com", &words(w), ttl).unwrap()
    };
    // A new RRset: the TTL given, else the default.
    let out = add(&mut s, &["www", "A", "192.0.2.1"], Some(300));
    assert!(out.warnings.is_empty(), "{out:?}");
    add(&mut s, &["mail", "A", "192.0.2.25"], None);
    // Without a TTL a record takes its RRset's.
    let out = add(&mut s, &["www", "A", "192.0.2.2"], None);
    assert!(out.warnings.is_empty(), "{out:?}");
    assert!(out.text.contains("www.example.com.\t300\tIN\tA\t192.0.2.2"));
    // A TTL that differs from the RRset's warns; the same one does not.
    let out = add(&mut s, &["www 600 A 192.0.2.3"], None);
    assert_eq!(
        out.warnings,
        [
            "the www.example.com. A RRset has TTL 300, this record 600: an RRset has one TTL (RFC 2181 5.2) and the node serves the lowest; add the record without a TTL to take the RRset's"
        ]
    );
    let out = add(&mut s, &["@", "TXT", "x"], Some(60));
    assert!(out.warnings.is_empty(), "{out:?}");
    let out = add(&mut s, &["@", "TXT", "y"], Some(120));
    assert!(
        out.warnings[0].starts_with("the example.com. TXT RRset has TTL 60, this record 120"),
        "{out:?}"
    );
    let out = add(&mut s, &["www", "A", "192.0.2.4"], Some(300));
    assert!(out.warnings.is_empty(), "{out:?}");
    assert_eq!(
        records(&s, "example.com"),
        "example.com.\t60\tIN\tTXT\t\"x\"\n\
             example.com.\t120\tIN\tTXT\t\"y\"\n\
             mail.example.com.\t3600\tIN\tA\t192.0.2.25\n\
             www.example.com.\t300\tIN\tA\t192.0.2.1\n\
             www.example.com.\t300\tIN\tA\t192.0.2.2\n\
             www.example.com.\t600\tIN\tA\t192.0.2.3\n\
             www.example.com.\t300\tIN\tA\t192.0.2.4\n"
    );
}

#[test]
fn name_servers_in_lower_case() {
    let d = temp();
    let mut s = store(&d);
    s.add_zone("example.com", &words(&["NS1.Example.NET"]))
        .unwrap();
    assert_eq!(
        records(&s, "example.com"),
        "example.com.\t86400\tIN\tNS\tns1.example.net.\n"
    );
}

#[test]
fn missing_zones_and_databases() {
    let d = temp();
    let s = store(&d);
    let e = list_records(s.conn(), "example.org", true).unwrap_err();
    assert_eq!(
        e,
        "no zone example.org; add it with `miggidns zone add example.org`"
    );
    // An edge node's zones come from the control plane.
    let e = export(s.conn(), &SoaConfig::default(), "Example.ORG.", false).unwrap_err();
    assert_eq!(e, "no zone example.org");

    let db = d.0.join("missing.db");
    let at = db.display();
    assert_eq!(
        no_database(&db, Some("Example.org")),
        format!(
            "no zone example.org: there are no zones yet (no zone database at {at}); add it with `miggidns zone add example.org`"
        )
    );
    assert_eq!(
        no_database(&db, None),
        format!(
            "there are no zones yet (no zone database at {at}); add one with `miggidns zone add <zone>`"
        )
    );
    assert!(no_database(&db, Some("com")).contains("want a domain"));
    // A relative path is shown absolute.
    assert!(
        no_database(Path::new("dns.db"), None).contains(
            &std::env::current_dir()
                .unwrap()
                .join("dns.db")
                .display()
                .to_string()
        )
    );
}

#[test]
fn lock_file_is_readable_by_everyone() {
    use std::os::unix::fs::PermissionsExt;
    let d = temp();
    let db = d.0.join("dns.db");
    // As a strict umask (077) leaves it.
    std::fs::write(lock_path(&db), "").unwrap();
    std::fs::set_permissions(lock_path(&db), Permissions::from_mode(0o600)).unwrap();
    drop(lock(&db, Duration::ZERO).unwrap());
    let mode = std::fs::metadata(lock_path(&db))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o644);
    // No lock file and no right to make one: the error says why.
    std::fs::set_permissions(&d.0, Permissions::from_mode(0o500)).unwrap();
    let e = lock(&d.0.join("other.db"), Duration::ZERO).unwrap_err();
    std::fs::set_permissions(&d.0, Permissions::from_mode(0o700)).unwrap();
    assert!(e.contains("Permission denied"), "{e}");
}

#[test]
fn write_commands_one_at_a_time() {
    let d = temp();
    let db = d.0.join("dns.db");
    let held = lock(&db, Duration::ZERO).unwrap();
    assert!(d.0.join("dns.db.lock").exists());
    let t0 = Instant::now();
    let e = lock(&db, Duration::from_millis(200)).unwrap_err();
    assert!(t0.elapsed() >= Duration::from_millis(200));
    assert!(
        e.starts_with("another zone or record command is running") && e.contains("dns.db.lock"),
        "{e}"
    );
    // The store takes it before it opens (or creates) the database.
    let c = Config {
        db: db.clone(),
        mode: "standalone".into(),
        ..Config::default()
    };
    let e = Store::open(&c, Path::new("miggidns.toml"), Duration::from_millis(50))
        .err()
        .unwrap();
    assert!(e.starts_with("another zone or record command"), "{e}");
    assert!(!db.exists());
    // Released when the holder is done; a waiting command goes on.
    let waiter = std::thread::spawn({
        let c = c.clone();
        move || {
            Store::open(&c, Path::new("miggidns.toml"), LOCK_WAIT)
                .unwrap()
                .add_zone("example.com", &[])
                .unwrap()
        }
    });
    std::thread::sleep(Duration::from_millis(100));
    drop(held);
    waiter.join().unwrap();
    assert!(db.exists());
    // A lock file the caller cannot write still locks.
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
        d.0.join("dns.db.lock"),
        std::fs::Permissions::from_mode(0o444),
    )
    .unwrap();
    let held = lock(&db, Duration::ZERO).unwrap();
    assert!(lock(&db, Duration::ZERO).is_err());
    drop(held);
    assert!(lock(&db, Duration::ZERO).is_ok());
}

#[test]
fn dry_run_changes_nothing() {
    let d = temp();
    let path = d.0.join("dns.db");
    // A database as start makes it: zones and records, without the
    // tables the Applier adds.
    drop(db::connect(&path, true).unwrap());
    let watcher = db::open_read_only(&path).unwrap();
    let tables = |conn: &Connection| -> i64 {
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))
            .unwrap()
    };
    let (version, before) = (data_version(&watcher).unwrap(), tables(&watcher));
    let conn = db::open_read_only(&path).unwrap();
    let out = import_dry_run(Some(&conn), "example.com", FILE, false).unwrap();
    assert!(
        out.text.ends_with("(dry run, nothing written)\n"),
        "{out:?}"
    );
    drop(conn);
    assert_eq!(data_version(&watcher).unwrap(), version);
    assert_eq!(tables(&watcher), before);
    // Without a database: planned against none.
    let out = import_dry_run(None, "example.com", FILE, false).unwrap();
    assert!(out.text.contains("new zone, 7 to add"), "{out:?}");
}

#[test]
fn failed_replacement_preserves_export_after_reopen() {
    let dir = temp();
    let mut s = store(&dir);
    let zone = "example.net";
    s.import(zone, "$TTL 300\nwww A 192.0.2.1\n", false)
        .unwrap();
    let soa = SoaConfig::default();
    let before = export(s.conn(), &soa, zone, true).unwrap();

    // A replacement removes the old record before inserting the new one.
    // Fail at insertion so the transaction must restore the record and serial.
    s.conn()
        .execute_batch(
            "CREATE TEMP TRIGGER reject_insert BEFORE INSERT ON records
         WHEN NOT EXISTS (SELECT 1 FROM records WHERE name = 'www')
         BEGIN SELECT RAISE(ABORT, 'rejected replacement'); END;",
        )
        .unwrap();
    let replacement = "$TTL 60\nmail A 192.0.2.2\n";
    let err = s.import(zone, replacement, true).unwrap_err();
    assert!(err.contains("rejected replacement"), "{err}");
    drop(s);

    let conn = db::connect(&dir.0.join("dns.db"), false).unwrap();
    assert_eq!(export(&conn, &soa, zone, true).unwrap(), before);
    let mut reopened = Store::new(conn).unwrap();
    reopened.import(zone, replacement, true).unwrap();
    assert_eq!(
        records(&reopened, zone),
        "mail.example.net.\t60\tIN\tA\t192.0.2.2\n"
    );
}
