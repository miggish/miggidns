//! A standalone node (`mode = "standalone"`): zones and records managed on
//! the node with `miggidns zone` and `miggidns record` while it runs, the
//! answers following within seconds; a zone file imported and exported
//! back; a zone the commands made signed with BIND key files; an edge node
//! refusing the commands' writes; dry runs and failed commands writing
//! nothing; and commands run at once checked one after the other. Only
//! `$MIGGIDNS_NODE_BIN` is needed: no control plane, no Postgres.

use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use hickory_proto::{
    dnssec::{
        Verifier,
        rdata::{DNSKEY, DNSSECRData},
    },
    op::{Message, ResponseCode},
    rr::{DNSClass, RData, Record, RecordType},
};
use miggidns_e2e::{Node, dns};

/// How long a change may take to be served: the node looks every second.
const WITHIN: Duration = Duration::from_secs(5);

/// The zone the fixture key signs.
const SIGNED_ZONE: &str = "signed.test";

fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../miggidns-node/golden/testdata")
}

/// Copies the fixture key to `dir` with private file modes (git does not
/// keep them).
fn copy_keys(dir: &Path) {
    fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    for ext in [".key", ".private"] {
        let name = format!("{SIGNED_ZONE}{ext}");
        let content = fs::read(testdata().join("keys").join(&name)).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(name))
            .unwrap()
            .write_all(&content)
            .unwrap();
    }
}

/// A standalone node, signing with the fixture key, started and serving.
async fn standalone() -> Node {
    let mut node = Node::new();
    let keys = node.dir().join("keys");
    copy_keys(&keys);
    node.configure(&format!(
        "mode = \"standalone\"\ndnssec = true\nkeys = {keys:?}\n"
    ));
    node.start();
    // An empty zone database: every zone is someone else's.
    node.eventually("www.example.test.", "REFUSED", WITHIN)
        .await;
    node.wait_log("Standalone mode", 1, WITHIN).await;
    node
}

/// Asks the node with the DO bit.
async fn ask(node: &Node, name: &str, qtype: RecordType) -> Message {
    dns::query(node.dns_addr(), name, qtype, true)
        .await
        .unwrap_or_else(|e| panic!("{name} {qtype}: {e}"))
}

/// The TXT strings at `name`, each record's joined.
async fn txt(node: &Node, name: &str) -> Vec<String> {
    let r = ask(node, name, RecordType::TXT).await;
    r.answers
        .iter()
        .filter_map(|rr| match &rr.data {
            RData::TXT(t) => Some(
                t.txt_data
                    .iter()
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect(),
            ),
            _ => None,
        })
        .collect()
}

/// The serial of the SOA the node answers for zone.
async fn serial(node: &Node, zone: &str) -> u32 {
    let r = ask(node, zone, RecordType::SOA).await;
    r.answers
        .iter()
        .find_map(|rr| match &rr.data {
            RData::SOA(soa) => Some(soa.serial),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no SOA for {zone}: {r:?}"))
}

/// Checks that the `typ` RRset in `records` has an RRSIG by `key` that
/// verifies and is valid now.
#[track_caller]
fn verify_rrset(records: &[Record], typ: RecordType, key: &DNSKEY) {
    let set: Vec<&Record> = records.iter().filter(|r| r.record_type() == typ).collect();
    let sig = records
        .iter()
        .find_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::RRSIG(sig)) if sig.input().type_covered == typ => Some(sig),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{typ}: no RRSIG in {records:?}"));
    assert!(!set.is_empty(), "{typ}: no records in {records:?}");
    let input = sig.input();
    assert_eq!(input.key_tag, key.calculate_key_tag().unwrap());
    key.verify_rrsig(&set[0].name, DNSClass::IN, sig, set.iter().copied())
        .unwrap_or_else(|e| panic!("{typ}: RRSIG does not verify: {e}"));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    assert!(
        input.sig_inception.get() <= now && now <= input.sig_expiration.get(),
        "{typ}: RRSIG not valid now"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn records_follow_the_commands() {
    let mut node = standalone().await;
    let out = node.command_ok(&["zone", "add", "example.test", "--ns", "ns1.example.net"]);
    assert!(
        out.contains("example.test.\t86400\tIN\tNS\tns1.example.net."),
        "{out}"
    );

    // Both syntaxes, while the node runs.
    node.command_ok(&[
        "record",
        "add",
        "example.test",
        "www",
        "A",
        "192.0.2.1",
        "--ttl",
        "300",
    ]);
    node.eventually("www.example.test.", "192.0.2.1", WITHIN)
        .await;
    node.command_ok(&["record", "add", "example.test", "www 300 IN A 192.0.2.2"]);
    node.eventually("www.example.test.", "192.0.2.1,192.0.2.2", WITHIN)
        .await;
    node.command_ok(&[
        "record",
        "add",
        "example.test",
        "--",
        "@",
        "TXT",
        "v=spf1",
        "-all",
    ]);
    let deadline = std::time::Instant::now() + WITHIN;
    while txt(&node, "example.test.").await != ["v=spf1 -all"] {
        assert!(std::time::Instant::now() < deadline, "TXT not served");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    node.wait_log("Reloaded zones", 1, WITHIN).await;
    assert_eq!(
        node.command_ok(&["record", "list", "example.test"]),
        "example.test.\t86400\tIN\tNS\tns1.example.net.\n\
         example.test.\t3600\tIN\tTXT\t\"v=spf1 -all\"\n\
         www.example.test.\t300\tIN\tA\t192.0.2.1\n\
         www.example.test.\t300\tIN\tA\t192.0.2.2\n"
    );

    // One record, then the RRset.
    node.command_ok(&["record", "remove", "example.test", "www A 192.0.2.1"]);
    node.eventually("www.example.test.", "192.0.2.2", WITHIN)
        .await;
    node.command_ok(&["record", "remove", "example.test", "www", "A"]);
    node.eventually("www.example.test.", "NXDOMAIN", WITHIN)
        .await;

    // Refused writes change nothing and fail loudly.
    let before = serial(&node, "example.test.").await;
    let out = node.command(&[
        "record",
        "add",
        "example.test",
        "@",
        "CNAME",
        "x.example.net.",
    ]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("cannot be at the zone apex"), "{err}");
    assert!(out.stdout.is_empty());
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(serial(&node, "example.test.").await, before);

    // A standalone node has no control plane to register with.
    let out = node.register_output("unused", "standalone");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("standalone mode"),
        "{out:?}"
    );

    // The zones stay over a restart.
    node.stop().await;
    node.start();
    // The apex has no A records: an empty answer.
    node.eventually("example.test.", "", WITHIN).await;
    assert_eq!(serial(&node, "example.test.").await, before);
    node.command_ok(&["zone", "remove", "example.test"]);
    node.eventually("www.example.test.", "REFUSED", WITHIN)
        .await;
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn import_and_export() {
    let mut node = standalone().await;
    let file = node.dir().join("example.org.zone");
    fs::write(
        &file,
        "$ORIGIN example.org.\n$TTL 300\n\
         @ IN SOA ns.elsewhere.example. hostmaster.elsewhere.example. 1 2 3 4 5\n\
         @ IN NS ns1.example.net.\n\
         @ IN A 192.0.2.10\n\
         mail IN A 192.0.2.25\n\
         @ IN MX 10 mail\n\
         www 1 IN CNAME @\n",
    )
    .unwrap();
    let path = file.to_str().unwrap();
    let out = node.command_ok(&["zone", "import", "example.org", path, "--dry-run"]);
    assert!(out.ends_with("(dry run, nothing written)\n"), "{out}");
    let out = node.command(&["zone", "import", "example.org", path]);
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.starts_with("example.org.: new zone, 5 added"),
        "{stdout}"
    );
    let warnings = String::from_utf8_lossy(&out.stderr);
    assert!(
        warnings.contains("warning: line 3: SOA record skipped")
            && warnings.contains("warning: line 8: TTL 1 (automatic)"),
        "{warnings}"
    );
    node.eventually("mail.example.org.", "192.0.2.25", WITHIN)
        .await;
    node.eventually("www.example.org.", "192.0.2.10", WITHIN)
        .await;

    // The export has the SOA the node serves and the records as imported.
    let export = node.command_ok(&["zone", "export", "example.org"]);
    let serial = serial(&node, "example.org.").await;
    assert!(
        export.contains(&format!(
            "@\t300\tIN\tSOA\tns1.example. hostmaster.example. (\n\t\t\t\t{serial} ; serial\n"
        )),
        "{export}"
    );
    for line in [
        "@\t\tIN\tNS\tns1.example.net.\n",
        "@\t\tIN\tA\t192.0.2.10\n",
        "@\t\tIN\tMX\t10 mail.example.org.\n",
        "mail\t\tIN\tA\t192.0.2.25\n",
        "www\t3600\tIN\tCNAME\texample.org.\n",
    ] {
        assert!(export.contains(line), "{line:?} in {export}");
    }
    // Imported back, it changes nothing.
    fs::write(&file, &export).unwrap();
    let out = node.command_ok(&["zone", "import", "example.org", path]);
    assert!(out.ends_with("5 unchanged, nothing written\n"), "{out}");

    // replace: the zone becomes the file's, but the apex NS records.
    fs::write(&file, "$TTL 60\n@ A 192.0.2.11\n").unwrap();
    node.command_ok(&["zone", "import", "example.org", path, "--replace"]);
    node.eventually("example.org.", "192.0.2.11", WITHIN).await;
    node.eventually("mail.example.org.", "NXDOMAIN", WITHIN)
        .await;
    assert_eq!(
        node.command_ok(&["record", "list", "example.org"]),
        "example.org.\t60\tIN\tA\t192.0.2.11\nexample.org.\t300\tIN\tNS\tns1.example.net.\n"
    );
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn zones_from_the_commands_are_signed() {
    let mut node = standalone().await;
    node.command_ok(&["zone", "add", SIGNED_ZONE, "--ns", "ns1.example.net"]);
    node.command_ok(&["record", "add", SIGNED_ZONE, "www", "A", "192.0.2.53"]);
    node.eventually("www.signed.test.", "192.0.2.53", WITHIN)
        .await;

    let r = ask(&node, "signed.test.", RecordType::DNSKEY).await;
    let keys: Vec<DNSKEY> = r
        .answers
        .iter()
        .filter_map(|rr| match &rr.data {
            RData::DNSSEC(DNSSECRData::DNSKEY(k)) => Some(k.clone()),
            _ => None,
        })
        .collect();
    let [key] = keys.as_slice() else {
        panic!("want the fixture's one DNSKEY: {r:?}");
    };
    verify_rrset(&r.answers, RecordType::DNSKEY, key);
    let r = ask(&node, "www.signed.test.", RecordType::A).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    verify_rrset(&r.answers, RecordType::A, key);
    let r = ask(&node, "signed.test.", RecordType::SOA).await;
    verify_rrset(&r.answers, RecordType::SOA, key);
    // A zone without key files is served unsigned.
    node.command_ok(&["zone", "add", "plain.test"]);
    node.eventually("plain.test.", "", WITHIN).await;
    let r = ask(&node, "plain.test.", RecordType::SOA).await;
    assert!(
        !r.answers
            .iter()
            .any(|rr| rr.record_type() == RecordType::RRSIG),
        "{r:?}"
    );
    node.stop().await;
}

#[test]
fn edge_nodes_refuse_writes() {
    let node = Node::new();
    let out = node.command(&["zone", "add", "example.test"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("edge mode") && err.contains("mode = \"standalone\""),
        "{err}"
    );
    let out = node.command(&["record", "add", "example.test", "www", "A", "192.0.2.1"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("edge mode"));
    // Nothing is written, not even an empty zone database.
    assert!(!node.db_path().exists());
}

#[test]
fn dry_run_writes_nothing() {
    let node = Node::new();
    node.configure("mode = \"standalone\"\n");
    let file = node.dir().join("example.org.zone");
    fs::write(&file, "$TTL 300\n@ A 192.0.2.10\n@ TXT v=spf1 -all\n").unwrap();
    let out = node.command_ok(&[
        "zone",
        "import",
        "--dry-run",
        "example.org",
        file.to_str().unwrap(),
    ]);
    assert_eq!(
        out,
        "+ example.org.\t300\tIN\tA\t192.0.2.10\n\
         + example.org.\t300\tIN\tTXT\t\"v=spf1-all\"\n\
         example.org.: new zone, 2 to add, 0 to change, 0 to remove, 0 unchanged (dry run, nothing written)\n"
    );
    assert!(!node.db_path().exists());
}

#[test]
fn dry_run_on_a_database_writes_nothing() {
    let node = Node::new();
    node.configure("mode = \"standalone\"\n");
    node.command_ok(&["zone", "add", "example.org", "--ns", "ns1.example.net"]);
    let file = node.dir().join("example.org.zone");
    fs::write(&file, "$TTL 300\n@ NS ns2.example.net.\nwww A 192.0.2.10\n").unwrap();
    let wal = node.dir().join("dns.db-wal");
    let snapshot = || {
        (
            fs::read(node.db_path()).unwrap(),
            fs::metadata(&wal).map_or(0, |m| m.len()),
        )
    };
    let before = snapshot();
    let out = node.command(&[
        "zone",
        "import",
        "--dry-run",
        "example.org",
        file.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.ends_with(
            "example.org.: 2 to add, 0 to change, 1 to remove, 0 unchanged (dry run, nothing written)\n"
        ),
        "{stdout}"
    );
    // The apex NS records the file replaces are named.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "warning: the zone's apex NS records change from ns1.example.net. to ns2.example.net."
        ),
        "{stderr}"
    );
    assert!(
        snapshot() == before,
        "the dry run changed the zone database"
    );
}

#[test]
fn commands_without_a_database_create_none() {
    let node = Node::new();
    node.configure("mode = \"standalone\"\n");
    let db = node.db_path();
    let fails = |args: &[&str], want: &str| {
        let out = node.command(args);
        assert!(!out.status.success(), "{args:?}: {out:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(want), "{args:?}: {err}");
    };
    let none = format!(
        "there are no zones yet (no zone database at {})",
        db.display()
    );
    fails(&["zone", "list"], &none);
    fails(&["record", "list", "example.test"], &none);
    fails(&["zone", "export", "example.test"], &none);
    for args in [
        &["record", "add", "example.test", "www", "A", "192.0.2.1"][..],
        &["record", "remove", "example.test", "www", "A"],
        &["zone", "remove", "example.test"],
    ] {
        fails(args, "no zone example.test: there are no zones yet");
    }
    let missing = node.dir().join("missing.zone");
    fails(
        &["zone", "import", "example.test", missing.to_str().unwrap()],
        "read ",
    );
    // Commands that would add the zone, failing.
    let bad = node.dir().join("bad.zone");
    fs::write(&bad, "www A 192.0.2.1\n").unwrap();
    fails(
        &["zone", "import", "example.test", bad.to_str().unwrap()],
        "the zone file has 1 error",
    );
    fails(
        &["zone", "add", "example.test", "--ns", "bad name"],
        "--ns bad name:",
    );
    assert!(!db.exists());
    assert!(!node.dir().join("dns.db.lock").exists());
    // The first zone creates it.
    let out = node.command(&["zone", "add", "example.test"]);
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("Created zone database"));
    assert!(db.exists());
}

#[test]
fn concurrent_commands_pass_the_checks_one_at_a_time() {
    let node = Node::new();
    node.configure("mode = \"standalone\"\n");
    node.command_ok(&["zone", "add", "example.test"]);
    for round in 0..3 {
        let name = format!("r{round}");
        // A CNAME and other data never share a name: whichever comes first
        // wins, the rest at that name fail.
        let ok: usize = std::thread::scope(|s| {
            let runs: Vec<_> = (0..6)
                .map(|i| {
                    let name = name.clone();
                    let node = &node;
                    s.spawn(move || {
                        let data = if i % 2 == 0 {
                            vec![name.clone(), "A".into(), format!("192.0.2.{i}")]
                        } else {
                            vec![name.clone(), "CNAME".into(), format!("t{i}.example.net.")]
                        };
                        let mut args = vec!["record", "add", "example.test"];
                        args.extend(data.iter().map(String::as_str));
                        node.command(&args).status.success()
                    })
                })
                .collect();
            runs.into_iter().map(|r| r.join().unwrap() as usize).sum()
        });
        let list = node.command_ok(&["record", "list", "example.test"]);
        let at: Vec<&str> = list
            .lines()
            .filter(|l| l.starts_with(&format!("{name}.example.test.")))
            .collect();
        let cnames = at.iter().filter(|l| l.contains("\tCNAME\t")).count();
        assert!(
            (cnames == 1 && at.len() == 1) || (cnames == 0 && at.len() == 3),
            "{at:?}"
        );
        assert_eq!(ok, at.len(), "{list}");
    }
}
