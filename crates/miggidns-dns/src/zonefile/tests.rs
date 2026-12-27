use std::path::PathBuf;

use super::*;
use crate::record::{self, Record, TYPE_ALIAS, type_name};

const SHA256_HEX: &str = "2bb183af0e0f4ff10d4bb0e1aee4f7f3df6c4b6d18f7f37bd3bb56a7b1e0c0d1";

fn ok(zone: &str, text: &str) -> ParsedZone {
    parse(zone, text, Limits::default()).unwrap_or_else(|e| {
        panic!(
            "{}",
            e.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n")
        )
    })
}

fn errors(zone: &str, text: &str) -> Vec<LineError> {
    match parse(zone, text, Limits::default()) {
        Ok(z) => panic!("parsed: {z:?}"),
        Err(e) => e,
    }
}

/// One record per line, `name ttl TYPE data`, without line numbers.
fn rows(records: &[ZoneRecord]) -> Vec<String> {
    records
        .iter()
        .map(|r| format!("{} {} {} {}", r.name, r.ttl, type_name(r.rtype), r.data))
        .collect()
}

fn sorted(records: &[ZoneRecord]) -> Vec<String> {
    let mut v = rows(records);
    v.sort();
    v
}

/// What testdata/zonefiles/*.expected hold: the SOA, the records with the
/// line they start on, the warnings.
fn render(z: &ParsedZone) -> String {
    let mut out = String::new();
    if let Some(s) = &z.soa {
        out.push_str(&format!(
            "soa\tL{}\t{}\t{} {} {} {} {} {} {}\n",
            s.line, s.ttl, s.mname, s.rname, s.serial, s.refresh, s.retry, s.expire, s.minimum
        ));
    }
    for r in &z.records {
        out.push_str(&format!(
            "L{}\t{}\t{}\t{}\t{}\n",
            r.line,
            r.name,
            r.ttl,
            type_name(r.rtype),
            r.data
        ));
    }
    for w in &z.warnings {
        out.push_str(&format!("warning\t{w}\n"));
    }
    out
}

/// The records of `z` serialized and parsed back are the same records, and
/// the same SOA.
fn assert_round_trip(zone: &str, z: &ParsedZone) {
    let recs: Vec<Record<'_>> = z.records.iter().map(ZoneRecord::record).collect();
    let text = serialize(zone, z.soa.as_ref(), &recs);
    let back = ok(zone, &text);
    assert_eq!(sorted(&back.records), sorted(&z.records), "{text}");
    assert_eq!(
        back.soa.map(|s| Soa { line: 0, ..s }),
        z.soa.clone().map(|s| Soa { line: 0, ..s }),
        "{text}"
    );
    // Only refused records would be comments; none are.
    assert!(!text.contains("could not be exported"), "{text}");
}

/// Exports in each provider's style (testdata/zonefiles/<name>.zone) and
/// what they parse to (<name>.expected). ZONEFILE_BLESS=1 rewrites the
/// expected files; check the diff.
#[test]
fn provider_exports() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/zonefiles");
    let mut failures = Vec::new();
    for (file, zone) in [
        ("cloudflare", "example.com"),
        ("hetzner", "example.com"),
        ("inwx", "example.org"),
        ("desec", "example.dedyn.io"),
        ("bind", "example.net"),
    ] {
        let text = std::fs::read_to_string(dir.join(format!("{file}.zone"))).unwrap();
        let z = ok(zone, &text);
        let got = render(&z);
        let expected = dir.join(format!("{file}.expected"));
        if std::env::var_os("ZONEFILE_BLESS").is_some() {
            std::fs::write(&expected, &got).unwrap();
        }
        let want = std::fs::read_to_string(&expected).unwrap_or_default();
        if got != want {
            failures.push(format!("{file}: got\n{got}\nwant\n{want}"));
        }
        assert_round_trip(zone, &z);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// One record of every type the zones hold, in zone-file spelling, and its
/// stored data.
fn every_type() -> Vec<(&'static str, String, String)> {
    let upper = SHA256_HEX.to_uppercase();
    vec![
        ("A", "192.0.2.1".into(), "192.0.2.1".into()),
        ("AAAA", "2001:DB8:0::1".into(), "2001:db8::1".into()),
        ("NS", "ns1".into(), "ns1.example.com.".into()),
        (
            "CNAME",
            "Target.Example.net.".into(),
            "Target.Example.net.".into(),
        ),
        (
            "PTR",
            "host.example.net.".into(),
            "host.example.net.".into(),
        ),
        ("MX", "010 mail".into(), "10 mail.example.com.".into()),
        (
            "SRV",
            "0 5 5060 sip.example.net.".into(),
            "0 5 5060 sip.example.net.".into(),
        ),
        ("TXT", r#""v=spf1" " -all""#.into(), "v=spf1 -all".into()),
        (
            "CAA",
            "0 issue letsencrypt.org".into(),
            r#"0 issue "letsencrypt.org""#.into(),
        ),
        (
            "TLSA",
            format!("3 1 1 {}", &upper[..32]) + " " + &upper[32..],
            format!("3 1 1 {SHA256_HEX}"),
        ),
        ("SSHFP", format!("4 2 {SHA256_HEX}"), format!("4 2 {upper}")),
        (
            "HTTPS",
            "1 . alpn=h2,h3 port=443".into(),
            r#"1 . alpn="h2,h3" port="443""#.into(),
        ),
        ("SVCB", "0 svc".into(), "0 svc.example.com.".into()),
        (
            "ALIAS",
            "app.example.net.".into(),
            "app.example.net.".into(),
        ),
    ]
}

#[test]
fn every_type_parses_and_round_trips() {
    let mut text = String::from("$TTL 300\n");
    for (i, (t, data, _)) in every_type().iter().enumerate() {
        text.push_str(&format!("n{i} IN {t} {data}\n"));
    }
    let z = ok("example.com", &text);
    assert_eq!(z.records.len(), every_type().len());
    for (i, (r, (t, _, want))) in z.records.iter().zip(every_type()).enumerate() {
        assert_eq!(type_name(r.rtype), t);
        assert_eq!(r.data, want, "{t}");
        assert_eq!(r.name, format!("n{i}"));
        assert_eq!(r.line, i + 2);
        assert_eq!(r.ttl, 300);
        record::validate("example.com", &r.record()).unwrap_or_else(|e| panic!("{t}: {e}"));
    }
    assert_round_trip("example.com", &z);
}

#[test]
fn names_ttls_and_classes() {
    let z = ok(
        "Example.COM.",
        "$ORIGIN example.com.\r\n\
         $TTL 1h\r\n\
         @\tIN\tA\t192.0.2.1\r\n\
         \tAAAA 2001:db8::1 ; blank owner: the previous one\r\n\
         WWW 300 IN A 192.0.2.2\r\n\
         mail IN 1h30m A 192.0.2.3\r\n\
         *.dev 1W2d3H4M5S A 192.0.2.4\r\n\
         example.com. 60 A 192.0.2.5\r\n\
         $ORIGIN sub.example.com.\r\n\
         a A 192.0.2.6\r\n\
         b CNAME a\r\n\
         c MX 10 @\r\n\
         ",
    );
    assert_eq!(
        rows(&z.records),
        [
            "@ 3600 A 192.0.2.1",
            "@ 3600 AAAA 2001:db8::1",
            "www 300 A 192.0.2.2",
            "mail 5400 A 192.0.2.3",
            "*.dev 788645 A 192.0.2.4",
            "@ 60 A 192.0.2.5",
            "a.sub 3600 A 192.0.2.6",
            "b.sub 3600 CNAME a.sub.example.com.",
            "c.sub 3600 MX 10 sub.example.com.",
        ]
    );
    assert!(z.warnings.is_empty(), "{:?}", z.warnings);
}

#[test]
fn ttl_without_ttl_line() {
    // RFC 1035: the last TTL given.
    let z = ok("example.com", "a 60 A 192.0.2.1\nb A 192.0.2.2\n");
    assert_eq!(rows(&z.records), ["a 60 A 192.0.2.1", "b 60 A 192.0.2.2"]);
    // BIND: the SOA's minimum, with a warning.
    let z = ok("example.com", "@ SOA ns. host. 1 2 3 4 5m\nb A 192.0.2.2\n");
    assert_eq!(z.soa.as_ref().unwrap().ttl, 300);
    assert_eq!(rows(&z.records), ["b 300 A 192.0.2.2"]);
    assert_eq!(z.warnings.len(), 2);
    let e = errors("example.com", "a A 192.0.2.1\n");
    assert!(e[0].message.contains("no TTL"), "{e:?}");
    for bad in [
        "1x",
        "1hx",
        "1h1x",
        "1hh",
        "4294967296",
        "2147483648",
        "99999999999w",
    ] {
        let e = errors("example.com", &format!("a {bad} A 192.0.2.1\n"));
        assert!(e[0].message.contains("TTL"), "{bad}: {e:?}");
    }
    assert_eq!(
        rows(&ok("example.com", "a 2147483647 A 192.0.2.1\n").records),
        ["a 2147483647 A 192.0.2.1"]
    );
}

#[test]
fn multi_line_soa() {
    let z = ok(
        "example.com",
        "$TTL 300\n\
         @ IN SOA ns1.example.com. ( ; primary\n\
         \thostmaster  ; relative: hostmaster.example.com.\n\
         \t2026112801 ; serial\n\
         \t2h 1h\n\
         \t2w\n\
         \t1h )\n\
         ( www ) A ( 192.0.2.1 )\n",
    );
    assert_eq!(
        z.soa,
        Some(Soa {
            line: 2,
            ttl: 300,
            mname: "ns1.example.com.".into(),
            rname: "hostmaster.example.com.".into(),
            serial: 2026112801,
            refresh: 7200,
            retry: 3600,
            expire: 1209600,
            minimum: 3600,
        })
    );
    assert_eq!(z.records[0].line, 8);
    assert_eq!(rows(&z.records), ["www 300 A 192.0.2.1"]);
}

#[test]
fn txt_quoting_and_escapes() {
    let z = ok(
        "example.com",
        "$TTL 300\n\
         a TXT \"say \\\"hi\\\"\" \"back\\\\slash\" \"\\065\\066C\"\n\
         b TXT unquoted\n\
         c TXT \"semi;colon (paren)\" ; a comment\n\
         d TXT \"caf\u{e9}\"\n\
         e TXT ( \"one\"\n\
         \t\"two\" )\n\
         f TXT \"tab\\009\"\n",
    );
    assert_eq!(
        rows(&z.records),
        [
            r#"a 300 TXT say \"hi\"back\\slashABC"#,
            "b 300 TXT unquoted",
            "c 300 TXT semi;colon (paren)",
            r"d 300 TXT caf\195\169",
            "e 300 TXT onetwo",
            r"f 300 TXT tab\009",
        ]
    );
    assert_round_trip("example.com", &z);

    // Longer than one string: written as several.
    let long = "x".repeat(600);
    let recs = [Record {
        name: "@",
        rtype: rtype::TXT,
        ttl: 300,
        data: &long,
    }];
    let text = serialize("example.com", None, &recs);
    assert!(text.contains(&format!(
        "\"{}\" \"{}\" \"{}\"",
        "x".repeat(255),
        "x".repeat(255),
        "x".repeat(90)
    )));
    assert_eq!(ok("example.com", &text).records[0].data, long);

    let e = errors("example.com", "$TTL 1\na TXT \"\\999\"\n");
    assert!(e[0].message.contains("above"), "{e:?}");
}

#[test]
fn dnssec_skipped_soa_apart() {
    let z = ok(
        "example.com",
        "$TTL 300\n\
         @ SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300\n\
         @ DNSKEY 257 3 13 abcd\n\
         @ RRSIG A 13 2 300 20261201000000 20261101000000 1234 example.com. abcd\n\
         @ NSEC www.example.com. A RRSIG NSEC\n\
         x NSEC3 1 0 0 - abc A\n\
         @ NSEC3PARAM 1 0 0 -\n\
         @ CDS 1234 13 2 abcd\n\
         @ cdnskey 257 3 13 abcd\n\
         @ TYPE48 \\# 4 01020304\n\
         @ A 192.0.2.1\n",
    );
    assert_eq!(rows(&z.records), ["@ 300 A 192.0.2.1"]);
    let lines: Vec<usize> = z.warnings.iter().map(|w| w.line).collect();
    assert_eq!(lines, [3, 4, 5, 6, 7, 8, 9, 10]);
    assert!(z.warnings[0].message.starts_with("DNSKEY record skipped"));
    assert!(z.warnings[7].message.starts_with("DNSKEY record skipped"));
    assert!(z.soa.is_some());
}

#[test]
fn errors_with_lines() {
    let e = errors(
        "example.com",
        "$TTL 300\n\
         ok A 192.0.2.1\n\
         bad1 NAPTR 100 10 \"u\" \"E2U+sip\" \"\" .\n\
         bad2 A 300.1.1.1\n\
         bad3 TYPE123 \\# 2 abcd\n\
         www.example.net. A 192.0.2.1\n\
         bad4 CH TXT \"x\"\n\
         bad5 MX mail\n\
         \n\
         ok2 A 192.0.2.2\n\
         bad6 TXT \"not closed\n\
         bad7 IN\n\
         @ SOA ns. host. 1 2 3\n\
         bad8 CNAME a\\.b\n",
    );
    let lines: Vec<usize> = e.iter().map(|e| e.line).collect();
    assert_eq!(lines, [3, 4, 5, 6, 7, 8, 11, 12, 13, 14], "{e:?}");
    let has = |i: usize, s: &str| {
        assert!(e[i].message.contains(s), "{}: {s:?}", e[i]);
    };
    has(0, "record type NAPTR is not supported");
    has(1, "A data");
    has(2, "RFC 3597");
    has(3, "outside the zone");
    has(4, "class CH");
    has(5, "MX data");
    has(6, "quoted string");
    has(7, "no record type");
    has(8, "SOA data");
    has(9, "escapes");
    assert_eq!(e[0].to_string(), format!("line 3: {}", e[0].message));
}

#[test]
fn directives_refused() {
    for (text, want) in [
        ("$INCLUDE other.zone\n", "$INCLUDE is not supported"),
        (
            "$include other.zone example.com.\n",
            "$INCLUDE is not supported",
        ),
        (
            "$GENERATE 1-10 host$ A 192.0.2.$\n",
            "$GENERATE is not supported",
        ),
        ("$FOO bar\n", "unknown directive"),
        ("$TTL\n", "takes one value"),
    ] {
        let e = errors("example.com", &format!("$TTL 1\na A 192.0.2.1\n{text}"));
        assert_eq!(e.len(), 1, "{e:?}");
        assert_eq!(e[0].line, 3);
        assert!(e[0].message.contains(want), "{e:?}");
    }
}

#[test]
fn owners() {
    let e = errors(
        "example.com",
        "$TTL 1\n\
         \tA 192.0.2.1\n\
         $ORIGIN example.net.\n\
         www A 192.0.2.1\n\
         @ SOA ns. host. 1 2 3 4 5\n\
         ",
    );
    let got: Vec<(usize, bool)> = e
        .iter()
        .map(|e| (e.line, e.message.contains("outside the zone")))
        .collect();
    assert_eq!(got, [(2, false), (4, true), (5, true)], "{e:?}");
    assert!(e[0].message.contains("no owner"));

    let e = errors(
        "example.com",
        "$TTL 1\nwww A 192.0.2.1\nwww.sub SOA ns. host. 1 2 3 4 5\n@ SOA ns. host. 1 2 3 4 5\n@ SOA ns. host. 1 2 3 4 5\n",
    );
    assert!(e[0].message.contains("apex"), "{e:?}");
    assert!(e[1].message.contains("second SOA"), "{e:?}");

    // Spelled-out names, as Cloudflare writes its SOA, are taken as fully
    // qualified, with a warning.
    let z = ok(
        "example.com",
        "$TTL 1\nexample.com A 192.0.2.1\nwww.example.com CNAME example.com\n",
    );
    assert_eq!(
        rows(&z.records),
        ["@ 1 A 192.0.2.1", "www 1 CNAME example.com."]
    );
    assert_eq!(z.warnings.len(), 3, "{:?}", z.warnings);
}

#[test]
fn syntax_errors() {
    for (text, line, want) in [
        ("a A ( 192.0.2.1\n", 1, "not closed"),
        ("a A 192.0.2.1 )\n", 1, "without '('"),
        ("a TXT \"x\n", 1, "not closed"),
        ("\n\na TXT x\\\n", 3, "backslash"),
        ("a 1 2 A 192.0.2.1\n", 1, "second TTL"),
        ("a IN IN A 192.0.2.1\n", 1, "second class"),
        ("a CLASS3 A 192.0.2.1\n", 1, "only IN"),
        ("a A 192.0.2.1 192.0.2.2\n", 1, "fields"),
        ("\"a\" A 192.0.2.1\n", 1, "quoted"),
        ("a TXT\n", 1, "no strings"),
        ("a CAA 0 issue\n", 1, "fields"),
    ] {
        let e = errors("example.com", &format!("$TTL 1\n{text}"));
        assert_eq!(e[0].line, line + 1, "{text:?}: {e:?}");
        assert!(e[0].message.contains(want), "{text:?}: {e:?}");
    }
}

#[test]
fn all_errors_up_to_the_cap() {
    let text: String = (0..150).map(|i| format!("h{i} 1 A bad\n")).collect();
    let e = errors("example.com", &text);
    assert_eq!(e.len(), MAX_ERRORS + 1);
    assert_eq!(e[0].line, 1);
    assert_eq!(e[MAX_ERRORS - 1].line, MAX_ERRORS);
    assert_eq!(e[MAX_ERRORS].line, 0);
}

#[test]
fn limits() {
    let text: String = (0..11).map(|i| format!("h{i} 1 A 192.0.2.1\n")).collect();
    let limits = Limits {
        max_bytes: 1000,
        max_records: 10,
    };
    let e = parse("example.com", &text, limits).unwrap_err();
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].line, 11);
    assert!(e[0].message.contains("more than 10 records"));
    let z = parse(
        "example.com",
        &text,
        Limits {
            max_records: 11,
            ..limits
        },
    )
    .unwrap();
    assert_eq!(z.records.len(), 11);
    let e = parse(
        "example.com",
        &text,
        Limits {
            max_bytes: 100,
            ..limits
        },
    )
    .unwrap_err();
    assert_eq!(e[0].line, 0);
    assert!(e[0].message.contains("bytes"));
    assert!(parse("com", "", Limits::default()).is_err());
}

#[test]
fn serialize_layout() {
    let soa = Soa {
        line: 0,
        ttl: 3600,
        mname: "ns1.example.net.".into(),
        rname: "hostmaster.example.com.".into(),
        serial: 2026112801,
        refresh: 7200,
        retry: 3600,
        expire: 1209600,
        minimum: 300,
    };
    let recs = [
        Record {
            name: "www",
            rtype: rtype::CNAME,
            ttl: 300,
            data: "example.com",
        },
        Record {
            name: "b.a",
            rtype: rtype::A,
            ttl: 300,
            data: "192.0.2.2",
        },
        Record {
            name: "a",
            rtype: rtype::A,
            ttl: 300,
            data: "192.0.2.1",
        },
        Record {
            name: "@",
            rtype: TYPE_ALIAS,
            ttl: 60,
            data: "app.example.net",
        },
        Record {
            name: "example.com.",
            rtype: rtype::NS,
            ttl: 86400,
            data: "ns1.example.net.",
        },
        Record {
            name: "bad name",
            rtype: rtype::A,
            ttl: 300,
            data: "192.0.2.3\n@ A 192.0.2.4",
        },
    ];
    let text = serialize("example.com.", Some(&soa), &recs);
    assert_eq!(
        text,
        "; Zone example.com, exported by miggiDNS.\n\
         ; ALIAS is miggiDNS's own record type (PowerDNS has it too); other DNS\n\
         ; servers do not load it.\n\
         $ORIGIN example.com.\n\
         $TTL 300\n\
         @\t3600\tIN\tSOA\tns1.example.net. hostmaster.example.com. (\n\
         \t\t\t\t2026112801 ; serial\n\
         \t\t\t\t7200       ; refresh\n\
         \t\t\t\t3600       ; retry\n\
         \t\t\t\t1209600    ; expire\n\
         \t\t\t\t300        ; minimum\n\
         \t\t\t\t)\n\
         @\t86400\tIN\tNS\tns1.example.net.\n\
         @\t60\tIN\tALIAS\tapp.example.net.\n\
         a\t\tIN\tA\t192.0.2.1\n\
         b.a\t\tIN\tA\t192.0.2.2\n\
         www\t\tIN\tCNAME\texample.com.\n\
         \n\
         ; Records that could not be exported:\n\
         ; \"bad name\" 300 A \"192.0.2.3\\n@ A 192.0.2.4\": \"name \\\"bad name\\\": label \\\"bad name\\\" has ' '; use letters, digits, '-' and '_'\"\n"
    );
    let back = ok("example.com", &text);
    assert_eq!(back.records.len(), 5);
    assert!(back.warnings.is_empty());
}

#[test]
fn record_lines_stand_alone() {
    let recs = [
        Record {
            name: "www",
            rtype: rtype::TXT,
            ttl: 300,
            data: "v=spf1 -all",
        },
        Record {
            name: "",
            rtype: rtype::MX,
            ttl: 3600,
            data: "10 mail.example.com.",
        },
        Record {
            name: "bad name",
            rtype: rtype::A,
            ttl: 300,
            data: "192.0.2.3",
        },
    ];
    let lines = record_lines("Example.com.", &recs);
    assert_eq!(
        lines,
        [
            "example.com.\t3600\tIN\tMX\t10 mail.example.com.",
            "www.example.com.\t300\tIN\tTXT\t\"v=spf1 -all\"",
            "; \"bad name\" 300 A \"192.0.2.3\": \"name \\\"bad name\\\": label \\\"bad name\\\" has ' '; use letters, digits, '-' and '_'\"",
        ]
    );
    // Each line reads back on its own, in any zone file of the zone.
    for line in &lines[..2] {
        let z = ok("example.com", line);
        assert_eq!(z.records.len(), 1, "{line}");
    }
}

#[test]
fn byte_order_mark() {
    let z = ok(
        "example.com",
        "\u{feff}$ORIGIN example.com.\r\n$TTL 300\r\n@ A 192.0.2.1\r\n",
    );
    assert_eq!(rows(&z.records), ["@ 300 A 192.0.2.1"]);
    assert_eq!(z.records[0].line, 3);
}

#[test]
fn canonical_spellings() {
    for (t, data, want) in [
        (rtype::MX, "10 mail.example.com", "10 mail.example.com."),
        (TYPE_ALIAS, "app.example.net", "app.example.net."),
        (rtype::TXT, "\"a\" \"b\"", "ab"),
        (rtype::TXT, "\"\"", "\"\""),
        (rtype::CAA, "0 issue x", "0 issue \"x\""),
    ] {
        assert_eq!(canonical_data(t, data).as_deref(), Ok(want));
    }
    assert!(canonical_data(rtype::A, "x").is_err());
}
