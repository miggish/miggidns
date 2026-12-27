use super::{zones::DROP_WINDOW_SECS, *};
use crate::pb::{Record, SyncUpdate, UpdateType, Zone as PZone};

/// The schema of the dns.db on deployed nodes.
const DEPLOYED: &str = r#"
CREATE TABLE "records" ( "id" varchar PRIMARY KEY, "name" varchar, "zone_name" varchar, "type" integer, "data" varchar, "ttl" integer, FOREIGN KEY ("zone_name") REFERENCES "zones" ("name") ON DELETE CASCADE );
CREATE TABLE "zones"  ("name" varchar NOT NULL PRIMARY KEY,"serial" integer NOT NULL DEFAULT 0,`refresh` integer DEFAULT 0,`retry` integer DEFAULT 0,`expire` integer DEFAULT 0, `min_ttl` integer DEFAULT 0);"#;
/// A zone database without min_ttl, as older nodes created it.
const FRESH: &str = r#"
CREATE TABLE "zones" ( "name" varchar NOT NULL PRIMARY KEY, "serial" integer NOT NULL DEFAULT 0, "refresh" integer NOT NULL DEFAULT 86400, "retry" integer NOT NULL DEFAULT 10, "expire" integer NOT NULL DEFAULT 1209600 );
CREATE TABLE "records" ( "id" varchar PRIMARY KEY, "name" varchar, "zone_name" varchar, "type" integer, "data" varchar, "ttl" integer, FOREIGN KEY ("zone_name") REFERENCES "zones" ("name") ON DELETE CASCADE );"#;

struct TempDir(std::path::PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp() -> TempDir {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "miggidns-db-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    TempDir(d)
}

/// An applier on a file with the given schema; None: one connect creates.
fn applier(dir: &TempDir, schema: Option<&str>) -> Applier {
    let path = dir.0.join("dns.db");
    if let Some(s) = schema {
        Connection::open(&path).unwrap().execute_batch(s).unwrap();
    }
    Applier::new(connect(&path, schema.is_none()).unwrap()).unwrap()
}

fn for_schemas(f: impl Fn(Applier)) {
    for schema in [Some(DEPLOYED), Some(FRESH), None] {
        let d = temp();
        f(applier(&d, schema));
    }
}

fn rec(id: &str, name: &str, t: u32, data: &str) -> Record {
    Record {
        update_type: UpdateType::Add as i32,
        id: id.into(),
        name: name.into(),
        r#type: t,
        ttl: 300,
        data: data.into(),
        ..Record::default()
    }
}

fn zone(name: &str, serial: u32, records: Vec<Record>) -> PZone {
    PZone {
        update_type: UpdateType::Add as i32,
        name: name.into(),
        serial,
        records,
        ..Default::default()
    }
}

fn snapshot(zones: Vec<PZone>) -> SyncUpdate {
    SyncUpdate {
        zones,
        full: true,
        ..Default::default()
    }
}

fn update(zones: Vec<PZone>) -> SyncUpdate {
    SyncUpdate {
        zones,
        ..Default::default()
    }
}

fn remove_zone(name: &str) -> SyncUpdate {
    update(vec![PZone {
        update_type: UpdateType::Remove as i32,
        name: name.into(),
        ..Default::default()
    }])
}

/// The database as lines: records (id zone name type data), then zones.
fn dump(a: &Applier) -> String {
    let mut lines = Vec::new();
    let mut st = a
        .conn
        .prepare("SELECT id, zone_name, name, type, data FROM records ORDER BY id")
        .unwrap();
    let rows = st
        .query_map([], |r| {
            Ok(format!(
                "{} {} {} {} {}",
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?
            ))
        })
        .unwrap();
    lines.extend(rows.map(|r| r.unwrap()));
    let mut st = a
        .conn
        .prepare("SELECT name, serial FROM zones ORDER BY name")
        .unwrap();
    let rows = st
        .query_map([], |r| {
            Ok(format!(
                "zone {} {}",
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?
            ))
        })
        .unwrap();
    lines.extend(rows.map(|r| r.unwrap()));
    lines.join("\n")
}

#[test]
fn snapshot_replaces_everything_and_updates_apply() {
    for_schemas(|mut a| {
        a.apply(&snapshot(vec![zone(
            "old.net",
            1,
            vec![rec("x", "x", 1, "192.0.2.9")],
        )]))
        .unwrap();
        assert_eq!(
            a.apply(&snapshot(vec![zone(
                "example.com",
                1,
                vec![rec("r1", "www", 1, "192.0.2.1")]
            )]))
            .unwrap(),
            Touched::All
        );
        assert_eq!(
            dump(&a),
            "r1 example.com www 1 192.0.2.1\nzone example.com 1"
        );

        let mut del = rec("r1", "", 0, "");
        del.update_type = UpdateType::Remove as i32;
        let t = a
            .apply(&update(vec![zone(
                "example.com",
                2,
                vec![rec("r2", "mail", 1, "192.0.2.2"), del],
            )]))
            .unwrap();
        assert_eq!(t, Touched::Zones(vec!["example.com".into()]));
        // Idempotent: the same update again changes nothing.
        a.apply(&update(vec![zone(
            "example.com",
            2,
            vec![rec("r2", "mail", 1, "192.0.2.2")],
        )]))
        .unwrap();
        assert_eq!(
            dump(&a),
            "r2 example.com mail 1 192.0.2.2\nzone example.com 2"
        );
        // The serial never goes back; an update creates a missing zone.
        a.apply(&update(vec![
            zone("example.com", 1, vec![]),
            zone("new.org", 5, vec![]),
        ]))
        .unwrap();
        assert_eq!(
            dump(&a),
            "r2 example.com mail 1 192.0.2.2\nzone example.com 2\nzone new.org 5"
        );
    });
}

/// A serial that wraps around moves forwards, as secondaries see it.
#[test]
fn serials_wrap() {
    let d = temp();
    let mut a = applier(&d, Some(DEPLOYED));
    a.apply(&snapshot(vec![zone("example.com", u32::MAX - 1, vec![])]))
        .unwrap();
    for (sent, stored) in [
        (u32::MAX, u32::MAX),
        (0, 0),
        (u32::MAX, 0),
        (2026122700, 2026122700),
        (2026122699, 2026122700),
        (4026122700, 4026122700),
        (5, 5),
    ] {
        a.apply(&update(vec![zone("example.com", sent, vec![])]))
            .unwrap();
        assert_eq!(dump(&a), format!("zone example.com {stored}"), "{sent}");
    }
}

#[test]
fn timers_kept_on_zero() {
    let d = temp();
    let mut a = applier(&d, Some(DEPLOYED));
    let z = PZone {
        refresh: 100,
        retry: 200,
        expire: 300,
        minimum_ttl: 400,
        ..zone("example.com", 1, vec![])
    };
    a.apply(&snapshot(vec![z])).unwrap();
    a.apply(&update(vec![PZone {
        update_type: UpdateType::Update as i32,
        retry: 222,
        ..zone("example.com", 2, vec![])
    }]))
    .unwrap();
    let row: (i64, i64, i64, i64, i64) = a
        .conn
        .query_row(
            "SELECT serial, refresh, retry, expire, min_ttl FROM zones",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(row, (2, 100, 222, 300, 400));
}

#[test]
fn names_normalized() {
    let d = temp();
    let mut a = applier(&d, Some(DEPLOYED));
    a.apply(&snapshot(vec![zone(
        "Example.COM.",
        1,
        vec![
            rec("a", "@", 1, "192.0.2.1"),
            rec("b", "WWW", 1, "192.0.2.2"),
            rec("c", "mail.example.com.", 1, "192.0.2.3"),
            rec("d", "example.com.", 16, "apex"),
        ],
    )]))
    .unwrap();
    assert_eq!(
        dump(&a),
        "a example.com  1 192.0.2.1\nb example.com www 1 192.0.2.2\nc example.com mail 1 192.0.2.3\nd example.com  16 apex\nzone example.com 1"
    );
}

#[test]
fn bad_update_is_atomic_and_keeps_position() {
    let d = temp();
    let mut a = applier(&d, Some(DEPLOYED));
    let mut s = snapshot(vec![zone(
        "example.com",
        1,
        vec![rec("r1", "www", 1, "192.0.2.1")],
    )]);
    s.seq = 3;
    s.hash = b"h3".to_vec();
    a.apply(&s).unwrap();
    let mut bad = snapshot(vec![zone(
        "example.com",
        2,
        vec![
            rec("r2", "mail", 1, "192.0.2.2"),
            rec("bad", "x", 70000, ""),
        ],
    )]);
    bad.seq = 4;
    assert!(a.apply(&bad).is_err());
    assert_eq!(
        dump(&a),
        "r1 example.com www 1 192.0.2.1\nzone example.com 1"
    );
    assert_eq!(
        a.position().unwrap(),
        Position {
            seq: 3,
            hash: b"h3".to_vec()
        }
    );

    // An update without a seq clears it.
    a.apply(&update(vec![zone("example.com", 3, vec![])]))
        .unwrap();
    assert_eq!(a.position().unwrap(), Position::default());
}

#[test]
fn orphans_removed_by_snapshot() {
    let d = temp();
    let mut a = applier(&d, Some(DEPLOYED));
    a.conn.execute_batch("PRAGMA foreign_keys = 0; INSERT INTO records (id, name, zone_name, type, data, ttl) VALUES ('o', 'x', 'gone.net', 1, '192.0.2.1', 300); PRAGMA foreign_keys = 1;").unwrap();
    a.apply(&snapshot(vec![zone("example.com", 1, vec![])]))
        .unwrap();
    assert_eq!(dump(&a), "zone example.com 1");
}

/// The test clock.
const T0: i64 = 1_800_000_000;

/// An applier over the established zones z0.net .. z{n-1}.net, each
/// with the record "r{i}", synced two windows before T0; its clock is
/// at T0.
fn established(d: &TempDir, n: usize) -> Applier {
    let mut a = applier(d, Some(DEPLOYED));
    a.now = Some(T0 - 2 * DROP_WINDOW_SECS);
    a.apply(&snapshot(
        (0..n)
            .map(|i| {
                zone(
                    &format!("z{i}.net"),
                    1,
                    vec![rec(&format!("r{i}"), "www", 1, "192.0.2.1")],
                )
            })
            .collect(),
    ))
    .unwrap();
    a.now = Some(T0);
    a
}

fn zone_names(a: &Applier) -> Vec<String> {
    let mut st = a
        .conn
        .prepare("SELECT name FROM zones ORDER BY name")
        .unwrap();
    st.query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn held_names(a: &Applier) -> Vec<String> {
    a.held().unwrap().into_iter().map(|(n, _)| n).collect()
}

fn at(seq: u64, u: SyncUpdate) -> SyncUpdate {
    SyncUpdate { seq, ..u }
}

/// A tenant of a shared pool creating and deleting more zones than the
/// pool had: none of them established, so no mass drop.
#[test]
fn removing_zones_just_added_is_no_mass_drop() {
    let d = temp();
    let mut a = established(&d, 10);
    let before = zone_names(&a);
    let mut seq = 0;
    for i in 0..12 {
        seq += 1;
        a.apply(&at(
            seq,
            update(vec![zone(&format!("t{i}.org"), 1, vec![])]),
        ))
        .unwrap();
    }
    for i in 0..12 {
        seq += 1;
        a.apply(&at(seq, remove_zone(&format!("t{i}.org"))))
            .unwrap();
    }
    assert_eq!(zone_names(&a), before);
    assert_eq!(a.position().unwrap().seq, seq);
}

/// Deleting three of five zones is housekeeping, not a mass drop.
#[test]
fn cleanup_of_a_few_zones_applies() {
    let d = temp();
    let mut a = established(&d, 5);
    for i in 0..3 {
        a.apply(&remove_zone(&format!("z{i}.net"))).unwrap();
    }
    assert_eq!(zone_names(&a), ["z3.net", "z4.net"]);
}

/// A snapshot without most established zones applies, except that
/// those zones stay until they are released; later changes apply.
#[test]
fn snapshot_without_most_zones_holds_them_and_applies_the_rest() {
    let d = temp();
    let mut a = established(&d, 20);
    let s = at(
        7,
        snapshot(vec![
            zone(
                "z0.net",
                2,
                vec![
                    rec("r0", "www", 1, "192.0.2.1"),
                    rec("n0", "mail", 1, "192.0.2.2"),
                ],
            ),
            zone("z1.net", 1, vec![rec("r1", "www", 1, "192.0.2.1")]),
            zone("new.net", 1, vec![]),
        ]),
    );
    a.apply(&s).unwrap();
    assert_eq!(a.position().unwrap().seq, 7);
    assert_eq!(zone_names(&a).len(), 21, "{:?}", zone_names(&a));
    assert!(dump(&a).contains("n0 z0.net mail 1 192.0.2.2"));
    assert!(dump(&a).contains("r5 z5.net www 1 192.0.2.1"));
    a.apply(&at(
        8,
        update(vec![zone(
            "z1.net",
            2,
            vec![rec("n1", "mail", 1, "192.0.2.3")],
        )]),
    ))
    .unwrap();
    assert!(dump(&a).contains("n1 z1.net mail 1 192.0.2.3"));
    assert_eq!(held_names(&a).len(), 18);

    // The same snapshot again holds nothing new; one that has a held
    // zone again replaces it.
    a.apply(&s).unwrap();
    let mut back = s.clone();
    back.zones
        .push(zone("z5.net", 3, vec![rec("n5", "x", 1, "192.0.2.5")]));
    a.apply(&back).unwrap();
    assert_eq!(held_names(&a).len(), 17);
    assert!(dump(&a).contains("n5 z5.net x 1 192.0.2.5"));
    assert!(!dump(&a).contains("r5 z5.net"));

    // Not before the hold is over.
    a.now = Some(T0 + DROP_HOLD_SECS - 1);
    assert!(a.release_held().unwrap().is_empty());
    a.now = Some(T0 + DROP_HOLD_SECS);
    assert_eq!(a.release_held().unwrap().len(), 17);
    assert_eq!(zone_names(&a), ["new.net", "z0.net", "z1.net", "z5.net"]);
    assert!(!dump(&a).contains("r6 "));
}

/// A change removing most established zones applies except for those
/// removals, and the log goes on.
#[test]
fn log_mass_removal_is_held_and_sync_goes_on() {
    use crate::dnssec::testkeys::keyset;
    let d = temp();
    let mut a = established(&d, 20);
    a.apply_with_keys(
        &update(vec![PZone {
            keys: Some(pb::ZoneKeysRef { version: 5 }),
            ..zone("z3.net", 2, vec![])
        }]),
        &[keyset("z3.net", 5)],
    )
    .unwrap();
    let mut u = update(vec![zone(
        "z19.net",
        2,
        vec![rec("n19", "mail", 1, "192.0.2.9")],
    )]);
    for i in 0..11 {
        u.zones.extend(remove_zone(&format!("z{i}.net")).zones);
    }
    a.apply(&at(5, u)).unwrap();
    assert_eq!(a.position().unwrap().seq, 5);
    assert_eq!(zone_names(&a).len(), 20);
    assert!(dump(&a).contains("n19 z19.net mail 1 192.0.2.9"));
    assert_eq!(held_names(&a).len(), 11);
    // A held zone stays signed.
    assert_eq!(stored_keys(&a), [("z3.net".into(), 5)]);

    // Further removals are held too; a restart remembers.
    a.apply(&at(6, remove_zone("z11.net"))).unwrap();
    drop(a);
    let mut a = Applier::new(connect(&d.0.join("dns.db"), false).unwrap()).unwrap();
    a.now = Some(T0 + 60);
    a.apply(&at(7, remove_zone("z12.net"))).unwrap();
    assert_eq!(held_names(&a).len(), 13);

    // Published again: the ADD's content replaces the old one.
    a.apply(&at(
        8,
        update(vec![zone(
            "z0.net",
            9,
            vec![rec("x0", "new", 1, "192.0.2.7")],
        )]),
    ))
    .unwrap();
    assert!(dump(&a).contains("x0 z0.net new 1 192.0.2.7"));
    assert!(!dump(&a).contains("r0 z0.net"));
    assert_eq!(held_names(&a).len(), 12);

    // --allow-zone-drop releases them at once.
    a.allow_zone_drop = true;
    assert_eq!(a.release_held().unwrap().len(), 12);
    assert_eq!(zone_names(&a).len(), 8);
    assert!(stored_keys(&a).is_empty());
}

/// Removals count over the window; an hour later they no longer do.
#[test]
fn log_removals_count_within_the_window() {
    let d = temp();
    let mut a = established(&d, 20);
    for i in 0..10 {
        a.apply(&remove_zone(&format!("z{i}.net"))).unwrap();
    }
    assert!(held_names(&a).is_empty());
    a.apply(&remove_zone("z10.net")).unwrap();
    assert_eq!(held_names(&a), ["z10.net"]);
    // Removed and added again within the window: no loss.
    a.apply(&update(vec![zone("z0.net", 2, vec![])])).unwrap();
    a.apply(&remove_zone("z0.net")).unwrap();
    assert_eq!(held_names(&a), ["z10.net"]);
    a.now = Some(T0 + DROP_WINDOW_SECS + 1);
    a.apply(&remove_zone("z11.net")).unwrap();
    assert_eq!(held_names(&a), ["z10.net"]);
    assert!(!zone_names(&a).iter().any(|i| i == "z11.net"));
}

#[test]
fn log_zone_drop_allowed() {
    let d = temp();
    let mut a = established(&d, 20);
    a.allow_zone_drop = true;
    for i in 0..20 {
        a.apply(&remove_zone(&format!("z{i}.net"))).unwrap();
    }
    assert_eq!(dump(&a), "");
    assert!(held_names(&a).is_empty());
}

/// Keys are needed by what the zone has at that point of the batch, not
/// by what is stored before it: removed and published again with the
/// same version, a zone stays signed.
#[test]
fn batch_key_needs_follow_the_batch() {
    use crate::dnssec::testkeys::keyset;
    let d = temp();
    let mut a = established(&d, 2);
    let signed = |v| PZone {
        keys: Some(pb::ZoneKeysRef { version: v }),
        ..zone("z0.net", 2, vec![rec("r0", "www", 1, "192.0.2.1")])
    };
    a.apply_with_keys(&update(vec![signed(5)]), &[keyset("z0.net", 5)])
        .unwrap();
    // What Syncer does: fetch what keys_needed names, then apply.
    let apply = |a: &mut Applier, batch: &[SyncUpdate]| {
        let needed = a.keys_needed(batch).unwrap();
        let keys: Vec<_> = needed.iter().map(|z| keyset(z, 5)).collect();
        a.apply_all(batch, &keys).unwrap();
        needed
    };
    let needed = apply(&mut a, &[remove_zone("z0.net"), update(vec![signed(5)])]);
    assert_eq!(needed, ["z0.net"]);
    assert_eq!(stored_keys(&a), [("z0.net".into(), 5)]);

    // Unchanged versions fetch nothing, in a snapshot too; a snapshot
    // that leaves a zone out and a later update that brings it back do.
    assert!(apply(&mut a, &[update(vec![signed(5)])]).is_empty());
    assert!(
        apply(
            &mut a,
            &[snapshot(vec![signed(5), zone("z1.net", 1, vec![])])]
        )
        .is_empty()
    );
    let needed = apply(
        &mut a,
        &[
            snapshot(vec![zone("z1.net", 1, vec![])]),
            update(vec![signed(5)]),
        ],
    );
    assert_eq!(needed, ["z0.net"]);
    assert_eq!(stored_keys(&a), [("z0.net".into(), 5)]);
}

/// Several updates in one transaction: all or none.
#[test]
fn batch_applies_in_one_transaction() {
    let d = temp();
    let mut a = established(&d, 2);
    let batch = [
        at(
            1,
            update(vec![zone(
                "z0.net",
                2,
                vec![rec("b1", "a", 1, "192.0.2.1")],
            )]),
        ),
        at(2, remove_zone("z1.net")),
        at(
            3,
            update(vec![zone("n.net", 1, vec![rec("b2", "b", 1, "192.0.2.2")])]),
        ),
    ];
    let applied = a.apply_all(&batch, &[]).unwrap();
    assert_eq!(
        applied.touched,
        Touched::Zones(vec!["n.net".into(), "z0.net".into(), "z1.net".into()])
    );
    assert_eq!(a.position().unwrap().seq, 3);
    assert_eq!(zone_names(&a), ["n.net", "z0.net"]);

    let before = dump(&a);
    let bad = [
        at(
            4,
            update(vec![zone(
                "z0.net",
                3,
                vec![rec("b3", "c", 1, "192.0.2.3")],
            )]),
        ),
        at(
            5,
            update(vec![zone("n.net", 2, vec![rec("bad", "x", 70000, "")])]),
        ),
    ];
    assert!(a.apply_all(&bad, &[]).is_err());
    assert_eq!(dump(&a), before);
    assert_eq!(a.position().unwrap().seq, 3);
}

#[test]
fn first_snapshot_never_refused() {
    let d = temp();
    let mut a = applier(&d, Some(DEPLOYED));
    a.apply(&snapshot(vec![])).unwrap();
}

#[test]
fn index_reads_every_schema() {
    for_schemas(|mut a| {
        a.apply(&snapshot(vec![zone(
            "example.com",
            4,
            vec![rec("r1", "www", 1, "192.0.2.1")],
        )]))
        .unwrap();
        let idx = load_index(&a.conn).unwrap();
        assert_eq!(idx.record_count(), 1);
        let z = idx.zones.values().next().unwrap();
        assert_eq!((z.serial, &*z.text), (4, "example.com"));
        let built = load_zones(&a.conn, &["example.com".into(), "gone.net".into()]).unwrap();
        assert!(built[0].1.is_some() && built[1].1.is_none());
    });
}

/// A database written by a binary from before zone settings and health
/// checks loses its sync position on the first open by this one (so
/// the next sync is a snapshot that brings what the old binary
/// dropped); once upgraded, it keeps it.
#[test]
fn upgrade_forgets_the_sync_position() {
    let pos = |seq| Position {
        seq,
        hash: b"h".to_vec(),
    };
    let at = |seq| SyncUpdate {
        seq,
        hash: b"h".to_vec(),
        ..update(vec![zone("example.com", 1, vec![])])
    };
    // What an old binary leaves: its tables, a position, no new ones.
    let old = |d: &TempDir, missing: &str| {
        let path = d.0.join("dns.db");
        {
            let mut a = applier(d, Some(DEPLOYED));
            a.apply(&at(7)).unwrap();
            assert_eq!(a.position().unwrap(), pos(7));
        }
        let c = Connection::open(&path).unwrap();
        c.execute_batch(missing).unwrap();
        path
    };
    for missing in [
        "DROP TABLE zone_settings",
        "DROP TABLE health_checks",
        "DROP TABLE health_states",
        "ALTER TABLE records DROP COLUMN health_check",
        "ALTER TABLE records DROP COLUMN weight; ALTER TABLE records DROP COLUMN health_check; DROP TABLE zone_settings; DROP TABLE health_checks; DROP TABLE health_states",
    ] {
        let d = temp();
        let path = old(&d, missing);
        let mut a = Applier::new(connect(&path, false).unwrap()).unwrap();
        assert_eq!(a.position().unwrap(), Position::default(), "{missing}");
        // Upgraded: a position set now survives reopening.
        a.apply(&at(8)).unwrap();
        drop(a);
        let a = Applier::new(connect(&path, false).unwrap()).unwrap();
        assert_eq!(a.position().unwrap(), pos(8), "{missing}");
    }
}

#[test]
fn connect_refuses_missing_file_and_tables() {
    let d = temp();
    assert!(connect(&d.0.join("nope.db"), false).is_err());
    let p = d.0.join("empty.db");
    Connection::open(&p)
        .unwrap()
        .execute_batch("CREATE TABLE x (y)")
        .unwrap();
    assert!(connect(&p, false).unwrap_err().contains("missing table"));
}

fn signed(name: &str, version: u64) -> PZone {
    PZone {
        keys: Some(pb::ZoneKeysRef { version }),
        ..zone(name, 1, vec![])
    }
}

fn stored_keys(a: &Applier) -> Vec<(String, i64)> {
    let mut st = a
        .conn
        .prepare("SELECT zone_name, version FROM zone_keys ORDER BY zone_name")
        .unwrap();
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn key_sets_follow_the_log() {
    use crate::dnssec::testkeys::keyset;
    let d = temp();
    let mut a = applier(&d, None);
    a.allow_zone_drop = true;

    let snap = snapshot(vec![
        signed("a.net", 5),
        signed("b.net", 0),
        zone("c.net", 1, vec![]),
    ]);
    assert_eq!(
        a.keys_needed(std::slice::from_ref(&snap)).unwrap(),
        ["a.net"]
    );
    a.apply_with_keys(&snap, &[keyset("a.net", 5)]).unwrap();
    assert_eq!(stored_keys(&a), [("a.net".into(), 5)]);
    assert!(
        a.keys_needed(std::slice::from_ref(&snap))
            .unwrap()
            .is_empty()
    );
    let built = load_zones(&a.conn, &["a.net".into(), "c.net".into()]).unwrap();
    assert!(built[0].1.as_ref().unwrap().signing.is_some());
    assert!(built[1].1.as_ref().unwrap().signing.is_none());

    // A record change says nothing about keys.
    let u = update(vec![zone(
        "a.net",
        2,
        vec![rec("r", "www", 1, "192.0.2.1")],
    )]);
    assert!(a.keys_needed(std::slice::from_ref(&u)).unwrap().is_empty());
    a.apply(&u).unwrap();
    assert_eq!(stored_keys(&a), [("a.net".into(), 5)]);

    // The control plane may hand out a newer set than asked for.
    let u = update(vec![signed("a.net", 6)]);
    assert_eq!(a.keys_needed(std::slice::from_ref(&u)).unwrap(), ["a.net"]);
    a.apply_with_keys(&u, &[keyset("a.net", 7)]).unwrap();
    assert_eq!(stored_keys(&a), [("a.net".into(), 7)]);

    // A set that does not load is refused with the whole update.
    let pos = a.position().unwrap();
    let mut bad = keyset("a.net", 8);
    bad.zsk.as_mut().unwrap().private_key[3] ^= 1;
    let u = SyncUpdate {
        seq: 99,
        ..update(vec![signed("a.net", 8), zone("d.net", 1, vec![])])
    };
    assert!(a.apply_with_keys(&u, &[bad]).is_err());
    assert_eq!(a.position().unwrap(), pos);
    assert_eq!(stored_keys(&a), [("a.net".into(), 7)]);

    // Version 0 and removals drop the set; so does a snapshot without it.
    a.apply_with_keys(&update(vec![signed("b.net", 3)]), &[keyset("b.net", 3)])
        .unwrap();
    a.apply(&update(vec![signed("a.net", 0)])).unwrap();
    assert_eq!(stored_keys(&a), [("b.net".into(), 3)]);
    a.apply(&remove_zone("b.net")).unwrap();
    assert!(stored_keys(&a).is_empty());
    a.apply_with_keys(&update(vec![signed("c.net", 4)]), &[keyset("c.net", 4)])
        .unwrap();
    a.apply(&snapshot(vec![
        zone("a.net", 1, vec![]),
        zone("c.net", 1, vec![]),
    ]))
    .unwrap();
    assert!(stored_keys(&a).is_empty(), "snapshot without a version");
    a.apply_with_keys(&update(vec![signed("c.net", 4)]), &[keyset("c.net", 4)])
        .unwrap();
    a.apply(&snapshot(vec![zone("a.net", 1, vec![])])).unwrap();
    assert!(stored_keys(&a).is_empty(), "zone gone from the snapshot");

    // Sets for zones the node does not have are not stored.
    a.apply_with_keys(&update(vec![]), &[keyset("x.net", 1)])
        .unwrap();
    assert!(stored_keys(&a).is_empty());
}

fn check(id: &str, target: &str, t: UpdateType) -> pb::HealthCheck {
    pb::HealthCheck {
        update_type: t as i32,
        id: id.into(),
        kind: "tcp".into(),
        target: target.into(),
        interval: 30,
        timeout: 5,
        threshold: 2,
        ..Default::default()
    }
}

fn state(id: &str, healthy: bool) -> pb::HealthState {
    pb::HealthState {
        check_id: id.into(),
        healthy,
    }
}

/// The stored checks as (id, target), and the unhealthy ones.
fn health(a: &Applier) -> (Vec<(String, String)>, Vec<String>) {
    let checks = health_checks(&a.conn)
        .unwrap()
        .into_iter()
        .map(|c| (c.id, c.target))
        .collect();
    let mut down: Vec<String> = unhealthy_checks(&a.conn)
        .unwrap()
        .into_iter()
        .map(String::from)
        .collect();
    down.sort();
    (checks, down)
}

/// A snapshot replaces checks and states, a change upserts and removes
/// them (a removed check's state too); they survive reopening the
/// database, for every schema.
#[test]
fn health_checks_and_states_apply_and_persist() {
    let c = |id: &str, target: &str| (id.to_string(), target.to_string());
    for schema in [Some(DEPLOYED), Some(FRESH), None] {
        let d = temp();
        let mut a = applier(&d, schema);
        a.apply(&SyncUpdate {
            health_checks: vec![
                check("c1", "192.0.2.1:80", UpdateType::Add),
                check("c2", "192.0.2.2:80", UpdateType::Add),
            ],
            health_states: vec![state("c1", false), state("c2", true), state("cx", false)],
            ..snapshot(vec![zone("example.com", 1, vec![])])
        })
        .unwrap();
        assert_eq!(
            health(&a),
            (
                vec![c("c1", "192.0.2.1:80"), c("c2", "192.0.2.2:80")],
                vec!["c1".to_string(), "cx".to_string()]
            )
        );
        assert!(db_changed_only_health(&mut a));

        let mut gone = check("c1", "", UpdateType::Remove);
        gone.kind.clear();
        a.apply(&SyncUpdate {
            health_checks: vec![
                gone,
                check("c2", "192.0.2.22:80", UpdateType::Update),
                check("c3", "192.0.2.3:80", UpdateType::Add),
            ],
            health_states: vec![state("c3", false), state("cx", true)],
            ..update(vec![])
        })
        .unwrap();
        let want = (
            vec![c("c2", "192.0.2.22:80"), c("c3", "192.0.2.3:80")],
            vec!["c3".to_string()],
        );
        assert_eq!(health(&a), want);
        // Stored as ADD, whatever the update said.
        assert!(
            health_checks(&a.conn)
                .unwrap()
                .iter()
                .all(|c| c.update_type == UpdateType::Add as i32)
        );
        drop(a);
        let mut a = Applier::new(connect(&d.0.join("dns.db"), false).unwrap()).unwrap();
        assert_eq!(health(&a), want);
        // A snapshot without any clears them.
        a.apply(&snapshot(vec![zone("example.com", 2, vec![])]))
            .unwrap();
        assert_eq!(health(&a), (vec![], vec![]));
    }
}

/// An update of only health states touches no zone.
fn db_changed_only_health(a: &mut Applier) -> bool {
    a.apply(&SyncUpdate {
        health_states: vec![state("c2", true)],
        ..update(vec![])
    })
    .unwrap()
        == Touched::Zones(vec![])
}

/// Weights and checks of records are stored and make pool RRsets in
/// the index; plain records stay plain.
#[test]
fn record_weights_and_checks_reach_the_index() {
    for schema in [Some(DEPLOYED), Some(FRESH), None] {
        let d = temp();
        let mut a = applier(&d, schema);
        let pooled = |id: &str, data: &str, weight: u32, check: &str| Record {
            weight,
            health_check: check.into(),
            ..rec(id, "www", 1, data)
        };
        a.apply(&snapshot(vec![zone(
            "example.com",
            1,
            vec![
                pooled("r1", "192.0.2.1", 1, "c1"),
                pooled("r2", "192.0.2.2", 3, ""),
                rec("r3", "mail", 1, "192.0.2.3"),
            ],
        )]))
        .unwrap();
        let pool_of = |a: &Applier, name: &str| {
            let idx = load_index(&a.conn).unwrap();
            let z = idx.zones.values().next().unwrap().clone();
            let rel = crate::wire::Name::from_text_raw(name).unwrap();
            let b = rel.as_bytes();
            let node = z.node(&b[..b.len() - 1]).unwrap();
            let set = z.find_set(node, 1).unwrap();
            z.pool(set).map(<[_]>::to_vec)
        };
        assert_eq!(
            pool_of(&a, "www"),
            Some(vec![
                crate::zone::Member {
                    weight: 1,
                    check: Some("c1".into())
                },
                crate::zone::Member {
                    weight: 3,
                    check: None
                },
            ])
        );
        assert_eq!(pool_of(&a, "mail"), None);
        // An update that takes weight and check away makes it plain.
        a.apply(&update(vec![zone(
            "example.com",
            2,
            vec![
                rec("r1", "www", 1, "192.0.2.1"),
                rec("r2", "www", 1, "192.0.2.2"),
            ],
        )]))
        .unwrap();
        assert_eq!(pool_of(&a, "www"), None);
    }
}

/// The settings each zone of the index has: (zone, expired, key).
fn index_settings(a: &Applier) -> Vec<(String, bool, Option<String>)> {
    let idx = load_index(&a.conn).unwrap();
    let mut v: Vec<_> = idx
        .zones
        .values()
        .filter_map(|z| {
            let s = z.settings.as_deref()?;
            Some((
                z.text.to_string(),
                s.expired,
                s.transfer_key.as_deref().map(String::from),
            ))
        })
        .collect();
    v.sort();
    v
}

/// Settings present replace a zone's, absent in a change leave them,
/// absent in a snapshot reset them; they go with the zone and survive
/// reopening the database.
#[test]
fn zone_settings_apply_and_persist() {
    let with = |name: &str, expired: bool, key: &str| PZone {
        settings: Some(pb::ZoneSettings {
            expired,
            transfer_allow: vec!["192.0.2.0/24".into()],
            transfer_key_name: key.into(),
            notify_from: vec!["203.0.113.5".into()],
        }),
        ..zone(
            name,
            1,
            vec![rec(&format!("{name}-r"), "www", 1, "192.0.2.1")],
        )
    };
    let s = |z: &str, e: bool, k: Option<&str>| (z.to_string(), e, k.map(String::from));
    for schema in [Some(DEPLOYED), Some(FRESH), None] {
        let d = temp();
        let mut a = applier(&d, schema);
        a.apply(&snapshot(vec![
            with("a.net", false, "k1."),
            with("b.net", true, ""),
            zone("c.net", 1, vec![]),
        ]))
        .unwrap();
        assert_eq!(
            index_settings(&a),
            [s("a.net", false, Some("k1.")), s("b.net", true, None)]
        );
        // A change without settings leaves them; with, replaces them.
        let t = a
            .apply(&update(vec![
                zone("a.net", 2, vec![]),
                with("b.net", false, "k2."),
                with("c.net", true, ""),
            ]))
            .unwrap();
        assert_eq!(
            t,
            Touched::Zones(vec!["a.net".into(), "b.net".into(), "c.net".into()])
        );
        assert_eq!(
            index_settings(&a),
            [
                s("a.net", false, Some("k1.")),
                s("b.net", false, Some("k2.")),
                s("c.net", true, None)
            ]
        );
        // Default settings in a change reset them.
        a.apply(&update(vec![PZone {
            settings: Some(pb::ZoneSettings::default()),
            ..zone("c.net", 2, vec![])
        }]))
        .unwrap();
        assert_eq!(index_settings(&a).len(), 2);
        // They survive reopening the database.
        drop(a);
        let a = Applier::new(connect(&d.0.join("dns.db"), false).unwrap()).unwrap();
        assert_eq!(
            index_settings(&a),
            [
                s("a.net", false, Some("k1.")),
                s("b.net", false, Some("k2."))
            ]
        );
        let built = load_zones(&a.conn, &["b.net".into()]).unwrap();
        let st = built[0].1.as_ref().unwrap().settings.as_deref().unwrap();
        assert!(st.transfer_allow.contains("192.0.2.9".parse().unwrap()));
        assert!(st.notify_from.contains("203.0.113.5".parse().unwrap()));
        let mut a = a;
        // Removing a zone drops its settings; one added again starts
        // from the defaults.
        a.apply(&remove_zone("b.net")).unwrap();
        a.apply(&update(vec![zone("b.net", 3, vec![])])).unwrap();
        assert_eq!(index_settings(&a), [s("a.net", false, Some("k1."))]);
        // A snapshot without settings resets them, and drops those of
        // zones it leaves out.
        a.apply(&snapshot(vec![zone("a.net", 3, vec![])])).unwrap();
        assert!(index_settings(&a).is_empty());
        let n: i64 = a
            .conn
            .query_row("SELECT COUNT(*) FROM zone_settings", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
    }
}
