//! Zone reads and writes. The applier owns the transaction for each batch.

use super::{ApplyError, schema::has_column};
use crate::{
    dnssec::Signing,
    pb,
    transfer::Settings,
    zone::{Index, RecordRow, Zone, ZoneRow},
};
use prost::Message;
use rusqlite::{Connection, OptionalExtension, params};
use std::{collections::HashSet, sync::Arc};
use tracing::{error, warn};

/// The zone-drop guard, against a control plane that lost its data or a node
/// synced from the wrong pool emptying the node at once. It counts removals
/// of established zones, those the node has had for at least the window:
/// when, over the last DROP_WINDOW_SECS, at least DROP_MINIMUM of them go and
/// that is more than half of them, further removals of established zones are
/// held back. Zones added within the window go without counting, so that one
/// tenant of a shared pool creating and deleting zones does not trip it.
///
/// Holding never stops sync: the rest of the update and every later change
/// apply, only the held zones stay (served as they were). A held zone goes
/// after DROP_HOLD_SECS, at a start with --allow-zone-drop, or when the log
/// or a snapshot brings it again (its new content replaces the old). Six
/// hours give an operator time to notice the loud log and stop a broken
/// control plane before nodes drop the zones.
pub(super) const DROP_WINDOW_SECS: i64 = 3600;
const DROP_MINIMUM: i64 = 10;
pub const DROP_HOLD_SECS: i64 = 6 * 3600;

/// The records of zone, without weights and health checks, in the order
/// the index reads them.
pub fn zone_records(conn: &Connection, zone: &str) -> Result<Vec<RecordRow>, String> {
    let mut st = conn
        .prepare_cached(
            "SELECT id, name, type, data, ttl FROM records WHERE zone_name = ? ORDER BY name, rowid",
        )
        .map_err(|e| e.to_string())?;
    let rows = st
        .query_map([zone], |r| {
            Ok(RecordRow {
                id: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                name: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                rtype: r
                    .get::<_, Option<i64>>(2)?
                    .unwrap_or(0)
                    .clamp(0, u16::MAX as i64) as u16,
                data: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                ttl: u32_of(r.get(4)?),
                ..RecordRow::default()
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
}

fn u32_of(v: Option<i64>) -> u32 {
    v.unwrap_or(0).clamp(0, u32::MAX as i64) as u32
}

/// Reads and builds every zone.
pub fn load_index(conn: &Connection) -> Result<Index, String> {
    let mut index = Index::default();
    for row in zone_rows(conn, None)? {
        if let Some(z) = build_zone(conn, &row)? {
            index.insert(z);
        }
    }
    Ok(index)
}

/// Builds the named zones; a name the database no longer has is None.
pub fn load_zones(
    conn: &Connection,
    names: &[String],
) -> Result<Vec<(String, Option<Zone>)>, String> {
    let mut out = Vec::new();
    for name in names {
        let rows = zone_rows(conn, Some(name))?;
        let z = match rows.first() {
            Some(row) => build_zone(conn, row)?,
            None => None,
        };
        out.push((name.clone(), z));
    }
    Ok(out)
}

/// The rows of every zone, or of the zone `only`.
pub fn zone_rows(conn: &Connection, only: Option<&str>) -> Result<Vec<ZoneRow>, String> {
    let min_ttl = if has_column(conn, "zones", "min_ttl").map_err(|e| e.to_string())? {
        "min_ttl"
    } else {
        "0"
    };
    let sql = format!(
        "SELECT name, serial, refresh, retry, expire, {min_ttl} FROM zones{}",
        if only.is_some() {
            " WHERE name = ?"
        } else {
            ""
        }
    );
    let mut st = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let map = |r: &rusqlite::Row| {
        Ok(ZoneRow {
            name: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
            serial: u32_of(r.get(1)?),
            refresh: u32_of(r.get(2)?),
            retry: u32_of(r.get(3)?),
            expire: u32_of(r.get(4)?),
            min_ttl: u32_of(r.get(5)?),
        })
    };
    let rows = match only {
        Some(n) => st.query_map([n], map),
        None => st.query_map([], map),
    }
    .map_err(|e| e.to_string())?;
    rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
}

fn build_zone(conn: &Connection, row: &ZoneRow) -> Result<Option<Zone>, String> {
    // The index on (zone_name, name) gives the order rows are read in.
    let mut st = conn
        .prepare_cached("SELECT id, name, type, data, ttl, weight, health_check FROM records WHERE zone_name = ? ORDER BY name, rowid")
        .map_err(|e| e.to_string())?;
    let mut records: Vec<RecordRow> = Vec::new();
    let mut rows = st.query([&row.name]).map_err(|e| e.to_string())?;
    while let Some(r) = rows.next().map_err(|e| e.to_string())? {
        let t: Option<i64> = r.get(2).map_err(|e| e.to_string())?;
        let id: String = r
            .get::<_, Option<String>>(0)
            .map_err(|e| e.to_string())?
            .unwrap_or_default();
        let Some(t) = t.filter(|t| (1..=u16::MAX as i64).contains(t)) else {
            warn!(zone = %row.name, id = %id, "Skipping record with an invalid type");
            continue;
        };
        records.push(RecordRow {
            id,
            name: r
                .get::<_, Option<String>>(1)
                .map_err(|e| e.to_string())?
                .unwrap_or_default(),
            rtype: t as u16,
            data: r
                .get::<_, Option<String>>(3)
                .map_err(|e| e.to_string())?
                .unwrap_or_default(),
            ttl: u32_of(r.get(4).map_err(|e| e.to_string())?),
            weight: u32_of(r.get(5).map_err(|e| e.to_string())?),
            health_check: r
                .get::<_, Option<String>>(6)
                .map_err(|e| e.to_string())?
                .unwrap_or_default(),
        });
    }
    let Some(mut z) = Zone::build(row, &mut records) else {
        warn!(zone = %row.name, "Skipping zone with an unusable name");
        return Ok(None);
    };
    z.signing = zone_signing(conn, &row.name)?;
    z.settings = zone_settings(conn, &row.name)?.map(Box::new);
    Ok(Some(z))
}

/// The stored settings of zone; None for the defaults. Settings that no
/// longer decode are logged and leave the defaults: no transfers, no
/// NOTIFY, served.
fn zone_settings(conn: &Connection, zone: &str) -> Result<Option<Settings>, String> {
    let mut st = conn
        .prepare_cached("SELECT settings FROM zone_settings WHERE zone_name = ?")
        .map_err(|e| e.to_string())?;
    let Some(blob) = st
        .query_row([zone], |r| r.get::<_, Vec<u8>>(0))
        .optional()
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    match pb::ZoneSettings::decode(blob.as_slice()) {
        Ok(s) => Ok(Settings::from_proto(zone, &s)),
        Err(e) => {
            error!(zone = %zone, err = %e, "Stored zone settings do not load; using the defaults");
            Ok(None)
        }
    }
}

/// Stores the settings an update brings for zone name: Some replaces them,
/// the defaults delete the row.
fn store_settings(
    tx: &Connection,
    name: &str,
    s: Option<&pb::ZoneSettings>,
) -> rusqlite::Result<()> {
    match s.filter(|s| **s != pb::ZoneSettings::default()) {
        Some(s) => tx.execute(
            "INSERT INTO zone_settings (zone_name, settings) VALUES (?, ?)
				ON CONFLICT (zone_name) DO UPDATE SET settings = excluded.settings",
            params![name, s.encode_to_vec()],
        )?,
        None => tx.execute("DELETE FROM zone_settings WHERE zone_name = ?", [name])?,
    };
    Ok(())
}

/// The stored key set of zone. One that no longer loads (checked when it
/// was stored) leaves the zone unsigned, logged.
fn zone_signing(conn: &Connection, zone: &str) -> Result<Option<Arc<Signing>>, String> {
    let mut st = conn
        .prepare_cached("SELECT keyset FROM zone_keys WHERE zone_name = ?")
        .map_err(|e| e.to_string())?;
    let Some(blob) = st
        .query_row([zone], |r| r.get::<_, Vec<u8>>(0))
        .optional()
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let s = match pb::ZoneKeySet::decode(blob.as_slice()) {
        Ok(s) => Signing::from_proto(&s),
        Err(e) => Err(e.to_string()),
    };
    match s {
        Ok(s) => Ok(s.map(Arc::new)),
        Err(e) => {
            error!(zone = %zone, err = %e, "Stored DNSSEC key set does not load; serving the zone unsigned");
            Ok(None)
        }
    }
}

/// The zone-drop guard's settings for one transaction.
pub(super) struct Guard {
    /// allow_zone_drop: hold nothing.
    pub(super) off: bool,
    pub(super) now: i64,
}

impl Guard {
    /// Of `removing`, zones the node has (and does not hold yet), those to
    /// hold back. Records the removals it lets through; established ones
    /// count towards the next decisions.
    fn decide(&self, tx: &Connection, removing: &[String]) -> Result<Vec<String>, ApplyError> {
        if removing.is_empty() {
            return Ok(Vec::new());
        }
        let since = self.now - DROP_WINDOW_SECS;
        tx.execute("DELETE FROM zone_removals WHERE removed_at < ?", [since])?;
        tx.execute("DELETE FROM zone_adds WHERE added_at < ?", [since])?;
        let mut established = Vec::new();
        for name in removing {
            let recent: i64 = tx.query_row(
                "SELECT COUNT(*) FROM zone_adds WHERE name = ?",
                [name],
                |r| r.get(0),
            )?;
            if recent == 0 {
                established.push(name.clone());
            }
        }
        if established.is_empty() {
            return Ok(Vec::new());
        }
        if !self.off {
            let count = |sql: &str| tx.query_row(sql, [], |r| r.get::<_, i64>(0));
            let recent = count("SELECT COUNT(*) FROM zone_removals")?;
            let held = count("SELECT COUNT(*) FROM zone_holds")?;
            let zones =
                count("SELECT COUNT(*) FROM zones WHERE name NOT IN (SELECT name FROM zone_adds)")?;
            // Held zones are gone as far as the control plane is concerned:
            // they count as dropped, and are among the zones the node has.
            let dropped = recent + held + established.len() as i64;
            let had = zones + recent;
            if dropped >= DROP_MINIMUM && 2 * dropped > had {
                for name in &established {
                    tx.execute(
                        "INSERT INTO zone_holds (name, since) VALUES (?, ?) ON CONFLICT (name) DO NOTHING",
                        params![name, self.now],
                    )?;
                }
                return Ok(established);
            }
        }
        for name in &established {
            tx.execute(
                "INSERT INTO zone_removals (name, removed_at) VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET removed_at = excluded.removed_at",
                params![name, self.now],
            )?;
        }
        Ok(Vec::new())
    }
}

pub(super) fn is_held(tx: &Connection, name: &str) -> rusqlite::Result<bool> {
    tx.query_row(
        "SELECT COUNT(*) FROM zone_holds WHERE name = ?",
        [name],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n > 0)
}

fn has_zone(tx: &Connection, name: &str) -> rusqlite::Result<bool> {
    tx.query_row("SELECT COUNT(*) FROM zones WHERE name = ?", [name], |r| {
        r.get::<_, i64>(0)
    })
    .map(|n| n > 0)
}

/// Deletes a zone and its records, and forgets that it was added or held.
pub(super) fn delete_zone(tx: &Connection, name: &str) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM records WHERE zone_name = ?", [name])?;
    tx.execute("DELETE FROM zones WHERE name = ?", [name])?;
    tx.execute("DELETE FROM zone_adds WHERE name = ?", [name])?;
    tx.execute("DELETE FROM zone_holds WHERE name = ?", [name])?;
    tx.execute("DELETE FROM zone_settings WHERE zone_name = ?", [name])?;
    Ok(())
}

/// The removals in zones that the guard holds back; the zones apply_zone
/// then leaves alone.
pub(super) fn guard_removals(
    tx: &Connection,
    zones: &[pb::Zone],
    guard: &Guard,
) -> Result<Vec<String>, ApplyError> {
    let mut removing = Vec::new();
    for z in zones {
        if z.update_type != pb::UpdateType::Remove as i32 {
            continue;
        }
        let name = normalize_zone(&z.name);
        if has_zone(tx, &name)? && !is_held(tx, &name)? && !removing.contains(&name) {
            removing.push(name);
        }
    }
    guard.decide(tx, &removing)
}

/// Replaces every zone with the snapshot's, except those whose removal the
/// guard holds back; answers the newly held ones.
pub(super) fn replace_all(
    tx: &Connection,
    zones: &[pb::Zone],
    has_min_ttl: bool,
    guard: &Guard,
) -> Result<Vec<String>, ApplyError> {
    let local: HashSet<String> = {
        let mut st = tx.prepare("SELECT name FROM zones")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<_, _>>()?
    };
    let kept: HashSet<String> = zones.iter().map(|z| normalize_zone(&z.name)).collect();
    // Held zones the snapshot has are back: its content replaces theirs.
    for name in &kept {
        tx.execute("DELETE FROM zone_holds WHERE name = ?", [name])?;
    }
    let mut removing = Vec::new();
    for name in &local {
        if !kept.contains(name) && !is_held(tx, name)? {
            removing.push(name.clone());
        }
    }
    removing.sort();
    let held = guard.decide(tx, &removing)?;
    for name in removing.iter().filter(|n| !held.contains(n)) {
        tx.execute("DELETE FROM zone_adds WHERE name = ?", [name])?;
    }
    // Records explicitly: databases written with foreign_keys off can hold
    // orphans.
    tx.execute(
        "DELETE FROM records WHERE zone_name IS NULL OR zone_name NOT IN (SELECT name FROM zone_holds)",
        [],
    )?;
    tx.execute(
        "DELETE FROM zones WHERE name NOT IN (SELECT name FROM zone_holds)",
        [],
    )?;
    for z in zones {
        let name = normalize_zone(&z.name);
        if !local.contains(&name) {
            added(tx, &name, guard.now)?;
        }
        let r = if has_min_ttl {
            tx.execute(
                "INSERT INTO zones (name, serial, refresh, retry, expire, min_ttl) VALUES (?, ?, ?, ?, ?, ?)",
                params![name, z.serial, z.refresh, z.retry, z.expire, z.minimum_ttl],
            )
        } else {
            tx.execute(
                "INSERT INTO zones (name, serial, refresh, retry, expire) VALUES (?, ?, ?, ?, ?)",
                params![name, z.serial, z.refresh, z.retry, z.expire],
            )
        };
        r.map_err(|e| ApplyError(format!("zone {name}: {e}")))?;
        // A snapshot without settings means the defaults.
        store_settings(tx, &name, z.settings.as_ref())?;
        for r in &z.records {
            if r.update_type == pb::UpdateType::Remove as i32 {
                continue;
            }
            upsert_record(tx, &name, r).map_err(|e| ApplyError(format!("zone {name}: {e}")))?;
        }
    }
    // Zones gone with the snapshot; held ones keep theirs while served.
    tx.execute(
        "DELETE FROM zone_settings WHERE zone_name NOT IN (SELECT name FROM zones)",
        [],
    )?;
    Ok(held)
}

/// Notes a zone the node did not have: not established yet, and no longer
/// a loss if it was removed within the window.
fn added(tx: &Connection, name: &str, now: i64) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO zone_adds (name, added_at) VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET added_at = excluded.added_at",
        params![name, now],
    )?;
    tx.execute("DELETE FROM zone_removals WHERE name = ?", [name])?;
    Ok(())
}

pub(super) fn apply_zone(
    tx: &Connection,
    z: &pb::Zone,
    has_min_ttl: bool,
    now: i64,
) -> Result<(), ApplyError> {
    let name = normalize_zone(&z.name);
    if z.update_type == pb::UpdateType::Remove as i32 {
        // guard_removals decided before: a held zone stays.
        if !is_held(tx, &name)? {
            delete_zone(tx, &name)?;
        }
        return Ok(());
    }
    if is_held(tx, &name)? {
        // The control plane has the zone again. An ADD carries all of it:
        // its content replaces what the removal would have deleted.
        if z.update_type == pb::UpdateType::Add as i32 {
            tx.execute("DELETE FROM records WHERE zone_name = ?", [&name])?;
            tx.execute("DELETE FROM zones WHERE name = ?", [&name])?;
        }
        tx.execute("DELETE FROM zone_holds WHERE name = ?", [&name])?;
    }
    if !has_zone(tx, &name)? {
        added(tx, &name, now)?;
    }
    // ADD and UPDATE both upsert. Timers of 0 never overwrite stored values,
    // and the serial never moves backwards. In serial arithmetic (RFC 1982)
    // it wraps from its highest value to 0, as xfr::serial_newer has it.
    let mut set = vec![
        "serial = CASE WHEN ((excluded.serial - serial) & 4294967295) BETWEEN 1 AND 2147483647
             THEN excluded.serial ELSE serial END"
            .to_string(),
    ];
    for (col, v) in [
        ("refresh", z.refresh),
        ("retry", z.retry),
        ("expire", z.expire),
        ("min_ttl", z.minimum_ttl),
    ] {
        if v == 0 || (col == "min_ttl" && !has_min_ttl) {
            continue;
        }
        set.push(format!("{col} = {v}"));
    }
    let (cols, vals) = if has_min_ttl {
        (
            "name, serial, refresh, retry, expire, min_ttl",
            "?, ?, ?, ?, ?, ?",
        )
    } else {
        ("name, serial, refresh, retry, expire", "?, ?, ?, ?, ?")
    };
    let sql = format!(
        "INSERT INTO zones ({cols}) VALUES ({vals}) ON CONFLICT (name) DO UPDATE SET {}",
        set.join(", ")
    );
    if has_min_ttl {
        tx.execute(
            &sql,
            params![name, z.serial, z.refresh, z.retry, z.expire, z.minimum_ttl],
        )?;
    } else {
        tx.execute(&sql, params![name, z.serial, z.refresh, z.retry, z.expire])?;
    }
    // Settings in a change replace the zone's; without, they stay.
    if let Some(s) = &z.settings {
        store_settings(tx, &name, Some(s))?;
    }
    for r in &z.records {
        if r.update_type == pb::UpdateType::Remove as i32 {
            tx.execute("DELETE FROM records WHERE id = ?", [&r.id])?;
            continue;
        }
        upsert_record(tx, &name, r)?;
    }
    Ok(())
}

fn upsert_record(tx: &Connection, zone: &str, r: &pb::Record) -> Result<(), ApplyError> {
    if r.id.is_empty() {
        return Err(ApplyError(format!("record without id (name {:?})", r.name)));
    }
    if r.r#type == 0 || r.r#type > u16::MAX as u32 {
        return Err(ApplyError(format!(
            "record {}: invalid type {}",
            r.id, r.r#type
        )));
    }
    tx.execute(
        "INSERT INTO records (id, name, zone_name, type, data, ttl, weight, health_check) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, zone_name = excluded.zone_name, type = excluded.type, data = excluded.data, ttl = excluded.ttl, weight = excluded.weight, health_check = excluded.health_check",
        params![
            r.id,
            normalize_name(&r.name, zone),
            zone,
            r.r#type,
            r.data,
            r.ttl,
            r.weight,
            r.health_check
        ],
    )?;
    Ok(())
}

pub fn normalize_zone(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_lowercase()
}

/// A record name as the server looks it up: relative, lower case, "" for
/// the apex. The control plane sends names as typed ("@", fully qualified).
fn normalize_name(name: &str, zone: &str) -> String {
    let n = name.to_lowercase();
    if n == "@" {
        return String::new();
    }
    if let Some(fqdn) = n.strip_suffix('.') {
        if fqdn == zone {
            return String::new();
        }
        if let Some(rel) = fqdn.strip_suffix(&format!(".{zone}")) {
            return rel.to_string();
        }
        return fqdn.to_string();
    }
    n
}
