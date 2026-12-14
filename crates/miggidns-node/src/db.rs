//! The zone database (dns.db): the file, schema and write rules every
//! deployed node has, so that one binary can replace another on a node.

use crate::{
    dnssec::Signing,
    pb,
    transfer::Settings,
    zone::{Index, RecordRow, Zone, ZoneRow},
};
use prost::Message;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tracing::{error, info, warn};

/// What every deployed dns.db holds.
const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS "zones" (
	"name" varchar NOT NULL PRIMARY KEY,
	"serial" integer NOT NULL DEFAULT 0,
	"refresh" integer DEFAULT 0,
	"retry" integer DEFAULT 0,
	"expire" integer DEFAULT 0,
	"min_ttl" integer DEFAULT 0
);
CREATE TABLE IF NOT EXISTS "records" (
	"id" varchar PRIMARY KEY,
	"name" varchar,
	"zone_name" varchar,
	"type" integer,
	"data" varchar,
	"ttl" integer,
	FOREIGN KEY ("zone_name") REFERENCES "zones" ("name") ON DELETE CASCADE
);"#;

const INDEX: &str =
    r#"CREATE INDEX IF NOT EXISTS "records_zone_name_name" ON "records" ("zone_name", "name")"#;

const STATE_TABLE: &str = "CREATE TABLE IF NOT EXISTS sync_state (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	seq INTEGER NOT NULL,
	hash BLOB
)";

/// DNSSEC key sets from the control plane (GetZoneKeys), one per zone:
/// keyset is the pb::ZoneKeySet as received. It holds the ZSK's private key;
/// the file is 0600 under the systemd lockdown.
const KEYS_TABLE: &str = "CREATE TABLE IF NOT EXISTS zone_keys (
	zone_name TEXT PRIMARY KEY,
	version INTEGER NOT NULL,
	keyset BLOB NOT NULL
)";

/// Zone settings from the control plane (dns.proto ZoneSettings), one per
/// zone that has any: settings is the pb::ZoneSettings as received. A zone
/// without a row has the defaults. No secrets: transfer keys stay in memory.
const SETTINGS_TABLE: &str = "CREATE TABLE IF NOT EXISTS zone_settings (
	zone_name TEXT PRIMARY KEY,
	settings BLOB NOT NULL
)";

/// The weight and health check of a record (dns.proto Record), added to the
/// records table of databases that do not have them yet. Binaries before
/// them name their columns and leave these at the defaults.
const RECORD_COLUMNS: [(&str, &str); 2] = [
    ("weight", "INTEGER NOT NULL DEFAULT 0"),
    ("health_check", "TEXT NOT NULL DEFAULT ''"),
];

/// The health checks the node runs (dns.proto HealthCheck), one per id:
/// spec is the pb::HealthCheck as received.
const HEALTH_CHECKS_TABLE: &str = "CREATE TABLE IF NOT EXISTS health_checks (
	id TEXT PRIMARY KEY,
	spec BLOB NOT NULL
)";

/// The control plane's decided state of each check (dns.proto HealthState),
/// so that a restarted node answers as before until it is synced again. A
/// check without a row counts as healthy.
const HEALTH_STATES_TABLE: &str = "CREATE TABLE IF NOT EXISTS health_states (
	check_id TEXT PRIMARY KEY,
	healthy INTEGER NOT NULL
)";

/// Established zones (see DROP_WINDOW_SECS) removed within the window.
const REMOVALS_TABLE: &str = "CREATE TABLE IF NOT EXISTS zone_removals (
	name TEXT PRIMARY KEY,
	removed_at INTEGER NOT NULL
)";

/// Zones sync created within the window: not established yet.
const ADDS_TABLE: &str = "CREATE TABLE IF NOT EXISTS zone_adds (
	name TEXT PRIMARY KEY,
	added_at INTEGER NOT NULL
)";

/// Zones whose removal the guard holds back, and since when. They stay in
/// zones and records, and are served, until they are released.
const HOLDS_TABLE: &str = "CREATE TABLE IF NOT EXISTS zone_holds (
	name TEXT PRIMARY KEY,
	since INTEGER NOT NULL
)";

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
const DROP_WINDOW_SECS: i64 = 3600;
const DROP_MINIMUM: i64 = 10;
pub const DROP_HOLD_SECS: i64 = 6 * 3600;

/// Opens the zone database. With create a missing file is created and gets
/// the schema; without, a missing file or table is an error, so a mistyped
/// `db` path fails instead of answering REFUSED for every zone.
pub fn connect(path: &Path, create: bool) -> Result<Connection, String> {
    let exists = path.exists();
    if !exists && !create {
        return Err(format!(
            "open {}: no such file or directory",
            path.display()
        ));
    }
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    if !exists {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    // foreign_keys: without it the ON DELETE CASCADE on records is a no-op.
    conn.execute_batch(
        "PRAGMA foreign_keys = 1; PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;",
    )
    .map_err(|e| format!("open {}: {e}", path.display()))?;
    // A small page cache: the index lives in memory, SQLite is only read on
    // load and written on sync.
    conn.execute_batch("PRAGMA cache_size = -2048;")
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    if create {
        conn.execute_batch(SCHEMA)
            .map_err(|e| format!("open {}: create schema: {e}", path.display()))?;
    }
    for table in ["zones", "records"] {
        if !has_table(&conn, table).map_err(|e| format!("open {}: {e}", path.display()))? {
            return Err(format!("open {}: missing table {table:?}", path.display()));
        }
    }
    conn.execute_batch(INDEX)
        .map_err(|e| format!("open {}: create index: {e}", path.display()))?;
    let err = |e: rusqlite::Error| format!("open {}: {e}", path.display());
    // A database without the zone settings and health check tables
    // was written by a binary that dropped those fields of the updates it
    // applied, yet moved on in the change log: resuming from there would
    // never bring them. Forgetting the position makes the next sync start
    // with a snapshot.
    let mut upgraded = false;
    for table in ["zone_settings", "health_checks", "health_states"] {
        upgraded |= !has_table(&conn, table).map_err(err)?;
    }
    for (column, _) in RECORD_COLUMNS {
        upgraded |= !has_column(&conn, "records", column).map_err(err)?;
    }
    if upgraded && has_table(&conn, "sync_state").map_err(err)? {
        let n = conn
            .execute("DELETE FROM sync_state", [])
            .map_err(|e| format!("open {}: reset sync position: {e}", path.display()))?;
        if n > 0 {
            info!(db = %path.display(), "Zone database from an older version: the next sync starts with a snapshot");
        }
    }
    conn.execute_batch(KEYS_TABLE)
        .map_err(|e| format!("open {}: create zone_keys: {e}", path.display()))?;
    conn.execute_batch(SETTINGS_TABLE)
        .map_err(|e| format!("open {}: create zone_settings: {e}", path.display()))?;
    for (column, def) in RECORD_COLUMNS {
        let has = has_column(&conn, "records", column)
            .map_err(|e| format!("open {}: {e}", path.display()))?;
        if !has {
            conn.execute_batch(&format!("ALTER TABLE records ADD COLUMN {column} {def}"))
                .map_err(|e| format!("open {}: add records.{column}: {e}", path.display()))?;
        }
    }
    conn.execute_batch(HEALTH_CHECKS_TABLE)
        .map_err(|e| format!("open {}: create health_checks: {e}", path.display()))?;
    conn.execute_batch(HEALTH_STATES_TABLE)
        .map_err(|e| format!("open {}: create health_states: {e}", path.display()))?;
    Ok(conn)
}

/// Opens the zone database to read only, for commands that look at it: no
/// file, table or column is created, and a missing file is an error.
pub fn open_read_only(path: &Path) -> Result<Connection, String> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    let err = |e: rusqlite::Error| format!("open {}: {e}", path.display());
    let conn = Connection::open_with_flags(path, flags).map_err(err)?;
    conn.execute_batch("PRAGMA busy_timeout = 5000;")
        .map_err(err)?;
    for table in ["zones", "records"] {
        if !has_table(&conn, table).map_err(err)? {
            return Err(format!("open {}: missing table {table:?}", path.display()));
        }
    }
    Ok(conn)
}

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

/// The stored health checks, by id. One that no longer decodes is logged
/// and left out.
pub fn health_checks(conn: &Connection) -> Result<Vec<pb::HealthCheck>, String> {
    let mut st = conn
        .prepare_cached("SELECT id, spec FROM health_checks ORDER BY id")
        .map_err(|e| e.to_string())?;
    let rows = st
        .query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for row in rows {
        let (id, blob) = row.map_err(|e| e.to_string())?;
        match pb::HealthCheck::decode(blob.as_slice()) {
            Ok(c) => out.push(c),
            Err(e) => error!(check = %id, err = %e, "Stored health check does not load"),
        }
    }
    Ok(out)
}

/// The checks the control plane decided are unhealthy.
pub fn unhealthy_checks(conn: &Connection) -> Result<HashSet<Box<str>>, String> {
    let mut st = conn
        .prepare_cached("SELECT check_id FROM health_states WHERE healthy = 0")
        .map_err(|e| e.to_string())?;
    let rows = st
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?;
    rows.map(|r| r.map(String::into_boxed_str))
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())
}

/// Whether an update may change the health checks or their states.
pub fn health_changed(u: &pb::SyncUpdate) -> bool {
    u.full || !u.health_checks.is_empty() || !u.health_states.is_empty()
}

/// Writes an update's health checks and states: a snapshot replaces all of
/// them, a change upserts (ADD, UPDATE) or deletes (REMOVE, with the
/// check's state) the checks it names and sets the states it carries.
fn apply_health(tx: &Connection, u: &pb::SyncUpdate) -> Result<(), ApplyError> {
    if u.full {
        tx.execute("DELETE FROM health_checks", [])?;
        tx.execute("DELETE FROM health_states", [])?;
    }
    // Without an id there is nothing to store it under; skipped rather than
    // refused, so that it cannot hold back the zones of the update.
    for c in &u.health_checks {
        if c.id.is_empty() {
            warn!("Skipping a health check without id");
            continue;
        }
        if c.update_type == pb::UpdateType::Remove as i32 {
            tx.execute("DELETE FROM health_checks WHERE id = ?", [&c.id])?;
            tx.execute("DELETE FROM health_states WHERE check_id = ?", [&c.id])?;
            continue;
        }
        let spec = pb::HealthCheck {
            update_type: pb::UpdateType::Add as i32,
            ..c.clone()
        };
        tx.execute(
            "INSERT INTO health_checks (id, spec) VALUES (?, ?)
				ON CONFLICT (id) DO UPDATE SET spec = excluded.spec",
            params![c.id, spec.encode_to_vec()],
        )?;
    }
    for s in &u.health_states {
        if s.check_id.is_empty() {
            warn!("Skipping a health state without check id");
            continue;
        }
        tx.execute(
            "INSERT INTO health_states (check_id, healthy) VALUES (?, ?)
				ON CONFLICT (check_id) DO UPDATE SET healthy = excluded.healthy",
            params![s.check_id, s.healthy],
        )?;
    }
    Ok(())
}

fn has_table(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?",
        [table],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n > 0)
}

fn has_column(conn: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
    let mut st = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        if r.get::<_, String>(1)? == column {
            return Ok(true);
        }
    }
    Ok(false)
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

/// The key set version an update wants for zone z: None leaves the stored
/// one alone. A snapshot that names no version means none.
fn wanted_keys(u: &pb::SyncUpdate, z: &pb::Zone) -> Option<u64> {
    if z.update_type == pb::UpdateType::Remove as i32 {
        return Some(0);
    }
    match &z.keys {
        Some(k) => Some(k.version),
        None if u.full => Some(0),
        None => None,
    }
}

/// A place in the change log: the seq and hash of the last update applied.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Position {
    pub seq: u64,
    pub hash: Vec<u8>,
}

/// Which zones an applied update changed.
#[derive(Debug, PartialEq, Eq)]
pub enum Touched {
    All,
    Zones(Vec<String>),
}

impl Touched {
    pub fn add(&mut self, other: Touched) {
        match (&mut *self, other) {
            (Touched::All, _) => {}
            (_, Touched::All) => *self = Touched::All,
            (Touched::Zones(a), Touched::Zones(b)) => {
                a.extend(b);
                a.sort();
                a.dedup();
            }
        }
    }
}

/// What applying updates did: the zones to rebuild, and the zones whose
/// removal the guard holds back (newly held ones only).
#[derive(Debug)]
pub struct Applied {
    pub touched: Touched,
    pub held: Vec<String>,
}

#[derive(Debug)]
pub struct ApplyError(pub String);

impl std::fmt::Display for ApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<rusqlite::Error> for ApplyError {
    fn from(e: rusqlite::Error) -> Self {
        ApplyError(e.to_string())
    }
}

/// Writes control-plane updates into the zone database.
/// Every write is idempotent.
pub struct Applier {
    pub conn: Connection,
    /// False for zone databases without the `zones.min_ttl` column (older
    /// nodes).
    has_min_ttl: bool,
    /// Turns the zone-drop guard off: nothing is held, and release_held
    /// drops what is.
    pub allow_zone_drop: bool,
    /// Unix time for the zone drop guard; None means now.
    pub now: Option<i64>,
}

impl Applier {
    pub fn new(conn: Connection) -> Result<Applier, String> {
        conn.execute_batch(STATE_TABLE)
            .map_err(|e| format!("create sync_state: {e}"))?;
        conn.execute_batch(REMOVALS_TABLE)
            .map_err(|e| format!("create zone_removals: {e}"))?;
        conn.execute_batch(ADDS_TABLE)
            .map_err(|e| format!("create zone_adds: {e}"))?;
        conn.execute_batch(HOLDS_TABLE)
            .map_err(|e| format!("create zone_holds: {e}"))?;
        let has_min_ttl = has_column(&conn, "zones", "min_ttl").map_err(|e| e.to_string())?;
        Ok(Applier {
            conn,
            has_min_ttl,
            allow_zone_drop: false,
            now: None,
        })
    }

    pub fn position(&self) -> Result<Position, String> {
        self.conn
            .query_row("SELECT seq, hash FROM sync_state WHERE id = 1", [], |r| {
                Ok(Position {
                    seq: r.get::<_, i64>(0)? as u64,
                    hash: r.get::<_, Option<Vec<u8>>>(1)?.unwrap_or_default(),
                })
            })
            .optional()
            .map(|p| p.unwrap_or_default())
            .map_err(|e| e.to_string())
    }

    /// The zones of the updates whose key set has to be fetched
    /// (GetZoneKeys) before they apply: those naming a version other than
    /// the one the zone has at that point of the batch. The updates before
    /// it count: a zone removed (its keys dropped) and published again with
    /// the same version needs its set fetched again. Fetching more than
    /// needed is harmless.
    pub fn keys_needed(&self, us: &[pb::SyncUpdate]) -> Result<Vec<String>, String> {
        let mut st = self
            .conn
            .prepare_cached("SELECT version FROM zone_keys WHERE zone_name = ?")
            .map_err(|e| e.to_string())?;
        // The version each zone has once the updates so far apply; a zone
        // not in it has the stored one, or none if a snapshot left it out.
        let mut have: HashMap<String, Option<i64>> = HashMap::new();
        // Only the last snapshot of the batch is remembered: a snapshot only
        // starts a stream, so a batch holds at most one.
        let mut snapshot: Option<HashSet<String>> = None;
        let mut out = Vec::new();
        for u in us {
            if u.full {
                // Zones the snapshot leaves out lose their keys; those it
                // has keep theirs.
                let names: HashSet<String> =
                    u.zones.iter().map(|z| normalize_zone(&z.name)).collect();
                for (name, v) in have.iter_mut() {
                    if !names.contains(name) {
                        *v = None;
                    }
                }
                snapshot = Some(names);
            }
            for z in &u.zones {
                let name = normalize_zone(&z.name);
                let Some(want) = wanted_keys(u, z) else {
                    continue;
                };
                if want == 0 {
                    // Removed or unsigned: drop_keys deletes the set.
                    have.insert(name, None);
                    continue;
                }
                let current = match have.get(&name) {
                    Some(v) => *v,
                    None if snapshot.as_ref().is_some_and(|s| !s.contains(&name)) => None,
                    None => st
                        .query_row([&name], |r| r.get(0))
                        .optional()
                        .map_err(|e| e.to_string())?,
                };
                if current != Some(want as i64) {
                    out.push(name.clone());
                }
                have.insert(name, Some(want as i64));
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// An update that needs no key sets, for tests.
    #[cfg(test)]
    pub fn apply(&mut self, u: &pb::SyncUpdate) -> Result<Touched, ApplyError> {
        self.apply_with_keys(u, &[])
    }

    /// One update with its key sets, for tests.
    #[cfg(test)]
    pub fn apply_with_keys(
        &mut self,
        u: &pb::SyncUpdate,
        keys: &[pb::ZoneKeySet],
    ) -> Result<Touched, ApplyError> {
        self.apply_all(std::slice::from_ref(u), keys)
            .map(|a| a.touched)
    }

    fn now(&self) -> i64 {
        self.now.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        })
    }

    /// Applies updates in order, the key sets fetched for them and the
    /// position the last one reaches in one transaction: a node past a
    /// change has its keys, and a batch of changes costs one commit. Any
    /// failure rolls all of them back.
    pub fn apply_all(
        &mut self,
        us: &[pb::SyncUpdate],
        keys: &[pb::ZoneKeySet],
    ) -> Result<Applied, ApplyError> {
        let has_min_ttl = self.has_min_ttl;
        let guard = Guard {
            off: self.allow_zone_drop,
            now: self.now(),
        };
        let tx = self.conn.transaction()?;
        let mut touched = Touched::Zones(Vec::new());
        let mut held = Vec::new();
        for u in us {
            if u.full {
                held.extend(replace_all(&tx, &u.zones, has_min_ttl, &guard)?);
                touched = Touched::All;
            } else {
                held.extend(guard_removals(&tx, &u.zones, &guard)?);
                let mut names = Vec::new();
                for z in &u.zones {
                    apply_zone(&tx, z, has_min_ttl, guard.now)
                        .map_err(|e| ApplyError(format!("zone {}: {e}", z.name)))?;
                    names.push(normalize_zone(&z.name));
                }
                touched.add(Touched::Zones(names));
            }
            drop_keys(&tx, u)?;
            apply_health(&tx, u)?;
            set_position(&tx, u)?;
        }
        store_keys(&tx, keys)?;
        tx.commit()?;
        held.sort();
        held.dedup();
        Ok(Applied { touched, held })
    }

    /// Drops the zones the guard has held for DROP_HOLD_SECS, or every held
    /// zone with allow_zone_drop, and answers their names.
    pub fn release_held(&mut self) -> Result<Vec<String>, String> {
        let until = if self.allow_zone_drop {
            i64::MAX
        } else {
            self.now() - DROP_HOLD_SECS
        };
        let run = |conn: &mut Connection| -> rusqlite::Result<Vec<String>> {
            let names: Vec<String> = {
                let mut st = conn.prepare("SELECT name FROM zone_holds WHERE since <= ?")?;
                let rows = st.query_map([until], |r| r.get(0))?;
                rows.collect::<Result<_, _>>()?
            };
            if names.is_empty() {
                return Ok(names);
            }
            let tx = conn.transaction()?;
            for name in &names {
                delete_zone(&tx, name)?;
                tx.execute("DELETE FROM zone_keys WHERE zone_name = ?", [name])?;
            }
            tx.commit()?;
            Ok(names)
        };
        run(&mut self.conn).map_err(|e| format!("release held zones: {e}"))
    }

    /// The zones whose removal the guard holds back, with the Unix time
    /// since when.
    #[cfg(test)]
    pub fn held(&self) -> Result<Vec<(String, i64)>, String> {
        let mut st = self
            .conn
            .prepare("SELECT name, since FROM zone_holds ORDER BY name")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }
}

/// The zone-drop guard's settings for one transaction.
struct Guard {
    /// allow_zone_drop: hold nothing.
    off: bool,
    now: i64,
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

fn is_held(tx: &Connection, name: &str) -> rusqlite::Result<bool> {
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
fn delete_zone(tx: &Connection, name: &str) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM records WHERE zone_name = ?", [name])?;
    tx.execute("DELETE FROM zones WHERE name = ?", [name])?;
    tx.execute("DELETE FROM zone_adds WHERE name = ?", [name])?;
    tx.execute("DELETE FROM zone_holds WHERE name = ?", [name])?;
    tx.execute("DELETE FROM zone_settings WHERE zone_name = ?", [name])?;
    Ok(())
}

/// The removals in zones that the guard holds back; the zones apply_zone
/// then leaves alone.
fn guard_removals(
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

/// Drops the key sets of zones that are gone or no longer signed by the
/// control plane. A held zone keeps its keys while it is served.
fn drop_keys(tx: &Connection, u: &pb::SyncUpdate) -> Result<(), ApplyError> {
    if u.full {
        tx.execute(
            "DELETE FROM zone_keys WHERE zone_name NOT IN (SELECT name FROM zones)",
            [],
        )?;
    }
    for z in &u.zones {
        let name = normalize_zone(&z.name);
        if wanted_keys(u, z) == Some(0) && !is_held(tx, &name)? {
            tx.execute("DELETE FROM zone_keys WHERE zone_name = ?", [name])?;
        }
    }
    Ok(())
}

/// Stores the fetched key sets of zones the node has.
fn store_keys(tx: &Connection, keys: &[pb::ZoneKeySet]) -> Result<(), ApplyError> {
    for s in keys {
        let name = normalize_zone(&s.zone);
        let n: i64 = tx.query_row("SELECT COUNT(*) FROM zones WHERE name = ?", [&name], |r| {
            r.get(0)
        })?;
        if n == 0 {
            continue;
        }
        match Signing::from_proto(s) {
            Err(e) => {
                return Err(ApplyError(format!(
                    "zone {name}: key set from the control plane: {e}"
                )));
            }
            Ok(None) => {
                tx.execute("DELETE FROM zone_keys WHERE zone_name = ?", [&name])?;
            }
            Ok(Some(_)) => {
                tx.execute(
                    "INSERT INTO zone_keys (zone_name, version, keyset) VALUES (?, ?, ?)
					ON CONFLICT (zone_name) DO UPDATE SET version = excluded.version, keyset = excluded.keyset",
                    params![name, s.version as i64, s.encode_to_vec()],
                )?;
            }
        }
    }
    Ok(())
}

fn set_position(tx: &Connection, u: &pb::SyncUpdate) -> rusqlite::Result<()> {
    // Without a seq the update comes from a control plane without a change
    // log; the stored position no longer describes the data.
    if u.seq == 0 {
        tx.execute("DELETE FROM sync_state", [])?;
        return Ok(());
    }
    tx.execute(
        "INSERT INTO sync_state (id, seq, hash) VALUES (1, ?, ?) ON CONFLICT (id) DO UPDATE SET seq = excluded.seq, hash = excluded.hash",
        params![u.seq as i64, u.hash],
    )?;
    Ok(())
}

/// Replaces every zone with the snapshot's, except those whose removal the
/// guard holds back; answers the newly held ones.
fn replace_all(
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

fn apply_zone(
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
    // and the serial never moves backwards.
    let mut set = vec!["serial = MAX(serial, excluded.serial)".to_string()];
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
pub fn normalize_name(name: &str, zone: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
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
}
