//! Opening a zone database and bringing older files up to date.

use rusqlite::{Connection, OpenFlags};
use std::path::Path;
use tracing::info;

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

fn has_table(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?",
        [table],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n > 0)
}

pub(super) fn has_column(conn: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
    let mut st = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        if r.get::<_, String>(1)? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn prepare_sync(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(STATE_TABLE)
        .map_err(|e| format!("create sync_state: {e}"))?;
    conn.execute_batch(REMOVALS_TABLE)
        .map_err(|e| format!("create zone_removals: {e}"))?;
    conn.execute_batch(ADDS_TABLE)
        .map_err(|e| format!("create zone_adds: {e}"))?;
    conn.execute_batch(HOLDS_TABLE)
        .map_err(|e| format!("create zone_holds: {e}"))?;
    Ok(())
}
