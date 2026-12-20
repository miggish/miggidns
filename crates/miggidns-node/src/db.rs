//! The zone database (dns.db): the file, schema and write rules every
//! deployed node has, so that one binary can replace another on a node.

mod schema;
mod zones;

use crate::{dnssec::Signing, pb};
use prost::Message;
use rusqlite::{Connection, OptionalExtension, params};
pub use schema::{connect, open_read_only};
use std::{
    collections::{HashMap, HashSet},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tracing::{error, warn};
pub use zones::{DROP_HOLD_SECS, load_index, load_zones, normalize_zone, zone_records, zone_rows};
use zones::{Guard, apply_zone, delete_zone, guard_removals, is_held, replace_all};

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
        schema::prepare_sync(&conn)?;
        let has_min_ttl =
            schema::has_column(&conn, "zones", "min_ttl").map_err(|e| e.to_string())?;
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
        let start = Instant::now();
        let result = self.apply_batch(us, keys);
        let sqlite_apply_us = start.elapsed().as_micros() as u64;
        if result.is_ok() {
            tracing::debug!(sqlite_apply_us, "SQLite batch committed");
        } else {
            warn!(sqlite_apply_us, "SQLite batch failed");
        }
        result
    }

    fn apply_batch(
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

#[cfg(test)]
mod tests;
