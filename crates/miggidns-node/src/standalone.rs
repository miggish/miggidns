//! Standalone mode: a node without a control plane, its zones managed on
//! the node with the zone and record commands.
//!
//! The commands write the zone database through the Applier, as zone sync
//! does (one transaction per command, every change a new serial), so they
//! work whether the node runs or not. A running node polls the database's
//! data_version and reloads its zones when another connection committed
//! ([`watch`]); it never writes. Each write command reads, checks and
//! writes under a lock file next to the database ([`lock`]), so two
//! commands at once do not both pass the checks.
//!
//! Records are checked as the control plane checks them
//! ([`record::validate`] and [`record::check_set`]); there are no quotas.
//! An import works on RRsets as the control plane's does (each RRset of the
//! file replaces the zone's; `replace` also removes the RRsets the file does
//! not have), with one difference: the file's apex NS records are imported,
//! since a standalone zone has no pools to take its name servers from, with
//! a warning when they change the zone's. `replace` keeps the zone's apex
//! NS records when the file has none.

mod spec;

use crate::{
    config::{Config, Mode},
    db::{self, Applier},
    engine::{Engine, SoaConfig},
    pb,
    zone::{RecordRow, ZoneRow},
};
use miggidns_dns::{
    record::{self, Record},
    wire::rtype,
    zonefile::{self, LineError, ParsedZone, Soa, ZoneRecord},
};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::Connection;
use spec::Spec;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{File, OpenOptions, Permissions, TryLockError},
    io::ErrorKind,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tracing::{error, info};

/// The TTL of a record that gives none, and of TTL 1 in an import
/// (Cloudflare's "automatic"): the control plane's default.
pub const DEFAULT_TTL: u32 = 3600;

/// The TTL of the apex NS records `zone add --ns` writes, as the control
/// plane's.
const NS_TTL: u32 = 86_400;

/// How often a running node looks for committed changes.
const POLL: Duration = Duration::from_secs(1);

/// How often the watcher looks at the stop signal.
const STOP_CHECK: Duration = Duration::from_millis(100);

/// How long a write command waits for another one to finish.
pub const LOCK_WAIT: Duration = Duration::from_secs(10);

/// How often a waiting write command tries the lock.
const LOCK_RETRY: Duration = Duration::from_millis(50);

/// The lock file of the zone database db: db with ".lock" appended. Never
/// the database file itself: closing any descriptor of it drops SQLite's
/// locks.
fn lock_path(db: &Path) -> PathBuf {
    let mut p = db.as_os_str().to_owned();
    p.push(".lock");
    p.into()
}

/// Takes the write lock of the zone database db (an advisory lock on its
/// lock file), waiting up to `wait` for the command that holds it. Held
/// until the file is dropped. The lock file is readable by everyone (0644,
/// whatever the umask), so that a file root made does not lock out the
/// service user; one the caller cannot write (made by another user) is
/// opened read only: flock needs no write access.
pub fn lock(db: &Path, wait: Duration) -> Result<File, String> {
    let path = lock_path(db);
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o644)
        .open(&path)
    {
        Ok(f) => {
            // Fails on a file of another user, which is readable already.
            let _ = f.set_permissions(Permissions::from_mode(0o644));
            f
        }
        Err(e) if e.kind() == ErrorKind::PermissionDenied => File::open(&path).map_err(|o| {
            // No lock file and no right to make one: the first error says why.
            let e = if o.kind() == ErrorKind::NotFound {
                e
            } else {
                o
            };
            format!("open {}: {e}", path.display())
        })?,
        Err(e) => return Err(format!("open {}: {e}", path.display())),
    };
    let deadline = Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(LOCK_RETRY)
            }
            Err(TryLockError::WouldBlock) => {
                return Err(format!(
                    "another zone or record command is running (it holds {}); try again once it is done",
                    path.display()
                ));
            }
            Err(TryLockError::Error(e)) => return Err(format!("lock {}: {e}", path.display())),
        }
    }
}

/// The data_version of conn: it changes when another connection commits.
pub fn data_version(conn: &Connection) -> Result<i64, String> {
    conn.query_row("PRAGMA data_version", [], |r| r.get(0))
        .map_err(|e| format!("zone database: data_version: {e}"))
}

/// Reloads every zone into the engine when another connection commits to
/// the zone database, looking every [`POLL`] on conn (whose data_version
/// was `seen` when the engine's zones were loaded), until stop. Blocking:
/// for a thread of its own.
pub fn watch(
    conn: Connection,
    engine: Arc<Engine>,
    mut seen: i64,
    stop: tokio::sync::watch::Receiver<bool>,
) {
    let steps = (POLL.as_millis() / STOP_CHECK.as_millis()).max(1);
    loop {
        for _ in 0..steps {
            if *stop.borrow() {
                return;
            }
            std::thread::sleep(STOP_CHECK);
        }
        let version = match data_version(&conn) {
            Ok(v) => v,
            Err(e) => {
                error!(err = %e, "Looking for zone changes");
                continue;
            }
        };
        if version == seen {
            continue;
        }
        let t0 = Instant::now();
        // One read transaction: a commit while loading is not half seen.
        let loaded = conn
            .unchecked_transaction()
            .map_err(|e| e.to_string())
            .and_then(|tx| db::load_index(&tx));
        match loaded {
            Ok(index) => {
                info!(zones = index.zones.len(), records = index.record_count(), index_bytes = index.heap_size(), took = ?t0.elapsed(), "Reloaded zones");
                engine.index.store(Arc::new(index));
                seen = version;
            }
            Err(e) => error!(err = %e, "Reloading zones failed; serving the zones loaded before"),
        }
    }
}

/// The refusal of a write on an edge node.
pub fn edge_refusal(config: &Path) -> String {
    format!(
        "this node runs in edge mode: its zones come from the control plane; set mode = \"standalone\" in {} to manage them on the node",
        config.display()
    )
}

/// What a command prints: `text` on standard output, `warnings` on
/// standard error.
#[derive(Debug, Default, PartialEq)]
pub struct Output {
    pub text: String,
    pub warnings: Vec<String>,
}

/// The zone database of a standalone node, to write.
pub struct Store {
    applier: Applier,
    /// The date serials are made from; None means today (UTC).
    pub today: Option<time::Date>,
    /// The write lock ([`lock`]), held while the store lives; None for a
    /// store on a connection of its own.
    _lock: Option<File>,
}

impl Store {
    /// Takes the write lock of the zone database of c, waiting up to
    /// `wait`, then opens the database (creating it if missing); refused
    /// unless c is a standalone node's (`config` names its file).
    pub fn open(c: &Config, config: &Path, wait: Duration) -> Result<Store, String> {
        if c.mode()? != Mode::Standalone {
            return Err(edge_refusal(config));
        }
        let lock = lock(&c.db, wait)?;
        let mut store = Store::new(db::connect(&c.db, true)?)?;
        store._lock = Some(lock);
        Ok(store)
    }

    pub fn new(conn: Connection) -> Result<Store, String> {
        let mut applier = Applier::new(conn)?;
        // Removing zones is what the commands are for.
        applier.allow_zone_drop = true;
        Ok(Store {
            applier,
            today: None,
            _lock: None,
        })
    }

    fn conn(&self) -> &Connection {
        &self.applier.conn
    }

    fn next_serial(&self, current: u32) -> u32 {
        let today = self
            .today
            .unwrap_or_else(|| time::OffsetDateTime::now_utc().date());
        serial_after(current, today)
    }

    /// The row of zone; an error if there is none.
    fn zone(&self, zone: &str) -> Result<ZoneRow, String> {
        zone_row(self.conn(), zone)?.ok_or_else(|| no_zone(zone, true))
    }

    /// Applies one change of one zone.
    fn apply(&mut self, z: pb::Zone) -> Result<(), String> {
        let u = pb::SyncUpdate {
            zones: vec![z],
            ..Default::default()
        };
        self.applier
            .apply_all(std::slice::from_ref(&u), &[])
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Adds zone with an apex NS record for each of `ns` (in lower case).
    pub fn add_zone(&mut self, zone: &str, ns: &[String]) -> Result<Output, String> {
        let zone = record::zone_name(zone)?;
        if zone_row(self.conn(), &zone)?.is_some() {
            return Err(format!("zone {zone} exists"));
        }
        let records = ns_records(&zone, ns)?;
        let serial = self.next_serial(0);
        let added = lines(&zone, &records, "+ ");
        self.apply(pb::Zone {
            update_type: pb::UpdateType::Add as i32,
            name: zone.clone(),
            serial,
            records: records
                .iter()
                .map(|r| Ok(r.proto(pb::UpdateType::Add, new_id()?)))
                .collect::<Result<_, String>>()?,
            ..Default::default()
        })?;
        Ok(Output {
            text: format!("{added}{zone}.: added, serial {serial}\n"),
            warnings: Vec::new(),
        })
    }

    /// Removes zone and its records.
    pub fn remove_zone(&mut self, zone: &str) -> Result<Output, String> {
        let zone = record::zone_name(zone)?;
        self.zone(&zone)?;
        let count = db::zone_records(self.conn(), &zone)?.len();
        self.apply(pb::Zone {
            update_type: pb::UpdateType::Remove as i32,
            name: zone.clone(),
            ..Default::default()
        })?;
        Ok(Output {
            text: format!(
                "{zone}.: removed with its {count} record{}\n",
                plural(count)
            ),
            warnings: Vec::new(),
        })
    }

    /// Adds the record `words` give ([`Spec`]), with its TTL, else `ttl`.
    /// A record with neither takes the TTL of the RRset it joins (RFC 2181
    /// 5.2: one TTL per RRset), else [`DEFAULT_TTL`]; one whose TTL differs
    /// from its RRset's gets a warning.
    pub fn add_record(
        &mut self,
        zone: &str,
        words: &[String],
        ttl: Option<u32>,
    ) -> Result<Output, String> {
        let zone = record::zone_name(zone)?;
        let row = self.zone(&zone)?;
        let spec = Spec::parse(words)?;
        let (r, mut warnings) = spec.record(&zone, ttl.unwrap_or(DEFAULT_TTL))?;
        let mut rec = Rec::from(&r);
        record::validate(&zone, &rec.record())?;
        let existing = db::zone_records(self.conn(), &zone)?;
        let owner = owner_of(&zone, &rec.name);
        // The TTL the node serves the RRset with: the lowest of its records.
        let set_ttl = existing
            .iter()
            .filter(|e| e.rtype == rec.rtype && owner_of(&zone, &e.name) == owner)
            .map(|e| e.ttl)
            .min();
        match set_ttl {
            Some(t) if !spec.has_ttl && ttl.is_none() => rec.ttl = t,
            Some(t) if t != rec.ttl => {
                let name = if owner.is_empty() {
                    format!("{zone}.")
                } else {
                    format!("{owner}.{zone}.")
                };
                warnings.push(format!(
                    "the {name} {} RRset has TTL {t}, this record {}: an RRset has one TTL (RFC 2181 5.2) and the node serves the lowest; add the record without a TTL to take the RRset's",
                    record::type_name(rec.rtype),
                    rec.ttl
                ));
            }
            _ => {}
        }
        let others: Vec<Record<'_>> = existing.iter().map(stored).collect();
        record::check_set(&zone, &rec.record(), &others)?;
        let serial = self.next_serial(row.serial);
        self.apply(pb::Zone {
            update_type: pb::UpdateType::Update as i32,
            name: zone.clone(),
            serial,
            records: vec![rec.proto(pb::UpdateType::Add, new_id()?)],
            ..Default::default()
        })?;
        Ok(Output {
            text: format!(
                "{}{zone}.: serial {serial}\n",
                lines(&zone, std::slice::from_ref(&rec), "+ ")
            ),
            warnings,
        })
    }

    /// Removes the records `words` give: one record (name, type and
    /// data), or with only name and type the whole RRset.
    pub fn remove_record(&mut self, zone: &str, words: &[String]) -> Result<Output, String> {
        let zone = record::zone_name(zone)?;
        let row = self.zone(&zone)?;
        let spec = Spec::parse(words)?;
        let existing = db::zone_records(self.conn(), &zone)?;
        let (gone, warnings): (Vec<&RecordRow>, Vec<String>) = if spec.has_data {
            let (r, warnings) = spec.record(&zone, DEFAULT_TTL)?;
            let owner = record::owner(&zone, &r.name)?;
            let gone = existing
                .iter()
                .filter(|e| {
                    e.rtype == r.rtype
                        && owner_of(&zone, &e.name) == owner
                        && record::same_data(r.rtype, &e.data, &r.data)
                })
                .collect();
            (gone, warnings)
        } else {
            let (owner, t) = spec.rrset(&zone)?;
            let gone = existing
                .iter()
                .filter(|e| e.rtype == t && owner_of(&zone, &e.name) == owner)
                .collect();
            (gone, Vec::new())
        };
        if gone.is_empty() {
            return Err(format!("{zone}. has no record {:?}", spec.line));
        }
        let removed: Vec<Rec> = gone.iter().map(|r| Rec::from_row(r)).collect();
        let serial = self.next_serial(row.serial);
        self.apply(pb::Zone {
            update_type: pb::UpdateType::Update as i32,
            name: zone.clone(),
            serial,
            records: gone
                .iter()
                .map(|r| pb::Record {
                    update_type: pb::UpdateType::Remove as i32,
                    id: r.id.clone(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        })?;
        Ok(Output {
            text: format!("{}{zone}.: serial {serial}\n", lines(&zone, &removed, "- ")),
            warnings,
        })
    }

    /// Reads the zone file `text` into zone, by RRset (see the module's
    /// doc); a zone the node does not have is added. A file that changes
    /// nothing writes nothing.
    pub fn import(&mut self, zone: &str, text: &str, replace: bool) -> Result<Output, String> {
        let Import {
            zone,
            row,
            plan: p,
            warnings,
        } = Import::plan(Some(self.conn()), zone, text, replace)?;
        let counts = |done| p.counts(done);
        let new = if row.is_none() { "new zone, " } else { "" };
        if row.is_some() && p.is_empty() {
            return Ok(Output {
                text: format!("{zone}.: {}, nothing written\n", counts(true)),
                warnings,
            });
        }
        let serial = self.next_serial(row.as_ref().map_or(0, |r| r.serial));
        let mut records: Vec<pb::Record> = p
            .remove
            .iter()
            .map(|r| pb::Record {
                update_type: pb::UpdateType::Remove as i32,
                id: r.id.clone(),
                ..Default::default()
            })
            .collect();
        for (_, before, ttl) in &p.update {
            let r = Rec {
                ttl: *ttl,
                ..Rec::from_row(before)
            };
            records.push(r.proto(pb::UpdateType::Update, before.id.clone()));
        }
        for (_, r) in &p.add {
            records.push(Rec::from(r).proto(pb::UpdateType::Add, new_id()?));
        }
        self.apply(pb::Zone {
            update_type: if row.is_some() {
                pb::UpdateType::Update
            } else {
                pb::UpdateType::Add
            } as i32,
            name: zone.clone(),
            serial,
            records,
            ..Default::default()
        })?;
        Ok(Output {
            text: format!("{zone}.: {new}{}, serial {serial}\n", counts(true)),
            warnings,
        })
    }
}

/// Checks what `zone add` gets (the zone's name and its name servers)
/// without a database, so that a node without one gets none for a command
/// that fails.
pub fn check_new_zone(zone: &str, ns: &[String]) -> Result<(), String> {
    ns_records(&record::zone_name(zone)?, ns).map(|_| ())
}

/// The apex NS records of zone for the name servers `ns`, in lower case.
fn ns_records(zone: &str, ns: &[String]) -> Result<Vec<Rec>, String> {
    let mut records: Vec<Rec> = Vec::new();
    for n in ns {
        let name = n.to_ascii_lowercase();
        let data = if name.ends_with('.') {
            name
        } else {
            format!("{name}.")
        };
        let r = Rec {
            name: "@".into(),
            rtype: rtype::NS,
            ttl: NS_TTL,
            data,
        };
        record::validate(zone, &r.record()).map_err(|e| format!("--ns {n}: {e}"))?;
        let others: Vec<Record<'_>> = records.iter().map(Rec::record).collect();
        record::check_set(zone, &r.record(), &others).map_err(|e| format!("--ns {n}: {e}"))?;
        records.push(r);
    }
    Ok(records)
}

/// Prints what reading the zone file `text` into zone would change (as
/// [`Store::import`]), reading the zone database conn (None for a node that
/// has none yet) and writing nothing.
pub fn import_dry_run(
    conn: Option<&Connection>,
    zone: &str,
    text: &str,
    replace: bool,
) -> Result<Output, String> {
    let Import {
        zone,
        row,
        plan: p,
        warnings,
    } = Import::plan(conn, zone, text, replace)?;
    let mut out = String::new();
    let removed: Vec<Rec> = p.remove.iter().map(Rec::from_row).collect();
    out.push_str(&lines(&zone, &removed, "- "));
    let changed: Vec<Rec> = p
        .update
        .iter()
        .map(|(_, before, ttl)| Rec {
            ttl: *ttl,
            ..Rec::from_row(before)
        })
        .collect();
    out.push_str(&lines(&zone, &changed, "~ "));
    let added: Vec<Rec> = p.add.iter().map(|(_, r)| Rec::from(r)).collect();
    out.push_str(&lines(&zone, &added, "+ "));
    let new = if row.is_none() { "new zone, " } else { "" };
    out.push_str(&format!(
        "{zone}.: {new}{} (dry run, nothing written)\n",
        p.counts(false)
    ));
    Ok(Output {
        text: out,
        warnings,
    })
}

/// An import planned against the zone database.
struct Import {
    zone: String,
    /// The zone's row; None for a zone the node does not have.
    row: Option<ZoneRow>,
    plan: Plan,
    warnings: Vec<String>,
}

impl Import {
    /// Plans the import of the zone file `text` into zone, reading conn
    /// (None: no zone database), and checks the zone it makes.
    fn plan(
        conn: Option<&Connection>,
        zone: &str,
        text: &str,
        replace: bool,
    ) -> Result<Import, String> {
        let zone = record::zone_name(zone)?;
        if text.trim().is_empty() {
            return Err("the zone file is empty".into());
        }
        let row = match conn {
            Some(conn) => zone_row(conn, &zone)?,
            None => None,
        };
        let limits = zonefile::Limits {
            max_bytes: usize::MAX,
            max_records: usize::MAX,
        };
        let parsed = zonefile::parse(&zone, text, limits).map_err(|e| file_errors(&e))?;
        let existing = match (conn, &row) {
            (Some(conn), Some(_)) => db::zone_records(conn, &zone)?,
            _ => Vec::new(),
        };
        let p = plan(&zone, &existing, parsed, replace);
        let problems = check(&zone, &existing, &p);
        if !problems.is_empty() {
            return Err(file_errors(&problems));
        }
        let mut warnings: Vec<String> = p.warnings.iter().map(LineError::to_string).collect();
        if row.is_some() {
            warnings.extend(apex_ns_change(&zone, &existing, &p));
        }
        Ok(Import {
            zone,
            row,
            plan: p,
            warnings,
        })
    }
}

/// A warning when `p` changes the names of the apex NS records of zone,
/// which holds `existing`: they are the zone's name servers.
fn apex_ns_change(zone: &str, existing: &[RecordRow], p: &Plan) -> Option<String> {
    let apex_ns = |name: &str, t: u16| t == rtype::NS && owner_of(zone, name).is_empty();
    let gone: HashSet<&str> = p.remove.iter().map(|r| r.id.as_str()).collect();
    let mut before = BTreeMap::new();
    let mut after = BTreeMap::new();
    for r in existing.iter().filter(|r| apex_ns(&r.name, r.rtype)) {
        before.insert(data_key(r.rtype, &r.data), r.data.as_str());
        if !gone.contains(r.id.as_str()) {
            after.insert(data_key(r.rtype, &r.data), r.data.as_str());
        }
    }
    for (_, r) in p.add.iter().filter(|(_, r)| apex_ns(&r.name, r.rtype)) {
        after.insert(data_key(r.rtype, &r.data), r.data.as_str());
    }
    if before.keys().eq(after.keys()) {
        return None;
    }
    let names = |m: &BTreeMap<String, &str>| match m.values().copied().collect::<Vec<_>>() {
        v if v.is_empty() => "none".to_string(),
        v => v.join(" "),
    };
    Some(format!(
        "the zone's apex NS records change from {} to {}: the file's apex NS records replace the zone's",
        names(&before),
        names(&after)
    ))
}

/// Every zone's SOA as a zone-file line, by name.
pub fn list_zones(conn: &Connection, c: &SoaConfig) -> Result<String, String> {
    let mut rows = db::zone_rows(conn, None)?;
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    let mut out = String::new();
    for row in rows {
        let s = soa(c, &row);
        out.push_str(&format!(
            "{}.\t{}\tIN\tSOA\t{} {} {} {} {} {} {}\n",
            row.name, s.ttl, s.mname, s.rname, s.serial, s.refresh, s.retry, s.expire, s.minimum
        ));
    }
    Ok(out)
}

/// The records of zone as zone-file lines ([`zonefile::record_lines`]);
/// standalone: the database is a standalone node's.
pub fn list_records(conn: &Connection, zone: &str, standalone: bool) -> Result<String, String> {
    let zone = record::zone_name(zone)?;
    zone_row(conn, &zone)?.ok_or_else(|| no_zone(&zone, standalone))?;
    let rows = db::zone_records(conn, &zone)?;
    let records: Vec<Record<'_>> = rows.iter().map(stored).collect();
    Ok(zonefile::record_lines(&zone, &records)
        .into_iter()
        .map(|l| l + "\n")
        .collect())
}

/// Zone as a zone file, with the SOA the node serves; standalone: the
/// database is a standalone node's.
pub fn export(
    conn: &Connection,
    c: &SoaConfig,
    zone: &str,
    standalone: bool,
) -> Result<String, String> {
    let zone = record::zone_name(zone)?;
    let row = zone_row(conn, &zone)?.ok_or_else(|| no_zone(&zone, standalone))?;
    let rows = db::zone_records(conn, &zone)?;
    let records: Vec<Record<'_>> = rows.iter().map(stored).collect();
    Ok(zonefile::serialize(&zone, Some(&soa(c, &row)), &records))
}

/// The SOA the node serves for row: the zone's timers where it stores
/// them, else the config's; the negative-caching TTL as TTL and MINIMUM.
fn soa(c: &SoaConfig, row: &ZoneRow) -> Soa {
    let or = |v: u32, d: u32| if v == 0 { d } else { v };
    let minimum = or(row.min_ttl, c.minimum);
    Soa {
        line: 0,
        ttl: minimum,
        mname: c.mname.to_string(),
        rname: c.rname.to_string(),
        serial: row.serial,
        refresh: or(row.refresh, c.refresh),
        retry: or(row.retry, c.retry),
        expire: or(row.expire, c.expire),
        minimum,
    }
}

fn zone_row(conn: &Connection, zone: &str) -> Result<Option<ZoneRow>, String> {
    Ok(db::zone_rows(conn, Some(zone))?.into_iter().next())
}

/// The error for a zone the database does not have; standalone: with how
/// to add it (an edge node's zones come from the control plane).
fn no_zone(zone: &str, standalone: bool) -> String {
    if standalone {
        format!("no zone {zone}; add it with `miggidns zone add {zone}`")
    } else {
        format!("no zone {zone}")
    }
}

/// The error of a command on a standalone node that has no zone database
/// (at db) yet: for zone, or with None for the zone list.
pub fn no_database(db: &Path, zone: Option<&str>) -> String {
    let at = std::path::absolute(db).unwrap_or_else(|_| db.to_path_buf());
    match zone.map(record::zone_name) {
        Some(Err(e)) => e,
        Some(Ok(zone)) => format!(
            "no zone {zone}: there are no zones yet (no zone database at {}); add it with `miggidns zone add {zone}`",
            at.display()
        ),
        None => format!(
            "there are no zones yet (no zone database at {}); add one with `miggidns zone add <zone>`",
            at.display()
        ),
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// The next SOA serial, as the control plane makes it: today's date as
/// YYYYMMDD00, or one more than the current serial if that is not
/// smaller.
fn serial_after(current: u32, today: time::Date) -> u32 {
    let dated = today.year() as u32 * 1_000_000
        + u32::from(u8::from(today.month())) * 10_000
        + u32::from(today.day()) * 100;
    if dated > current {
        dated
    } else {
        current.wrapping_add(1)
    }
}

/// A new record id: 96 random bits in hex.
fn new_id() -> Result<String, String> {
    let mut b = [0u8; 12];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| "no system random numbers".to_string())?;
    Ok(b.iter().map(|b| format!("{b:02x}")).collect())
}

/// A record as the commands handle it: name as stored ("@" or "" for the
/// apex, else relative), data in the stored form.
#[derive(Clone, Debug, PartialEq)]
struct Rec {
    name: String,
    rtype: u16,
    ttl: u32,
    data: String,
}

impl Rec {
    fn record(&self) -> Record<'_> {
        Record {
            name: &self.name,
            rtype: self.rtype,
            ttl: self.ttl,
            data: &self.data,
        }
    }

    fn from_row(r: &RecordRow) -> Rec {
        Rec {
            name: r.name.clone(),
            rtype: r.rtype,
            ttl: r.ttl,
            data: r.data.clone(),
        }
    }

    fn proto(&self, t: pb::UpdateType, id: String) -> pb::Record {
        pb::Record {
            update_type: t as i32,
            id,
            name: self.name.clone(),
            r#type: u32::from(self.rtype),
            ttl: self.ttl,
            data: self.data.clone(),
            ..Default::default()
        }
    }
}

impl From<&ZoneRecord> for Rec {
    fn from(r: &ZoneRecord) -> Rec {
        Rec {
            name: r.name.clone(),
            rtype: r.rtype,
            ttl: r.ttl,
            data: r.data.clone(),
        }
    }
}

/// A stored record for the checks.
fn stored(r: &RecordRow) -> Record<'_> {
    Record {
        name: &r.name,
        rtype: r.rtype,
        ttl: r.ttl,
        data: &r.data,
    }
}

/// records as zone-file lines, each after prefix.
fn lines(zone: &str, records: &[Rec], prefix: &str) -> String {
    let records: Vec<Record<'_>> = records.iter().map(Rec::record).collect();
    zonefile::record_lines(zone, &records)
        .into_iter()
        .map(|l| format!("{prefix}{l}\n"))
        .collect()
}

/// The owner of a stored or imported name: relative, "" for the apex; a
/// name that is no valid one stays as it is.
fn owner_of(zone: &str, name: &str) -> String {
    record::owner(zone, name).unwrap_or_else(|_| name.to_string())
}

/// Errors in a zone file as one message.
fn file_errors(errors: &[LineError]) -> String {
    let mut m = format!(
        "the zone file has {} error{}:",
        errors.len(),
        plural(errors.len())
    );
    for e in errors {
        m.push_str(&format!("\n  {e}"));
    }
    m
}

/// What an import does to a zone.
#[derive(Debug, Default)]
struct Plan {
    /// New records, with the file's line.
    add: Vec<(usize, ZoneRecord)>,
    /// Records that get the file's TTL: the line, the record, the TTL.
    update: Vec<(usize, RecordRow, u32)>,
    remove: Vec<RecordRow>,
    /// The zone's records that stay as they are.
    unchanged: usize,
    warnings: Vec<LineError>,
}

impl Plan {
    fn is_empty(&self) -> bool {
        self.add.is_empty() && self.update.is_empty() && self.remove.is_empty()
    }

    /// How many records it adds, changes, removes and keeps; done: as done.
    fn counts(&self, done: bool) -> String {
        let verb = |past: &'static str, future: &'static str| if done { past } else { future };
        format!(
            "{} {}, {} {}, {} {}, {} unchanged",
            self.add.len(),
            verb("added", "to add"),
            self.update.len(),
            verb("changed", "to change"),
            self.remove.len(),
            verb("removed", "to remove"),
            self.unchanged
        )
    }
}

/// What records of type `t` with data `data` compare by: the stored form,
/// names in lower case where they compare so ([`record::same_data`]). Data
/// that does not parse compares as it is.
fn data_key(t: u16, data: &str) -> String {
    match zonefile::canonical_data(t, data) {
        Ok(key)
            if matches!(
                t,
                rtype::NS | rtype::CNAME | rtype::PTR | rtype::MX | rtype::SRV | record::TYPE_ALIAS
            ) =>
        {
            key.to_ascii_lowercase()
        }
        Ok(key) => key,
        Err(_) => format!("\0{data}"),
    }
}

/// Plans the import of `parsed` into zone, which holds `existing`, by
/// RRset (see the module's doc).
fn plan(zone: &str, existing: &[RecordRow], parsed: ParsedZone, replace: bool) -> Plan {
    let mut p = Plan {
        warnings: parsed.warnings,
        ..Plan::default()
    };
    if let Some(soa) = &parsed.soa {
        p.warnings.push(LineError {
            line: soa.line,
            message: "SOA record skipped: the node makes the zone's SOA from its config".into(),
        });
    }
    // The file's RRsets, each record with its data's key, in file order.
    type FileSet = Vec<(String, ZoneRecord)>;
    let mut file: BTreeMap<(String, u16), FileSet> = BTreeMap::new();
    let mut seen: HashMap<(String, u16, String), usize> = HashMap::new();
    for mut r in parsed.records {
        let owner = owner_of(zone, &r.name);
        if r.ttl == 1 {
            p.warnings.push(LineError {
                line: r.line,
                message: format!("TTL 1 (automatic) set to the default TTL, {DEFAULT_TTL}"),
            });
            r.ttl = DEFAULT_TTL;
        }
        let key = data_key(r.rtype, &r.data);
        if let Some(first) = seen.get(&(owner.clone(), r.rtype, key.clone())) {
            p.warnings.push(LineError {
                line: r.line,
                message: format!("duplicate of the record at line {first}: skipped"),
            });
            continue;
        }
        seen.insert((owner.clone(), r.rtype, key.clone()), r.line);
        file.entry((owner, r.rtype)).or_default().push((key, r));
    }

    let mut ours: BTreeMap<(String, u16), Vec<&RecordRow>> = BTreeMap::new();
    for row in existing {
        ours.entry((owner_of(zone, &row.name), row.rtype))
            .or_default()
            .push(row);
    }
    for (key, records) in &file {
        let rows = ours.remove(key).unwrap_or_default();
        let mut by_data: HashMap<String, Vec<&RecordRow>> = HashMap::new();
        for row in rows.iter().rev() {
            by_data
                .entry(data_key(row.rtype, &row.data))
                .or_default()
                .push(row);
        }
        let mut kept = HashSet::new();
        for (data, r) in records {
            match by_data.get_mut(data).and_then(Vec::pop) {
                Some(row) => {
                    kept.insert(row.id.as_str());
                    if row.ttl == r.ttl {
                        p.unchanged += 1;
                    } else {
                        p.update.push((r.line, row.clone(), r.ttl));
                    }
                }
                None => p.add.push((r.line, r.clone())),
            }
        }
        p.remove.extend(
            rows.into_iter()
                .filter(|row| !kept.contains(row.id.as_str()))
                .cloned(),
        );
    }
    for ((owner, t), rows) in ours {
        let apex_ns = owner.is_empty() && t == rtype::NS;
        if replace && !apex_ns {
            p.remove.extend(rows.into_iter().cloned());
        } else {
            p.unchanged += rows.len();
        }
    }
    p.warnings.sort_by_key(|w| w.line);
    p
}

/// Checks every record `p` adds or changes against the zone as it would be
/// after it: on its own, and against the other records at its name. All
/// errors, up to [`zonefile::MAX_ERRORS`], in line order.
fn check(zone: &str, existing: &[RecordRow], p: &Plan) -> Vec<LineError> {
    let gone: HashSet<&str> = p
        .remove
        .iter()
        .map(|r| r.id.as_str())
        .chain(p.update.iter().map(|(_, before, _)| before.id.as_str()))
        .collect();
    // The records after the import, the changed ones with their line.
    let mut after: Vec<(Option<usize>, Rec)> = existing
        .iter()
        .filter(|r| !gone.contains(r.id.as_str()))
        .map(|r| (None, Rec::from_row(r)))
        .collect();
    for (line, before, ttl) in &p.update {
        after.push((
            Some(*line),
            Rec {
                ttl: *ttl,
                ..Rec::from_row(before)
            },
        ));
    }
    for (line, r) in &p.add {
        after.push((Some(*line), Rec::from(r)));
    }
    // Every rule is about one name.
    let mut by_owner: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, (_, r)) in after.iter().enumerate() {
        if let Ok(owner) = record::owner(zone, &r.name) {
            by_owner.entry(owner).or_default().push(i);
        }
    }
    let mut problems = Vec::new();
    for (i, (line, r)) in after.iter().enumerate() {
        let Some(line) = *line else { continue };
        let candidate = r.record();
        if let Err(message) = record::validate(zone, &candidate) {
            problems.push(LineError { line, message });
            continue;
        }
        let Ok(owner) = record::owner(zone, &r.name) else {
            continue;
        };
        let others: Vec<Record<'_>> = by_owner
            .get(&owner)
            .into_iter()
            .flatten()
            .filter(|&&j| j != i)
            .map(|&j| after[j].1.record())
            .collect();
        if let Err(message) = record::check_set(zone, &candidate, &others) {
            problems.push(LineError { line, message });
        }
    }
    problems.sort_by_key(|p| p.line);
    problems.truncate(zonefile::MAX_ERRORS);
    problems
}

#[cfg(test)]
mod tests;
