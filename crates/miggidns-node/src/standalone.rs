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
        if !spec.has_data {
            return Err(format!(
                "{:?}: no record data; want {RECORD_FORM}",
                spec.line
            ));
        }
        let (r, mut warnings) = parse_record(&zone, &spec.line, ttl.unwrap_or(DEFAULT_TTL))?;
        warnings.extend(spec.note);
        warnings.extend(relative_target(&zone, spec.target.as_deref()));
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
            let (r, mut warnings) = parse_record(&zone, &spec.line, DEFAULT_TTL)?;
            warnings.extend(spec.note.clone());
            warnings.extend(relative_target(&zone, spec.target.as_deref()));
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
            let owner = owner_word(&zone, &spec.owner)?;
            let t = type_word(&spec.rtype)?;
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

/// How a record is given.
pub const RECORD_FORM: &str = "<name> [<ttl>] [IN] <type> <data>";

/// A record as the command line gives it: one zone-file line
/// (`'www 300 IN A 192.0.2.1'`), or its fields as separate words (`www A
/// 192.0.2.1`). Separate words are joined into a line; the data words of a
/// TXT record become one string (unless one is quoted already), so that
/// `TXT v=spf1 -all` is the string "v=spf1 -all".
#[derive(Debug, PartialEq)]
struct Spec {
    /// The record as one zone-file line.
    line: String,
    /// The owner and type as given.
    owner: String,
    rtype: String,
    /// Whether data follows the type: without, the spec names an RRset.
    has_data: bool,
    /// Whether a TTL comes before the type.
    has_ttl: bool,
    /// A warning about how the line reads.
    note: Option<String>,
    /// The name in the data a record points to (MX exchange, CNAME target,
    /// ...).
    target: Option<String>,
}

impl Spec {
    fn parse(words: &[String]) -> Result<Spec, String> {
        let (tokens, one): (Vec<&str>, bool) = match words {
            [] => return Err(format!("no record; want {RECORD_FORM}")),
            [line] => (line.split_whitespace().collect(), true),
            _ => (words.iter().map(String::as_str).collect(), false),
        };
        // As the zone file parser reads a line: the owner, TTL and class in
        // either order, then the type.
        let mut i = 1;
        while i < tokens.len()
            && (tokens[i].starts_with(|c: char| c.is_ascii_digit()) || is_class(tokens[i]))
        {
            i += 1;
        }
        let (Some(owner), Some(t)) = (tokens.first(), tokens.get(i)) else {
            return Err(format!(
                "{:?}: no record type; want {RECORD_FORM}",
                words.join(" ")
            ));
        };
        let data = &tokens[i + 1..];
        // Zone-file rules: unquoted words are strings of their own, stored
        // joined without spaces.
        let note = (one
            && t.eq_ignore_ascii_case("TXT")
            && data.len() > 1
            && !data.iter().any(|d| d.starts_with('"')))
        .then(|| {
            format!(
                "TXT data {:?} is {} strings, joined without spaces; quote it for one string with spaces",
                data.join(" "),
                data.len()
            )
        });
        let line = if one {
            words[0].trim().to_string()
        } else {
            let data = if t.eq_ignore_ascii_case("TXT")
                && !data.is_empty()
                && !data.iter().any(|d| d.starts_with('"'))
            {
                quote(&data.join(" "))
            } else {
                data.join(" ")
            };
            format!("{} {data}", tokens[..=i].join(" "))
                .trim_end()
                .to_string()
        };
        unquoted_semicolon(&line)?;
        // A data word may hold several, as the shell leaves a quoted one.
        let data_words: Vec<&str> = data.iter().flat_map(|d| d.split_whitespace()).collect();
        Ok(Spec {
            owner: owner.to_string(),
            rtype: t.to_string(),
            has_data: !data.is_empty(),
            has_ttl: tokens[1..i]
                .iter()
                .any(|w| w.starts_with(|c: char| c.is_ascii_digit())),
            note,
            target: target(t, &data_words).map(str::to_string),
            line,
        })
    }
}

/// Refuses a record line with a `;` outside double quotes: the zone-file
/// parser reads the rest of the line as a comment, which would cut the
/// record short.
fn unquoted_semicolon(line: &str) -> Result<(), String> {
    let mut quoted = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '"' => quoted = !quoted,
            ';' if !quoted => {
                return Err(format!(
                    "{line:?}: a ; outside double quotes starts a zone-file comment and would cut the record short; put the data in double quotes, e.g. '@ CAA 0 issue \"ca.example.net; validationmethods=dns-01\"'"
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// The data word of a record that names its target, if its type has one.
fn target<'a>(rtype: &str, data: &[&'a str]) -> Option<&'a str> {
    let at = match rtype.to_ascii_uppercase().as_str() {
        "CNAME" | "NS" | "PTR" | "DNAME" | "ALIAS" => 0,
        "MX" | "HTTPS" | "SVCB" => 1,
        "SRV" => 3,
        _ => return None,
    };
    data.get(at).copied()
}

/// A note on a target name with dots but no trailing dot that does not end
/// in the zone's name (the zone-file parser notes that case): zone-file rules
/// take it relative to the zone, so `MX 10 mx.example.net` in example.com
/// points to mx.example.net.example.com.
fn relative_target(zone: &str, target: Option<&str>) -> Option<String> {
    let name = target?;
    let lower = name.to_ascii_lowercase();
    let in_zone = lower == zone || lower.ends_with(&format!(".{zone}"));
    (name.contains('.') && !name.ends_with('.') && !in_zone).then(|| {
        format!(
            "{name:?} has no trailing dot, so it is relative to the zone: {name}.{zone}.; write \"{name}.\" for the name itself"
        )
    })
}

fn is_class(s: &str) -> bool {
    let u = s.to_ascii_uppercase();
    matches!(u.as_str(), "IN" | "CH" | "CS" | "HS" | "NONE" | "ANY")
        || u.strip_prefix("CLASS")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
}

/// s as one zone-file string.
fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The one record of the zone-file line `line`, TTL `ttl` unless it gives
/// one, and the parser's notes on it.
fn parse_record(zone: &str, line: &str, ttl: u32) -> Result<(ZoneRecord, Vec<String>), String> {
    let text = format!("$TTL {ttl}\n{line}\n");
    let parsed = zonefile::parse(zone, &text, zonefile::Limits::default()).map_err(|e| {
        e.iter()
            .map(|e| e.message.clone())
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    let ParsedZone {
        soa,
        records,
        warnings,
    } = parsed;
    if soa.is_some() {
        return Err(
            "the SOA is not a record: the node makes each zone's SOA from its config".into(),
        );
    }
    let notes = warnings.into_iter().map(|w| w.message).collect::<Vec<_>>();
    match <[ZoneRecord; 1]>::try_from(records) {
        Ok([r]) => Ok((r, notes)),
        Err(records) if records.is_empty() => Err(notes
            .into_iter()
            .next()
            .unwrap_or_else(|| format!("{line:?}: no record"))),
        Err(_) => Err(format!(
            "{line:?}: more than one record; give one at a time, or use zone import"
        )),
    }
}

/// The owner of a stored or imported name: relative, "" for the apex; a
/// name that is no valid one stays as it is.
fn owner_of(zone: &str, name: &str) -> String {
    record::owner(zone, name).unwrap_or_else(|_| name.to_string())
}

/// The owner a name word gives, read as the zone file parser reads an
/// owner: relative to zone unless it ends in a dot or in the zone's name.
fn owner_word(zone: &str, word: &str) -> Result<String, String> {
    let lower = word.to_ascii_lowercase();
    if !word.ends_with('.') && (lower == zone || lower.ends_with(&format!(".{zone}"))) {
        return record::owner(zone, &format!("{word}."));
    }
    record::owner(zone, word)
}

/// The type a type word names.
fn type_word(word: &str) -> Result<u16, String> {
    let u = word.to_ascii_uppercase();
    if u == "SOA" {
        return Err(
            "the SOA is not a record: the node makes each zone's SOA from its config".into(),
        );
    }
    record::type_from_name(&u).ok_or_else(|| format!("record type {word} is not supported"))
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
mod tests {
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
        assert!(
            records(&s, "example.com").contains("example.com.\t300\tIN\tNS\tns2.example.net.\n")
        );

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
}
