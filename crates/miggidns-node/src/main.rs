//! miggidns node: the authoritative DNS server. Settings come from a TOML
//! file (config.rs). An edge node syncs its zones from the control plane; a
//! standalone one has them managed with the zone and record commands
//! (standalone.rs).

mod alias;
mod binds;
mod config;
mod cookie;
mod db;
mod dnssec;
mod engine;
mod handover;
mod health;
mod identity;
mod notify;
mod release;
mod server;
mod standalone;
mod state;
mod stats;
mod sync;
mod systemd;
mod transfer;
mod zone;

use miggidns_dns::{rdata, wire};

pub mod pb {
    tonic::include_proto!("dns");
}

use clap::{Args, Parser, Subcommand};
use engine::Engine;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use tracing::{error, info, warn};

#[derive(Parser)]
#[command(name = "miggidns", about = "miggidns DNS node", version = sync::version_static())]
struct Cli {
    /// configuration file (TOML) [default: /etc/miggidns/miggidns.toml]
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve DNS from the local zone database
    Start(StartArgs),
    /// Replace the running node with the binary at its path, without a
    /// query going unanswered: the new process takes over the listening
    /// sockets, then the old one exits
    Upgrade {
        /// the new binary, installed at the path the node runs from
        #[arg(long, value_name = "PATH", required_unless_present = "github")]
        binary: Option<PathBuf>,
        /// Download the latest GitHub release and replace this executable
        #[arg(long, conflicts_with = "binary")]
        github: bool,
        /// Allow reinstalling the same version or downgrading
        #[arg(long, requires = "github", conflicts_with = "binary")]
        force: bool,
    },
    /// Register this node with the control plane and store its identity
    Register(RegisterArgs),
    /// Check the config file and print what it sets
    Check,
    /// Add, remove, list, import and export zones (writes: standalone mode
    /// only)
    #[command(subcommand)]
    Zone(ZoneCommand),
    /// Add, remove and list the records of a zone (writes: standalone mode
    /// only)
    #[command(subcommand)]
    Record(RecordCommand),
}

#[derive(Subcommand)]
enum ZoneCommand {
    /// Add a zone; the node makes its SOA from the config, the serial from
    /// today's date
    Add {
        /// zone name, e.g. example.com
        zone: String,
        /// name server of the zone: an NS record at the apex, TTL 86400;
        /// repeatable
        #[arg(long, value_name = "NAME", action = clap::ArgAction::Append)]
        ns: Vec<String>,
    },
    /// Remove a zone and its records
    Remove {
        /// zone name
        zone: String,
    },
    /// Print each zone's SOA as a zone-file line
    List,
    /// Read a zone file into a zone (added if missing): each RRset of the
    /// file replaces the zone's; the SOA and DNSSEC records are skipped, TTL
    /// 1 becomes 3600
    Import {
        /// zone name
        zone: String,
        /// zone file; - reads standard input
        file: PathBuf,
        /// also remove the zone's RRsets the file does not have (apex NS
        /// records stay unless the file has some)
        #[arg(long, action = clap::ArgAction::SetTrue)]
        replace: bool,
        /// print what would change and change nothing
        #[arg(long, action = clap::ArgAction::SetTrue)]
        dry_run: bool,
    },
    /// Print a zone as a zone file, with the SOA the node serves
    Export {
        /// zone name
        zone: String,
    },
}

#[derive(Subcommand)]
enum RecordCommand {
    /// Add a record, given as one zone-file line ('www 300 IN A 192.0.2.1')
    /// or as separate words (www A 192.0.2.1 --ttl 300); names are relative
    /// to the zone or absolute; as separate words, the data words of a TXT
    /// record are one string
    Add {
        /// zone name
        zone: String,
        /// <name> [<ttl>] [IN] <type> <data>; -- before the record lets words
        /// start with - (TXT v=spf1 -all)
        #[arg(required = true, num_args = 1.., value_name = "RECORD")]
        record: Vec<String>,
        /// TTL of a record that gives none [default: the TTL of the RRset it
        /// joins, else 3600]
        #[arg(long)]
        ttl: Option<u32>,
    },
    /// Remove a record (name, type and data), or with only name and type the
    /// whole RRset; given as for add
    Remove {
        /// zone name
        zone: String,
        /// <name> [<ttl>] [IN] <type> [<data>]; -- before the record lets
        /// words start with -
        #[arg(required = true, num_args = 1.., value_name = "RECORD")]
        record: Vec<String>,
    },
    /// Print a zone's records as zone-file lines
    List {
        /// zone name
        zone: String,
    },
}

#[derive(Args)]
struct StartArgs {
    /// drop at once the zones whose removal the zone-drop guard holds back
    /// (more than half of the established zones within an hour), and hold
    /// back none
    #[arg(long, num_args = 0..=1, default_missing_value = "true", default_value = "false", action = clap::ArgAction::Set)]
    allow_zone_drop: bool,
    /// seconds between heartbeats to the control plane
    #[arg(long, default_value_t = 10, hide = true)]
    heartbeat: u64,
}

#[derive(Args)]
struct RegisterArgs {
    /// join token
    join_token: Option<String>,
    /// join token or bare setup key, instead of the argument
    #[arg(long, default_value = "")]
    setup_key: String,
    /// SHA-256 of the control plane CA, with a bare setup key
    #[arg(long, default_value = "")]
    ca_fingerprint: String,
    /// control plane mTLS endpoint (https://host:port), with a bare setup
    /// key [default: management_url in the config file]
    #[arg(long)]
    management_url: Option<String>,
    /// node name shown in the control plane (default: hostname)
    #[arg(long, default_value = "")]
    name: String,
    /// register again even if the state file already holds a node id
    #[arg(long, num_args = 0..=1, default_missing_value = "true", default_value = "false", action = clap::ArgAction::Set)]
    force: bool,
}

const RESOLV_CONF: &str = "/etc/resolv.conf";

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(&cli) {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

fn run(cli: &Cli) -> Result<(), String> {
    let path = cli
        .config
        .clone()
        .unwrap_or_else(|| config::DEFAULT_PATH.into());
    let cfg = match &cli.cmd {
        Command::Start(a) => {
            // Started by a handover, the old process learns why this one
            // does not serve.
            let mut successor = handover::Successor::from_env()?;
            let res = run_start(cli, a, &mut successor);
            if let (Err(e), Some(s)) = (&res, successor.as_mut()) {
                s.fail(e);
            }
            return res;
        }
        Command::Upgrade { binary, force, .. } => {
            let Some(c) = config::open(cli.config.as_deref(), true)? else {
                unreachable!("a required config is never missing")
            };
            println!(
                "{}",
                match binary {
                    Some(binary) => handover::upgrade(binary, &path, &state_dir(&c.state)),
                    None => release::upgrade(&path, &state_dir(&c.state), *force),
                }?
            );
            return Ok(());
        }
        // Registers on the defaults without a config file.
        Command::Register(_) => config::open(cli.config.as_deref(), false)?.unwrap_or_default(),
        Command::Check => {
            let Some(c) = config::open(cli.config.as_deref(), true)? else {
                unreachable!("a required config is never missing")
            };
            c.validate()?;
            for w in c.check_warnings() {
                eprintln!("{}: warning: {w}", path.display());
            }
            println!(
                "{}: OK, mode {}, id {:?}, listen {}, db {}, dnssec key files {}",
                path.display(),
                c.mode.to_ascii_lowercase(),
                c.id,
                c.listen.join(" "),
                c.db.display(),
                if c.dnssec { "on" } else { "off" }
            );
            return Ok(());
        }
        Command::Zone(_) | Command::Record(_) => {
            let Some(c) = config::open(cli.config.as_deref(), true)? else {
                unreachable!("a required config is never missing")
            };
            c.mode()?;
            // Standard output is the commands' (zone files, record lines).
            tracing_subscriber::fmt()
                .with_max_level(c.level()?)
                .with_ansi(false)
                .with_target(false)
                .with_writer(std::io::stderr)
                .init();
            return zone_command(&c, &path, &cli.cmd);
        }
    };
    init_log(&cfg)?;

    match &cli.cmd {
        Command::Register(a) => {
            if cfg.mode()? == config::Mode::Standalone {
                return Err(format!(
                    "this node runs in standalone mode ({}): it has no control plane to register with",
                    path.display()
                ));
            }
            register(&cfg, a)
        }
        Command::Start(_)
        | Command::Upgrade { .. }
        | Command::Check
        | Command::Zone(_)
        | Command::Record(_) => unreachable!(),
    }
}

fn init_log(cfg: &config::Config) -> Result<(), String> {
    tracing_subscriber::fmt()
        .with_max_level(cfg.level()?)
        .with_ansi(false)
        .with_target(false)
        .with_writer(std::io::stdout)
        .init();
    Ok(())
}

fn run_start(
    cli: &Cli,
    a: &StartArgs,
    successor: &mut Option<handover::Successor>,
) -> Result<(), String> {
    let Some(cfg) = config::open(cli.config.as_deref(), true)? else {
        unreachable!("a required config is never missing")
    };
    init_log(&cfg)?;
    cfg.validate()?;
    start(&cfg, a, successor)
}

/// Runs a zone or record command: writes need a standalone node, reads
/// (list, export) work on any. A standalone node's zone database is created
/// by the first command that adds a zone, and by no other.
fn zone_command(c: &config::Config, path: &Path, cmd: &Command) -> Result<(), String> {
    use standalone::Store;
    let standalone = c.mode()? == config::Mode::Standalone;
    for w in c.path_warnings() {
        eprintln!("warning: {w}");
    }
    // No database: a standalone node without zones yet.
    let missing = standalone
        && !c
            .db
            .try_exists()
            .map_err(|e| format!("{}: {e}", c.db.display()))?;
    let read = |zone: Option<&str>| {
        if missing {
            return Err(standalone::no_database(&c.db, zone));
        }
        db::open_read_only(&c.db)
    };
    // A write to a zone that has to exist.
    let write = |zone: &str| {
        if missing {
            return Err(standalone::no_database(&c.db, Some(zone)));
        }
        Store::open(c, path, standalone::LOCK_WAIT)
    };
    // A write that may add the zone, and so the database: on a node
    // without one, `check` first, so that a failing command creates none.
    let add = |check: &dyn Fn() -> Result<(), String>| {
        if missing {
            check()?;
        }
        Store::open(c, path, standalone::LOCK_WAIT)
    };
    let out = match cmd {
        Command::Zone(z) => match z {
            ZoneCommand::Add { zone, ns } => {
                add(&|| standalone::check_new_zone(zone, ns))?.add_zone(zone, ns)?
            }
            ZoneCommand::Remove { zone } => write(zone)?.remove_zone(zone)?,
            ZoneCommand::List => standalone::Output {
                text: standalone::list_zones(&read(None)?, &c.soa()?)?,
                ..Default::default()
            },
            ZoneCommand::Import {
                zone,
                file,
                replace,
                dry_run,
            } => {
                if !standalone {
                    return Err(standalone::edge_refusal(path));
                }
                // The file first: a missing one creates nothing, and no
                // other command waits while standard input is read.
                let text = if file.as_os_str() == "-" {
                    std::io::read_to_string(std::io::stdin())
                        .map_err(|e| format!("read standard input: {e}"))?
                } else {
                    std::fs::read_to_string(file)
                        .map_err(|e| format!("read {}: {e}", file.display()))?
                };
                if *dry_run {
                    // Read only: nothing is created or written, not even
                    // the database's tables.
                    if missing {
                        standalone::import_dry_run(None, zone, &text, *replace)?
                    } else {
                        let conn = db::open_read_only(&c.db)?;
                        standalone::import_dry_run(Some(&conn), zone, &text, *replace)?
                    }
                } else {
                    add(&|| standalone::import_dry_run(None, zone, &text, *replace).map(|_| ()))?
                        .import(zone, &text, *replace)?
                }
            }
            ZoneCommand::Export { zone } => standalone::Output {
                text: standalone::export(&read(Some(zone))?, &c.soa()?, zone, standalone)?,
                ..Default::default()
            },
        },
        Command::Record(r) => match r {
            RecordCommand::Add { zone, record, ttl } => {
                write(zone)?.add_record(zone, record, *ttl)?
            }
            RecordCommand::Remove { zone, record } => write(zone)?.remove_record(zone, record)?,
            RecordCommand::List { zone } => standalone::Output {
                text: standalone::list_records(&read(Some(zone))?, zone, standalone)?,
                ..Default::default()
            },
        },
        _ => unreachable!("not a zone or record command"),
    };
    if missing && c.db.exists() {
        let db = std::path::absolute(&c.db).unwrap_or_else(|_| c.db.clone());
        eprintln!("Created zone database {}", db.display());
    }
    for w in &out.warnings {
        eprintln!("warning: {w}");
    }
    print!("{}", out.text);
    Ok(())
}

fn threads() -> usize {
    if let Some(n) = std::env::var("MIGGIDNS_THREADS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| *n > 0)
    {
        return n;
    }
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

fn start(
    c: &config::Config,
    a: &StartArgs,
    successor: &mut Option<handover::Successor>,
) -> Result<(), String> {
    let standalone = c.mode()? == config::Mode::Standalone;
    let dir = state_dir(&c.state);
    // A registered node may start without a zone database: sync fills it.
    // A standalone node is never registered.
    let id = if standalone {
        None
    } else {
        identity::Identity::load(&dir)?
    };
    let create = standalone || id.is_some();
    let existed = c.db.exists();
    let conn = db::connect(&c.db, create).map_err(|e| {
        if !create && !existed {
            format!(
                "{e}; it is created on start once the node is registered (register <join-token>)"
            )
        } else {
            e
        }
    })?;
    if !existed {
        if standalone {
            info!(db = %c.db.display(), "Created zone database; add zones with `miggidns zone add`");
        } else {
            info!(db = %c.db.display(), "Created zone database; zone sync fills it");
        }
    }
    // Taken before the zones load: a command committing meanwhile is seen.
    let version = if standalone {
        Some(standalone::data_version(&conn)?)
    } else {
        None
    };

    let soa = c.soa()?;
    let upstream = if !c.alias_resolver.is_empty() {
        let up =
            alias::Upstream::new(&c.alias_resolver).map_err(|e| format!("alias_resolver: {e}"))?;
        info!(servers = ?up.servers(), "ALIAS upstream resolvers");
        Some(up)
    } else {
        match alias::Upstream::system(RESOLV_CONF) {
            Ok(up) => {
                info!(servers = ?up.servers(), from = RESOLV_CONF, "ALIAS upstream resolvers");
                Some(up)
            }
            Err(e) => {
                warn!(err = %e, "No upstream resolver for ALIAS records; ALIAS targets outside the served zones answer SERVFAIL");
                None
            }
        }
    };
    let listen = c.listen_addrs()?;
    if c.soa_mname == miggidns_dns::zonefile::DEFAULT_SOA_MNAME
        || c.soa_rname == miggidns_dns::zonefile::DEFAULT_SOA_RNAME
    {
        warn!(
            "SOA uses example names. Set soa_mname and soa_rname before delegating zones to this node."
        );
    }
    for w in c.listen_warnings() {
        warn!("{w}");
    }

    let t0 = std::time::Instant::now();
    let index = db::load_index(&conn)?;
    info!(zones = index.zones.len(), records = index.record_count(), index_bytes = index.heap_size(), took = ?t0.elapsed(), "Loaded zones");

    let cfg = engine::Config {
        nsid: c.id.as_bytes().to_vec(),
        dnssec: c.dnssec,
        soa,
        forward: (!c.update_forward.is_empty()).then(|| c.update_forward.clone()),
    };
    let engine = Arc::new(Engine::new(
        index,
        cfg,
        dnssec::KeyStore::new(&c.keys),
        upstream,
    ));
    // The last decided states: a restarted node answers as before until it
    // is synced again.
    sync::load_health(&conn, &engine)?;
    // Started by a handover, the sockets are the old process's, still
    // serving.
    let threads = threads();
    let sockets = match successor {
        Some(s) => s.take_sockets(&listen, threads)?,
        None => server::bind(&listen, threads)?,
    };
    let listeners = handover::Listeners::new(&sockets, &dir)?;
    if let Some(version) = version {
        return serve_standalone(c, conn, engine, sockets, listeners, version, successor);
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    // Before the pid file names this process: `upgrade` signals it then.
    let mut signals = rt.block_on(async { handover::Signals::new() })?;
    // The DNS threads stop on stop (or drain first); sync, heartbeats,
    // health checks and stats on sync_stop, which a handover sends before
    // the DNS threads are done.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    let (sync_stop_tx, sync_stop_rx) = tokio::sync::watch::channel(false);

    // Sync needs the database; the server only the index.
    let applier = db::Applier::new(conn)?;
    let syncer = Arc::new(sync::Syncer::new(applier, engine.clone()));
    syncer.applier.lock().unwrap().allow_zone_drop = a.allow_zone_drop;
    let heartbeat = std::time::Duration::from_secs(a.heartbeat.max(1));

    // Everything that can fail comes before serving: a successor that
    // failed after reading from the shared sockets would drop what it read.
    // A successor only checks here; it prepares sync again once its
    // predecessor released it, with the certificate on disk then.
    let sync = rt.block_on(async {
        prepare_sync(c, id, &dir, syncer.clone(), sync_stop_rx.clone(), heartbeat)
    })?;
    let handles = server::start(engine.clone(), sockets, stop_rx, drain_rx)?;
    let _pid_file = serving(&dir, successor)?;
    let predecessor = successor.as_mut().map(|s| (s.old_pid, s.take_release()));

    let mut syncer = Some(syncer);
    rt.block_on(async {
        // A successor leaves sync, heartbeats, health checks and stats to
        // its predecessor until that has released them: one writer to the
        // database, one process speaking for the node.
        let mut sync_tasks = Vec::new();
        if predecessor.is_none() {
            sync_tasks = spawn_all(sync);
        } else {
            drop(sync);
        }
        let handed_over = serve_until_exit(&mut signals, &listeners, predecessor, || {
            let Some(syncer) = &syncer else {
                return;
            };
            // The predecessor may have synced after this process loaded
            // its zones.
            if let Ok(applier) = syncer.applier.lock() {
                match db::load_index(&applier.conn) {
                    Ok(index) => {
                        info!(
                            zones = index.zones.len(),
                            records = index.record_count(),
                            "Reloaded zones"
                        );
                        engine.index.store(Arc::new(index));
                    }
                    Err(e) => {
                        syncer.set_stale();
                        error!(err = %e, "Reloading zones failed; serving the zones loaded before")
                    }
                }
                if let Err(e) = sync::load_health(&applier.conn, &engine) {
                    syncer.set_stale();
                    error!(err = %e, "Reloading health check states");
                }
            }
            let prepared = identity::Identity::load(&dir).and_then(|id| {
                prepare_sync(c, id, &dir, syncer.clone(), sync_stop_rx.clone(), heartbeat)
            });
            match prepared {
                Ok(tasks) => sync_tasks = spawn_all(tasks),
                Err(e) => error!(err = %e, "Zone sync not started"),
            }
        })
        .await;
        // After a handover: stop sync and the rest at once, close the
        // database, and so release both to the new process.
        let release = async {
            let _ = sync_stop_tx.send(true);
            while let Some(t) = sync_tasks.pop() {
                let _ = t.await;
            }
            close_db(&mut syncer).await
        };
        let unreleased = wind_down(
            handed_over,
            release,
            handles,
            &drain_tx,
            &stop_tx,
            &mut signals,
        )
        .await;
        let _ = sync_stop_tx.send(true);
        for t in sync_tasks {
            let _ = t.await;
        }
        // The new process starts sync when the release pipe closes: only
        // once the database is closed, or else when this process is gone.
        if close_db(&mut syncer).await {
            drop(unreleased);
        } else {
            std::mem::forget(unreleased);
        }
    });
    drop(rt);
    Ok(())
}

/// Closes the zone database, so that SQLite checkpoints its WAL, once
/// nothing else holds the syncer: a blocking sync step that is still
/// running (an update's transaction) gets CLOSE_DB_WAIT to finish. Whether
/// the database is closed; if not, the syncer stays in place.
async fn close_db(syncer: &mut Option<Arc<sync::Syncer>>) -> bool {
    const CLOSE_DB_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
    let Some(mut s) = syncer.take() else {
        return true;
    };
    let deadline = std::time::Instant::now() + CLOSE_DB_WAIT;
    loop {
        match Arc::try_unwrap(s) {
            Ok(s) => {
                drop(s);
                return true;
            }
            Err(back) if std::time::Instant::now() < deadline => {
                s = back;
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            Err(back) => {
                warn!("The zone database is still in use; it closes when that ends");
                *syncer = Some(back);
                return false;
            }
        }
    }
}

/// Serves a standalone node: no zone sync, no heartbeats, no health
/// checks; the zones are reloaded when the zone and record commands
/// change them. The zone watcher only reads the database, so a successor
/// starts it at once.
fn serve_standalone(
    c: &config::Config,
    conn: rusqlite::Connection,
    engine: Arc<Engine>,
    sockets: Vec<server::ThreadSockets>,
    listeners: handover::Listeners,
    version: i64,
    successor: &mut Option<handover::Successor>,
) -> Result<(), String> {
    if let Ok(st) = state::load(&c.state)
        && !st.node_id.is_empty()
    {
        warn!(node_id = %st.node_id, state = %c.state.display(), "Standalone mode: the registration with the control plane is not used");
    }
    info!("Standalone mode: zones are managed with `miggidns zone` and `miggidns record`");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    // Before the pid file names this process: `upgrade` signals it then.
    let mut signals = rt.block_on(async { handover::Signals::new() })?;
    // The DNS threads stop on stop (or drain first), the zone watcher on
    // watch_stop, which a handover sends before the DNS threads are done.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    let (watch_stop_tx, watch_stop_rx) = tokio::sync::watch::channel(false);
    // Everything that can fail comes before serving: a successor that
    // failed after reading from the shared sockets would drop what it read.
    let watcher = std::thread::Builder::new()
        .name("zone-watch".into())
        .spawn({
            let engine = engine.clone();
            move || standalone::watch(conn, engine, version, watch_stop_rx)
        })
        .map_err(|e| format!("start the zone watcher: {e}"))?;
    let mut watcher = Some(watcher);
    let stop_watcher = |watcher: &mut Option<std::thread::JoinHandle<()>>| {
        let _ = watch_stop_tx.send(true);
        if let Some(w) = watcher.take() {
            // The watcher closes the database, so SQLite checkpoints its
            // WAL.
            let _ = w.join();
        }
    };
    let handles = match server::start(engine, sockets, stop_rx, drain_rx) {
        Ok(h) => h,
        Err(e) => {
            stop_watcher(&mut watcher);
            return Err(e);
        }
    };
    let _pid_file = serving(&state_dir(&c.state), successor)?;
    let predecessor = successor.as_mut().map(|s| (s.old_pid, s.take_release()));
    let unreleased = rt.block_on(async {
        let handed_over = serve_until_exit(&mut signals, &listeners, predecessor, || {}).await;
        // After a handover the watcher stops at once, closing the
        // database, as a registered node releases its database.
        let release = async {
            let _ = watch_stop_tx.send(true);
            if let Some(w) = watcher.take() {
                let _ = tokio::task::spawn_blocking(move || w.join()).await;
            }
            true
        };
        wind_down(
            handed_over,
            release,
            handles,
            &drain_tx,
            &stop_tx,
            &mut signals,
        )
        .await
    });
    stop_watcher(&mut watcher);
    // The release pipe closes only now, once the watcher is done.
    drop(unreleased);
    drop(rt);
    Ok(())
}

/// Called once the DNS threads serve: tells systemd, writes the pid file
/// and tells a successor's predecessor, which then releases the database
/// and the control plane and exits. A successor tells systemd first that it
/// is the main process, then writes the pid file: one that cannot do both
/// does not serve, and its predecessor names itself in both again.
fn serving(
    dir: &Path,
    successor: &mut Option<handover::Successor>,
) -> Result<Option<handover::PidFile>, String> {
    let Some(s) = successor else {
        let pid_file = handover::PidFile::write(dir)
            .inspect_err(
                |e| warn!(err = %e, "No pid file: `miggidns upgrade` cannot find this node"),
            )
            .ok();
        if let Err(e) = systemd::notify("READY=1") {
            warn!(err = %e, "Telling systemd that the node serves");
        }
        return Ok(pid_file);
    };
    systemd::notify_main_pid(std::process::id())?;
    let pid_file = handover::PidFile::write(dir)?;
    // The pipe has no reader only once the predecessor is gone: then
    // serving on beats leaving nothing that serves.
    if let Err(e) = s.ready() {
        warn!(err = %e, "Reporting ready to the previous process");
    }
    info!(
        predecessor = s.old_pid,
        "Took over the listening sockets; serving"
    );
    Ok(Some(pid_file))
}

/// Serves until SIGINT or SIGTERM (None) or a handover to a new process
/// (then what releases the database and the control plane to it). A
/// successor gets its predecessor's pid and release pipe: it runs
/// on_release once the predecessor has released them, and refuses to hand
/// over before the predecessor has exited.
async fn serve_until_exit(
    signals: &mut handover::Signals,
    listeners: &handover::Listeners,
    predecessor: Option<(u32, Option<std::os::fd::OwnedFd>)>,
    mut on_release: impl FnMut(),
) -> Option<handover::Release> {
    let (pid, release) = match predecessor {
        Some((pid, release)) => (Some(pid), release),
        None => (None, None),
    };
    let mut waiting_release = pid.is_some();
    let mut waiting_exit = pid.is_some();
    let pid = pid.unwrap_or(0);
    let released = handover::released(release);
    tokio::pin!(released);
    let exited = handover::parent_exited(pid);
    tokio::pin!(exited);
    loop {
        tokio::select! {
            _ = &mut released, if waiting_release => {
                waiting_release = false;
                info!(predecessor = pid, "The previous process released the database and the control plane");
                on_release();
            }
            _ = &mut exited, if waiting_exit => {
                waiting_exit = false;
                info!(predecessor = pid, "The previous process has exited");
                // Gone, it uses neither any more.
                if waiting_release {
                    waiting_release = false;
                    on_release();
                }
            }
            sig = signals.next() => match sig {
                handover::Sig::Stop => return None,
                handover::Sig::Upgrade if waiting_exit => listeners.refuse(&format!(
                    "this process still waits for its predecessor (pid {pid}) to exit; try again"
                )),
                handover::Sig::Upgrade => match listeners.hand_over(signals).await {
                    handover::Outcome::HandedOver(release) => return Some(release),
                    handover::Outcome::Failed => {}
                    handover::Outcome::Stopped => return None,
                },
            },
        }
    }
}

/// Stops serving and everything that watches stop, and waits for the DNS
/// threads. After a handover the DNS threads stop reading the sockets,
/// release runs at once (answering needs only the in-memory index, not the
/// database or the control plane) and is reported to the new process, and
/// then the DNS threads finish what they took up. SIGINT or SIGTERM ends
/// that at once. release is whether it released everything; if it did not
/// finish, wind_down returns the pipe unsent, for the caller to close once
/// it has released the rest itself.
async fn wind_down(
    handed_over: Option<handover::Release>,
    release: impl std::future::Future<Output = bool>,
    handles: Vec<std::thread::JoinHandle<()>>,
    drain: &tokio::sync::watch::Sender<bool>,
    stop: &tokio::sync::watch::Sender<bool>,
    signals: &mut handover::Signals,
) -> Option<handover::Release> {
    let mut joined = tokio::task::spawn_blocking(move || {
        for h in handles {
            let _ = h.join();
        }
    });
    let mut done = false;
    let mut unreleased = None;
    if let Some(pipe) = handed_over {
        let _ = drain.send(true);
        tokio::pin!(release);
        let released = tokio::select! {
            r = &mut release => Some(r),
            _ = signals.stop() => None,
        };
        if released == Some(true) {
            pipe.send();
        } else {
            unreleased = Some(pipe);
        }
        if released.is_some() {
            tokio::select! {
                _ = &mut joined => done = true,
                _ = signals.stop() => {}
            }
        }
    }
    info!("Shutting down");
    let _ = stop.send(true);
    if !done {
        let _ = joined.await;
    }
    unreleased
}

fn state_dir(state: &Path) -> PathBuf {
    match state.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Prepares zone sync, certificate renewal, the stats reporter and health
/// checks as the node the certificate names; they run once spawned
/// (spawn_all). Without a certificate the server still serves what the
/// database holds.
fn prepare_sync(
    c: &config::Config,
    id: Option<identity::Identity>,
    dir: &Path,
    syncer: Arc<sync::Syncer>,
    stop: tokio::sync::watch::Receiver<bool>,
    heartbeat: std::time::Duration,
) -> Result<Vec<Task>, String> {
    let st = state::load(&c.state)?;
    let Some(id) = id else {
        if !st.node_id.is_empty() {
            warn!(node_id = %st.node_id, "Node has no certificate; zone sync disabled. Delete the node in the control plane and run `register <join-token>`.");
        } else {
            warn!("Not registered; zone sync disabled. Run `register <join-token>`.");
        }
        return Ok(Vec::new());
    };
    // management_url wins over the URL the node registered with.
    let url = if c.management_url.is_empty() {
        st.management_url.clone()
    } else {
        c.management_url.clone()
    };
    if !url.starts_with("https://") {
        return Err(format!(
            "node has a certificate but no https management url (state {} has {:?}); set management_url in the config file",
            c.state.display(),
            st.management_url
        ));
    }
    let node_id = id.node_id.clone();
    let store = identity::Store::new(id);
    let channel = sync::channel(&url, store.tls_config()?)?;
    let stats = syncer.engine.stats.clone();
    let reporter = stats::report(
        sync::client(channel.clone()),
        node_id.clone(),
        stats,
        stop.clone(),
    );
    if c.health_allow_private_targets {
        warn!(
            "health_allow_private_targets is on: health checks may reach private and loopback addresses (for tests and development only)"
        );
    }
    if c.health_min_interval < health::MIN_INTERVAL {
        warn!(
            min_interval = c.health_min_interval,
            "health_min_interval is lowered: health checks may run more often than every 30 s (for tests only)"
        );
    }
    let health = health::run(
        syncer.engine.health.clone(),
        health::Prober::new(c.health_allow_private_targets)?,
        c.health_min_interval,
        sync::client(channel.clone()),
        node_id.clone(),
        stop.clone(),
    );
    let mut client = sync::Client::new(channel.clone(), node_id, syncer);
    client.heartbeat = heartbeat;
    let renewer = sync::Renewer {
        cp: sync::client(channel),
        store,
        dir: dir.to_path_buf(),
        check: std::time::Duration::from_secs(12 * 3600),
        retry: std::time::Duration::from_secs(3600),
    };
    Ok(vec![
        Box::pin(client.run(stop.clone())),
        Box::pin(renewer.run(stop)),
        Box::pin(reporter),
        Box::pin(health),
    ])
}

/// A background task that runs once spawned.
type Task = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

fn spawn_all(tasks: Vec<Task>) -> Vec<tokio::task::JoinHandle<()>> {
    tasks.into_iter().map(tokio::spawn).collect()
}

fn register(c: &config::Config, a: &RegisterArgs) -> Result<(), String> {
    let token = join_token(c, a)?;
    let current = state::load(&c.state)?;
    // Each registration creates a new node in the control plane.
    if !current.node_id.is_empty() && !a.force {
        return Err(format!(
            "already registered as node {} ({}); pass --force to register again",
            current.node_id,
            c.state.display()
        ));
    }
    let name = if a.name.is_empty() {
        hostname()?
    } else {
        a.name.clone()
    };
    let key = identity::new_key()?;
    let csr = identity::csr(&key)?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let (node_id, creds) = rt.block_on(async {
        let ch = sync::channel(
            &token.url,
            identity::pinned_tls_config(&token.ca_fingerprint)?,
        )?;
        let mut cp = sync::client(ch);
        let req = pb::RegisterRequest {
            setup_key: token.setup_key.clone(),
            hostname: name.clone(),
            csr,
        };
        let res = tokio::time::timeout(std::time::Duration::from_secs(30), cp.register(req))
            .await
            .map_err(|_| format!("register with {}: timeout", token.url))?
            .map_err(|e| format!("register with {}: {e}", token.url))?
            .into_inner();
        if res.node_id.is_empty() {
            return Err(format!(
                "register with {}: control plane returned an empty node id",
                token.url
            ));
        }
        Ok::<_, String>((res.node_id, res.credentials))
    })?;

    let id =
        identity::Identity::from_credentials(&key, creds.as_ref(), &token.ca_fingerprint, None)
            .and_then(|id| {
                if id.node_id != node_id {
                    Err(format!(
                        "certificate is for node {}, not {node_id}",
                        id.node_id
                    ))
                } else {
                    Ok(id)
                }
            })
            .map_err(|e| format!("registered as node {node_id}, but: {e}"))?;
    // The state file last: it is what marks the node as registered.
    id.save(&state_dir(&c.state)).map_err(|e| {
        format!("registered as node {node_id} but could not save its certificate: {e}")
    })?;
    state::save(
        &c.state,
        &state::State {
            node_id: node_id.clone(),
            management_url: token.url.clone(),
        },
    )
    .map_err(|e| format!("registered as node {node_id} but could not save it: {e}"))?;
    info!(node_id = %node_id, name = %name, state = %c.state.display(), cert_not_after = id.not_after, "Registered");
    Ok(())
}

fn hostname() -> Result<String, String> {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .map_err(|e| e.to_string())
}

fn join_token(c: &config::Config, a: &RegisterArgs) -> Result<state::JoinToken, String> {
    let mut raw = a.setup_key.clone();
    if let Some(t) = &a.join_token {
        if !raw.is_empty() {
            return Err("pass the join token either as argument or with --setup-key".into());
        }
        raw = t.clone();
    }
    if raw.is_empty() {
        return Err("join token required: miggidns register <join-token>".into());
    }
    if state::JoinToken::is_token(&raw) {
        return state::JoinToken::parse(&raw);
    }
    let url = a.management_url.as_ref().unwrap_or(&c.management_url);
    if url.is_empty() || a.ca_fingerprint.is_empty() {
        return Err(
            "a bare setup key needs --management-url and --ca-fingerprint; or use the join token"
                .into(),
        );
    }
    let t = state::JoinToken {
        url: url.clone(),
        ca_fingerprint: a.ca_fingerprint.clone(),
        setup_key: raw,
    };
    t.check()?;
    Ok(t)
}

#[cfg(test)]
fn measure(label: &str, warm: usize, n: usize, mut run: impl FnMut()) {
    use std::time::Instant;
    for _ in 0..warm {
        run();
    }
    let mut samples = Vec::with_capacity(n);
    let start = Instant::now();
    for _ in 0..n {
        let t = Instant::now();
        run();
        samples.push(t.elapsed().as_nanos());
    }
    let rate = n as f64 / start.elapsed().as_secs_f64();
    samples.sort_unstable();
    println!(
        "{label} ops/s={rate:.1} p50_ns={} p99_ns={}",
        samples[n / 2 - 1],
        samples[n * 99 / 100 - 1]
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The words and TTL of `miggidns record add` with args.
    fn record_add(args: &[&str]) -> Result<(Vec<String>, Option<u32>), String> {
        let cli = Cli::try_parse_from(
            ["miggidns", "record", "add", "example.com"]
                .iter()
                .chain(args),
        )
        .map_err(|e| e.to_string())?;
        match cli.cmd {
            Command::Record(RecordCommand::Add { record, ttl, .. }) => Ok((record, ttl)),
            _ => unreachable!(),
        }
    }

    #[test]
    fn record_words_and_flags() {
        let words = |w: &[&str]| w.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            record_add(&["www", "A", "192.0.2.1", "--ttl", "300"]),
            Ok((words(&["www", "A", "192.0.2.1"]), Some(300)))
        );
        assert_eq!(
            record_add(&["--ttl", "60", "www 300 IN A 192.0.2.1"]),
            Ok((words(&["www 300 IN A 192.0.2.1"]), Some(60)))
        );
        assert_eq!(
            record_add(&["www", "A", "192.0.2.1"]),
            Ok((words(&["www", "A", "192.0.2.1"]), None))
        );
        // A word starting with - is a flag, unless after --.
        assert!(record_add(&["@", "TXT", "v=spf1", "-all"]).is_err());
        assert_eq!(
            record_add(&["--", "@", "TXT", "v=spf1", "-all"]),
            Ok((words(&["@", "TXT", "v=spf1", "-all"]), None))
        );
        // The config is a flag wherever it is.
        let cli = Cli::try_parse_from([
            "miggidns",
            "record",
            "add",
            "example.com",
            "www",
            "A",
            "192.0.2.1",
            "-c",
            "x.toml",
        ])
        .unwrap();
        assert_eq!(cli.config, Some(PathBuf::from("x.toml")));
        assert!(record_add(&[]).is_err());
    }

    #[test]
    fn settings_are_not_flags() {
        let parse = |args: &[&str]| Cli::try_parse_from(["miggidns"].iter().chain(args));
        for args in [
            &["start", "--listen", "127.0.0.1:53"][..],
            &["start", "--db", "dns.db"],
            &["--log-level", "debug", "start"],
            &["zone", "list", "--log-level", "debug"],
            &["zone", "list", "--management-url", "https://cp.example"],
            &["record", "list", "example.com", "--state", "state.json"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
        assert!(parse(&["start", "--allow-zone-drop", "-c", "x.toml"]).is_ok());
        let cli = parse(&[
            "register",
            "--setup-key",
            "k",
            "--ca-fingerprint",
            "f",
            "--management-url",
            "https://cp.example:50051",
        ])
        .unwrap();
        match cli.cmd {
            Command::Register(a) => assert_eq!(
                a.management_url.as_deref(),
                Some("https://cp.example:50051")
            ),
            _ => unreachable!(),
        }
    }

    #[test]
    fn upgrade_args() {
        let parse = |args: &[&str]| {
            let cli =
                Cli::try_parse_from(["miggidns"].iter().chain(args)).map_err(|e| e.to_string())?;
            match cli.cmd {
                Command::Upgrade { binary, .. } => Ok::<_, String>((cli.config, binary)),
                _ => Err("not upgrade".into()),
            }
        };
        let bin = PathBuf::from("/usr/local/bin/miggidns");
        assert_eq!(
            parse(&["upgrade", "--binary", "/usr/local/bin/miggidns"]),
            Ok((None, Some(bin.clone())))
        );
        assert_eq!(
            parse(&[
                "upgrade",
                "--binary=/usr/local/bin/miggidns",
                "-c",
                "x.toml"
            ]),
            Ok((Some(PathBuf::from("x.toml")), Some(bin.clone())))
        );
        assert_eq!(
            parse(&[
                "-c",
                "x.toml",
                "upgrade",
                "--binary",
                "/usr/local/bin/miggidns"
            ]),
            Ok((Some(PathBuf::from("x.toml")), Some(bin)))
        );
        assert_eq!(parse(&["upgrade", "--github"]), Ok((None, None)));
        assert!(parse(&["upgrade", "--github", "--binary", "x"]).is_err());
        assert!(parse(&["upgrade", "--github", "--force"]).is_ok());
        assert!(parse(&["upgrade", "--binary", "x", "--force"]).is_err());
        assert!(parse(&["upgrade"]).is_err());
        assert!(parse(&["upgrade", "/usr/local/bin/miggidns"]).is_err());
    }

    #[test]
    fn import_flags_anywhere() {
        let parse = |args: &[&str]| {
            let cli = Cli::try_parse_from(["miggidns", "zone", "import"].iter().chain(args))
                .map_err(|e| e.to_string())?;
            match cli.cmd {
                Command::Zone(ZoneCommand::Import {
                    zone,
                    file,
                    replace,
                    dry_run,
                }) => Ok::<_, String>((zone, file, replace, dry_run)),
                _ => unreachable!(),
            }
        };
        let want = |replace, dry_run| {
            Ok((
                "example.org".into(),
                PathBuf::from("z.zone"),
                replace,
                dry_run,
            ))
        };
        assert_eq!(parse(&["example.org", "z.zone"]), want(false, false));
        assert_eq!(
            parse(&["--dry-run", "example.org", "z.zone"]),
            want(false, true)
        );
        assert_eq!(
            parse(&["example.org", "--replace", "z.zone"]),
            want(true, false)
        );
        assert_eq!(
            parse(&["example.org", "z.zone", "--replace", "--dry-run"]),
            want(true, true)
        );
    }
}
