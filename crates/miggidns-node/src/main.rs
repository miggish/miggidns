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
mod health;
mod identity;
mod notify;
mod server;
mod standalone;
mod state;
mod stats;
mod sync;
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
    sync::{Arc, Mutex},
};
use tracing::{info, warn};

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
        Command::Start(_) => {
            let Some(c) = config::open(cli.config.as_deref(), true)? else {
                unreachable!("a required config is never missing")
            };
            c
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
    let level = cfg.level()?;
    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_ansi(false)
        .with_target(false)
        .with_writer(std::io::stdout)
        .init();

    match &cli.cmd {
        Command::Start(a) => {
            cfg.validate()?;
            start(&cfg, a)
        }
        Command::Register(a) => {
            if cfg.mode()? == config::Mode::Standalone {
                return Err(format!(
                    "this node runs in standalone mode ({}): it has no control plane to register with",
                    path.display()
                ));
            }
            register(&cfg, a)
        }
        Command::Check | Command::Zone(_) | Command::Record(_) => unreachable!(),
    }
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

fn start(c: &config::Config, a: &StartArgs) -> Result<(), String> {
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
    if let Some(version) = version {
        return serve_standalone(c, conn, engine, &listen, version);
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);

    // Sync needs the database; the server only the index.
    let applier = db::Applier::new(conn)?;
    let syncer = Arc::new(sync::Syncer {
        applier: Mutex::new(applier),
        engine: engine.clone(),
    });
    syncer.applier.lock().unwrap().allow_zone_drop = a.allow_zone_drop;

    let handles = server::start(engine.clone(), &listen, threads(), stop_rx.clone())?;

    let sync_tasks = rt.block_on(async {
        start_sync(
            c,
            id,
            &dir,
            syncer.clone(),
            stop_rx.clone(),
            std::time::Duration::from_secs(a.heartbeat.max(1)),
        )
    })?;

    rt.block_on(async {
        shutdown_signal().await;
        info!("Shutting down");
        let _ = stop_tx.send(true);
        for t in sync_tasks {
            let _ = t.await;
        }
    });
    for h in handles {
        let _ = h.join();
    }
    // Let an in-flight update finish its transaction, then close the
    // database so SQLite checkpoints its WAL.
    drop(syncer.applier.lock().unwrap());
    drop(rt);
    Ok(())
}

/// Serves a standalone node: no zone sync, no heartbeats, no health
/// checks; the zones are reloaded when the zone and record commands
/// change them.
fn serve_standalone(
    c: &config::Config,
    conn: rusqlite::Connection,
    engine: Arc<Engine>,
    listen: &[std::net::SocketAddr],
    version: i64,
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
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let handles = server::start(engine.clone(), listen, threads(), stop_rx.clone())?;
    let watcher = std::thread::Builder::new()
        .name("zone-watch".into())
        .spawn(move || standalone::watch(conn, engine, version, stop_rx))
        .map_err(|e| format!("start the zone watcher: {e}"))?;
    rt.block_on(async {
        shutdown_signal().await;
        info!("Shutting down");
        let _ = stop_tx.send(true);
    });
    for h in handles {
        let _ = h.join();
    }
    // The watcher closes the database, so SQLite checkpoints its WAL.
    let _ = watcher.join();
    drop(rt);
    Ok(())
}

/// Waits for SIGINT or SIGTERM.
async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

fn state_dir(state: &Path) -> PathBuf {
    match state.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Starts zone sync and certificate renewal as the node the certificate
/// names. Without one the server still serves what the database holds.
fn start_sync(
    c: &config::Config,
    id: Option<identity::Identity>,
    dir: &Path,
    syncer: Arc<sync::Syncer>,
    stop: tokio::sync::watch::Receiver<bool>,
    heartbeat: std::time::Duration,
) -> Result<Vec<tokio::task::JoinHandle<()>>, String> {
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
        tokio::spawn(client.run(stop.clone())),
        tokio::spawn(renewer.run(stop)),
        tokio::spawn(reporter),
        tokio::spawn(health),
    ])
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
