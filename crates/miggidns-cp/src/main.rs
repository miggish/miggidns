//! `miggidns-cp`: the miggidns control plane.
//!
//! It keeps accounts, zones and records in Postgres, serves them over an
//! HTTP API and keeps the DNS nodes in sync over mTLS gRPC. It knows no
//! users: callers are API tokens, or the platform's gateway vouching for an
//! account ([`auth`]).

mod accounts;
mod addresses;
mod api;
mod audit;
mod auth;
mod binds;
mod changelog;
mod config;
mod db;
mod dnssec;
mod dnsupdate;
mod dsprobe;
mod duration;
mod grpc;
mod health;
mod http;
mod ids;
mod limits;
mod moves;
mod nameservers;
mod nodes;
mod notify;
mod pki;
mod pools;
mod sealer;
mod secondary;
mod standing;
mod stats;
mod tokens;
mod transfers;
mod tsig_keys;
mod usage;
mod xfrclient;
mod zonefile;
mod zones;

/// The messages of dns.proto.
#[allow(clippy::all)]
pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/dns.rs"));
}

use std::{io::IsTerminal, process::ExitCode, sync::Arc};

use clap::Parser;
use miggidns_api::types::TokenScope;
use tracing_subscriber::EnvFilter;

use crate::config::{AdminToken, Cli, Command};

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_env("MIGGIDNS_LOG").unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        // No colour codes in journald or a log file.
        .with_ansi(std::io::stderr().is_terminal())
        .init();

    let cli = Cli::parse();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let result = runtime.block_on(async {
        match cli.command {
            Command::Start(start) => run(*start).await,
            Command::AdminToken(AdminToken::Create { name }) => create_admin_token(name).await,
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

/// Everything that stops the control plane from starting or running.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A flag or environment variable with a value it cannot use.
    #[error("{0}")]
    Config(String),
    #[error(transparent)]
    Pki(#[from] pki::PkiError),
    #[error(transparent)]
    Db(#[from] db::DbError),
    #[error("{what}: {source}")]
    Io {
        what: String,
        source: std::io::Error,
    },
}

async fn run(start: config::Start) -> Result<(), Error> {
    let settings = start.settings()?;
    let ca = pki::Ca::load_or_create(&settings.pki_dir)?;
    let db = db::connect(&settings.database_url).await?;
    changelog::ensure_change_logs(&db)
        .await
        .map_err(|e| Error::Config(format!("start the pools' change logs: {e}")))?;
    if let Some(pool) = &settings.default_pool {
        pools::check_default_pool(&db, pool).await?;
    }
    let sealer = load_sealer(&db, &settings.zone_key_file)
        .await
        .map_err(|e| Error::Config(format!("--key-encryption-key-file: {e}")))?;
    let resolvers = if settings.dnssec_resolvers.is_empty() {
        dsprobe::system_resolvers()
    } else {
        Ok(settings.dnssec_resolvers.clone())
    };
    let ds_prober = match resolvers {
        Ok(resolvers) => Some(Arc::new(dsprobe::Prober::new(resolvers))),
        Err(e) => {
            // Signing works without; DS checks and turning DNSSEC off
            // unforced do not.
            tracing::warn!("no resolver for DS lookups; set --dnssec-resolver: {e}");
            None
        }
    };
    let state = api::AppState {
        sealer: Some(Arc::new(sealer)),
        ds_prober,
        db,
        default_pool: settings.default_pool.clone(),
        wakes: changelog::Wakes::default(),
        sessions: nodes::Sessions::default(),
        grpc_url: settings.grpc_url.as_str().into(),
        ca_fingerprint: ca.fingerprint().into(),
        limits: settings.limits,
        transfers: Arc::new(secondary::Transfers::new(settings.transfers.clone())),
        health: settings.health,
        apex_ns_backfill: settings.apex_ns_backfill,
        soa_names: settings.soa_names.clone(),
    };
    // Before the API takes writes: zones without apex NS records get those
    // of their pools. A failure leaves them as they are and does not stop
    // the start.
    if let Err(e) = nameservers::backfill(
        &state.db,
        &state.wakes,
        state.limits.records_per_zone,
        state.apex_ns_backfill,
        nameservers::Scope::default(),
    )
    .await
    {
        tracing::error!("apex NS backfill at start: {e}");
    }
    if settings.soa_names.mname.as_ref() == zonefile::DEFAULT_SOA_MNAME
        || settings.soa_names.rname.as_ref() == zonefile::DEFAULT_SOA_RNAME
    {
        tracing::warn!(
            "SOA uses example names. Set --soa-mname and --soa-rname to match the nodes before exporting zones or sending NOTIFYs."
        );
    }
    if settings.health.allow_private {
        tracing::warn!(
            "--allow-private-health-targets: health checks may target private addresses (tests only)"
        );
    }
    if settings.transfers.client.sources.is_empty() {
        tracing::warn!(
            "zone transfers and NOTIFYs leave from the system's choice of address; \
             set --transfer-source to the addresses they belong on"
        );
    }
    if settings.transfers.client.allow_private {
        tracing::warn!(
            "--allow-private-transfer-addresses: primaries and NOTIFY targets may be private addresses (tests only)"
        );
    }

    let open_files = raise_open_file_limit();
    match open_files {
        Some(n) => tracing::info!(open_files = n, "open-file limit"),
        None => tracing::warn!("cannot read the open-file limit"),
    }
    let http = http::listen(&settings, state.clone(), open_files).await?;
    tokio::spawn(dnssec::maintain(
        state.db.clone(),
        state.wakes.clone(),
        state.sealer.clone(),
        state.ds_prober.clone(),
    ));
    tokio::spawn(stats::prune_loop(
        state.db.clone(),
        settings.audit_retention,
        settings.audit_prune_batch,
    ));
    tokio::spawn(secondary::run(secondary::Scheduler {
        db: state.db.clone(),
        wakes: state.wakes.clone(),
        transfers: state.transfers.clone(),
        limits: state.limits,
    }));
    tokio::spawn(notify::run(
        state.db.clone(),
        state.transfers.clone(),
        state.soa_names.clone(),
    ));
    tokio::spawn(health::run(state.db.clone(), state.wakes.clone()));
    if !settings.dns_update_listen.is_empty() {
        let bound = dnsupdate::listen(
            &settings.dns_update_listen,
            state.db.clone(),
            state.wakes.clone(),
            state.limits,
        )
        .await?;
        for addr in bound {
            tracing::info!(%addr, "taking RFC 2136 updates");
        }
    }
    let grpc = grpc::listen(&settings, ca, state, open_files).await?;
    let addrs = |addrs: Vec<std::net::SocketAddr>| {
        addrs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    };
    tracing::info!(
        http = %addrs(http.local_addrs()),
        grpc = %addrs(grpc.local_addrs()),
        grpc_url = %settings.grpc_url,
        "control plane started"
    );

    tokio::select! {
        r = http.serve() => r?,
        r = grpc.serve() => r?,
        () = shutdown_signal() => tracing::info!("stopping"),
    }
    Ok(())
}

/// The master key that seals private DNSSEC keys, from `path`. The file is
/// made while no zone has keys; once one does, a missing or wrong file stops
/// the start rather than leave signed zones without keys.
async fn load_sealer(
    db: &sea_orm::DatabaseConnection,
    path: &std::path::Path,
) -> Result<sealer::Sealer, String> {
    let has = dnssec::has_zone_keys(db).await.map_err(|e| e.to_string())?;
    let sealer = sealer::Sealer::load(path, !has).map_err(|e| {
        if has {
            format!("zones have DNSSEC keys sealed with it: {e}")
        } else {
            e.to_string()
        }
    })?;
    dnssec::check_sealer(db, &sealer).await?;
    Ok(sealer)
}

/// `admin-token create`: an instance admin token, its secret on stdout
/// (only there: never in the log).
async fn create_admin_token(name: String) -> Result<(), Error> {
    let name = name.trim().to_string();
    if !(1..=100).contains(&name.chars().count()) {
        return Err(Error::Config(
            "--name: the token name must have 1 to 100 characters".into(),
        ));
    }
    let db = db::connect(&config::database_url()?).await?;
    let created = auth::create_token(&db, None, name, TokenScope::Admin)
        .await
        .map_err(|e| Error::Config(format!("create the token: {e}")))?;
    tracing::info!(token = %created.token.id, "made an instance admin token");
    println!("{}", created.secret);
    Ok(())
}

/// Raises the soft open-file limit to the hard one, as the node does: the
/// soft default (1024) is what a thousand idle connections used up, and
/// with it every listener of the process. The limit now in force; `None`
/// when it cannot be read.
fn raise_open_file_limit() -> Option<u64> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: lim is a valid rlimit the kernel fills or reads.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return None;
    }
    if lim.rlim_cur < lim.rlim_max {
        let raised = libc::rlimit {
            rlim_cur: lim.rlim_max,
            rlim_max: lim.rlim_max,
        };
        // SAFETY: as above.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
            lim.rlim_cur = lim.rlim_max;
        } else {
            tracing::warn!(
                "cannot raise the open-file limit from {} to {}",
                lim.rlim_cur,
                lim.rlim_max
            );
        }
    }
    Some(lim.rlim_cur)
}

/// SIGTERM (systemd, the tests) or Ctrl-C.
async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_file_limit() -> libc::rlimit {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: lim is a valid rlimit the kernel fills.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) }, 0);
        lim
    }

    /// The soft open-file limit is raised to the hard one (systemd's soft
    /// default is 1024).
    #[test]
    fn raises_the_open_file_limit() {
        let hard = open_file_limit().rlim_max;
        // A soft limit below the hard one, as systemd's default is.
        let lowered = libc::rlimit {
            rlim_cur: hard.min(4096) - 1,
            rlim_max: hard,
        };
        // SAFETY: as above.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lowered) }, 0);
        assert_eq!(raise_open_file_limit(), Some(hard));
        assert_eq!(open_file_limit().rlim_cur, hard);
    }
}
