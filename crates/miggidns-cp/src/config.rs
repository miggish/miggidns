//! Command line and environment. The control plane has no users (the
//! platform's gateway does), so nothing here is about login or mail.

use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

use clap::{Args, Parser, Subcommand};

use crate::{
    Error,
    duration::parse_duration,
    grpc::GrpcConnLimits,
    http::ConnLimits,
    limits::Limits,
    nameservers::Backfill,
    secondary::{Timers, TransferConfig},
    zonefile::SoaNames,
};

#[derive(Debug, Parser)]
#[command(name = "miggidns-cp", version, about = "The miggidns control plane")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the control plane. The database comes from $DATABASE_DSN
    /// (postgres://user:password@host/db), never from a flag.
    Start(Box<Start>),
    /// Instance admin tokens, made with the database alone: the first one
    /// (or a new one after the last was lost). Uses $DATABASE_DSN.
    #[command(subcommand)]
    AdminToken(AdminToken),
}

#[derive(Debug, Subcommand)]
pub enum AdminToken {
    /// Make an instance admin token and print it (only on stdout; it is
    /// shown this once). It may do everything in every account.
    Create {
        /// What the token is for
        #[arg(long, default_value = "admin")]
        name: String,
    },
}

#[derive(Debug, Args)]
pub struct Start {
    /// Port of the HTTP API, on every --http-address
    #[arg(short, long, default_value = "8080")]
    port: u16,

    /// Address the HTTP API listens on, one listener per address; repeatable,
    /// comma-separated in the environment. In production, the control
    /// plane's internal address. Empty: every address, IPv6 and IPv4, with a
    /// warning (for development). Addresses must not overlap
    #[arg(
        long = "http-address",
        env = "MIGGIDNS_HTTP_ADDRESS",
        value_delimiter = ','
    )]
    http_addresses: Vec<String>,

    /// HTTP connections open at once, from all sources together, at most a
    /// quarter of the open-file limit; further ones wait until one ends. 0:
    /// that quarter
    #[arg(long, env = "MIGGIDNS_HTTP_MAX_CONNECTIONS", default_value_t = ConnLimits::DEFAULT_MAX)]
    http_max_connections: usize,

    /// HTTP connections one IP address may hold open at once, the API
    /// gateway's included (keep it above the gateway's bursts); 0: no limit
    #[arg(long, env = "MIGGIDNS_HTTP_MAX_CONNECTIONS_PER_IP", default_value_t = ConnLimits::DEFAULT_PER_IP)]
    http_max_connections_per_ip: usize,

    /// How long a request's header may take to arrive, from its first byte
    /// (default 10s); for tests only
    #[arg(long, hide = true)]
    http_header_timeout: Option<String>,

    /// How long a request's body may take to arrive, from the end of its
    /// header (default 2m); for tests only
    #[arg(long, hide = true)]
    http_body_timeout: Option<String>,

    /// How long an HTTP connection may sit without a request (default 2m);
    /// for tests only
    #[arg(long, hide = true)]
    http_idle_timeout: Option<String>,

    /// Port of the mTLS gRPC endpoint nodes sync with, on every
    /// --grpc-address
    #[arg(long, default_value = "50051")]
    grpc_port: u16,

    /// Address the gRPC endpoint listens on, one listener per address;
    /// repeatable, comma-separated in the environment. In production, the
    /// control plane's internal address. Empty: every address, with a
    /// warning (for development). Addresses must not overlap
    #[arg(
        long = "grpc-address",
        env = "MIGGIDNS_GRPC_ADDRESS",
        value_delimiter = ','
    )]
    grpc_addresses: Vec<String>,

    /// gRPC connections open at once, nodes and others together, at most a
    /// quarter of the open-file limit; further ones wait until one ends. 0:
    /// that quarter
    #[arg(long, env = "MIGGIDNS_GRPC_MAX_CONNECTIONS", default_value_t = GrpcConnLimits::DEFAULT_MAX)]
    grpc_max_connections: usize,

    /// gRPC connections one IP address (IPv6: one /64) may hold open without
    /// a node certificate (to register, or still in their TLS handshake);
    /// further ones are closed at once. Nodes count while in their
    /// handshake (up to 10s): raise it when more nodes than this share one
    /// address (NAT) and reconnect together. All sources together get a
    /// quarter of --grpc-max-connections: a few sources at this limit can
    /// take all of that, and nodes then cannot reconnect until those
    /// connections end (30s at most). 0: no limit
    #[arg(long, env = "MIGGIDNS_GRPC_MAX_ANONYMOUS_PER_IP", default_value_t = GrpcConnLimits::DEFAULT_ANONYMOUS_PER_IP)]
    grpc_max_anonymous_per_ip: usize,

    /// gRPC connections without a node certificate from all sources
    /// together (default: a quarter of --grpc-max-connections); for tests
    /// only
    #[arg(long, hide = true, default_value_t = 0)]
    grpc_max_anonymous: usize,

    /// How long a gRPC connection without a node certificate lives (default
    /// 30s); for tests only
    #[arg(long, hide = true)]
    grpc_anonymous_lifetime: Option<String>,

    /// mTLS gRPC endpoint as nodes reach it, put into join tokens (default:
    /// https://localhost:<grpc-port>)
    #[arg(long, env = "MIGGIDNS_GRPC_URL")]
    grpc_url: Option<String>,

    /// Further name or address the gRPC server certificate is valid for;
    /// repeatable (the --grpc-url host always is)
    #[arg(long = "grpc-san")]
    grpc_sans: Vec<String>,

    /// Directory of the node CA, created on first start; back it up
    #[arg(long, env = "MIGGIDNS_PKI_DIR", default_value = "pki")]
    pki_dir: PathBuf,

    /// ID of the shared pool new zones of every account are published to;
    /// empty: the only shared pool, if there is exactly one
    #[arg(long, env = "MIGGIDNS_DEFAULT_POOL")]
    default_pool: Option<String>,

    /// Path the HTTP API also answers under, prefix stripped; empty: only at
    /// the root
    #[arg(long, env = "MIGGIDNS_API_PREFIX", default_value = "/api")]
    api_prefix: String,

    /// File with the master key that encrypts DNSSEC private keys in the
    /// database, created while no zone has keys; back it up with the CA
    /// (default: <pki-dir>/zone-keys.key)
    #[arg(long, env = "MIGGIDNS_KEY_ENCRYPTION_KEY_FILE")]
    key_encryption_key_file: Option<PathBuf>,

    /// Recursive resolver (host or host:port) used to find a signed zone's
    /// parent for DS lookups; repeatable, comma-separated in the
    /// environment (default: the name servers of /etc/resolv.conf)
    #[arg(
        long = "dnssec-resolver",
        env = "MIGGIDNS_DNSSEC_RESOLVERS",
        value_delimiter = ','
    )]
    dnssec_resolvers: Vec<String>,

    /// Address (IP:port, [IPv6]:port, or :port for every address, which
    /// warns) to take RFC 2136 updates signed with TSIG keys on, over UDP
    /// and TCP; repeatable, comma-separated in the environment. Addresses
    /// must not overlap. Empty turns it off
    #[arg(
        long = "dns-update-listen",
        env = "MIGGIDNS_DNS_UPDATE_LISTEN",
        value_delimiter = ','
    )]
    dns_update_listen: Vec<String>,

    /// How long a node connection lives before it is retired, with as long
    /// again to finish (e.g. 2000ms, 1m30s); for tests only
    #[arg(long, hide = true)]
    grpc_max_connection_age: Option<String>,

    /// Records one zone may hold; 0: no limit
    #[arg(long, env = "MIGGIDNS_MAX_RECORDS_PER_ZONE", default_value_t = Limits::DEFAULT_RECORDS_PER_ZONE)]
    max_records_per_zone: u64,

    /// Zones one account may own; 0: no limit
    #[arg(long, env = "MIGGIDNS_MAX_ZONES_PER_ACCOUNT", default_value_t = Limits::DEFAULT_ZONES_PER_ACCOUNT)]
    max_zones_per_account: u64,

    /// Prerequisites and updates (adds and deletes) one RFC 2136 update may
    /// carry; 0: no limit
    #[arg(long, env = "MIGGIDNS_MAX_UPDATE_OPS", default_value_t = Limits::DEFAULT_OPS_PER_UPDATE)]
    max_update_ops: u64,

    /// Health checks one account may have (every node of the pools serving
    /// its zones runs each); 0: no limit
    #[arg(long, env = "MIGGIDNS_MAX_HEALTH_CHECKS_PER_ACCOUNT", default_value_t = Limits::DEFAULT_HEALTH_CHECKS_PER_ACCOUNT)]
    max_health_checks_per_account: u64,

    /// Takes health check targets that are not public addresses (loopback,
    /// private ranges); for tests only
    #[arg(long, hide = true)]
    allow_private_health_targets: bool,

    /// The shortest interval a health check may have (default 30s); for
    /// tests only
    #[arg(long, hide = true)]
    health_min_interval: Option<String>,

    /// How long the audit log keeps an entry (e.g. 2160h (90 days)); older
    /// ones are pruned every hour. 0: kept for good
    #[arg(long, env = "MIGGIDNS_AUDIT_RETENTION", default_value = "2160h")]
    audit_retention: String,

    /// Audit entries deleted per statement when pruning (default 10000);
    /// for tests only
    #[arg(long, hide = true, default_value_t = crate::audit::PRUNE_BATCH)]
    audit_prune_batch: u64,

    /// Local address that queries and transfers from secondary zones'
    /// primaries and NOTIFYs to others' secondaries are sent from, at most
    /// one IPv4 and one IPv6 address; repeatable, comma-separated in the
    /// environment. In production, the control plane's public address the
    /// customers' primaries allow. Empty: the system's choice, with a
    /// warning
    #[arg(
        long = "transfer-source",
        env = "MIGGIDNS_TRANSFER_SOURCE",
        value_delimiter = ','
    )]
    transfer_sources: Vec<String>,

    /// Takes primaries and NOTIFY targets that are not public addresses
    /// (loopback, private ranges); for tests only
    #[arg(long, hide = true)]
    allow_private_transfer_addresses: bool,

    /// The least SOA refresh, retry and expire taken from a primary
    /// (default 60s, 30s and 1h); for tests only
    #[arg(long, hide = true)]
    secondary_timer_floor: Option<String>,

    /// How often due secondary zones and NOTIFYs are looked for (default
    /// 5s); for tests only
    #[arg(long, hide = true)]
    secondary_tick: Option<String>,

    /// How long after a zone's change NOTIFY goes out (default 5s); for
    /// tests only
    #[arg(long, hide = true)]
    notify_delay: Option<String>,

    /// Zones without apex NS records get one per name server of their pools
    /// at start and when a pool's name servers are set: on, dry-run (only
    /// logs how many zones would get them) or off
    #[arg(
        long,
        env = "MIGGIDNS_APEX_NS_BACKFILL",
        value_enum,
        default_value_t = Backfill::On
    )]
    apex_ns_backfill: Backfill,

    /// Primary name server in the SOA of zone exports and NOTIFYs; set it to
    /// the nodes' soa_mname
    #[arg(long, env = "MIGGIDNS_SOA_MNAME", default_value = crate::zonefile::DEFAULT_SOA_MNAME)]
    soa_mname: String,

    /// Responsible mailbox in that SOA, as a name (hostmaster.example.net.)
    /// or an address (hostmaster@example.net); set it to the nodes'
    /// soa_rname
    #[arg(long, env = "MIGGIDNS_SOA_RNAME", default_value = crate::zonefile::DEFAULT_SOA_RNAME)]
    soa_rname: String,
}

/// [`Start`] checked and with its defaults filled in.
#[derive(Debug)]
pub struct Settings {
    pub database_url: String,
    pub http_port: u16,
    /// One listener each; empty: every address.
    pub http_addresses: Vec<IpAddr>,
    /// What HTTP connections may hold; `max` before the file limit cuts it.
    pub http_conns: ConnLimits,
    pub api_prefix: Option<String>,
    pub grpc_port: u16,
    /// One listener each; empty: every address.
    pub grpc_addresses: Vec<IpAddr>,
    pub grpc_url: String,
    /// Names and addresses the gRPC server certificate is valid for.
    pub grpc_hosts: Vec<String>,
    pub pki_dir: PathBuf,
    pub default_pool: Option<String>,
    /// The master key that seals private DNSSEC keys.
    pub zone_key_file: PathBuf,
    /// Resolvers (host:port) for DS lookups; empty: those of
    /// /etc/resolv.conf.
    pub dnssec_resolvers: Vec<String>,
    /// Where RFC 2136 updates are taken, one listener each; empty: nowhere.
    pub dns_update_listen: Vec<SocketAddr>,
    /// `None`: the default (30 minutes, 5 minutes grace).
    pub grpc_max_connection_age: Option<Duration>,
    /// What gRPC connections may hold; `max` before the file limit cuts it.
    pub grpc_conns: GrpcConnLimits,
    /// Quotas of every account.
    pub limits: Limits,
    /// How long audit entries are kept; `None`: for good.
    pub audit_retention: Option<Duration>,
    /// Audit entries deleted per statement when pruning (at least 1).
    pub audit_prune_batch: u64,
    /// Secondary zones and zone transfers.
    pub transfers: TransferConfig,
    /// What health checks may be.
    pub health: crate::health::Settings,
    /// Apex NS records for zones without them, at start and when a pool's
    /// name servers are set.
    pub apex_ns_backfill: Backfill,
    /// The names of the SOA in exports and NOTIFYs.
    pub soa_names: SoaNames,
}

impl Start {
    pub fn settings(self) -> Result<Settings, Error> {
        let database_url = database_url()?;

        let grpc_url = non_empty(self.grpc_url)
            .unwrap_or_else(|| format!("https://localhost:{}", self.grpc_port));
        let host = grpc_url_host(&grpc_url).ok_or_else(|| {
            Error::Config(format!("--grpc-url {grpc_url:?}: want https://host:port"))
        })?;
        let mut grpc_hosts = vec![host];
        grpc_hosts.extend(self.grpc_sans.into_iter().filter(|s| !s.is_empty()));

        let dns_update_listen = update_listeners(&self.dns_update_listen)?;
        let audit_retention = audit_retention(&self.audit_retention)?;
        let mut transfers = TransferConfig::default();
        transfers.client.sources = transfer_sources(&self.transfer_sources)?;
        transfers.client.allow_private = self.allow_private_transfer_addresses;
        if let Some(floor) = duration_flag("--secondary-timer-floor", self.secondary_timer_floor)? {
            let s = floor.as_secs().clamp(1, u64::from(u32::MAX)) as u32;
            transfers.floors = Timers {
                refresh: s,
                retry: s,
                expire: s,
            };
        }
        if let Some(tick) = duration_flag("--secondary-tick", self.secondary_tick)? {
            transfers.tick = tick;
        }
        if let Some(delay) = self.notify_delay.as_deref() {
            transfers.notify_delay = parse_duration(delay.trim())
                .map_err(|e| Error::Config(format!("--notify-delay {delay:?}: {e}")))?;
        }

        let mut health = crate::health::Settings {
            allow_private: self.allow_private_health_targets,
            ..crate::health::Settings::default()
        };
        if let Some(min) = duration_flag("--health-min-interval", self.health_min_interval)? {
            health.min_interval =
                min.as_secs()
                    .clamp(1, u64::from(crate::health::MAX_INTERVAL)) as u32;
        }

        let grpc_max_connection_age =
            duration_flag("--grpc-max-connection-age", self.grpc_max_connection_age)?;
        let grpc_conns = GrpcConnLimits {
            max: self.grpc_max_connections,
            max_anonymous: self.grpc_max_anonymous,
            anonymous_per_ip: self.grpc_max_anonymous_per_ip,
            anonymous_lifetime: duration_flag(
                "--grpc-anonymous-lifetime",
                self.grpc_anonymous_lifetime,
            )?
            .unwrap_or(GrpcConnLimits::DEFAULT_ANONYMOUS_LIFETIME),
        };

        let http_addresses = ip_list("--http-address", &self.http_addresses, self.port)?;
        let grpc_addresses = ip_list("--grpc-address", &self.grpc_addresses, self.grpc_port)?;
        let http_conns = ConnLimits {
            max: self.http_max_connections,
            per_ip: self.http_max_connections_per_ip,
            header_timeout: duration_flag("--http-header-timeout", self.http_header_timeout)?
                .unwrap_or(ConnLimits::DEFAULT_HEADER_TIMEOUT),
            body_timeout: duration_flag("--http-body-timeout", self.http_body_timeout)?
                .unwrap_or(ConnLimits::DEFAULT_BODY_TIMEOUT),
            idle_timeout: duration_flag("--http-idle-timeout", self.http_idle_timeout)?
                .unwrap_or(ConnLimits::DEFAULT_IDLE_TIMEOUT),
        };

        let api_prefix = match self.api_prefix.trim_end_matches('/') {
            "" => None,
            p if p.starts_with('/') => Some(p.to_string()),
            p => {
                return Err(Error::Config(format!(
                    "--api-prefix {p:?}: want a path starting with /"
                )));
            }
        };

        let zone_key_file = self
            .key_encryption_key_file
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| self.pki_dir.join("zone-keys.key"));

        Ok(Settings {
            database_url,
            http_port: self.port,
            http_addresses,
            http_conns,
            api_prefix,
            grpc_port: self.grpc_port,
            grpc_addresses,
            grpc_url,
            grpc_hosts,
            pki_dir: self.pki_dir,
            default_pool: non_empty(self.default_pool),
            zone_key_file,
            dnssec_resolvers: self
                .dnssec_resolvers
                .into_iter()
                .map(|r| r.trim().to_string())
                .filter(|r| !r.is_empty())
                .map(|r| crate::dsprobe::host_port(&r, 53))
                .collect(),
            dns_update_listen,
            grpc_max_connection_age,
            grpc_conns,
            limits: Limits {
                records_per_zone: self.max_records_per_zone,
                zones_per_account: self.max_zones_per_account,
                ops_per_update: self.max_update_ops,
                health_checks_per_account: self.max_health_checks_per_account,
            },
            audit_retention,
            audit_prune_batch: self.audit_prune_batch.max(1),
            transfers,
            health,
            apex_ns_backfill: self.apex_ns_backfill,
            soa_names: SoaNames {
                mname: soa_name("--soa-mname", &self.soa_mname, false)?.into(),
                rname: soa_name("--soa-rname", &self.soa_rname, true)?.into(),
            },
        })
    }
}

/// An absolute name in presentation form for an SOA name flag; the trailing
/// dot may be left out. With `mailbox`, local@domain is taken too, its dots
/// escaped (RFC 1035 8).
fn soa_name(flag: &str, text: &str, mailbox: bool) -> Result<String, Error> {
    let bad = || Error::Config(format!("{flag} {text:?}: want a domain name"));
    let text = text.trim();
    let fqdn = |s: &str| {
        if s.ends_with('.') {
            s.to_string()
        } else {
            format!("{s}.")
        }
    };
    let name = match text.split_once('@') {
        None => fqdn(text),
        Some((local, domain)) if mailbox && !local.is_empty() && !domain.contains('@') => {
            format!("{}.{}", local.replace('.', "\\."), fqdn(domain))
        }
        Some(_) => return Err(bad()),
    };
    if text.is_empty() || text == "." || text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad());
    }
    let parsed = miggidns_dns::wire::Name::from_text(&name).ok_or_else(bad)?;
    Ok(parsed.to_string())
}

/// `--transfer-source`: at most one address per family, none a wildcard.
fn transfer_sources(values: &[String]) -> Result<Vec<IpAddr>, Error> {
    let flag = "--transfer-source";
    let ips = values
        .iter()
        .filter(|v| !v.trim().is_empty())
        .map(|v| crate::binds::parse_ip(flag, v))
        .collect::<Result<Vec<_>, _>>()?;
    for (i, ip) in ips.iter().enumerate() {
        if ip.is_unspecified() {
            return Err(Error::Config(format!(
                "{flag} {ip}: want an address of this host, not a wildcard (leave it empty for the system's choice)"
            )));
        }
        if ips[i + 1..].iter().any(|o| o.is_ipv4() == ip.is_ipv4()) {
            return Err(Error::Config(format!(
                "{flag}: at most one IPv4 and one IPv6 address"
            )));
        }
    }
    Ok(ips)
}

/// The database's URL from $DATABASE_DSN (never a flag: it may hold a
/// password).
pub fn database_url() -> Result<String, Error> {
    let url = std::env::var("DATABASE_DSN")
        .ok()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| Error::Config("$DATABASE_DSN is not set".into()))?;
    if !url.starts_with("postgres://") && !url.starts_with("postgresql://") {
        return Err(Error::Config(
            "$DATABASE_DSN: want a URL, postgres://user:password@host:port/database".into(),
        ));
    }
    Ok(url)
}

fn non_empty(v: Option<String>) -> Option<String> {
    v.filter(|v| !v.is_empty())
}

/// The duration of `flag` (e.g. 2000ms, 1m30s); `None` when not given or 0,
/// which keeps the default.
fn duration_flag(flag: &str, value: Option<String>) -> Result<Option<Duration>, Error> {
    let Some(text) = non_empty(value) else {
        return Ok(None);
    };
    let d = parse_duration(&text).map_err(|e| Error::Config(format!("{flag} {text:?}: {e}")))?;
    Ok((!d.is_zero()).then_some(d))
}

/// `--audit-retention`: `None` for 0 (kept for good).
fn audit_retention(text: &str) -> Result<Option<Duration>, Error> {
    let d = parse_duration(text.trim())
        .map_err(|e| Error::Config(format!("--audit-retention {text:?}: {e}")))?;
    Ok((!d.is_zero()).then_some(d))
}

/// The host of an `https://host[:port][/...]` URL, without IPv6 brackets.
fn grpc_url_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split_once(']')?.0
    } else {
        authority.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_string())
}

/// The addresses of an address flag (empty entries, as an unset environment
/// variable leaves, are skipped), refused when two overlap on `port`.
fn ip_list(flag: &str, values: &[String], port: u16) -> Result<Vec<IpAddr>, Error> {
    let ips = values
        .iter()
        .filter(|v| !v.trim().is_empty())
        .map(|v| crate::binds::parse_ip(flag, v))
        .collect::<Result<Vec<_>, _>>()?;
    let addrs: Vec<_> = ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect();
    crate::binds::check_overlap(flag, &addrs)?;
    Ok(ips)
}

/// The addresses of --dns-update-listen, refused when two overlap.
fn update_listeners(values: &[String]) -> Result<Vec<SocketAddr>, Error> {
    let addrs = values
        .iter()
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(|v| {
            parse_listen(v).ok_or_else(|| {
                Error::Config(format!(
                    "--dns-update-listen {v:?}: want host:port or :port"
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    crate::binds::check_overlap("--dns-update-listen", &addrs)?;
    Ok(addrs)
}

/// `host:port` (a literal address) or `:port` (every address).
fn parse_listen(addr: &str) -> Option<SocketAddr> {
    if let Some(port) = addr.strip_prefix(':') {
        return Some(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            port.parse().ok()?,
        ));
    }
    addr.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grpc_url_hosts() {
        assert_eq!(
            grpc_url_host("https://cp.example:50051").as_deref(),
            Some("cp.example")
        );
        assert_eq!(
            grpc_url_host("https://127.0.0.1:1").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(grpc_url_host("https://[::1]:1").as_deref(), Some("::1"));
        assert_eq!(grpc_url_host("https://h").as_deref(), Some("h"));
        assert_eq!(grpc_url_host("http://h:1"), None);
        assert_eq!(grpc_url_host("https://:1"), None);
    }

    fn start(args: &[&str]) -> Box<Start> {
        let mut argv = vec!["miggidns-cp", "start"];
        argv.extend(args);
        match Cli::try_parse_from(argv).unwrap().command {
            Command::Start(s) => s,
            _ => unreachable!(),
        }
    }

    #[test]
    fn address_flags_are_lists() {
        let s = start(&[
            "--http-address",
            "127.0.0.1",
            "--http-address=::1,192.0.2.1",
            "--dns-update-listen",
            "192.0.2.1:53,[2001:db8::1]:53",
        ]);
        let http = ip_list("--http-address", &s.http_addresses, 8080).unwrap();
        assert_eq!(http.len(), 3);
        assert_eq!(http[1], IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(update_listeners(&s.dns_update_listen).unwrap().len(), 2);
        let s = start(&[]);
        assert!(
            ip_list("--grpc-address", &s.grpc_addresses, 1)
                .unwrap()
                .is_empty()
        );
        assert!(update_listeners(&s.dns_update_listen).unwrap().is_empty());
    }

    #[test]
    fn overlapping_addresses_are_refused() {
        let list = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let e = ip_list("--grpc-address", &list(&["192.0.2.1", "192.0.2.1"]), 50051)
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("--grpc-address: ") && e.contains("overlap"),
            "{e}"
        );
        assert!(ip_list("--http-address", &list(&["::", "192.0.2.1"]), 80).is_err());
        assert!(ip_list("--http-address", &list(&["localhost"]), 80).is_err());
        let e = update_listeners(&list(&[":53", "192.0.2.1:53"]))
            .unwrap_err()
            .to_string();
        assert!(e.contains("overlap"), "{e}");
        assert!(update_listeners(&list(&[":53", "192.0.2.1:54"])).is_ok());
    }

    #[test]
    fn listen_addresses() {
        assert_eq!(
            parse_listen(":8053"),
            Some(SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 8053))
        );
        assert_eq!(
            parse_listen("127.0.0.1:53"),
            Some(SocketAddr::from(([127, 0, 0, 1], 53)))
        );
        assert_eq!(parse_listen("localhost:53"), None);
        assert_eq!(parse_listen(":x"), None);
    }

    #[test]
    fn transfer_sources_one_per_family() {
        let list = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let s = start(&["--transfer-source", "192.0.2.1,2001:db8::1"]);
        assert_eq!(transfer_sources(&s.transfer_sources).unwrap().len(), 2);
        assert!(
            transfer_sources(&start(&[]).transfer_sources)
                .unwrap()
                .is_empty()
        );
        let e = transfer_sources(&list(&["192.0.2.1", "192.0.2.2"]))
            .unwrap_err()
            .to_string();
        assert!(e.contains("at most one IPv4"), "{e}");
        assert!(transfer_sources(&list(&["0.0.0.0"])).is_err());
        assert!(transfer_sources(&list(&["::"])).is_err());
        assert!(transfer_sources(&list(&["ns1.example"])).is_err());
    }

    #[test]
    fn audit_retention_defaults_to_90_days() {
        let s = start(&[]);
        assert_eq!(
            audit_retention(&s.audit_retention).unwrap(),
            Some(Duration::from_secs(90 * 86_400))
        );
        let s = start(&["--audit-retention", "0"]);
        assert_eq!(audit_retention(&s.audit_retention).unwrap(), None);
        assert_eq!(
            audit_retention("24h").unwrap(),
            Some(Duration::from_secs(86_400))
        );
        assert!(audit_retention("90d").is_err());
    }

    #[test]
    fn apex_ns_backfill_is_on_by_default() {
        assert_eq!(start(&[]).apex_ns_backfill, Backfill::On);
        assert_eq!(
            start(&["--apex-ns-backfill", "dry-run"]).apex_ns_backfill,
            Backfill::DryRun
        );
        assert_eq!(
            start(&["--apex-ns-backfill=off"]).apex_ns_backfill,
            Backfill::Off
        );
        let mut argv = vec!["miggidns-cp", "start", "--apex-ns-backfill", "maybe"];
        assert!(Cli::try_parse_from(&argv).is_err());
        argv.truncate(2);
        assert!(Cli::try_parse_from(&argv).is_ok());
    }

    #[test]
    fn soa_names() {
        let s = start(&[]);
        assert_eq!(s.soa_mname, crate::zonefile::DEFAULT_SOA_MNAME);
        assert_eq!(s.soa_rname, crate::zonefile::DEFAULT_SOA_RNAME);
        let s = start(&[
            "--soa-mname",
            "ns1.example.net",
            "--soa-rname=first.last@example.net",
        ]);
        assert_eq!(
            soa_name("--soa-mname", &s.soa_mname, false).unwrap(),
            "ns1.example.net."
        );
        assert_eq!(
            soa_name("--soa-rname", &s.soa_rname, true).unwrap(),
            "first\\.last.example.net."
        );
        assert_eq!(
            soa_name("--soa-rname", "hostmaster.example.net.", true).unwrap(),
            "hostmaster.example.net."
        );
        for bad in ["", ".", "a@b.example", "a..b", "a b"] {
            assert!(soa_name("--soa-mname", bad, false).is_err(), "{bad:?}");
        }
        for bad in ["@example.net", "a@b@example.net"] {
            assert!(soa_name("--soa-rname", bad, true).is_err(), "{bad:?}");
        }
    }
}
