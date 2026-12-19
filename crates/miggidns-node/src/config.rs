//! The node's configuration file (TOML), /etc/miggidns/miggidns.toml unless
//! --config names another. Every key is optional: an empty file runs on the
//! defaults. deploy/miggidns.toml.example documents each key.

use crate::{engine::SoaConfig, wire::Name};
use serde::Deserialize;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

pub const DEFAULT_PATH: &str = "/etc/miggidns/miggidns.toml";

/// What a node is: an edge node of a control plane, or one that manages
/// its zones itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Edge,
    Standalone,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// edge: zones come from the control plane (register, zone sync,
    /// health checks). standalone: no control plane; zones are managed on
    /// the node with `miggidns zone` and `miggidns record`.
    pub mode: String,
    /// Log level: debug, info, warn or error.
    pub log_level: String,
    /// Control plane mTLS endpoint, https://host:port. Empty: the one the
    /// node registered with (in the state file).
    pub management_url: String,
    /// File holding the node id written by register; the node certificate
    /// and CA live next to it.
    pub state: PathBuf,
    /// Server name, reported as the EDNS NSID (RFC 5001) to clients that ask
    /// for it. Not sent to the control plane, which knows the node by its
    /// certificate.
    pub id: String,
    /// Addresses to serve DNS on, UDP and TCP. In production the node's
    /// public anycast addresses; a wildcard (0.0.0.0, [::], :port) warns.
    pub listen: Vec<String>,
    /// The zone database: written by zone sync (edge) or by the zone and
    /// record commands (standalone).
    pub db: PathBuf,
    /// Directory holding per-zone DNSSEC key files (BIND format): the keys
    /// of zones the control plane does not sign, such as a standalone
    /// node's.
    pub keys: PathBuf,
    /// Sign zones that have key files in `keys`. Zones with keys from the
    /// control plane are signed regardless.
    pub dnssec: bool,
    /// Primary nameserver named in every zone's SOA.
    pub soa_mname: String,
    /// SOA responsible mailbox, as an email address or in DNS form.
    pub soa_rname: String,
    /// SOA MINIMUM for zones that store none: how long resolvers cache
    /// NXDOMAIN/NODATA.
    pub negative_ttl: u32,
    /// Recursive resolvers (IP[:port]) for ALIAS targets outside the served
    /// zones. Empty: the ones in /etc/resolv.conf.
    pub alias_resolver: Vec<String>,
    /// Control plane DNS update address (host:port) to forward TSIG-signed
    /// RFC 2136 updates to. Empty: updates answer NOTIMP.
    pub update_forward: String,
    /// Let health checks reach private, loopback and other non-public
    /// addresses. For tests and development only.
    pub health_allow_private_targets: bool,
    /// The shortest interval a health check runs at, in seconds (30, as
    /// dns.proto has it). Hidden, not in the example: lower only for tests
    /// (the control plane's `--health-min-interval`).
    pub health_min_interval: u32,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            mode: "edge".into(),
            log_level: "info".into(),
            management_url: String::new(),
            state: crate::state::DEFAULT_PATH.into(),
            id: String::new(),
            listen: vec!["0.0.0.0:53".into()],
            db: "dns.db".into(),
            keys: "./keys".into(),
            dnssec: false,
            soa_mname: miggidns_dns::zonefile::DEFAULT_SOA_MNAME.into(),
            soa_rname: miggidns_dns::zonefile::DEFAULT_SOA_RNAME.into(),
            negative_ttl: 300,
            alias_resolver: Vec::new(),
            update_forward: String::new(),
            health_allow_private_targets: false,
            health_min_interval: crate::health::MIN_INTERVAL,
        }
    }
}

/// Reads the config file: `explicit` (--config) or the default path. Only a
/// missing default file, and only when not `required`, is no error: `None`.
pub fn open(explicit: Option<&Path>, required: bool) -> Result<Option<Config>, String> {
    let path = explicit.unwrap_or(Path::new(DEFAULT_PATH));
    match std::fs::read_to_string(path) {
        Ok(text) => parse(&text)
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && explicit.is_none() => {
            if required {
                Err(format!(
                    "no config file {DEFAULT_PATH}: write one (every key is optional, an empty file runs on the defaults) or pass --config"
                ))
            } else {
                Ok(None)
            }
        }
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}

pub fn parse(text: &str) -> Result<Config, String> {
    toml::from_str(text).map_err(|e| e.to_string().trim_end().to_string())
}

impl Config {
    pub fn mode(&self) -> Result<Mode, String> {
        match self.mode.to_ascii_lowercase().as_str() {
            "edge" => Ok(Mode::Edge),
            "standalone" => Ok(Mode::Standalone),
            _ => Err(format!(
                "mode: want \"edge\" or \"standalone\", not {:?}",
                self.mode
            )),
        }
    }

    pub fn level(&self) -> Result<tracing::Level, String> {
        match self.log_level.to_ascii_lowercase().as_str() {
            "debug" => Ok(tracing::Level::DEBUG),
            "info" => Ok(tracing::Level::INFO),
            "warn" | "warning" => Ok(tracing::Level::WARN),
            "error" => Ok(tracing::Level::ERROR),
            _ => Err(format!("log_level: invalid level {:?}", self.log_level)),
        }
    }

    pub fn soa(&self) -> Result<SoaConfig, String> {
        Ok(SoaConfig {
            mname: Name::from_text(&self.soa_mname)
                .ok_or(format!("soa_mname: invalid name {:?}", self.soa_mname))?,
            rname: mailbox_to_name(&self.soa_rname).map_err(|e| format!("soa_rname: {e}"))?,
            minimum: self.negative_ttl,
            ..SoaConfig::default()
        })
    }

    /// The addresses of `listen`, host names resolved.
    pub fn listen_addrs(&self) -> Result<Vec<SocketAddr>, String> {
        self.listen
            .iter()
            .map(|l| crate::server::resolve_listen(l))
            .collect()
    }

    /// What is wrong with `listen` that does not stop the node: one warning
    /// for each address that binds every address.
    pub fn listen_warnings(&self) -> Vec<String> {
        self.listen_addrs()
            .map(|a| crate::binds::wildcard_warnings(&a))
            .unwrap_or_default()
    }

    /// The warnings of `listen_warnings` and `path_warnings`, plus one for
    /// each address no interface has (`miggidns check` only: start just
    /// tries to bind).
    pub fn check_warnings(&self) -> Vec<String> {
        let mut w = self.listen_warnings();
        if let Ok(a) = self.listen_addrs() {
            w.extend(crate::binds::missing_addresses(&a));
        }
        w.extend(self.path_warnings());
        w
    }

    /// One warning for each relative path a standalone node uses (`db`,
    /// and `keys` with dnssec): the zone and record commands resolve it
    /// against the directory they run in, the service against its own, so
    /// the two can use different files.
    pub fn path_warnings(&self) -> Vec<String> {
        if self.mode() != Ok(Mode::Standalone) {
            return Vec::new();
        }
        [("db", &self.db, true), ("keys", &self.keys, self.dnssec)]
            .into_iter()
            .filter(|(_, path, used)| *used && path.is_relative())
            .map(|(key, path, _)| {
                format!(
                    "{key} = {:?} is a relative path: the zone and record commands resolve it against the directory they run in, the service against its working directory (/var/lib/miggidns in miggidns.service); set an absolute path",
                    path.display().to_string()
                )
            })
            .collect()
    }

    /// Everything start would refuse, without starting.
    pub fn validate(&self) -> Result<(), String> {
        self.mode()?;
        self.level()?;
        self.soa()?;
        if !self.management_url.is_empty() && !self.management_url.starts_with("https://") {
            return Err(format!(
                "management_url: want https://host:port, not {:?}",
                self.management_url
            ));
        }
        if self.listen.is_empty() {
            return Err("listen: no address".into());
        }
        let listen = self.listen_addrs()?;
        crate::binds::check_overlap(&listen)?;
        if !self.alias_resolver.is_empty() {
            crate::alias::Upstream::new(&self.alias_resolver)
                .map_err(|e| format!("alias_resolver: {e}"))?;
        }
        if self.health_min_interval == 0 {
            return Err("health_min_interval: must be at least 1".into());
        }
        Ok(())
    }
}

/// An email address in SOA RNAME form: the local part as one label (dots
/// in it escaped), then the domain.
fn mailbox_to_name(mailbox: &str) -> Result<Name, String> {
    let fqdn = |s: &str| {
        if s.ends_with('.') {
            s.to_string()
        } else {
            format!("{s}.")
        }
    };
    let text = match mailbox.split_once('@') {
        None => fqdn(mailbox),
        Some((local, domain)) => {
            if local.is_empty() || domain.is_empty() || domain.contains('@') {
                return Err(format!("invalid mailbox {mailbox:?}"));
            }
            format!("{}.{}", local.replace('.', "\\."), fqdn(domain))
        }
    };
    Name::from_text(&text).ok_or_else(|| format!("invalid mailbox {mailbox:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../deploy/miggidns.toml.example");

    #[test]
    fn empty_file_is_the_defaults() {
        assert_eq!(parse("").unwrap(), Config::default());
        assert!(Config::default().validate().is_ok());
    }

    #[test]
    fn example_documents_every_key_with_its_default() {
        // Settings are commented out as `#key = value`, prose as `# text`.
        let uncommented: String = EXAMPLE
            .lines()
            .map(|l| match l.strip_prefix('#') {
                Some(rest) if rest.starts_with(|c: char| c.is_ascii_lowercase()) => rest,
                _ => l,
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(parse(&uncommented).unwrap(), Config::default());
        assert_eq!(parse(EXAMPLE).unwrap(), Config::default());
        let keys: Vec<&str> = uncommented
            .lines()
            .filter_map(|l| l.split_once(" = ").map(|(k, _)| k))
            .filter(|k| !k.starts_with('#'))
            .collect();
        // Every key but the hidden test knob health_min_interval.
        assert_eq!(keys.len(), 15, "{keys:?}");
    }

    #[test]
    fn parses_keys() {
        let c = parse("id = \"ns1\"\nlisten = [\"192.0.2.1:53\", \"[2001:db8::1]:53\"]\ndnssec = true\nnegative_ttl = 60\n").unwrap();
        assert_eq!(c.id, "ns1");
        assert_eq!(c.listen, ["192.0.2.1:53", "[2001:db8::1]:53"]);
        assert!(c.dnssec);
        assert_eq!(c.negative_ttl, 60);
        assert_eq!(c.db, PathBuf::from("dns.db"));
        assert!(!c.health_allow_private_targets);
        assert!(
            parse("health_allow_private_targets = true\n")
                .unwrap()
                .health_allow_private_targets
        );
        assert_eq!(c.health_min_interval, 30);
        assert_eq!(
            parse("health_min_interval = 1\n")
                .unwrap()
                .health_min_interval,
            1
        );
    }

    #[test]
    fn mode() {
        assert_eq!(Config::default().mode(), Ok(Mode::Edge));
        let c = parse("mode = \"standalone\"\n").unwrap();
        assert_eq!(c.mode(), Ok(Mode::Standalone));
        assert!(c.validate().is_ok());
        let e = parse("mode = \"secondary\"\n").unwrap().mode().unwrap_err();
        assert!(e.contains("\"edge\" or \"standalone\""), "{e}");
    }

    #[test]
    fn rejects_unknown_keys_and_wrong_types() {
        let e = parse("nsid = \"ns1\"\n").unwrap_err();
        assert!(e.contains("unknown field `nsid`"), "{e}");
        let e = parse("listen = \"0.0.0.0:53\"\n").unwrap_err();
        assert!(e.contains("listen") || e.contains("sequence"), "{e}");
        // The heartbeat and zone drop are flags of start, not keys.
        assert!(parse("allow_zone_drop = true\n").is_err());
    }

    #[test]
    fn validate_names_the_key() {
        let bad = |toml: &str| parse(toml).unwrap().validate().unwrap_err();
        assert!(bad("log_level = \"loud\"").starts_with("log_level:"));
        assert!(bad("management_url = \"http://cp.example:50051\"").starts_with("management_url:"));
        assert!(
            parse("management_url = \"https://cp.example:50051\"")
                .unwrap()
                .validate()
                .is_ok()
        );
        assert!(bad("mode = \"primary\"").starts_with("mode:"));
        assert!(bad("soa_rname = \"a@b@c\"").starts_with("soa_rname:"));
        assert!(bad("listen = []").starts_with("listen:"));
        assert!(bad("listen = [\":99999\"]").contains("bad port"));
        assert!(bad("alias_resolver = [\"resolver.example\"]").starts_with("alias_resolver:"));
        assert!(bad("health_min_interval = 0").starts_with("health_min_interval:"));
    }

    #[test]
    fn listen_is_a_list_of_explicit_addresses() {
        let c = parse("listen = [\"127.0.0.1:5353\", \"127.0.0.2:5353\"]\n").unwrap();
        assert_eq!(c.listen_addrs().unwrap().len(), 2);
        assert!(c.listen_warnings().is_empty());
        assert!(c.validate().is_ok());
    }

    #[test]
    fn wildcard_listen_warns() {
        for l in ["0.0.0.0:5353", "[::]:5353", ":5353"] {
            let c = parse(&format!("listen = [\"{l}\", \"127.0.0.1:5354\"]\n")).unwrap();
            assert!(c.validate().is_ok(), "{l}");
            let w = c.listen_warnings();
            assert_eq!(w.len(), 1, "{l}: {w:?}");
            assert!(w[0].contains("every address"), "{w:?}");
        }
        // The default is a wildcard, too.
        assert_eq!(Config::default().listen_warnings().len(), 1);
    }

    #[test]
    fn overlapping_listen_is_refused() {
        let bad = |l: &str| {
            parse(&format!("listen = {l}\n"))
                .unwrap()
                .validate()
                .unwrap_err()
        };
        let e = bad("[\"127.0.0.1:5353\", \"127.0.0.1:5353\"]");
        assert!(e.starts_with("listen:") && e.contains("overlap"), "{e}");
        assert!(bad("[\"0.0.0.0:5353\", \"127.0.0.1:5353\"]").contains("overlap"));
        assert!(bad("[\":5353\", \"127.0.0.1:5353\"]").contains("overlap"));
        assert!(bad("[\":5353\", \"0.0.0.0:5353\"]").contains("overlap"));
        // Another port is no overlap.
        let c = parse("listen = [\"0.0.0.0:5353\", \"127.0.0.1:5354\"]\n").unwrap();
        assert!(c.validate().is_ok());
    }

    #[test]
    fn listen_address_not_on_the_host_is_a_check_warning() {
        // 192.0.2.0/24 and 2001:db8::/32 are documentation ranges. The bind
        // may work anyway (AnyIP), so validate accepts and start tries it.
        let c = parse("listen = [\"192.0.2.1:53\"]\n").unwrap();
        assert!(c.validate().is_ok());
        assert!(c.listen_warnings().is_empty());
        let w = c.check_warnings();
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("192.0.2.1:53") && w[0].contains("not on this host"),
            "{w:?}"
        );
        let c = parse("listen = [\"127.0.0.1:5353\", \"[2001:db8::53]:53\"]\n").unwrap();
        assert_eq!(c.check_warnings().len(), 1);
    }

    #[test]
    fn relative_paths_warn_on_standalone_nodes() {
        let w = |toml: &str| parse(toml).unwrap().path_warnings();
        // An edge node's db is the service's alone.
        assert!(w("").is_empty());
        let only = w("mode = \"standalone\"\n");
        assert_eq!(only.len(), 1, "{only:?}");
        assert!(
            only[0].starts_with("db = \"dns.db\" is a relative path")
                && only[0].ends_with("set an absolute path"),
            "{only:?}"
        );
        // keys only counts where the node signs.
        let both = w("mode = \"standalone\"\ndnssec = true\n");
        assert_eq!(both.len(), 2, "{both:?}");
        assert!(both[1].starts_with("keys = \"./keys\""), "{both:?}");
        assert!(
            w("mode = \"standalone\"\ndnssec = true\ndb = \"/var/lib/miggidns/dns.db\"\nkeys = \"/var/lib/miggidns/keys\"\n")
                .is_empty()
        );
        let c = parse("mode = \"standalone\"\nlisten = [\"127.0.0.1:5353\"]\n").unwrap();
        assert!(c.check_warnings().iter().any(|w| w.starts_with("db = ")));
    }

    #[test]
    fn open_missing() {
        let dir = std::env::temp_dir().join(format!("miggidns-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("miggidns.toml");
        // An explicit path must exist.
        assert!(open(Some(&p), false).unwrap_err().contains("miggidns.toml"));
        std::fs::write(&p, "id = \"x\"\n").unwrap();
        assert_eq!(open(Some(&p), true).unwrap().unwrap().id, "x");
        std::fs::write(&p, "id = 1\n").unwrap();
        assert!(
            open(Some(&p), true)
                .unwrap_err()
                .starts_with(&p.display().to_string())
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mailbox() {
        assert_eq!(
            mailbox_to_name("first.last@example.com")
                .unwrap()
                .to_string(),
            "first\\.last.example.com."
        );
        assert_eq!(
            mailbox_to_name("hostmaster.example.net.")
                .unwrap()
                .to_string(),
            "hostmaster.example.net."
        );
    }
}
