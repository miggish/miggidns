//! The control plane's own DNS client: SOA queries and zone transfers
//! (IXFR, falling back to AXFR) from a secondary zone's primaries, and
//! NOTIFY to the targets of a zone's transfer settings. The messages come
//! from [`miggidns_dns::xfr`] and [`miggidns_dns::tsig`]; this sends them.
//!
//! Every packet leaves from a `--transfer-source` address of its family
//! (one per family; none: the OS chooses, which the start warns about),
//! and only to public addresses unless `--allow-private-transfer-addresses`
//! (tests) says otherwise ([`crate::addresses`]).

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use miggidns_dns::{
    tsig,
    wire::Name,
    xfr::{self, Limits, Soa, Transfer},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket},
};

use crate::{addresses, ids};

/// How long one UDP query waits for its answer, and how often it is sent.
const UDP_TIMEOUT: Duration = Duration::from_secs(2);
const UDP_TRIES: usize = 2;
/// How long a TCP connection may take to open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Where the client sends from and to.
#[derive(Clone, Debug, Default)]
pub struct XfrClient {
    /// `--transfer-source`: at most one address per family; empty: the
    /// OS's choice.
    pub sources: Vec<IpAddr>,
    /// Lets the client talk to addresses that are not public (tests).
    pub allow_private: bool,
}

/// Which protocol a transfer took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Ixfr,
    Axfr,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Ixfr => "IXFR",
            Method::Axfr => "AXFR",
        }
    }
}

/// Unix seconds, for TSIG.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn new_id() -> u16 {
    u16::from_be_bytes(ids::random_bytes::<2>())
}

/// Whether the answer has the TC bit.
fn truncated(answer: &[u8]) -> bool {
    answer.len() > 2 && answer[2] & 0x02 != 0
}

impl XfrClient {
    /// The local address to send to `target` from: the source of its
    /// family, or any.
    fn local_for(&self, target: SocketAddr) -> Result<SocketAddr, String> {
        if !self.allow_private && !addresses::is_global(target.ip()) {
            return Err(format!("{target} is not a public address"));
        }
        if self.sources.is_empty() {
            let any = match target {
                SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            return Ok(SocketAddr::new(any, 0));
        }
        self.sources
            .iter()
            .find(|ip| ip.is_ipv4() == target.is_ipv4())
            .map(|&ip| SocketAddr::new(ip, 0))
            .ok_or_else(|| {
                let family = if target.is_ipv4() { "IPv4" } else { "IPv6" };
                format!("no --transfer-source address for {family} to reach {target}")
            })
    }

    /// Sends `request` to `target` over UDP and returns the first answer
    /// with its id, sending it up to `tries` times.
    async fn udp(
        &self,
        target: SocketAddr,
        request: &[u8],
        tries: usize,
    ) -> Result<Vec<u8>, String> {
        let local = self.local_for(target)?;
        let socket = UdpSocket::bind(local)
            .await
            .map_err(|e| format!("bind {local}: {e}"))?;
        // Connected: an ICMP port unreachable comes back as an error.
        socket
            .connect(target)
            .await
            .map_err(|e| format!("{target}: {e}"))?;
        let id = &request[..2];
        let mut buf = vec![0; xfr::MAX_MESSAGE];
        for _ in 0..tries.max(1) {
            socket
                .send(request)
                .await
                .map_err(|e| format!("{target}: {e}"))?;
            let deadline = tokio::time::Instant::now() + UDP_TIMEOUT;
            loop {
                match tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
                    Err(_) => break,
                    Ok(Err(e)) => return Err(format!("{target}: {e}")),
                    Ok(Ok(n)) if n >= 12 && &buf[..2] == id => return Ok(buf[..n].to_vec()),
                    // Not ours (a late answer to an earlier try): wait on.
                    Ok(Ok(_)) => {}
                }
            }
        }
        Err(format!("{target}: no answer"))
    }

    /// A TCP connection to `target` from the source of its family.
    async fn connect(&self, target: SocketAddr) -> Result<TcpStream, String> {
        let local = self.local_for(target)?;
        let socket = match target {
            SocketAddr::V4(_) => TcpSocket::new_v4(),
            SocketAddr::V6(_) => TcpSocket::new_v6(),
        }
        .map_err(|e| format!("socket: {e}"))?;
        if !local.ip().is_unspecified() {
            socket
                .bind(local)
                .map_err(|e| format!("bind {local}: {e}"))?;
        }
        match tokio::time::timeout(CONNECT_TIMEOUT, socket.connect(target)).await {
            Err(_) => Err(format!("{target}: TCP connection timed out")),
            Ok(Err(e)) => Err(format!("{target}: {e}")),
            Ok(Ok(stream)) => Ok(stream),
        }
    }

    /// Sends one message over a new TCP connection and reads one answer.
    async fn tcp_one(&self, target: SocketAddr, request: &[u8]) -> Result<Vec<u8>, String> {
        let mut stream = self.connect(target).await?;
        let exchange = async {
            stream.write_all(&xfr::frame(request)).await?;
            let mut len = [0; 2];
            stream.read_exact(&mut len).await?;
            let mut buf = vec![0; u16::from_be_bytes(len) as usize];
            stream.read_exact(&mut buf).await?;
            Ok::<_, std::io::Error>(buf)
        };
        match tokio::time::timeout(UDP_TIMEOUT * 2, exchange).await {
            Err(_) => Err(format!("{target}: no answer over TCP")),
            Ok(Err(e)) => Err(format!("{target}: {e}")),
            Ok(Ok(answer)) => Ok(answer),
        }
    }

    /// The zone's SOA at `target`: over UDP, over TCP when the answer is
    /// truncated. Signed with `key` if given; the answer must be too.
    pub async fn soa(
        &self,
        target: SocketAddr,
        zone: &Name,
        key: Option<&tsig::Key>,
    ) -> Result<Soa, String> {
        let mut request = xfr::soa_query(zone, new_id());
        if let Some(key) = key {
            tsig::sign_request(&mut request, key, unix_now());
        }
        let mut answer = self.udp(target, &request, UDP_TRIES).await?;
        if truncated(&answer) {
            answer = self.tcp_one(target, &request).await?;
        }
        xfr::read_soa_response(&request, &answer, key, unix_now())
            .map_err(|e| format!("{target}: SOA query: {e}"))
    }

    /// The zone from `target`: an IXFR from `ours` (the primary's serial
    /// the zone has) when given, and AXFR when that fails (a server without
    /// IXFR, an answer that ends early, any error), else AXFR right away.
    /// The whole of each transfer must arrive within `timeout`.
    pub async fn transfer(
        &self,
        target: SocketAddr,
        zone: &Name,
        key: Option<&tsig::Key>,
        ours: Option<u32>,
        limits: Limits,
        timeout: Duration,
    ) -> Result<(Transfer, Method), String> {
        if let Some(serial) = ours {
            let request = xfr::ixfr_query(zone, serial, new_id());
            match self.xfr(target, request, key, limits, timeout).await {
                Ok(t) => return Ok((t, Method::Ixfr)),
                Err(e) => tracing::info!(zone = %zone, primary = %target,
                    "IXFR failed, trying AXFR: {e}"),
            }
        }
        let request = xfr::axfr_query(zone, new_id());
        let t = self.xfr(target, request, key, limits, timeout).await?;
        Ok((t, Method::Axfr))
    }

    /// One AXFR or IXFR over TCP.
    async fn xfr(
        &self,
        target: SocketAddr,
        mut request: Vec<u8>,
        key: Option<&tsig::Key>,
        limits: Limits,
        timeout: Duration,
    ) -> Result<Transfer, String> {
        if let Some(key) = key {
            tsig::sign_request(&mut request, key, unix_now());
        }
        let mut reader = xfr::Reader::new(&request, key, limits).map_err(|e| e.to_string())?;
        let mut stream = self.connect(target).await?;
        let run = async {
            stream
                .write_all(&xfr::frame(&request))
                .await
                .map_err(|e| format!("{target}: {e}"))?;
            let mut buf: Vec<u8> = Vec::new();
            let mut chunk = vec![0; 64 * 1024];
            loop {
                while let Some((msg, used)) = xfr::unframe(&buf) {
                    let done = reader
                        .feed(msg, unix_now())
                        .map_err(|e| format!("{target}: {e}"))?;
                    if let Some(t) = done {
                        return Ok(t);
                    }
                    buf.drain(..used);
                }
                let n = stream
                    .read(&mut chunk)
                    .await
                    .map_err(|e| format!("{target}: {e}"))?;
                if n == 0 {
                    return Err(format!(
                        "{target}: the connection closed before the transfer ended"
                    ));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
        };
        match tokio::time::timeout(timeout, run).await {
            Err(_) => Err(format!(
                "{target}: the transfer took longer than {}s",
                timeout.as_secs()
            )),
            Ok(r) => r,
        }
    }

    /// Sends a NOTIFY for `zone` at `soa` to `target`, signed with `key`,
    /// up to `tries` times until it is answered. An answer that refuses it
    /// or whose TSIG does not check is an error too, but not sent again.
    pub async fn notify(
        &self,
        target: SocketAddr,
        zone: &Name,
        soa: &Soa,
        key: Option<&tsig::Key>,
        tries: usize,
    ) -> Result<(), String> {
        let mut request =
            xfr::notify(zone, new_id(), Some(soa)).ok_or("the SOA's names do not parse")?;
        if let Some(key) = key {
            tsig::sign_request(&mut request, key, unix_now());
        }
        let mut last = String::new();
        for _ in 0..tries.max(1) {
            match self.udp(target, &request, 1).await {
                Ok(answer) => {
                    return xfr::read_notify_response(&request, &answer, key, unix_now())
                        .map_err(|e| format!("{target}: {e}"));
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sources_by_family() {
        let target4: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let target6: SocketAddr = "[2620:fe::fe]:53".parse().unwrap();
        let any = XfrClient::default();
        assert!(any.local_for(target4).unwrap().ip().is_unspecified());
        assert!(any.local_for(target6).unwrap().is_ipv6());
        let v4 = XfrClient {
            sources: vec!["192.0.2.10".parse().unwrap()],
            allow_private: false,
        };
        assert_eq!(
            v4.local_for(target4).unwrap(),
            "192.0.2.10:0".parse().unwrap()
        );
        let e = v4.local_for(target6).unwrap_err();
        assert!(e.contains("no --transfer-source address for IPv6"), "{e}");
        let private: SocketAddr = "127.0.0.1:53".parse().unwrap();
        assert!(any.local_for(private).is_err());
        let tests = XfrClient {
            allow_private: true,
            ..XfrClient::default()
        };
        assert!(tests.local_for(private).is_ok());
    }
}
