//! A UDP socket that answers from the address a query was sent to. A socket
//! bound to one address always does; for one bound to every address the
//! kernel would pick the answer's source by route, and on a host with
//! several addresses a client drops an answer from another one than it
//! asked. Such a socket has the kernel say where each query arrived.

use std::{io, net::SocketAddr};
use tokio::net::UdpSocket;

/// A UDP socket that takes queries.
pub struct Socket {
    sock: UdpSocket,
    /// Whether the socket is bound to every address.
    wildcard: bool,
}

/// The address of this host a query was sent to, for its answer; none when
/// the socket has only one or the kernel did not say.
#[derive(Clone, Copy)]
pub struct Local(#[cfg(target_os = "linux")] Option<linux::Source>);

impl Socket {
    /// Takes over `sock`, bound to `addr`. Needs the runtime.
    pub fn new(sock: std::net::UdpSocket, addr: SocketAddr) -> io::Result<Socket> {
        let wildcard = addr.ip().is_unspecified();
        #[cfg(target_os = "linux")]
        if wildcard {
            linux::ask_for_source(&sock, addr.is_ipv6())?;
        }
        Ok(Socket {
            sock: UdpSocket::from_std(sock)?,
            wildcard,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }

    /// The next datagram: its length, its sender and where it arrived.
    /// Cancel safe: a datagram not returned stays in the socket.
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Local)> {
        #[cfg(target_os = "linux")]
        if self.wildcard {
            return self
                .sock
                .async_io(tokio::io::Interest::READABLE, || {
                    linux::recv(&self.sock, buf)
                })
                .await
                .map(|(n, peer, source)| (n, peer, Local(source)));
        }
        let (n, peer) = self.sock.recv_from(buf).await?;
        #[cfg(target_os = "linux")]
        return Ok((n, peer, Local(None)));
        #[cfg(not(target_os = "linux"))]
        Ok((n, peer, Local()))
    }

    /// Sends `out` to `peer` from the address `local`.
    pub async fn send(&self, out: &[u8], peer: SocketAddr, local: Local) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(source) = local.0 {
            return self
                .sock
                .async_io(tokio::io::Interest::WRITABLE, || {
                    linux::send(&self.sock, out, peer, source)
                })
                .await;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (local, self.wildcard);
        match self.sock.try_send_to(out, peer) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                self.sock.send_to(out, peer).await.map(drop)
            }
            r => r.map(drop),
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use socket2::SockAddr;
    use std::{io, mem::size_of, net::SocketAddr, os::fd::AsRawFd};

    /// Where a datagram arrived, as the kernel takes it for the answer.
    #[derive(Clone, Copy)]
    pub enum Source {
        V4(libc::in_pktinfo),
        V6(libc::in6_pktinfo),
    }

    /// Room for the control messages of one datagram: an IPv4 one on a
    /// `[::]` socket brings both kinds. Aligned as their headers need it.
    #[repr(C, align(8))]
    struct Control([u8; 128]);

    /// Has the kernel say with each datagram where it was sent to. A `[::]`
    /// socket takes IPv4 too, and has the options of both.
    pub fn ask_for_source(sock: &impl AsRawFd, v6: bool) -> io::Result<()> {
        set(sock, libc::IPPROTO_IP, libc::IP_PKTINFO)?;
        if v6 {
            set(sock, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)?;
        }
        Ok(())
    }

    fn set(sock: &impl AsRawFd, level: libc::c_int, name: libc::c_int) -> io::Result<()> {
        let on: libc::c_int = 1;
        // SAFETY: `on` is the int both options take, with its size.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                level,
                name,
                (&raw const on).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// A message header for one buffer and the control messages in
    /// `control`, without an address.
    fn header(iov: &mut libc::iovec, control: &mut Control, len: usize) -> libc::msghdr {
        // SAFETY: all zeros is a valid msghdr: null pointers, no lengths.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr().cast();
        // The field's type differs between glibc and musl.
        msg.msg_controllen = len as _;
        msg
    }

    pub fn recv(
        sock: &impl AsRawFd,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, Option<Source>)> {
        let mut control = Control([0; 128]);
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let len = control.0.len();
        let mut msg = header(&mut iov, &mut control, len);
        // SAFETY: the kernel fills the address storage, `buf` and `control`
        // up to the lengths given; all of them outlive the call.
        let (n, peer) = unsafe {
            SockAddr::try_init(|storage, len| {
                msg.msg_name = storage.cast();
                msg.msg_namelen = *len;
                let n = libc::recvmsg(sock.as_raw_fd(), &mut msg, 0);
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                *len = msg.msg_namelen;
                Ok(n as usize)
            })?
        };
        let peer = peer
            .as_socket()
            .ok_or_else(|| io::Error::other("a datagram without an IP sender"))?;
        // SAFETY: `msg` still describes `control`, which the kernel filled
        // with whole control messages.
        Ok((n, peer, unsafe { source(&msg) }))
    }

    /// The address in the control messages of `msg`. For an IPv4 datagram
    /// that is the IPv4 one, also on a `[::]` socket.
    ///
    /// # Safety
    ///
    /// `msg` must be as recvmsg left it, its control buffer alive.
    unsafe fn source(msg: &libc::msghdr) -> Option<Source> {
        let mut found = None;
        // SAFETY: the CMSG macros stay within the control buffer, and each
        // data part read is of the type its level and kind say.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(msg);
            while !c.is_null() {
                let data = libc::CMSG_DATA(c);
                match ((*c).cmsg_level, (*c).cmsg_type) {
                    (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                        let mut info: libc::in_pktinfo =
                            data.cast::<libc::in_pktinfo>().read_unaligned();
                        // The route decides the interface, as for any answer.
                        info.ipi_ifindex = 0;
                        // None for a datagram queued before the option was set.
                        return (info.ipi_spec_dst.s_addr != 0).then_some(Source::V4(info));
                    }
                    (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                        let mut info = data.cast::<libc::in6_pktinfo>().read_unaligned();
                        let ip = std::net::Ipv6Addr::from(info.ipi6_addr.s6_addr);
                        // A link-local address means nothing without its
                        // interface; for others the route decides.
                        if !ip.is_unicast_link_local() {
                            info.ipi6_ifindex = 0;
                        }
                        if !ip.is_multicast() && !ip.is_unspecified() {
                            found = Some(Source::V6(info));
                        }
                    }
                    _ => {}
                }
                c = libc::CMSG_NXTHDR(msg, c);
            }
        }
        found
    }

    pub fn send(
        sock: &impl AsRawFd,
        out: &[u8],
        peer: SocketAddr,
        source: Source,
    ) -> io::Result<()> {
        match source {
            Source::V4(info) => {
                send_info(sock, out, peer, libc::IPPROTO_IP, libc::IP_PKTINFO, info)
            }
            Source::V6(info) => send_info(
                sock,
                out,
                peer,
                libc::IPPROTO_IPV6,
                libc::IPV6_PKTINFO,
                info,
            ),
        }
    }

    /// Sends `out` with one control message: `info`, of `level` and `kind`.
    fn send_info<T: Copy>(
        sock: &impl AsRawFd,
        out: &[u8],
        peer: SocketAddr,
        level: libc::c_int,
        kind: libc::c_int,
        info: T,
    ) -> io::Result<()> {
        let peer = SockAddr::from(peer);
        let mut control = Control([0; 128]);
        let mut iov = libc::iovec {
            // Only read by sendmsg.
            iov_base: out.as_ptr().cast_mut().cast(),
            iov_len: out.len(),
        };
        let size = size_of::<T>() as libc::c_uint;
        // SAFETY: CMSG_SPACE only computes.
        let space = unsafe { libc::CMSG_SPACE(size) } as usize;
        assert!(space <= control.0.len());
        let mut msg = header(&mut iov, &mut control, space);
        msg.msg_name = peer.as_ptr().cast_mut().cast();
        msg.msg_namelen = peer.len();
        // SAFETY: `control` has room for the header and `info` (above), and
        // everything `msg` points to outlives the call.
        let n = unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = level;
            (*c).cmsg_type = kind;
            (*c).cmsg_len = libc::CMSG_LEN(size) as _;
            libc::CMSG_DATA(c).cast::<T>().write_unaligned(info);
            libc::sendmsg(sock.as_raw_fd(), &msg, 0)
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// Sends a datagram from `client` to `server` on a socket bound to
    /// `listen`, and answers it: who sent it and whom the answer is from.
    async fn answered_from(listen: &str, client: &str, server: &str) -> (SocketAddr, SocketAddr) {
        let addr = listen.parse().unwrap();
        let sock = std::net::UdpSocket::bind::<SocketAddr>(addr).unwrap();
        sock.set_nonblocking(true).unwrap();
        let port = sock.local_addr().unwrap().port();
        let sock = Socket::new(sock, addr).unwrap();
        let client = UdpSocket::bind((client, 0)).await.unwrap();
        client.send_to(b"query", (server, port)).await.unwrap();
        let mut buf = [0; 64];
        let (n, peer, local) = sock.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"query");
        sock.send(b"answer", peer, local).await.unwrap();
        let (n, from) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"answer");
        assert_eq!(from.port(), port);
        (peer, from)
    }

    #[tokio::test]
    async fn answers_come_from_the_address_asked() {
        for listen in ["0.0.0.0:0", "[::]:0", "127.0.0.3:0"] {
            let (peer, from) = answered_from(listen, "127.0.0.1", "127.0.0.3").await;
            assert_eq!(
                peer.ip().to_canonical().to_string(),
                "127.0.0.1",
                "{listen}"
            );
            assert_eq!(from.ip().to_string(), "127.0.0.3", "{listen}");
        }
        let (_, from) = answered_from("[::]:0", "::1", "::1").await;
        assert_eq!(from.ip().to_string(), "::1");
    }
}
