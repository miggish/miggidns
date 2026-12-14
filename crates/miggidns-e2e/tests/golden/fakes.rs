//! What the node talks to besides its clients: an upstream resolver for
//! ALIAS targets and the control plane's DNS update listener (the primary
//! updates are forwarded to). Each runs on a thread of its own until the
//! test process ends.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    thread,
};

use crate::{
    corpus, tsig,
    wire::{self, *},
};

/// A response header for `request`: its id, QR, `opcode`, RA when
/// `recursion`, the response code, then the question as it came.
fn response(request: &[u8], question: &[u8], opcode: u16, ra: bool, rcode: u16) -> Vec<u8> {
    let flags = 0x8000 | opcode << 11 | if ra { 0x0080 } else { 0 } | rcode;
    let mut b = request[..2].to_vec();
    b.extend_from_slice(&flags.to_be_bytes());
    let qdcount = u16::from(!question.is_empty());
    b.extend_from_slice(&[0, qdcount as u8, 0, 0, 0, 0, 0, 0]);
    b.extend_from_slice(question);
    b
}

/// The question section of `msg` as bytes (one question), and its name and
/// type.
fn question(msg: &[u8]) -> Option<(Vec<u8>, String, u16)> {
    let mut r = Reader { msg, off: 12 };
    let name = r.name().ok()?;
    let qtype = r.u16().ok()?;
    r.u16().ok()?;
    Some((msg[12..r.off].to_vec(), name, qtype))
}

fn add_rr(b: &mut Vec<u8>, name: &str, rtype: u16, ttl: u32, rdata: &[u8]) {
    wire::put_name(b, name);
    b.extend_from_slice(&rtype.to_be_bytes());
    b.extend_from_slice(&CLASS_IN.to_be_bytes());
    b.extend_from_slice(&ttl.to_be_bytes());
    b.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    b.extend_from_slice(rdata);
}

fn set_count(b: &mut [u8], at: usize, n: u16) {
    b[at..at + 2].copy_from_slice(&n.to_be_bytes());
}

/// Answers ALIAS lookups over UDP: ext.example.net (and app.example.net,
/// the ALIAS target of the records the control plane accepts) has two A
/// records and an AAAA, gone.example.net is NXDOMAIN, everything else
/// SERVFAIL.
pub fn start_upstream() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    thread::spawn(move || {
        let mut buf = [0; 65535];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf) else {
                return;
            };
            let req = &buf[..n];
            let Some((q, name, qtype)) = question(req) else {
                continue;
            };
            let ext = "ext.example.net.";
            let answer = match name.to_ascii_lowercase().as_str() {
                "ext.example.net." | "app.example.net." => {
                    let mut b = response(req, &q, 0, true, 0);
                    match qtype {
                        A => {
                            add_rr(&mut b, ext, A, 120, &[198, 51, 100, 10]);
                            add_rr(&mut b, ext, A, 120, &[198, 51, 100, 11]);
                            set_count(&mut b, 6, 2);
                        }
                        AAAA => {
                            let ip: std::net::Ipv6Addr = "2001:db8:ffff::10".parse().unwrap();
                            add_rr(&mut b, ext, AAAA, 90, &ip.octets());
                            set_count(&mut b, 6, 1);
                        }
                        _ => {}
                    }
                    b
                }
                "gone.example.net." => {
                    let mut b = response(req, &q, 0, true, 3);
                    let mut soa = Vec::new();
                    wire::put_name(&mut soa, "ns.example.net.");
                    wire::put_name(&mut soa, "h.example.net.");
                    for v in [1u32, 2, 3, 4, 45] {
                        soa.extend_from_slice(&v.to_be_bytes());
                    }
                    add_rr(&mut b, "example.net.", SOA, 900, &soa);
                    set_count(&mut b, 8, 1);
                    b
                }
                _ => response(req, &q, 0, true, 2),
            };
            let _ = socket.send_to(&answer, peer);
        }
    });
    addr
}

/// Stands in for the control plane's DNS update listener, over TCP: checks
/// the TSIG of what arrives and answers NOERROR, signed; NOTAUTH, unsigned,
/// when the signature does not verify.
pub fn start_primary() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(conn) = conn else { return };
            thread::spawn(move || serve_primary(conn));
        }
    });
    addr
}

fn serve_primary(mut conn: TcpStream) {
    loop {
        let mut len = [0; 2];
        if conn.read_exact(&mut len).is_err() {
            return;
        }
        let mut req = vec![0; u16::from_be_bytes(len) as usize];
        if conn.read_exact(&mut req).is_err() {
            return;
        }
        let answer = answer_update(&req, corpus::now());
        let mut frame = (answer.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(&answer);
        if conn.write_all(&frame).is_err() {
            return;
        }
    }
}

/// The fake primary's answer to `req`.
pub fn answer_update(req: &[u8], now: u64) -> Vec<u8> {
    let opcode = (u16::from_be_bytes([req[2], req[3]]) >> 11) & 0xF;
    let q = question(req).map(|(q, ..)| q).unwrap_or_default();
    match tsig::verify(req, now) {
        Ok(sig) => tsig::sign(&response(req, &q, opcode, false, 0), now, Some(&sig.mac)),
        Err(_) => response(req, &q, opcode, false, 9),
    }
}
