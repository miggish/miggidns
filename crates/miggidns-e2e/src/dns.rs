//! Asking a node or the control plane's update listener, over UDP or TCP,
//! with hickory-proto: a DNS implementation of its own, so that the answers
//! are not read by the code under test.

use std::{net::SocketAddr, time::Duration};

use hickory_proto::{
    op::{Edns, Message, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};

/// How long one query waits for its answer.
const TIMEOUT: Duration = Duration::from_millis(500);

/// A query for `name`/`qtype`; with `dnssec_ok`, EDNS with the DO bit and a
/// 4096-byte buffer.
fn query_message(name: &str, qtype: RecordType, dnssec_ok: bool) -> Vec<u8> {
    let mut m = Message::query();
    m.add_query(Query::query(
        Name::from_ascii(name).expect("query name"),
        qtype,
    ));
    if dnssec_ok {
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true).set_max_payload(4096);
        m.set_edns(edns);
    }
    m.to_vec().expect("encode the query")
}

/// Asks `server` over UDP.
pub async fn query(
    server: SocketAddr,
    name: &str,
    qtype: RecordType,
    dnssec_ok: bool,
) -> std::io::Result<Message> {
    let answer = exchange_udp(server, &query_message(name, qtype, dnssec_ok)).await?;
    Message::from_vec(&answer).map_err(std::io::Error::other)
}

/// Asks `server` over TCP, one query on a new connection.
pub async fn query_tcp(
    server: SocketAddr,
    name: &str,
    qtype: RecordType,
) -> std::io::Result<Message> {
    let answer = exchange_tcp(server, &query_message(name, qtype, false)).await?;
    Message::from_vec(&answer).map_err(std::io::Error::other)
}

/// Sends the encoded message `request` to `server` in one UDP datagram and
/// returns the answer's bytes, as they came (a TSIG is checked over them).
pub async fn exchange_udp(server: SocketAddr, request: &[u8]) -> std::io::Result<Vec<u8>> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    socket.send_to(request, server).await?;
    let mut buf = vec![0; 65535];
    let n = tokio::time::timeout(TIMEOUT, socket.recv(&mut buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "no answer"))??;
    buf.truncate(n);
    Ok(buf)
}

/// Sends the encoded message `request` to `server` on a new TCP connection
/// and returns the answer's bytes.
pub async fn exchange_tcp(server: SocketAddr, request: &[u8]) -> std::io::Result<Vec<u8>> {
    let exchange = async {
        let mut c = TcpStream::connect(server).await?;
        let length = u16::try_from(request.len()).map_err(std::io::Error::other)?;
        c.write_all(&length.to_be_bytes()).await?;
        c.write_all(request).await?;
        let mut len = [0; 2];
        c.read_exact(&mut len).await?;
        let mut buf = vec![0; u16::from_be_bytes(len) as usize];
        c.read_exact(&mut buf).await?;
        Ok(buf)
    };
    tokio::time::timeout(Duration::from_secs(2), exchange)
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "no answer"))?
}

/// The A records `server` gives for `name`, comma-separated, or the
/// response code's name (`NXDOMAIN`, `REFUSED`, ...) or `no answer`.
pub async fn answer_a(server: SocketAddr, name: &str) -> String {
    let r = match query(server, name, RecordType::A, false).await {
        Ok(r) => r,
        Err(_) => return "no answer".into(),
    };
    if r.metadata.response_code != ResponseCode::NoError {
        return rcode_name(r.metadata.response_code);
    }
    r.answers
        .iter()
        .filter_map(|rr| match &rr.data {
            RData::A(a) => Some(a.0.to_string()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// The response code's mnemonic as dig prints it (`NXDOMAIN`, `REFUSED`).
pub fn rcode_name(code: ResponseCode) -> String {
    match code {
        ResponseCode::NoError => "NOERROR".into(),
        ResponseCode::FormErr => "FORMERR".into(),
        ResponseCode::ServFail => "SERVFAIL".into(),
        ResponseCode::NXDomain => "NXDOMAIN".into(),
        ResponseCode::NotImp => "NOTIMP".into(),
        ResponseCode::Refused => "REFUSED".into(),
        ResponseCode::YXDomain => "YXDOMAIN".into(),
        ResponseCode::YXRRSet => "YXRRSET".into(),
        ResponseCode::NXRRSet => "NXRRSET".into(),
        ResponseCode::NotAuth => "NOTAUTH".into(),
        ResponseCode::NotZone => "NOTZONE".into(),
        other => format!("RCODE{}", u16::from(other)),
    }
}
