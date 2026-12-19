use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

use super::*;
use crate::types::RecordType;

/// An HTTP/1.1 answer with `status` (e.g. `200 OK`), extra header lines and
/// `body`.
fn answer(status: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\n{headers}Connection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// The header line of a JSON body.
const JSON: &str = "Content-Type: application/json\r\n";

/// Serves one canned answer per connection and returns each request's head
/// and body as text.
async fn serve(answers: Vec<String>) -> (String, tokio::task::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for answer in answers {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0; 4096];
            loop {
                let n = socket.read(&mut chunk).await.unwrap();
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf);
                if let Some(end) = text.find("\r\n\r\n") {
                    let length = text[..end]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length: ")
                                .map(str::to_owned)
                        })
                        .map_or(0, |n| n.trim().parse::<usize>().unwrap());
                    if buf.len() >= end + 4 + length || n == 0 {
                        break;
                    }
                }
            }
            requests.push(String::from_utf8(buf).unwrap());
            socket.write_all(answer.as_bytes()).await.unwrap();
            socket.shutdown().await.unwrap();
        }
        requests
    });
    (url, task)
}

#[tokio::test]
async fn sends_bearer_json_and_prefixed_encoded_path() {
    let (url, server) = serve(vec![
        answer(
            "200 OK",
            JSON,
            r#"{"id":"r1","name":"@","type":"TXT","ttl":60,"data":"\"x\"","createdAt":"2026-11-17T12:25:12.1+01:00","updatedAt":null}"#,
        ),
    ])
    .await;
    let client = Client::builder(format!("{url}/api/"))
        .token("tok")
        .build()
        .unwrap();
    let record = client
        .get_record("acc one", "example.com", "a/b?c#d%")
        .await
        .unwrap();
    assert_eq!(record.record_type, RecordType::Txt);
    assert_eq!(record.data, "\"x\"");

    let requests = server.await.unwrap();
    let head = &requests[0];
    assert!(
        head.starts_with(
            "GET /api/accounts/acc%20one/zones/example.com/records/a%2Fb%3Fc%23d%25 HTTP/1.1\r\n"
        ),
        "{head}"
    );
    assert!(head.contains("authorization: Bearer tok\r\n"), "{head}");
    assert!(head.contains("accept: application/json\r\n"), "{head}");
}

#[tokio::test]
async fn null_list_is_empty_and_body_is_json() {
    let (url, server) = serve(vec![
        answer("200 OK", JSON, "null\n"),
        answer(
            "201 Created",
            JSON,
            r#"{"id":"z1","name":"example.com","serial":2026111700,"dnssecAlgorithm":0,"createdAt":"2026-11-17T12:25:12Z","updatedAt":null}"#,
        ),
    ])
    .await;
    let client = Client::builder(&url).build().unwrap();
    assert!(client.list_zones("acc").await.unwrap().is_empty());
    let zone = client
        .create_zone(
            "acc",
            &crate::types::NewZone {
                name: "Example.com".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(zone.serial, 2026111700);

    let requests = server.await.unwrap();
    assert!(!requests[0].contains("authorization:"), "{}", requests[0]);
    let post = &requests[1];
    assert!(
        post.starts_with("POST /accounts/acc/zones HTTP/1.1\r\n"),
        "{post}"
    );
    assert!(
        post.contains("content-type: application/json\r\n"),
        "{post}"
    );
    assert!(
        post.ends_with("\r\n\r\n{\"name\":\"Example.com\"}"),
        "{post}"
    );
}

#[tokio::test]
async fn zone_moves_go_to_the_instance_routes() {
    let (url, server) = serve(vec![
        answer(
            "200 OK",
            JSON,
            r#"{"zone":"example.com","from":"a1","to":"b 2","blockers":[{"kind":"tsig_key","detail":"TSIG key k is linked to the zone","id":"k1"},{"kind":"zone_limit","detail":"full","id":null}]}"#,
        ),
        answer(
            "200 OK",
            JSON,
            r#"{"id":"z1","name":"example.com","serial":2026121100,"dnssecAlgorithm":13,"createdAt":"2026-11-17T12:25:12Z","updatedAt":null}"#,
        ),
    ])
    .await;
    let client = Client::builder(&url).token("tok").build().unwrap();
    let check = client
        .zone_move_check("a1", "example.com", "b 2")
        .await
        .unwrap();
    assert_eq!(check.to, "b 2");
    let kinds: Vec<_> = check.blockers.iter().map(|b| b.kind).collect();
    assert_eq!(
        kinds,
        [
            crate::types::ZoneMoveBlockerKind::TsigKey,
            crate::types::ZoneMoveBlockerKind::ZoneLimit
        ]
    );
    assert_eq!(check.blockers[0].id.as_deref(), Some("k1"));
    let zone = client.move_zone("a1", "example.com", "b2").await.unwrap();
    assert_eq!(zone.dnssec_algorithm, 13);

    let requests = server.await.unwrap();
    assert!(
        requests[0].starts_with(
            "GET /instance/accounts/a1/zones/example.com/move-check?to=b%202 HTTP/1.1\r\n"
        ),
        "{}",
        requests[0]
    );
    let post = &requests[1];
    assert!(
        post.starts_with("POST /instance/accounts/a1/zones/example.com/move HTTP/1.1\r\n"),
        "{post}"
    );
    assert!(post.ends_with("\r\n\r\n{\"to\":\"b2\"}"), "{post}");
}

#[cfg(feature = "gateway")]
#[tokio::test]
async fn login_takes_the_token_from_the_cookie() {
    let (url, server) = serve(vec![
        answer(
            "200 OK",
            "Set-Cookie: other=1; Path=/\r\nSet-Cookie: authorization=abc_DEF-123; Path=/; \
             Max-Age=2592000; HttpOnly; Secure; SameSite=Lax\r\n",
            "",
        ),
        answer("200 OK", "", ""),
    ])
    .await;
    let client = Client::builder(&url).build().unwrap();
    assert_eq!(
        client.login("me@example.com", "pw").await.unwrap(),
        "abc_DEF-123"
    );
    let err = client.login("me@example.com", "pw").await.unwrap_err();
    assert!(matches!(err, Error::Decode(_)), "{err:?}");

    let requests = server.await.unwrap();
    assert!(
        requests[0].ends_with(r#"{"email":"me@example.com","password":"pw"}"#),
        "{}",
        requests[0]
    );
}

#[tokio::test]
async fn errors_carry_status_and_message() {
    let (url, _server) = serve(vec![
        answer(
            "404 Not Found",
            JSON,
            "{\"error\":{\"message\":\"Zone not found\",\"status\":404}}\n",
        ),
        answer(
            "404 Not Found",
            "Content-Type: text/plain\r\n",
            include_str!("../../fixtures/router-not-found.txt"),
        ),
        answer("502 Bad Gateway", "", ""),
        answer("200 OK", JSON, "{}"),
    ])
    .await;
    let client = Client::builder(&url).build().unwrap();
    let err = client.get_zone("a", "z").await.unwrap_err();
    assert_eq!(err.status(), Some(404));
    assert_eq!(err.to_string(), "Zone not found (404)");
    assert_eq!(err.code(), None);
    assert!(matches!(&err, Error::Api { code: None, message, .. } if message == "Zone not found"));

    let err = client.get_zone("a", "z").await.unwrap_err();
    assert!(
        matches!(&err, Error::Api { status: 404, message, .. } if message == "404 page not found")
    );
    let err = client.get_zone("a", "z").await.unwrap_err();
    assert!(matches!(&err, Error::Api { status: 502, message, .. } if message == "Bad Gateway"));
    let err = client.get_account("a").await.unwrap_err();
    assert!(matches!(err, Error::Decode(_)), "{err:?}");
    assert_eq!(err.status(), None);
}

#[tokio::test]
async fn times_out() {
    // Accepts, then never answers.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let _hold = tokio::spawn(async move {
        let (_socket, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    let client = Client::builder(&url)
        .timeout(Duration::from_millis(200))
        .build()
        .unwrap();
    assert!(matches!(client.get_account("a").await, Err(Error::Timeout)));
}

#[tokio::test]
async fn connection_refused_is_transport() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let err = Client::builder(&url)
        .build()
        .unwrap()
        .get_account("a")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Transport(_)), "{err:?}");
}

#[test]
fn builder_refuses_bad_config() {
    for url in [
        "dns.example.net/api",
        "ftp://host",
        "https://",
        "http://host/api?x=1",
        "",
    ] {
        let err = Client::builder(url).build().unwrap_err();
        assert!(matches!(err, Error::Config(_)), "{url}: {err:?}");
    }
    let err = Client::builder("http://host")
        .token("bad\ntoken")
        .build()
        .unwrap_err();
    assert!(matches!(err, Error::Config(_)), "{err:?}");
    let err = Client::builder("https://host")
        .extra_ca_pem("not a pem")
        .build()
        .unwrap_err();
    assert!(matches!(err, Error::Config(_)), "{err:?}");
}

#[test]
fn builder_takes_an_extra_ca() {
    // The ISRG Root X1 certificate.
    let client = Client::builder("https://dns.example.net/api/")
        .extra_ca_pem(ISRG_ROOT_X1)
        .build()
        .unwrap();
    assert_eq!(client.base_url(), "https://dns.example.net/api");
}

#[tokio::test]
async fn with_token_shares_the_pool_and_hides_the_token() {
    let client = Client::builder("http://127.0.0.1:1").build().unwrap();
    let other = client.with_token("secret-token");
    assert!(Arc::ptr_eq(&client.inner, &other.inner));
    assert_eq!(other.token(), Some("secret-token"));
    assert_eq!(client.token(), None);
    assert!(!format!("{other:?}").contains("secret-token"));
    let builder = Client::builder("http://host").token("secret-token");
    assert!(!format!("{builder:?}").contains("secret-token"));
}

#[tokio::test]
async fn path_segments_must_be_names() {
    let client = Client::builder("http://127.0.0.1:1").build().unwrap();
    for bad in ["", ".", ".."] {
        let err = client.get_zone("acc", bad).await.unwrap_err();
        assert!(matches!(err, Error::Config(_)), "{bad:?}: {err:?}");
    }
    // A bad token reaches the request, not the builder, through with_token.
    let err = client
        .with_token("a\nb")
        .get_account("a")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Config(_)), "{err:?}");
}

#[cfg(feature = "gateway")]
#[test]
fn session_cookie_is_found() {
    use super::gateway::session_cookie;
    use http::HeaderMap;
    let mut headers = HeaderMap::new();
    assert_eq!(session_cookie(&headers), None);
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("authorization=; Max-Age=0"),
    );
    assert_eq!(session_cookie(&headers), None);
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("authorization=tok; Path=/"),
    );
    assert_eq!(session_cookie(&headers).as_deref(), Some("tok"));
}

const ISRG_ROOT_X1: &str = "-----BEGIN CERTIFICATE-----
MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw
TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh
cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4
WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJu
ZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBY
MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygc
h77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+
0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6U
A5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sW
T8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyH
B5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UC
B5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUv
KBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWn
OlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTn
jh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbw
qHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CI
rU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNV
HRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkq
hkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZL
ubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ
3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KK
NFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5
ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7Ur
TkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdC
jNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVc
oyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq
4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPA
mRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57d
emyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=
-----END CERTIFICATE-----
";

/// An HTTPS server for 127.0.0.1 with a certificate of a fresh CA, speaking
/// HTTP/2 and HTTP/1.1 (ALPN). Every request gets `user` as JSON; the HTTP
/// versions requests came in are collected. Returns the URL and the CA as
/// PEM.
async fn serve_tls(
    user: &'static str,
) -> (
    String,
    String,
    std::sync::Arc<std::sync::Mutex<Vec<http::Version>>>,
) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();

    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/api", listener.local_addr().unwrap());
    let versions = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = versions.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, seen) = (acceptor.clone(), seen.clone());
            tokio::spawn(async move {
                // A client that does not trust the CA hangs up here.
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = hyper::service::service_fn(move |request: Request<_>| {
                    seen.lock().unwrap().push(request.version());
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from_static(user.as_bytes())))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (url, ca.pem(), versions)
}

#[tokio::test]
async fn https_trusts_an_extra_ca_and_speaks_http2() {
    const ACCOUNT: &str = r#"{"id":"a","name":"A",
        "createdAt":"2026-11-19T10:00:00Z","updatedAt":null}"#;
    let (url, ca_pem, versions) = serve_tls(ACCOUNT).await;

    // The system's roots do not know the CA.
    let untrusted = Client::builder(&url).token("t").build().unwrap();
    match untrusted.get_account("a").await {
        Err(Error::Transport(e)) => assert!(e.contains("certificate"), "{e}"),
        other => panic!("want a transport error, got {other:?}"),
    }
    assert!(versions.lock().unwrap().is_empty());

    let trusted = Client::builder(&url)
        .extra_ca_pem(ca_pem.as_bytes())
        .token("t")
        .build()
        .unwrap();
    assert_eq!(trusted.get_account("a").await.unwrap().id, "a");
    assert_eq!(trusted.get_account("a").await.unwrap().name, "A");
    assert_eq!(
        *versions.lock().unwrap(),
        [http::Version::HTTP_2, http::Version::HTTP_2],
        "ALPN picks HTTP/2"
    );
}

#[tokio::test]
async fn usage_sends_the_days_as_the_query() {
    let (url, server) = serve(vec![answer(
        "200 OK",
        JSON,
        r#"{"days":[{"account_id":"a1","day":"2026-11-21","zones_max":3,"own_nodes_max":1,"health_checks_max":6,"final":true}]}"#,
    )])
    .await;
    let client = Client::builder(format!("{url}/api")).build().unwrap();
    let usage = client.usage("2026-11-21", "2026-11-22&x=1").await.unwrap();
    assert_eq!(usage.days[0].zones_max, 3);
    assert_eq!(usage.days[0].health_checks_max, 6);
    let requests = server.await.unwrap();
    assert!(
        requests[0].starts_with(
            "GET /api/instance/usage?from=2026-11-21&to=2026-11-22%26x%3D1 HTTP/1.1\r\n"
        ),
        "{}",
        requests[0]
    );
}

#[tokio::test]
async fn audit_sends_the_actor_and_the_query() {
    let page = r#"{"entries":[{"seq":3,"time":"2026-11-28T12:00:00Z","account":"a1",
        "zone":"example.com","source":"api","keyName":null,"actor":"user:Zoë",
        "tokenId":null,"action":"zone.create","changes":{}}],"next":3}"#;
    let (url, server) = serve(vec![
        answer("200 OK", JSON, page),
        answer("200 OK", JSON, r#"{"entries":[],"next":null}"#),
    ])
    .await;
    let client = Client::builder(format!("{url}/api"))
        .token("tok")
        .actor("user:Zoë")
        .build()
        .unwrap();
    assert_eq!(client.with_token("t2").actor(), Some("user:Zoë"));
    let got = client
        .list_audit(
            "a1",
            &AuditQuery {
                after: Some(2),
                limit: Some(10),
                source: Some("dns-update".into()),
                since: Some(time::macros::datetime!(2026-11-28 12:00 +01:00)),
                ..AuditQuery::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(got.next, Some(3));
    assert_eq!(got.entries[0].actor.as_deref(), Some("user:Zoë"));
    let none = client
        .with_actor("other")
        .list_zone_audit("a1", "example.com", &AuditQuery::default())
        .await
        .unwrap();
    assert!(none.entries.is_empty() && none.next.is_none());
    let requests = server.await.unwrap();
    assert!(
        requests[0].starts_with(
            "GET /api/accounts/a1/audit?after=2&limit=10&source=dns-update\
             &since=2026-11-28T12:00:00%2B01:00 HTTP/1.1\r\n"
        ),
        "{}",
        requests[0]
    );
    let head = requests[0].to_ascii_lowercase();
    assert!(
        head.contains("x-miggidns-actor: user:zo\u{eb}"),
        "{}",
        requests[0]
    );
    assert!(
        requests[1].starts_with("GET /api/accounts/a1/zones/example.com/audit HTTP/1.1\r\n"),
        "{}",
        requests[1]
    );
    assert!(
        requests[1].contains("x-miggidns-actor: other\r\n"),
        "{}",
        requests[1]
    );
}

#[tokio::test]
async fn bad_actors_are_refused_before_sending() {
    let err = Client::builder("http://host")
        .actor("a\nb")
        .build()
        .unwrap_err();
    assert!(matches!(err, Error::Config(_)), "{err:?}");
    let client = Client::builder("http://127.0.0.1:1").build().unwrap();
    let err = client
        .with_actor("x".repeat(257))
        .get_account("a")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Config(_)), "{err:?}");
}

#[tokio::test]
async fn zone_export_and_import() {
    let file = "$ORIGIN example.com.\n$TTL 300\nwww\t\tIN\tA\t192.0.2.1\n";
    let result = r#"{"added":[{"name":"www","type":"A","ttl":300,"data":"192.0.2.1"}],
        "changed":[],"removed":[],"unchanged":0,"warnings":[],"dryRun":true}"#;
    let refused = r#"{"error":{"message":"The zone file has 1 error:\nline 3: bad","status":400},
        "errors":[{"line":3,"message":"bad"}]}"#;
    let (url, server) = serve(vec![
        answer(
            "200 OK",
            "Content-Type: text/dns\r\nContent-Disposition: attachment; filename=\"example.com.zone\"\r\n",
            file,
        ),
        answer("200 OK", JSON, result),
        answer("400 Bad Request", JSON, refused),
    ])
    .await;
    let client = Client::builder(format!("{url}/api"))
        .token("tok")
        .build()
        .unwrap();
    assert_eq!(client.export_zone("a1", "example.com").await.unwrap(), file);
    let import = ZoneImport {
        zone: file.into(),
        mode: crate::types::ImportMode::Replace,
        dry_run: true,
    };
    let got = client
        .import_zone("a1", "example.com", &import)
        .await
        .unwrap();
    assert!(got.dry_run);
    assert_eq!(got.added[0].record_type, RecordType::A);
    let err = client
        .import_zone("a1", "example.com", &import)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::Api { status: 400, message, .. } if message.ends_with("line 3: bad")),
        "{err:?}"
    );
    let requests = server.await.unwrap();
    assert!(
        requests[0].starts_with("GET /api/accounts/a1/zones/example.com/export HTTP/1.1\r\n"),
        "{}",
        requests[0]
    );
    assert!(
        requests[1].starts_with("POST /api/accounts/a1/zones/example.com/import HTTP/1.1\r\n"),
        "{}",
        requests[1]
    );
    assert!(
        requests[1].ends_with(r#""mode":"replace","dryRun":true}"#),
        "{}",
        requests[1]
    );
}

#[tokio::test]
async fn secondary_and_transfer_settings() {
    let secondary = r#"{"primaries":["192.0.2.1"],"primaryKey":null,"primarySerial":null,
        "refresh":3600,"retry":60,"expire":1209600,"lastCheck":null,"lastSuccess":null,
        "nextCheck":"2026-11-28T12:00:00Z","expiresAt":null,"expired":true,"lastError":null}"#;
    let transfers = r#"{"allow":["192.0.2.1"],"key":"k1","keyName":"k-1.tsig.miggidns",
        "notify":[],"notifiedSerial":null}"#;
    let (url, server) = serve(vec![
        answer("200 OK", JSON, secondary),
        answer("200 OK", JSON, secondary),
        answer("204 No Content", "", ""),
        answer("200 OK", JSON, transfers),
        answer("204 No Content", "", ""),
    ])
    .await;
    let client = Client::builder(&url).build().unwrap();
    let settings = crate::types::SecondarySettings {
        primaries: vec!["192.0.2.1".into()],
        primary_key: None,
    };
    assert!(
        client
            .set_zone_secondary("a1", "sec.example", &settings)
            .await
            .unwrap()
            .expired
    );
    client
        .refresh_zone_secondary("a1", "sec.example")
        .await
        .unwrap();
    client
        .delete_zone_secondary("a1", "sec.example")
        .await
        .unwrap();
    let put = crate::types::TransferSettings {
        allow: vec!["192.0.2.1".into()],
        key: "k1".into(),
        notify: Vec::new(),
    };
    let got = client
        .set_zone_transfers("a1", "sec.example", &put)
        .await
        .unwrap();
    assert_eq!(got.key_name, "k-1.tsig.miggidns");
    client
        .delete_zone_transfers("a1", "sec.example")
        .await
        .unwrap();
    let requests = server.await.unwrap();
    for (i, start) in [
        "PUT /accounts/a1/zones/sec.example/secondary HTTP/1.1\r\n",
        "POST /accounts/a1/zones/sec.example/secondary/refresh HTTP/1.1\r\n",
        "DELETE /accounts/a1/zones/sec.example/secondary HTTP/1.1\r\n",
        "PUT /accounts/a1/zones/sec.example/transfers HTTP/1.1\r\n",
        "DELETE /accounts/a1/zones/sec.example/transfers HTTP/1.1\r\n",
    ]
    .iter()
    .enumerate()
    {
        assert!(requests[i].starts_with(start), "{}", requests[i]);
    }
    assert!(
        requests[0].ends_with(r#"{"primaries":["192.0.2.1"],"primaryKey":null}"#),
        "{}",
        requests[0]
    );
}

#[tokio::test]
async fn health_checks() {
    let check = r#"{"id":"c1","name":"web","kind":"http","target":"http://192.0.2.1/",
        "expectStatus":0,"expectBody":"","interval":60,"timeout":10,"threshold":3,
        "state":{"healthy":null,"changedAt":null,"healthyNodes":0,"unhealthyNodes":0},
        "views":[],"createdAt":"2026-11-29T12:00:00Z","updatedAt":null}"#;
    let (url, server) = serve(vec![
        answer("201 Created", JSON, check),
        answer("200 OK", JSON, &format!("[{check}]")),
        answer("200 OK", JSON, check),
        answer("200 OK", JSON, check),
        answer("204 No Content", "", ""),
    ])
    .await;
    let client = Client::builder(&url).build().unwrap();
    let new = crate::types::NewHealthCheck {
        name: "web".into(),
        kind: crate::types::HealthCheckKind::Http,
        target: "http://192.0.2.1/".into(),
        expect_status: 0,
        expect_body: String::new(),
        interval: 60,
        timeout: 0,
        threshold: 0,
    };
    assert_eq!(
        client.create_health_check("a1", &new).await.unwrap().id,
        "c1"
    );
    assert_eq!(client.list_health_checks("a1").await.unwrap().len(), 1);
    client.get_health_check("a1", "c1").await.unwrap();
    let patch = crate::types::HealthCheckPatch {
        threshold: Some(2),
        ..Default::default()
    };
    client
        .update_health_check("a1", "c1", &patch)
        .await
        .unwrap();
    client.delete_health_check("a1", "c1").await.unwrap();
    let requests = server.await.unwrap();
    for (i, start) in [
        "POST /accounts/a1/health-checks HTTP/1.1\r\n",
        "GET /accounts/a1/health-checks HTTP/1.1\r\n",
        "GET /accounts/a1/health-checks/c1 HTTP/1.1\r\n",
        "PATCH /accounts/a1/health-checks/c1 HTTP/1.1\r\n",
        "DELETE /accounts/a1/health-checks/c1 HTTP/1.1\r\n",
    ]
    .iter()
    .enumerate()
    {
        assert!(requests[i].starts_with(start), "{}", requests[i]);
    }
    assert!(
        requests[3].ends_with(r#"{"threshold":2}"#),
        "{}",
        requests[3]
    );
}

#[test]
fn refusal_codes_survive_decoding() {
    for code in ["account_paused", "future_reason"] {
        let body = serde_json::json!({"error":{"status":402,"message":"restricted","code":code}});
        let err = api_error(
            StatusCode::PAYMENT_REQUIRED,
            &serde_json::to_vec(&body).unwrap(),
        );
        assert_eq!(err.code(), Some(code));
    }
    assert_eq!(api_error(StatusCode::NOT_FOUND, b"not found").code(), None);
}
