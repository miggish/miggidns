//! RFC 2136 dynamic updates signed with TSIG (RFC 8945), sent to the control
//! plane's update listener (`--dns-update-listen`) the way Stalwart, certbot
//! and nsupdate send them, with TSIG keys made through the API. Changes are
//! read back through the API, from the listener and from a node.

use std::{
    collections::BTreeMap,
    io::Write,
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use hickory_proto::{
    op::{Message, OpCode, Query, UpdateMessage, update_message},
    rr::{
        DNSClass, Name, RData, Record, RecordSet, RecordType, TSigner,
        rdata::{
            A, MX, TXT,
            tsig::{TsigAlgorithm, TsigError},
        },
    },
};
use miggidns_api::{
    Client,
    types::{
        CreatedTsigKey, NewRecord, NewSetupKey, NewTsigKey, NewZone, RecordType as ApiType, TsigKey,
    },
};
use miggidns_e2e::{ControlPlane, Instance, Node, TestDb, api_error, dns};
use time::OffsetDateTime;

/// The fudge clients sign with (nsupdate's and dnspython's); the most the
/// control plane takes.
const FUDGE: u16 = 300;

/// A control plane with an instance whose account has example.com (with an
/// MX, a TXT and www A) and nokey.example (no key), and a TSIG key for
/// example.com.
struct Fixture {
    _db: TestDb,
    cp: ControlPlane,
    instance: Instance,
    key: CreatedTsigKey,
}

impl Fixture {
    async fn new() -> Fixture {
        let db = TestDb::new().await;
        let cp = ControlPlane::start(&db).await;
        let instance = Instance::set_up(&cp).await;
        let (client, account) = (&instance.admin.client, &instance.account.id);
        for zone in ["example.com", "nokey.example"] {
            client
                .create_zone(account, &NewZone { name: zone.into() })
                .await
                .unwrap();
        }
        for (name, record_type, data) in [
            ("@", ApiType::Mx, "10 old.example.com."),
            ("@", ApiType::Txt, "google-site-verification=abc"),
            ("@", ApiType::Txt, "v=spf1 -all"),
            ("www", ApiType::A, "192.0.2.1"),
        ] {
            client
                .create_record(
                    account,
                    "example.com",
                    &NewRecord {
                        name: name.into(),
                        record_type,
                        ttl: 300,
                        data: data.into(),
                        weight: 0,
                        health_check: None,
                    },
                )
                .await
                .unwrap();
        }
        let key = new_key(client, account, &["example.com"]).await;
        Fixture {
            _db: db,
            cp,
            instance,
            key,
        }
    }

    fn client(&self) -> &Client {
        &self.instance.admin.client
    }

    fn account(&self) -> &str {
        &self.instance.account.id
    }

    /// example.com's records as `name type ttl data`, sorted.
    async fn records(&self) -> Vec<String> {
        let mut rows: Vec<String> = self
            .client()
            .list_records(self.account(), "example.com")
            .await
            .unwrap()
            .into_iter()
            .map(|r| format!("{} {} {} {}", r.name, r.record_type, r.ttl, r.data))
            .collect();
        rows.sort();
        rows
    }

    async fn serial(&self) -> u32 {
        self.client()
            .get_zone(self.account(), "example.com")
            .await
            .unwrap()
            .serial
    }

    /// Sends `m` to the update listener (see [`send`]).
    async fn send(&self, m: Message, signer: Option<&TSigner>, tcp: bool) -> Answer {
        send(&self.cp, m, signer, tcp, now()).await
    }
}

/// A TSIG key named `stalwart` for `zones` of the account, hmac-sha256.
async fn new_key(client: &Client, account: &str, zones: &[&str]) -> CreatedTsigKey {
    client
        .create_tsig_key(
            account,
            &NewTsigKey {
                name: "stalwart".into(),
                zones: zones.iter().map(|z| z.to_string()).collect(),
                ..NewTsigKey::default()
            },
        )
        .await
        .unwrap()
}

/// What a client signs with: the key's name, algorithm and secret.
fn signer(key: &CreatedTsigKey) -> TSigner {
    signer_with(&key.key.key_name, &key.key.algorithm, &key.secret)
}

fn signer_with(key_name: &str, algorithm: &str, secret: &str) -> TSigner {
    TSigner::new(
        STANDARD.decode(secret).expect("base64 secret"),
        // hickory knows the algorithms by their names without the root.
        TsigAlgorithm::from_name(name(algorithm)),
        name(&format!("{key_name}.")),
        FUDGE,
    )
    .unwrap()
}

/// A created key as every later read answers it: a create may answer the
/// times it had in memory (nanoseconds), reads answer what Postgres stored
/// (microseconds).
fn stored(key: &CreatedTsigKey) -> TsigKey {
    let micros = |t: OffsetDateTime| {
        t.replace_nanosecond(t.nanosecond() / 1_000 * 1_000)
            .unwrap()
    };
    let mut key = key.key.clone();
    key.created_at = micros(key.created_at);
    key.expires_at = key.expires_at.map(micros);
    key
}

fn name(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The listener's answer to one message.
struct Answer {
    message: Message,
    /// The request as sent, signature included (to send it again).
    request: Vec<u8>,
    /// The answer carried a TSIG without an error, and it verified with the
    /// request's key over the request's MAC.
    signed: bool,
}

impl Answer {
    fn rcode(&self) -> String {
        dns::rcode_name(self.message.metadata.response_code)
    }

    /// The TSIG error of an unsigned NOTAUTH answer (RFC 8945 5.3.2).
    fn tsig_error(&self) -> Option<TsigError> {
        self.message.signature.as_ref().and_then(|s| s.data.error)
    }
}

/// Sends `m` to the control plane's update listener, signed with `signer`
/// as of `time` unless it is `None`, over TCP or UDP. A TSIG in the answer
/// that is not an error must verify.
async fn send(
    cp: &ControlPlane,
    mut m: Message,
    signer: Option<&TSigner>,
    tcp: bool,
    time: u64,
) -> Answer {
    let verifier = signer.map(|s| m.finalize(s, time).unwrap().expect("a verifier"));
    let request = m.to_vec().unwrap();
    let bytes = exchange(cp, &request, tcp).await;
    let message = Message::from_vec(&bytes).expect("decode the answer");
    assert_eq!(message.metadata.id, m.metadata.id);
    let tsig_ok = message
        .signature
        .as_ref()
        .is_some_and(|s| s.data.error.is_none());
    let signed = match verifier {
        Some(mut v) if tsig_ok => {
            v.verify(&bytes).expect("the answer's TSIG verifies");
            true
        }
        _ => false,
    };
    Answer {
        message,
        request,
        signed,
    }
}

async fn exchange(cp: &ControlPlane, request: &[u8], tcp: bool) -> Vec<u8> {
    let addr = cp.dns_update_addr();
    if tcp {
        dns::exchange_tcp(addr, request).await
    } else {
        dns::exchange_udp(addr, request).await
    }
    .expect("an answer from the update listener")
}

fn rrset(record: Record) -> RecordSet {
    RecordSet::from(record)
}

/// An update of example.com that adds `<owner>.example.com 60 A <addr>`
/// (no prerequisite).
fn add_a(owner: &str, addr: [u8; 4]) -> Message {
    let record = Record::from_rdata(
        name(&format!("{owner}.example.com.")),
        60,
        RData::A(A::new(addr[0], addr[1], addr[2], addr[3])),
    );
    update_message::append(rrset(record), name("example.com."), false, false)
}

/// An RR from its presentation form, `owner ttl IN type rdata`.
fn rr(text: &str) -> Record {
    let fields: Vec<&str> = text.splitn(5, ' ').collect();
    let [owner, ttl, "IN", rtype, rdata] = fields[..] else {
        panic!("not `owner ttl IN type rdata`: {text}")
    };
    let rtype: RecordType = rtype.parse().unwrap();
    let rdata = RData::try_from_str(rtype, rdata).unwrap_or_else(|e| panic!("{text}: {e}"));
    Record::from_rdata(name(owner), ttl.parse().unwrap(), rdata)
}

/// RFC 2136 2.5.2, delete an RRset (type ANY: every RRset at the name):
/// class ANY, TTL 0, no RDATA.
fn delete_rrset(owner: &str, rtype: RecordType) -> Record {
    let mut record = Record::update0(name(owner), 0, rtype);
    record.dns_class = DNSClass::ANY;
    record
}

/// RFC 2136 2.5.4, delete an RR: class NONE, TTL 0.
fn delete_rr(text: &str) -> Record {
    let mut record = rr(text);
    record.dns_class = DNSClass::NONE;
    record.ttl = 0;
    record
}

/// RFC 2136 2.4.5, name is not in use: class NONE, type ANY.
fn name_not_in_use(owner: &str) -> Record {
    let mut record = Record::update0(name(owner), 0, RecordType::ANY);
    record.dns_class = DNSClass::NONE;
    record
}

/// An UPDATE of `zone` with these prerequisites and updates.
fn update(zone: &str, prereqs: Vec<Record>, updates: Vec<Record>) -> Message {
    let mut m = Message::query();
    m.metadata.op_code = OpCode::Update;
    m.metadata.recursion_desired = false;
    let mut q = Query::new();
    q.set_name(name(zone))
        .set_query_class(DNSClass::IN)
        .set_query_type(RecordType::SOA);
    m.add_zone(q);
    for p in prereqs {
        m.add_pre_requisite(p);
    }
    for u in updates {
        m.add_update(u);
    }
    m
}

/// The answer's records' data, as the names/values dig would print.
fn txt_of(m: &Message) -> Vec<String> {
    m.answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::TXT(t) => Some(
                t.txt_data
                    .iter()
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<String>(),
            ),
            _ => None,
        })
        .collect()
}

/// A plain query to the update listener.
fn query(qname: &str, qtype: RecordType) -> Message {
    let mut m = Message::query();
    m.add_query(hickory_proto::op::Query::query(name(qname), qtype));
    m
}

#[tokio::test(flavor = "multi_thread")]
async fn tsig_keys_api() {
    let f = Fixture::new().await;
    let (client, account) = (f.client(), f.account());

    let key = &f.key;
    assert!(
        key.key.key_name.starts_with("k-") && key.key.key_name.ends_with(".tsig.miggidns"),
        "{:?}",
        key.key
    );
    assert_eq!(key.key.algorithm, "hmac-sha256");
    assert_eq!(key.key.zones, ["example.com"]);
    assert_eq!(STANDARD.decode(&key.secret).unwrap().len(), 32);
    assert_eq!(key.key.last_used, None);

    // Listed and read without the secret.
    let listed = client.list_tsig_keys(account).await.unwrap();
    assert_eq!(listed, [stored(key)]);
    assert_eq!(
        client.get_tsig_key(account, &key.key.id).await.unwrap(),
        stored(key)
    );
    // Not even as a field the typed client would drop.
    for path in [
        format!("/api/accounts/{account}/tsig-keys"),
        format!("/api/accounts/{account}/tsig-keys/{}", key.key.id),
    ] {
        let (status, body) = f.cp.get_as(&path, &f.instance.admin.token).await.unwrap();
        assert_eq!(status, 200, "{path}: {body}");
        assert!(body.contains(&key.key.key_name), "{path}: {body}");
        assert!(
            !body.contains(&key.secret) && !body.contains("\"secret\""),
            "{path} shows the secret"
        );
    }

    // Other algorithms, with or without the trailing dot, in any case.
    for (algorithm, want) in [
        ("hmac-sha384", "hmac-sha384"),
        ("HMAC-SHA512.", "hmac-sha512"),
    ] {
        let k = client
            .create_tsig_key(
                account,
                &NewTsigKey {
                    name: "k".into(),
                    algorithm: algorithm.into(),
                    zones: vec!["example.com.".into()],
                    ..NewTsigKey::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(k.key.algorithm, want);
        assert_eq!(STANDARD.decode(&k.secret).unwrap().len(), 32);
        client.delete_tsig_key(account, &k.key.id).await.unwrap();
    }

    // Refused keys.
    let valid = NewTsigKey {
        name: "k".into(),
        zones: vec!["example.com".into()],
        ..NewTsigKey::default()
    };
    for (bad, message) in [
        (
            NewTsigKey {
                name: " ".into(),
                ..valid.clone()
            },
            "name is required",
        ),
        (
            NewTsigKey {
                algorithm: "hmac-sha1".into(),
                ..valid.clone()
            },
            "algorithm hmac-sha1 is not supported; use hmac-sha256, hmac-sha384 or hmac-sha512",
        ),
        (
            NewTsigKey {
                zones: vec!["example.com".into(), "example.org".into()],
                ..valid.clone()
            },
            "zone example.org not found",
        ),
        (
            NewTsigKey {
                expires_at: Some(OffsetDateTime::now_utc() - time::Duration::minutes(1)),
                ..valid.clone()
            },
            "expiresAt is in the past",
        ),
    ] {
        assert_eq!(
            api_error(client.create_tsig_key(account, &bad).await),
            (400, message.into()),
            "{bad:?}"
        );
    }
    assert_eq!(client.list_tsig_keys(account).await.unwrap().len(), 1);

    // Another account sees neither the key nor its zone.
    let (bea, other) = f.instance.other_account(&f.cp, "bea", "other").await;
    let other = other.id;
    assert!(bea.client.list_tsig_keys(&other).await.unwrap().is_empty());
    assert_eq!(
        api_error(bea.client.get_tsig_key(&other, &key.key.id).await),
        (404, "TSIG key not found".into())
    );
    assert_eq!(
        api_error(bea.client.delete_tsig_key(&other, &key.key.id).await).0,
        404
    );
    assert_eq!(
        api_error(
            bea.client
                .create_tsig_key(
                    &other,
                    &NewTsigKey {
                        name: "k".into(),
                        zones: vec!["example.com".into()],
                        ..NewTsigKey::default()
                    }
                )
                .await
        ),
        (400, "zone example.com not found".into())
    );
    assert_eq!(api_error(bea.client.list_tsig_keys(account).await).0, 403);

    // Deleted.
    assert_eq!(
        api_error(client.get_tsig_key(account, "not-a-uuid").await),
        (404, "TSIG key not found".into())
    );
    client.delete_tsig_key(account, &key.key.id).await.unwrap();
    assert!(client.list_tsig_keys(account).await.unwrap().is_empty());
    assert_eq!(
        api_error(client.delete_tsig_key(account, &key.key.id).await),
        (404, "TSIG key not found".into())
    );
}

/// What Stalwart sends: replace an RRset as two messages, delete then add,
/// and a DKIM key longer than one TXT string. Then nsupdate (BIND's client)
/// adds a record, and a node serves it.
#[tokio::test(flavor = "multi_thread")]
async fn updates_reach_the_zone_and_the_nodes() {
    let f = Fixture::new().await;
    let signer = signer(&f.key);
    let serial = f.serial().await;
    let head = miggidns_e2e::log_head(f.client(), f.account()).await;

    for tcp in [true, false] {
        let delete = update_message::delete_rrset(
            Record::update0(name("example.com."), 0, RecordType::MX),
            name("example.com."),
            false,
        );
        let answer = f.send(delete, Some(&signer), tcp).await;
        assert_eq!(answer.rcode(), "NOERROR", "tcp {tcp}: delete");
        assert!(answer.signed, "the answer is signed");

        let mx = Record::from_rdata(
            name("example.com."),
            3600,
            RData::MX(MX::new(10, name("mail.example.com."))),
        );
        let add = update_message::append(rrset(mx), name("example.com."), false, false);
        let answer = f.send(add, Some(&signer), tcp).await;
        assert_eq!(answer.rcode(), "NOERROR", "tcp {tcp}: add");
    }

    let dkim = format!("v=DKIM1; k=rsa; p={}", "A".repeat(392));
    let txt = Record::from_rdata(
        // Names are case-insensitive.
        name("stalwart._domainkey.EXAMPLE.com."),
        3600,
        RData::TXT(TXT::new(vec![dkim[..255].into(), dkim[255..].into()])),
    );
    let add = update_message::append(rrset(txt), name("example.com."), false, false);
    assert_eq!(f.send(add, Some(&signer), true).await.rcode(), "NOERROR");

    assert_eq!(
        f.records().await,
        [
            "@ MX 3600 10 mail.example.com.".to_string(),
            "@ TXT 300 google-site-verification=abc".into(),
            "@ TXT 300 v=spf1 -all".into(),
            format!("stalwart._domainkey TXT 3600 {dkim}"),
            "www A 300 192.0.2.1".into(),
        ]
    );
    assert!(f.serial().await > serial, "serial not bumped");
    // 2 x (delete + add) + DKIM; the second delete removes the first add.
    let log_seq = miggidns_e2e::log_head(f.client(), f.account()).await;
    assert_eq!(log_seq - head, 5, "changes in the log");
    let used = f
        .client()
        .get_tsig_key(f.account(), &f.key.key.id)
        .await
        .unwrap();
    assert!(used.last_used.is_some(), "last use not recorded");

    // Read back the way Stalwart does: unsigned, exact name and type.
    let answer = f
        .send(
            query("stalwart._domainkey.example.com.", RecordType::TXT),
            None,
            true,
        )
        .await;
    assert_eq!(answer.rcode(), "NOERROR");
    assert!(answer.message.metadata.authoritative);
    assert_eq!(txt_of(&answer.message), std::slice::from_ref(&dkim));

    // BIND's nsupdate, another implementation of RFC 2136 and TSIG. It
    // deletes a TXT record made through the API with quotes.
    let quoted = NewRecord {
        name: "_acme-challenge".into(),
        record_type: ApiType::Txt,
        ttl: 60,
        data: "\"a token\"".into(),
        weight: 0,
        health_check: None,
    };
    f.client()
        .create_record(f.account(), "example.com", &quoted)
        .await
        .unwrap();
    let script = format!(
        "server {} {}\nkey hmac-sha256:{} {}\nzone example.com.\n\
         update add nsupdate.example.com. 60 IN A 192.0.2.9\n\
         update delete _acme-challenge.example.com. TXT \"a token\"\nsend\n",
        f.cp.dns_update_addr().ip(),
        f.cp.dns_update_addr().port(),
        f.key.key.key_name,
        f.key.secret,
    );
    let mut nsupdate = Command::new("nsupdate")
        .args(["-v", "-t", "5"]) // TCP, 5 s
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run nsupdate (BIND's dnsutils)");
    let mut stdin = nsupdate.stdin.take().unwrap();
    stdin.write_all(script.as_bytes()).unwrap();
    drop(stdin);
    let out = nsupdate.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "nsupdate: {}\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let left = rows(f.client(), f.account(), "example.com").await;
    assert!(
        !left.keys().any(|r| r.starts_with("_acme-challenge ")),
        "{left:?}"
    );

    // A node of the account's pool serves what the updates changed.
    let token = f
        .client()
        .create_setup_key(
            f.account(),
            &NewSetupKey {
                name: "e2e".into(),
                ..NewSetupKey::default()
            },
        )
        .await
        .unwrap()
        .join_token;
    let mut node = Node::new();
    node.register(&token, "rs1");
    node.start();
    node.eventually(
        "nsupdate.example.com.",
        "192.0.2.9",
        Duration::from_secs(10),
    )
    .await;
    let txt = dns::query(
        node.dns_addr(),
        "stalwart._domainkey.example.com.",
        RecordType::TXT,
        false,
    )
    .await
    .unwrap();
    assert_eq!(txt_of(&txt), [dkim]);

    // And a later update, live.
    let answer = f
        .send(add_a("live", [192, 0, 2, 10]), Some(&signer), false)
        .await;
    assert_eq!(answer.rcode(), "NOERROR");
    node.eventually("live.example.com.", "192.0.2.10", Duration::from_secs(5))
        .await;
}

/// Plain queries: what a client reads before it updates.
#[tokio::test(flavor = "multi_thread")]
async fn queries() {
    let f = Fixture::new().await;

    let apex_txt = f
        .send(query("example.com.", RecordType::TXT), None, false)
        .await;
    assert_eq!(apex_txt.rcode(), "NOERROR");
    assert!(apex_txt.message.metadata.authoritative);
    let mut txt = txt_of(&apex_txt.message);
    txt.sort();
    assert_eq!(txt, ["google-site-verification=abc", "v=spf1 -all"]);

    let soa = f
        .send(query("example.com.", RecordType::SOA), None, false)
        .await;
    match soa.message.answers.as_slice() {
        [
            Record {
                data: RData::SOA(soa),
                ..
            },
        ] => assert_eq!(soa.serial, f.serial().await),
        other => panic!("apex SOA: {other:?}"),
    }

    // NODATA and NXDOMAIN carry the SOA.
    let nodata = f
        .send(query("www.example.com.", RecordType::TXT), None, false)
        .await;
    assert_eq!(nodata.rcode(), "NOERROR");
    assert!(nodata.message.answers.is_empty());
    assert_eq!(nodata.message.authorities.len(), 1);
    let nx = f
        .send(query("nope.example.com.", RecordType::A), None, true)
        .await;
    assert_eq!(nx.rcode(), "NXDOMAIN");
    assert_eq!(nx.message.authorities.len(), 1);

    // Zones without a key, unknown zones and zone transfers are refused.
    for (qname, qtype) in [
        ("www.nokey.example.", RecordType::A),
        ("example.org.", RecordType::SOA),
        ("example.com.", RecordType::AXFR),
    ] {
        let answer = f.send(query(qname, qtype), None, true).await;
        assert_eq!(answer.rcode(), "REFUSED", "{qname} {qtype}");
    }

    // A zone name two accounts have is refused unsigned; signed, the key
    // says whose zone it is.
    let (bea, other) = f.instance.other_account(&f.cp, "bea", "other").await;
    let other = other.id;
    bea.client
        .create_zone(
            &other,
            &NewZone {
                name: "example.com".into(),
            },
        )
        .await
        .unwrap();
    let beas = new_key(&bea.client, &other, &["example.com"]).await;
    let www = || query("www.example.com.", RecordType::A);
    assert_eq!(f.send(www(), None, false).await.rcode(), "REFUSED");
    let mine = f.send(www(), Some(&signer(&f.key)), false).await;
    assert_eq!(mine.rcode(), "NOERROR");
    assert!(mine.signed, "the answer to a signed query is signed");
    assert_eq!(mine.message.answers.len(), 1);
    let theirs = f.send(www(), Some(&signer(&beas)), false).await;
    assert_eq!(theirs.rcode(), "NXDOMAIN");
}

/// Updates that are not applied, and why.
#[tokio::test(flavor = "multi_thread")]
async fn refused_updates() {
    let f = Fixture::new().await;
    let records = f.records().await;
    let key = signer(&f.key);
    let add = || add_a("x", [192, 0, 2, 7]);

    let unsigned = f.send(add(), None, true).await;
    assert_eq!(unsigned.rcode(), "REFUSED", "unsigned");

    // NOTAUTH, unsigned, with the TSIG error.
    let wrong_secret = signer_with(
        &f.key.key.key_name,
        "hmac-sha256",
        &STANDARD.encode("not the secret, not the secret!!"),
    );
    let unknown = signer_with("k-unknown.tsig.miggidns", "hmac-sha256", &f.key.secret);
    // The right secret with another algorithm than the key's.
    let other_algorithm = signer_with(&f.key.key.key_name, "hmac-sha512", &f.key.secret);
    for (signer, error, what) in [
        (&wrong_secret, TsigError::BadSig, "wrong secret"),
        (&unknown, TsigError::BadKey, "unknown key"),
        (&other_algorithm, TsigError::BadKey, "other algorithm"),
    ] {
        let answer = f.send(add(), Some(signer), true).await;
        assert_eq!(answer.rcode(), "NOTAUTH", "{what}");
        assert_eq!(answer.tsig_error(), Some(error), "{what}");
        assert!(!answer.signed, "{what}");
    }

    // Signed ten minutes ago: BADTIME, with the server's time.
    let late = send(&f.cp, add(), Some(&key), true, now() - 600).await;
    assert_eq!(late.rcode(), "NOTAUTH");
    assert_eq!(late.tsig_error(), Some(TsigError::BadTime));
    let other = &late.message.signature.as_ref().unwrap().data.other;
    assert_eq!(other.len(), 6, "server time in Other Data");
    let server_time = other.iter().fold(0u64, |t, b| t << 8 | u64::from(*b));
    assert!(server_time.abs_diff(now()) < 5, "server time {server_time}");

    // A key only changes its own zones: a signed NOTAUTH.
    let record = Record::from_rdata(name("x.nokey.example."), 60, RData::A(A::new(192, 0, 2, 7)));
    let other_zone = update_message::append(rrset(record), name("nokey.example."), false, false);
    let answer = f.send(other_zone, Some(&key), true).await;
    assert_eq!(answer.rcode(), "NOTAUTH", "other zone");
    assert!(answer.signed);

    // A prerequisite that fails: nothing of the update is applied.
    let record = Record::from_rdata(name("www.example.com."), 60, RData::A(A::new(192, 0, 2, 8)));
    let create = update_message::create(rrset(record), name("example.com."), false);
    let answer = f.send(create, Some(&key), true).await;
    assert_eq!(answer.rcode(), "YXRRSET", "www A exists");
    assert!(answer.signed);

    assert_eq!(f.records().await, records, "records changed");

    // A signed update is applied once; sent again (a client whose answer
    // was lost), it gets the first answer again and changes nothing.
    let first = f.send(add(), Some(&key), false).await;
    assert_eq!(first.rcode(), "NOERROR");
    let serial = f.serial().await;
    for tcp in [false, true] {
        let replay = Message::from_vec(&exchange(&f.cp, &first.request, tcp).await).unwrap();
        assert_eq!(dns::rcode_name(replay.metadata.response_code), "NOERROR");
    }
    assert_eq!(f.serial().await, serial, "applied once");
    assert!(
        f.records()
            .await
            .iter()
            .any(|i: &String| i == "x A 60 192.0.2.7")
    );

    // Expired and deleted keys are unknown.
    let expiring = f
        .client()
        .create_tsig_key(
            f.account(),
            &NewTsigKey {
                name: "short".into(),
                zones: vec!["example.com".into()],
                expires_at: Some(OffsetDateTime::now_utc() + time::Duration::seconds(2)),
                ..NewTsigKey::default()
            },
        )
        .await
        .unwrap();
    let ok = f
        .send(add_a("y", [192, 0, 2, 8]), Some(&signer(&expiring)), true)
        .await;
    assert_eq!(ok.rcode(), "NOERROR", "before it expires");
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let expired = f.send(add(), Some(&signer(&expiring)), true).await;
    assert_eq!(expired.tsig_error(), Some(TsigError::BadKey), "expired");

    f.client()
        .delete_tsig_key(f.account(), &f.key.key.id)
        .await
        .unwrap();
    let deleted = f.send(add(), Some(&key), true).await;
    assert_eq!(deleted.rcode(), "NOTAUTH");
    assert_eq!(deleted.tsig_error(), Some(TsigError::BadKey), "deleted");
}

/// Deleting a zone takes it out of its keys at once; another account's zone
/// of the same name is that account's own.
#[tokio::test(flavor = "multi_thread")]
async fn deleted_zone() {
    let f = Fixture::new().await;
    let (bea, other) = f.instance.other_account(&f.cp, "bea", "other").await;
    let other = other.id;
    bea.client
        .create_zone(
            &other,
            &NewZone {
                name: "example.com".into(),
            },
        )
        .await
        .unwrap();
    let beas = new_key(&bea.client, &other, &["example.com"]).await;

    f.client()
        .delete_zone(f.account(), "example.com")
        .await
        .unwrap();
    let mine = f
        .send(add_a("x", [192, 0, 2, 7]), Some(&signer(&f.key)), true)
        .await;
    assert_eq!(mine.rcode(), "NOTAUTH", "deleted zone");
    assert_eq!(
        f.client()
            .get_tsig_key(f.account(), &f.key.key.id)
            .await
            .unwrap()
            .zones,
        Vec::<String>::new()
    );

    let theirs = f
        .send(add_a("x", [192, 0, 2, 7]), Some(&signer(&beas)), true)
        .await;
    assert_eq!(theirs.rcode(), "NOERROR", "the other account's zone");
    let rows = bea
        .client
        .list_records(&other, "example.com")
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(
        (rows[0].name.as_str(), rows[0].data.as_str()),
        ("x", "192.0.2.7")
    );
}

/// One case of [`update_semantics`]: an update of a zone (`{z}` in the rows)
/// that has the records of [`SEMANTICS_ZONE`], what it answers and which rows
/// (`name type ttl data`) it removes and adds.
struct Case {
    name: &'static str,
    prereqs: Vec<Record>,
    updates: Vec<Record>,
    rcode: &'static str,
    gone: &'static [&'static str],
    added: &'static [&'static str],
}

/// The type number of stored ALIAS records.
const ALIAS: u16 = 65401;

/// The records every case starts from, all with TTL 300.
const SEMANTICS_ZONE: &[(&str, ApiType, &str)] = &[
    ("@", ApiType::Txt, "google-site-verification=abc"),
    ("@", ApiType::Txt, "v=spf1 a -all"),
    ("@", ApiType::Mx, "10 old.example.com."),
    ("www", ApiType::A, "192.0.2.1"),
    ("@", ApiType::Caa, "0 issue \"letsencrypt.org\""),
    ("_acme", ApiType::Txt, "\"token one\""),
    ("_acme", ApiType::Txt, "\"token \" \"two\""),
    ("alias", ApiType::Alias, "target.example.net."),
    ("alias", ApiType::Txt, "next to it"),
];

fn cases(z: &str) -> Vec<Case> {
    let at = |s: &str| s.replace("{z}", z);
    let tlsa = "ab".repeat(32);
    vec![
        Case {
            name: "delete a TXT record by data, stored quoted",
            prereqs: vec![],
            updates: vec![delete_rr(&at("_acme.{z}. 0 IN TXT \"token one\""))],
            rcode: "NOERROR",
            gone: &["_acme TXT 300 \"token one\""],
            added: &[],
        },
        Case {
            name: "delete a TXT record by data, stored as two strings",
            prereqs: vec![],
            updates: vec![delete_rr(&at("_acme.{z}. 0 IN TXT \"token \" \"two\""))],
            rcode: "NOERROR",
            gone: &["_acme TXT 300 \"token \" \"two\""],
            added: &[],
        },
        Case {
            name: "a TXT record stored quoted is not added twice",
            prereqs: vec![
                rr(&at("_acme.{z}. 0 IN TXT \"token one\"")),
                rr(&at("_acme.{z}. 0 IN TXT \"token two\"")),
            ],
            updates: vec![rr(&at("_acme.{z}. 300 IN TXT \"token one\""))],
            rcode: "NOERROR",
            gone: &[],
            added: &[],
        },
        Case {
            name: "an empty TXT record is added",
            prereqs: vec![],
            updates: vec![rr(&at("empty.{z}. 300 IN TXT \"\""))],
            rcode: "NOERROR",
            gone: &[],
            added: &["empty TXT 300 \"\""],
        },
        Case {
            name: "delete one record by data, other spelling",
            prereqs: vec![],
            updates: vec![delete_rr(&at("{z}. 0 IN CAA 0 issue letsencrypt.org"))],
            rcode: "NOERROR",
            gone: &["@ CAA 300 0 issue \"letsencrypt.org\""],
            added: &[],
        },
        Case {
            name: "delete a name keeps the apex SOA and NS",
            prereqs: vec![],
            updates: vec![delete_rrset(&at("{z}."), RecordType::ANY)],
            rcode: "NOERROR",
            gone: &[
                "@ TXT 300 google-site-verification=abc",
                "@ TXT 300 v=spf1 a -all",
                "@ MX 300 10 old.example.com.",
                "@ CAA 300 0 issue \"letsencrypt.org\"",
            ],
            added: &[],
        },
        Case {
            name: "deleting a name with an ALIAS refuses the whole update",
            prereqs: vec![],
            updates: vec![
                delete_rrset(&at("www.{z}."), RecordType::A),
                delete_rrset(&at("alias.{z}."), RecordType::ANY),
            ],
            rcode: "REFUSED",
            gone: &[],
            added: &[],
        },
        Case {
            name: "deleting the ALIAS by its type is refused",
            prereqs: vec![],
            updates: vec![delete_rrset(&at("alias.{z}."), RecordType::Unknown(ALIAS))],
            rcode: "REFUSED",
            gone: &[],
            added: &[],
        },
        Case {
            name: "other records next to an ALIAS can be deleted",
            prereqs: vec![],
            updates: vec![delete_rrset(&at("alias.{z}."), RecordType::TXT)],
            rcode: "NOERROR",
            gone: &["alias TXT 300 next to it"],
            added: &[],
        },
        Case {
            name: "apex NS and SOA are left alone",
            prereqs: vec![],
            updates: vec![
                delete_rrset(&at("{z}."), RecordType::NS),
                rr(&at("{z}. 60 IN NS ns.evil.example.")),
                rr(&at(
                    "{z}. 60 IN SOA ns.evil.example. h.evil.example. 99 1 1 1 1",
                )),
            ],
            rcode: "NOERROR",
            gone: &[],
            added: &[],
        },
        Case {
            name: "CNAME next to other data is ignored",
            prereqs: vec![],
            updates: vec![rr(&at("www.{z}. 60 IN CNAME other.example."))],
            rcode: "NOERROR",
            gone: &[],
            added: &[],
        },
        Case {
            name: "a duplicate takes the new TTL, as does its RRset",
            prereqs: vec![],
            updates: vec![rr(&at("{z}. 60 IN TXT \"v=spf1 a -all\""))],
            rcode: "NOERROR",
            gone: &[
                "@ TXT 300 google-site-verification=abc",
                "@ TXT 300 v=spf1 a -all",
            ],
            added: &[
                "@ TXT 60 google-site-verification=abc",
                "@ TXT 60 v=spf1 a -all",
            ],
        },
        Case {
            name: "an RRset sent again unchanged changes nothing",
            prereqs: vec![],
            updates: vec![
                delete_rrset(&at("{z}."), RecordType::MX),
                rr(&at("{z}. 300 IN MX 10 OLD.example.com.")),
            ],
            rcode: "NOERROR",
            gone: &[],
            added: &[],
        },
        Case {
            name: "an RRset sent again with a new TTL keeps its records",
            prereqs: vec![],
            updates: vec![
                delete_rrset(&at("{z}."), RecordType::MX),
                rr(&at("{z}. 60 IN MX 10 old.example.com.")),
            ],
            rcode: "NOERROR",
            gone: &["@ MX 300 10 old.example.com."],
            added: &["@ MX 60 10 old.example.com."],
        },
        Case {
            name: "prerequisite name not in use fails",
            prereqs: vec![name_not_in_use(&at("www.{z}."))],
            updates: vec![rr(&at("www.{z}. 60 IN A 192.0.2.8"))],
            rcode: "YXDOMAIN",
            gone: &[],
            added: &[],
        },
        Case {
            name: "prerequisite RRset value matches",
            prereqs: vec![rr(&at("www.{z}. 0 IN A 192.0.2.1"))],
            updates: vec![rr(&at("www.{z}. 300 IN A 192.0.2.8"))],
            rcode: "NOERROR",
            gone: &[],
            added: &["www A 300 192.0.2.8"],
        },
        Case {
            name: "prerequisite RRset value differs",
            prereqs: vec![rr(&at("www.{z}. 0 IN A 192.0.2.99"))],
            updates: vec![rr(&at("www.{z}. 300 IN A 192.0.2.8"))],
            rcode: "NXRRSET",
            gone: &[],
            added: &[],
        },
        Case {
            name: "a record the nodes cannot serve refuses the whole update",
            prereqs: vec![],
            updates: vec![
                delete_rrset(&at("{z}."), RecordType::MX),
                rr(&at("x.{z}. 60 IN CNAME mail.")),
            ],
            rcode: "REFUSED",
            gone: &[],
            added: &[],
        },
        Case {
            name: "name outside the zone",
            prereqs: vec![],
            updates: vec![rr("www.b.example. 60 IN A 192.0.2.8")],
            rcode: "NOTZONE",
            gone: &[],
            added: &[],
        },
        Case {
            name: "DNSSEC types are refused",
            prereqs: vec![],
            updates: vec![rr(&at(&format!("{{z}}. 60 IN DS 1 13 2 {tlsa}")))],
            rcode: "REFUSED",
            gone: &[],
            added: &[],
        },
        Case {
            name: "TLSA and CAA are added",
            prereqs: vec![],
            updates: vec![
                rr(&at(&format!(
                    "_25._tcp.mail.{{z}}. 3600 IN TLSA 3 1 1 {}",
                    tlsa.to_uppercase()
                ))),
                rr(&at("{z}. 3600 IN CAA 0 iodef \"mailto:postmaster@{z}\"")),
            ],
            rcode: "NOERROR",
            // The CAA that was there stays, with the RRset's new TTL.
            gone: &["@ CAA 300 0 issue \"letsencrypt.org\""],
            added: &[
                "_25._tcp.mail TLSA 3600 3 1 1 abababababababababababababababababababababababababababababababab",
                "@ CAA 3600 0 issue \"letsencrypt.org\"",
                "@ CAA 3600 0 iodef \"mailto:postmaster@{z}\"",
            ],
        },
    ]
}

/// A row (`name type ttl data`) without its TTL: the same record, whatever
/// its TTL.
fn same_record(row: &str) -> (&str, &str, &str) {
    let mut f = row.splitn(4, ' ');
    let (name, rtype, _, data) = (f.next(), f.next(), f.next(), f.next());
    (name.unwrap(), rtype.unwrap(), data.unwrap())
}

/// The zone's rows (`name type ttl data`) with their ids.
async fn rows(client: &Client, account: &str, zone: &str) -> BTreeMap<String, String> {
    client
        .list_records(account, zone)
        .await
        .unwrap()
        .into_iter()
        .map(|r| {
            (
                format!("{} {} {} {}", r.name, r.record_type, r.ttl, r.data),
                r.id,
            )
        })
        .collect()
}

/// How an update changes a zone (RFC 2136 3.2 and 3.4), each case on a zone
/// of its own: the rows afterwards, the serial, and that records that stay
/// keep their ids.
#[tokio::test(flavor = "multi_thread")]
async fn update_semantics() {
    let f = Fixture::new().await;
    let (client, account) = (f.client(), f.account());
    let mut failures = Vec::new();
    for i in 0..cases("example.net").len() {
        let zone = format!("t{i}.example");
        client
            .create_zone(account, &NewZone { name: zone.clone() })
            .await
            .unwrap();
        for (owner, record_type, data) in SEMANTICS_ZONE {
            client
                .create_record(
                    account,
                    &zone,
                    &NewRecord {
                        name: owner.to_string(),
                        record_type: record_type.clone(),
                        ttl: 300,
                        data: data.to_string(),
                        weight: 0,
                        health_check: None,
                    },
                )
                .await
                .unwrap();
        }
        let key = signer(&new_key(client, account, &[&zone]).await);
        let before = rows(client, account, &zone).await;
        let serial = client.get_zone(account, &zone).await.unwrap().serial;

        // The case again, for this zone.
        let case = cases(&zone).remove(i);
        let answer = f
            .send(
                update(&format!("{zone}."), case.prereqs, case.updates),
                Some(&key),
                true,
            )
            .await;
        assert!(answer.signed, "{}: answer not signed", case.name);
        let after = rows(client, account, &zone).await;

        let mut want: BTreeMap<String, ()> = before.keys().map(|r| (r.clone(), ())).collect();
        for gone in case.gone {
            assert!(
                want.remove(*gone).is_some(),
                "{}: the zone has no {gone}: {before:?}",
                case.name
            );
        }
        for added in case.added {
            want.insert(added.replace("{z}", &zone), ());
        }
        let got: Vec<&String> = after.keys().collect();
        let want: Vec<&String> = want.keys().collect();
        let changed = !(case.gone.is_empty() && case.added.is_empty());
        let serial_changed = client.get_zone(account, &zone).await.unwrap().serial != serial;
        // A record that stays, with a new TTL or not, keeps its id.
        let new_ids: Vec<&String> = after
            .iter()
            .filter(|(row, id)| {
                before
                    .iter()
                    .any(|(old, old_id)| same_record(old) == same_record(row) && old_id != *id)
            })
            .map(|(row, _)| row)
            .collect();
        if answer.rcode() != case.rcode
            || got != want
            || serial_changed != changed
            || !new_ids.is_empty()
        {
            failures.push(format!(
                "{}: rcode {} (want {}), serial changed {serial_changed} (want {changed}), \
                 new ids for {new_ids:?}\n  rows {got:?}\n  want {want:?}",
                case.name,
                answer.rcode(),
                case.rcode
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A zone two accounts have is refused, not answered from a parent zone that
/// only one of them has; the parent's own names are answered.
#[tokio::test(flavor = "multi_thread")]
async fn query_ambiguous_child_zone() {
    let f = Fixture::new().await;
    let (client, account) = (f.client(), f.account());
    let (bea, other) = f.instance.other_account(&f.cp, "bea", "other").await;
    let other = other.id;
    for (client, account, zones) in [
        (client, account, &["wide.example", "x.wide.example"][..]),
        (&bea.client, other.as_str(), &["x.wide.example"][..]),
    ] {
        for zone in zones {
            client
                .create_zone(
                    account,
                    &NewZone {
                        name: zone.to_string(),
                    },
                )
                .await
                .unwrap();
        }
        new_key(client, account, zones).await;
    }

    let child = f
        .send(query("www.x.wide.example.", RecordType::A), None, false)
        .await;
    assert_eq!(child.rcode(), "REFUSED");
    let parent = f
        .send(query("www.wide.example.", RecordType::A), None, false)
        .await;
    assert_eq!(parent.rcode(), "NXDOMAIN");
    assert!(parent.message.metadata.authoritative);
}
