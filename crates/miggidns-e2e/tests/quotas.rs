//! The control plane's quotas (`--max-records-per-zone`,
//! `--max-zones-per-account`, `--max-update-ops` and the RRset size one DNS
//! message bounds), through the API and RFC 2136 updates: a write over a
//! quota is refused whole, with a message naming the limit, and leaves the
//! zone as it was. And a signed update sent again (a client that resends
//! over UDP) gets the answer the first one got.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::STANDARD};
use hickory_proto::{
    op::{Message, OpCode, Query, UpdateMessage},
    rr::{
        DNSClass, Name, RData, Record, RecordType, TSigner,
        rdata::{A, TXT, tsig::TsigAlgorithm},
    },
};
use miggidns_api::{
    Client,
    types::{CreatedTsigKey, NewRecord, NewTsigKey, NewZone, RecordPatch, RecordType as ApiType},
};
use miggidns_e2e::{ControlPlane, Instance, Options, TestDb, api_error, dns};

/// The most wire bytes one RRset may take (limits.rs).
const MAX_RRSET_WIRE_BYTES: usize = 65_535 - 512;

/// A control plane with `args`, an instance and the zone example.com with
/// a TSIG key for it.
struct Fixture {
    _db: TestDb,
    cp: ControlPlane,
    instance: Instance,
    key: CreatedTsigKey,
}

impl Fixture {
    async fn new(args: &[&str]) -> Fixture {
        let db = TestDb::new().await;
        let options = Options {
            extra_args: args.iter().map(|a| a.to_string()).collect(),
            ..Options::default()
        };
        let cp = ControlPlane::start_with(&db, options).await;
        let instance = Instance::set_up(&cp).await;
        let (client, account) = (&instance.admin.client, &instance.account.id);
        client
            .create_zone(
                account,
                &NewZone {
                    name: "example.com".into(),
                },
            )
            .await
            .unwrap();
        let key = client
            .create_tsig_key(
                account,
                &NewTsigKey {
                    name: "quota".into(),
                    zones: vec!["example.com".into()],
                    ..NewTsigKey::default()
                },
            )
            .await
            .unwrap();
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

    async fn add(
        &self,
        name: &str,
        record_type: ApiType,
        data: &str,
    ) -> Result<String, (u16, String)> {
        match self
            .client()
            .create_record(
                self.account(),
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
        {
            Ok(r) => Ok(r.id),
            r => Err(api_error(r)),
        }
    }

    /// example.com's records as `name type data`, sorted.
    async fn records(&self) -> Vec<String> {
        let mut rows: Vec<String> = self
            .client()
            .list_records(self.account(), "example.com")
            .await
            .unwrap()
            .into_iter()
            .map(|r| format!("{} {} {}", r.name, r.record_type, r.data))
            .collect();
        rows.sort();
        rows
    }

    fn signer(&self) -> TSigner {
        TSigner::new(
            STANDARD.decode(&self.key.secret).unwrap(),
            TsigAlgorithm::from_name(name(&self.key.key.algorithm)),
            name(&format!("{}.", self.key.key.key_name)),
            300,
        )
        .unwrap()
    }

    /// Sends the update `m` signed, over TCP unless `udp`; the answer's
    /// response code, its bytes and the request's bytes. The answer's TSIG
    /// must verify.
    async fn send(&self, mut m: Message, udp: bool) -> (String, Vec<u8>, Vec<u8>) {
        let mut verifier = m.finalize(&self.signer(), now()).unwrap().unwrap();
        let request = m.to_vec().unwrap();
        let bytes = exchange(&self.cp, &request, udp).await;
        verifier.verify(&bytes).expect("the answer's TSIG verifies");
        let answer = Message::from_vec(&bytes).unwrap();
        (
            dns::rcode_name(answer.metadata.response_code),
            bytes,
            request,
        )
    }
}

async fn exchange(cp: &ControlPlane, request: &[u8], udp: bool) -> Vec<u8> {
    let addr = cp.dns_update_addr();
    if udp {
        dns::exchange_udp(addr, request).await
    } else {
        dns::exchange_tcp(addr, request).await
    }
    .expect("an answer from the update listener")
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

/// `<owner>.example.com 60 A <addr>`.
fn a(owner: &str, last: u8) -> Record {
    Record::from_rdata(
        name(&format!("{owner}.example.com.")),
        60,
        RData::A(A::new(192, 0, 2, last)),
    )
}

/// `<owner>.example.com 60 TXT` of `len` bytes, in 255-byte strings.
fn txt(owner: &str, len: usize) -> Record {
    let data = "x".repeat(len);
    let strings: Vec<String> = data
        .as_bytes()
        .chunks(255)
        .map(|c| String::from_utf8(c.to_vec()).unwrap())
        .collect();
    Record::from_rdata(
        name(&format!("{owner}.example.com.")),
        60,
        RData::TXT(TXT::new(strings)),
    )
}

/// RFC 2136 2.5.4, delete an RR: class NONE, TTL 0.
fn delete(mut record: Record) -> Record {
    record.dns_class = DNSClass::NONE;
    record.ttl = 0;
    record
}

/// An UPDATE of example.com with these updates and no prerequisites.
fn update(updates: Vec<Record>) -> Message {
    let mut m = Message::query();
    m.metadata.op_code = OpCode::Update;
    m.metadata.recursion_desired = false;
    let mut q = Query::new();
    q.set_name(name("example.com."))
        .set_query_class(DNSClass::IN)
        .set_query_type(RecordType::SOA);
    m.add_zone(q);
    for u in updates {
        m.add_update(u);
    }
    m
}

#[tokio::test(flavor = "multi_thread")]
async fn zones_per_account() {
    let f = Fixture::new(&["--max-zones-per-account=2"]).await;
    let fixture = &f;
    let create = move |zone: &str| {
        let zone = NewZone { name: zone.into() };
        async move { fixture.client().create_zone(fixture.account(), &zone).await }
    };
    create("two.example").await.unwrap();
    let over = api_error(create("three.example").await);
    assert_eq!(
        over,
        (409, "Account is at its limit of 2 zones".to_string())
    );
    f.client()
        .delete_zone(f.account(), "two.example")
        .await
        .unwrap();
    create("three.example").await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn records_per_zone_over_http() {
    let f = Fixture::new(&["--max-records-per-zone=3"]).await;
    for i in 1..=3 {
        f.add(&format!("h{i}"), ApiType::A, "192.0.2.1")
            .await
            .unwrap();
    }
    let over = f.add("h4", ApiType::A, "192.0.2.1").await;
    assert_eq!(
        over,
        Err((
            409,
            "Zone example.com is at its limit of 3 records".to_string()
        ))
    );
    // A change keeps the count: still allowed at the limit.
    let id = f
        .client()
        .list_records(f.account(), "example.com")
        .await
        .unwrap()[0]
        .id
        .clone();
    f.client()
        .update_record(
            f.account(),
            "example.com",
            &id,
            &RecordPatch {
                data: Some("192.0.2.9".into()),
                ..RecordPatch::default()
            },
        )
        .await
        .unwrap();
    // Another zone has its own count.
    f.client()
        .create_zone(
            f.account(),
            &NewZone {
                name: "other.example".into(),
            },
        )
        .await
        .unwrap();
    f.client()
        .create_record(
            f.account(),
            "other.example",
            &NewRecord {
                name: "www".into(),
                record_type: ApiType::A,
                ttl: 0,
                data: "192.0.2.1".into(),
                weight: 0,
                health_check: None,
            },
        )
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn records_per_zone_over_dns_update() {
    let f = Fixture::new(&["--max-records-per-zone=3"]).await;
    f.add("www", ApiType::A, "192.0.2.1").await.unwrap();
    let before = f.records().await;

    // Three more would make four: refused whole.
    let (rcode, ..) = f
        .send(update(vec![a("u1", 1), a("u2", 2), a("u3", 3)]), false)
        .await;
    assert_eq!(rcode, "REFUSED");
    assert_eq!(f.records().await, before, "nothing applied");

    let (rcode, ..) = f.send(update(vec![a("u1", 1), a("u2", 2)]), false).await;
    assert_eq!(rcode, "NOERROR");
    // At the limit, one out and one in is fine.
    let (rcode, ..) = f
        .send(update(vec![delete(a("u1", 1)), a("u3", 3)]), false)
        .await;
    assert_eq!(rcode, "NOERROR");
    assert_eq!(
        f.records().await,
        ["u2 A 192.0.2.2", "u3 A 192.0.2.3", "www A 192.0.2.1"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn ops_per_update() {
    let f = Fixture::new(&["--max-update-ops=2"]).await;
    let (rcode, ..) = f
        .send(update(vec![a("u1", 1), a("u2", 2), a("u3", 3)]), false)
        .await;
    assert_eq!(rcode, "REFUSED");
    assert!(f.records().await.is_empty(), "nothing applied");
    let (rcode, ..) = f.send(update(vec![a("u1", 1), a("u2", 2)]), false).await;
    assert_eq!(rcode, "NOERROR");
    assert_eq!(f.records().await.len(), 2);

    // Prerequisites count too: two of them and one add are three.
    let mut m = update(vec![a("u3", 3)]);
    for owner in ["u1", "u2"] {
        m.add_pre_requisite(in_use(owner));
    }
    let (rcode, ..) = f.send(m, false).await;
    assert_eq!(rcode, "REFUSED");
    assert_eq!(f.records().await.len(), 2, "nothing applied");
    let mut m = update(vec![a("u3", 3)]);
    m.add_pre_requisite(in_use("u1"));
    let (rcode, ..) = f.send(m, false).await;
    assert_eq!(rcode, "NOERROR");
}

/// RFC 2136 2.4.4, name is in use: class ANY, type ANY, TTL 0.
fn in_use(owner: &str) -> Record {
    let mut record = Record::update0(name(&format!("{owner}.example.com.")), 0, RecordType::ANY);
    record.dns_class = DNSClass::ANY;
    record
}

#[tokio::test(flavor = "multi_thread")]
async fn rrset_fits_one_message() {
    let f = Fixture::new(&[]).await;
    // One TXT record of the size of a whole message.
    let huge = "x".repeat(MAX_RRSET_WIRE_BYTES);
    let (status, message) = f.add("big", ApiType::Txt, &huge).await.unwrap_err();
    assert_eq!(status, 409);
    assert!(
        message.starts_with("big TXT records would take ")
            && message.ends_with(&format!(
                " bytes, more than the {MAX_RRSET_WIRE_BYTES} one DNS message can carry"
            )),
        "{message}"
    );

    // Two that fit alone but not together.
    f.add("big", ApiType::Txt, &"a".repeat(40_000))
        .await
        .unwrap();
    let (status, _) = f
        .add("big", ApiType::Txt, &"b".repeat(30_000))
        .await
        .unwrap_err();
    assert_eq!(status, 409);
    // Other names and types are other RRsets.
    let small = f.add("big", ApiType::A, "192.0.2.1").await.unwrap();
    f.add("other", ApiType::Txt, &"b".repeat(30_000))
        .await
        .unwrap();
    // Nor can a change make it too big.
    let patch = RecordPatch {
        record_type: Some(ApiType::Txt),
        data: Some("c".repeat(30_000)),
        ..RecordPatch::default()
    };
    let (status, _) = api_error(
        f.client()
            .update_record(f.account(), "example.com", &small, &patch)
            .await,
    );
    assert_eq!(status, 409);

    // Nor an update.
    let before = f.records().await;
    let (rcode, ..) = f.send(update(vec![txt("big", 30_000)]), false).await;
    assert_eq!(rcode, "REFUSED");
    assert_eq!(f.records().await, before, "nothing applied");
}

/// A client that sends its update again (its UDP answer was lost) gets the
/// first answer again, byte for byte and signed; the update is applied once.
#[tokio::test(flavor = "multi_thread")]
async fn update_sent_again_gets_the_same_answer() {
    let f = Fixture::new(&[]).await;
    let (rcode, first, request) = f.send(update(vec![a("again", 7)]), true).await;
    assert_eq!(rcode, "NOERROR");
    for udp in [true, false] {
        let again = exchange(&f.cp, &request, udp).await;
        assert_eq!(again, first, "udp {udp}");
    }
    assert_eq!(f.records().await, ["again A 192.0.2.7"]);
}
