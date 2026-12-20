//! A node registered with a join token from the API syncs its zones from the
//! control plane over mTLS: snapshot, live changes, heartbeats, resume after
//! a restart, after a control plane outage and across connection rotations,
//! certificate renewal.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use miggidns_api::types::{NewRecord, NewSetupKey, NewZone, RecordType};
use miggidns_e2e::{ControlPlane, Instance, Node, Options, TestDb};

/// A control plane with an instance, the zone example.com (www A
/// 192.0.2.1) in the admin's account, and a join token for that account's
/// pool.
async fn fixture() -> (TestDb, ControlPlane, Instance, String) {
    fixture_with(Options::default()).await
}

/// [`fixture`] with a control plane started with `options`.
async fn fixture_with(options: Options) -> (TestDb, ControlPlane, Instance, String) {
    let db = TestDb::new().await;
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
    add_a(&instance, "www", "192.0.2.1").await;
    let key = client
        .create_setup_key(
            account,
            &NewSetupKey {
                name: "e2e".into(),
                ..NewSetupKey::default()
            },
        )
        .await
        .unwrap();
    assert!(key.join_token.starts_with("mgd1_"), "join token");
    (db, cp, instance, key.join_token)
}

/// Adds `<name>.example.com A <addr>` and returns the record's id.
async fn add_a(instance: &Instance, name: &str, addr: &str) -> String {
    instance
        .admin
        .client
        .create_record(
            &instance.account.id,
            "example.com",
            &NewRecord {
                name: name.into(),
                record_type: RecordType::A,
                ttl: 60,
                data: addr.into(),
                weight: 0,
                health_check: None,
            },
        )
        .await
        .unwrap()
        .id
}

/// `token` with another CA fingerprint.
fn with_wrong_ca(token: &str) -> String {
    let json = URL_SAFE_NO_PAD
        .decode(token.strip_prefix("mgd1_").unwrap())
        .unwrap();
    let mut fields: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert!(fields["ca"].is_string(), "join token fields: {fields}");
    fields["ca"] = "ab".repeat(32).into();
    format!(
        "mgd1_{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&fields).unwrap())
    )
}

/// The change log position the node stored (its SQLite `sync_state`).
fn stored_seq(node: &Node) -> u64 {
    let db = rusqlite::Connection::open_with_flags(
        node.db_path(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let seq: i64 = db
        .query_row("SELECT seq FROM sync_state WHERE id = 1", [], |r| r.get(0))
        .unwrap();
    seq as u64
}

/// Each status line has the same three fields regardless of the zone count.
fn sync_status(node: &Node) -> Vec<(bool, u64, usize)> {
    let log = node.log();
    log.lines()
        .filter_map(|line| line.split_once("Sync status "))
        .map(|(_, fields)| {
            let mut words = fields.split_whitespace();
            let mut value = |key: &str| words.next().unwrap().strip_prefix(key).unwrap();
            let connected = value("sync_connected=").parse().unwrap();
            let last = value("last_sync_unix=").parse().unwrap();
            let zones = value("served_zones=").parse().unwrap();
            assert!(words.next().is_none(), "{fields}");
            (connected, last, zones)
        })
        .collect()
}

/// Waits until the node reports the account's head of the change log.
async fn wait_synced(instance: &Instance, node_id: &str) -> u64 {
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let head = miggidns_e2e::log_head(client, account).await;
        let nodes = client.list_nodes(account).await.unwrap();
        let node = nodes.iter().find(|n| n.id == node_id).expect("node listed");
        if head > 0 && node.synced_seq == head {
            return head;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "node reports seq {}, head is {head}",
            node.synced_seq
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sync() {
    let (_db, _cp, instance, token) = fixture().await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    let mut node = Node::new();

    // A token with the wrong CA fingerprint does not register: the pinned
    // verifier refuses the server before the setup key is sent.
    let out = node.register_output(&with_wrong_ca(&token), "rs1");
    assert!(
        !out.status.success(),
        "register with a wrong CA fingerprint succeeded"
    );
    assert!(
        !node.state_path().exists(),
        "a failed register wrote the state file"
    );

    node.register(&token, "rs1");
    let id = node.id();
    let nodes = client.list_nodes(account).await.unwrap();
    assert_eq!(nodes.len(), 1, "{nodes:?}");
    assert_eq!(
        (nodes[0].id.as_str(), nodes[0].name.as_str()),
        (id.as_str(), "rs1")
    );
    for file in ["identity.pem", "ca.pem", "state.json"] {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(node.dir().join(file))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{file}");
    }
    let keys = client.list_setup_keys(account).await.unwrap();
    assert_eq!(keys[0].usage, 1, "{keys:?}");
    // Registering again needs --force.
    let again = node.register_output(&token, "rs1");
    assert!(
        !again.status.success()
            && String::from_utf8_lossy(&again.stderr).contains("already registered"),
        "second register: {again:?}"
    );

    // Snapshot: the database is made and filled.
    node.start();
    node.eventually("www.example.com.", "192.0.2.1", Duration::from_secs(10))
        .await;
    assert!(
        node.log().contains("Applied snapshot"),
        "no snapshot in the log"
    );

    // Live changes.
    let new = add_a(&instance, "new", "192.0.2.2").await;
    node.eventually("new.example.com.", "192.0.2.2", Duration::from_secs(3))
        .await;
    client
        .delete_record(account, "example.com", &new)
        .await
        .unwrap();
    node.eventually("new.example.com.", "NXDOMAIN", Duration::from_secs(3))
        .await;

    // Heartbeats report the position.
    let head = wait_synced(&instance, &id).await;

    // A clean stop keeps the position; changes made meanwhile arrive by
    // resume, not by a second snapshot.
    node.stop().await;
    assert_eq!(stored_seq(&node), head);
    add_a(&instance, "offline", "192.0.2.2").await;
    node.start();
    node.eventually("offline.example.com.", "192.0.2.2", Duration::from_secs(10))
        .await;
    assert_eq!(
        node.log().matches("Applied snapshot").count(),
        1,
        "the second start resumes"
    );
    assert!(
        node.log().contains("Resumed"),
        "second start did not resume"
    );

    let statuses = sync_status(&node);
    assert_eq!(statuses.first(), Some(&(false, 0, 0)));
    assert!(statuses.contains(&(false, 0, 1)), "{statuses:?}");
    assert!(
        matches!(statuses.last(), Some((true, 1.., 1))),
        "{statuses:?}"
    );
    assert!(node.log().contains("sqlite_apply_us="));

    // Deleting the zone takes it off the node.
    client.delete_zone(account, "example.com").await.unwrap();
    node.eventually("www.example.com.", "REFUSED", Duration::from_secs(5))
        .await;

    node.wait_log("served_zones=0", 2, Duration::from_secs(5))
        .await;
    assert!(matches!(sync_status(&node).last(), Some((true, 1.., 0))));

    // A deleted node's open stream ends at once, and its certificate no
    // longer works.
    client.delete_node(account, &id).await.unwrap();
    assert!(client.list_nodes(account).await.unwrap().is_empty());
    node.wait_log("node deleted", 1, Duration::from_secs(5))
        .await;
    node.wait_log("unknown node", 1, Duration::from_secs(15))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn survives_control_plane_outage() {
    let (_db, mut cp, instance, token) = fixture().await;
    let mut node = Node::new();
    node.register(&token, "rs1");
    // A change before the node starts gives it a position in the log, so
    // that after the outage it resumes instead of taking a snapshot.
    add_a(&instance, "before", "192.0.2.2").await;
    node.start();
    node.eventually("before.example.com.", "192.0.2.2", Duration::from_secs(10))
        .await;

    // Without the control plane the node answers from what it has.
    cp.stop().await;
    node.wait_log("Sync stream ended", 1, Duration::from_secs(10))
        .await;
    let statuses = sync_status(&node);
    let (_, last, _) = statuses[statuses.len() - 2];
    assert!(last > 0);
    assert_eq!(statuses.last(), Some(&(false, last, 1)));
    assert_eq!(node.answer("www.example.com.").await, "192.0.2.1");

    // Back on the same address: the node reconnects, resumes and catches up.
    cp.start_again().await;
    add_a(&instance, "during", "192.0.2.2").await;
    node.eventually("during.example.com.", "192.0.2.2", Duration::from_secs(15))
        .await;
    let log = node.log();
    assert!(log.contains("Sync stream ended"), "no reconnect in the log");
    assert_eq!(
        log.matches("Applied snapshot").count(),
        1,
        "resumed, no second snapshot"
    );
    assert!(log.matches("Resumed").count() >= 1, "no resume in the log");
    assert!(matches!(sync_status(&node).last(), Some((true, t, 1)) if *t >= last));
}

/// The control plane retires every connection after its maximum age (a
/// GOAWAY, then as long again to finish). The node moves to a new
/// connection without losing a heartbeat, and keeps getting changes
/// throughout, resuming instead of taking a new snapshot.
#[tokio::test(flavor = "multi_thread")]
async fn connection_rotation() {
    let (_db, _cp, instance, token) = fixture_with(Options {
        grpc_max_connection_age: Some(Duration::from_secs(2)),
        ..Options::default()
    })
    .await;
    let mut node = Node::new();
    node.heartbeat = Some(1);
    node.register(&token, "rs1");
    node.start();
    node.eventually("www.example.com.", "192.0.2.1", Duration::from_secs(10))
        .await;

    // Several rotations, with a change every few seconds.
    for name in ["ra", "rb", "rc", "rd", "re"] {
        add_a(&instance, name, "192.0.2.2").await;
        node.eventually(
            &format!("{name}.example.com."),
            "192.0.2.2",
            Duration::from_secs(6),
        )
        .await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    }

    let log = node.log();
    assert!(
        log.matches("Sync stream ended").count() >= 2,
        "no rotation in the log: did the control plane take the age?"
    );
    assert_eq!(
        log.matches("Heartbeat failed").count(),
        0,
        "failed heartbeats across connection rotations"
    );
    assert_eq!(
        log.matches("Applied snapshot").count(),
        1,
        "rotations resume, no second snapshot"
    );
}

/// The PEM blocks of `pem` as (label, DER).
fn pem_blocks(pem: &str) -> Vec<(String, Vec<u8>)> {
    use base64::engine::general_purpose::STANDARD;
    let mut blocks = Vec::new();
    let mut lines = pem.lines();
    while let Some(line) = lines.next() {
        let Some(label) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        else {
            continue;
        };
        let body: String = lines
            .by_ref()
            .take_while(|l| !l.starts_with("-----END "))
            .collect();
        blocks.push((label.to_string(), STANDARD.decode(body).unwrap()));
    }
    blocks
}

/// The serial of a DER certificate as the control plane stores it: lower
/// case hex without leading zeros.
fn serial_hex(der: &[u8]) -> String {
    let (_, cert) = x509_parser::parse_x509_certificate(der).unwrap();
    cert.tbs_certificate.serial.to_str_radix(16)
}

/// A node whose certificate has 30 of its 120 seconds left renews it on
/// start: the control plane signs a new key, keeps the old serial as the
/// previous one, and the saved identity works for the next start. The
/// short-lived certificate is made here with the control plane's CA key, as
/// the control plane would sign it.
#[tokio::test(flavor = "multi_thread")]
async fn renews_certificate() {
    let (db, cp, instance, token) = fixture().await;
    let mut node = Node::new();
    node.register(&token, "rs1");
    let id = node.id();

    // Replace the issued certificate with one for the same key.
    let id_path = node.dir().join("identity.pem");
    let identity = std::fs::read_to_string(&id_path).unwrap();
    let key_der = pem_blocks(&identity)
        .into_iter()
        .find(|(label, _)| label == "PRIVATE KEY")
        .expect("the node key in identity.pem")
        .1;
    let node_key = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &key_der.as_slice().into(),
        &rcgen::PKCS_ECDSA_P256_SHA256,
    )
    .unwrap();
    let pki = cp.pki_dir();
    let ca_key =
        rcgen::KeyPair::from_pem(&std::fs::read_to_string(pki.join("ca-key.pem")).unwrap())
            .unwrap();
    let ca = rcgen::Issuer::from_ca_cert_pem(
        &std::fs::read_to_string(pki.join("ca.pem")).unwrap(),
        ca_key,
    )
    .unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    // Positive, eight bytes, no leading zero byte.
    let serial = (now.as_nanos() as u64 & (u64::MAX >> 2)) | 1 << 62;
    let mut params = rcgen::CertificateParams::default();
    params.serial_number = Some(serial.to_be_bytes().to_vec().into());
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, id.as_str());
    params.subject_alt_names = vec![rcgen::SanType::URI(
        format!("spiffe://miggidns/node/{id}").try_into().unwrap(),
    )];
    let at = time::OffsetDateTime::now_utc();
    params.not_before = at - time::Duration::seconds(90);
    params.not_after = at + time::Duration::seconds(30);
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let short = params.signed_by(&node_key, &ca).unwrap();
    let short_serial = serial_hex(short.der());
    assert_eq!(short_serial, format!("{serial:x}"));
    std::fs::write(
        &id_path,
        format!("{}{}", short.pem(), node_key.serialize_pem()),
    )
    .unwrap();
    let pg = db.client().await;
    let updated = pg
        .execute(
            "UPDATE nodes SET cert_serial = $1 WHERE id = $2",
            &[&short_serial, &id],
        )
        .await
        .unwrap();
    assert_eq!(updated, 1, "the node's row");

    node.start();
    node.eventually("www.example.com.", "192.0.2.1", Duration::from_secs(10))
        .await;
    node.wait_log("Renewed certificate", 1, Duration::from_secs(10))
        .await;

    let row = pg
        .query_one(
            "SELECT cert_serial, prev_cert_serial FROM nodes WHERE id = $1",
            &[&id],
        )
        .await
        .unwrap();
    let (current, previous): (String, String) = (row.get(0), row.get(1));
    assert_eq!(previous, short_serial, "previous serial after renewal");
    assert_ne!(current, short_serial, "current serial after renewal");

    let saved = std::fs::read_to_string(&id_path).unwrap();
    let blocks = pem_blocks(&saved);
    let cert = &blocks
        .iter()
        .find(|(label, _)| label == "CERTIFICATE")
        .unwrap()
        .1;
    assert_eq!(serial_hex(cert), current, "saved certificate's serial");
    let (_, parsed) = x509_parser::parse_x509_certificate(cert).unwrap();
    let left =
        parsed.validity().not_after.timestamp() - time::OffsetDateTime::now_utc().unix_timestamp();
    assert!(
        left > 80 * 24 * 3600,
        "renewed certificate valid for {left} s"
    );
    assert!(
        !blocks.iter().any(|(_, der)| *der == key_der),
        "renewal kept the old key"
    );

    // The saved identity works for the next start, over a new connection.
    node.stop().await;
    add_a(&instance, "after", "192.0.2.2").await;
    node.start();
    node.eventually("after.example.com.", "192.0.2.2", Duration::from_secs(10))
        .await;

    // A certificate the CA signed for the node, but with a serial it never
    // had (neither the current nor the previous one), is refused.
    node.stop().await;
    let mut stray = params.clone();
    stray.serial_number = Some((serial ^ 2).to_be_bytes().to_vec().into());
    stray.not_after = at + time::Duration::days(1);
    let stray = stray.signed_by(&node_key, &ca).unwrap();
    std::fs::write(
        &id_path,
        format!("{}{}", stray.pem(), node_key.serialize_pem()),
    )
    .unwrap();
    node.start();
    node.wait_log("certificate revoked", 1, Duration::from_secs(15))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_status_has_fixed_fields_across_zones() {
    let (_db, _cp, instance, token) = fixture().await;
    let mut node = Node::new();
    node.register(&token, "rs1");
    node.start();
    node.wait_log("served_zones=1", 1, Duration::from_secs(10))
        .await;
    for i in 0..8 {
        instance
            .admin
            .client
            .create_zone(
                &instance.account.id,
                &NewZone {
                    name: format!("zone{i}.test"),
                },
            )
            .await
            .unwrap();
    }
    node.wait_log("served_zones=9", 1, Duration::from_secs(10))
        .await;
    let statuses = sync_status(&node);
    assert!(
        matches!(statuses.last(), Some((true, 1.., 9))),
        "{statuses:?}"
    );
}
