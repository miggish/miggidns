//! Users from the outside: confirming an email address with the link the
//! gateway mails, changing the password, deleting an account.
//!
//! Without `$MIGGIDNS_SMTP_HOST` the gateway writes each mail to its
//! log instead of sending it; the links are read from there.

use std::time::{Duration, Instant};

use miggidns_api::types::{
    InstanceSettingsPatch, NewRecord, NewSetupKey, NewZone, RecordType, Register,
};
use miggidns_e2e::{ControlPlane, Instance, Node, PASSWORD, Session, TestDb, api_error};

const BAD_LINK: &str = "This link is invalid or has expired. Sign in to get a new one.";

/// The tokens of the confirmation links mailed to `email`, oldest first.
/// A logged mail is a line with `to=<address>` and the body on the lines
/// after it.
fn verify_tokens(cp: &ControlPlane, email: &str) -> Vec<String> {
    let mut to = String::new();
    let mut tokens = Vec::new();
    for line in cp.log().lines() {
        if let Some((_, rest)) = line.split_once(" to=") {
            to = rest.split(' ').next().unwrap_or_default().to_owned();
        }
        if to != email {
            continue;
        }
        if let Some((_, rest)) = line.split_once("/verify?token=") {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || "-_.~%".contains(c)))
                .unwrap_or(rest.len());
            tokens.push(percent_decode(&rest[..end]));
        }
    }
    tokens
}

/// `s` with its `%XX` escapes decoded.
fn percent_decode(s: &str) -> String {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap();
            out.push(u8::from_str_radix(hex, 16).unwrap());
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

/// Waits until `count` links went to `email` and returns their tokens.
async fn wait_tokens(cp: &ControlPlane, email: &str, count: usize) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let tokens = verify_tokens(cp, email);
        if tokens.len() >= count {
            return tokens;
        }
        assert!(
            Instant::now() < deadline,
            "{count} links to {email}, got {tokens:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn email_verification() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    instance
        .admin
        .client
        .update_instance_settings(&InstanceSettingsPatch {
            registration_open: Some(true),
        })
        .await
        .unwrap();
    let anon = cp.client();
    let email = "gus@e2e.test";

    let registered = anon
        .register(&Register {
            email: email.into(),
            password: PASSWORD.into(),
            name: "Gus".into(),
            invite: String::new(),
        })
        .await
        .unwrap();
    assert!(!registered.verified);
    assert_eq!(api_error(anon.login(email, PASSWORD).await).0, 403);
    let first = wait_tokens(&cp, email, 1).await.remove(0);

    assert_eq!(
        api_error(anon.verify_email("not-a-token").await),
        (400, BAD_LINK.into())
    );
    assert_eq!(
        api_error(anon.verify_email("").await),
        (400, BAD_LINK.into())
    );

    // A new link replaces the one before.
    anon.resend_verification(email).await.unwrap();
    let tokens = wait_tokens(&cp, email, 2).await;
    assert_ne!(tokens[1], first);
    assert_eq!(
        api_error(anon.verify_email(&first).await),
        (400, BAD_LINK.into()),
        "the first link after a resend"
    );
    anon.verify_email(&tokens[1]).await.unwrap();
    Session::log_in(&anon, email).await;
    assert_eq!(
        api_error(anon.verify_email(&tokens[1]).await),
        (400, BAD_LINK.into()),
        "a link used before"
    );

    // Resending says the same for every address, and mails only the
    // unconfirmed: here nobody.
    anon.resend_verification(email).await.unwrap();
    anon.resend_verification("nobody@e2e.test").await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(verify_tokens(&cp, email).len(), 2);
    assert!(verify_tokens(&cp, "nobody@e2e.test").is_empty());
    assert!(!cp.log().contains(" to=nobody@e2e.test"));

    // Three resends per address and window.
    anon.resend_verification(email).await.unwrap();
    assert_eq!(
        api_error(anon.resend_verification(email).await),
        (429, "Too many emails sent. Try again later.".into())
    );
    anon.resend_verification("other@e2e.test").await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn password_change() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let bea = instance.add_user(&cp, "bea").await;
    let other_session = Session::log_in(&cp.client(), "bea@e2e.test").await;
    let new = "new-password-456";

    assert_eq!(
        api_error(bea.client.change_password("wrong-password", new).await),
        (400, "The current password is wrong".into())
    );
    assert_eq!(
        api_error(bea.client.change_password(PASSWORD, "short").await),
        (400, "the password needs at least 8 characters".into())
    );
    assert_eq!(
        api_error(bea.client.change_password(PASSWORD, &"x".repeat(73)).await),
        (400, "the password can have at most 72 bytes".into())
    );
    bea.client.change_password(PASSWORD, new).await.unwrap();

    // The caller's session stays, every other one ends.
    bea.client.me().await.unwrap();
    assert_eq!(api_error(other_session.client.me().await).0, 401);
    let anon = cp.client();
    assert_eq!(api_error(anon.login("bea@e2e.test", PASSWORD).await).0, 401);
    anon.login("bea@e2e.test", new).await.unwrap();

    // Five wrong current passwords block the user's changes for a while,
    // even with the right one.
    for _ in 0..5 {
        assert_eq!(
            api_error(bea.client.change_password("wrong-password", PASSWORD).await).0,
            400
        );
    }
    assert_eq!(
        api_error(bea.client.change_password(new, PASSWORD).await),
        (429, "Too many wrong passwords. Try again later.".into())
    );
    // Another user is not blocked.
    instance
        .admin
        .client
        .change_password(PASSWORD, new)
        .await
        .unwrap();
}

/// An account of bea's ("other") with a setup key and a node of its pool
/// that runs; with `zone`, example.com (www A 192.0.2.1) that the node
/// serves.
async fn account_with_node(
    cp: &ControlPlane,
    instance: &Instance,
    zone: bool,
) -> (Session, String, String, Node) {
    let bea = instance.add_user(cp, "bea").await;
    bea.client.create_account("other").await.unwrap();
    let account = bea.client.list_accounts().await.unwrap().remove(0).id;
    if zone {
        bea.client
            .create_zone(
                &account,
                &NewZone {
                    name: "example.com".into(),
                },
            )
            .await
            .unwrap();
        bea.client
            .create_record(
                &account,
                "example.com",
                &NewRecord {
                    name: "www".into(),
                    record_type: RecordType::A,
                    ttl: 60,
                    data: "192.0.2.1".into(),
                    weight: 0,
                    health_check: None,
                },
            )
            .await
            .unwrap();
    }
    let token = bea
        .client
        .create_setup_key(
            &account,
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
    if zone {
        node.eventually("www.example.com.", "192.0.2.1", Duration::from_secs(10))
            .await;
    } else {
        node.wait_log("Applied snapshot", 1, Duration::from_secs(10))
            .await;
    }
    (bea, account, token, node)
}

/// What is left after the account's owner deleted it: nothing of it, and
/// its node is cut off.
async fn assert_deleted(bea: &Session, account: &str, token: &str, node: &Node) {
    assert!(bea.client.list_accounts().await.unwrap().is_empty());
    assert_eq!(
        api_error(bea.client.get_account(account).await),
        (404, "Account not found".into())
    );
    // Its setup keys register no node, its node is no longer known: its
    // stream ends.
    let late = Node::new();
    assert!(
        !late.register_output(token, "rs2").status.success(),
        "a setup key of a deleted account registered a node"
    );
    node.wait_log("Sync stream ended", 1, Duration::from_secs(15))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_account() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (bea, account, token, node) = account_with_node(&cp, &instance, false).await;

    // Only its owner deletes it.
    let cal = instance.add_user(&cp, "cal").await;
    assert_eq!(api_error(cal.client.delete_account(&account).await).0, 403);
    bea.client.delete_account(&account).await.unwrap();
    assert_deleted(&bea, &account, &token, &node).await;

    // The admin's account is untouched.
    let admin = &instance.admin.client;
    assert_eq!(
        admin.get_account(&instance.account.id).await.unwrap().id,
        instance.account.id
    );
}

/// The API promises that deleting an account deletes "all its
/// domains, records, nodes, setup keys and TSIG keys"; its zones also leave
/// the instance's pools.
#[tokio::test(flavor = "multi_thread")]
async fn delete_account_with_zones() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (bea, account, token, node) = account_with_node(&cp, &instance, true).await;
    bea.client
        .create_tsig_key(
            &account,
            &miggidns_api::types::NewTsigKey {
                name: "k".into(),
                zones: vec!["example.com".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    // Also published to a pool of the instance, whose node serves it.
    let admin = &instance.instance_admin;
    let pool = admin.create_instance_pool("edge").await.unwrap().id;
    let shared_key = admin
        .create_instance_pool_setup_key(
            &pool,
            &NewSetupKey {
                name: "e2e".into(),
                ..NewSetupKey::default()
            },
        )
        .await
        .unwrap();
    let mut shared = Node::new();
    shared.register(&shared_key.join_token, "edge1");
    shared.start();
    bea.client
        .publish_zone(&account, "example.com", &pool)
        .await
        .unwrap();
    shared
        .eventually("www.example.com.", "192.0.2.1", Duration::from_secs(10))
        .await;

    bea.client.delete_account(&account).await.unwrap();
    assert_deleted(&bea, &account, &token, &node).await;
    // The shared pool's node drops its zones.
    shared
        .eventually("www.example.com.", "REFUSED", Duration::from_secs(5))
        .await;
    assert_eq!(admin.list_instance_pools().await.unwrap()[0].zones, 0);

    // The same names can be used again.
    bea.client.create_account("other").await.unwrap();
    let again = bea.client.list_accounts().await.unwrap().remove(0).id;
    bea.client
        .create_zone(
            &again,
            &NewZone {
                name: "example.com".into(),
            },
        )
        .await
        .unwrap();
    assert!(bea.client.list_tsig_keys(&again).await.unwrap().is_empty());
}
