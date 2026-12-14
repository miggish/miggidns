//! Deleting an account through the instance's API takes everything in it:
//! its zones with their records, DNSSEC and TSIG keys, its tokens, setup
//! keys, pools and nodes; the instance's pools that served its zones drop
//! them. Owners delete theirs through the gateway (users.rs).

use std::time::Duration;

use miggidns_api::types::{NewRecord, NewSetupKey, NewTsigKey, NewZone, RecordType};
use miggidns_e2e::{ControlPlane, Instance, Node, TestDb, api_error};

#[tokio::test(flavor = "multi_thread")]
async fn delete_account_with_zones() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let (bea, other) = instance.other_account(&cp, "bea", "other").await;
    let account = other.id;

    // A zone with a record, DNSSEC keys and a TSIG key, served by a node of
    // the account's own pool.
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
    bea.client
        .enable_dnssec(&account, "example.com", 0)
        .await
        .unwrap();
    bea.client
        .create_tsig_key(
            &account,
            &NewTsigKey {
                name: "k".into(),
                zones: vec!["example.com".into()],
                ..NewTsigKey::default()
            },
        )
        .await
        .unwrap();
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
    node.eventually("www.example.com.", "192.0.2.1", Duration::from_secs(10))
        .await;

    // Also published to a pool of the instance, whose node serves it.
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

    // Only the instance deletes accounts.
    assert_eq!(
        api_error(bea.client.delete_account(&account).await),
        (403, "Forbidden".into())
    );
    assert_eq!(
        api_error(admin.delete_account("nope").await),
        (404, "Account not found".into())
    );
    admin.delete_account(&account).await.unwrap();

    // Nothing of it is left: its token is gone too.
    assert_eq!(
        api_error(admin.get_account(&account).await),
        (404, "Account not found".into())
    );
    assert!(
        admin
            .list_accounts()
            .await
            .unwrap()
            .iter()
            .all(|a| a.id != account)
    );
    assert_eq!(api_error(bea.client.list_zones(&account).await).0, 401);
    // Its setup keys register no node, and its node's stream ends.
    let late = Node::new();
    assert!(
        !late.register_output(&token, "rs2").status.success(),
        "a setup key of a deleted account registered a node"
    );
    node.wait_log("Sync stream ended", 1, Duration::from_secs(15))
        .await;
    // The shared pool's node drops the zone.
    shared
        .eventually("www.example.com.", "REFUSED", Duration::from_secs(5))
        .await;
    let pools = admin.list_instance_pools().await.unwrap();
    assert_eq!(pools.iter().find(|p| p.id == pool).unwrap().zones, 0);

    // The same names can be used again, with nothing of before.
    let again = admin.create_account_for("other").await.unwrap().id;
    let zone = admin
        .create_zone(
            &again,
            &NewZone {
                name: "example.com".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(zone.dnssec_algorithm, 0);
    assert!(
        admin
            .list_records(&again, "example.com")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(admin.list_tsig_keys(&again).await.unwrap().is_empty());

    // The instance's own account is untouched.
    assert_eq!(
        admin.get_account(&instance.account.id).await.unwrap().id,
        instance.account.id
    );
}
