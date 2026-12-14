//! Pools from the outside: the instance's shared pools with their nodes and
//! setup keys, publishing a zone to a pool (its nodes serve it), and
//! handing an account's pool over to the instance.

use std::time::Duration;

use miggidns_api::{
    Client,
    types::{NewRecord, NewSetupKey, NewZone, NodePatch, PromotePool, RecordType},
};
use miggidns_e2e::{ControlPlane, CpKind, Instance, Node, Session, TestDb, api_error, cp_kind};

/// Someone else's account `other` (a new user's behind the gateway, one the
/// instance admin makes directly), with the zone example.com (www A 192.0.2.1).
async fn account_with_zone(
    cp: &ControlPlane,
    instance: &Instance,
    name: &str,
) -> (Session, String) {
    let (user, other) = instance.other_account(cp, name, "other").await;
    let account = other.id;
    user.client
        .create_zone(
            &account,
            &NewZone {
                name: "example.com".into(),
            },
        )
        .await
        .unwrap();
    add_a(&user.client, &account, "www", "192.0.2.1").await;
    (user, account)
}

async fn add_a(client: &Client, account: &str, name: &str, addr: &str) {
    client
        .create_record(
            account,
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
        .unwrap();
}

fn new_key() -> NewSetupKey {
    NewSetupKey {
        name: "e2e".into(),
        ..NewSetupKey::default()
    }
}

/// A node registered with `token` as `name`, started.
fn start_node(token: &str, name: &str) -> Node {
    let mut node = Node::new();
    node.heartbeat = Some(1);
    node.register(token, name);
    node.start();
    node
}

#[tokio::test(flavor = "multi_thread")]
async fn instance_pools() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let (bea, account) = account_with_zone(&cp, &instance, "bea").await;

    // Made, named and renamed by instance admins only.
    assert!(admin.list_instance_pools().await.unwrap().is_empty());
    assert_eq!(
        api_error(admin.create_instance_pool(" ").await),
        (400, "the pool needs a name".into())
    );
    let created = admin.create_instance_pool("edge").await.unwrap();
    assert_eq!(created.name, "edge");
    admin
        .rename_instance_pool(&created.id, " edge-eu ")
        .await
        .unwrap();
    assert_eq!(
        api_error(admin.rename_instance_pool(&created.id, "").await),
        (400, "the pool needs a name".into())
    );
    assert_eq!(
        api_error(admin.rename_instance_pool("nope", "x").await),
        (404, "Instance pool not found".into())
    );
    let pools = admin.list_instance_pools().await.unwrap();
    assert_eq!(pools.len(), 1, "{pools:?}");
    let edge = &pools[0];
    assert_eq!(
        (
            edge.id.as_str(),
            edge.name.as_str(),
            edge.zones,
            edge.health.nodes
        ),
        (created.id.as_str(), "edge-eu", 0, 0)
    );
    let refused = instance_refused();
    assert_eq!(api_error(bea.client.list_instance_pools().await).0, refused);
    assert_eq!(
        api_error(bea.client.create_instance_pool("x").await).0,
        refused
    );
    let pool = edge.id.clone();

    // A node joins it with one of its setup keys.
    assert_eq!(
        api_error(
            admin
                .create_instance_pool_setup_key("nope", &new_key())
                .await
        ),
        (404, "Instance pool not found".into())
    );
    let key = admin
        .create_instance_pool_setup_key(&pool, &new_key())
        .await
        .unwrap();
    let node = start_node(&key.join_token, "edge1");
    let keys = admin.list_instance_pool_setup_keys(&pool).await.unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].key, key.setup_key[..8], "only the key's start");
    let nodes = admin.list_instance_pool_nodes(&pool).await.unwrap();
    assert_eq!(nodes.len(), 1);
    let node_id = node.id();
    assert_eq!(
        (nodes[0].id.as_str(), nodes[0].name.as_str()),
        (node_id.as_str(), "edge1")
    );
    // Not an account's node.
    assert!(bea.client.list_nodes(&account).await.unwrap().is_empty());

    // Accounts see their own pools, then the instance's.
    let theirs = bea.client.list_pools(&account).await.unwrap();
    assert_eq!(theirs.len(), 2, "{theirs:?}");
    assert!(!theirs[0].shared && theirs[1].shared, "{theirs:?}");
    assert_eq!(theirs[1].id, pool);
    let own = theirs[0].id.clone();

    // A new zone is active in the account's own pool.
    let zone_pools = bea
        .client
        .list_zone_pools(&account, "example.com")
        .await
        .unwrap();
    assert_eq!(zone_pools.len(), 1, "{zone_pools:?}");
    assert_eq!(
        (
            zone_pools[0].pool_id.as_str(),
            zone_pools[0].shared,
            zone_pools[0].state.as_str()
        ),
        (own.as_str(), false, "active")
    );

    // Published to the shared pool, its nodes serve it, changes included.
    node.wait_log("Applied snapshot", 1, Duration::from_secs(10))
        .await;
    assert_eq!(
        node.answer("www.example.com.").await,
        "REFUSED",
        "not published yet"
    );
    let published = bea
        .client
        .publish_zone(&account, "example.com", &pool)
        .await
        .unwrap();
    assert_eq!(published.len(), 2, "{published:?}");
    let shared = published.iter().find(|p| p.pool_id == pool).unwrap();
    assert_eq!(
        (
            shared.pool_name.as_str(),
            shared.shared,
            shared.state.as_str()
        ),
        ("edge-eu", true, "active")
    );
    node.eventually("www.example.com.", "192.0.2.1", Duration::from_secs(10))
        .await;
    add_a(&bea.client, &account, "new", "192.0.2.2").await;
    node.eventually("new.example.com.", "192.0.2.2", Duration::from_secs(5))
        .await;
    let pools = admin.list_instance_pools().await.unwrap();
    assert_eq!(pools[0].zones, 1);

    // Refused publications.
    assert_eq!(
        api_error(
            bea.client
                .publish_zone(&account, "example.com", &pool)
                .await
        ),
        (
            409,
            "Zone example.com is already published to this pool".into()
        )
    );
    assert_eq!(
        api_error(bea.client.publish_zone(&account, "example.com", "").await),
        (400, "poolId is required".into())
    );
    assert_eq!(
        api_error(
            bea.client
                .publish_zone(&account, "example.com", "nope")
                .await
        ),
        (404, "Pool not found".into())
    );
    let admins_own = admin.list_pools(&instance.account.id).await.unwrap()[0]
        .id
        .clone();
    assert_eq!(
        api_error(
            bea.client
                .publish_zone(&account, "example.com", &admins_own)
                .await
        ),
        (404, "Pool not found".into()),
        "another account's pool"
    );
    // With one pool of the instance (and no --default-pool) new zones go to
    // it as well. A shared pool serves a name for one account only: another
    // account's zone of that name cannot even be made.
    let served = (
        409,
        "Zone example.com is already served by another account in a shared pool".to_string(),
    );
    let admin_zone = || NewZone {
        name: "example.com".into(),
    };
    assert_eq!(
        api_error(admin.create_zone(&instance.account.id, &admin_zone()).await),
        served
    );
    let new_zone = |name: &str| NewZone { name: name.into() };
    bea.client
        .create_zone(&account, &new_zone("second.example"))
        .await
        .unwrap();
    let second = bea
        .client
        .list_zone_pools(&account, "second.example")
        .await
        .unwrap();
    assert_eq!(
        second
            .iter()
            .map(|p| p.pool_id.as_str())
            .collect::<Vec<_>>(),
        [own.as_str(), pool.as_str()]
    );

    // Where a node answers from: instance admins set it for the instance's
    // nodes, accounts only for their own.
    let located = admin
        .update_instance_pool_node(
            &pool,
            &node_id,
            &NodePatch {
                location: " Frankfurt ".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(located.location, "Frankfurt");
    assert_eq!(
        api_error(
            admin
                .update_instance_pool_node(
                    &pool,
                    &node_id,
                    &NodePatch {
                        location: "x".repeat(101)
                    }
                )
                .await
        ),
        (400, "location is longer than 100 characters".into())
    );
    assert_eq!(
        api_error(
            bea.client
                .update_node(
                    &account,
                    &node_id,
                    &NodePatch {
                        location: "Mars".into()
                    }
                )
                .await
        ),
        (404, "Node not found".into())
    );
    assert_eq!(
        admin.list_instance_pool_nodes(&pool).await.unwrap()[0].location,
        "Frankfurt"
    );

    // Unpublished, its nodes drop it; it stays in the account's own pool.
    bea.client
        .unpublish_zone(&account, "example.com", &pool)
        .await
        .unwrap();
    node.eventually("www.example.com.", "REFUSED", Duration::from_secs(5))
        .await;
    assert_eq!(
        api_error(
            bea.client
                .unpublish_zone(&account, "example.com", &pool)
                .await
        ),
        (404, "Zone is not published to this pool".into())
    );
    let zone_pools = bea
        .client
        .list_zone_pools(&account, "example.com")
        .await
        .unwrap();
    assert_eq!(zone_pools.len(), 1);
    assert_eq!(zone_pools[0].pool_id, own);
    // Now the admin's zone of that name may be made, and goes there; bea's
    // cannot go back.
    admin
        .create_zone(&instance.account.id, &admin_zone())
        .await
        .unwrap();
    let admins = admin
        .list_zone_pools(&instance.account.id, "example.com")
        .await
        .unwrap();
    assert!(admins.iter().any(|p| p.pool_id == pool), "{admins:?}");
    assert_eq!(
        api_error(
            bea.client
                .publish_zone(&account, "example.com", &pool)
                .await
        ),
        served
    );
    // With two pools of the instance, new zones go to the account's own
    // pools only.
    admin.create_instance_pool("second").await.unwrap();
    bea.client
        .create_zone(&account, &new_zone("third.example"))
        .await
        .unwrap();
    let third = bea
        .client
        .list_zone_pools(&account, "third.example")
        .await
        .unwrap();
    assert_eq!(third.len(), 1, "{third:?}");
    assert_eq!(third[0].pool_id, own);

    // Setup keys and nodes go.
    assert_eq!(
        api_error(
            admin
                .delete_instance_pool_setup_key(&pool, "00000000-0000-0000-0000-000000000000")
                .await
        )
        .0,
        404
    );
    admin
        .delete_instance_pool_setup_key(&pool, &keys[0].id)
        .await
        .unwrap();
    assert!(
        admin
            .list_instance_pool_setup_keys(&pool)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        !Node::new()
            .register_output(&key.join_token, "edge2")
            .status
            .success(),
        "a deleted setup key registered a node"
    );
    assert_eq!(
        api_error(admin.delete_instance_pool_node(&pool, "nope").await),
        (404, "Node not found".into())
    );
    admin
        .delete_instance_pool_node(&pool, &node_id)
        .await
        .unwrap();
    assert!(
        admin
            .list_instance_pool_nodes(&pool)
            .await
            .unwrap()
            .is_empty()
    );
    node.wait_log("Sync stream ended", 1, Duration::from_secs(15))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn promote_pool() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let (bea, account) = account_with_zone(&cp, &instance, "bea").await;
    let own = bea.client.list_pools(&account).await.unwrap()[0].id.clone();
    let key = bea
        .client
        .create_setup_key(&account, &new_key())
        .await
        .unwrap();
    let node = start_node(&key.join_token, "rs1");
    node.eventually("www.example.com.", "192.0.2.1", Duration::from_secs(10))
        .await;
    let node_id = node.id();

    // Until then the account sets where its node answers from.
    let located = bea
        .client
        .update_node(
            &account,
            &node_id,
            &NodePatch {
                location: " Amsterdam ".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        (located.id.as_str(), located.location.as_str()),
        (node_id.as_str(), "Amsterdam")
    );
    assert_eq!(
        bea.client.list_nodes(&account).await.unwrap()[0].location,
        "Amsterdam"
    );
    assert_eq!(
        api_error(
            bea.client
                .update_node(&account, "nope", &NodePatch::default())
                .await
        ),
        (404, "Node not found".into())
    );

    assert_eq!(
        api_error(
            bea.client
                .promote_pool(&PromotePool {
                    pool_id: own.clone(),
                    name: String::new(),
                })
                .await
        )
        .0,
        instance_refused()
    );
    let pools = admin
        .promote_pool(&PromotePool {
            pool_id: own.clone(),
            name: "shared-1".into(),
        })
        .await
        .unwrap();
    assert_eq!(pools.len(), 1, "{pools:?}");
    assert_eq!(
        (pools[0].id.as_str(), pools[0].name.as_str(), pools[0].zones),
        (own.as_str(), "shared-1", 1)
    );
    assert_eq!(
        api_error(
            admin
                .promote_pool(&PromotePool {
                    pool_id: own.clone(),
                    name: String::new(),
                })
                .await
        ),
        (409, "The pool already belongs to the instance".into())
    );
    assert_eq!(
        api_error(
            admin
                .promote_pool(&PromotePool {
                    pool_id: "nope".into(),
                    name: String::new(),
                })
                .await
        ),
        (404, "Pool not found".into())
    );

    // The node notices nothing: it serves the zone and its changes.
    add_a(&bea.client, &account, "after", "192.0.2.3").await;
    node.eventually("after.example.com.", "192.0.2.3", Duration::from_secs(5))
        .await;
    assert_eq!(
        node.log().matches("Applied snapshot").count(),
        1,
        "no second snapshot"
    );
    // From now on the instance's admins manage it, not the account.
    assert!(bea.client.list_nodes(&account).await.unwrap().is_empty());
    assert_eq!(
        api_error(
            bea.client
                .update_node(&account, &node_id, &NodePatch::default())
                .await
        ),
        (404, "Node not found".into())
    );
    let nodes = admin.list_instance_pool_nodes(&own).await.unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(
        (nodes[0].id.as_str(), nodes[0].location.as_str()),
        (node_id.as_str(), "Amsterdam")
    );

    // The account got a new, empty pool of its own; its setup keys moved
    // there.
    let theirs = bea.client.list_pools(&account).await.unwrap();
    assert_eq!(theirs.len(), 2, "{theirs:?}");
    assert!(!theirs[0].shared && theirs[0].id != own, "{theirs:?}");
    assert!(theirs[1].shared && theirs[1].id == own, "{theirs:?}");
    let late = start_node(&key.join_token, "rs2");
    late.wait_log("Applied snapshot", 1, Duration::from_secs(10))
        .await;
    let nodes = bea.client.list_nodes(&account).await.unwrap();
    assert_eq!(nodes.len(), 1, "{nodes:?}");
    assert_eq!(nodes[0].id, late.id());
    // The zone is still active in the promoted pool only, so the new node
    // does not serve it until it is published there.
    assert_eq!(late.answer("www.example.com.").await, "REFUSED");
    bea.client
        .publish_zone(&account, "example.com", &theirs[0].id)
        .await
        .unwrap();
    late.eventually("www.example.com.", "192.0.2.1", Duration::from_secs(10))
        .await;
}

/// What someone who is no instance admin gets on the instance's pools: 403;
/// behind the gateway 404, they are no route there at all (they are for
/// operators at the control plane).
fn instance_refused() -> u16 {
    match cp_kind() {
        CpKind::Gateway => 404,
        CpKind::Direct => 403,
    }
}

/// A shared pool serves the most specific zone, so another account's parent
/// or child zone of a name in the pool is refused (zones of one account may
/// nest, and other pools are no concern).
#[tokio::test(flavor = "multi_thread")]
async fn shared_pool_refuses_nested_zones_of_other_accounts() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let (bea, bea_account) = {
        let (user, other) = instance.other_account(&cp, "bea", "other").await;
        (user, other.id)
    };
    let new_zone = |name: &str| NewZone { name: name.into() };

    // One shared pool: new zones go to it.
    let edge = admin.create_instance_pool("edge").await.unwrap();
    admin
        .create_zone(&instance.account.id, &new_zone("test.com"))
        .await
        .unwrap();
    admin
        .create_zone(&instance.account.id, &new_zone("a.deep.child.org"))
        .await
        .unwrap();
    let overlap = |zone: &str, other: &str| {
        (
            409,
            format!(
                "Zone {zone} overlaps zone {other}, which another account serves in a shared pool"
            ),
        )
    };
    // Child of someone else's zone.
    assert_eq!(
        api_error(
            bea.client
                .create_zone(&bea_account, &new_zone("sub.test.com"))
                .await
        ),
        overlap("sub.test.com", "test.com")
    );
    assert_eq!(
        api_error(
            bea.client
                .create_zone(&bea_account, &new_zone("x.y.sub.test.com"))
                .await
        ),
        overlap("x.y.sub.test.com", "test.com")
    );
    // Parent of someone else's zone.
    assert_eq!(
        api_error(
            bea.client
                .create_zone(&bea_account, &new_zone("child.org"))
                .await
        ),
        overlap("child.org", "a.deep.child.org")
    );
    // Not a parent: a name that only ends alike.
    bea.client
        .create_zone(&bea_account, &new_zone("atest.com"))
        .await
        .unwrap();
    // The same account may nest its zones.
    admin
        .create_zone(&instance.account.id, &new_zone("sub.test.com"))
        .await
        .unwrap();
    bea.client
        .create_zone(&bea_account, &new_zone("sub.atest.com"))
        .await
        .unwrap();

    // With a second shared pool no new zone goes to one by itself;
    // publishing is checked per pool.
    let other = admin.create_instance_pool("other").await.unwrap();
    bea.client
        .create_zone(&bea_account, &new_zone("one.test.com"))
        .await
        .unwrap();
    assert_eq!(
        api_error(
            bea.client
                .publish_zone(&bea_account, "one.test.com", &edge.id)
                .await
        ),
        overlap("one.test.com", "test.com")
    );
    bea.client
        .publish_zone(&bea_account, "one.test.com", &other.id)
        .await
        .unwrap();
}
