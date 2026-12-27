//! An account's standing: limits on new zones,
//! paused, and restricted serving, where only the served zones stay on the
//! nodes and the others keep their names.

use miggidns_api::types::{AccountStanding, NewSetupKey, NewZone};
use miggidns_e2e::{ControlPlane, Instance, Node, TestDb, api_error};

/// The `zone_pools` states of `account`'s zones: "zone state".
async fn states(db: &TestDb, account: &str) -> Vec<String> {
    db.client()
        .await
        .query(
            "SELECT DISTINCT zp.zone_name || ' ' || zp.state FROM zone_pools zp
             JOIN zones z ON z.id = zp.zone_id WHERE z.account_id = $1
             ORDER BY 1",
            &[&account],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_standing_limits_new_zones_and_serves_only_the_picked_ones() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (client, account) = (&instance.admin.client, &instance.account.id);
    // One shared pool (the default for new zones): names are unique there.
    let edge = instance
        .instance_admin
        .create_instance_pool("edge")
        .await
        .unwrap()
        .id;
    let zone = |name: &str| NewZone { name: name.into() };
    for name in ["a.example", "b.example"] {
        client.create_zone(account, &zone(name)).await.unwrap();
    }
    // Only instance admins set it.
    let limited = AccountStanding {
        zone_limit: Some(2),
        ..AccountStanding::default()
    };
    let (status, _) = api_error(client.put_standing(account, &limited).await);
    assert_eq!(status, 403);
    instance
        .instance_admin
        .put_standing(account, &limited)
        .await
        .unwrap();
    // Beyond the limit: 402; existing zones stay.
    let error = client
        .create_zone(account, &zone("c.example"))
        .await
        .unwrap_err();
    assert_eq!(error.status(), Some(402));
    assert_eq!(error.code(), Some("zone_limit"));
    // Paused: no new zone at all.
    let paused = AccountStanding {
        paused: true,
        ..AccountStanding::default()
    };
    instance
        .instance_admin
        .put_standing(account, &paused)
        .await
        .unwrap();
    let error = client
        .create_zone(account, &zone("c.example"))
        .await
        .unwrap_err();
    assert_eq!(error.status(), Some(402));
    assert_eq!(error.code(), Some("account_paused"));

    // Restricted serving: only a.example served; b.example off the nodes.
    let dropped = AccountStanding {
        paused: true,
        served: Some(vec!["A.Example.".into()]),
        ..AccountStanding::default()
    };
    let answer = instance
        .instance_admin
        .put_standing(account, &dropped)
        .await
        .unwrap();
    assert_eq!(answer.served, Some(vec!["a.example".to_owned()]));
    assert_eq!(
        states(&db, account).await,
        ["a.example active", "b.example suspended"]
    );
    let all = instance.instance_admin.standings().await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].account_id, *account);
    assert_eq!(all[0].standing, answer);
    // Its name stays reserved in the shared pool.
    let (bea, other) = instance.other_account(&cp, "bea", "other").await;
    let (status, message) = api_error(bea.client.create_zone(&other.id, &zone("b.example")).await);
    assert_eq!(status, 409, "{message}");
    // Nor can it go back onto the nodes another way while dropped.
    client
        .unpublish_zone(account, "b.example", &edge)
        .await
        .unwrap();
    let error = client
        .publish_zone(account, "b.example", &edge)
        .await
        .unwrap_err();
    assert_eq!(error.status(), Some(402));
    assert_eq!(error.code(), Some("zone_not_served"));
    let zones = client.list_zones(account).await.unwrap();
    assert_eq!(zones.len(), 2);

    // Back in good standing: everything served again.
    instance
        .instance_admin
        .put_standing(account, &AccountStanding::default())
        .await
        .unwrap();
    assert_eq!(
        states(&db, account).await,
        ["a.example active", "b.example active"]
    );
    client
        .create_zone(account, &zone("c.example"))
        .await
        .unwrap();
    // The zone taken out while dropped can be published again now.
    client
        .publish_zone(account, "b.example", &edge)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_standing_limits_new_own_nodes() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let (bea, other) = instance.other_account(&cp, "bea", "other").await;
    let token = bea
        .client
        .create_setup_key(
            &other.id,
            &NewSetupKey {
                name: "e2e".into(),
                ..NewSetupKey::default()
            },
        )
        .await
        .unwrap()
        .join_token;
    let admin = &instance.instance_admin;
    let limited = AccountStanding {
        node_limit: Some(1),
        ..AccountStanding::default()
    };
    admin.put_standing(&other.id, &limited).await.unwrap();
    Node::new().register(&token, "rs1");
    // The second own node is beyond the limit.
    let out = Node::new().register_output(&token, "rs2");
    assert!(!out.status.success());
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(said.contains("limit"), "{said}");
    // Paused: none at all, whatever the limit.
    let paused = AccountStanding {
        paused: true,
        ..AccountStanding::default()
    };
    admin.put_standing(&other.id, &paused).await.unwrap();
    assert!(!Node::new().register_output(&token, "rs2").status.success());
    // Without limits: registers.
    admin
        .put_standing(&other.id, &AccountStanding::default())
        .await
        .unwrap();
    Node::new().register(&token, "rs2");
}

/// A deleted account's standing goes with it: one made again under its id
/// starts without.
#[tokio::test(flavor = "multi_thread")]
async fn a_standing_goes_with_its_account() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let paused = AccountStanding {
        paused: true,
        ..AccountStanding::default()
    };
    let new = NewZone {
        name: "a.example".into(),
    };
    admin.put_account("acme", None).await.unwrap();
    admin.put_standing("acme", &paused).await.unwrap();
    let (status, _) = api_error(admin.create_zone("acme", &new).await);
    assert_eq!(status, 402);

    admin.delete_account("acme").await.unwrap();
    let standings = admin.standings().await.unwrap();
    assert!(
        standings.iter().all(|s| s.account_id != "acme"),
        "{standings:?}"
    );
    admin.put_account("acme", None).await.unwrap();
    admin.create_zone("acme", &new).await.unwrap();
}
