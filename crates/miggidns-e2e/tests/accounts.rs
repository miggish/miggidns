//! `PUT /accounts/{id}`: an instance admin (a platform's gateway) makes an
//! account under its own id, with its own pool, as often as it likes.

use miggidns_api::types::{NewApiToken, NewZone, TokenScope};
use miggidns_e2e::{ControlPlane, Instance, TestDb, api_error, require_direct};

#[tokio::test(flavor = "multi_thread")]
async fn put_makes_an_account_once() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let id = "9m0000000000000000g0";

    // Missing: made, 201, with its own pool whose log is started.
    let (status, body) = cp
        .request_as(
            "PUT",
            &format!("/api/accounts/{id}"),
            "{}",
            &cp.admin_token().await,
        )
        .await
        .unwrap();
    assert_eq!(status, 201, "{body}");
    let made = admin.get_account(id).await.unwrap();
    assert_eq!(made.id, id);
    assert_eq!(made.name, "");
    assert_eq!(made.log_seq, Some(1));
    let pools = admin.list_pools(id).await.unwrap();
    assert_eq!(pools.len(), 1, "{pools:?}");
    assert!(!pools[0].shared);
    assert_eq!(pools[0].name, id);

    // There: 200, as it was; a name given becomes its name.
    let (status, body) = cp
        .request_as(
            "PUT",
            &format!("/api/accounts/{id}"),
            "{}",
            &cp.admin_token().await,
        )
        .await
        .unwrap();
    assert_eq!(status, 200, "{body}");
    let again = admin.put_account(id, Some(" Bea ")).await.unwrap();
    assert_eq!(again.name, "Bea");
    assert_eq!(again.created_at, made.created_at);
    assert!(again.updated_at > made.updated_at);
    assert_eq!(admin.put_account(id, None).await.unwrap().name, "Bea");
    assert_eq!(admin.list_pools(id).await.unwrap().len(), 1);

    // It works like any account: a token of it makes a zone.
    let token = admin
        .create_token(
            id,
            &NewApiToken {
                name: "e2e".into(),
                scope: TokenScope::Admin,
            },
        )
        .await
        .unwrap();
    let owner = cp.client().with_token(token.secret);
    owner
        .create_zone(
            id,
            &NewZone {
                name: "example.com".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(owner.list_zones(id).await.unwrap().len(), 1);

    // An account's token may not, not even for its own account.
    assert_eq!(
        api_error(owner.put_account(id, None).await),
        (403, "Forbidden".into())
    );
    assert_eq!(
        api_error(instance.admin.client.put_account("new1", None).await),
        (403, "Forbidden".into())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn put_checks_id_and_name() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;

    let bad_id =
        "The account id must have 1 to 64 of a-z, 0-9, _ and -, starting with a letter or digit";
    for id in ["Upper", "-dash", "_under", "a.b", "a b", &"x".repeat(65)] {
        assert_eq!(
            api_error(admin.put_account(id, None).await),
            (400, bad_id.into()),
            "{id:?}"
        );
    }
    for name in ["", "   ", &"x".repeat(101)] {
        assert_eq!(
            api_error(admin.put_account("ok", Some(name)).await),
            (400, "The account name must have 1 to 100 characters".into()),
            "{name:?}"
        );
    }
    // Nothing was made.
    assert_eq!(admin.list_accounts().await.unwrap().len(), 1);
    assert_eq!(
        admin
            .put_account(&"x".repeat(64), None)
            .await
            .unwrap()
            .id
            .len(),
        64
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn parallel_puts_make_one_pool() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let id = "race";

    let mut puts = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let admin = instance.instance_admin.clone();
        puts.spawn(async move { admin.put_account(id, Some("race")).await });
    }
    while let Some(put) = puts.join_next().await {
        assert_eq!(put.unwrap().unwrap().id, id);
    }
    let pg = db.client().await;
    let row = pg
        .query_one(
            "SELECT count(*) FROM pools WHERE owner_account_id = $1",
            &[&id],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 1);
    let row = pg
        .query_one("SELECT count(*) FROM accounts WHERE id = $1", &[&id])
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 1);
}

/// What a client sends that Postgres or the JSON layer cannot take: NUL in
/// strings or paths (400, not 500), arrays for objects (400), huge bodies
/// (413), and an empty PATCH that changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn bad_input_is_refused() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let account = &instance.account.id;
    let token = &instance.admin.token;
    let send = |method: &'static str, path: String, body: String| {
        let (cp, token) = (&cp, token.clone());
        async move { cp.request_as(method, &path, &body, &token).await.unwrap() }
    };
    let error = |body: &str| {
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        (
            v["error"]["status"].as_u64().unwrap(),
            v["error"]["message"].as_str().unwrap().to_owned(),
        )
    };
    let base = format!("/api/accounts/{account}");
    let zone = format!("{base}/zones/example.com");

    let (status, body) = send(
        "POST",
        format!("{base}/zones"),
        r#"{"name":"example.com"}"#.into(),
    )
    .await;
    assert_eq!(status, 201, "{body}");

    // NUL in any string of a body: 400 where it was 500.
    let nul = (
        400_u64,
        "strings must not contain NUL characters".to_owned(),
    );
    for (path, body) in [
        (
            format!("{zone}/records"),
            r#"{"name":"t","type":"TXT","data":"\"a\u0000b\""}"#,
        ),
        (
            format!("{zone}/records"),
            r#"{"name":"c","type":"CAA","data":"0 issue \"a\u0000b\""}"#,
        ),
        (
            format!("{base}/tsig-keys"),
            r#"{"name":"k\u0000","zones":["example.com"]}"#,
        ),
        (format!("{base}/setup-keys"), r#"{"name":"k\u0000"}"#),
        (
            format!("{base}/tokens"),
            r#"{"name":"k\u0000","scope":"admin"}"#,
        ),
    ] {
        let (status, answer) = send("POST", path.clone(), body.into()).await;
        assert_eq!(status, 400, "{path}: {answer}");
        assert_eq!(error(&answer), nul, "{path}");
    }
    // A backslash-digits escape is plain text, as is an escaped backslash.
    let (status, body) = send(
        "POST",
        format!("{zone}/records"),
        r#"{"name":"t","type":"TXT","data":"\"a\\000b\""}"#.into(),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let record: serde_json::Value = serde_json::from_str(&body).unwrap();
    let record_id = record["id"].as_str().unwrap().to_owned();

    // NUL (or any control character) in a path.
    for path in [
        format!("{base}/nodes/%00"),
        format!("{base}/setup-keys/%00"),
        format!("{base}/tsig-keys/a%00b"),
        format!("{zone}/records/%00"),
        format!("{base}/zones/ex%00ample.com"),
        format!("{base}/nodes/%0a"),
    ] {
        let (status, answer) = send("GET", path.clone(), String::new()).await;
        assert_eq!(status, 400, "{path}: {answer}");
        assert_eq!(
            error(&answer),
            (400, "path must not contain control characters".to_owned())
        );
    }
    let (status, _) = send("GET", format!("{base}/setup-keys/%20x"), String::new()).await;
    assert_eq!(status, 404);

    // An array is no object, however a struct might take it.
    for body in [
        "[]",
        r#"["x.example"]"#,
        r#"[{"name":"x.example"}]"#,
        "null",
        "1",
    ] {
        let (status, answer) = send("POST", format!("{base}/zones"), body.into()).await;
        assert_eq!(status, 400, "{body}: {answer}");
        assert_eq!(error(&answer), (400, "invalid body".to_owned()), "{body}");
    }

    // Too large: 413, not 400.
    let big = format!(r#"{{"name":"{}"}}"#, "a".repeat(3 << 20));
    let (status, answer) = send("POST", format!("{base}/zones"), big).await;
    assert_eq!(status, 413, "{answer:.200}");
    assert_eq!(error(&answer).0, 413);

    // An empty PATCH changes nothing: same record, same serial.
    let client = &instance.admin.client;
    let before = client.get_zone(account, "example.com").await.unwrap();
    let (status, answer) = send("PATCH", format!("{zone}/records/{record_id}"), "{}".into()).await;
    assert_eq!(status, 200, "{answer}");
    let after_record: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(after_record, record);
    let after = client.get_zone(account, "example.com").await.unwrap();
    assert_eq!(after.serial, before.serial);
}
