//! API tokens of the control plane: the instance admin token from the
//! command line, account tokens and what each scope may do, and tokens that
//! are wrong, deleted or of another account.

use miggidns_api::types::{NewApiToken, TokenScope};
use miggidns_e2e::{ControlPlane, Instance, TestDb, api_error, require_direct};

fn new_token(name: &str, scope: TokenScope) -> NewApiToken {
    NewApiToken {
        name: name.into(),
        scope,
    }
}

const NOT_AUTHORIZED: (u16, &str) = (401, "Not Authorized");
const FORBIDDEN: (u16, &str) = (403, "Forbidden");

fn err<T: std::fmt::Debug>(r: Result<T, miggidns_api::Error>) -> (u16, String) {
    api_error(r)
}

fn is<T: std::fmt::Debug>(r: Result<T, miggidns_api::Error>, want: (u16, &str)) {
    let (status, message) = err(r);
    assert_eq!((status, message.as_str()), want);
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_token_from_the_command_line() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let admin = cp.client().with_token(cp.admin_token().await);

    assert_eq!(admin.list_accounts().await.unwrap(), vec![]);
    let tokens = admin.list_instance_tokens().await.unwrap();
    assert_eq!(tokens.len(), 1, "{tokens:?}");
    let t = &tokens[0];
    assert_eq!((t.name.as_str(), t.account_id.as_deref()), ("e2e", None));
    assert_eq!(t.scope, TokenScope::Admin);
    assert!(t.last_used_at.is_some(), "used just now: {t:?}");

    // Only the secret's SHA-256 is stored.
    let secret = admin
        .token()
        .unwrap()
        .rsplit('_')
        .next()
        .unwrap()
        .to_owned();
    let row = db
        .client()
        .await
        .query_one(
            "SELECT secret_sha256 FROM api_tokens WHERE id = $1",
            &[&t.id],
        )
        .await
        .unwrap();
    let stored: Vec<u8> = row.get(0);
    assert_eq!(stored.len(), 32);
    assert_ne!(stored, secret.as_bytes());

    // A second admin token through the API, then the first one deleted.
    let second = admin.create_instance_token("second").await.unwrap();
    assert!(
        second
            .secret
            .starts_with(&format!("miggidns_{}_", second.token.id))
    );
    let second = cp.client().with_token(second.secret);
    second.delete_instance_token(&t.id).await.unwrap();
    is(admin.list_accounts().await, NOT_AUTHORIZED);
    is(
        second.delete_instance_token(&t.id).await,
        (404, "Token not found"),
    );
    assert_eq!(second.list_instance_tokens().await.unwrap().len(), 1);
}

/// A client with a new token of `account` (named after its scope).
async fn account_token(
    cp: &ControlPlane,
    admin: &miggidns_api::Client,
    account: &str,
    scope: TokenScope,
) -> miggidns_api::Client {
    let made = admin
        .create_token(account, &new_token(&format!("{scope:?}"), scope))
        .await
        .unwrap();
    assert_eq!(made.token.account_id.as_deref(), Some(account));
    assert_eq!(made.token.scope, scope);
    cp.client().with_token(made.secret)
}

#[tokio::test(flavor = "multi_thread")]
async fn account_tokens_and_their_scopes() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let main = &instance.account.id;
    let other = admin.create_account_for("other").await.unwrap();

    let read = account_token(&cp, admin, main, TokenScope::Read).await;
    let write = account_token(&cp, admin, main, TokenScope::Write).await;
    let owner = account_token(&cp, admin, main, TokenScope::Admin).await;

    // Every scope sees its own account, and only that one.
    for client in [&read, &write, &owner] {
        let accounts = client.list_accounts().await.unwrap();
        assert_eq!(accounts.len(), 1, "{accounts:?}");
        assert_eq!(accounts[0], instance.account);
        assert_eq!(client.get_account(main).await.unwrap(), instance.account);
        is(client.get_account(&other.id).await, FORBIDDEN);
        is(
            client.get_account("9m0000000000000000g0").await,
            (404, "Account not found"),
        );
        is(client.create_account_for("mine").await, FORBIDDEN);
        is(client.list_instance_tokens().await, FORBIDDEN);
        is(client.create_instance_token("x").await, FORBIDDEN);
    }

    // Tokens are the admin scope's business.
    for client in [&read, &write] {
        is(client.list_tokens(main).await, FORBIDDEN);
        is(
            client
                .create_token(main, &new_token("x", TokenScope::Read))
                .await,
            FORBIDDEN,
        );
    }
    let listed = owner.list_tokens(main).await.unwrap();
    assert_eq!(
        listed.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
        ["e2e", "Read", "Write", "Admin"]
    );
    is(owner.list_tokens(&other.id).await, FORBIDDEN);
    let extra = owner
        .create_token(main, &new_token("extra", TokenScope::Write))
        .await
        .unwrap();
    let extra_client = cp.client().with_token(extra.secret);
    assert_eq!(extra_client.list_accounts().await.unwrap().len(), 1);

    // Deleted: it stops working at once, and is gone from the list.
    owner.delete_token(main, &extra.token.id).await.unwrap();
    is(extra_client.list_accounts().await, NOT_AUTHORIZED);
    is(
        owner.delete_token(main, &extra.token.id).await,
        (404, "Token not found"),
    );
    // Another account's token cannot be deleted through this one.
    let theirs = admin
        .create_token(&other.id, &new_token("theirs", TokenScope::Read))
        .await
        .unwrap();
    is(
        owner.delete_token(main, &theirs.token.id).await,
        (404, "Token not found"),
    );
    assert_eq!(admin.list_tokens(&other.id).await.unwrap().len(), 1);
    assert_eq!(owner.list_tokens(main).await.unwrap().len(), 4);

    // Tokens outlive a restart (they are in the database).
    let mut cp = cp;
    cp.restart().await;
    assert_eq!(read.list_accounts().await.unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_tokens() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let real = &instance.admin.token;
    let (id, secret) = real
        .strip_prefix("miggidns_")
        .unwrap()
        .split_once('_')
        .unwrap();

    is(cp.client().list_accounts().await, NOT_AUTHORIZED);
    let wrong_secret = format!("miggidns_{id}_{}", "0".repeat(64));
    let unknown_id = format!("miggidns_{}_{secret}", "0".repeat(16));
    for token in [
        wrong_secret.as_str(),
        unknown_id.as_str(),
        "miggidns_",
        "a-go-session-token",
        &real[..real.len() - 1],
    ] {
        is(
            cp.client().with_token(token).list_accounts().await,
            NOT_AUTHORIZED,
        );
    }
    let (status, body) = cp.get("/api/accounts").await.unwrap();
    assert_eq!(status, 401);
    assert_eq!(
        body.trim(),
        r#"{"error":{"message":"Not Authorized","status":401}}"#
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn names_and_scopes_checked() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let admin = &instance.instance_admin;
    let main = &instance.account.id;

    let too_long = "x".repeat(101);
    for name in ["", "   ", too_long.as_str()] {
        is(
            admin.create_account_for(name).await,
            (400, "The account name must have 1 to 100 characters"),
        );
        is(
            admin
                .create_token(main, &new_token(name, TokenScope::Read))
                .await,
            (400, "The token name must have 1 to 100 characters"),
        );
        is(
            admin.create_instance_token(name).await,
            (400, "The token name must have 1 to 100 characters"),
        );
    }
    let trimmed = admin.create_account_for("  spaced  ").await.unwrap();
    assert_eq!(trimmed.name, "spaced");
    assert_eq!(trimmed.owner, None);
    assert_eq!(trimmed.id.len(), 20, "an xid: {}", trimmed.id);
}

/// The gateway's old headers (X-Miggi-Gateway and the account and scope it
/// vouched for) mean nothing any more: without a token such a request is
/// unauthenticated, whatever it claims and wherever it comes from.
#[tokio::test(flavor = "multi_thread")]
async fn the_old_gateway_headers_are_nothing() {
    require_direct();
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let account = &instance.account.id;
    for headers in [
        vec![
            ("X-Miggi-Gateway", "e2e-gateway-secret-0123456789abcdef"),
            ("X-Miggi-Scope", "instance"),
        ],
        vec![
            ("X-Miggi-Gateway", "e2e-gateway-secret-0123456789abcdef"),
            ("X-Miggi-Account", account.as_str()),
            ("X-Miggi-Scope", "admin"),
        ],
    ] {
        for path in [
            "/api/accounts".to_owned(),
            format!("/api/accounts/{account}/zones"),
        ] {
            let (status, body) = cp.get_with_headers(&path, &headers).await.unwrap();
            assert_eq!(status, 401, "{path} {headers:?}: {body}");
        }
    }
    // With a token, the headers change nothing.
    let auth = format!("Bearer {}", instance.admin.token);
    let (status, _) = cp
        .get_with_headers(
            "/api/instance/tokens",
            &[
                ("Authorization", auth.as_str()),
                ("X-Miggi-Scope", "instance"),
            ],
        )
        .await
        .unwrap();
    assert_eq!(status, 403, "an account's token stays an account's token");
}
