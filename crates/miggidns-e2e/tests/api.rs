//! The HTTP API through miggidns-api's client: sessions (the gateway's).
//! Zones and records are in zones.rs.

use miggidns_api::Client;
use miggidns_e2e::{ControlPlane, Instance, PASSWORD, TestDb, api_error};

const NOT_AUTHORIZED: (u16, &str) = (401, "Not Authorized");

/// `(status, message)` as [`api_error`] returns it.
fn err(status: u16, message: &str) -> (u16, String) {
    (status, message.to_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn sessions() {
    let db = TestDb::new().await;
    let cp = ControlPlane::start(&db).await;
    let instance = Instance::set_up(&cp).await;
    let email = &instance.admin.user().email;

    let anon = Client::builder(format!("{}/", cp.api_url()))
        .build()
        .unwrap();
    assert_eq!(
        anon.base_url(),
        cp.api_url(),
        "the base URL keeps the prefix"
    );
    let not_authorized = err(NOT_AUTHORIZED.0, NOT_AUTHORIZED.1);
    assert_eq!(api_error(anon.me().await), not_authorized);
    assert_eq!(api_error(anon.list_accounts().await), not_authorized);
    assert_eq!(
        api_error(anon.with_token("made-up").me().await),
        not_authorized
    );
    assert_eq!(
        api_error(anon.login(email, "wrong password").await),
        err(401, "Invalid email or password")
    );

    // The token comes from the cookie and works as a bearer token, also at
    // the API's root.
    let token = anon.login(email, PASSWORD).await.unwrap();
    assert!(token.len() >= 32, "{}", token.len());
    let client = anon.with_token(&token);
    assert_eq!(client.base_url(), cp.api_url());
    assert_eq!(client.me().await.unwrap(), *instance.admin.user());
    let at_root = Client::builder(cp.root_url())
        .token(&token)
        .build()
        .unwrap();
    assert_eq!(at_root.me().await.unwrap(), *instance.admin.user());

    // Sessions are in the database: they survive a restart.
    let mut cp = cp;
    cp.restart().await;
    assert_eq!(client.me().await.unwrap(), *instance.admin.user());

    // Logout ends only this session; a logout without a valid one is fine.
    client.logout().await.unwrap();
    assert_eq!(api_error(client.me().await), not_authorized);
    assert_eq!(
        instance.admin.client.me().await.unwrap(),
        *instance.admin.user()
    );
    client.logout().await.unwrap();
    anon.logout().await.unwrap();
}
