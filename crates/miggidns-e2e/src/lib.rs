//! End-to-end tests of the miggidns control plane, from the outside.
//!
//! The control plane under test is a binary ([`ControlPlane`]): the tests
//! reach it only the way production does, over HTTP, gRPC and DNS, and never
//! through its code. It runs alone (its API with API tokens) or behind the
//! API gateway, which has the users ([`CpKind`]).
//!
//! [`Instance`] sets a control plane up the way a person does, over HTTP
//! only.
//!
//! Every test gets its own Postgres database ([`TestDb`]), made from the
//! schema production has (`schema/baseline.sql`), or empty.
//!
//! Environment (no test is skipped without it; they fail):
//! - `MIGGIDNS_CP_BIN`: the control plane binary.
//! - `MIGGIDNS_CP_KIND`: `direct` or `gateway` ([`cp_kind`]): the control
//!   plane's own API with API tokens, or the API gateway in front of it with
//!   users and sessions.
//! - `MIGGIDNS_GATEWAY_BIN`: the gateway binary (`gateway` only).
//! - `MIGGIDNS_NODE_BIN`: the node binary ([`Node`]).
//! - `MIGGIDNS_E2E_PG`: URL of a throwaway Postgres as its superuser (`just
//!   e2e-pg`), e.g. `postgres://postgres:e2e@127.0.0.1:55432/postgres`.
//! - `MIGGIDNS_E2E_KEEP=1` keeps the test databases for a look afterwards.
#![deny(missing_docs)]

mod cp;
mod db;
pub mod dns;
mod instance;
mod node;
mod ports;
pub mod primary;

pub use cp::{ControlPlane, Options};
pub use db::{Schema, TestDb};
pub use instance::{Instance, PASSWORD, Session};
pub use node::Node;
pub use ports::free_port;

/// Status and message of an API error; panics on success or another error.
#[track_caller]
pub fn api_error<T: std::fmt::Debug>(result: Result<T, miggidns_api::Error>) -> (u16, String) {
    match result {
        Err(miggidns_api::Error::Api {
            status, message, ..
        }) => (status, message),
        other => panic!("want an API error, got {other:?}"),
    }
}

/// The value of the environment variable `key`; panics with how to set it.
fn env(key: &str, what: &str) -> String {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => v,
        _ => panic!("${key} is not set: {what} (`just e2e` sets it)"),
    }
}

/// How the tests reach the control plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpKind {
    /// Its own API, with API tokens; it has no users.
    Direct,
    /// The API gateway in front of it (`$MIGGIDNS_GATEWAY_BIN`), which has
    /// the users, sessions and memberships: the API is the gateway's, nodes
    /// and RFC 2136 still talk to the control plane.
    Gateway,
}

impl CpKind {
    /// Whether the API has users and sessions (the gateway's).
    pub fn has_users(self) -> bool {
        self == CpKind::Gateway
    }
}

/// How the tests reach the control plane, from `$MIGGIDNS_CP_KIND`.
pub fn cp_kind() -> CpKind {
    match env(
        "MIGGIDNS_CP_KIND",
        "direct or gateway, how the tests reach the control plane",
    )
    .as_str()
    {
        "direct" => CpKind::Direct,
        "gateway" => CpKind::Gateway,
        other => panic!("$MIGGIDNS_CP_KIND={other:?}: want direct or gateway"),
    }
}

/// Panics unless the tests talk to the control plane directly: for tests
/// of its own API (API tokens).
#[track_caller]
pub fn require_direct() {
    assert_eq!(
        cp_kind(),
        CpKind::Direct,
        "this test talks to the control plane directly (`just e2e`)"
    );
}

/// The head of the change log of `account`'s own pool (`GET
/// /accounts/{account}/pools`, the pool that is not shared), which its
/// nodes' synced position is compared against: the CP's data, the same
/// directly and behind the gateway.
pub async fn log_head(client: &miggidns_api::Client, account: &str) -> u64 {
    client
        .list_pools(account)
        .await
        .expect("the account's pools")
        .iter()
        .find(|pool| !pool.shared)
        .expect("the account's own pool")
        .log_seq
}
