//! End-to-end tests of the miggidns control plane, from the outside.
//!
//! The control plane under test is a binary ([`ControlPlane`]): the tests
//! reach it only the way production does, over HTTP, gRPC and DNS, using API
//! tokens.
//!
//! [`Instance`] sets a control plane up the way a person does, over HTTP
//! only.
//!
//! Every test gets its own Postgres database ([`TestDb`]), made from the
//! schema production has (`schema/baseline.sql`), or empty.
//!
//! Environment (no test is skipped without it; they fail):
//! - `MIGGIDNS_CP_BIN`: the control plane binary.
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

pub use cp::{ControlPlane, Options, http_get, stop_child};
pub use db::{Schema, TestDb};
pub use instance::{Instance, Session};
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

/// HTTP status when an account token requests instance pools.
pub const INSTANCE_REFUSED: u16 = 403;

/// Latest change on the account's own pool.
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
