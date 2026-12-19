//! Types and a typed client for the HTTP API of the miggidns control plane.
//!
//! [`types`] mirrors the JSON the control plane sends and takes, field for
//! field: camelCase names, RFC 3339 times, `null` for an unset value. It is
//! always compiled and needs only serde and time.
//!
//! The `client` feature adds `Client`, an async client with one method per
//! route (hyper, rustls with ring, tokio).
//!
//! The optional `gateway` feature adds the external gateway's registration,
//! session and invitation types. With `client` it also enables those methods.
//! The control plane accepts API tokens and has no user routes.
#![deny(missing_docs)]

pub mod types;

#[cfg(feature = "client")]
mod client;
#[cfg(feature = "client")]
mod error;

#[cfg(feature = "client")]
pub use client::{Client, ClientBuilder};
#[cfg(feature = "client")]
pub use error::Error;
