//! DNS code the miggidns node and control plane share, so that the control
//! plane accepts exactly the records a node can serve.
//!
//! - [`addresses`]: public unicast addresses for probes and transfers.
//! - [`dnssec`]: zone keys, DS digests and RRSIGs.
//! - [`wire`]: names, query parsing and response encoding, without allocating
//!   per query (the node's hot path).
//! - [`rdata`]: stored record data (the API's `data`) to wire RDATA.
//! - [`record`]: zone names and records checked as the nodes serve them.
//! - [`message`]: whole messages, for clients and the update listener.
//! - [`stored`]: wire RDATA back to stored data, for dynamic updates.
//! - [`zonefile`]: BIND zone files to stored records and back, for zone import
//!   and export.
//! - [`tsig`]: signing and checking messages with shared keys (TSIG), one
//!   message or a zone transfer's many.
//! - [`udp`]: a socket that answers from the address a query was sent to.
//! - [`xfr`]: zone transfers and NOTIFY: queries, reading a transfer into
//!   stored records, and the full-zone answer a node sends.

pub mod addresses;
pub mod dnssec;
pub mod message;
pub mod rdata;
pub mod record;
pub mod stored;
pub mod tsig;
pub mod udp;
pub mod wire;
pub mod xfr;
pub mod zonefile;
