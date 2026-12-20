<div align="center">

# miggiDNS

**An authoritative DNS server with online DNSSEC, dynamic updates and an
API-driven control plane. Run one node on its own, or many in sync.**

[![CI](https://github.com/miggish/miggidns/actions/workflows/ci.yml/badge.svg)](https://github.com/miggish/miggidns/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Rust 2024](https://img.shields.io/badge/rust-2024_edition-orange.svg)](https://www.rust-lang.org)
[![Docs](https://img.shields.io/badge/docs-docs.miggi.sh-informational.svg)](https://docs.miggi.sh/miggidns)

[Documentation](https://docs.miggi.sh/miggidns) ·
[Self-hosting](https://docs.miggi.sh/miggidns/self-hosting) ·
[API](https://docs.miggi.sh/miggidns/api) ·
[Standalone node](https://docs.miggi.sh/miggidns/self-hosting/standalone) ·
[Hosted service](https://miggi.sh)

</div>

## Features

- **Fast answers**: every zone in an in-memory index, built from a local
  SQLite database; one static binary per node
- **DNSSEC**: online signing with NSEC, CDS and CDNSKEY, key rollovers
- **Dynamic updates**: RFC 2136 with TSIG
- **Zone transfers**: AXFR, IXFR and NOTIFY out; secondary zones from any
  primary in
- **ALIAS** records at the zone apex
- **Failover and weighted records** that follow HTTP(S) and TCP health
  checks run by the nodes
- **Zone files**: import and export, including the dialects of common
  providers
- **Audit log** of every change, with the records before and after
- **Standalone or edge**: one node managed on its own host, or many nodes
  kept in sync by a control plane

## How it fits together

```
                    HTTP API                  mTLS gRPC (sync)
 you, scripts ────────────────▶ miggidns-cp ◀──────────────────▶ miggidns ┐
                                     │                           miggidns ├─▶ DNS :53
                                     ▼                           miggidns ┘
                                  Postgres
```

| Component | What it does |
| --- | --- |
| `miggidns` ([crates/miggidns-node](crates/miggidns-node)) | The DNS node. In **edge** mode it syncs its zones from a control plane; in **standalone** mode you manage them with its CLI. |
| `miggidns-cp` ([crates/miggidns-cp](crates/miggidns-cp)) | The control plane: accounts, zones, records, DNSSEC keys and health checks in Postgres, an HTTP API with API tokens, and a change log the nodes follow. |
| [crates/miggidns-dns](crates/miggidns-dns) | DNS code both share: wire format, records, zone files, DNSSEC, TSIG. |
| [crates/miggidns-api](crates/miggidns-api) | A Rust client of the control plane's API. |
| [crates/miggidns-e2e](crates/miggidns-e2e) | End-to-end tests against the built binaries. |

The control plane has no users or passwords, only API tokens. The hosted
miggiDNS service adds an API gateway with users, billing and a dashboard in
front of it; that gateway is not part of this repository.

## Quick start

Build both binaries (needs Rust and `protoc`):

```sh
cargo build --release -p miggidns-node -p miggidns-cp
```

### A standalone node

As root (port 53 needs it; the guide below sets up a service user), install
the node and make its directories:

```sh
install -m 0755 target/release/miggidns /usr/local/bin/
mkdir -p /etc/miggidns /var/lib/miggidns
```

Write `/etc/miggidns/miggidns.toml` (every key is documented in
[miggidns.toml.example](crates/miggidns-node/deploy/miggidns.toml.example)):

```toml
mode = "standalone"
listen = ["192.0.2.53:53", "[2001:db8::53]:53"]
db = "/var/lib/miggidns/dns.db"
keys = "/var/lib/miggidns/keys"
soa_mname = "ns1.example.net."
soa_rname = "hostmaster.example.net."
```

Add a zone and its records, then start the node:

```sh
miggidns zone add example.com --ns ns1.example.net --ns ns2.example.net
miggidns record add example.com 'www 300 IN A 192.0.2.10'
miggidns record add example.com mail MX 10 mx.example.net. --ttl 3600
miggidns start

dig @192.0.2.53 www.example.com A
```

Changes reach a running node within about a second, and every change raises
the zone's serial. `miggidns zone import` and `miggidns zone export` read and
write BIND zone files. For DNSSEC, put a zone's BIND key files into the
`keys` directory as `<zone>.key` and `<zone>.private`, set `dnssec = true`
and restart the node. See [Standalone node](https://docs.miggi.sh/miggidns/self-hosting/standalone) for the
whole guide.

### A control plane with edge nodes

Start `miggidns-cp` with a Postgres database, make an admin token, create a
pool and a setup key, and register each node with its join token. The
[self-hosting guide](https://docs.miggi.sh/miggidns/self-hosting) walks
through it, with the
[control plane](https://docs.miggi.sh/miggidns/self-hosting/control-plane),
[node](https://docs.miggi.sh/miggidns/self-hosting/nodes) and
[pool](https://docs.miggi.sh/miggidns/self-hosting/pools) settings in
detail.

## Documentation

| Topic | |
| --- | --- |
| Records and record types | [docs.miggi.sh/miggidns/records](https://docs.miggi.sh/miggidns/records) |
| DNSSEC | [docs.miggi.sh/miggidns/dnssec](https://docs.miggi.sh/miggidns/dnssec) |
| Dynamic updates (RFC 2136) | [docs.miggi.sh/miggidns/dynamic-updates](https://docs.miggi.sh/miggidns/dynamic-updates) |
| HTTP API | [docs.miggi.sh/miggidns/api](https://docs.miggi.sh/miggidns/api) |
| Zone import and export | [docs.miggi.sh/miggidns/import-export](https://docs.miggi.sh/miggidns/import-export) |
| Secondary DNS | [docs.miggi.sh/miggidns/secondary-dns](https://docs.miggi.sh/miggidns/secondary-dns) |
| Health checks, failover, weights | [docs.miggi.sh/miggidns/health-checks](https://docs.miggi.sh/miggidns/health-checks) |
| Audit log | [docs.miggi.sh/miggidns/audit-log-webhooks](https://docs.miggi.sh/miggidns/audit-log-webhooks) |
| Name servers | [docs.miggi.sh/miggidns/nameservers](https://docs.miggi.sh/miggidns/nameservers) |

The pages are written in [docs/](docs) of this repository; docs.miggi.sh builds them from
here.

## Development

See [ARCHITECTURE.md](ARCHITECTURE.md) to trace a record from an API write to a DNS answer.

| Task | What it runs |
| --- | --- |
| `just check` | `cargo +nightly fmt --check` (rustfmt.toml uses nightly options) and `cargo clippy`, warnings as errors |
| `just test` | The unit tests |
| `just e2e-pg` | Starts the throwaway Postgres (Docker) the end-to-end tests use |
| `just e2e` | The end-to-end tests; need BIND's `dig`, `delv`, `nsupdate` and `openssl` |
| `just node` | A static node binary (`x86_64-unknown-linux-musl`) |

The Rust SDK's `client` feature supports the control plane with API tokens.
Clients using an external user gateway must also enable `gateway` for login,
registration, invitations and session management.

CI runs the same checks on every push. Pushing a tag `vX.Y.Z` that matches
the version in `Cargo.toml` builds static `x86_64` and `aarch64` binaries of
`miggidns` and `miggidns-cp` and publishes them as a GitHub release.

[CONTRIBUTING.md](CONTRIBUTING.md) explains how to contribute; commits need a DCO
sign-off (`git commit -s`). Report security problems privately, as
[SECURITY.md](SECURITY.md) describes.

## License

Copyright (C) 2026 Miguel da Mota

miggiDNS is free software: you can redistribute it and/or modify it under the
terms of the [GNU Affero General Public License, version 3](LICENSE), as
published by the Free Software Foundation (`AGPL-3.0-only`). It comes without
any warranty; see the license for details.

The API crate [`miggidns-api`](crates/miggidns-api) (types and client for the
control plane's HTTP API) is licensed under either of
[Apache License, Version 2.0](crates/miggidns-api/LICENSE-APACHE) or
[MIT license](crates/miggidns-api/LICENSE-MIT) at your option
(`MIT OR Apache-2.0`), so that clients of any license can use it.
