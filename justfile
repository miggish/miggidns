# Tasks for the miggidns Rust workspace. `just --list` shows them.

rs_target := "x86_64-unknown-linux-musl"
node_bin := "target/" + rs_target + "/release/miggidns"
e2e_pg := "postgres://postgres:e2e@127.0.0.1:55432/postgres"
# The tests against the control plane itself (its API with API tokens).
direct_tests := "--test start --test accounts --test tokens --test zones --test node --test pools --test dnssec --test dns_update --test stats --test account_deletion --test usage --test golden --test hardening --test consistency --test quotas --test sync_limits --test exposure --test binds --test audit --test import --test secondary --test health --test moves --test nameservers --test standalone --test upgrade --test standing --test https_wildcard"

# Format and lint everything, warnings are errors
check:
    cargo +nightly fmt --all --check
    cargo clippy --locked --workspace --all-targets --all-features -- -D warnings

# Unit tests of every crate; the end-to-end tests are `just e2e`
test:
    bash scripts/check-migrations.sh
    bash scripts/test-node-revision.sh
    cargo test --locked --workspace --all-features --exclude miggidns-e2e
    cargo test --locked -p miggidns-e2e --lib

# Runs on any x86_64 Linux, whatever its glibc. Needs `rustup target add
# x86_64-unknown-linux-musl` and musl-gcc (ring and SQLite are C). The
# revision gets -dirty for uncommitted or untracked changes that go into the
# binary.
#
# Build the DNS node (miggidns-node) as a static release binary
node:
    #!/usr/bin/env bash
    set -euo pipefail
    rev=$(git rev-parse --short HEAD)
    changes=$(git status --porcelain --untracked-files=normal -- \
        crates/miggidns-node crates/miggidns-dns proto Cargo.toml Cargo.lock)
    if [ -n "$changes" ]; then rev="$rev-dirty"; fi
    MIGGIDNS_REVISION=$rev cargo build --release --locked -p miggidns-node --target {{rs_target}}
    {{node_bin}} --version
    sha256sum {{node_bin}}

# Postgres 18 as in production, fsync off. The container stays (docker rm -f
# miggidns-cp-e2e-pg to throw it away); test databases are dropped by the
# tests themselves.
#
# Start the throwaway Postgres for the end-to-end tests on 127.0.0.1:55432
e2e-pg:
    docker start miggidns-cp-e2e-pg >/dev/null 2>&1 || docker run -d --name miggidns-cp-e2e-pg \
        -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=e2e postgres:18 \
        -c fsync=off -c synchronous_commit=off -c full_page_writes=off >/dev/null
    until docker exec miggidns-cp-e2e-pg pg_isready -h 127.0.0.1 -U postgres -q; do sleep 0.5; done

# The control plane and the node against crates/miggidns-e2e: binaries,
# HTTP, gRPC, DNS only, never their code; the tests use the control plane's
# own API with API tokens. Needs `just e2e-pg` and BIND's delv, dig and nsupdate
# (Arch: bind; Debian: bind9-dnsutils) as independent DNS clients.
# MIGGIDNS_E2E_KEEP=1 keeps the test databases; args replace the default
# tests (e.g. `just e2e --test node`).
#
# End-to-end tests of the control plane and the node
e2e *args:
    @for tool in delv dig nsupdate openssl; do command -v $tool >/dev/null || { echo "e2e needs $tool (BIND's DNS tools)" >&2; exit 1; }; done
    cargo build --locked -p miggidns-cp -p miggidns-node
    MIGGIDNS_CP_BIN={{justfile_directory()}}/target/debug/miggidns-cp \
        MIGGIDNS_NODE_BIN={{justfile_directory()}}/target/debug/miggidns \
        MIGGIDNS_E2E_PG={{e2e_pg}} cargo test --locked -p miggidns-e2e {{ if args == "" { direct_tests } else { args } }}

# The same, each test on a database without tables: the control plane makes
# its schema itself (the default runs on production's schema).
#
# End-to-end tests on an empty database
e2e-empty *args:
    MIGGIDNS_E2E_DB=empty just e2e {{args}}

# The node alone on fixture zones, ~3200 exchanges compared with
# crates/miggidns-node/golden/testdata/answers.txt, plus every record type
# the control plane accepts. No control plane, no Postgres (`just e2e` runs
# it too). After a deliberate change in the node's answers:
# `MIGGIDNS_WRITE_GOLDEN=1 just golden`, then review the diff.
#
# The node against its recorded answers
golden *args:
    cargo build --locked -p miggidns-node
    MIGGIDNS_NODE_BIN={{justfile_directory()}}/target/debug/miggidns cargo test --locked -p miggidns-e2e --test golden {{args}}
