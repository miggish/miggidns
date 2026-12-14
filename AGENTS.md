# AGENTS.md

Notes for coding agents working on miggiDNS. People start with
[README.md](README.md) and [CONTRIBUTING.md](CONTRIBUTING.md); this file
covers what an agent tends to get wrong.

## Layout

- `crates/miggidns-cp`: the control plane (`miggidns-cp`). HTTP API, gRPC
  to the nodes, PostgreSQL through sea-orm.
- `crates/miggidns-node`: the DNS node. Its binary is `miggidns`, not
  `miggidns-node`. Serves zones from SQLite, synced from the control plane
  or edited locally (standalone).
- `crates/miggidns-dns`: DNS code both of them use: wire format, record
  data, zone files, DNSSEC, TSIG and zone transfers.
- `crates/miggidns-api`: the API client and its types. It is licensed
  `MIT OR Apache-2.0`, the rest of the repository `AGPL-3.0-only`: don't move
  code from the other crates into it, and don't make it depend on them.
- `crates/miggidns-e2e`: end-to-end tests against the built binaries.
- `proto/dns.proto`: the gRPC contract between control plane and node. Both
  build it (`build.rs`, needs `protoc`). A change touches both sides.
- `docs/`: user documentation, published at docs.miggi.sh/miggidns.

The control plane has no users. Accounts and people belong to an API
gateway outside this repository, which calls the control plane with API
tokens. Don't add login, sessions or user tables here.

## Before editing

- Find the nearest existing implementation and its tests first; extend them
  instead of adding a parallel helper or harness.
- Keep unrelated changes in the worktree as they are. Never revert or
  reformat code you did not change.

## Done means

- `just check`: rustfmt and clippy, warnings are errors.
- `just test`: unit tests.
- The end-to-end tests need Docker (`just e2e-pg` starts PostgreSQL 18),
  BIND's `dig`, `delv` and `nsupdate`, and `openssl`; every build needs
  `protoc`. Install what is missing instead of skipping or replacing tests.
- `just e2e-pg`, then `just e2e`: the end-to-end tests. `just e2e --test <name>`
  runs one file while you work; run the whole suite before you finish.
- Don't run `just e2e-gw`: it needs the private gateway.
- `main` is clean. Don't write off a clippy warning or a failing test as
  "already there"; find out why it fails.
- Build in debug. The release profile (fat LTO, `just node`) is slow and
  only needed for a release.

Format with nightly: `rustfmt.toml` uses nightly-only options. CI pins
`nightly-2026-11-29`; use `cargo +nightly-2026-11-29 fmt --all` if your
nightly formats differently.

## Dependencies

- A new crate is a design decision, not a detail: reuse what the workspace
  has, and say in the pull request why a new one is needed.
- Versions live in `[workspace.dependencies]` of the root `Cargo.toml`.
- Don't run a bare `cargo update`; change one crate with
  `cargo update -p <crate> --precise <version>`. CI builds with `--locked`,
  so the `Cargo.lock` change goes in the same commit.

## Tests

- End-to-end tests drive the binaries only over HTTP, gRPC and DNS, never
  through crate internals. BIND's `dig`, `delv` and `nsupdate` are the
  independent DNS clients; don't swap them for our own client code.
- The control plane's tests use its own API with API tokens.
- `crates/miggidns-node/golden/testdata/answers.txt` holds the node's
  recorded answers. Never re-record it to make a failing test pass. Re-record
  (`MIGGIDNS_WRITE_GOLDEN=1 just golden`) only for a change in answers that
  you meant, and say in the pull request which answers changed and why.
- Add or change tests together with the code they cover.

## Database migrations

- Released migrations are frozen. Change the schema with a new one.
- Name it `mYYYYMMDD_HHMMSS_<what>` (UTC, when written) and add it at the
  end of `Migrator::migrations` in `crates/miggidns-cp/src/db/migration.rs`.
  A test checks the names and their order.
- Don't edit `m20261120_234825_baseline.sql` or
  `crates/miggidns-e2e/schema/baseline.sql`.

## Behaviour to keep

- Nothing that the network reaches may panic: DNS messages, zone transfers,
  sync, API requests, imported zone files. Release builds abort on panic,
  so one panic stops the whole node or control plane. Answer with an error
  (FORMERR, SERVFAIL, 4xx) instead.
- A listener without an explicit address binds every address and warns,
  naming the setting to change (control plane: `binds::warn_every_address`,
  node: `binds::wildcard_warnings`). Give a new listener the same setting
  and warning.
- Every write that changes an account's DNS data writes an audit row in the
  same transaction.
- Addresses that customers supply (primaries, health check targets) must be
  public addresses.

## Comments and docs

- Write comments, docs and commit messages for someone reading the code at
  HEAD who has not seen your session. Say what the code does and why, not
  how it came to be: no "changed from", "previously", "new:", no
  discarded alternatives, no references to a task, prompt or chat.
- When you are done, reread every comment you added or changed in the
  finished file, not in the diff, and fix the ones that only make sense
  next to the old code.
- Don't put secrets in code, tests, logs or messages. Test keys are
  fixtures (`crates/miggidns-node/golden/testdata/keys`), made for tests
  only.
- If you change behaviour that a page in `docs/` describes, update the page
  in the same change.

## Commits

- You may use AI tools. Whoever submits the change must understand it and
  answer review questions themselves.
- Commits need a DCO sign-off (`git commit -s`). The sign-off is the human
  author's certification: an agent only adds it with that person's own git
  identity and when they submit the change, and never signs off for itself.
- One topic per commit; the message says what changed and why.
- A pull request says how the change was checked: the commands that ran
  and passed, and anything not run, with the reason. Leave out what CI
  runs anyway.
