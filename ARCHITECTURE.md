# How miggiDNS serves a change

A successful record creation, a node reporting the latest sequence and a
resolver seeing the new address are three different observations. To trace
a change, start with the state each component owns.

| State | Writer | What to check |
| --- | --- | --- |
| Account data, zone serial, audit entries and pool logs in PostgreSQL | Control plane | The [record API](crates/miggidns-cp/src/zones.rs) and [audit log](crates/miggidns-e2e/tests/audit.rs) |
| Zones and sync position in a node's SQLite file | [Applier](crates/miggidns-node/src/db.rs) | [Transaction and restart tests](crates/miggidns-node/src/db/tests.rs) |
| Zone index used for answers | [Syncer](crates/miggidns-node/src/sync.rs) or the [standalone watcher](crates/miggidns-node/src/standalone.rs) | Query the node directly as the [node tests](crates/miggidns-e2e/tests/node.rs) do |
| Last reported node position | Control plane [heartbeat handler](crates/miggidns-cp/src/grpc.rs) | Compare the node's `syncedSeq` with its pool's `logSeq` in the [API](docs/05-api/02-nodes-and-pools.mdx) |

A serial belongs to one zone. A sequence belongs to one pool. Two pools
serving the same zone can have different sequences.

## Follow a record from the API to DNS

Suppose an account adds `www.example.com. A 192.0.2.1` to an existing
primary zone.

1. **Commit the change.** [`create_record`](crates/miggidns-cp/src/zones.rs)
   checks write access. [`changelog::change`](crates/miggidns-cp/src/changelog.rs)
   serializes changes to the account and takes its row lock. Inside the
   transaction, the handler checks the record and limits, inserts it,
   records the audit change and raises the zone serial. Each active pool
   gets a log entry with its own sequence and hash. The control plane
   wakes the affected streams after commit. HTTP 201 confirms the commit
   without waiting for any node. If the client loses the response, read
   the zone before retrying. The write may already have committed.
   See [`record_and_audit_commit_together`](crates/miggidns-e2e/tests/audit.rs)
   and [`changes_are_logged_and_chained`](crates/miggidns-e2e/tests/zones.rs).

2. **Choose where to start.** The node sends its stored sequence and
   hash over the [Sync RPC](proto/dns.proto). On the control plane,
   [`check_resume` and `stream_log`](crates/miggidns-cp/src/grpc.rs)
   accept a matching nonzero position within the retained log, including
   its floor. Otherwise the server builds a snapshot of the pool and
   its head in one repeatable-read transaction. After a resume marker or
   snapshot, the server streams subsequent changes in order. A gap forces
   a reconnect. [`sync`](crates/miggidns-e2e/tests/node.rs) exercises
   initial load and resume. That test does not exercise every reason for
   refusing a resume.

3. **Commit on the node.** [`Client::session`](crates/miggidns-node/src/sync.rs)
   joins split messages, checks sequence order and fetches required
   DNSSEC key sets. [`Applier::apply_all`](crates/miggidns-node/src/db.rs)
   commits the batch's zone changes, keys, health data and position
   together. If a multi-update batch fails, `Syncer::apply` retries it one
   update at a time and stops at the first failure. Earlier updates
   can therefore commit on retry. The tests below verify transaction
   rollback. Partial progress during this fallback remains unverified.
   See [`larger_than_one_message`](crates/miggidns-e2e/tests/sync_limits.rs)
   and [`batch_applies_in_one_transaction` and `bad_update_is_atomic_and_keeps_position`](crates/miggidns-node/src/db/tests.rs).

4. **Publish the index.** [`Syncer::rebuild`](crates/miggidns-node/src/sync.rs)
   builds a new index for a snapshot. For incremental changes it replaces
   or removes affected zones in a copy of the current map. It swaps in the
   completed index while holding the applier lock. Health decisions load
   separately. SQLite commits before this rebuild, so a rebuild error can
   leave the stored position ahead of the live index. The node then loads
   everything from SQLite before it resumes the stream, and tries again
   every minute. See [`failed_rebuild_is_made_up_for`](crates/miggidns-node/src/sync.rs).
   A normal [restart](crates/miggidns-node/src/main.rs)
   loads the index from SQLite before serving. See [`sync` and
   `survives_control_plane_outage`](crates/miggidns-e2e/tests/node.rs).

5. **Observe progress.** [Heartbeats](crates/miggidns-node/src/sync.rs)
   run independently of the stream. The [control plane](crates/miggidns-cp/src/grpc.rs)
   updates `lastSeen` and records a positive reported sequence. A zero
   leaves the previous sequence in place. A fresh heartbeat can coexist
   with a stalled write. The [zone removal guard](crates/miggidns-node/src/db/zones.rs)
   can also advance the log position while retaining zones temporarily.
   See [`snapshot_without_most_zones_holds_them_and_applies_the_rest`](crates/miggidns-node/src/db/tests.rs)
   and the [monitoring guide](docs/01-self-hosting/03-nodes.mdx).

## Follow the question back through the node

For an ordinary A query, [`udp_loop` or `tcp_queries`](crates/miggidns-node/src/server.rs)
passes the packet and reusable buffers to [`Engine::handle`](crates/miggidns-node/src/engine.rs).
The engine parses the question, handles EDNS and reads the current index.
[`Index::find_zone`](crates/miggidns-node/src/zone.rs) finds the most
specific served zone. The engine looks up `www` relative to `example.com`
in memory. This lookup needs neither PostgreSQL nor SQLite.

- A name outside the served zones gets REFUSED. An absent name inside a
  zone gets NXDOMAIN unless another rule such as a wildcard applies.
  An existing name without the requested type can give NODATA. Compare
  the [golden corpus](crates/miggidns-e2e/tests/golden/corpus.rs) with the
  [wire-level test](crates/miggidns-e2e/tests/golden/main.rs).
- At a delegation the engine can return a [referral](crates/miggidns-node/src/engine/referral.rs).
  DS at the cut belongs to the parent. See `ds_at_served_child_from_parent`
  in the [engine tests](crates/miggidns-node/src/engine/fuzz.rs).
- For a signed pool answer, the signature must cover the selected records.
  See [`pool_answer_signature_covers_the_records_answered`](crates/miggidns-node/src/engine/fuzz.rs)
  and the [DNSSEC tests using delv](crates/miggidns-e2e/tests/dnssec.rs).
- `Engine::finish` applies the transport limit and encodes the response.
  [Optional target addresses](crates/miggidns-node/src/engine/additional.rs)
  can be omitted. Dropping required referral glue sets TC so a client can
  retry over TCP. [`target_addresses_in_additional`](crates/miggidns-node/src/engine/fuzz.rs)
  checks both cases with shared scratch buffers and [wire truncation](crates/miggidns-dns/src/wire.rs).

## Two walkthroughs

Run these from the repository root after [setting up the tools](CONTRIBUTING.md).
The tests start local binaries with temporary state and isolated databases.

### Move a signed zone between accounts

```sh
just e2e-pg
just e2e --test moves -- --exact a_zone_moves_with_its_records_and_keys
```

The [fixture](crates/miggidns-e2e/tests/moves.rs) uses a shared pool and
one pool for each account. [`move_zone`](crates/miggidns-cp/src/moves.rs)
requires an instance admin. A preflight check can go stale, so
`move_in_tx` rechecks blockers under both account locks, acquired in ID
order. Account-bound dependencies such as a linked health check can
block the move. See `what_belongs_to_the_account_or_overlaps_refuses_a_move`
in the same test file.

The transaction changes the owner, advances the serial and writes pool
updates, usage and both audit entries. The zone ID, records, DNSSEC keys
and DS records stay the same. Look for these direct answers after the
nodes catch up.

| Node | Before the move | After the move | After moving back |
| --- | --- | --- | --- |
| Sender's own node | Serves the zone | REFUSED | Serves the zone |
| Shared node | Serves the zone | Serves the zone | Serves the zone |
| Recipient's own node | REFUSED | Serves the zone | REFUSED |

The test also adds `new.example.com` as the recipient and checks that
both the shared and recipient nodes answer it. The shared node is sampled
at specific points. The test cannot establish uninterrupted service
between samples.

### Recover from a failed SQLite write

```sh
just e2e-pg
just e2e --test sync_limits -- --exact stuck_node_backs_off_and_keeps_beating
```

The [fixture](crates/miggidns-e2e/tests/sync_limits.rs) waits for the
original A answer, holds an exclusive SQLite write transaction and adds
`stuck.example.com` through the API. After the [busy timeout](crates/miggidns-node/src/db/schema.rs),
the [sync client](crates/miggidns-node/src/sync.rs) ends the failed
session and retries with backoff. The test observes a retry delay of at
least three seconds while heartbeat gaps remain below four seconds with a
one-second heartbeat interval. Once the lock is released the node must
answer `192.0.2.3` within 30 seconds. This exercises write contention.
Disk exhaustion and power loss remain unverified.

## Other paths that change an answer

**Standalone edits.** [Command dispatch](crates/miggidns-node/src/main.rs)
opens a [Store](crates/miggidns-node/src/standalone.rs) for writes. The
file lock spans checks and mutation. One edit goes through the same
SQLite applier used by sync. The running node watches `data_version`,
builds the index in one read transaction and swaps it into service. See
[`failed_replacement_preserves_export_after_reopen`](crates/miggidns-node/src/standalone/tests.rs)
and [`records_follow_the_commands`](crates/miggidns-e2e/tests/standalone.rs).

**Health decisions.** A [node](crates/miggidns-node/src/health.rs)
sets its initial view on the first success or after the configured number
of consecutive failures. To change its view, the node must then see
the configured number of consecutive results that disagree with it.
The [control plane](crates/miggidns-cp/src/health.rs) combines fresh
views, excludes old targets and treats a tie as healthy. With no decision
it retains the previous state. Nodes use the distributed decision for
answers and fail open when all members are unhealthy. See
`view_flips_after_threshold_in_a_row` and `majority_decides` in those
modules and [`failover_across_nodes`](crates/miggidns-e2e/tests/health.rs).

## Compatibility and release checks

| Boundary | Check before changing it |
| --- | --- |
| PostgreSQL | Append [migrations](crates/miggidns-cp/src/db/migration.rs). The [release guard](scripts/check-migrations.sh) protects released definitions. [Startup tests](crates/miggidns-e2e/tests/start.rs) compare fresh and upgraded schemas. |
| SQLite | Keep older files readable. [Schema setup](crates/miggidns-node/src/db/schema.rs) clears the sync position when an upgrade needs a fresh snapshot. See [`index_reads_every_schema` and `upgrade_forgets_the_sync_position`](crates/miggidns-node/src/db/tests.rs). |
| gRPC | Keep field numbers stable in [dns.proto](proto/dns.proto) and check both [sender](crates/miggidns-cp/src/grpc.rs) and [receiver](crates/miggidns-node/src/sync.rs). [Multipart tests](crates/miggidns-e2e/tests/sync_limits.rs) use a matching pair of builds. Mixed-release interoperability remains unverified. |
| HTTP | Keep the [API crate](crates/miggidns-api/Cargo.toml) independent of server crates. Check [JSON fixtures](crates/miggidns-api/src/types/tests.rs) and [client requests](crates/miggidns-api/src/client/tests.rs). |
| DNS | Compare [golden answers](crates/miggidns-node/golden/testdata/answers.txt) using the [golden test](crates/miggidns-e2e/tests/golden/main.rs). Review any intended wire change as described in [CONTRIBUTING.md](CONTRIBUTING.md). |

The [local revision test](scripts/test-node-revision.sh) checks how the
[node recipe](justfile) identifies changes to shared DNS code. Release
builds supply an explicit revision instead.

The [release workflow](.github/workflows/release.yml) calls [CI](.github/workflows/ci.yml)
for the tagged commit. Publishing depends on verification and both native
builds. Check the tag against the workspace version, both packaged binaries'
version output on each architecture, the build metadata, the eight expected
assets and their SHA-256 checksums. Local tests cannot establish that GitHub
enforced these dependencies or that both native musl builds ran. Verify
those in the hosted workflow before relying on the release.
