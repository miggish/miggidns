# Contributing to miggiDNS

Issues and pull requests are welcome. For a larger change, open an issue
first, so we can agree on the approach before you put work into it.

Report security problems privately, as [SECURITY.md](SECURITY.md) describes,
not in an issue.

## Set up

You need:

- Rust (stable), and nightly for `rustfmt` (`rustfmt.toml` uses nightly
  options; CI uses `nightly-2026-11-29`):
  `rustup toolchain install nightly --component rustfmt`
- `protoc` (the `protobuf-compiler` package)
- [just](https://github.com/casey/just)
- for the end-to-end tests: Docker (for PostgreSQL), BIND's `dig`, `delv` and
  `nsupdate` (`bind9-dnsutils` on Debian and Ubuntu), and `openssl`

## Identify a node build

`just node` prints the version and SHA-256 checksum. The revision is the
short Git commit with `-dirty` appended for staged, unstaged or untracked
changes under `crates/miggidns-node`, `crates/miggidns-dns` or `proto`,
or changes to the workspace `Cargo.toml` or `Cargo.lock`.

A plain `cargo build` uses the short HEAD revision when available and
does not check for local changes. Set `MIGGIDNS_REVISION` to supply an
explicit revision, as the release workflow does.

## Check a change

```sh
just check   # rustfmt and clippy, warnings are errors
just test    # unit tests
just e2e-pg  # starts the PostgreSQL the end-to-end tests use (Docker)
just e2e     # end-to-end tests against the built binaries
```

CI runs the same on every pull request. A change in what the node answers
can change the recorded answers of `just golden`; if it is meant, record them
again with `MIGGIDNS_WRITE_GOLDEN=1 just golden` and include the diff of
`crates/miggidns-node/golden/testdata/answers.txt` in the pull request.

## Code and docs

[ARCHITECTURE.md](ARCHITECTURE.md) maps storage and sync boundaries to their tests.
It includes walkthroughs for a zone move and a failed sync.

- Add or change tests with the code they cover.
- Comments describe what the code does and why, not how it came to be.
- The documentation in [docs/](docs) is built into
  [docs.miggi.sh/miggidns](https://docs.miggi.sh/miggidns). Update the page
  when you change behaviour it describes.

## Sign your commits off (DCO)

Every commit in a pull request needs a sign-off. With it you certify the
[Developer Certificate of Origin](https://developercertificate.org): that you
wrote the change, or otherwise have the right to submit it under this
project's license. `git commit -s` adds the line from your git name and
email:

```
Signed-off-by: Your Name <you@example.com>
```

The name and email must match the commit's author. A check on the pull
request (the DCO app) shows commits without one. To add it afterwards:

```sh
git commit --amend -s --no-edit          # the last commit
git rebase --signoff main                # every commit of the branch
git push --force-with-lease
```

`-s` is not `-S`: the sign-off is a line in the message, not a
cryptographic signature.

## License

Contributions are licensed under the
[GNU Affero General Public License v3.0](LICENSE) (`AGPL-3.0-only`), as the
rest of miggiDNS. Contributions to `crates/miggidns-api` are licensed under
`MIT OR Apache-2.0`, as that crate.

## Database migrations

Append new migrations to the end of the list and put their implementations
after the last migration, before the test module. Run `bash scripts/check-migrations.sh`
to compare the released Rust definitions and both SQL baselines against
their recorded SHA-256 checksums. The check includes formatting and comments.
Keep the existing checksums when adding a migration. When preparing a release
that adds migrations, verify the existing boundary first, then extend the
script's registration and implementation boundaries to the new last migration
and record the checksum of the extended section.

## Node performance diagnostics

Run these on an idle machine with the same Rust toolchain, test profile and
temporary filesystem for each comparison. Record the revision and local
changes. Compare the spread across runs before interpreting a difference.

```sh
for run in 1 2 3; do
  cargo test --locked -p miggidns-node baseline_ -- --ignored --nocapture --test-threads=1 || exit 1
  cargo test --locked -p miggidns-node size_report -- --ignored --nocapture || exit 1
done
```

One worker measures each operation with a monotonic clock. The answer
cases call the UDP handler directly with statistics enabled and a reused
buffer. Each repeats one question 1,000 times to warm up and 20,000 times
for measurement. The signed A case requests DNSSEC and exercises the warm
signature cache. The AAAA case uses a pool with two addresses.

Sync measures local SQLite apply and engine rebuild for a 1,000-record
snapshot and a single changed address in that zone. Each uses 10 warm-ups
and 100 samples. Both diagnostics report operations per second and nearest
rank p50 and p99 in nanoseconds. Network transport is outside the timings.
The size report estimates retained zone heap for 100,000 mixed records.
It excludes allocator overhead and temporary allocations during loading.

## Publish a release

For local release tests, run `python3 scripts/test-prepare-release.py` with
Python 3.11 or later, Bash and `jq`. The tests simulate Git and GitHub writes.

Open **Actions → Trigger Release → Run workflow** on `main`. Choose
**Stable** or **Release Candidate** and a bump. The defaults are Stable,
Patch and dry run off. From `0.2.2`, Patch targets `0.2.3`, Minor targets
`0.3.0` and Major targets `1.0.0`.

Start with **Dry run**. Review the source SHA, manifest and lockfile diff,
previous candidate's source and check results in the job summaries.
Locked Cargo metadata and CI run on the proposed version. A dry run ends
there without requesting an App token or updating refs.

Candidates leave main unchanged. A patch candidate from `0.2.2` gets
`v0.2.3-rc.1`, then one above the highest existing candidate number.
Stable uses the selected main commit and retests it, even if main moved
since the last candidate. Review intervening changes before dispatch.
A higher existing release target blocks a lower one.

For a real run, explicitly certify the version change under the DCO.
The only exception to the author sign-off rule is the automated version
commit limited to `Cargo.toml` and `Cargo.lock`. GitHub signs it with
`miggish[bot]` as author and GitHub (`web-flow`) as committer.
The separate `DCO-Certified-by`
trailer records your login and GitHub noreply address, and `Release-Run`
identifies the dispatch. The workflow verifies the identity, signature,
message, parent and tree before pushing. Stable updates main and the tag
atomically. If main moves, review the new source before dispatching again.

Install the App on `miggish/miggidns` with Contents read/write and configure
the `MIGGI_BOT_CLIENT_ID` variable and `MIGGI_BOT_PRIVATE_KEY` secret.
Before the first stable release, validate a dry run and a controlled RC.
Check the commit badge and trailers, tag SHA, both architectures, checksums
and that `releases/latest/download/` still serves the stable assets.

Follow **release** for the tag. It reruns CI and packages both architectures
before publishing. RCs are prereleases excluded from latest. If a push
response is lost, check the tag first. If absent and main is unchanged,
retry the failed trigger job. Once tagged, retry failed jobs in **release**
on that tag only. Inspect and remove any incomplete draft left by a failed
upload before retrying. A fresh dispatch can allocate another version.

## Verify release assets without publishing

Push the candidate commit to a branch named `release-check/vX.Y.Z`, using
the workspace version. The release workflow runs CI, builds on both native
architectures and uploads the verified files as the `release-assets`
artifact. Only a version tag can run the publication job.

To test the failure path, use a check branch with a deliberately mismatched
version. The version check must fail and packaging and publication must be
skipped. Never use a tag for this test.
