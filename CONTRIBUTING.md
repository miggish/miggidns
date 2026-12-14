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

`just e2e-gw` needs the API gateway of the hosted service, which is not part
of this repository. You do not need to run it.

## Code and docs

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
