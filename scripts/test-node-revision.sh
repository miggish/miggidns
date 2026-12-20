#!/usr/bin/env bash
# Exercise the release recipe in a temporary repository without a musl build.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp justfile "$tmp/"
cd "$tmp"
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
git init -q
mkdir -p crates/miggidns-dns/src crates/miggidns-node crates/miggidns-cp bin
source_file=crates/miggidns-dns/src/lib.rs
touch "$source_file" crates/miggidns-cp/build.rs
git add .
git -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm fixture --no-gpg-sign
rev=$(git rev-parse --short HEAD)

# Capture the revision passed to Cargo.
cat > bin/cargo <<'STUB'
#!/usr/bin/env bash
set -eu
printf '%s\n' "$MIGGIDNS_REVISION" > revision
STUB
chmod +x bin/cargo
export XDG_RUNTIME_DIR="$tmp" PATH="$tmp/bin:$PATH"

check_revision() {
    # Bash accepts --version and gives sha256sum a real file to read.
    just node_bin="$(command -v bash)" node >/dev/null
    if [[ $(<revision) != "$2" ]]; then
        echo "$1 expected $2, got $(<revision)" >&2
        exit 1
    fi
}

check_revision clean "$rev"
echo edit >> crates/miggidns-cp/build.rs
check_revision unrelated "$rev"
echo edit >> "$source_file"
check_revision unstaged "$rev-dirty"
git add "$source_file"
check_revision staged "$rev-dirty"
git restore --staged --worktree "$source_file"
touch crates/miggidns-dns/src/new.rs
git config status.showUntrackedFiles no
check_revision untracked "$rev-dirty"
