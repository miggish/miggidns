#!/usr/bin/env bash
# GitHub signs the detached App commit. Only expose it after checking the
# exact tree, identity, certification and parent against the tested plan.
set -euo pipefail
repo="repos/$GITHUB_REPOSITORY"
gh auth setup-git
git add -- Cargo.toml Cargo.lock
tree=$(git write-tree)
remote_tree=$(jq -n --arg base "$(git rev-parse 'HEAD^{tree}')" \
    --rawfile manifest Cargo.toml --rawfile lock Cargo.lock '
    {base_tree:$base, tree:[
        {path:"Cargo.toml",mode:"100644",type:"blob",content:$manifest},
        {path:"Cargo.lock",mode:"100644",type:"blob",content:$lock}
    ]}' | gh api "$repo/git/trees" --input - --jq .sha)
test "$remote_tree" = "$tree"

actor="$GITHUB_ACTOR <$GITHUB_ACTOR_ID+$GITHUB_ACTOR@users.noreply.github.com>"
message=$(printf 'Release v%s\n\nRelease-Run: %s\nDCO-Certified-by: %s' "$VERSION" "$GITHUB_RUN_ID" "$actor")
sha=$(gh api "$repo/git/commits" -f message="$message" -f tree="$tree" -f "parents[]=$GITHUB_SHA" --jq .sha)
gh api "$repo/commits/$sha" | jq -e --arg tree "$tree" --arg base "$GITHUB_SHA" --arg message "$message" '
    .author.login == "miggish[bot]" and .committer.login == "miggish[bot]" and
    .commit.verification.verified and .commit.message == $message and
    .commit.tree.sha == $tree and [.parents[].sha] == [$base]' >/dev/null

git fetch --no-tags origin "$sha"
refs=("$sha:refs/tags/v$VERSION")
if [[ "$VERSION" != *-rc.* ]]; then refs+=("$sha:refs/heads/main"); fi
test "$(gh api "$repo/git/ref/heads/main" --jq .object.sha)" = "$GITHUB_SHA"
git push --atomic origin "${refs[@]}"
echo "Tagged v$VERSION at $sha. Follow the release workflow for publication." >> "$GITHUB_STEP_SUMMARY"
