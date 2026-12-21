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
if [[ "$remote_tree" != "$tree" ]]; then
    echo "GitHub tree $remote_tree differs from local tree $tree" >&2
    exit 1
fi

actor="$GITHUB_ACTOR <$GITHUB_ACTOR_ID+$GITHUB_ACTOR@users.noreply.github.com>"
message=$(printf 'Release v%s\n\nRelease-Run: %s\nDCO-Certified-by: %s' "$VERSION" "$GITHUB_RUN_ID" "$actor")
sha=$(gh api "$repo/git/commits" -f message="$message" -f tree="$tree" -f "parents[]=$GITHUB_SHA" --jq .sha)
echo "Checking release commit $sha" >&2
gh api "$repo/commits/$sha" | jq -e --arg tree "$tree" --arg base "$GITHUB_SHA" --arg message "$message" '
    {
        author: .author.login,
        committer: .committer.login,
        signature: .commit.verification.reason,
        verified: .commit.verification.verified,
        message_matches: ((.commit.message | rtrimstr("\n")) == $message),
        tree_matches: (.commit.tree.sha == $tree),
        parent_matches: ([.parents[].sha] == [$base])
    } |
    if .author == "miggish[bot]" and .committer == "miggish[bot]" and
       .verified and .message_matches and .tree_matches and .parent_matches
    then true else error("Release verification failed: " + tojson) end' >/dev/null

git fetch --no-tags origin "$sha"
refs=("$sha:refs/tags/v$VERSION")
if [[ "$VERSION" != *-rc.* ]]; then refs+=("$sha:refs/heads/main"); fi
main=$(gh api "$repo/git/ref/heads/main" --jq .object.sha)
if [[ "$main" != "$GITHUB_SHA" ]]; then
    echo "Expected main at $GITHUB_SHA, found $main" >&2
    exit 1
fi
git push --atomic origin "${refs[@]}"
echo "Tagged v$VERSION at $sha. Follow the release workflow for publication." >> "$GITHUB_STEP_SUMMARY"
