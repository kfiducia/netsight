#!/bin/sh
# Copy the netsight base (this repo's deployable files, as committed at HEAD) into <overlay>/base, for an
# overlay in another repo (your GitOps repo) to build on. Records the commit in base/VERSION.
#
#   scripts/vendor-base.sh <overlay dir>
#
# Run it from merged code (origin/main or a release tag): whatever HEAD is gets deployed.
# <overlay>/base is owned by this script: it is replaced wholesale on every run, so files deleted
# upstream disappear too. Keep your own files (site.toml, patches, volumes) in the overlay, never in base/.
set -eu
overlay=$(cd "${1:?usage: $0 <overlay dir>}" && pwd) || exit 1
dst="$overlay/base"
cd "$(dirname "$0")/.."
# Only replace a base/ this script wrote: its VERSION starts with a full commit SHA.
if [ -e "$dst" ] && ! grep -Eq '^[0-9a-f]{40} ' "$dst/VERSION" 2>/dev/null; then
	echo "$dst exists but isn't a vendored netsight base (no VERSION with a commit): refusing to replace it" >&2
	exit 1
fi
rev=$(git rev-parse HEAD)
if [ -n "$(git status --porcelain)" ]; then
	echo "warning: uncommitted changes here are NOT vendored (files come from HEAD $rev)" >&2
fi
if git fetch -q origin main 2>/dev/null && ! git merge-base --is-ancestor "$rev" origin/main; then
	echo "warning: HEAD $rev is not on origin/main: you are vendoring unmerged code" >&2
fi
tmp="$overlay/.base.tmp.$$"
trap 'rm -rf "$tmp"' EXIT
rm -rf "$tmp"
mkdir "$tmp"
# Only what the cluster needs (and the dashboards generator). Not tests, scripts, docs or examples.
# The list comes from HEAD itself, so staged or deleted-but-uncommitted files can't skew it.
git ls-tree -r --name-only HEAD |
	grep -v -E '^(README\.md|AGENTS\.md|CLAUDE\.md|\.gitignore|scripts/|tests/|example/|docs/)' |
	while IFS= read -r f; do
		mkdir -p "$tmp/$(dirname "$f")"
		git show "HEAD:$f" > "$tmp/$f"
	done
desc=$(git describe --tags --always "$rev" 2>/dev/null || echo "$rev")
printf '%s %s\n' "$rev" "$desc" > "$tmp/VERSION"
rm -rf "$dst"
mv "$tmp" "$dst"
echo "vendored netsight $desc into $dst"
