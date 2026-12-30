#!/bin/sh
# Tags a release and hands the tag to GitHub, where
# .github/workflows/release.yml builds and publishes it.
#
#   tools/release.sh v0.1.0
#
# It tags only what is there to be released: the tree is clean, HEAD is
# main as `origin` and as GitHub have it, the same commit in both,
# Cargo.toml says the version, and CHANGELOG.md has something under it. The
# tag is signed where git is set up to sign.
#
# GitHub is the remote named `github`, or the one $PORTEN_PUBLIC names.
set -eu

die() {
    echo "release: $*" >&2
    exit 1
}

tag=${1:?usage: tools/release.sh vX.Y.Z}
version=${tag#v}
echo "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' || die "a tag is like v1.2.3 or v1.2.3-rc.1, not $tag"
public=${PORTEN_PUBLIC:-github}
cd "$(dirname "$0")/.."

# The README's benchmark is one night's run, and nothing renews it: say
# which before anything else, while the release can still be put off.
ran=$(sed -n 's/.*bench\/README\.md#the-run-of-\([0-9-]*\).*/\1/p' README.md | head -n 1)
echo "release: the README's benchmark is the run of ${ran:-no day at all}; bench/readme.py writes another in" >&2 || true

[ -z "$(git status --porcelain)" ] || die "the tree has changes that are not committed"
said=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
[ "$said" = "$version" ] || die "Cargo.toml says $said"
awk -v want="## $version" '/^## / { on = ($0 == want || index($0, want " ") == 1); next } on' CHANGELOG.md |
    grep -q '[^[:space:]]' || die "CHANGELOG.md says nothing under ## $version"

head=$(git rev-parse HEAD)
git fetch -q origin main
[ "$head" = "$(git rev-parse FETCH_HEAD)" ] || die "HEAD is not origin's main"
there=$(git ls-remote "$public" refs/heads/main) || die "$public does not answer"
there=$(printf '%s' "$there" | cut -f1)
[ "$head" = "$there" ] || die "$public has main at ${there:-nothing}, and HEAD is $head"
tags=$(git ls-remote "$public" "refs/tags/$tag") || die "$public does not answer"
[ -z "$tags" ] || die "$public has a tag $tag already"
git rev-parse -q --verify "refs/tags/$tag" >/dev/null && die "there is a tag $tag here already"

if [ -n "$(git config --get user.signingkey || true)" ]; then
    git tag -s "$tag" -m "Porten $version" "$head"
else
    git tag -a "$tag" -m "Porten $version" "$head"
fi
# A tag that did not get there is taken back, so that this can be run again.
git push "$public" "refs/tags/$tag" || {
    git tag -d "$tag" >/dev/null
    die "$public did not take the tag: nothing is tagged"
}
git push origin "refs/tags/$tag" ||
    echo "release: origin did not take the tag, which $public has: git push origin refs/tags/$tag" >&2
echo "release: $tag is at $public: its build waits there for the release environment's reviewer"
