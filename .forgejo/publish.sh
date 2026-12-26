#!/bin/sh
# Pushes main to its public home on GitHub, once it has passed: what the
# last job of workflows/ci.yml does. What is there cannot be taken back, and
# nobody looks at it in between, so this looks first:
#
# - main on GitHub is a commit that this one builds on. Nothing is ever
#   forced: a commit made on GitHub has to be brought into main here.
# - This one has no beginning that GitHub's does not have. The history from
#   before Porten was published has one of its own, and a branch cut from it
#   would bring all of it along.
# - No private word is in what the new commits put in, what they say and who
#   made them (tools/private-words.sh).
#
# What is refused is in main here already, and refused again with every
# later commit, until main is made without it. So the words are looked for
# before the push, of a branch and of a merge into main, and a merge is made
# with git: the button of the lab's Forgejo writes the lab's address into it.
#
# It needs two secrets: GH_PUSH_TOKEN, a token of GitHub's that may write the
# contents and the workflows of that one repository, and PRIVATE_WORDS, the
# list of words, one a line.
set -eu

public=${PUBLIC:-https://github.com/avantexa/porten.git}

die() {
    echo "::error::not published: $*"
    exit 1
}

[ -n "${GH_PUSH_TOKEN:-}" ] || die "the secret GH_PUSH_TOKEN is not set"
[ -n "${PRIVATE_WORDS:-}" ] || die "the secret PRIVATE_WORDS is not set"

# The workflow has git take any certificate, for the lab's own CA. Here that
# would hand the token to whoever answers as GitHub. Set to nothing it still
# counts as set.
unset GIT_SSL_NO_VERIFY

commit=$(git rev-parse HEAD)
git fetch -q "$public" refs/heads/main || die "GitHub's main cannot be had"
there=$(git rev-parse FETCH_HEAD)

# A later commit was faster, or this job is run again.
if git merge-base --is-ancestor "$commit" "$there"; then
    echo "GitHub has $commit already: its main is at $there"
    exit 0
fi
git merge-base --is-ancestor "$there" "$commit" ||
    die "GitHub's main is at $there, which $commit does not build on"

ours=$(git rev-list --max-parents=0 "$commit")
theirs=$(git rev-list --max-parents=0 "$there")
[ -n "$ours" ] && [ "$ours" = "$theirs" ] ||
    die "$commit brings in a history that begins elsewhere than GitHub's"

words=$(mktemp)
trap 'rm -f "$words"' EXIT
printf '%s\n' "$PRIVATE_WORDS" >"$words"
PORTEN_PRIVATE_WORDS=$words tools/private-words.sh "$commit" "$there" ||
    die "a private word is in it, or could not be looked for"

echo "== new on GitHub:"
git log --format='%h %an: %s' "$there..$commit"

# The token goes to git by a helper, so that it is in no address and no
# command line. The buffer holds the whole push: a larger one is sent in
# pieces, which GitHub has answered with a 401.
# shellcheck disable=SC2016 # the helper's shell is to read the token
git -c http.postBuffer=33554432 -c credential.helper= \
    -c 'credential.helper=!f() { echo username=x-access-token; echo "password=$GH_PUSH_TOKEN"; }; f' \
    push "$public" "$commit:refs/heads/main" || die "GitHub did not take the push"
