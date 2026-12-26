#!/bin/sh
# upstream.sh : what Pingora has done since Porten took its code over.
#
# The crates in crates/ were Pingora 0.9.1 (FORK.md). Pingora goes on, and
# what it fixes is not Porten's until someone brings it here: its fixes for
# security reach its main branch weeks before an advisory names them, as
# commits like any other. FORK.md has a line for every commit of its main
# branch since the one both 0.9.1 and main come from, saying what was done
# about it.
#
#   tools/upstream.sh new          the commits FORK.md has no line for yet,
#                                  oldest first; exits 1 if there are any
#   tools/upstream.sh patch <sha>  that commit as a patch for this tree:
#                                  Porten's paths and crate names in place
#                                  of Pingora's, to try with
#                                      git apply --3way --exclude=Cargo.toml \
#                                        --exclude='pingora-http-parser/*' \
#                                        --exclude='*/examples/*' --exclude='*/benches/*'
#                                  What the commit does to Pingora's own
#                                  Cargo.toml and to pingora-http-parser is
#                                  in the patch under Pingora's paths, to
#                                  read: left out by the first two excludes,
#                                  or it would land on Porten's Cargo.toml.
#   tools/upstream.sh names        Pingora's names to Porten's, stdin to stdout
#
# It reads Pingora's repository from $PORTEN_UPSTREAM, a clone that is
# fetched, or makes a clone without the files' contents for the time it runs.
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
url=https://github.com/cloudflare/pingora
# Where 0.9.1 and main part: the commit that 0.9.0 was released from.
base=702f6901
# The crates Porten took and still has, by Pingora's names; `pingora` itself
# is porten-base. pingora-ketama was taken and then removed (FORK.md): a
# commit that touches only it is not listed.
taken="pingora pingora-cache pingora-core pingora-error pingora-header-serde
pingora-http pingora-load-balancing pingora-lru pingora-pool
pingora-proxy pingora-runtime pingora-rustls pingora-timeout"
# What a commit must touch to be listed: those, the workspace's manifest,
# which has the versions of what they depend on, and the HTTP/1 parser that
# Pingora's main has put in a crate of its own since, which Porten does not
# have yet.
watched="$taken Cargo.toml pingora-http-parser"

# `pingora-core` to `porten-core`, `pingora_core` to `porten_core`, the crate
# `pingora` to `porten_base`, a path in a patch to where it is here. URLs
# stay as they are, and so do the crates Porten did not take.
names() {
    perl -pe '
        BEGIN { $n = qr/cache|core|error|header[-_]serde|http|ketama|load[-_]balancing|lru|pool|proxy|runtime|rustls|timeout/ }
        s{(https?://\S+)|(?<![\w-])pingora([-_])($n)(?![\w-])}{ defined $1 ? $1 : "porten$2$3" }ge;
        s{(https?://\S+)|(?<![\w:])pingora::}{ defined $1 ? $1 : "porten_base::" }ge;
        s{\b(extern crate|use) pingora;}{$1 porten_base;}g;
        if (/^(diff --git|---|\+\+\+|rename (from|to)) /) {
            s{(^|[ ])([ab]/)?pingora/}{$1 . ($2 // "") . "crates/porten-base/"}ge;
            s{(^|[ ])([ab]/)?porten-}{$1 . ($2 // "") . "crates/porten-"}ge;
        }'
}

upstream() {
    if [ -n "${PORTEN_UPSTREAM:-}" ]; then
        git -C "$PORTEN_UPSTREAM" fetch -q origin
        up=$PORTEN_UPSTREAM
    else
        up=$(mktemp -d)
        trap 'rm -rf "$up"' EXIT
        git clone -q --filter=blob:none --no-checkout "$url" "$up"
    fi
}

case "${1:-}" in
names)
    names
    ;;
new)
    upstream
    found=0
    # Into a variable first: a `git log` that fails must fail this, and not
    # look like a main without commits.
    # shellcheck disable=SC2086
    list=$(git -C "$up" log --reverse --format=%H "$base..origin/main" -- $watched)
    [ -n "$list" ] || { echo "no commit of Pingora's main since $base: that cannot be" >&2; exit 2; }
    for sha in $list; do
        short=$(printf %s "$sha" | cut -c1-7)
        if ! grep -q "^| \`$short\`" "$repo/FORK.md"; then
            [ "$found" = 1 ] || echo "Pingora's main has commits that FORK.md says nothing about yet:"
            found=1
            git -C "$up" log -1 --format="  $short %cs %s" "$sha"
        fi
    done
    if [ "$found" = 1 ]; then
        echo "Read each one (tools/upstream.sh patch <sha>), and give it a line in FORK.md: ported, not needed and why, or open."
        exit 1
    fi
    echo "FORK.md has a line for every commit of Pingora's main that touches what Porten took."
    open=$(grep -c '^| `[0-9a-f]\{7\}` .*| open |$' "$repo/FORK.md" || true)
    if [ "$open" -gt 0 ]; then
        echo "::warning::$open of them are still open in FORK.md: not looked at, or still to bring here"
    fi
    ;;
patch)
    [ -n "${2:-}" ] || { echo "which commit?" >&2; exit 2; }
    upstream
    # In two steps: a commit that is not there must fail this, and not give
    # an empty patch. `<sha>^!` is that commit and no other: with `-1` and
    # paths, git gives the nearest commit before it that touches them.
    # shellcheck disable=SC2086
    patch=$(git -C "$up" format-patch --stdout "$2^!" -- $watched)
    [ -n "$patch" ] || { echo "$2 touches nothing that Porten took or watches" >&2; exit 1; }
    printf '%s\n' "$patch" | names
    ;;
*)
    # The comment at the top of this file, whatever its length.
    awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
    exit 2
    ;;
esac
