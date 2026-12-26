#!/bin/sh
# What CI made of a commit, asked of a Forgejo (or Gitea): the state of the
# whole, then each job's.
#
#   tools/ci-status.sh [<commit>]      HEAD unless one is given
#
# The forge is $PORTEN_CI_FORGE, or what ~/.config/porten/forge says: its
# host, with a port if it has one of its own. The token is $PORTEN_CI_TOKEN,
# or what ~/.config/porten/forgejo-token holds: one that may read the
# repository. It is sent to that host and no other, whatever `origin`
# names, and `origin` has to name that host: of it only the repository is
# taken. The host's certificate is not checked, for a forge that serves one
# of an authority of its own.
set -eu

first() {
    head -n 1 "$1" 2>/dev/null | tr -d '[:space:]' || true
}
die() {
    echo "ci-status: $*" >&2
    exit 1
}

commit=$(git rev-parse --verify "${1:-HEAD}^{commit}")
forge=${PORTEN_CI_FORGE:-$(first "$HOME/.config/porten/forge")}
# Written as an address, it is still the host that is meant.
forge=${forge#*://}
forge=$(printf '%s' "${forge%/}" | tr '[:upper:]' '[:lower:]')
[ -n "$forge" ] || die "no forge: set PORTEN_CI_FORGE, or write its host into ~/.config/porten/forge"
token=${PORTEN_CI_TOKEN:-$(first "$HOME/.config/porten/forgejo-token")}
[ -n "$token" ] || die "no token: set PORTEN_CI_TOKEN, or write one into ~/.config/porten/forgejo-token"

# ssh://git@host:2222/owner/repo.git, https://host/owner/repo.git and
# git@host:owner/repo.git all name a host and a repository. An address with
# :// can have a port after the host, which for ssh is not the forge's; the
# short form has none, and what follows its colon is the repository.
url=$(git remote get-url origin)
case "$url" in
    *://*)
        rest=${url#*://}
        rest=${rest#*@}
        host=${rest%%/*}
        host=${host%%:*}
        repo=${rest#*/}
        ;;
    *)
        rest=${url#*@}
        host=${rest%%:*}
        repo=${rest#*:}
        ;;
esac
host=$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')
repo=$(printf '%s\n' "$repo" | sed -E 's#/+$##; s#\.git$##')
[ "$host" = "${forge%%:*}" ] || die "origin is at $host, and the forge is ${forge%%:*}"
[ -n "$repo" ] || die "origin names no repository: $url"

answer=$(curl -sfk --max-time 30 -H "Authorization: token $token" \
    "https://$forge/api/v1/repos/$repo/commits/$commit/status") ||
    die "$forge did not answer for $repo at $commit"
printf '%s' "$answer" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print(d.get("state") or "nothing yet")
for s in d.get("statuses") or []:
    said = s.get("description")
    print("  %s: %s%s" % (s.get("context"), s.get("status") or s.get("state"), ", " + said if said else ""))
'
