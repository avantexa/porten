#!/bin/sh
# Says where a word that is not to be published is about to be: the names
# and addresses of the machines Porten is developed on, and of who develops
# it. Every commit of this repository is public, so this is run before a
# push.
#
#   tools/private-words.sh [<commit> [<base>]]      HEAD unless a commit is given
#
# Looked through are the files of the commit and their names. With a base,
# such as origin/main, also what the commits since it say and who they say
# made them, and the name of the branch that is checked out.
#
# The words are extended regular expressions, one a line, in
# $PORTEN_PRIVATE_WORDS or ~/.config/porten/private-words: they are kept out
# of the tree, which would publish them. Lines that begin with # are passed
# over. Capitals and small letters are the same.
#
# It ends with 0 when nothing was found, 1 when something was, and 2 when it
# could not look: no words, or one that is no regular expression.
set -eu

words=${PORTEN_PRIVATE_WORDS:-$HOME/.config/porten/private-words}
list=$(mktemp)
trap 'rm -f "$list"' EXIT
grep -v -e '^#' -e '^[[:space:]]*$' "$words" >"$list" 2>/dev/null || true
[ -s "$list" ] || {
    echo "private-words: no words to look for in $words" >&2
    exit 2
}
cd "$(git rev-parse --show-toplevel)"
commit=$(git rev-parse --verify "${1:-HEAD}^{commit}")
base=${2:+$(git rev-parse --verify "$2^{commit}")}

# look <what it is> <command>...: runs the command and prints the lines of
# what it says that hold a word, with what it is before them. Not at the
# end of a pipe, where a shell would keep what was found to itself. grep
# ends with 1 when no line holds a word, and with more when it could not
# look.
found=0
said=$(mktemp)
shown=$(mktemp)
at=$(mktemp)
trap 'rm -f "$list" "$said" "$shown" "$at"' EXIT
which_lines() {
    status=0
    grep -n -i -E -f "$list" "$said" >"$at" || status=$?
    [ "$status" -le 1 ] || {
        echo "private-words: a line of $words is no regular expression" >&2
        exit 2
    }
}
look() {
    what=$1
    shift
    "$@" >"$said"
    which_lines
    [ ! -s "$at" ] || {
        LC_ALL=C sed "s|^[0-9]*:|$what: |" "$at"
        found=1
    }
}

# The files: every line of each that is text. Every line is read by the
# one grep, the files' too: git's own takes some expressions another way,
# and would pass over a word that this one finds. And it is read as it
# stands in the file, so that a ^ in a word means the start of that line:
# where it is, its file and number, is said by the same list made a second
# time with those before each line. Lock files hold checksums, in which any
# short word turns up by chance.
every_line() {
    status=0
    git grep -I "$@" -e '' "$commit" -- ':(top)' ':(top,exclude,glob)**/Cargo.lock' || status=$?
    [ "$status" = 0 ] || {
        echo "private-words: the files of $commit could not be read" >&2
        exit 2
    }
}
every_line -h >"$said"
every_line -n >"$shown"
[ "$(wc -l <"$said")" = "$(wc -l <"$shown")" ] || {
    echo "private-words: the files of $commit were read two ways" >&2
    exit 2
}
which_lines
[ ! -s "$at" ] || {
    LC_ALL=C awk -F: 'NR == FNR { hit[$1] = 1; next } FNR in hit' "$at" "$shown" | LC_ALL=C sed "s/^$commit://"
    found=1
}
look "the name of a file" git ls-tree -r --name-only "$commit"
if [ -n "$base" ]; then
    look "who made a commit" git log --format='%h %an <%ae>, %cn <%ce>' "$base..$commit"
    look "what a commit says" git log --format='%h %B' "$base..$commit"
    look "the name of the branch" git rev-parse --abbrev-ref HEAD
fi

[ "$found" = 0 ] || {
    echo "private-words: the lines above hold a word that is not to be published" >&2
    exit 1
}
echo "private-words: nothing found in $(git ls-tree -r --name-only "$commit" | wc -l | tr -d ' ') files${base:+ and $(git rev-list --count "$base..$commit") commits}"
