#!/bin/sh
# Says where a word that is not to be published is about to be: the names
# and addresses of the machines Porten is developed on, and of who develops
# it. Every commit of this repository is public, so this is run before a
# push.
#
#   tools/private-words.sh [<commit> [<base>]]      HEAD unless a commit is given
#
# Looked through are the files of the commit and their names; of a link,
# where it leads. With a base, such as origin/main, also all that the commits
# since it put in, though a later one took it out again: a push publishes
# each of them. And what they say, who they say made them, and the name of
# the branch that is checked out. Not looked through: what git takes for
# binary, and Cargo.lock. In THIRD-PARTY-LICENSES one thing is passed over,
# the "@gmail[.]com" of an address: licences name their authors with theirs,
# and a list may well have that word for an address of one's own. What stands
# before it is looked through.
#
# The words are extended regular expressions, one a line, in
# $PORTEN_PRIVATE_WORDS or ~/.config/porten/private-words: they are kept out
# of the tree, which would publish them. Lines that begin with # are passed
# over. Capitals and small letters are the same, from A to Z.
#
# It ends with 0 when nothing was found, 1 when something was, and 2 when it
# could not look: no words, or one that is no regular expression.
set -eu
# Bytes are bytes: in another locale the Mac's tr, grep and awk stop at, or
# pass over, what is not in that locale's encoding.
LC_ALL=C
export LC_ALL

words=${PORTEN_PRIVATE_WORDS:-$HOME/.config/porten/private-words}
list=$(mktemp)
trap 'rm -f "$list"' EXIT
# A list with the line ends of Windows would find nothing.
tr -d '\r' 2>/dev/null <"$words" | grep -v -e '^#' -e '^[[:space:]]*$' >"$list" || true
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
objects=$(mktemp)
blobs=$(mktemp)
less=$(mktemp)
trap 'rm -f "$list" "$said" "$shown" "$at" "$objects" "$blobs" "$less"' EXIT
which_lines() {
    # -a: a zero byte anywhere in it, and GNU grep takes all of it for
    # binary, prints no line and is content. Its answer is what counts.
    status=0
    grep -a -n -i -E -f "$list" "$said" >"$at" || status=$?
    [ "$status" -le 1 ] || {
        echo "private-words: a line of $words is no regular expression" >&2
        exit 2
    }
    [ "$status" = 1 ] || found=1
}
look() {
    what=$1
    shift
    "$@" >"$said"
    which_lines
    sed "s|^[0-9]*:|$what: |" "$at"
}

# The contents that $blobs has, each by its name in git and with its path:
# every line of each that is text. They are asked for by those names since
# git's grep of a commit passes over links, and over what .gitattributes
# calls binary. Every line is read by the one grep, the files' too: git's own
# takes some expressions another way, and would pass over a word that this
# one finds. And it is read as it stands in the file, so that a ^ in a word
# means the start of that line: where it is, its file and number, is said by
# the same list made a second time with those before each line.
every_line() {
    status=0
    # git's grep ends with 1 when none of them has a line of text, and with
    # more when it could not read one: xargs makes the two the same.
    cut -d' ' -f1 "$blobs" |
        xargs sh -c 'git grep -I "$0" -e "" "$@" || [ $? = 1 ]' "$1" || status=$?
    [ "$status" = 0 ] || {
        echo "private-words: the files of $commit could not be read" >&2
        exit 2
    }
}
look_in_blobs() {
    [ -s "$blobs" ] || return 0
    every_line -h >"$said"
    every_line -n >"$shown"
    [ "$(wc -l <"$said")" = "$(wc -l <"$shown")" ] || {
        echo "private-words: the files of $commit were read two ways" >&2
        exit 2
    }
    # The two lists have the same lines in the same places. Zero bytes are made
    # spaces first: the Mac's awk takes one for the end of the line.
    tr '\000' ' ' <"$said" >"$less"
    awk '
        FILENAME == ARGV[1] { if (substr($0, index($0, " ") + 1) == "THIRD-PARTY-LICENSES") theirs[$1] = 1; next }
        FILENAME == ARGV[2] { if (substr($0, 1, index($0, ":") - 1) in theirs) at[FNR] = 1; next }
        FNR in at { gsub(/@[Gg][Mm][Aa][Ii][Ll][.][Cc][Oo][Mm]/, "@") }
        { print }
    ' "$blobs" "$shown" "$less" >"$said"
    which_lines
    [ -s "$at" ] || return 0
    awk -v what="$1" '
        FILENAME == ARGV[1] { oid = $1; sub(/^[^ ]* /, ""); path[oid] = $0; next }
        FILENAME == ARGV[2] { split($0, a, ":"); hit[a[1]] = 1; next }
        FNR in hit { i = index($0, ":"); print what path[substr($0, 1, i - 1)] substr($0, i) }
    ' "$blobs" "$at" "$shown"
}

# Lock files hold checksums, in which any short word turns up by chance.
git -c core.quotePath=false ls-tree -r "$commit" >"$objects"
awk '$2 == "blob" {
    oid = $3
    sub(/^[^\t]*\t/, "")
    if ($0 !~ /^(.*\/)?Cargo\.lock$/ && !(oid in seen)) { seen[oid] = 1; print oid " " $0 }
}' "$objects" >"$blobs"
[ -s "$blobs" ] || {
    echo "private-words: $commit has no files" >&2
    exit 2
}
look_in_blobs ""
look "the name of a file" git -c core.quotePath=false ls-tree -r --name-only "$commit"

if [ -n "$base" ]; then
    # What each of these commits put in, under each name it had, less what
    # was read above. A merge is held to all of its parents.
    cp "$blobs" "$objects"
    git -c core.quotePath=false log -m --no-renames --diff-filter=d --raw --no-abbrev --format= \
        "$base..$commit" >"$shown"
    awk 'NR == FNR { seen[$1] = 1; next }
        /^:/ && $2 != "160000" {
            oid = $4
            sub(/^[^\t]*\t/, "")
            if ($0 !~ /^(.*\/)?Cargo\.lock$/ && !(oid in seen)) { seen[oid] = 1; print oid " " $0 }
        }
    ' "$objects" "$shown" >"$blobs"
    look_in_blobs "in a commit before the last: "
    look "the name of a file in one of the commits" \
        git -c core.quotePath=false log -m --no-renames --diff-filter=d --name-only --format= "$base..$commit"
    look "who made a commit" git log --format='%h %an <%ae>, %cn <%ce>' "$base..$commit"
    look "what a commit says" git log --format='%h %B' "$base..$commit"
    # All that git keeps of them: a merge of a signed tag has the tag in it.
    git rev-list "$base..$commit" >"$objects"
    look "in a commit as git has it" git cat-file --batch <"$objects"
    look "the name of the branch" git rev-parse --abbrev-ref HEAD
fi

[ "$found" = 0 ] || {
    echo "private-words: the lines above hold a word that is not to be published" >&2
    exit 1
}
echo "private-words: nothing found in $(git ls-tree -r --name-only "$commit" | wc -l | tr -d ' ') files${base:+ and $(git rev-list --count "$base..$commit") commits}"
