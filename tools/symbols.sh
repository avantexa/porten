#!/bin/sh
# symbols.sh [binary] : the names of everything in the proxy's binary, one a
# line, without the parts that change from build to build (addresses, the
# hash cargo gives each crate). Default: target/debug/porten, from where the
# script is called.
#
# For a change that only removes code nothing uses, the list is the same
# before and after. With the tree of main in ../main and this script's own
# tree as the branch:
#
#   (cd ../main && cargo build --locked) && tools/symbols.sh ../main/target/debug/porten > /tmp/before
#   cargo build --locked && tools/symbols.sh > /tmp/after
#   diff /tmp/before /tmp/after
#
# A debug build, because it does not inline: what nothing refers to is left
# out by the linker, and everything else has its name. A name that is gone
# without its code having been removed is a feature of a dependency that
# was turned off (FORK.md has the one that was found this way).
set -eu
bin=${1:-target/debug/porten}
if [ ! -f "$bin" ]; then
    echo "symbols.sh: there is no binary at $bin" >&2
    exit 1
fi
# What the compiler numbers for itself, and its local labels: on macOS
# these start with l or L (every other name there starts with _).
case "$(uname)" in
Darwin) own='^(l_|L|ltmp|GCC_except|_anon|l___unnamed|___unnamed)' ;;
*) own='^(\.L|anon\.|GCC_except|__unnamed|\$[a-z]\b)' ;;
esac
command -v c++filt >/dev/null || {
    echo "symbols.sh: c++filt is needed" >&2
    exit 1
}
list=$(nm "$bin")
if [ -z "$list" ]; then
    echo "symbols.sh: $bin has no names (stripped?)" >&2
    exit 1
fi
# The address and the letter for the kind go; then the hash of a crate, which
# c++filt writes as name[hash] on Linux and leaves in the names it does not
# take apart (Cs<hash>_), and the hash at the end of an older name.
printf '%s\n' "$list" | c++filt |
    sed -E 's/^ *[0-9a-f]* +[A-Za-z?-] //
        s/\[[0-9a-f]{8,16}\]//g
        s/::h[0-9a-f]{16}//g
        /^_+R/ s/Cs[0-9A-Za-z]+_/C_/g' |
    grep -v -E "$own" |
    sort -u
