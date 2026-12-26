#!/bin/sh
# Builds the proxy as the image has it: twice, the second time with what the
# first one counted while traffic went through it.
#
# usage: tools/optimised-build.sh [where to put the binary]
#        (target/optimised/porten unless told otherwise)
#
# A compiler has to guess which code runs often and which way a branch
# usually goes. Here it is told. The first build counts every call and
# every branch while tests/train.rs sends it the traffic a proxy sees; the
# second build is made with the counts, and lays out and inlines for what
# was really done. Measured 2026-11-24 with bench/run.sh: 20 to 29% less
# CPU per request on short answers over HTTP/1.1, HTTP/2 and HTTP/3, 18 to
# 25% on uploads, and nothing lost anywhere.
#
# It takes three times as long as `cargo build --release`, which builds the
# same proxy without any of this. It needs what that needs, and rustup, for
# the tool of the compiler's own LLVM that puts the counts together.
set -eu

cd "$(dirname "$0")/.."
out=${1:-target/optimised/porten}
# Absolute: the counting build writes its counts where it was told to when
# it was built, wherever it runs.
work=$(pwd)/target/optimised
host=$(rustc -vV | sed -n 's/^host: //p')

profdata=$(rustc --print sysroot)/lib/rustlib/$host/bin/llvm-profdata
[ -x "$profdata" ] || rustup component add llvm-tools
[ -x "$profdata" ] || { echo "no llvm-profdata at $profdata" >&2; exit 1; }

rm -rf "$work/counts" "$work/with-counts"
mkdir -p "$work/counts"

# With --target the flags reach the proxy and what it is made of, and not
# the build scripts, which run during the build and would count as well.
#
# This build is made as the second one is, the whole program optimised as
# one, though that is most of its time. Counts from a build without it do
# not fit the second: tried, and the result was no faster than the ordinary
# build, with nothing said about it.
echo "== the build that counts"
CARGO_TARGET_DIR=$work/counting RUSTFLAGS="${RUSTFLAGS:-} -Cprofile-generate=$work/counts" \
    cargo build --release --locked --target "$host"

# The counts are written when the proxy stops, which the training has it do.
echo "== traffic through it"
PORTEN_TRAIN=$work/counting/$host/release/porten \
    cargo test --locked --test train -- --ignored --nocapture
ls "$work/counts" | grep -q . || { echo "the proxy wrote no counts" >&2; exit 1; }

# Named by what is in it. Cargo builds again what was built with other
# flags, and does not look into a file that a flag names: under one name,
# what the proxy is made of would stay as built with the counts of an
# earlier day.
echo "== the counts"
"$profdata" merge -o "$work/counts.profdata" "$work/counts"
sum=$(cksum <"$work/counts.profdata" | tr -c '0-9\n' '-')
counts=$work/counts-$sum.profdata
mv "$work/counts.profdata" "$counts"
ls -l "$counts"

echo "== the build made with them"
CARGO_TARGET_DIR=$work/with-counts RUSTFLAGS="${RUSTFLAGS:-} -Cprofile-use=$counts" \
    cargo build --release --locked --target "$host"

mkdir -p "$(dirname "$out")"
cp "$work/with-counts/$host/release/porten" "$out"
# Nothing of these is of use to the next build.
rm -rf "$work/counts" "$work/with-counts" "$counts"
echo "== $out"
