#!/bin/sh
# Builds what a release holds for one kind of machine, and packs it:
#
#   tools/release-build.sh <target> [<directory>]      dist/ unless one is given
#
#   x86_64-unknown-linux-gnu, aarch64-unknown-linux-gnu
#       on a machine of that kind: the trained build, as the image has it
#       (tools/optimised-build.sh), in a container whose C library is the
#       oldest that the binary is to run with, glibc 2.28: Debian 10, Ubuntu
#       20.04, RHEL 8 and what came after them.
#   any Linux target of Rust's that Debian has a compiler for, on another
#   kind of machine, such as armv7-unknown-linux-gnueabihf on x86-64
#       the ordinary release build, since the training has to run what it
#       trains, in a container of Debian 12: the binary needs glibc 2.36.
#
# What is left in the directory is porten-<version>-<target>.tar.gz: the
# binary, the licence, the README, and the licences of what is built into the
# binary. The version is Cargo.toml's, and the binary says it with the commit
# it was built from (`porten --version`).
#
# It needs Docker and nothing else: the compilers and Rust are fetched into
# the container, which is given a copy of the tree as git has it at HEAD,
# so that nothing of this machine goes into the binary but the kind of its
# processor. The tree must have nothing uncommitted.
#
#   RELEASE_RUST=1.101.0     the Rust to build with (stable unless said)
set -eu

# The containers, by digest: what a name pointed to when this was written.
OLD_GLIBC=almalinux:8@sha256:768bedc30fe0a536adb0a65d2eddb7caad364e514fbddd0ae9e026975f590342
CROSS=debian:12@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6

die() {
    echo "release-build: $*" >&2
    exit 1
}

if [ "${1:-}" != --inside ]; then
    target=${1:?usage: tools/release-build.sh <target> [<directory>]}
    cd "$(dirname "$0")/.."
    [ -z "$(git status --porcelain)" ] || die "the tree has changes that are not committed"
    commit=$(git rev-parse HEAD)
    version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
    [ -n "$version" ] || die "Cargo.toml names no version"
    out=${2:-dist}
    mkdir -p "$out"
    out=$(cd "$out" && pwd)

    case "$(uname -m)" in
        x86_64 | amd64) here=x86_64 ;;
        aarch64 | arm64) here=aarch64 ;;
        *) here=$(uname -m) ;;
    esac
    case "$target" in
        "$here"-unknown-linux-gnu) image=$OLD_GLIBC how=trained ;;
        *-linux-*) image=$CROSS how=cross ;;
        *) die "$target is no Linux target" ;;
    esac

    # The tree as git has it, and nothing that lies beside it.
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    tree=$tmp/tree
    mkdir "$tree"
    git archive -o "$tmp/tree.tar" "$commit"
    tar -xf "$tmp/tree.tar" -C "$tree"
    rm -f "$tmp/tree.tar"

    echo "== $target, $how, in $image"
    docker run --rm \
        -v "$tree:/tree:ro" -v "$out:/out" \
        -e PORTEN_COMMIT="$commit" -e RELEASE_VERSION="$version" \
        -e RELEASE_RUST="${RELEASE_RUST:-stable}" -e RELEASE_OWNER="$(id -u):$(id -g)" \
        -e SOURCE_DATE_EPOCH="$(git log -1 --format=%ct "$commit")" \
        "$image" sh /tree/tools/release-build.sh --inside "$target" "$how"
    ls -l "$out/porten-$version-$target.tar.gz"
    exit 0
fi

# From here on: in the container, as root.
target=$2
how=$3
name=porten-$RELEASE_VERSION-$target

echo "== what the build needs"
# git is for cargo, which fetches with it what Cargo.toml takes from a git
# repository, and is to stop doing that by itself.
if [ "$how" = trained ]; then
    floor=2.28
    dnf install -y -q gcc gcc-c++ make cmake perl binutils findutils git tar gzip >/dev/null
else
    floor=2.36
    # Debian names its compilers by its own word for the machine, and the
    # package of one a little differently.
    case "$target" in
        armv7-unknown-linux-gnueabihf) gnu=arm-linux-gnueabihf package=arm-linux-gnueabihf ;;
        aarch64-unknown-linux-gnu) gnu=aarch64-linux-gnu package=aarch64-linux-gnu ;;
        x86_64-unknown-linux-gnu) gnu=x86_64-linux-gnu package=x86-64-linux-gnu ;;
        *) die "no compiler is named here for $target" ;;
    esac
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends ca-certificates curl git cmake make binutils \
        gcc g++ libc6-dev "gcc-$package" "g++-$package" >/dev/null
    # What cargo and the crates that build C look for.
    upper=$(echo "$target" | tr 'a-z-' 'A-Z_')
    under=$(echo "$target" | tr - _)
    export "CARGO_TARGET_${upper}_LINKER=$gnu-gcc" "CC_$under=$gnu-gcc" "CXX_$under=$gnu-g++" "AR_$under=$gnu-ar"
fi
# Into a file first: a download that fails must not be an empty script that
# runs and ends well.
curl -sSf --retry 5 -o /tmp/rustup-init.sh https://sh.rustup.rs
sh /tmp/rustup-init.sh -y -q --profile minimal --default-toolchain "$RELEASE_RUST" >/dev/null
. "$HOME/.cargo/env"
rustc -V

# A copy to build in: the tree is not written to, and what the build makes
# on its way goes with the container.
mkdir -p /build
cp -a /tree/. /build/
cd /build

echo "== build"
if [ "$how" = trained ]; then
    tools/optimised-build.sh "/build/$name/porten"
else
    rustup target add "$target" >/dev/null
    cargo build --release --locked --target "$target"
    mkdir -p "$name"
    cp "target/$target/release/porten" "$name/porten"
fi

echo "== check"
# The C library it asks for is no newer than the oldest it is to run with.
needs=$(readelf -V "$name/porten" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -n 1)
[ -n "$needs" ] || die "the binary names no version of glibc"
[ "$(printf '%s\n%s\n' "$needs" "$floor" | sort -V | tail -n 1)" = "$floor" ] ||
    die "the binary needs glibc $needs, and is to run with $floor"
echo "needs glibc $needs, at most $floor"
if [ "$how" = trained ]; then
    # It says what it is, and takes its own example.
    said=$("$name/porten" --version)
    [ "$said" = "porten $RELEASE_VERSION ($PORTEN_COMMIT)" ] || die "the binary calls itself: $said"
    echo "$said"
    "$name/porten" validate --config examples/Proxyfile
fi

echo "== pack"
cp LICENSE README.md THIRD-PARTY-LICENSES "$name/"
# Those of Rust's standard library, which is in the binary too: as the
# toolchain has them that built it.
cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" "$name/THIRD-PARTY-LICENSES-RUST.html"
chmod 0644 "$name"/*
chmod 0755 "$name/porten"
# The same bytes whenever and wherever it is packed.
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" -cf "$name.tar" "$name"
gzip -9 -n "$name.tar"
# In one step, so that a half of it is never taken for the whole.
cp "$name.tar.gz" "/out/$name.tar.gz.part"
chown "$RELEASE_OWNER" "/out/$name.tar.gz.part"
mv "/out/$name.tar.gz.part" "/out/$name.tar.gz"
