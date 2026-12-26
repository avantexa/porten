#!/bin/sh
# Makes the crates in vendor/: each the crate as published, at the version
# pinned here, with vendor/<crate>.patch applied. Cargo.toml points at them
# (`[patch.crates-io]`), so those are what the proxy is built with. Each
# patch adds what the crate does not offer:
#
# - h3: a DATA frame of no length read past (src/connection.rs,
#   `poll_recv_data`), where it was taken for the end of the body: a body
#   that had one, and no length said, was passed on cut short. A run of
#   them gives others a turn every 64.
# - h3-quinn: a way to wait until a client has acknowledged all of an answer
#   over HTTP/3 (quinn's `SendStream::stopped`), so that a shutdown does not
#   close a connection with the end of an answer still on its way.
#
#   tools/vendor.sh          make them anew
#   tools/vendor.sh --check  say whether what is there is what this makes
#
# For another version of one: change its version and sha256 below (the
# checksum that Cargo.lock had for the crate at that version), run this, and
# if the patch does not apply, make its additions by hand and write the
# patch again with
#   diff -u -r <the crate as published> vendor/<crate>
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
check=${1:-}

# vendor <crate> <version> <sha256>
vendor() {
    name=$1 version=$2 sha256=$3
    # From Cargo's own cache if it is there, else from crates.io.
    crate=$(ls "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/"$name-$version.crate" 2>/dev/null | head -1 || true)
    if [ -z "$crate" ]; then
        crate=$work/$name.crate
        curl -sSfL "https://static.crates.io/crates/$name/$name-$version.crate" -o "$crate"
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        got=$(sha256sum "$crate" | cut -d' ' -f1)
    else
        got=$(shasum -a 256 "$crate" | cut -d' ' -f1)
    fi
    if [ "$got" != "$sha256" ]; then
        echo "$name $version is not what was pinned: $got" >&2
        exit 1
    fi
    tar -xzf "$crate" -C "$work"
    made=$work/$name-$version
    patch -s -p1 -d "$made" < "$repo/vendor/$name.patch"

    if [ "$check" = --check ]; then
        if diff -r "$made" "$repo/vendor/$name" >/dev/null; then
            echo "vendor/$name is $name $version with the patch"
        else
            echo "vendor/$name is not what tools/vendor.sh makes:" >&2
            diff -r -q "$made" "$repo/vendor/$name" >&2 || true
            exit 1
        fi
    else
        rm -rf "${repo:?}/vendor/$name"
        mv "$made" "$repo/vendor/$name"
        echo "vendor/$name is $name $version with the patch"
    fi
}

vendor h3 0.0.9 1f4e2c6a913fc1792a3f22d0e4b6f48378956aec17a6dc5a59b52c2e7138944e
vendor h3-quinn 0.0.12 41dac2c8d40fbb0c18ba9b0293aad69b61d0de96fbdd0b6b286bd83d9392d0cf
