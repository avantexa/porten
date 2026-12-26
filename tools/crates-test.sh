#!/bin/sh
# crates-test.sh [arguments for cargo test] : the tests of the crates in
# crates/, which were Pingora's (FORK.md). The crates have no features: they
# are built one way, the way the proxy builds them.
#
#   tools/crates-test.sh
#   tools/crates-test.sh -p porten-proxy --test test_upstream small_body
#
# They need OpenResty on the PATH as their upstream (tools/openresty.sh),
# listen on fixed ports and ask one.one.one.one for a page: one run at a
# time on a machine, not beside the proxy's own tests, and with the
# Internet.
set -eu
cd "$(dirname "$0")/.."
# With a crate named, cargo is given what was asked for and nothing else.
for arg in "$@"; do
    case "$arg" in
    -p* | --package | --package=*) exec cargo test --locked "$@" ;;
    --) break ;;
    esac
done
exec cargo test --locked --workspace --exclude porten "$@"
