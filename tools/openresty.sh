#!/bin/sh
# openresty.sh : OpenResty from its own Debian repository, for the tests of
# crates/porten-proxy, whose upstream it is (tests/utils/mock_origin.rs
# starts `openresty` with the configuration in tests/utils/conf/origin).
# For a Debian machine or container, as root: CI's, and the bench VM's.
set -eu
command -v openresty >/dev/null && { openresty -v; exit 0; }
. /etc/os-release
apt-get update -qq
apt-get install -y -qq --no-install-recommends ca-certificates gnupg wget procps >/dev/null
wget -qO - https://openresty.org/package/pubkey.gpg | gpg --dearmor -o /usr/share/keyrings/openresty.gpg
arch=$(dpkg --print-architecture)
case "$arch" in
arm64) path=arm64/debian ;;
*) path=debian ;;
esac
echo "deb [signed-by=/usr/share/keyrings/openresty.gpg] http://openresty.org/package/$path $VERSION_CODENAME openresty" \
    >/etc/apt/sources.list.d/openresty.list
apt-get update -qq
apt-get install -y -qq --no-install-recommends openresty >/dev/null
ln -sf /usr/local/openresty/bin/openresty /usr/local/bin/openresty
openresty -v
