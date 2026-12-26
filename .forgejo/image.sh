#!/bin/sh
# Builds the binary and pushes it as an image named after its commit: what
# the two image jobs of workflows/ci.yml do alike. On main the image is
# also tagged `latest`.
#
# Main's binary is built twice, the second time for the traffic that the
# first was seen to get (tools/optimised-build.sh): a fifth to a quarter
# less CPU per request, for three times the build. A trial image is waited
# for, and is to show that a change works, so it gets the ordinary build.
# One whose branch is named image-optimised-* is built as main's, for
# measuring, or for trying a change to that build itself.
#
# The job container is Debian 12, like the base image, so the binary finds
# the C library it was linked against.
set -eu

# What the image is made of: this base plus the binary. Keep it in step with
# the Dockerfile, which builds the same image where Docker exists.
BASE=gcr.io/distroless/cc-debian12:nonroot

# The binary says which commit it was built from (`porten --version`).
export PORTEN_COMMIT="$GITHUB_SHA"

case "$GITHUB_REF" in
    refs/heads/image-optimised-*) optimised=yes ;;
    refs/heads/image-*) optimised=no ;;
    *) optimised=yes ;;
esac
if [ $optimised = yes ]; then
    binary=target/optimised/porten
    tools/optimised-build.sh $binary
else
    binary=target/release/porten
    echo "== build"
    cargo build --release --locked
fi

# The binary must at least start and accept its own example config.
echo "== smoke test"
./$binary validate --config examples/Proxyfile

. .forgejo/crane.sh

# --insecure because the registry's certificate is from the lab CA.
echo "== assemble and push"
mkdir -p layer/usr/local/bin layer/usr/share/doc/porten layer/run/porten layer/data
install -m 0755 $binary layer/usr/local/bin/porten
# The licence, and those of what is built into the binary.
install -m 0644 LICENSE THIRD-PARTY-LICENSES layer/usr/share/doc/porten/
install -m 0644 "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" \
    layer/usr/share/doc/porten/THIRD-PARTY-LICENSES-RUST.html
tar -C layer --owner=0 --group=0 --numeric-owner -cf layer.tar usr
# The proxy user's alone, as in the Dockerfile.
chmod 0700 layer/run/porten layer/data
tar -C layer --owner=61443 --group=61443 --numeric-owner -rf layer.tar run/porten data
crane append --insecure -b "$BASE" -f layer.tar -t "$IMAGE:$GITHUB_SHA"
crane mutate --insecure "$IMAGE:$GITHUB_SHA" -t "$IMAGE:$GITHUB_SHA" \
    --entrypoint /usr/local/bin/porten \
    --user 61443:61443 \
    --cmd run,--config,/etc/porten/Proxyfile,--watch \
    --env XDG_DATA_HOME=/data \
    --workdir /etc/porten \
    --exposed-ports 8080,8443 \
    --label org.opencontainers.image.revision="$GITHUB_SHA"
# And the Dockerfile's health check, which crane mutate has no flag for: put
# into the config as Docker writes it, durations in nanoseconds.
health='"Healthcheck":{"Test":["CMD","/usr/local/bin/porten","ready","--config","/etc/porten/Proxyfile"],"Interval":30000000000,"Timeout":5000000000,"StartPeriod":60000000000,"StartInterval":1000000000,"Retries":3}'
crane config --insecure "$IMAGE:$GITHUB_SHA" | sed "s|\"config\":{|\"config\":{$health,|" > config.json
grep -q '"Healthcheck"' config.json
crane edit config --insecure -t "$IMAGE:$GITHUB_SHA" "$IMAGE:$GITHUB_SHA" < config.json

if [ "$GITHUB_REF" = refs/heads/main ]; then
    echo "== tag as latest"
    crane tag --insecure "$IMAGE:$GITHUB_SHA" latest
fi
