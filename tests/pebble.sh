#!/bin/sh
# Runs the ACME integration test against a local Pebble server in Docker.
# Pebble validates challenges by connecting to the test hostname on port
# 5002, which --add-host points back at this machine. The tests share that
# port, so they run one at a time.
set -eu

name=porten-pebble
work=$(mktemp -d)
trap 'docker rm -f "$name" >/dev/null 2>&1; rm -rf "$work"' EXIT

docker rm -f "$name" >/dev/null 2>&1 || true
docker run -d --name "$name" \
    --add-host acme-test.example.com:host-gateway \
    --add-host on-demand.example.com:host-gateway \
    -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 \
    -p 14000:14000 ghcr.io/letsencrypt/pebble:latest >/dev/null
docker cp "$name":/test/certs/pebble.minica.pem "$work/root.pem"

until curl -s --cacert "$work/root.pem" https://localhost:14000/dir >/dev/null; do
    sleep 0.5
done

ACME_TEST_DIRECTORY=https://localhost:14000/dir ACME_TEST_ROOT="$work/root.pem" \
    cargo test --test acme -- --ignored --nocapture --test-threads=1
