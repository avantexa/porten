#!/bin/sh
# Compares Porten with nginx, Caddy and HAProxy on this machine, in Docker:
# the same backend behind each, the same work asked of each, the same load on
# each in turn. See README.md here.
#
#   bench/run.sh            build Porten from this tree, measure, clean up
#   IMAGE=... bench/run.sh  measure the Porten of that image and build none
#   BASE=... bench/run.sh   compare with the Porten of that image, and with
#                           nothing else: what a change did, in half the time
#   ORDINARY=1 ...          build without the training that the image has
#   KEEP=1 bench/run.sh     leave the containers running afterwards
#   ROUNDS=5 SECS=20 ...    more or longer rounds (3 rounds of 10 s if not said)
#   ONLY="h2 h3" ...        only these kinds of traffic (see README.md)
set -eu

# One benchmark at a time on a machine, and none next to anything else that
# asks for the machine in the same way: a build running beside a round is
# enough to spoil it. Whoever comes second waits.
if [ -z "${BENCH_LOCKED:-}" ] && command -v flock >/dev/null 2>&1; then
    BENCH_LOCKED=1 exec flock "${BENCH_LOCK:-/tmp/porten-bench.lock}" "$0" "$@"
fi

here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$here")
out=$here/out
rounds=${ROUNDS:-3}
secs=${SECS:-10}
# The proxy under load, the backend and the load generator each get
# processors of their own, so that none takes time from another.
proxy_cpus=${PROXY_CPUS:-0,1}
backend_cpus=${BACKEND_CPUS:-2,3}
load_cpus=${LOAD_CPUS:-4,5}
net=porten-bench
nghttp2=v1.69.0
h2load=porten-bench-h2load:$nghttp2
# The others are taken at a fixed version and build, so that a change in
# their numbers is never one of theirs that nobody asked for. Moved on by
# hand, and the night after shows the step it made.
nginx=nginx:1.30.8@sha256:c2c7e8370da496dc7283497fcd3a0cbe648d7f18b6c62ee1d0675f474d499aeb
caddy=caddy:2.11.9@sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b
haproxy=haproxy:3.4.9@sha256:39bdd1c7c84c0ecdf74a3c72163195d2debbb6aeb0518059cb9bd88763fa38ac
debian=debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

clean() {
    # pb-nginx-buffered is a row there is no more, which an older run left
    # with KEEP=1 would still hold the network with.
    docker rm -f pb-backend pb-echo pb-porten pb-porten-before pb-nginx pb-nginx-buffered pb-caddy \
        pb-haproxy pb-take >/dev/null 2>&1 || true
    docker network rm $net >/dev/null 2>&1 || true
}

# The load generator is h2load of nghttp2, which speaks HTTP/1.1, HTTP/2 and
# HTTP/3 alike. No image of it with HTTP/3 is published, so it is built from
# nghttp2's own Dockerfile, once.
if ! docker image inspect $h2load >/dev/null 2>&1; then
    echo "building h2load, the load generator (once, about ten minutes)" >&2
    docker build -q -t $h2load --build-arg NGHTTP2_BRANCH=$nghttp2 \
        "https://github.com/nghttp2/nghttp2.git#$nghttp2:docker" >&2
fi
# The load and the echo for WebSockets, which h2load does not speak: made
# here from bench/ws, again whenever what it is made from changes.
sum() { if command -v sha256sum >/dev/null; then sha256sum; else shasum -a 256; fi; }
ws=porten-bench-ws:$(cat "$here"/ws/Cargo.toml "$here"/ws/Cargo.lock "$here"/ws/Dockerfile "$here"/ws/src/*.rs | sum | cut -c1-12)
if ! docker image inspect "$ws" >/dev/null 2>&1; then
    echo "building the WebSocket load, once (a minute or two)" >&2
    docker build -q -t "$ws" "$here/ws" >&2
fi

# What is measured is the Porten that people run, which is the image's: built
# twice, the second time for the traffic the first was seen to get
# (tools/optimised-build.sh). It is built that way here from this tree, or
# taken out of an image that CI built. The image has no shell, which the
# measuring needs in the container, so its binary is run in Debian like one
# built here. ORDINARY=1 is `cargo build --release` and nothing more: a
# third of the build, and a proxy a fifth to a quarter slower.
mkdir -p "$out"
# take <image> <file>: the binary of an image, into what this run generates.
take() {
    echo "taking Porten from $1" >&2
    docker rm -f pb-take >/dev/null 2>&1 || true
    docker create --name pb-take "$1" >/dev/null
    docker cp pb-take:/usr/local/bin/porten "$out/$2"
    docker rm pb-take >/dev/null
}
if [ -n "${BASE:-}" ]; then
    take "$BASE" porten-before
fi
if [ -n "${IMAGE:-}" ]; then
    take "$IMAGE" porten
    porten_from=$out porten=/target/porten
else
    if [ -n "${ORDINARY:-}" ]; then
        build='cargo build --release --locked 2>&1 | tail -1' porten=/target/release/porten
    else
        build='tools/optimised-build.sh 2>&1 | grep -E "^==|Finished|test result"' porten=/target/optimised/porten
    fi
    echo "building Porten for Linux (the first time takes a quarter of an hour)" >&2
    docker run --rm -v "$repo":/src:ro -v porten-bench-cargo:/usr/local/cargo/registry \
        -v porten-bench-target:/src/target -w /src rust:1-bookworm \
        sh -c "apt-get update -qq >/dev/null && apt-get install -y -qq cmake >/dev/null 2>&1; $build" >&2
    porten_from=porten-bench-target
fi

# What every proxy is given: one certificate, so that all of them sign their
# handshakes with the same kind of key. What the backend serves and the load
# generator sends is made here too.
python3 "$here/files.py" "$out"
docker run --rm --user "$(id -u):$(id -g)" -v "$out":/out "$nginx" \
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
    -subj /CN=tls.test -addext "subjectAltName=DNS:tls.test,DNS:guarded.test,DNS:ws.test" \
    -keyout /out/key.pem -out /out/cert.pem 2>/dev/null
# The key is for this benchmark alone, and every proxy's user has to read it.
chmod 644 "$out/key.pem"
# Every proxy runs as many workers as Porten does: one for each processor
# the proxy is given, counted as Porten counts them, in Debian in a container
# held to those processors. nginx's own `auto` counts every processor of the
# machine, in a container too, and would run that many workers on the
# proxy's few. HAProxy is given as many threads, and Caddy's Go as many to
# run its code on at once (GOMAXPROCS).
workers=$(docker run --rm --cpuset-cpus "$proxy_cpus" "$debian" nproc)
sed "s|^worker_processes auto;|worker_processes $workers;|" "$here/conf/nginx.conf" >"$out/nginx.conf"
grep -q "^worker_processes $workers;" "$out/nginx.conf"
sed "s|^    nbthread 2\$|    nbthread $workers|" "$here/conf/haproxy.cfg" >"$out/haproxy.cfg"
grep -q "^    nbthread $workers\$" "$out/haproxy.cfg"

clean
[ -n "${KEEP:-}" ] || trap clean EXIT
docker network create $net >/dev/null

# What a proxy logs goes nowhere, for all of them alike, and each may hold
# as many connections as the WebSockets need: Docker's 1,024 files would
# leave an nginx worker short of 2,000 of them and their upstreams.
start() {
    name=$1 cpus=$2
    shift 2
    docker run -d --name "$name" --network $net --cpuset-cpus "$cpus" --log-driver none \
        --ulimit nofile=65536:65536 "$@" >/dev/null
}
start pb-backend "$backend_cpus" -v "$here/conf/backend.conf":/etc/nginx/nginx.conf:ro \
    -v "$out/page.html":/srv/page.html:ro "$nginx"
start pb-echo "$backend_cpus" "$ws" echo 9000
# start_porten <name> <where its binary is> <the binary there>
start_porten() {
    start "$1" "$proxy_cpus" -v "$2":/target:ro \
        -v "$out/cert.pem":/etc/bench/cert.pem:ro -v "$out/key.pem":/etc/bench/key.pem:ro \
        -v "$here/conf/Proxyfile":/etc/porten/Proxyfile:ro \
        "$debian" "$3" run --config /etc/porten/Proxyfile
}
start_porten pb-porten "$porten_from" "$porten"

# What was measured and on what, at the top of what is printed, so that a
# step in the numbers can be held against a change in any of it.
digest() { docker image inspect --format '{{index .RepoDigests 0}}' "$1" 2>/dev/null || echo "$1"; }
echo "measured   $(date -u +%Y-%m-%dT%H:%MZ), $rounds rounds of $secs s"
if [ -n "${IMAGE:-}" ]; then
    echo "porten     $(digest "$IMAGE"), $workers workers"
else
    echo "porten     built from $(git -C "$repo" rev-parse --short HEAD 2>/dev/null || echo 'this tree')$([ -n "${ORDINARY:-}" ] && echo ', ordinary build'), $workers workers"
fi
[ -z "${BASE:-}" ] || echo "before     $(digest "$BASE")"
if [ -z "${BASE:-}" ]; then
    echo "nginx      $(docker run --rm --entrypoint nginx "$nginx" -v 2>&1 | sed 's/^nginx version: //'), $(docker run --rm --entrypoint openssl "$nginx" version | cut -d' ' -f1-2), $workers workers"
    echo "caddy      $(docker run --rm --entrypoint caddy "$caddy" version | cut -d' ' -f1), $workers threads"
    versions=$(docker run --rm --entrypoint haproxy "$haproxy" -vv)
    echo "haproxy    $(echo "$versions" | sed -n 's/^HAProxy version \([^ ]*\).*/\1/p'), $(echo "$versions" | sed -n 's/^Running on SSL library version : \([^ ]* [^ ]*\).*/\1/p'), $workers threads"
fi
echo "machine    $(uname -sr), $(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | sed 's/.*: //'), $(nproc 2>/dev/null) processors"
echo "processors proxy $proxy_cpus, backend $backend_cpus, load $load_cpus; load average $(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null)"
measure() {
    BENCH_H2LOAD=$h2load BENCH_WS=$ws BENCH_NET=$net BENCH_LOAD_CPUS=$load_cpus BENCH_OUT=$out BENCH_ONLY=${ONLY:-} \
        python3 "$here/measure.py" "$rounds" "$secs" "$out" "$@"
}
# Against a Porten from before, the two are measured and nobody else: the
# others have not changed. Both run the config of this tree.
if [ -n "${BASE:-}" ]; then
    start_porten pb-porten-before "$out" /target/porten-before
    measure pb-porten-before pb-porten
    python3 "$here/compare.py" "$out/results.json" pb-porten-before pb-porten ${LIMIT:-}
    exit
fi
start pb-nginx "$proxy_cpus" \
    -v "$out/cert.pem":/etc/bench/cert.pem:ro -v "$out/key.pem":/etc/bench/key.pem:ro \
    -v "$out/nginx.conf":/etc/nginx/nginx.conf:ro "$nginx"
start pb-caddy "$proxy_cpus" -e GOMAXPROCS="$workers" \
    -v "$out/cert.pem":/etc/bench/cert.pem:ro -v "$out/key.pem":/etc/bench/key.pem:ro \
    -v "$here/conf/Caddyfile":/etc/caddy/Caddyfile:ro "$caddy"
# HAProxy's config is checked first, where it finds the backend and the echo
# by name, so that a mistake in it is told and not only seen as a proxy that
# does not answer: what HAProxy says goes nowhere, like the others'.
docker run --rm --network $net \
    -v "$out/cert.pem":/etc/bench/cert.pem:ro -v "$out/key.pem":/etc/bench/key.pem:ro \
    -v "$out/haproxy.cfg":/usr/local/etc/haproxy/haproxy.cfg:ro \
    "$haproxy" haproxy -c -f /usr/local/etc/haproxy/haproxy.cfg >&2
start pb-haproxy "$proxy_cpus" \
    -v "$out/cert.pem":/etc/bench/cert.pem:ro -v "$out/key.pem":/etc/bench/key.pem:ro \
    -v "$out/haproxy.cfg":/usr/local/etc/haproxy/haproxy.cfg:ro "$haproxy"

measure pb-porten pb-nginx pb-caddy pb-haproxy

# HAProxy drops a line of its log, and counts it, rather than wait for
# standard output to take it: a line dropped is work it did not do.
info=$(docker exec pb-haproxy bash -c 'exec 3<>/dev/tcp/127.0.0.1/9999; echo "show info" >&3; cat <&3') || true
threads=$(echo "$info" | sed -n 's/^Nbthread: //p') dropped=$(echo "$info" | sed -n 's/^DroppedLogs: //p')
echo
if [ -n "$threads" ] && [ -n "$dropped" ]; then
    echo "haproxy ran $threads threads, and dropped $dropped lines of its log"
else
    echo "haproxy did not say how many threads it ran and how many lines of its log it dropped"
fi
