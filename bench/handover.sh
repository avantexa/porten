#!/bin/sh
# Shows a running proxy being replaced while WebSockets are open through it
# (README.md, "WebSockets that go to the new proxy"): a proxy with
# `websocket_handover`, an echo behind it, and WebSockets over TLS 1.3 that
# each send a message and wait for it to come back, over and over. After
# five seconds a second proxy is started with `run --replace`, and the first
# one leaves. A line a second says how many WebSockets are open, how many
# have closed, how many messages came back and how long the slowest took.
# It ends when every WebSocket has sent a message through the new proxy
# alone, and fails if one has closed or the proxy was not replaced.
#
#   bench/handover.sh [porten]
#
# `porten` is the program both proxies are: target/release/porten of this
# tree unless another is named, a release's for one. It needs Linux with TLS
# in the kernel (`sudo modprobe tls`), and Docker for the WebSockets and the
# echo (bench/ws). Ports 18080, 18443 and 19000 of this machine are used.
#
#   COUNT=10000   how many WebSockets
#   RATE=2000     messages a second, over all of them
set -eu
here=$(cd "$(dirname "$0")" && pwd)
porten=${1:-$here/../target/release/porten}
count=${COUNT:-10000}
rate=${RATE:-2000}
dir=$here/out/handover
echo=porten-handover-echo
watch=porten-handover-watch

[ "$(uname)" = Linux ] || { echo "this needs Linux: nothing is handed over elsewhere" >&2; exit 1; }
[ -x "$porten" ] || { echo "there is no program at $porten: build it, or name another" >&2; exit 1; }
porten=$(cd "$(dirname "$porten")" && pwd)/$(basename "$porten")
case $count$rate in
*[!0-9]*) echo "COUNT and RATE are numbers" >&2; exit 1 ;;
esac
[ "$count" -gt 0 ] && [ "$rate" -gt 0 ] || { echo "COUNT and RATE are more than nothing" >&2; exit 1; }
# How long it takes until every WebSocket has sent a message once, and how
# long the new proxy is watched alone: that and a second, five at least.
turn=$(((count + rate - 1) / rate))
alone=$((turn + 1))
[ $alone -ge 5 ] || alone=5

sum() { if command -v sha256sum >/dev/null; then sha256sum; else shasum -a 256; fi; }
ws=porten-bench-ws:$(cat "$here"/ws/Cargo.toml "$here"/ws/Cargo.lock "$here"/ws/Dockerfile "$here"/ws/src/*.rs | sum | cut -c1-12)
if ! docker image inspect "$ws" >/dev/null 2>&1; then
    echo "building the WebSockets' program, once (a minute or two)" >&2
    docker build -q -t "$ws" "$here/ws" >&2
fi

# A process that has ended and was not waited for yet does not run.
runs() {
    case $(sed 's/.*) \(.\).*/\1/' "/proc/$1/stat" 2>/dev/null) in
    '' | Z | X) return 1 ;;
    esac
}
# The proxies this script started, this time or the last: only a process
# that was started with this script's config is one, whatever number a file
# here holds.
stop_proxies() {
    for file in "$dir/old" "$dir/new"; do
        [ -r "$file" ] || continue
        pid=$(cat "$file")
        [ -r "/proc/$pid/cmdline" ] || continue
        if tr '\0' ' ' <"/proc/$pid/cmdline" | grep -qF -- "--config $dir/Proxyfile"; then
            kill -KILL "$pid" 2>/dev/null || true
        fi
    done
}
tidy() {
    docker rm -f $watch $echo >/dev/null 2>&1 || true
    stop_proxies
}
trap tidy EXIT
trap 'exit 1' INT TERM HUP QUIT PIPE

# What a run that was cut short left behind.
tidy
rm -rf "$dir"
mkdir -p "$dir"
cat >"$dir/Proxyfile" <<EOF
{
    http_port 18080
    https_port 18443
    storage $dir/storage
    websocket_handover
}

ws.test {
    tls internal
    reverse_proxy 127.0.0.1:19000
}
EOF
files=$((count + 1024))
docker run -d --rm --name $echo --network host --ulimit nofile=$files:$files "$ws" echo 19000 >/dev/null

"$porten" --version
echo "\$ porten run --config Proxyfile &"
"$porten" run --config "$dir/Proxyfile" >"$dir/old.log" 2>&1 &
old=$!
echo $old >"$dir/old"
tries=0
until grep -q "listening on https://" "$dir/old.log"; do
    tries=$((tries + 1))
    if ! runs $old || [ $tries -gt 40 ]; then
        echo "the proxy did not start; it said:" >&2
        cat "$dir/old.log" >&2
        exit 1
    fi
    sleep 0.25
done
# A proxy that was started with this script's config and is still there has
# the same ports, and takes some of the WebSockets.
if grep -q "in use by another running instance" "$dir/old.log"; then
    echo "another proxy runs here with the config of an earlier run: stop it first" >&2
    exit 1
fi
# What the proxy says as it starts, where the kernel does TLS for it.
if ! grep -q "WebSockets go to a proxy that takes over" "$dir/old.log"; then
    echo "this proxy would not hand over WebSockets over TLS; it said:" >&2
    grep websocket_handover "$dir/old.log" >&2 || echo "nothing of websocket_handover" >&2
    exit 1
fi

echo "process $old is the proxy: opening $count WebSockets over TLS through it"
# The WebSockets go on until a line reaches them on standard input.
mkfifo "$dir/stop"
exec 3<>"$dir/stop"
docker run -i --rm --name $watch --network host --ulimit nofile=$files:$files "$ws" \
    watch 127.0.0.1:18443 ws.test /ws "$count" "$rate" 128 <&3 2>"$dir/watch.log" |
    {
        seconds=0
        left=
        stopped=
        wrong=
        ended=
        # Ends the WebSockets, which say `done` then; `wrong` is why, where
        # it is not because all went well.
        stop() {
            [ -n "$wrong" ] || wrong=${1:-}
            [ -n "$stopped" ] || echo >&3
            stopped=1
        }
        while IFS= read -r line; do
            case $line in
            "open opened=$count failed=0") ;;
            "open "*)
                stop "not all of $count WebSockets opened ($line); the first of them said: $(head -n 1 "$dir/watch.log")"
                ;;
            "done "*)
                echo "$line"
                ended=$line
                ;;
            *)
                echo "$line"
                seconds=$((seconds + 1))
                if [ $seconds = 5 ] && ! runs $old; then
                    stop "process $old ended by itself before it was replaced: see what it said in $dir/old.log"
                elif [ $seconds = 5 ]; then
                    echo "\$ porten run --config Proxyfile --replace &"
                    "$porten" run --config "$dir/Proxyfile" --replace >"$dir/new.log" 2>&1 &
                    echo $! >"$dir/new"
                elif [ $seconds -gt 5 ] && [ -z "$left" ] && [ -z "$stopped" ]; then
                    new=$(cat "$dir/new")
                    if ! runs "$new"; then
                        stop "the second proxy did not stay: see what it said in $dir/new.log"
                    elif ! runs $old; then
                        left=$seconds
                        echo "process $old has left, and process $new is the proxy"
                        sed -n 's/.* \([0-9]* WebSockets handed to process [0-9]*\)$/as it left it said: \1/p' "$dir/old.log" | tail -n 1
                        # All of them, or some were another proxy's: one left
                        # by a run in another directory shares these ports,
                        # and what it takes is never handed over.
                        handed=$(sed -n 's/.* \([0-9]*\) WebSockets handed to process [0-9]*$/\1/p' "$dir/old.log" | tail -n 1)
                        [ "${handed:-0}" = "$count" ] ||
                            stop "process $old handed ${handed:-no} WebSockets over, and $count were opened: see what it said in $dir/old.log (a proxy that another run left on ports 18080 and 18443 takes some of them)"
                    elif [ $seconds -ge 35 ]; then
                        stop "process $old has not left in half a minute: see what it said in $dir/old.log"
                    fi
                fi
                if [ -n "$left" ] && [ $seconds -ge $((left + alone)) ]; then
                    stop
                fi
                ;;
            esac
        done
        if [ -z "$ended" ]; then
            wrong="the WebSockets' program ended before its time${wrong:+, after this: $wrong}; it said: $(tail -n 3 "$dir/watch.log")"
        elif [ -z "$wrong" ]; then
            case $ended in
            *" closed=0 "*) ;;
            *) wrong="WebSockets have closed; the first of them said: $(head -n 1 "$dir/watch.log")" ;;
            esac
        fi
        if [ -n "$wrong" ]; then
            echo "$wrong" >&2
            exit 1
        fi
    }
echo "what the two proxies said is kept beside this script, in out/handover"
