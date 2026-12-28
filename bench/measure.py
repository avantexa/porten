#!/usr/bin/env python3
"""Loads each proxy in turn and says what a request cost it.

usage: measure.py <rounds> <seconds> <directory for results> <proxy container>...

The environment says how the load generator is started: BENCH_H2LOAD is its
image, BENCH_WS the image of the WebSocket load (bench/ws), BENCH_NET the network, BENCH_LOAD_CPUS its processors, BENCH_OUT the
directory with the body to upload. BENCH_ONLY, if set, names the kinds of
traffic to measure, by the first word of each line below.

Every kind of traffic is put on every proxy in every round, so that whatever
else the machine does in the meantime is shared between them. Every round
has a start of the proxies of its own: the first the one they were given
to this program with, each later one a new one (see `start_again`):

  plain     HTTP/1.1 without TLS, a short answer
  h1        HTTP/1.1 over TLS, a short answer
  h2        HTTP/2, a short answer
  h3        HTTP/3, a short answer
  new       HTTP/2, a new connection with a TLS handshake for every request
  page      HTTP/2, a page of text that the proxy compresses with gzip
  upload    HTTP/2, a JSON body of 16 KB sent up
  guarded   the same upload where the proxy looks through it for attacks
  ws        WebSockets over TLS, a message of 128 bytes sent and echoed

Each but `new` is measured twice: at a steady rate, and flat out, which is
as many requests as the connections carry. For `ws` a request is a message
that goes to the echo and back, and there is a third measurement: how much
memory and CPU it takes the proxy to open and hold WebSockets.

What is read is the CPU time of the proxy's own container, from its cgroup,
divided by the requests it answered; the rate and the time for a request
that the load generator saw, for half of them and for 99 in 100; the bytes
it received for an answer; and the memory the container holds at the end.
"""

import collections
import concurrent.futures
import json
import os
import re
import statistics
import subprocess
import sys
import time

# What a browser sends along with every request.
BROWSER = {
    "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "accept-encoding": "gzip, deflate, br, zstd",
    "accept-language": "en-US,en;q=0.9",
    "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
}
UPLOAD = ["-d", "/out/body.json", "-H", "content-type: application/json"]
# gzip is the one way of compressing that all the proxies have: asked by a
# browser, Porten and Caddy would answer with Zstandard, nginx and HAProxy
# with gzip, and the page would cost each of them different work.
GZIP = {"accept-encoding": "gzip"}

# `asks` is what is asked in place of the browser's own headers.
Kind = collections.namedtuple("Kind", "key title site port path protocol steady flat extra only asks",
                              defaults=[None])
# `steady` is requests a second, `flat` is (connections, requests at once on
# each); a kind without `flat` makes a new connection for every request.
KINDS = [
    Kind("plain", "HTTP/1.1 without TLS", "plain.test", 8080, "/", "plain", 2000, (32, 1), [], None),
    Kind("h1", "HTTP/1.1 over TLS", "tls.test", 8443, "/", "http/1.1", 2000, (32, 1), [], None),
    Kind("h2", "HTTP/2", "tls.test", 8443, "/", "h2", 2000, (16, 10), [], None),
    Kind("h3", "HTTP/3", "tls.test", 8443, "/", "h3", 2000, (16, 10), [], None),
    Kind("new", "HTTP/2, a new connection for every request", "tls.test", 8443, "/", "h2", 250, None, [], None),
    Kind("page", "HTTP/2, a page of 33 KB compressed with gzip on the way", "tls.test", 8443, "/page.html", "h2", 500, (16, 10), [], None, GZIP),
    Kind("upload", "HTTP/2, an upload of 16 KB", "tls.test", 8443, "/upload", "h2", 500, (16, 10), UPLOAD, None),
    Kind("guarded", "HTTP/2, an upload of 16 KB that is looked through", "guarded.test", 8443, "/upload", "h2", 500, (16, 10), UPLOAD, "pb-porten"),
    # Many connections that each say little, as WebSockets do: 300 open, at
    # 2,000 messages a second in all, or each sending its next message when
    # the last came back.
    Kind("ws", "WebSockets over TLS, a message of 128 bytes to an echo and back", "ws.test", 8443, "/ws", "ws", 2000, (300, 1), [], None),
]
STEADY_CONNECTIONS = 16
# The size of a WebSocket message, and how many are opened to see what
# holding one costs.
WS_SIZE = 128
WS_HELD = 2000


def takes(kind, proxy):
    """Whether this kind of traffic is put on this proxy: some of it only a Porten takes."""
    return kind.only is None or proxy.startswith(kind.only)


def processors(cpus):
    """How many processors a list like `4,5` or `8-11,14` names."""
    count = 0
    for part in cpus.split(","):
        first, _, last = part.partition("-")
        count += int(last or first) - int(first) + 1
    return count


# A thread of the load generator for each of its processors, but no more
# threads than the fewest connections a run has.
THREADS = min(processors(os.environ.get("BENCH_LOAD_CPUS", "0,1")), STEADY_CONNECTIONS)


def run(*args):
    done = subprocess.run(args, capture_output=True, text=True)
    return done.stdout + done.stderr


def cgroup(container, file):
    lines = run("docker", "exec", container, "cat", f"/sys/fs/cgroup/{file}").splitlines()
    return {name: int(value) for name, value in (line.split() for line in lines)}


def milliseconds(text):
    number, unit = re.fullmatch(r"([\d.]+)(us|ms|s)", text).groups()
    return float(number) * {"us": 0.001, "ms": 1, "s": 1000}[unit]


def h2load(proxy, kind, how, seconds):
    """One run of the load generator; `how` is "steady", "flat" or "once"."""
    scheme = "http" if kind.protocol == "plain" else "https"
    args = [
        "docker", "run", "--rm", "--network", os.environ["BENCH_NET"],
        "--cpuset-cpus", os.environ["BENCH_LOAD_CPUS"],
        "-v", f"{os.environ['BENCH_OUT']}:/out:ro",
        "--entrypoint", "/usr/local/bin/h2load", os.environ["BENCH_H2LOAD"],
        f"--connect-to={proxy}:{kind.port}", "-t", "1" if how == "once" else str(THREADS),
        # The key exchange every proxy settles on, offered alone: no proxy
        # takes a dearer one because the client offers it.
        "--groups=X25519",
    ]
    args += ["--h1"] if kind.protocol == "plain" else [f"--alpn-list={kind.protocol}"]
    if how == "once":
        args += ["-n", "1", "-c", "1"]
    elif kind.flat is None:
        # So many new connections every tenth of a second, a request on each.
        total = str(kind.steady * seconds)
        args += ["-r", str(kind.steady // 10), "--rate-period=100ms", "-c", total, "-n", total]
    elif how == "steady":
        each = kind.steady // STEADY_CONNECTIONS
        args += ["-D", str(seconds), "-c", str(STEADY_CONNECTIONS), "-m", str(kind.flat[1]), "--rps", str(each)]
    else:
        args += ["-D", str(seconds), "-c", str(kind.flat[0]), "-m", str(kind.flat[1])]
    headers = [arg for name, value in {**BROWSER, **(kind.asks or {})}.items() for arg in ("-H", f"{name}: {value}")]
    return run(*args, *headers, *kind.extra, f"{scheme}://{kind.site}:{kind.port}{kind.path}")


def ws_tool(proxy, kind, *args):
    """The WebSocket load against this proxy, started and reading its orders."""
    return subprocess.Popen(
        ["docker", "run", "--rm", "-i", "--network", os.environ["BENCH_NET"],
         "--cpuset-cpus", os.environ["BENCH_LOAD_CPUS"], "--ulimit", "nofile=65536:65536",
         os.environ["BENCH_WS"], args[0], f"{proxy}:{kind.port}", kind.site, kind.path, *map(str, args[1:])],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)


def said(tool, word, proxy):
    """The next line of the tool that begins with `word`, as its key=value pairs."""
    lines = []
    for line in tool.stdout:
        if line.startswith(word):
            return dict(part.split("=") for part in line.split()[1:])
        lines.append(line)
    tool.wait()
    sys.exit(f"the WebSocket load against {proxy} ended before it said \"{word}\":\n{''.join(lines)[-600:]}")


def ws_load(proxy, kind, how, seconds):
    """Messages through open WebSockets: the CPU is counted from when all are open."""
    connections = kind.flat[0]
    rate = kind.steady if how == "steady" else 0
    tool = ws_tool(proxy, kind, "load", connections, seconds, rate, WS_SIZE)
    opened = said(tool, "open", proxy)
    before = cgroup(proxy, "cpu.stat")
    tool.stdin.write("go\n")
    tool.stdin.flush()
    done = said(tool, "done", proxy)
    after = cgroup(proxy, "cpu.stat")
    tool.stdin.close()
    tool.wait()
    answered = int(done["messages"])
    if not answered:
        sys.exit(f"no message came back through {proxy}")
    spent = lambda what: (after[what] - before[what]) / answered
    return {
        "proxy": proxy, "kind": kind.key, "how": how,
        "cpu": spent("usage_usec"), "user": spent("user_usec"), "system": spent("system_usec"),
        "rate": answered / seconds, "p50": float(done["p50"]), "p99": float(done["p99"]),
        "bytes": int(done["bytes"]), "memory": cgroup(proxy, "memory.stat")["anon"] / 2**20,
        "answered": answered, "other": int(opened["failed"]) + int(done["failed"]),
    }


def ws_held(proxy, kind):
    """What it takes the proxy to open WS_HELD WebSockets and hold them."""
    # A moment for what the load before left to settle, so that it is not
    # counted against these.
    time.sleep(2)
    before, held_before = cgroup(proxy, "cpu.stat"), cgroup(proxy, "memory.stat")["anon"]
    tool = ws_tool(proxy, kind, "hold", WS_HELD)
    opened = said(tool, "open", proxy)
    after, held = cgroup(proxy, "cpu.stat"), cgroup(proxy, "memory.stat")["anon"]
    tool.stdin.close()
    tool.wait()
    count = int(opened["opened"])
    if not count:
        sys.exit(f"no WebSocket opened through {proxy}")
    spent = lambda what: (after[what] - before[what]) / count
    return {
        "proxy": proxy, "kind": kind.key, "how": "held",
        "cpu": spent("usage_usec"), "user": spent("user_usec"), "system": spent("system_usec"),
        "kib": (held - held_before) / count / 1024, "memory": held / 2**20,
        "answered": count, "other": int(opened["failed"]),
    }


def load(proxy, kind, how, seconds):
    if kind.protocol == "ws":
        return ws_held(proxy, kind) if how == "held" else ws_load(proxy, kind, how, seconds)
    before = cgroup(proxy, "cpu.stat")
    started = time.monotonic()
    out = h2load(proxy, kind, how, seconds)
    took = time.monotonic() - started
    after = cgroup(proxy, "cpu.stat")
    find = lambda pattern: re.search(pattern, out)
    codes = find(r"status codes: (\d+) 2xx, (\d+) 3xx, (\d+) 4xx, (\d+) 5xx")
    answered = int(codes.group(1)) if codes else 0
    if not answered:
        sys.exit(f"{proxy} answered none of the requests of \"{kind.title}\":\n{out[-600:]}")
    lost = find(r"(\d+) failed, (\d+) errored, (\d+) timeout")
    other = sum(int(n) for n in codes.groups()[1:]) + int(lost.group(1)) + int(lost.group(3))
    # With a connection for every request, what counts is the time until
    # the answer begins, the handshake included.
    timed = find(("TTFB" if kind.flat is None else "request") + r"\s*:\s+\S+\s+\S+\s+(\S+)\s+\S+\s+(\S+)")
    spent = lambda what: (after[what] - before[what]) / answered
    return {
        "proxy": proxy, "kind": kind.key, "how": how,
        "cpu": spent("usage_usec"), "user": spent("user_usec"), "system": spent("system_usec"),
        "rate": answered / (float(seconds) if kind.flat else took),
        "p50": milliseconds(timed.group(1)), "p99": milliseconds(timed.group(2)),
        "bytes": int(find(r"traffic: \S+ \((\d+)\) total").group(1)) / answered,
        "memory": cgroup(proxy, "memory.stat")["anon"] / 2**20,
        "answered": answered, "other": other,
    }


HAPROXY = "pb-haproxy"


def haproxy_says():
    """How many threads HAProxy runs and how many lines of its log it has
    dropped since it started, as it says itself; None for what it does not say.

    It drops a line, and counts it, rather than wait for standard output to
    take it: a line dropped is work it did not do."""
    info = run("docker", "exec", HAPROXY, "bash", "-c",
               'exec 3<>/dev/tcp/127.0.0.1/9999; echo "show info" >&3; cat <&3')
    number = lambda name: next((int(n) for n in re.findall(rf"^{name}: (\d+)\s*$", info, re.M)), None)
    return number("Nbthread"), number("DroppedLogs")


def start_again(proxies):
    """Stops every proxy and starts it again, as it was started the first time.

    A proxy that has been started is quicker or slower than the same binary
    started another time, and stays so for as long as it runs: over 24
    starts of one Porten, a request flat out cost up to 8% less than their
    mean and up to 12% more. Measured through one start, a proxy is that
    start, and two of one Porten differed by 6.6% in every round. So each
    round has a start of its own, and what a start alone does comes and
    goes with the rounds like the rest of what chance does.

    A first load after a start costs what a later one does: flat out, the
    first round of three nights cost Porten and nginx within 2% of the
    rounds after it, more as often as less."""
    done = subprocess.run(["docker", "restart", *proxies], capture_output=True, text=True)
    if done.returncode:
        sys.exit(f"the proxies could not be started again:\n{(done.stdout + done.stderr)[-600:]}")


def answers(proxy, kinds):
    """Returns once this proxy answers every kind of traffic asked of it,
    with the cipher and key exchange it settled on with h2load for each."""
    settled = {}
    for kind in kinds:
        if not takes(kind, proxy):
            continue
        for _ in range(60):
            if kind.protocol == "ws":
                tool = ws_tool(proxy, kind, "once", WS_SIZE)
                answer = tool.communicate()[0]
                if tool.returncode == 0:
                    break
            else:
                answer = h2load(proxy, kind, "once", 0)
                if "status codes: 1 2xx" in answer:
                    cipher = re.search(r"Cipher: (\S+)", answer)
                    # h2load says it so when it is built on BoringSSL or
                    # AWS-LC, as here, and the other way on OpenSSL.
                    group = re.search(r"(?:Negotiated Group|Server Temp Key): (\S+)", answer)
                    if cipher:
                        settled[proxy, kind.key] = f"{cipher.group(1)}, {group.group(1) if group else 'key exchange not said'}"
                    break
            time.sleep(0.5)
        else:
            sys.exit(f"{proxy} does not answer \"{kind.title}\"; the load generator says:\n{answer[-600:]}")
    return settled


def wait_for(proxies, kinds, say=True):
    """Returns once every proxy answers every kind of traffic asked of it,
    and says what cipher and key exchange each settled on with h2load,
    unless `say` is false. The proxies are asked at the same time: nothing
    is measured meanwhile, and one after the other they take a minute."""
    settled = {}
    with concurrent.futures.ThreadPoolExecutor(len(proxies)) as pool:
        for found in pool.map(lambda proxy: answers(proxy, kinds), proxies):
            settled.update(found)
    # The same for all, or it is said where it differs: a handshake and every
    # byte after it cost a proxy less with some ciphers than with others.
    if settled and say:
        usual = collections.Counter(settled.values()).most_common(1)[0][0]
        odd = [f"{proxy.removeprefix('pb-')} over {key}: {way}" for (proxy, key), way in settled.items() if way != usual]
        print(f"tls        {usual}" + (f"; but {'; '.join(odd)}" if odd else ", with every proxy"), flush=True)


def table(kind, proxies, results, rounds):
    mid = lambda proxy, how, key: statistics.median(r[key] for r in results[kind.key, how, proxy])
    hows = ["steady"] + (["flat"] if kind.flat else [])
    print(f"\n{kind.title}, the median of {rounds} rounds")
    if kind.protocol == "ws":
        return ws_table(kind, proxies, results, mid)
    steady = f"at {kind.steady:,} a second"
    if kind.flat is None:
        print(f"{'':16} {steady:>30}")
        print(f"{'':16} {'CPU µs/request':>14} {'p50 ms':>7} {'p99 ms':>7} {'bytes/answer':>13} {'MiB':>6}")
    else:
        print(f"{'':16} {steady:>30} {'flat out':>26}")
        print(f"{'':16} {'CPU µs/request':>14} {'p50 ms':>7} {'p99 ms':>7} {'CPU µs/request':>15}"
              f" {'requests/s':>10} {'bytes/answer':>13} {'MiB':>6}")
    for proxy in proxies:
        if not takes(kind, proxy):
            continue
        row = (f"{proxy.removeprefix('pb-'):16} {mid(proxy, 'steady', 'cpu'):14.1f}"
               f" {mid(proxy, 'steady', 'p50'):7.2f} {mid(proxy, 'steady', 'p99'):7.2f}")
        if kind.flat is not None:
            row += f" {mid(proxy, 'flat', 'cpu'):15.1f} {mid(proxy, 'flat', 'rate'):10.0f}"
        row += f" {mid(proxy, 'steady', 'bytes'):13.0f} {mid(proxy, hows[-1], 'memory'):6.1f}"
        failed = sum(r["other"] for how in hows for r in results[kind.key, how, proxy])
        print(row + (f"   {failed} requests were not answered with 200" if failed else ""))


def ws_table(kind, proxies, results, mid):
    """The table of the WebSockets: a message where the others have a request."""
    steady = f"{kind.flat[0]} open, at {kind.steady:,} messages a second"
    held = f"{WS_HELD:,} opened and held"
    print(f"{'':16} {steady:>38} {'flat out':>26} {held:>26}")
    print(f"{'':16} {'CPU µs/message':>22} {'p50 ms':>7} {'p99 ms':>7} {'CPU µs/message':>15}"
          f" {'messages/s':>10} {'CPU µs/open':>12} {'KiB/open':>9} {'MiB':>6}")
    for proxy in proxies:
        row = (f"{proxy.removeprefix('pb-'):16} {mid(proxy, 'steady', 'cpu'):22.1f}"
               f" {mid(proxy, 'steady', 'p50'):7.2f} {mid(proxy, 'steady', 'p99'):7.2f}"
               f" {mid(proxy, 'flat', 'cpu'):15.1f} {mid(proxy, 'flat', 'rate'):10.0f}"
               f" {mid(proxy, 'held', 'cpu'):12.1f} {mid(proxy, 'held', 'kib'):9.1f} {mid(proxy, 'held', 'memory'):6.1f}")
        failed = sum(r["other"] for how in ["steady", "flat", "held"] for r in results[kind.key, how, proxy])
        print(row + (f"   {failed} WebSockets failed" if failed else ""))


def main():
    rounds, seconds, out, proxies = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4:]
    only = os.environ.get("BENCH_ONLY", "").split()
    unknown = set(only) - {kind.key for kind in KINDS}
    if unknown:
        sys.exit(f"no such kind of traffic: {' '.join(sorted(unknown))}")
    kinds = [kind for kind in KINDS if not only or kind.key in only]
    wait_for(proxies, kinds)
    results = collections.defaultdict(list)
    # What HAProxy said before each time it was stopped, and at the end.
    haproxy = []
    for turn in range(rounds):
        if turn:
            if HAPROXY in proxies:
                haproxy.append(haproxy_says())
            start_again(proxies)
            wait_for(proxies, kinds, say=False)
        for kind in kinds:
            for how in ["steady"] + (["flat"] if kind.flat else []) + (["held"] if kind.protocol == "ws" else []):
                # Who goes first changes with the round, so that being first
                # or last is nobody's advantage.
                for proxy in proxies if turn % 2 == 0 else proxies[::-1]:
                    if not takes(kind, proxy):
                        continue
                    results[kind.key, how, proxy].append(load(proxy, kind, how, seconds))
                print(f"round {turn + 1} of {rounds}: {kind.title}, {how}", file=sys.stderr)
    with open(f"{out}/results.json", "w") as file:
        json.dump([r for runs in results.values() for r in runs], file, indent=1)
    for kind in kinds:
        table(kind, proxies, results, rounds)
    if HAPROXY in proxies:
        haproxy.append(haproxy_says())
        print()
        if all(count is not None for start in haproxy for count in start):
            print(f"haproxy ran {haproxy[-1][0]} threads, and dropped {sum(dropped for _, dropped in haproxy)} lines of its log")
        else:
            print("haproxy did not say how many threads it ran and how many lines of its log it dropped")


main()
