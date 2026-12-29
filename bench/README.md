# Porten next to nginx, Caddy and HAProxy

`bench/run.sh` builds Porten from this tree, the way the image's is built, and loads it, nginx, Caddy and HAProxy in turn on this machine, in Docker, with the kinds of traffic a proxy in front of a site sees. It needs Docker with six processors and Python 3. A run takes about forty-five minutes, ten of them building Porten; the first one about twenty minutes more, for the load generators and for everything Porten is made of.

```sh
bench/run.sh
```

## What is measured

Each proxy does the same work: a site by name, passed on to the same backend over kept connections, with the `X-Forwarded-*` headers added, request bodies passed on as they arrive, answers compressed with gzip for clients that ask, and a JSON line per request on standard output with the same fields. All four serve the same certificate, so their handshakes cost the same kind of signature. Every request carries the headers a browser sends. The configs are in `conf/`.

| Name | Traffic |
|---|---|
| `plain` | HTTP/1.1 without TLS, a short answer |
| `h1` | HTTP/1.1 over TLS, a short answer |
| `h2` | HTTP/2, a short answer |
| `h3` | HTTP/3, a short answer |
| `new` | HTTP/2, a new connection with a full TLS handshake for every request |
| `page` | HTTP/2, a page of 33 KB of text that the proxy compresses with gzip on the way |
| `upload` | HTTP/2, a JSON body of 16 KB sent up |
| `guarded` | The same upload on a site with `protect` and `body on`, where Porten looks through the body for attacks. Only Porten: the others have nothing of the kind without an added module |
| `ws` | WebSockets over TLS 1.3: a message of 128 bytes to an echo behind the proxy and back |

Each is measured at a steady rate and flat out, which is as many requests as the connections carry: 32 connections for HTTP/1.1, and 16 with ten requests at once on each for HTTP/2 and HTTP/3. `new` has a steady rate only.

All of it is one round, and a run is several. Every round has a start of the proxies of its own: after the first, each starts them again before it loads them. A proxy that has been started is quicker or slower than the same binary started another time, and stays so for as long as it runs: over 24 starts of one Porten, a request over HTTP/1.1 flat out cost up to 8% less than their mean and up to 12% more. Measured through one start, a proxy is that start as much as it is its code. With a start for every round, what a start does comes and goes with the rounds, like everything else that chance does.

For `ws` a request is a message that goes through the proxy to the echo and back. 300 WebSockets are open, at 2,000 messages a second in all, or flat out with each sending its next message as soon as the last came back; the CPU is counted from when all of them are open, so their handshakes are not in it. A third measurement opens 2,000 WebSockets and holds them: what it cost to open one, the handshake and the upgrade included, and how much memory the proxy took for each. h2load does not speak WebSockets, so the load and the echo are a small program of the benchmark's own (`ws/`), made into an image the first time and kept as `porten-bench-ws`. It sends a masked frame as a browser does, without resuming a TLS session, and checks that what comes back is what it sent; the echo sends the bytes back as they came, which none of the proxies looks into.

### The same for each

What a proxy does unless told otherwise differs from one to the next, and some of it costs. Each is told to do the same, as far as it can be:

- **Workers.** Each runs as many as Porten does, one for each processor the proxy is given: nginx as many workers, HAProxy as many threads, and Caddy's Go as many threads running its code at once (`GOMAXPROCS`). The lines at the top of what is printed say how many. Left to its `worker_processes auto`, nginx counts every processor of the machine, in a container too, and runs that many workers on the proxy's few.
- **The log.** The same fields in every line: the time, the client, the method, the host, the path, the status, the time taken and the upstream. Caddy's own line also carries every header of the request and of the answer, which its config takes out. Porten writes what it has logged in batches, every 50 ms, and has no other way; nginx is set to do the same (`buffer=64k flush=50ms`). Caddy and HAProxy write each line as it comes, and have no other way: a write for every request, which the other two do not pay. HAProxy drops a line rather than wait for standard output to take it, and the last line of what is printed says how many it dropped.
- **Compression.** gzip is the one way of compressing that all four have, so `page` asks for gzip alone: asked as a browser asks, Porten and Caddy would answer with Zstandard. Porten and Caddy compress at level 5, and nginx is set to 5 (its own is 1). HAProxy compresses with its own library, which has no levels.
- **Kept connections.** Each keeps as many idle connections to the backend as the load has requests at once (160 streams), so none closes one to open it again. Porten keeps up to 128 for each worker, and nginx is set to the same (`keepalive 128`, from 64), with no end to the requests on one (its own closes one after 1,000). Caddy is set to 512 in one pool for all its threads: its own 32 had it close and open some hundred connections a second, which cost it about a tenth more for a request. HAProxy keeps all of them by itself.
- **Uploads.** Each passes a body on as it arrives. nginx is set to (`proxy_request_buffering off`): it would otherwise read the whole body first, into a file past 8 KB. The backend reads an upload to its end before it answers, as an app does: a proxy answered before it has passed all of a body on may close its connection to the backend, as nginx does.
- **HTTP/2.** A stream may send 1 MiB before it waits for the proxy, with Porten and Caddy, and HAProxy is set to the same: its own 16 KB would hold up the last of the 16 KB upload for a round trip. nginx takes 64 KB, more than the upload, and raising it would make nginx hold that much for every stream.
- **TLS.** The load offers one key exchange, X25519. Over TCP every proxy but Caddy follows the client's order of ciphers, HAProxy because it is told to (it would put AES-256 first), and the load puts AES-128-GCM first, which Caddy's Go chooses by itself; over QUIC HAProxy always chooses, from a list with AES-128-GCM first. So all settle on the same. The `tls` line at the top of what is printed says what they settled on with h2load, and who differed if one did. The WebSocket load offers AES-128-GCM and X25519 alone.

## What it prints

A table for each kind of traffic, with the median of the rounds:

- **CPU µs/request**: processor time the proxy used for one request, in the proxy itself and in the kernel on its behalf. This is the number to compare. It is there for the steady rate and for flat out.
- **p50 ms** and **p99 ms**: the time half of the requests took at the steady rate, and 99 in 100 of them. For `new` it is the time until the answer began, the handshake included.
- **requests/s**: how many the proxy answered flat out.
- **bytes/answer**: what came back over the connection for one request, headers included. For `page` it says how far each proxy compressed: all with gzip, at the same level but each with its own library, and HAProxy's without levels.
- **MiB**: memory the proxy holds after the load.
- For `ws`: **CPU µs/message** where the others have a request, **messages/s** flat out, and for the 2,000 held **CPU µs/open**, **KiB/open** (the proxy's own memory, not the kernel's buffers for the sockets) and **MiB** with all of them open.

Above the tables comes what was measured and on what: the image of Porten and its digest, the versions of nginx, Caddy and HAProxy and the OpenSSL of nginx and HAProxy, how many workers each ran, the kernel, the processor, the processors each part had, the load on the machine at the start, and the cipher and key exchange the proxies settled on. nginx, Caddy, HAProxy and the Debian that Porten runs in are taken at a fixed version and build (at the top of `run.sh`), so that their numbers do not move without anyone asking; they are moved on by hand.

Every single run, with the time in the proxy and in the kernel apart, is in `bench/out/results.json`.

## How to read it

- The numbers hold for the machine they were taken on and say nothing about another; what carries over is how the proxies stand to each other.
- For a short answer, most of the time goes to the kernel moving small packets between containers, which every proxy pays alike.
- Flat out, a proxy that is quicker in itself also spends less in the kernel for each request, because more of them share a wake-up. The steady rate does not have that effect, and differs more from run to run.
- The load generator opens its connections anew for every run, so each run has a few handshakes in it. At the rates here they are less than one part in a hundred of the time.
- One run differs from the next by a few percent. Before believing a small difference, take more rounds (`ROUNDS=10`), and leave the machine alone meanwhile: a build running next to it is enough to spoil a round.
- Two things are set differently from what a default config has, because the load generator is not a browser: nginx would close a connection after 1,000 requests, which a browser answers with a new one and the load generator does not, so that limit is lifted. And the load generator does not come back with a session it had before, so `new` is the full handshake every time, which is the dearest case.

<!-- bench/readme.py writes from here -->
## The run of 2026-12-29

One night's run, as it was printed, for `main` at `e8d202a`. The image is the one CI built of that commit, so its name is left out.

```
measured   2026-12-29T08:01Z, 5 rounds of 10 s
porten     main at e8d202a, the image CI built of it, 4 workers
nginx      nginx/1.30.8, OpenSSL 3.5.9, 4 workers
caddy      v2.11.9, 4 threads
haproxy    3.4.9-ab5581f, OpenSSL 3.5.9, 4 threads
machine    Linux 6.8.0-155-generic, Intel(R) Xeon(R) CPU E5-2660 v4 @ 2.00GHz, 16 processors
processors proxy 0-3, backend 4-7, load 8-11; load average 1.44 0.30 0.10
tls        TLS_AES_128_GCM_SHA256, X25519; but haproxy over h3: TLS_AES_256_GCM_SHA384, X25519

HTTP/1.1 without TLS, the median of 5 rounds
                              at 2,000 a second                   flat out
                 CPU µs/request  p50 ms  p99 ms  CPU µs/request requests/s  bytes/answer    MiB
porten                    104.9    0.29    0.58            68.1      58682           150    9.9
nginx                      86.2    0.27    0.53            49.1      81469           150   10.9
caddy                     339.3    0.74    2.74           295.6      13148           142   21.0
haproxy                   130.7    0.32    0.61            82.3      48540           126   21.6

HTTP/1.1 over TLS, the median of 5 rounds
                              at 2,000 a second                   flat out
                 CPU µs/request  p50 ms  p99 ms  CPU µs/request requests/s  bytes/answer    MiB
porten                    125.0    0.30    0.56            75.0      52832           181   10.7
nginx                     130.8    0.27    0.48            72.5      55162           150   12.2
caddy                     414.5    0.53    2.06           319.6      12185           175   22.9
haproxy                   189.1    0.32    0.55           108.1      37002           126   23.2

HTTP/2, the median of 5 rounds
                              at 2,000 a second                   flat out
                 CPU µs/request  p50 ms  p99 ms  CPU µs/request requests/s  bytes/answer    MiB
porten                    118.7    0.30    0.61            50.6      78774            30   16.2
nginx                     116.1    0.28    0.53            54.1      73989            69   13.6
caddy                     514.4    0.73    3.97           397.0       9881            28   31.2
haproxy                   181.9    0.34    0.65            93.8      42585            82   24.6

HTTP/3, the median of 5 rounds
                              at 2,000 a second                   flat out
                 CPU µs/request  p50 ms  p99 ms  CPU µs/request requests/s  bytes/answer    MiB
porten                    168.3    0.39    0.88            70.7      56443            69   18.1
nginx                     188.6    0.27    0.53            96.1      17208            62   15.1
caddy                     665.7    0.86    5.05           395.3       9908            62   31.2
haproxy                   219.4    0.38    0.76            71.3      56096           109   25.5

HTTP/2, a new connection for every request, the median of 5 rounds
                                at 250 a second
                 CPU µs/request  p50 ms  p99 ms  bytes/answer    MiB
porten                    619.4    4.43    6.44           143   18.1
nginx                     976.2    5.81   11.28           118   15.1
caddy                    1459.3    6.74   13.36           171   25.6
haproxy                  1198.4    6.11    9.46           118   25.8

HTTP/2, a page of 33 KB compressed with gzip on the way, the median of 5 rounds
                                at 500 a second                   flat out
                 CPU µs/request  p50 ms  p99 ms  CPU µs/request requests/s  bytes/answer    MiB
porten                   1029.5    2.34    5.33           922.1       4344         11179   18.1
nginx                    1569.5    3.27    8.33          1480.7       2703         11301   15.6
caddy                    1445.4    3.12    7.23          1349.7       2967         11306  328.6
haproxy                   583.7    0.99    1.78           418.0       9560         16886   29.8

HTTP/2, an upload of 16 KB, the median of 5 rounds
                                at 500 a second                   flat out
                 CPU µs/request  p50 ms  p99 ms  CPU µs/request requests/s  bytes/answer    MiB
porten                    219.4    0.56    0.96           106.1      35827            32   25.3
nginx                     205.5    0.48    0.77           106.3      35378            69   20.2
caddy                     763.9    1.02    2.04           566.8       6953            42   55.5
haproxy                   392.4    0.73    1.45           212.7      18787           134   29.4

HTTP/2, an upload of 16 KB that is looked through, the median of 5 rounds
                                at 500 a second                   flat out
                 CPU µs/request  p50 ms  p99 ms  CPU µs/request requests/s  bytes/answer    MiB
porten                    514.2    1.67    3.14           384.9      10401            32   25.8

WebSockets over TLS, a message of 128 bytes to an echo and back, the median of 5 rounds
                   300 open, at 2,000 messages a second                   flat out      2,000 opened and held
                         CPU µs/message  p50 ms  p99 ms  CPU µs/message messages/s  CPU µs/open  KiB/open    MiB
porten                             95.6    0.21    0.38            32.1     124612        624.1      13.0   38.0
nginx                             111.2    0.23    0.43            40.3      99280       1059.3      47.7  123.3
caddy                             135.1    0.23    0.42            44.6      88682       1398.5      96.8  273.5
haproxy                           145.7    0.24    0.44            52.6      76100       1170.5      22.8   76.6

haproxy ran 4 threads, and dropped 47 lines of its log
```
<!-- to here -->

The machine is a virtual one with 16 processors of a Xeon E5-2660 v4: the proxy had four of them, the backend four and the load four. HAProxy settled on AES-256-GCM over HTTP/3 in this run, as the `tls` line says, where the others had AES-128-GCM.

What a held WebSocket takes of memory (`KiB/open`) is the same in every round of a run, each with a start of its own: here Porten 12.9 to 13.3, HAProxy 22.8 to 22.9, nginx 47.2 to 48.1 and Caddy 92.6 to 98.8. A second run that day, of WebSockets alone, gave 14.6 to 15.0, 23.1 to 23.3, 47.5 to 48.2 and 96.8 to 104.8: Porten's is higher there, most likely because nothing had gone through the proxy before its WebSockets were opened, so that none of them found memory that earlier requests had used and given back. The nights up to 2026-12-28 started each proxy once for all their rounds, and what they show for nginx (between 12 and 48) and for HAProxy (under 1) is not to be set beside these: this is the first kept run in which every round starts the proxies again.

## What a change did

`BASE` names an image of Porten from before the change, and the run then measures that one and the Porten under test, and nobody else: nginx, Caddy and HAProxy have not changed, and without them a run takes a quarter of an hour.

```sh
BASE=registry/porten:before IMAGE=registry/porten:after bench/run.sh
```

The two take turns in every round, each going first in every other one, so a round is a comparison of its own. After the tables comes one line for each kind of traffic: what a request cost before and now, the change (the median of the rounds' changes), and in how many rounds it cost more. A kind of traffic that costs over 5% more, and more in every round, is marked, and the run ends as failed. `LIMIT=3` asks for less. Both are started again for every round, so a round compares one start of each. Of one Porten measured against itself over five rounds, flat out, a round of a kind cost one of the two between 5% less and 8% more than the other, and the median of the rounds differed by under 3%. So a single round says little, and a step has to be well over 5% to cost more in every round: for less than that, take more rounds and read the median, or count instructions.

## Every night

CI runs the whole comparison with nginx, Caddy and HAProxy once a day, when something was merged, with the image it built for main (`.forgejo/workflows/benchmark.yml`, `.forgejo/benchmark.sh`). That needs a runner with the label `bench` on a machine with Docker, twelve processors and nothing else to do. What it prints is kept there in `~/porten-bench`, `<day>-<commit>.txt`, with the run's `results.json` next to it as `<day>-<commit>.json`. It does not compare each commit with the one before: that was tried and is a quarter of an hour of the machine for every merge, to find steps that the daily numbers show as well.

Each night is held against the last one measured (`nightly.py`): for every kind of traffic, what a request cost Porten then and now, and the same as a share of what it cost nginx in the same run. What it cost is the round that cost least, of five rounds a night, each with a start of its own, and not the median that the tables show. The machine has stretches of a few seconds, every two minutes or so under this load, in which it gives a proxy a tenth less: the proxy runs the same instructions and they take longer, in every way that can be seen from inside the machine. A round of ten seconds that meets one costs up to a fifth more, roughly one round in ten does (one in six on the evening it was looked into, one in thirteen over the nights kept before), and none ever costs less for it. With three rounds and their median, two such rounds were enough to mark a night whose Porten had not changed. The lowest round is also as steady from one night to the next as the mean of the five would be, with their starts in it: drawn from the 24 starts above, the lowest of five differs by 2% from one draw to the next, their mean by as much, and one start alone by 4 to 5%. What the lowest round cannot show is a Porten that is slow in some rounds only: a line under the comparison counts the rounds flat out that cost over 8% more than the lowest of their kind, Porten's beside nginx's. A start that came out dear is among them, like a round that met a stretch: in three runs of one Porten, between 15% and 40% of a proxy's rounds were counted, and in one of them twice as many of Porten's as of nginx's. So the line marks nothing, and one night of it says nothing; a Porten with many more of them than nginx, night after night, is what to look for. nginx does not change from night to night, so the share takes out most of what the machine does by itself: over one week a request over HTTP/2 flat out came to cost both of them 8% more, while the share stayed within 5%. A kind is marked when it costs Porten over 8% more both by itself and as a share of nginx's, flat out, and the job then fails. The steady rate is shown and not marked, since one run of it differs from the next by about 10% with nothing changed. A kind that costs as much less is marked too, as news. A change of the benchmark moves the numbers without Porten having changed, so what it is made of (its scripts, its configs, the WebSocket load, and the processors and rounds the workflow sets) is kept beside each night's results as a checksum, `<day>-<commit>.bench`. On the night after a change, the last night's Porten is measured again with the new benchmark (`<day>-<commit>-before.txt`), and the night is held against that: the job takes twice as long that night.

On Sundays the job also measures the image against itself: the same Porten twice, measured in turns as `BASE` does (`<day>-<commit>-twice.txt`). What the two differ by is what chance alone makes of five rounds, the least a step in the nightly numbers has to exceed to say anything, and it is not a failure of the commit. When each proxy was started once for a whole run, the two differed by 6.6% over HTTP/1.1, in every round. With a start for every round, their medians stayed within 3% of each other flat out. Three runs of one Porten, one after the other, with `plain`, `h1`, `h2` and `upload` alone, stayed within 4% of each other by the round that cost least for the short answers flat out, and within 6% for the upload. Started by hand from the Actions page, the job can be asked for either: to measure a commit again that was measured already, and to measure the image against itself on another day.

A run waits for another that is under way on the same machine: they share a lock, `/tmp/porten-bench.lock` (`flock`, where there is one). Anything else that would disturb a measurement can hold the same lock, shared: `flock -s /tmp/porten-bench.lock cargo build`.

The run printed above, and the table of the main README, are one of these nights, and stay as they are until another is written into them. `bench/readme.py <day>-<commit>.txt`, given a file the job kept with its `.json` beside it, writes both, and prints what the sentences around them rest on, which are written by hand. `tools/release.sh` says which night the README has as it starts, before it has done anything.

## A hand-over to watch

`bench/handover.sh [porten]` is no measurement: it shows a running proxy being replaced while WebSockets are open through it, which the main README describes under "WebSockets that go to the new proxy". It starts the echo of `ws/` and a proxy with `websocket_handover`, opens 10,000 WebSockets over TLS 1.3 through it (`COUNT`) that send 2,000 messages a second between them (`RATE`), and after five seconds starts a second proxy with `run --replace`. A line a second says how many WebSockets are open, how many have closed, how many messages came back and how long the slowest took. A WebSocket counts as closed the moment its connection ends, or when a message is not back in ten seconds. The script ends when every WebSocket has sent a message through the new proxy alone, and fails if one has closed or the proxy was not replaced. The proxy is `target/release/porten` of this tree, or the program named, a release's for one. It needs Linux with TLS in the kernel (`sudo modprobe tls`) and Docker, and uses ports 18080, 18443 and 19000. Run twice within a minute, the second run opens its WebSockets slowly: the ports of the first are not free yet.

## Settings

| Variable | Meaning | Unless given |
|---|---|---|
| `ROUNDS` | How many times each kind of traffic is put on each proxy, each time after starting the proxies again | `3` |
| `SECS` | How long one run lasts | `10` |
| `ONLY` | The kinds of traffic to measure, by the names above: `ONLY="h2 h3"` | all |
| `IMAGE` | Measure the Porten of this image, as CI built it, and build none: `IMAGE=registry/porten:tag` | built from this tree |
| `BASE` | Compare with the Porten of this image, and measure the two alone | nginx, Caddy and HAProxy are measured |
| `LIMIT` | With `BASE`: the percent more CPU for a request, in every round, at which the run fails | `5` |
| `ORDINARY` | `ORDINARY=1` builds with `cargo build --release` alone, without the training the image's build has (`tools/optimised-build.sh`): a third of the build, and a proxy that needs a fifth to a quarter more CPU for a request | built as the image's is |
| `KEEP` | `KEEP=1` leaves the containers running, for a profiler or a look around | cleaned up |
| `PROXY_CPUS`, `BACKEND_CPUS`, `LOAD_CPUS` | The processors each part gets | `0,1`, `2,3`, `4,5` |

The containers are `pb-porten`, `pb-nginx`, `pb-caddy`, `pb-haproxy`, `pb-backend` and `pb-echo` on the network `porten-bench`. The backend is an nginx that answers by itself, and the echo is the one of `ws/`. The load generator is `h2load` of [nghttp2](https://nghttp2.org), which speaks all three protocols; no image of it with HTTP/3 is published, so the first run builds one from nghttp2's own Dockerfile and keeps it as `porten-bench-h2load`. What a run generates, the certificate among it, is in `bench/out/`.
