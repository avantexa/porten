# Porten

A reverse proxy with automatic HTTPS and a config file you can read at a glance. Written in Rust. Its HTTP stack began as Cloudflare's [Pingora](https://github.com/cloudflare/pingora) and is now Porten's own code ([FORK.md](FORK.md)).

```
example.com {
    reverse_proxy localhost:3000
}
```

That is a complete config. It serves `example.com` over HTTPS with a certificate from Let's Encrypt, renews it, and redirects HTTP to HTTPS.

![A running proxy is replaced while 10,000 WebSockets are open through it, and none of them closes](docs/handover.gif)

Here a running proxy is replaced by a new one while 10,000 WebSockets over TLS are open through it, each sending a message and getting it back. None closes: they go over to the new process, and the slowest message of that second takes 15 ms. It is [bench/handover.sh](bench/handover.sh) with the 0.1.0 release on Linux, for you to run; [WebSockets that go to the new proxy](#websockets-that-go-to-the-new-proxy) says how it is done, and which connections it holds for.

## Who it is for

Porten is made for a proxy that stands alone: at the edge of your own network, with no CDN or filtering service in front of it, or on a small machine at a site where nobody is. A homelab, a small company on its own servers, a remote site with little hardware.

- **It defends itself.** `protect` looks at requests for the marks of an attack: what is plainly one is refused, what only looks like one counts against the client that sent it, and a client with too many of those is shut out. `rate_limit` and `ban` hold back the clients that ask too much or are refused too often, and replicas [share what they have seen](#sharing-bans-and-counts-between-replicas). All of it is in the proxy, written in the same file as the sites: see [the directives](#directives).
- **A new version takes over without a gap.** The proxy that starts is handed the listening sockets of the one that runs, so there is no moment in which nobody listens, and requests in progress are finished by the one that had them. Where it is asked for, open WebSockets go over to the new proxy as well and their clients notice nothing: see [replacing a running proxy](#replacing-a-running-proxy), which also says which connections that holds for.
- **It is one small program.** One binary and one file, no runtime, no database. It speaks HTTP/1.1, HTTP/2, [HTTP/3](#http3), WebSockets and [gRPC](#grpc), gets and renews [its certificates](#automatic-https), keeps [responses](#keeping-responses), and carries [other protocols](#ports-for-other-protocols) by port.
- **It finds its sites where they run.** From the labels of [Docker](#docker) containers, and as an Ingress or Gateway API controller on [Kubernetes](#kubernetes).
- **What a request costs is measured.** Once a day when something has changed, against nginx, Caddy and HAProxy on the same machine under the same load: [bench/README.md](bench/README.md) says how, and how to run it yourself, and [what it came to](#next-to-nginx-caddy-and-haproxy) is below.

What it does not do is said where each thing is described. How to report a hole is in [SECURITY.md](SECURITY.md).

## Next to nginx, Caddy and HAProxy

<!-- bench/readme.py writes from here -->
Processor time for one request, in microseconds, with each proxy given as many requests as its connections carry: on the same machine, under the same load, with four workers each and the same work to do. Less is better. This is `main` on 2026-12-29 (`e8d202a`) beside nginx 1.30.8, Caddy 2.11.9 and HAProxy 3.4.9.

| Traffic | Porten | nginx | Caddy | HAProxy |
| --- | ---: | ---: | ---: | ---: |
| HTTP/1.1 without TLS | 68 | 49 | 296 | 82 |
| HTTP/1.1 over TLS | 75 | 72 | 320 | 108 |
| HTTP/2 | 51 | 54 | 397 | 94 |
| HTTP/3 | 71 | 96 | 395 | 71 |
| HTTP/2, a new connection and TLS handshake for every request (250 a second) | 619 | 976 | 1,459 | 1,198 |
| HTTP/2, a page of 33 KB compressed with gzip on the way | 922 | 1,481 | 1,350 | 418 |
| HTTP/2, an upload of 16 KB | 106 | 106 | 567 | 213 |
| WebSockets over TLS, a message of 128 bytes there and back | 32 | 40 | 45 | 53 |

<!-- to here -->

- **Where Porten costs more:** HTTP/1.1 without TLS, by 39% against nginx. And HAProxy compresses a page for less than half, with a library of its own that leaves the page half as large again (16.9 KB where the other three leave 11.2 to 11.3).
- **Where it costs the same:** HTTP/1.1 over TLS and uploads against nginx, and HTTP/3 against HAProxy, which settled on AES-256-GCM there where the others had AES-128-GCM. One run differs from the next by a few percent.
- **Looking through that upload for attacks**, with `protect` and `body on`, brings it from 106 to 385. The other three have nothing of the kind without something added to them.
- **Memory:** a WebSocket held open over TLS takes 13 to 15 KiB of Porten's own memory, 23 of HAProxy's, 47 to 48 of nginx's and 93 to 105 of Caddy's: the ten rounds of two runs, each round from a fresh start of the four.

These numbers hold for the machine they were taken on; what carries over is how the proxies stand to each other. [The whole run](bench/README.md#the-run-of-2026-12-29) has the latencies, the requests a second and the memory, and [bench/README.md](bench/README.md) says what each proxy was set to and how to run it yourself.

## Quick start

A config, for an application that listens on this machine's port 3000:

```sh
cat > Proxyfile <<'EOF'
:8080 {
    reverse_proxy localhost:3000
}
EOF
```

Then the proxy, in one of three ways.

**The image**, for x86-64, 64-bit ARM and 32-bit ARM (ARMv7). `:latest` is the last release, `:0.1` the last of that line, `:0.1.0` that one and no other:

```sh
docker run --rm --network host -v "$PWD/Proxyfile:/etc/porten/Proxyfile:ro" ghcr.io/avantexa/porten:latest
```

**The binary**, from a [release](https://github.com/avantexa/porten/releases): `porten-<version>-<machine>.tar.gz` holds it, for Linux with glibc 2.28 or newer on x86-64 (`x86_64-unknown-linux-gnu`) and 64-bit ARM (`aarch64-unknown-linux-gnu`), and with glibc 2.36 or newer on 32-bit ARM (`armv7-unknown-linux-gnueabihf`).

```sh
tar -xzf porten-0.1.0-x86_64-unknown-linux-gnu.tar.gz
./porten-0.1.0-x86_64-unknown-linux-gnu/porten run
```

**From the source**, which needs Rust, cmake and a C compiler:

```sh
cargo build --release
./target/release/porten run
```

### Checking a download

Every archive and the image are built on GitHub from the release's tag, by [.github/workflows/release.yml](.github/workflows/release.yml), and GitHub keeps a signed record of which commit and which run each came from. With [GitHub's command line](https://cli.github.com/):

```sh
gh attestation verify porten-0.1.0-x86_64-unknown-linux-gnu.tar.gz --repo avantexa/porten
gh attestation verify oci://ghcr.io/avantexa/porten:0.1.0 --repo avantexa/porten
```

`SHA256SUMS` beside the archives says what each one's checksum is (`sha256sum -c SHA256SUMS --ignore-missing`): that a download arrived whole, not where it came from. `porten --version` says the version and the commit the binary was built from.

The licences of what is built into the binary are in `THIRD-PARTY-LICENSES`, and those of Rust's standard library in `THIRD-PARTY-LICENSES-RUST.html`: beside the binary in each archive, and in `/usr/share/doc/porten` in the image.

## Commands

| Command | What it does |
| --- | --- |
| `run [--config PATH] [--watch] [--replace]` | Starts the proxy in the foreground. With `--watch` it reloads when the config, or a certificate file the config names, changes. With `--replace` it takes over from the proxy that runs, without a moment in which nobody listens: see [replacing a running proxy](#replacing-a-running-proxy). |
| `validate [--config PATH]` | Checks the config and exits. Errors point at the line and column. |
| `upgrade [--config PATH]` | Has the running proxy start the one that replaces it, from the program it was started as, which may be a new version by now: see [replacing a running proxy](#replacing-a-running-proxy). |
| `reload [--config PATH]` | Validates the config, asks the running proxy to load it, and prints the proxy's answer. |
| `show-config [--config PATH]` | Prints the config that the running proxy runs, with its imports resolved. |
| `security [--config PATH]` | Prints the bans in force and how often each site's rules applied, as JSON. |
| `top [what] [--window 10s\|1m\|10m] [--rows N] [--json] [--config PATH]` | Shows what the requests of the moment have in common: the clients, networks, paths and `User-Agent`s that most of them have, see [what the requests have in common](#what-the-requests-have-in-common). |
| `unban <address> [--config PATH]` | Lifts the bans of a client. |
| `maintenance [on \| off <site>] [--config PATH]` | Takes a site down for maintenance, or brings it back; without arguments, says which sites are down. See [error pages and maintenance](#error-pages-and-maintenance). |
| `purge [--config PATH]` | Drops every response that the [cache](#keeping-responses) keeps. |
| `docker-gate --listen <socket or address> [--docker PATH]` | Passes on to Docker's socket the calls that [sites from container labels](#sites-from-container-labels) read, and refuses every other: for the proxy to be given in place of the socket. |
| `hash-password` | Reads a password from standard input and prints the hash that `basic_auth` takes. |
| `root-cert` | Prints the root certificate that signs `tls internal` sites, for clients to trust. |

The config file defaults to `Proxyfile` in the current directory. Sending `SIGHUP` to the process also reloads.

`porten --version` prints the version, and after it the commit the binary was built from where the build was told it: a release's and the image's are.

`reload`, `upgrade`, `show-config`, `security`, `top`, `unban` and `purge` reach the proxy through a socket that only the user the proxy runs as can open, see [where the proxy keeps its sockets](#where-the-proxy-keeps-its-sockets). That is all the login there is, and it needs no port: run them as that user, in a container with `docker exec` or `kubectl exec`. `--config` says which proxy is meant, by the storage its config names. `SIGTERM` shuts the proxy down as described under `grace_period`, and so does `SIGQUIT`.

## The Proxyfile

A file is an optional global block followed by sites. A site is one or more addresses and the directives that handle its requests. See [examples/Proxyfile](examples/Proxyfile).

### Splitting the config

`import <file>` on a line of its own is replaced with the contents of that file. A `*` in the file name imports every matching file, in name order:

```
{
    email admin@example.com
}

import sites/*.proxy
```

Paths are relative to the file that contains the import. An import can appear anywhere, also inside a block, and imported files can import others. Errors name the file and line they are in, and `--watch` follows imported files, including new ones that a pattern matches.

### Snippets

A snippet is a block of directives with a name, written once and used in several sites. Define it outside the sites as `(name) { ... }`, and pull it in with `import name`:

```
(secure) {
    header Strict-Transport-Security "max-age=31536000"
    header X-Frame-Options DENY
    compress
}

(app) {
    import secure
    reverse_proxy :{args[0]} {
        health_check /healthz
    }
}

blog.example.com {
    import app 3000
}

shop.example.com {
    import app 4000
    basic_auth /admin/* alice {$ADMIN_HASH}
}
```

- Words after the name replace `{args[0]}`, `{args[1]}` and so on. The number given must be the number the snippet uses.
- A snippet has to be defined above its first use; it can live in an imported file. Snippets can import other snippets, and can be used inside a directive's block too.
- When a snippet and a file have the same name, `import` means the snippet.

### Environment variables

`{$NAME}` anywhere in the file is replaced with the value of that environment variable, and `{$NAME:fallback}` with the fallback when it is not set:

```
example.com {
    reverse_proxy {$APP_HOST:localhost}:{$APP_PORT}
}
```

A variable that is not set and has no fallback is an error. The value is inserted before the file is parsed, so put the reference in quotes if the value may contain spaces. Variables are read again on every reload, from the environment the proxy was started with.

### Site addresses

The address decides the protocol:

| Address | Served as |
| --- | --- |
| `example.com` | HTTPS with an automatic certificate; HTTP redirects to it |
| `http://example.com` | Plain HTTP |
| `:8080` | Plain HTTP on that port, for any hostname |
| `localhost`, `10.0.0.5`, `app.internal`, `app.home.arpa`, `intranet` | Plain HTTP, since no public authority can issue for these names |
| `https://localhost` | HTTPS with a certificate from the proxy's own authority, see below |
| `*.example.com` | Any subdomain; needs a `tls` directive |
| `tcp://:5432` | No HTTP: what connects to the port is passed on to an upstream as it is, see "Ports for other protocols" |
| `udp://:53` | The same for datagrams |
| `tcp://mqtt.example.com:8883` | A port shared by names: TLS for this name is ended here, or passed on unread, see "TLS on a port" |

Separate several addresses with commas or spaces. A port can follow any host (`example.com:8443`).

A request is for the site whose address its `Host` names, in any case and with or without the dot that ends a name written out in full (`example.com.`). A `Host` that is neither a name nor an address is answered `400`, and so is one with anything but a port after the name (`example.com:80/path`, `example.com:80, other.example`, `example.com:abc`), with a colon in the name, or with brackets around anything but an IPv6 address: the upstream is sent the `Host` as it was written. Over HTTP/1.1 a request names its host: one without a `Host` is answered `400`, also where a site answers for the whole port, and so is a request over HTTP/1.0 that names a host in its first line alone (`GET http://example.com/`).

### Directives

**`reverse_proxy [path] <upstream>...`** forwards requests. Upstreams are `host:port`, `:port` for this machine, `https://host` for a TLS upstream, `h2c://host:port` for one that speaks HTTP/2 without TLS, or `unix//path/to/app.sock` for one on a Unix socket (`unix+h2c//path` for HTTP/2). Several upstreams are balanced round-robin unless `balance` says otherwise.

```
reverse_proxy /api/* 10.0.0.1:8080 10.0.0.2:8080 {
    health_check /healthz
}
```

- `balance ip_hash` inside the block sends each client address to the same upstream every time, for applications that keep session state in memory. If that upstream is down the client moves to another one, and adding or removing an upstream moves only some of the clients. Behind another proxy or load balancer, name it in `trusted_proxies`; otherwise every request appears to come from it and `ip_hash` cannot tell clients apart. `balance least_conn` sends each request to the upstream with the fewest requests in progress, which suits upstreams whose requests vary a lot in how long they take. `balance random` draws two upstreams at random and sends the request to the one with fewer in progress: nearly as even as `least_conn`, and where several proxies share the upstreams, as replicas do, they do not all send the next request to the same idle one, which each would think least busy. `balance random <n>` draws n, from 1 to 5: 1 is plain random. The default is `balance round_robin`.
- `balance hash <what>...` sends every request with the same key to the same upstream: for caches that each keep a part, a tenant's data that one server holds, a user's session. What it is hashed by is `uri` (path and query), `path`, `ip` (the client's address, which is `ip_hash`), `header <name>` (every line of it, as one), `cookie <name>` or `query <name>` (every value of it, as one), as they are sent: `?t=a%62` is not `?t=ab`. Of several, the first that the request has, and that is not empty, is the key: `balance hash cookie session header X-User ip`. A request with none of them is not all sent to one upstream, as an empty key would be: it goes by `fallback round_robin` (the default), `least_conn` or `random`, written last. On a TCP or UDP port only `ip` can be hashed by.
  - **When an upstream is out**, its keys are spread over the others by their weights, and come back to it when it is in again; nobody else's move. An upstream is given its weight's share of the keys, and one of weight 0 none. Every replica, and every version of Porten, sends a key to the same upstream: the hash has no seed (rendezvous hashing over FNV-1a, which nginx, HAProxy and Envoy leave to a ring). Hashing became this in a version of December 2026, which sent each `ip_hash` client once to another upstream than before.
  - **A key is the client's to choose**, where it is a header, a cookie or the query: a client can send all of its requests to one upstream, or every one of them to another. Keep `rate_limit` on such a route.
- Upstreams are checked every 5 seconds: a TCP connect by default, a GET expecting 200 when `health_check <path>` is set, or gRPC's own check with `health_check grpc`, see [gRPC](#grpc). Two failures take an upstream out of rotation and one success brings it back.
- A connection that is refused, or not established within 3 seconds, is retried on the next upstream, so a dead upstream does not fail requests while waiting for the health check. That upstream is then passed over for 5 seconds, unless no other is left.
- An answer whose head is not well formed is a `502`. That includes a header with a space between its name and the colon (`Content-Length : 2`) and one folded over several lines, which old servers and devices sometimes send: both leave room for two readers to understand an answer differently.
- A request that an upstream over HTTP/2 says it has not looked at is sent again, whatever its method: an upstream says so when it closes a connection in good order, as nginx does after every 1,000 requests and a gRPC server when a connection has reached its age, to the requests that came just then. If more than 64 KiB of the request's body has passed by then, it cannot be sent again and is answered `502`.
- Hostnames are resolved again every 10 seconds.
- **An upstream named by DNS SRV records** (`_http._tcp.app.example.com`, without a port) is every target that its records of the lowest priority name, on the port each gives, as Consul, Kubernetes' headless services (`_http._tcp.app.default.svc.cluster.local`) and others publish them. Written as HAProxy writes them: a name whose first label begins with `_`.
  - **What is taken:** the records of the lowest priority only, which RFC 2782 has a client try first; when DNS no longer has those, the next priority's. A target that fails its health check is passed over as any upstream is, but does not bring in the next priority: give such upstreams the same priority to share the load, and use the next for what should only answer when the others are gone from DNS. The records' weights share requests out between their targets: an address of theirs gets as many as an address of a hostname on average, so that a change of weights in DNS moves requests between the targets and not away from the route's other upstreams, and a weight of 0 beside others gets the least there is, as the RFC gives it a small chance. `weight` is not set for such an upstream, since its records say it. A change of weights is a change of upstreams: until the next health check, up to 5 seconds, they are taken to be up, and one that is down is passed over when it refuses a connection. At most 64 records of a priority are looked at, the first by their targets' names, and 256 addresses taken.
  - **When they are asked:** at the start and every 10 seconds, of the system's resolvers (`/etc/resolv.conf`), or of those named by `resolvers <ip address[:port]>...` in the block. Write the whole name: no search domain is added. A resolver that does not answer, or answers with an error, is passed for the next, and if none answers the targets found before stay. A target whose addresses cannot be learned keeps those it had, and the rest of the answer is taken; one that answers for IPv4 and not IPv6 has its IPv4 addresses. A lookup has 5 seconds in all, and its targets are asked for together. A name that has no records, no longer exists, or whose targets have no addresses keeps its targets for 30 seconds first, as an answer of a zone being changed may not be the last word; a target of `.`, which says that there is no such service, lets them go at once.
  - **Over TLS** (`https://_https._tcp.app.example.com`) a target is asked for, and its certificate held to, the name the records are of, `app.example.com`, not the target's own name, as RFC 9525 has it, unless `tls { server_name }` says otherwise.
  - On a TCP or UDP port it is written the same way, without a port, and asked of the system's resolvers. `forward_auth` and `mirror` do not take one.
- An upstream that sends nothing for 60 seconds while a request waits on it gets the request answered with `504`. `timeout <seconds>` inside the block changes that for the route; the request is not retried. The same limit covers WebSockets, so raise it for connections that stay quiet for longer (`timeout 3600`).
- **A WebSocket is carried by the proxy itself** once its upstream has agreed, not by Pingora: it reads a connection only when something has come, into a buffer the WebSockets of a thread share, so an idle one holds no buffer of its own. Over TLS, 2,000 held through one proxy took 12 to 13 KiB each, where Pingora had taken 57 (what the others take is [next to them](#next-to-nginx-caddy-and-haproxy)), and a message took 27% less of the processor. Every HTTP/1.1 connection is lent to Pingora through one more step for that, which in six rounds of requests flat out, plain and over TLS, cost nothing that could be told from one start to the next. When one end says it is done, the other is told and has five seconds from its last word to finish, where Pingora closed both at once and lost what was still on its way. A client that renews its TLS keys goes on. A WebSocket whose upstream is reached over TLS, or whose client sent anything before its upgrade was answered, is carried by Pingora as before; the route's `timeout`, `forward_auth`, bans and the access log hold for every one.
- A request body larger than the global `max_body` is refused with `413`. `max_body <size>` inside the block sets a different limit for the route.
- The request path and `Host` header are passed through as they came, except that `.` and `..` in the path are resolved first, see "How a path is read". `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` are set to what the proxy saw, replacing any the client sent. Requests that arrive through one of the `trusted_proxies` keep theirs, with the proxy's address added to `X-Forwarded-For`. Every other header in which a proxy says who the client is or how it came is removed from a client's request: `Forwarded`, `X-Real-IP` and the rest of the `X-Forwarded-` family, such as `X-Forwarded-Port` and `X-Forwarded-User`. So is a header that differs from one of these, or from another one the proxy writes, only by an underscore in place of a hyphen (`X_Forwarded_For`, `Client_Cert`): an application in PHP, Python or Ruby cannot tell the two apart. To send such a header yourself, set it with `header_up`.
- `strip_prefix` inside the block removes the directive's path from the request before it goes upstream: with `reverse_proxy /api/* :3000`, a request for `/api/users` reaches the upstream as `/users`. Without it the path is passed through unchanged.
- `weight <upstream> <n>` inside the block gives an upstream a larger or smaller share of the requests than the others: `weight big:8080 3` gives it three for each one that an upstream without a weight gets. A weight is a number from 0 to 100, and 1 unless set.
  - With `balance round_robin` the turns are spread out: weights of 5, 1 and 1 go `a a b a c a a`, not five in a row. With `least_conn` and `random` an upstream with twice the weight counts as equally busy with twice the requests, and `random` draws it twice as often. With `ip_hash` it gets that share of the clients.
  - A name that resolves to several addresses gives each of them the weight.
  - `weight old:8080 0` takes an upstream out without cutting anyone off: it gets no new clients, and the clients that `sticky` keeps with it stay until they are gone. Its requests in progress finish either way.
  - When an upstream is down, its share goes to the others by their weights.
- **An upstream on a Unix socket** (`unix//run/app.sock`) is reached by its path, written from the root and at most 107 bytes long (103 on macOS), with no TLS and no socket of Linux's abstract names (`@name`), which any process on the machine may take first. It is checked, balanced, weighed and retried like any other, gets the client's `Host` as it came, and its WebSockets are handed over too. In the log it is `upstream=unix//run/app.sock`. A socket is not taken from Docker labels, and a port that passes on connections (`tcp://`, `udp://`) passes them on to `host:port` only.
- `canary <upstream>... <percent>%` inside the block has other upstreams answer a share of the route's clients: for trying a new version on a few before all get it.

  ```
  reverse_proxy app-v1:8080 {
      canary app-v2:8080 10% header X-Canary yes
  }
  ```

  - **Who is the canary's goes by the client's address**, not request by request: a page and what it loads come from one version, every replica decides the same, and a client that was the canary's stays so when the share is raised. Behind another proxy or load balancer, name it in `trusted_proxies`, or all clients are one address and go the same way together.
  - **`header <name> <value>`** at the end has any request with that header and value answered by the canary, whoever sends it: for looking at the new version yourself. `canary app-v2:8080 0% header X-Canary yes` gives it to nobody else. The header is no secret and no login; anyone who knows it can use it.
  - **`100%` is the switch** from the old upstreams to the new, with the old ones still in the config to switch back to.
  - **The canary's upstreams are a set of their own** with everything the block says: health checks, `balance`, `sticky`, `max_requests`, timeouts and headers. A request that could not connect is tried again among the canary's, not on the others.
  - **A canary that is down is no error for its clients:** while none of its upstreams is up, they are answered by the others. `porten_canary_requests_total{arm="fallback"}` counts those. The request that finds an upstream gone fails, as it does on any route; a canary that was never up when the proxy started costs a request every five seconds until two health checks have found it down.
  - With `cache`, what the canary answers is kept apart from what the others answer.
  - A request answered by the canary has `arm=canary` on its line in the log, and `porten_canary_requests_total{site,route,arm}` counts by `canary`, `stable` and `fallback`.
- `sticky` inside the block keeps each client with the upstream that answered it first, by a cookie. This is for applications that keep a session in the memory of one server, and unlike `balance ip_hash` it tells apart clients that share an address, and moves nobody when an upstream is added.
  - The first response to a client sets the cookie, named `sticky` unless you give a name (`sticky SERVERID`). It lasts as long as the browser is open, is for the paths of the route, is kept from scripts (`HttpOnly`), and is sent over TLS only where it was set over TLS. It is `SameSite=Lax`: requests that another site's pages make to this one in the background come without it, and are balanced as without `sticky`. The response that sets it also says `Cache-Control: private`, so that a cache in front of the proxy does not hand one client's cookie to the next.
  - The cookie says nothing about the upstream: it is a keyed hash, not an address. A client can still send back any cookie it was ever given, and so choose among the upstreams it has been to. Nothing in a cookie can prevent that; what bounds a client is `rate_limit` and `max_requests`.
  - `balance` decides who answers a client that has no cookie yet. A client whose upstream is down, or gone from the config, is answered by another and given that one's cookie.
  - With `max_requests`, a client whose own upstream is full is answered by one that has a place, for that request, and keeps its cookie: its next request is back with its own. Places are waited for in one line for the whole route, and a request that waited for one upstream alone would hold up the others. Where a request on the wrong server is worse than a wait, give the upstreams more places than their clients need at once.
  - The key of the hash is made once and kept in `storage`. Replicas that share `storage` make the same cookies, so a client stays with its upstream whichever replica it reaches. Replicas that do not would each tie it to an upstream of their own choosing.
  - A client that keeps no cookies, as most gRPC and API clients, is answered as without `sticky`.
- `max_requests <n>` inside the block gives each upstream at most `n` requests at once and makes the rest wait their turn, see "A limit on requests in progress".
- An upstream is spoken to over HTTP/1.1 unless something says otherwise:
  - **`h2c://host:port`** is an upstream that speaks HTTP/2 without TLS, from the first byte and nothing else: what a gRPC server without TLS does. Without TLS there is nothing to agree on a version by, so it has to be written.
  - **`http2 on`** inside the block offers HTTP/2 to the upstreams reached over TLS (`https://`), which say in the handshake whether they speak it; one that does not is spoken to over HTTP/1.1 all the same.
  - **A gRPC call** goes over HTTP/2 to an upstream with TLS whatever the block says, since no other version carries one, see [gRPC](#grpc).
  - Over HTTP/2, up to 100 requests share a connection to an upstream, or as many as the upstream allows. One beyond that has another connection made for it, or waits for a place on one that is there. What an upstream sends after the body of a response (trailers) is passed on to a client that speaks HTTP/2, unless the proxy compresses the response.
  - A WebSocket is asked for over HTTP/1.1 whatever else the upstream speaks, so an `h2c://` upstream has none.
  - `health_check <path>` asks the way requests do.
  - **Why it is off unless asked for**: it is quicker when the proxy is given all it can take, and no quicker or slower when it is not. Measured on two processors against a backend over TLS that answers at once: flat out, a request cost the proxy 5 to 42% less processor time over HTTP/2 than over HTTP/1.1, whatever it was. At a steady rate it cost about the same for short answers, uploads and pages of up to 256 KiB that the proxy compresses (between 4% less and 6% more), and 20% more for a page of 33 KB passed on as it is, which comes over HTTP/2 in more and smaller pieces.
- `tls` inside the block says how the upstreams reached over TLS (`https://`) are spoken to, where the system's way is not the right one: a server with a certificate from an authority of its own, as Proxmox has, or one that wants a certificate from the proxy.

  ```
  reverse_proxy https://10.0.0.5:8006 {
      tls {
          ca /etc/porten/pve-root-ca.pem
          server_name pve.home.arpa
      }
  }
  ```

  - **`ca <file>...`** names the authorities that the upstreams' certificates are held to, in place of those the system trusts, for this route alone: another route to the same upstream trusts what the system trusts. Proxmox keeps its own in `/etc/pve/pve-root-ca.pem`.
  - **`client_cert <cert file> <key file>`** is the certificate that the proxy shows an upstream that asks for one, with the authorities between it and the upstream's after it in the file. A key with a password is not read: give one without (`openssl pkey -in key.pem -out plain.pem`).
  - **`server_name <name>`** is the name asked for and the one the certificate is held to, in place of the upstream's as written: for an upstream written as an address whose certificate is for a name. The request's `Host` stays the client's. An upstream written as an address, and without `server_name`, is asked for no name, and its certificate is held to the address.
  - **`verify off`** takes any certificate, also one of whoever is between the proxy and the upstream, which then reads and changes everything. The proxy says so each time it loads a config. It is the way to reach a server that signed its own certificate, such as TrueNAS as it comes; a certificate from an authority, as Proxmox has, with `ca`, is better.
  - The files are PEM, read at the start and at every reload, also where the Proxyfile is the same: a certificate renewed in place is read then. A file that cannot be read or used fails the reload, and what runs goes on as it was.
  - The settings go on every connection to the upstreams of the block: requests, health checks, the canary's, and WebSockets, which are handed over at a replacement as others are. A connection made under one route's settings is never used for another route.
- `header_up` changes the request sent to the upstream and `header_down` the response sent to the client, in the same form as `header` below. `header_up` runs after the `X-Forwarded-*` headers are added, so it can replace or remove them, and `header_up Host <name>` sends a different `Host`.

**`file_server [path]`** serves static files.

```
file_server /docs/* {
    root /var/www/docs
}
```

- `root` defaults to the current directory.
- A `/docs/*` path mounts the root there: `/docs/guide.html` is read from `/var/www/docs/guide.html`.
- Directories serve their `index.html`. With `browse` in the block, a directory that has none shows a listing of its contents instead of `404`.
- `fallback /index.html` in the block serves that file whenever the requested one does not exist, which is what a single-page app needs.
- `precompressed` in the block serves `app.js.br`, `app.js.zst` or `app.js.gz` in place of `app.js` to clients that accept that encoding, so nothing is compressed while serving. Brotli is preferred, then Zstandard, then gzip. Create the compressed files when you build the site, and keep them in step with the originals: the proxy does not check that they match.
- A `Range` request for part of a file is answered with that part, so video seeking and resumed downloads work.
- Dotfiles are never served, except under `.well-known`. Symlinks pointing outside the root are refused.

**`php_fastcgi [path] <address>`** serves a PHP application through a FastCGI server such as php-fpm:

```
example.com {
    php_fastcgi unix//run/php/php-fpm.sock {
        root /var/www/html
    }
}
```

- The address is `host:port`, or `unix/` followed by the path of a socket.
- One directive covers what a PHP site needs. A file that exists is served as it is; a `.php` script that exists is run; a directory runs its `index.php`; and every other path goes to `/index.php`, the front controller of applications such as WordPress or Laravel.
- Only scripts that exist are ever run, so a path like `/uploads/photo.jpg/x.php` does not execute an uploaded file.
- `root` is the application's directory. The proxy looks at the files itself, so it needs the directory at the same path as the FastCGI server sees it.
- In the block, `timeout <seconds>` (60) is how long the server may take to print something, each time: what a script writes to its error output goes to the log and gives it no more time. `max_body <size>` is the largest request body, and `env <NAME> <value>` gives every script an extra variable.
- A script gets the request's headers as `HTTP_` variables, except those with an underscore in their name: `X_Forwarded_For` would be the same variable as `X-Forwarded-For`.
- A request body is held in memory until it is complete and sent, so raise `max_body` with care for large uploads. It keeps the pace of any body: 20 seconds to begin, then 500 bytes a second, or `408`.
- A FastCGI server runs a few requests at once, five in php-fpm as it comes, and a worker is busy until its whole answer has been taken off it. So an answer is taken as fast as the server gives it, a megabyte of it at the most and 64 MiB of all answers together, and passed on to the client from memory: a client that reads slowly keeps a connection of the proxy's, and no worker. A longer answer is taken as its client reads it from there on, and so is any when those 64 MiB are in use. The server's connection is closed with the end of each answer.

**`cache [path matcher]`** keeps the responses of upstreams that say they may be kept, and answers the next request for the same page from memory, see [keeping responses](#keeping-responses).

**`errors <status | 4xx | 5xx>... <file> [{ upstream }]`** answers errors with a page of your own, see [error pages and maintenance](#error-pages-and-maintenance).

**`maintenance [file] { retry_after <time>; allow <address | range>... }`** says what the site answers while it is down for maintenance, see [error pages and maintenance](#error-pages-and-maintenance).

**`tracing off`** or **`tracing { sample <share> }`** leaves the site out of [tracing](#tracing), or traces its own share of requests.

**`log off [path]`** leaves the lines of the site's requests out of the log, or of those on the path: for health checks and the like, see [the lines of requests](#the-lines-of-requests).

**`compress`** compresses the site's responses, proxied or static, for clients that ask for it:

```
example.com {
    compress
    reverse_proxy :3000
}
```

- Zstandard, gzip and Brotli are supported. A client that accepts several gets Zstandard before gzip before Brotli, whatever order it lists them in: Zstandard costs the proxy about half the CPU of gzip for much the same size. One that the client refuses with `q=0` is not used.
- Only text-like content is compressed (HTML, CSS, JavaScript, JSON, SVG and similar). Images, video and responses the upstream already compressed pass through untouched.
- A response that says how long it is, and is no longer than 256 KiB, is compressed in one go when all of it has arrived. A longer one, and one that does not say, is compressed as it comes, which with Zstandard takes some 800 KiB of memory for as long as it is under way.
- A compressed response is passed on without its trailers, where an upstream over HTTP/2 sends any.
- It is off unless a site asks for it, since it trades CPU for bandwidth.

**`redirect [path] <target> [status]`** sends the client somewhere else:

```
www.example.com {
    redirect https://example.com{uri} 308
}

example.com {
    redirect /old-page /new-page
    redirect /blog/* https://blog.example.com{uri} 301
    reverse_proxy :3000
}
```

- The target is a path or a full URL. `{uri}` in it stands for the path and query of the request.
- The status is `302` unless given; `301`, `303`, `307` and `308` are accepted.
- A path takes part in path matching like the paths of the other directives.

**`rewrite [path] <new path>`** serves a request as if another path had been asked for. The client sees no redirect:

```
example.com {
    rewrite /about /about.html
    rewrite /v1/* /api/{rest}
    rewrite /find/* /search?q={rest}
    reverse_proxy :3000
}
```

- `{rest}` is what `/*` matched: with the second line, `/v1/users` becomes `/api/users`. `{path}` is the whole original path and `{query}` the original query.
- The query is kept, unless the new path has a `?` of its own.
- Rewrites happen first. Every other directive, access rules included, sees the new path. The access log shows the path the client asked for.
- When several rewrites cover a path, the most specific one is used, once.

**`allow`, `deny` and `basic_auth`** restrict who may use a site:

```
example.com {
    deny 203.0.113.0/24
    allow /admin/* 10.0.0.0/8 192.168.1.20
    basic_auth /admin/* ada $2b$10$...
    reverse_proxy :3000
}
```

- `deny [path] <address | range>...` refuses those client addresses with `403`. `allow [path] <address | range>...` refuses everyone else. Both accept `private_ranges`, and a deny always wins. An IPv4 client is an IPv4 address to them, also where a socket on every address gives it as IPv6's (`::ffff:192.0.2.7`), on sites, `tcp://` and `udp://` ports and for PROXY senders alike; a range may be written either way (`::ffff:10.0.0.0/104` is `10.0.0.0/8`), and one of IPv6, `::/0` too, holds for no IPv4 client.
- `basic_auth [path] <user> <password hash>` asks for a user name and password. Create the hash with `porten hash-password`, which reads the password from standard input. Repeat the directive for more users.
- With a path, a rule covers only requests matching it; without one, the whole site.
- Behind another proxy or load balancer, set `trusted_proxies` so that the address checked is the client's and not the proxy's.
- Basic auth sends the password with every request, so use it on HTTPS sites only.
- A password check takes a core for tens of milliseconds by design, so guesses are kept from taking them all. Half of the cores check passwords at most; a login that waits more than 5 seconds for one is answered `503`. One client, or one IPv6 /64, has two checks under way at most, and a third is answered `429`: neither is a `401`, which would have a browser ask for the password again. The same login sent with many requests at once, as a browser sends a page's parts, is checked once. A name that no user has is checked against the hash of a user of the path, so where the hashes have one cost, as `hash-password` makes them, and a name has one hash for a path, the time an answer takes does not tell names apart (a name with two is checked against both); and a right password is refused if the client was banned while it was checked. Passwords that passed are remembered until the next reload. A hash made at a cost above 12 is warned about at load: `hash-password` uses 10.

**`client_cert`** opens a site, or some of its paths, only to clients that show a certificate you gave them (mutual TLS):

```
admin.example.com {
    client_cert signed by /etc/porten/staff-ca.pem
    reverse_proxy :3000
}

api.example.com {
    client_cert /partners/* signed by /etc/porten/partners-ca.pem {
        revoked /etc/porten/partners.crl
        tell_upstream
    }
    reverse_proxy :4000
}
```

- `client_cert [path] signed by <file>...` takes a request only from a client whose certificate one of the authorities in those files has signed (PEM; a file may hold several). Anyone else gets `403`, like any client that is refused, and the log line of the request says why (`refused`). Where several lines cover a path, a certificate that one of them takes is enough.
- The certificate has to be good on the day, and be one for clients: the certificate of a web server from the same authority is not taken. A client may send along the certificates that lead from its own to the authority; a file may also name such an authority in between, to take only what that one signed.
- `revoked <file>...` in a block names lists of the certificates that the authorities took back (CRLs, in PEM or DER). With it, each authority needs its list: a certificate whose authority has none is refused, and so is every certificate of an authority whose list is past the day the next one was due. The log says which it was, and warns of a list that is out of date when it is read. A list is gone through whenever a certificate is checked, so keep it to what is current: with a thousand certificates on it a check takes about a tenth of a millisecond, and a hundred times as many take a hundred times as long.
- The files are read when the proxy starts and with every reload; with `--watch`, a new list is picked up when its file changes. A file that cannot be used stops the reload, and what is running goes on as it was.
- **A port that asks for new authorities needs a restart.** A reload that would have a port ask its clients for a certificate from an authority it did not ask for before is refused, and says so: the first `client_cert` on a port, or a line that names an authority the others on the port do not. A client that comes back within a day has its TLS session taken up as it was, so it would not be asked, and would be refused until it connected afresh. Lists of revoked certificates, new files for the same authorities, more lines for them and fewer lines are all taken up by a reload.
- **What it proves** is that the client holds the key to a certificate from your authority; without the key the TLS handshake fails, and nothing is answered. The log line of a request has whose certificate it was (`client_cert`). A certificate is checked once for a connection and then again every ten seconds, which takes some fifty microseconds; the requests in between cost next to nothing.
- `tell_upstream` in the block tells the upstream which certificate it was, so that it can decide which of your clients may do what: in the header `Client-Cert` as RFC 9440 has it, the certificate in base64 between colons. It adds a kilobyte or two to each request, which is why it has to be asked for.
- **A client cannot say so itself.** Once a site asks for certificates, a `Client-Cert` or `Client-Cert-Chain` header that a client sends is removed from its request, on every site of the proxy: two sites may share an upstream. Only a proxy in front that is listed in `trusted_proxies` is believed, on the sites that ask for no certificate themselves.
- **Every client of the port is asked.** A certificate is shown in the TLS handshake, before the proxy knows which path a request is for, and one port serves all sites. So a client that connects is asked whether it has a certificate from these authorities, also for the other sites on the port, and may have none; whether it is let in is decided for each request, by the lines of the site and path that the request is for. A browser that holds such a certificate asks its user on those other sites as well. To spare them that, give the site a port of its own (`https://admin.example.com:8443`).
- A request on a connection that was made for another site, which a browser does where one certificate covers both, and that shows nothing the site takes, is answered `421`: that has the browser come back on a connection of its own.
- A refusal counts as a failure for the site's `ban`, like any `403`.
- It needs HTTPS: a site with an `http://` address cannot ask. Nor can a certificate be shown over HTTP/3, so a site with `client_cert` does not offer it, and a path that asks for a certificate answers `421` there.

**`forward_auth [path] <upstream>`** asks another service whether a request may proceed, which is how single sign-on gateways such as Authelia and oauth2-proxy are put in front of an application:

```
app.example.com {
    forward_auth authelia:9091 {
        uri /api/authz/forward-auth
        copy_headers Remote-User Remote-Groups Remote-Email
    }
    reverse_proxy :3000
}
```

- For each request, the service gets a `GET` for `uri` (default `/`) with the request's headers, cookies included, and `X-Forwarded-Method`, `-Proto`, `-Host`, `-Uri` and `-For` describing it. The request body is not sent. Headers in which a client could describe the request otherwise are left out: `X-Original-URL`, `X-Original-Method`, `X-Real-IP` and their like.
- If the service answers with a `2xx`, the request goes on. The headers named in `copy_headers` are taken from its answer and sent to the upstream; whatever the client sent under those names is dropped, on every path of the site and not only where the service is asked, since the same application is behind all of them.
- Any other answer, such as a redirect to a login page, is returned to the client as it is.
- If the service cannot be reached, the request fails with `502`.

**`mirror [path] <upstream>...`** sends a copy of requests to another upstream, whose answer nobody hears: to try a new version on real traffic, or to fill a test system with it.

```
example.com {
    mirror /api/* shadow:8080 {
        percent 10
        header_up -Authorization
    }
    reverse_proxy :3000
}
```

- **The copy is the request as the upstream gets it**: its method, path, `Host` and every header, cookies and `Authorization` included, with the body as it comes. The upstreams of a mirror take turns at random. **What reaches the mirror is what reaches the application**: send copies only to a system that may see your users' sessions and passwords, or remove what it must not see with `header_up` (`header_up -Authorization`, `header_up -Cookie`).
- **The client is never held up.** The copy is sent beside the request, and its answer is read and thrown away. A mirror that takes a body slower than the client sends it is cut off once it is 1 MiB behind; one that stays silent for 10 seconds, or has not answered in whole 10 seconds after the body's end, is given up on. A copy is not sent again when it fails.
- `percent <0 to 100>` copies that share of the requests, picked at random; `percent 0.5` is one in two hundred. Without it every request is copied.
- `max_requests <n>` is how many copies may be under way at once, 100 if not said; a million at most. A request that comes when that many are is not copied, and is counted as `dropped`: a mirror that is slow or down costs the proxy no more than that.
- Every mirror that covers a request that goes to an upstream is sent a copy of it, whichever `reverse_proxy` takes it. **Inside a `reverse_proxy`** a mirror is sent copies of what that route serves, and of nothing else: `reverse_proxy :3000 { mirror shadow:8080 }` copies the requests that go to `:3000`, and not those that a `reverse_proxy /api/*` beside it takes. It takes the same options in its own block, and with a `canary` its copies are of what both answer, under one `max_requests`.
- Not copied, as they do not go to an upstream: what `file_server`, `php_fastcgi` and `redirect` answer, and what is answered from the cache. Nor WebSockets and other upgrades, gRPC calls, and requests that come while the proxy stops. A request that is tried again on another connection or upstream is copied once.
- A mirror is spoken to over HTTP/1.1, or HTTPS with `https://`, at whichever address of its name answers.
- `porten_mirror_requests_total{result}` counts the copies: `answered` (with any status), `failed` (not reached, or no answer in time), `dropped` (`max_requests` was reached) and `cut` (behind on the body, or the client's request broke off).

**`rate_limit`, `ban` and `exempt`** stop clients that ask too much or keep being refused:

```
example.com {
    rate_limit 100/min
    rate_limit /login 5/min
    ban for 15m after 10 failures
    exempt 10.0.0.0/8
    reverse_proxy :3000
}
```

- `rate_limit [path] <number>/<s | min | h> [per <client | subnet | fingerprint | asn | country>...] [under_attack] [delay <time>]` answers that many requests per client a second, minute or hour, and refuses the rest with `429`. What counts is the present second, minute or hour, together with as much of the one before as is still within the last: a client that sends its share at the very end of one gets more as the next goes on, so that any second, minute or hour holds twice the number at the most. Refused requests are not counted, so a client that keeps asking still gets its share. Every limit that covers a request counts it: a login above counts against both.
  - **`per subnet`** at the end counts the requests of a whole part of the net together, where a limit otherwise counts each client by itself: `rate_limit 600/min per subnet`. That is for a client that sends from a range of addresses, a new one for every few requests, which a limit for each address never sees. The part is a /24 of IPv4 (256 addresses) and a /48 of IPv6, which is what a hosting customer or a site is commonly given. An office or a mobile carrier is behind one such part too, so the number has to hold everybody there: several times the limit for one client. A site can have both, `rate_limit 120/min` and `rate_limit 600/min per subnet`, and a request counts against each.
  - **`per fingerprint`** counts together what looks like the same kind of program, whatever address it comes from: `rate_limit 3000/min per fingerprint`. That is for a flood that sends a request or two from each of thousands of addresses, which no limit by address or part of the net sees.
    - **What a fingerprint is.** A program says in its opening message of TLS which versions, ciphers, groups, signatures and extensions it knows. Porten makes one value of that, sixteen hexadecimal digits, leaving out what a client changes from one connection to the next (the name it asks for, the order of its extensions, padding, the values that are there to be ignored, what belongs to a session it takes up again). It is Porten's own value, in no other tool's format, and not to be compared with any other's.
    - **It names a kind of program, not a client.** Every copy of one browser release has the same, and so has every copy of one attack tool. So the number has to hold all the visitors that use the most common browser: look at the `fingerprint` field of the log first to see how the site's visitors are spread.
    - **What it does not hold**, since a client sends what it likes:
      - A tool that changes its opening message for every connection has a new fingerprint each time, and no limit per fingerprint ever counts it twice. Most flood tools today do not; one that does is held by the limits per client and per part of the net, which is why these stay.
      - A tool that sends the opening message of a common browser shares that browser's limit, and can use it up: its visitors are then refused with the flood. That is the price of a limit per fingerprint alone, which is one for the time of an attack. Within a part of the net (`per subnet fingerprint`) the damage stays in that part.
      - Over HTTP/3 there is no fingerprint yet. Where a site is served over it (`http3`), a flood can come that way and is counted by client.
    - **With an address or a part of the net:** `per subnet fingerprint` counts a kind of program within one part of the net, `per client fingerprint` at one address. Both are narrower than the limit without the fingerprint: a client that changes its opening message has a new share each time. They go beside a limit `per subnet` or per client, never in its place: `rate_limit 600/min` and `rate_limit 120/min per client fingerprint` give each program behind an address its share and the address a ceiling.
    - **What a shared limit refuses is not held against the client.** A limit that counted a request together with those of other clients (`per subnet`, `per fingerprint`, `per asn`, `per country`) refuses whoever comes when the others have used it up. Where a `ban` counts `429` among its failures, such a refusal does not count. One that the limit counted by the client alone does: a request without a fingerprint under `per fingerprint`, one from an address that the database does not know under `per asn`, or any under `per client fingerprint`. And where the client's own limit is full as well, that is the one that refuses, and it counts.
    - **What has no fingerprint** is counted by its subnet if the rule says `subnet`, and by its client otherwise: requests over plain HTTP and over HTTP/3, and those that come through a trusted proxy (`trusted_proxies` in the [global options](#global-options)), whose connection is that proxy's and looks the same for every client behind it. Behind a load balancer that passes TLS through and says whose a connection is (`proxy_protocol`), the opening message is the client's own.
    - **A TLS client cannot come without one.** Where the config asks for the fingerprint, a connection whose opening message cannot be read whole within its first 16 KiB has no handshake. TLS itself would take a warning sent before the message, or a message of 64 KiB, and a tool would hide behind either.
    - **`{fingerprint}`** is the same value as a [placeholder](#placeholders) and as a field of the log (`fields ... fingerprint`). Porten reads the opening message only where the config asks for the fingerprint in one of these ways, when a connection begins: connections that were open before a reload that first asks for it have none until they are made again.
    - **The counters** of such a limit fill with fingerprints as those of others fill with addresses, and make room the same way: the entries that counted least go first. Fingerprints cost a tool nothing to make, where addresses cost it something.
  - **`per asn`** and **`per country`** count together what comes from one network (autonomous system: a hosting company, a carrier, a university) or one country: `rate_limit 2000/min per asn`. A flood from rented servers comes from a handful of networks whatever addresses it uses, and a limit per network holds it where a limit per part of the net sees thousands of parts.
    - **They need a database** that says where an address is from, which Porten does not ship: `geoip <file>...` in the [global options](#global-options) names one or more in MaxMind's DB format (`.mmdb`). Free ones that fit are DB-IP's Lite databases, IPinfo's Lite database and MaxMind's GeoLite2, each under its own terms. A config that asks where an address is from without a database (a limit, a placeholder, a field of the log) is refused, by `porten validate` too, and so is one whose file is no such database. Where the databases named say nothing of what is asked for, as a file of countries says of no address which network it is in, the log warns of it when they are read: the limit counts by client then. A file is read whole into memory (of 256 MiB at most: the databases of countries and of networks are a tenth of that) when the proxy starts and at a reload if it has changed since, which is how a newer file is taken up. Where several are named, the first that knows an address says what it is. A path that does not begin at the root is taken from the directory the proxy runs in. Replicas that share their counts need the same database, or they count one address under different networks.
    - **Wide limits lock out many.** A network can be a whole carrier and a country is a country: the number is for everybody in it, and such a limit is one for an attack, far above what the site sees on a normal day.
    - **With other parts:** `per asn fingerprint` counts one kind of program within one network, the combination that the large providers sell for this. `per asn country` counts the part of a network that is in one country. Not with `client` or `subnet`, which are in one network and one country anyway. An address that the database does not know, or a request that lacks any other part the rule names, is counted by its client: not together with all the others that lack it.
    - **`{asn}`** and **`{country}`** are [placeholders](#placeholders) and fields of the log, the number of the network and the two letters of the country.
  - **`under_attack`** at the end makes it a limit for the time of an attack: `rate_limit 20/s per fingerprint under_attack`. It counts nothing until the site is [under attack](#a-site-under-attack), and then only what comes without a pass and is not given the task. That is the place for the wide limits above, which on a normal day would have to hold every visitor of the site.
  - **`delay <time>`** at the end holds a request that is over the limit for that long before it is told so, from a tenth of a second to ten: `rate_limit /login 5/min delay 2s`. That is for a program that sends its next request when the last was answered, as a tool that tries passwords does: it asks as often as it is answered, and is answered less often. One request of a client is held at a time, so a program that asks over many connections from one address is slowed on one of them; a flood that is slowed as a whole is one from many addresses, each on a connection or two. It does nothing against one that sends at a rate whatever comes back, and it is no ban: the request is refused all the same, with the `429` it would have had.
    - **Within bounds, since a request that is held has a connection of the proxy's:** no more are held at once than a sixteenth of the connections there is room for (1,024 at the most), one of a client at a time, and none while more than half of the room is taken. What is beyond that is told at once, as without `delay`.
    - **Room is not kept from anything by it.** When a connection finds none, the requests that are held are answered, and over HTTP/1.1 their connections closed after the answer; what else can go is asked to as before. They are answered too when the proxy is told to stop, or hands its work over.
    - **Not held:** a request that brings more of a body than a form does (8 KiB), or does not say how long its body is, whose client is still sending; a call of gRPC, which has a deadline; and one with the pass of a site under attack, which is a browser's. A login's form is held, and nothing of it is read; over HTTP/2 and HTTP/3 not one that comes through a proxy in front (`trusted_proxies`), whose connection carries the forms of many.
    - **A client that does not wait to be told was refused all the same:** where a `ban` counts what limits refuse (`status 429`), a request that its client takes back while it is held, or closes the connection of, counts as its `429` would have.
    - **Where more than one limit is full,** the request is held for as long as the longest of them says. The time it was held is part of the request's time in the log and in the site's figures.
    - **Over HTTP/2 and HTTP/3** it is the one request that is held, and the others on its connection go on. A client that closes its connection, or takes the request back, is let go at once; over HTTP/1.1 one that sent a form is not seen to have left until its time is up.
    - **nginx's `delay=` is something else:** it spreads out what is within a `burst` and so is served. This holds what is refused, as HAProxy's `tarpit` does.
    - Not together with `count`, which refuses nothing.
- `ban for <time> after <number> failures` shuts a client out of the site for that long, with `403`, once that many of its requests were refused within ten minutes; `in <time>` at the end sets another span to count them in (`ban for 1d after 20 failures in 1h`). A failure is a `401` or `403` answer, from the proxy or the upstream, so wrong passwords and `deny` rules count. Not the `401` that `basic_auth` answers a request that offered no login at all: that is the proxy asking for one, as it asks every browser on its first request, and nobody has failed at anything. An upstream that asks so itself, or the service of a `forward_auth`, cannot be told from one that refuses, and its `401` counts. `status 401 403 404` in a block changes which answers do. Being rate limited is not a failure, unless `429` is in that list. Each of a ban's times is a year at the most; for an address to stay out for good, `deny` it. A ban holds for the client's requests under way when it begins, as for those after: one that has not gone to the upstream, or to PHP, yet does not go, and the answer to one that has is not passed on, nor the cookie it sets, and a stream with no end is let go of; so a right password among many sent at once is no way in once the wrong ones have the client banned. The proxy's own `basic_auth` checks no more than two passwords of a client at once.
- **A client that comes back is banned for longer**, if the rule says so: `ban for 15m doubling up to 1d after 10 failures` bans for fifteen minutes the first time, and for twice as long each time the client earns another ban, up to a day. It has come back if its last ban ended less than that longest time ago, here a day; a client that keeps out of trouble for that long starts over at fifteen minutes. A ban that is lifted with `porten unban` is forgotten with those before it. The log line of a ban says when others came before it.
- **A browser at a banned address can show it is not the one that was banned.** A page on another site can make its visitors' browsers ask yours for ten things that are refused, and so get their address banned, an office or a home with it. So over HTTPS, a browser that asks for a page from a banned address gets a short task instead of the `403`, which its script works out by itself in a second or two, and a cookie for having done it. With that cookie the browser is let in until the ban ends: the page asks for itself again, or, where another site sent the browser there, shows a link to it, so that no other site can have a page asked for with the site's cookies. The cookie is `SameSite=Strict`, so no other site can make the browser send it, and `HttpOnly`, and it holds only for that address and that ban. What the browser is refused after that counts against its cookie, not the address, and as many as the rule allows ban the cookie in turn. An address gets eight cookies per ban on each replica, so a scanner that does the task gets eight times as many tries. A ban of a cookie, unlike one of an address, makes way when the table is full. What a page loads, an API client and plain HTTP get the `403` as before. `challenge off` in the ban's block turns this off, and a ban in `count` mode has no use for it.
  - A ban another site can cause is worth keeping short for the clients that cannot do the task: `doubling up to 1h` rather than a day.
  - The log line of a request let in by a cookie has `cleared`, the address that its refusals count under, from `ff00::/16`, which no client can have. A ban of a cookie is logged as one of `the clearance ff00:…`, and `porten security` lists it under that address.
  - It works without a key that replicas would share: the cookie is the work done for the address and the time the ban ends, which any replica can check. Anubis, BunkerWeb and the others each share a key or a store between their instances for this.
- **A banned client that keeps coming is no longer answered.** Telling a client that it is banned takes a TLS handshake first, for each connection it makes, which with its line in the log costs the proxy five times what closing the connection does (389 µs of processor time against 78 µs, measured with 200 banned addresses that made 5,000 to 10,000 connections a second). A person who is told stops. A program does not, so once a client was told eight times at once, or more often than every ten seconds after that, its connections for that site are closed before their handshake: counted (`porten_banned_connections_closed_total`), and not logged one by one. That lasts ten seconds, after which it is told again, three times, and then twice as long each time it goes on, up to two minutes.
  - **By address and by site.** The name a client asks for in its handshake says which site it wants, and only connections for the site that banned it are closed: a client banned from one site is served by the others as before. One that names no site of the proxy is closed while any site keeps it out.
  - **What it asks over a connection it already had** is answered `403` as before, and that connection is closed after the answer: over HTTP/2 the client is told to go on elsewhere (GOAWAY). One that takes no notice is closed once nothing was asked over it for ten seconds, or after some hundred more requests.
  - **An address where a browser did the task is let in.** Its cookie is said after the handshake, so while a cookie is let in for a banned address, every connection from that address has its handshake, and those without the cookie their `403`. A browser's connection is not closed after an answer, so that it can send the work in over the one it was given the task on, and its page tries again for a while if it cannot. With `replicas`, the others are told when a browser was first let in from a banned address, and a proxy that takes over is too: the door stays open there as well, and each still asks for the cookie.
  - **The task is no way around the door.** It is cheap for a program too. What comes from such an address without the cookie is told a hundred times at once and ten times a second after that, which is more than an office behind one address comes to. Beyond it the door is shut to the address, cookie or not, for the same ten seconds to two minutes: a browser goes on over the connection it has, and a new one waits until the door opens. A browser behind an address that is closed out before it did the task gets the task when the door next opens, within two minutes of the other giving up.
  - **HTTP/3** does not say which site it is for before its handshake, so an address that any site closes out is refused over QUIC for that time, whatever it asks for, and goes on over TCP, as browsers do by themselves.
  - **Not behind a proxy in front:** a connection from an address in `trusted_proxies` carries the requests of many clients. It is not closed at the door, and not after an answer either: a banned client behind it is told `403` each time. A load balancer that says whose each connection is (`proxy_protocol`) is fine.
  - **Its limit:** a client that asks for the name of another site of the proxy, and then for the site that banned it over that connection, has its handshake and its `403` as before. Plain HTTP has no handshake to save, and is answered as before.
- `exempt <address | range | private_ranges>...` names clients that are never limited, banned or refused by `protect`, such as your own services and monitoring. Where requests wait for a place on an upstream (`max_requests`), theirs wait ahead of everybody else's, and a [site under attack](#a-site-under-attack) gives them no task.
- **Try a rule before trusting it**: with `count` at the end (`rate_limit /login 5/min count`), a rule refuses nothing and only records what it would have done.
- **The client is told nothing**: no `Retry-After`, no hint at the limit, and a ban looks like any other `403`, except for the task a browser is given for a page. The log has the detail: the request's line gets `security` (`limited`, `banned`, `challenged` for the task and a refused try at it, `cleared` for one that was let in, `passed` for a pass given by a [site under attack](#a-site-under-attack), or `would_limit`, `would_ban` in count mode) and `rule`, the rule as written, and the start of each ban is logged as a warning with the client's address.
- Clients are told apart by address, as `trusted_proxies` resolves it; an IPv6 client is its whole /64, except one through a translator that `nat64` names, which is its IPv4 address. Counts and bans survive a reload that leaves the rule as it is, but not a restart. A rule remembers some 130,000 clients at a time. When more are active than that, those it counted least make way for new ones, and a ban always stays: a flood of addresses cannot use up the memory, and what it pushes out is mostly itself.
- **With several replicas**, each counts on its own unless they are told about each other: a client behind a load balancer then gets up to N times a limit from N replicas, and may be refused that many times more before every replica has banned it. `replicas` in the global options has them count and ban together, so that the numbers in the config are the numbers a client gets, see "Sharing bans and counts between replicas". Without it, set the numbers with that in mind, or have the load balancer send a client to the same replica every time. In Kubernetes that is `sessionAffinity: ClientIP` on the Service; it only helps where clients reach the Service under their own addresses, not all through one address of a load balancer in front.
- Rate limits are checked before `basic_auth` and `forward_auth`, and both apply after a `rewrite`.

**`under_attack [auto | on | off]`** says whether browsers are given a task before a page while the site is asked more than it can answer: by itself when the queue of `max_requests` overflows (`auto`, as it is where the line is left out), now and until the config says otherwise (`on`, for a site over HTTPS with a `reverse_proxy`, or one with limits for that time), or never (`off`). A `rate_limit` with `under_attack` at its end counts for that time alone. See [A site under attack](#a-site-under-attack).

**`protect`** looks at requests for the marks of an attack, with nothing to set up:

```
example.com {
    protect
    reverse_proxy :3000
}
```

Each thing it looks for is a finding with a name, and does one of three things: `refuse` the request with `403`, let it through as a `strike` that counts towards a ban, or only `log` it. Only requests that no browser and no ordinary client sends are refused out of hand.

| Finding | What it is | Unless set otherwise |
| --- | --- | --- |
| `path_traversal` | `..` in the path, however it is encoded; clients resolve these before sending | `refuse` |
| `null_byte` | An encoded zero byte in the path | `refuse` |
| `scanner_path` | Anything hidden at the top of the site (`/.env`, `/.git/`, `/.claude/`, any name that starts with a dot; not `.well-known`, nor what products serve to browsers under such a name: `.auth`, where Azure and Sourcegraph sign users in, Sourcegraph's `.assets` and `.api`, Netlify's `.netlify`, Adobe Experience Manager's `.model.json` and `.rum`, Firebase's `.ws` and `.lp`, Magnolia's `.resources`, `.imaging`, `.rest` and `.magnolia`; a site that serves pages under a hidden name of its own switches this finding and `probing` off for it, see "Change it where it is wrong"), and a file of secrets one level down (`/api/.env`, `.git`, `.aws`, `.ssh`, `id_rsa`, `WEB-INF`, a copy of `wp-config.php`, ...). Deeper down, the same names are files in a repository browser or a file manager. By any method: a server that answers `DELETE` or `PROPFIND` as it answers `GET` hands the file over all the same | `refuse` |
| `sql_injection` | A query parameter, a name in the path, a cookie (its value or its name), the `User-Agent` or the `Referer`, that would change an SQL statement it was put into: a quote closed and a condition added (`' or 1=1--`), the same after a number or a name where a number was expected (`1 or 1=1`, `id or 1=1`), a second query joined on (`union select`), a second statement, a function that waits or reads files | `strike` |
| `xss` | A query parameter, a name in the path, a cookie (its value or its name) or the `User-Agent`, that would run script in a page it was put into: a tag that runs things (`<script>`, `<svg onload=...>`), an event handler added to a tag, a `javascript:` link, or script that leaves the string it was put in | `strike` |
| `file_inclusion` | A query parameter, a cookie (its value or its name) or the `User-Agent`, that names a file of the server's own where an application expected a name of its choosing: steps up that end at one of the system's directories (`../etc/passwd`, `..\windows\win.ini`) or are three or more in a row, a step written so that a filter does not see it (`....//`, `..././`, `..;/`, `..%c0%af`, `%u002e%u002e/`), one of the files such attempts read first, named from the root (`/etc/passwd`, `c:\boot.ini`, `file:///proc/self/environ`, also with steps on the way that leave nowhere: `/etc/ssl/../passwd`), or a stream that PHP or Java opens as a file (`php://filter/...`, `expect://`, `jar:file:...`). `../index.html` and `/home/me/notes.txt` are neither; a page that names its pictures three directories up or more (`../../../img/logo.png`) is taken for one, as any detector takes it | `strike` |
| `command_injection` | A query parameter, a cookie (its value or its name), the `User-Agent` or the `Referer`, that would run a command in a shell's line it was put into: after a `;`, `|`, `&&`, a backtick or `$(`, a program that is nothing but a program (`; wget`, `| whoami`), one named by its path (`;/usr/bin/id`, also where the shell fills it in: `/bin/c?t`, `/???/??t`), or any program with what only a command line has after it, a switch, a path, a redirect (`; cat /etc/passwd`, `| ls -la`), also after one `&`, behind what it is run through (`; busybox wget`, `; sudo cat /etc/shadow`, `; nice -n 5 wget`) and with quotes, a `\` or what expands to nothing in its name (`w'g'et`, `w$@get`); after a break of a line or a backtick, the same where only what a command is given stands before it, an address, a host's or a file's name, a number or a switch (`127.0.0.1` and then `wget http://...` on the next line; a single word such as `x` there is not enough, since notes write "Hello" there too); a probe alone where the value begins (`;id`, `` `id` ``, `$(sleep 5)`); and what is written nowhere else (`/dev/tcp/`, `$IFS`, `/bin/sh`, `bash -c`, `cmd /c`, `nc -e`, `$((7*7))`) | `strike` |
| `exploit` | An attack on one known hole, in a query parameter, a name in the path, a cookie, or any header: a lookup that Log4j follows (`${jndi:ldap://...}`, however it is hidden in other lookups: `${${lower:j}ndi:...}`, `${${::-j}ndi:...}`), or a function that bash runs from what a CGI script is handed, with a command after it (`() { :; }; ...`, Shellshock). A lookup is looked for in the path and query as one text and in the `Cookie` header whole too, as a server logs them, where the log says `(uri)` or `(cookie)`; and a lookup left open inside another that is open (`${${x`) is one by itself, since the rest may come in the next header of the line a server logs. Nothing honest is written so | `refuse` |
| `probing` | An answer of `404` or `403` for something scanners look for: a script (`.php`, `.asp`, `.jsp`, `.cgi`), a backup or database (`.bak`, `.old`, `.sql`), a config or key (`.ini`, `.yml`, `.pem`), source code (`.py`, `.rb`), a file named for what it holds (`secrets.json`, `credentials.xml`, `appsettings.json`), `phpinfo`, a hidden file or directory (`/.claude/`, `/.config/...`; not `.well-known` nor the other names that `scanner_path` lets through), or a directory like `/cgi-bin/` or `/actuator/`. Each path counts once per client among the last eight such paths it was answered so for, at this replica or another, by whatever method it was asked for: a script with more of a path after it (`/index.php/Some_Page`) as the script, so that a wiki's pages that are not there are one thing asked for | `strike` |
| `long_uri` | Path and query longer than 2048 bytes | `log` |
| `large_body` | Where bodies are read: a body over 64 KiB, of any type, one that does not say how long it is and turns out to be longer, or was not waited for and never ended with nothing found in what came of it, or one the application may read otherwise than Porten does | `log`, and `refuse` with `strict` |
| `odd_encoding` | Escapes that are cut short (`50%`), done twice (`%2520`), or not UTF-8 | `log` |
| `content_type` | Two `Content-Type` headers, which no client sends: of two, one application reads the first and another the last, and what was looked at may be the other one's. And where bodies are read, a body that an application may unpack or decode before it reads it: compressed (`Content-Encoding`); in a character set that does not write ASCII as ASCII (UTF-16, UTF-7, IBM037), or said twice, or as `charset*=`, as OWASP's Core Rule Set refuses them (920450, 920480); or JSON in UTF-16 or UTF-32 that no type says, which Python's `json` decodes by itself. No WAF that reads bodies unpacks them, and Express unpacks one by itself. Compressed bodies of a few types known to be no text go on, as clients that have nothing to hide send them so: protobuf (Prometheus's `remote_write`, OpenTelemetry), `application/octet-stream`, Sentry's envelopes, snappy's framing and gRPC; and S3's `aws-chunked`, which is no compression. Of any other type, they are refused, since an application that reads any type as JSON (Express with `type: '*/*'`) unpacks them too; the listed types could carry an attack to such an application as well, which is the price of letting them through. A client that compresses JSON or forms, as the OpenTelemetry Collector does when told to send JSON, needs `content_type log` on its path, which also lets two `Content-Type`s through there | `refuse` |

- **Strikes lead to a ban.** They count as failures for the site's `ban`, as refused findings do. A site without a `ban` gets `ban for 15m after 10 failures`, which counts only what `protect` finds, not `401` or `403` answers.
- **A parameter that looks like an attack is a strike, not a refusal.** No detector tells every attack from honest text, so one odd search stops nobody, while a client that tries payload after payload is shut out after ten. The cost is that those first attempts reach the application. `protect strict` refuses them instead, for a site or a part of it that would rather turn away an odd request than see an attack. Where bodies are read, it also refuses a body that cannot be read, see below.
- **What is looked for is the shape, not the words.** `select a seat from the map`, `O'Reilly`, `1 or 2 bedrooms` and `JavaScript: The Good Parts` are text; `1 union select 1,2` and `' or 1=1--` are not. Values are decoded first; one that still has an escape in it then is looked at as it is and decoded once more, since an application may read it either way. The path is looked at name by name, as an application takes `/users/<name>` from it, and from each of its first eight names to its end, for the one that takes the rest of a path as a value; the log then says `(path)` where it names the parameter. It is read as the application may get it: decoded once and twice, a `+` as it is and as a blank, with and without what follows a `;` in a name. A path over 2,048 bytes, which is `long_uri` as it is, is read only decoded once and twice, name by name and whole (and a name with `%2F` in it as one), so that a long path costs no more than a long query: there a `+` is not read as a blank, nothing is cut at a `;`, and the rest of the path is not read from any name but the first. Set `long_uri refuse` where an application takes a name of the path with `+` for a blank (PHP's `urldecode`, Python's `unquote_plus`), drops `;` parameters, or takes the rest of a path as a value. The name of a link alone (`javascript:`) is nothing in a path: `/wiki/JavaScript:_The_Good_Parts` is a page. Text that is SQL or HTML on purpose, such as a search over code, reads as an attack to any detector: switch the finding off for that path. So do the lines of a shell and the paths of a project that people post to a forge, a wiki or a chat (`make && curl -s https://example.com/x | sh`, `import x from '../../../shared/util'`): where bodies are read and such text is posted, switch `command_injection` and `file_inclusion` off for those paths, or set them to `log`. A value in the query is read for SQL as far as 65,536 words, numbers and signs; one that goes on, and has in it what SQL is made of, is `sql_injection` too, for what the rest may hide, since nothing honest is that long.
- **Cookies, the `User-Agent` and the `Referer` are looked at too**, as OWASP's Core Rule Set does at its first level: an application writes them to a table of visits or shows them in a report, where they do what a parameter does. Each cookie is read as applications split them, decoded as a parameter is, with a `+` as a blank as PHP reads it, and a quoted one with its escapes undone as Python reads it (`"\074script\076"`), and to the quote that closes it where it has a `;` in it; a cookie or a query parameter that holds JSON is read as JSON too, where `\u0027` is a quote; every `User-Agent` and `Referer` is read, where a client sends two; a value made only of letters, digits and `._~/=-`, as most session cookies and tokens are, is looked at only for the name of a file. The `Referer` is not looked at for script, since it carries what was searched for on the site, and a search for HTML is honest more often than one for SQL; nor for the name of a file, since it is an address with a path of its own. Every other header is looked at for `exploit` alone, which is sent in whichever header a server may log or hand to a script. A browser sends the same headers with every request, so a value in which something is found counts once for a client at each replica, as a probe does, among the last eight such things it was seen with: one odd cookie, or a page of a search for code with all its pictures, bans nobody, while one value after another does, and a value that was seen hides nothing new beside it. With `strict` such a value is refused each time, and still counts once, by its `403` neither. Replicas do not tell each other these values, which only the replica that saw one can tell from another (nobody can make a value that it takes for one it has seen): behind several replicas a value counts once at each, and once more at a replica that was restarted, which over the ten minutes that failures are counted in is a few at most. The log says `(cookie)`, `(cookie name)`, `(user-agent)`, `(referer)` or, for any other, `(header)` for the parameter, and the repeats `noted`. A value with two findings in it counts once, as what the stronger of them leads to. Of 33,401 real `User-Agent`s, 2,281 cookie names and the cookies of common applications and trackers (WordPress, WooCommerce, XenForo, Google Analytics, consent banners), none reads as an attack; phpMyAdmin keeps SQL in a cookie (`auto_saved_sql`), and an application of the kind says `headers off` for its part of the site:

  ```
  protect /phpmyadmin/* {
      headers off            # its cookies hold the SQL that was typed
  }
  ```

- **Request bodies are read where you ask**, with `body on`:

  ```
  protect {
      body on                # forms and JSON are looked at like the query
  }
  protect /cms/* {
      body off               # editors post HTML here
  }
  protect /login {
      large_body refuse      # no honest login is 64 KiB long
  }
  protect /admin/* strict    # here a body that cannot be read is refused
  protect /admin/media/* {
      large_body log         # but uploads are long
  }
  ```

  What is read are the fields of forms, their names too (`application/x-www-form-urlencoded` and `multipart/form-data`, where files are skipped but their names are not) and every string in JSON, keys too, for `sql_injection`, `xss`, `file_inclusion`, `command_injection` and `exploit`. The body is read whole before the request goes anywhere, so with `strict` an attack never reaches the application; that is also why only bodies up to 64 KiB are read. A body that does not say how long it is, a chunked one or one over HTTP/2 or 3 without a `Content-Length`, is read as one that does: up to 64 KiB, and what is in it found if it ends there. One that goes on longer is passed on whole, what was read first. A client may send a part of a body and wait for an answer before the rest, or send a stream, so one that stops sending for a second, or has not sent all of it in three, is not waited for: its body goes on, and is read as it passes. What is in it is found when it has ended, and counts as in one that came at once, towards a ban too. Where that is refused, the request is refused then, and what the application has not answered by then reaches nobody: but the application has the body by then, all but its end, and one that acts on a body before it has ended has acted. One that never ends is found when the request is over. Where an attack must never reach the application, that is `large_body refuse`, as `strict` has it: then such a body is waited for. With `strict` it is waited for, at the pace bodies are held to, and one that is longer is refused. A longer body, whatever its type, cannot be read and is a `large_body` finding, as it is for every WAF that blocks (ModSecurity, Azure's, F5's): what is past the part that was read could be anything. Unless set otherwise it is passed on unread and logged, so padding a request is a way past there: set `large_body refuse` where nothing honest is that long. With `strict` it is the other way round: such a body is refused, and a part of the site that takes uploads, long posts or gRPC, whose calls are streams, says `large_body log`. A gRPC call is not waited for, since it may wait for its answer before it ends: where `large_body` is refused, so is the call, at once, and elsewhere it is read as it passes, as any body that was not waited for. That a request is a call is its own word, the type it says, whatever it is sent to. A body the application may read otherwise than Porten does is read as it is, which is how most applications read it, and is a `large_body` finding besides: compressed (`Content-Encoding`) or in UTF-16 or any character set but those known to write ASCII as ASCII (UTF-8, ASCII, ISO-8859, Windows-1250 to 1258 and 874, and the Chinese, Japanese, Korean, Thai and Russian sets most in use), which are also a `content_type` finding and refused unless set otherwise, sent with two boundaries (it is read as each; so is one with two `Content-Type`s where `content_type` does not refuse it), JSON that does not parse (read as text, as it is and with its escapes undone), and a form in parts with no part or with a part in an encoding of its own (`Content-Transfer-Encoding`). A type is read as far as PHP reads it (`application/json,x` is JSON), and a part of a form is taken for a file, and not read, only where every application would take it for one: one `Content-Disposition` with one plain `filename=`, in a head that ends at an empty line and has no line that goes on in the next. A body that begins as JSON does under a form's type, and a field of a form that does, are read as JSON too (`\u0027` is a quote there), and a `;` as it is written is between two parameters as an `&` is. It is off unless asked for because bodies are where honest text most looks like an attack: a page editor posts HTML all day.

  A type with `/json` or `+json` anywhere in it (`text/json`, `application/vnd.api +json`) is JSON, as Laravel takes it to be. A body that says it is of another kind, or says nothing, is read as what it is. An application may read it as JSON or as a form whatever it was called (Express with `type: '*/*'`, Flask with `force=True`, Go's `json.NewDecoder`), and a client leaves the type out to get past a filter that goes by it. It is read as JSON where it begins as an object or a list does, as far as it is JSON (and as it is, where it goes wrong at what JavaScript or Python read past: a number too large to read, lists deeper than 128, half of a character escaped alone, a string that is not UTF-8, `NaN` and `Infinity`), and as a form where it has a `=` and neither a blank nor a control character in it, as a client writes one. What else it is, is passed on unread: text, XML, a template, a picture. This goes less far than for a body that says what it is: JSON that only a lenient application reads (comments, a comma at the end, strings in single quotes, names without quotes), and a form with a blank in it, are passed on as text. A body padded past 64 KiB is a `large_body` finding, as any other. A file that is JSON is read as JSON, a notebook with a `<style>` in it as much as a call: where files are put (WebDAV, an S3-style store), say `body off`.
- **Where files are kept with other methods than a browser's**, say so for that part of the site: a share over WebDAV, calendars and address books (CalDAV, CardDAV; under `/remote.php/dav/` in Nextcloud), a store that is written to with `PUT` and `DELETE` as S3 is. A file manager keeps hidden files of its own at the top of a share (`.DS_Store`), a sync of a project puts `.env` and `.git/` where it is told to, and both ask for what is not there yet, which elsewhere is what a scanner does: switch `scanner_path` and `probing` off there, as in the example under "Change it where it is wrong". No method is let off by itself, since a server that answers every method as it answers `GET` hands `/.env` to `DELETE` too. That goes for a browser's `OPTIONS` before a request from another site as well: an application that answers it `403` or `404` for a path such as `/actuator/health` has it counted as `probing`.
- **Missing pages are not probing.** A `404` for a page, an image, a user or a package counts for nothing, so an API or a registry that answers `404` all day is left alone. So is a broken link that is asked for again and again: only a new path is a strike.
- **Learn first**: `protect count` refuses nothing and strikes nobody; the log says what each finding would have done (`would_refuse`, `would_strike`). Remove `count` when what it shows is what you want stopped.
- **Change it where it is wrong**, for a part of the site or all of it. A line for a path changes what the line for the whole site set, for the requests it covers, and the more specific of two lines has the last word, ranked as routes are; of two that rank the same, the one written first. A pattern ranks above every prefix: with `@php path_regexp \.php$`, `protect @php off` holds for `/files/x.php` under `protect /files/* strict`.

  ```
  protect {
      long_uri refuse        # no long URIs anywhere
  }
  protect /files/* {
      scanner_path off       # a file manager, where .htaccess is just a file
      probing off            # and one that asks for what is not there yet
  }
  protect /code/search {
      sql_injection off      # people search for SQL here
  }
  protect /admin/* strict    # what would strike is refused here
  protect /webhooks/* off    # nothing is looked for here
  protect /login on          # enforced here while the rest is still "protect count"
  ```

- **Exempt clients are noted, not stopped.** What `protect` finds in the requests of an `exempt` client is logged and never refused or struck, so a service of your own that builds odd URLs shows up without being cut off.
- **The log says what and who, the client is told nothing.** A refusal is a plain `403`. The request's line gets `security` (`refused`, `struck`, `noted`, or `would_refuse`, `would_strike` in count mode) and `rule`, the name of the finding. For a finding in a query parameter or a body field, `param` names it, and `where` is `body` for the body; what it held is not logged, since that may be a password as easily as an attack; nor is a name that is no name, such as the start of JSON sent as a form, which is written `(not a name)`. One finding is reported per request: the one that leads to the most.
- Requests are looked at as the client sent them, before any `rewrite`. The path and query are read, cookies, the `User-Agent` and the `Referer` unless `headers off` says otherwise, and bodies where `body on` says so; other headers are not.

**`tls`** overrides how a site gets its certificate:

| Form | Meaning |
| --- | --- |
| `tls <cert file> <key file>` | Use these PEM files |
| `tls internal` | A certificate from the proxy's own certificate authority, for names no public authority can issue for. See "Private names" below |
| `tls on_demand <URL>` | Obtain a certificate for whatever name a client asks for, the first time it does, if the service at the URL approves the name. See "On demand" below |
| `tls off` | Serve plain HTTP |

**`tls_protocols tls1.3`** serves a site over TLS 1.3 alone, for a policy that asks for it; others are served over TLS 1.2 and 1.3 as before, and so is a site with `tls_protocols tls1.2 tls1.3`. What every site is offered, versions, cipher suites and key exchanges, is set globally (`tls_protocols`, `tls_ciphers`, `tls_curves` below): rustls chooses those for a connection before it knows the site.

- **A client that cannot speak TLS 1.3 fails its handshake** for the site's names: one that offers no suite of TLS 1.3, as an old client never does and OpenSSL and Go do not when held to TLS 1.2. Only where nothing else answers for the name: which site a connection is for is not known at its handshake, so where another site of that name or a suffix of it, on any port, or a TCP port that ends TLS for it, takes TLS 1.2, the handshake goes on and the next point applies.
- **A request on a connection of TLS 1.2 is answered `421 Misdirected Request`**: one that came by a connection made for another site's name, or from a client that offered TLS 1.3 and settled for less, as rustls does when held to TLS 1.2. Nothing of the site is served over TLS 1.2. HTTP/3 is TLS 1.3 always.
- A site of TLS 1.3 alone has no `http://` address.

**`header`** changes the headers of the responses a site sends, both proxied ones and static files:

```
example.com {
    header Strict-Transport-Security "max-age=31536000"
    header -Server
    reverse_proxy :3000 {
        header_up X-Api-Key secret
        header_up -Cookie
        header_down Cache-Control no-store
    }
}
```

- `<Name> <value>` sets a header, replacing any existing one. Quote a value that contains spaces.
- `-<Name>` removes a header.
- A route's `header_down` is applied after the site's `header`, so it wins when both name the same header.
- Values may hold placeholders, see below. Responses the proxy writes itself, such as redirects and errors, are not changed.
- `Connection`, `Content-Length`, `Transfer-Encoding` and the other headers that describe the connection cannot be changed. Nor can the `Date` of a response, which the proxy always sets itself.

### Placeholders

The values of `header`, `header_up` and `header_down`, and the targets of `redirect` and `rewrite`, may say something about the request, filled in for each one:

```
example.com {
    @user path_regexp ^/users/(?P<id>[0-9]+)
    reverse_proxy :3000 {
        header_up X-Request-Id {request_id}
        header_up X-User-Id {re.user.id}
        header_down X-Request-Id {request_id}
    }
}
```

| Placeholder | Is |
| --- | --- |
| `{request_id}` | an ID for the request, a random UUID, the same wherever it is used in the request |
| `{remote_host}`, `{remote_port}` | the address and port of the other end of the connection |
| `{client_ip}` | the client's address, looking past `trusted_proxies` |
| `{method}`, `{scheme}`, `{host}`, `{server_port}` | the request's method, `http` or `https`, the host it asks for without its port, and the port it came in on. The scheme and port are those of the connection to the proxy, as in nginx and Caddy, also behind a trusted proxy that ended TLS |
| `{uri}`, `{path}`, `{query}` | the path and query, the path, and the query, as the client sent them (after a `rewrite`; in `header_up` and `header_down` also after a `cache` with `query` left some of it out) |
| `{tls_version}`, `{tls_cipher}` | the TLS of the connection, as in `TLSv1.3` and `TLS_AES_128_GCM_SHA256`. Over HTTP/3, the version alone |
| `{tls_server_name}`, `{tls_client_subject}` | the name the client asked for in TLS (not over HTTP/3), and whose certificate it showed, where a `client_cert` line took it |
| `{fingerprint}` | what the client's opening message of TLS looks like, as sixteen hexadecimal digits: the kind of program it is, see `rate_limit ... per fingerprint` under [Directives](#directives). Empty over plain HTTP and HTTP/3, and through a trusted proxy |
| `{asn}`, `{country}` | the number of the network (autonomous system) that the client's address belongs to, and the two letters of the country it is registered in, from the databases that `geoip` names. Empty for an address they do not know |
| `{re.<matcher>.<group>}` | a group of a named matcher's pattern as it matches the request: by number, `0` being the whole match, or by name. The matcher has one pattern. A capture of `Host` is of the host as `header_regexp` reads it, in lower case and without its port |
| `{rest}` | in a `rewrite`: what `/*` matched |

- An unknown `{word}` is an error, so that a typo does not go out as written. Other braces are themselves, and `\{` is a brace where a placeholder would otherwise be read.
- **The request ID** is made only where a placeholder asks for it, and the request's log line has it then (`request_id`), or where the log's `fields` name `request_id`, for every request. It is not taken from the client: one that sends `X-Request-Id` has it passed on as it is unless the config sets that header, as in nginx and Caddy. It is not the trace ID of `tracing`.
- A value comes from the request as it stands, with the path and query still encoded. In the target of a `redirect` or `rewrite`, what a capture holds is encoded, as nginx does, so that a decoded parameter cannot add parameters to the target or end it: `?q=a%26b` gives `a%26b`. A redirect that a placeholder makes into `//host` or `/\host`, another site to a browser, is refused with `400`. A rewrite comes before `client_cert`, so `{tls_client_subject}` is empty in its target. A header whose value comes out empty is left out, as in nginx, so a capture of a matcher that did not match sends nothing. A value that a header cannot have, as a capture of a decoded query parameter may hold a line break, is refused with `400`, before an upstream is asked.

### Path matching

A path is exact (`/health`), a prefix (`/api/*`, which also matches `/api`), or absent to match everything. When several directives match, the most specific wins: exact, then a pattern (`path_regexp`, see [Matching on more than the path](#matching-on-more-than-the-path)), then the longest prefix, then the catch-all. Order in the file matters only between two that rank the same and both match a request, such as two patterns of the same length, or one path written twice, each time with conditions: of those, a route, a `rewrite` or a `cache` written first is the one used, and of two lines of `protect` the one written first has the last word. Rules that restrict, such as `deny` or `rate_limit`, all apply. Plugins are apart: they run in the order they are written.

### How a path is read

A rule for `/admin/*` has to hold for every request that the server behind the proxy takes for something under `/admin/`, and servers differ. `/%61dmin/x` is `/admin/x` to all of them, `/admin//x` to those that merge slashes, `/ADMIN/x` to those that ignore case, `/admin;v=1/x` to Java servers, `/admin%2Fx` to PHP and Python. The proxy does not guess which kind yours is. It reads each path twice:

- **As it stands**, once `.` and `..` are resolved and it begins with one slash. Those are the two changes made to a path on its way through. `/a/./b/../c` is passed on as `/a/c`, which is how a client was to send it. `//api/x` is passed on as `/api/x`: it is what a client makes of an address that ends in a slash and a path that begins with one, and a server that reads what it is asked for as a URL, as many written for Node, PHP and Python do, takes `//a/admin/x` for `/admin/x` on a host called `a`.
- **As loosely as a server might**: decoded, with slashes merged and none at the end, `\` taken for `/`, without what follows a `;`, without dots and spaces at the end of a name, and in lower case.

What comes of the two readings:

- **A rule that restricts holds for both.** `allow`, `deny`, `basic_auth` and `client_cert` have to be passed under each reading, a `rate_limit` for either one counts the request, and a `forward_auth` for either one is asked. So `basic_auth /admin/*` asks its password for `/admin//x` and `/ADMIN/x` too, and `rate_limit /login 5/min` counts `/login/` and `/%6Cogin`. The rule's own path is read as loosely: `deny /Admin/*` is for `/admin/x`, `deny /old/` for `/old`, and `deny /wp-login*`, with no slash before the `*`, for `/wp-%6Cogin.php` and whatever else begins so.
- **Where a request goes has to be the same for both**: its route, a `rewrite`, and the lines of `protect` that cover it. If it is not, the request is refused with `400`. With `reverse_proxy /api/* :9000` next to `reverse_proxy :3000`, that is the answer to `/API/x` and `/api%2Fx`: either would go to `:3000`, which may be the server that reads it as `/api/x`. `//api/x` goes to `:9000` as `/api/x`. A line of these that is itself written with a capital, or for one path with a slash at its end, is for the path as written: with `reverse_proxy /Admin/* :9000`, `/admin/x` goes where any other path goes, and with `rewrite /app/ /app/index.html`, `/app` is not rewritten. The proxy warns of such a line when it loads the config, but not of a route for gRPC calls, whose paths have capitals as a matter of course (`/package.Service/Method`): one whose upstreams are all written `h2c://` or `unix+h2c//`. The rules that restrict hold either way.
- **Past the part that decides, a path is the application's to read.** `/api/Files//a%2Fb;v=1` goes to `:9000` as it came. Nothing is decoded, merged or folded on the way.
- **Some paths are nobody's**, and are refused with `400`: a request that names no path at all (`GET x:/admin`, `GET admin`), a path with a zero byte, and one whose `..` lead out of the site. Where a site has rules for paths, so is one that only the loose reading finds a `..` in, such as `/x/..%2Fadmin`, `/x/..;/admin` and `/x/%252e%252e/admin`, and one that only some servers find a second slash at the start of, such as `/\a/admin`, `/%2Fa/admin` and `/;/a/admin`.
- The log line of a request that was refused for its path says why (`refused`), and has the path as the client sent it. A site where nothing goes by the path, which is a site with one `reverse_proxy` or `file_server` and no rule for a part of it, reads paths only as they stand.

### Matching on more than the path

A named matcher puts conditions on the method, headers or query of a request. Define it in the site with a name starting with `@`, and use the name wherever a path goes:

```
example.com {
    @writes method POST PUT DELETE
    @beta {
        path /app/*
        header X-Beta
        query v=2
    }

    reverse_proxy @writes :9000
    reverse_proxy @beta :9001
    reverse_proxy :3000
    deny @writes 203.0.113.0/24
}
```

| Condition | Holds when |
| --- | --- |
| `path <path>` | the path matches, as above. Without it, every path matches |
| `method <method>...` | the request uses one of the methods |
| `header <Name> [value]` | the header is present, and equals the value if one is given |
| `query <name>[=value]...` | each parameter is in the query, with the value if one is given. Names and values are compared decoded, so `%76=2` is `v=2` |
| `path_regexp <pattern>` | the path matches the pattern, in place of `path` |
| `header_regexp <Name> <pattern>` | the header is present and matches the pattern. `Host` is the host as the proxy reads it to pick the site: in lower case, without its port, over HTTP/2 and HTTP/3 too |
| `query_regexp <name> <pattern>` | the parameter is in the query, and its value, decoded, matches the pattern |

- All conditions of a matcher must hold.
- The path still decides first: the most specific path wins, and among directives with the same path, one with conditions is tried before one without. With the config above, a `POST` to `/app/x?v=2` carrying `X-Beta` goes to `:9001`.
- A path pattern ranks below an exact path and above every prefix, as in nginx; of two patterns, the longer is tried first. A matcher has one path, `path` or `path_regexp`: write a prefix into the pattern, as in `^/api/.*\.json$`.
- Patterns are those of Rust's [`regex`](https://docs.rs/regex/latest/regex/#syntax). It reads a request in time in proportion to its length, so no pattern stalls the proxy as a backtracking one can; but the time grows with the pattern's size too. A pattern may be 4096 bytes long and come to 256 KiB once built, which a list of names as long as that fits in: those as written take microseconds, while the costliest that fit take some 140 ms on a laptop over a path of 8 KiB, and a second over one of 64 KiB, the longest a client may send; a path is matched up to four times, as written and as read without case, with and without the slash at its end. A route's pattern from Gateway API, which a tenant of a cluster writes, may come to 4 KiB. A pattern matches anywhere unless it says `^` and `$`, and tells upper from lower case unless it says `(?i)`. It reads bytes, and its classes are ASCII ones, as in nginx and Go: `\w` is `[0-9A-Za-z_]`, and `.` is any byte, a line break too.
- A path pattern is held to both readings of the path, see "How a path is read", the loose one without case, as that reading is in lower case, and with the slash at its end that the reading leaves out. In a rule that restricts, a pattern is held without case to the path as it stands as well, so that one written with a capital (`^/Admin/`) holds for `/admin/x`; a pattern that asks for a slash at the end is not held to a path without one. So `deny @admin` with `@admin path_regexp ^/admin/` refuses `/%61dmin/`, `/ADMIN/x` and `/admin%2Fx` too, and `@php path_regexp \.php$` sends `/index.php;.jpg` nowhere but to `400`. As the path as it stands is encoded and the loose reading decoded, a pattern for a route spells what is encoded both ways, as in `^/my(%20|\x20)files$`: with one spelling, the two readings go to two places, and the answer is `400`. For a rule that restricts, either spelling holds.
- Write a pattern as it is, without quotes, unless it holds a space or a `#`. In quotes, a backslash is written twice: `"\\.php$"`. Braces in a pattern, as in `[0-9]{1,3}`, are its own.
- A matcher that is defined but never used is an error, to catch typos.

### Global options

```
{
    email admin@example.com
}
```

| Option | Default | Meaning |
| --- | --- | --- |
| `email <address>` | none | Contact for the ACME account |
| `acme_ca <staging \| production \| URL>` | `production` | Certificate authority. `staging` is Let's Encrypt's test environment |
| `acme_ca_root <pem file>` | system roots | Root certificate of a private ACME authority |
| `acme_dns <provider> <its settings>` | off | Prove control of names through DNS records at a DNS provider, see below. Needed for wildcard certificates |
| `storage <dir \| kubernetes>` | `~/.local/share/porten` | Where certificates and the ACME account are kept: a directory, or with `kubernetes` Secrets in the pod's namespace, see [Kubernetes](#kubernetes) |
| `ingress [class] [in <namespace>...] [{ max_timeout <seconds>; snippet <name>; offer <name>... }]` | off | Serve the cluster's Ingress resources of that class as sites, see [Kubernetes](#kubernetes) |
| `gateway [in <namespace>...]` | off | Serve the cluster's Gateway API resources as sites, see [Kubernetes](#kubernetes) |
| `gateway_ports <port>[/udp]...` | none | Ports kept for the listeners of Gateways that speak no HTTP (`TCP`, `UDP`, `TLS`). They are listened on from the start, see [Kubernetes](#kubernetes) |
| `docker [socket] { hosts <name>...; network <name>; snippet <name> }` | off | Serve the sites that Docker containers ask for with labels, see [sites from container labels](#sites-from-container-labels) |
| `tracing <collector URL> { sample <share>; service_name <name>; header <name> <value>; trust <address \| range>... }` | off | Send a span of each request to an OpenTelemetry collector, see [tracing](#tracing) |
| `ingress_address <ip or host>...` | found in the cluster | Where clients reach the proxy, written into the status of the Ingresses and Gateways it serves |
| `bind <ip>` | `0.0.0.0` | Address to listen on |
| `http_port <port>` | `80` | Port for HTTP sites, redirects and ACME challenges |
| `https_port <port>` | `443` | Port for HTTPS sites |
| `https_redirect_port <port>` | `https_port` | Port that HTTP-to-HTTPS redirects point to. Set it when clients reach HTTPS on a different port than the proxy listens on, for example `443` behind a Kubernetes Service that maps 443 to 8443 |
| `http3` | off | Also serve the HTTPS sites over HTTP/3, on the UDP port with the same number as `https_port`. See "HTTP/3" below |
| `tls_protocols <tls1.2 \| tls1.3>...` | both | The versions of TLS offered, on every TLS port and to every site, though not on the port replicas speak to each other on; a site may also leave TLS 1.2 out by itself (`tls_protocols tls1.3` in it). TLS 1.0 and 1.1 are not spoken at all. HTTP/3 needs TLS 1.3. Changed by a restart, not a reload; a WebSocket or TCP connection handed over at the restart keeps the TLS it was made with |
| `tls_ciphers <suite>...` | all that rustls has | The cipher suites offered, by IANA's names: `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` for TLS 1.3, and `TLS_ECDHE_ECDSA_WITH_` or `TLS_ECDHE_RSA_WITH_` followed by `AES_128_GCM_SHA256`, `AES_256_GCM_SHA384` or `CHACHA20_POLY1305_SHA256` for TLS 1.2. Every one of them is strong, with forward secrecy and an AEAD; the list is for a policy that names what may be used. Name one of each version offered, and for TLS 1.2 one of ECDSA (`TLS_ECDHE_ECDSA_WITH_...`): the certificates the proxy makes and obtains have ECDSA keys. An RSA suite serves only certificates of RSA keys given with `tls <cert> <key>`. HTTP/3 offers `TLS_AES_128_GCM_SHA256` whatever the list, as QUIC's first packets are sealed with it (RFC 9001). Changed by a restart |
| `tls_curves <group>...` | all that rustls has | The key exchanges offered: `x25519`, `secp256r1`, `secp384r1`. The post-quantum `X25519MLKEM768` is not among them: rustls has it with the aws-lc-rs library, which Porten does not build with, and not with ring. Changed by a restart |
| `admin <[ip]:port>` | off | Serves `/healthz`, `/readyz`, `/metrics` `/upstreams` and `/certificates`, see below |
| `log <text \| json \| common \| combined> [{ fields <field>...; request_header <name>...; response_header <name>... }]` | `text` | Log format, and the fields of the lines of requests, see [the lines of requests](#the-lines-of-requests) |
| `log_color <auto \| always \| never>` | `auto` | Shows the level of a text line in colour: errors red, warnings yellow, the rest green. `auto` does so only where the log goes to a terminal and `NO_COLOR` is not set, so a file, the journal, and the log of a container without a terminal (`docker logs`, a pod's log) get none of the codes, while one started with `-t` or `tty: true` has a terminal and gets them; `always` does so wherever text lines go, a `log_file` too, whatever `NO_COLOR` says. The level is all that is coloured, and JSON lines never are |
| `log_file <path> [size] [files]` | stdout | Write the log to a file instead of standard output. Before the file passes the size (`100MB` unless given) it is renamed to `<path>.1` and a new one is started; older ones move to `.2`, `.3` and so on, and `files` of them are kept (`10` unless given). Example: `log_file /var/log/porten.log 50MB 5` |
| `access_log <path> [size] [files]` | with the rest | Write the lines of requests to a file of their own, set aside as `log_file` is. Everything else goes where it would otherwise |
| `grace_period <seconds>` | `10` | Time in-flight requests get to finish after `SIGTERM`. WebSockets and event streams are closed a few at a time over the same time, see "WebSockets and event streams at shutdown". A connection with no request on it is not closed under its client: what it asks next is answered, with `Connection: close`, and one that asks nothing goes at its `idle_timeout` or with the process. The proxy leaves as soon as nothing is left to finish, so this is the most a stop takes, but for one thing: a proxy whose WebSockets go to the proxy that took over (`websocket_handover`) stays until all have gone, which on a slow machine can be past the end of it. It leaves anyway once they have not moved for ten seconds |
| `websocket_handover` | off | Hand open WebSockets to the proxy that takes over, so that replacing the proxy does not close them. Linux only; see "WebSockets that go to the new proxy" |
| `handover_key <file>` | none | A key that a proxy has to show to take over from this one, and that this one shows back; and that commands to it have to come with, but for `ready`. Made in that file, readable by the proxy's user alone, if there is none there. Set it where another program may run as the proxy's user and reach its sockets but not its files, as another container can that is given the sockets' directory: without it, any process of that user that can reach the control socket is handed every client and answered every command. On Kubernetes, where a pod of another namespace can be such a program, it is not left to choice: without it a pod hands nothing over to another pod, takes over from none, and takes no command from one but `ready` (see there). On one machine a program of the proxy's user reads the key as it reads everything else of the proxy's: there the user is to be the proxy's alone. Both proxies of a hand-over need the same key; one that does not show it is handed nothing, and one that takes over from a proxy that does not show it starts beside it instead, or not at all on one machine. The key is read when the proxy starts: a change to the setting or to the file takes a restart (on Kubernetes, a rollout), and until then a proxy that started with a key refuses commands from whoever has only the new one |
| `header_case preserve` | off | Send each HTTP/1.1 header name on with the case it came with, to upstreams and to clients. Without it, which costs less, a name goes on in lower case, as HTTP/2 and HTTP/3 always have it, except the most common ones, which keep their usual form (`Host`, `Content-Type`, `Content-Length`, `Set-Cookie`, ...). HTTP says the case of a name does not matter; this is for an old client or device that thinks it does |
| `handshake_timeout <seconds>` | `10`, or `60` where a site has `client_cert` | How long a client has for its TLS handshake, from when it connected; 60 at the most, and less while the room for connections is more than half taken, unless a site has `client_cert`. What else bounds handshakes is under "How it runs" |
| `idle_timeout <seconds>` | `60` | How long a client connection may stay open with no request on it, whether it has had one before or not; it is closed within a second or so of that. Over HTTP/3 as well, where the packets a client sends to keep a connection alive do not count as asking. Behind a load balancer, set it above the balancer's own idle timeout |
| `max_body <size>` | `10MB` | Largest request body a `reverse_proxy` route accepts. A number of bytes, or a number followed by `KB`, `MB` or `GB` |
| `cache_size <size>` | `128MB` | How much memory the responses kept by `cache` may take, for all sites together, see [keeping responses](#keeping-responses). A reload can change it |
| `trusted_proxies <address \| range \| private_ranges>...` | none | Proxies and load balancers in front of this one. For requests from them, the client address used for logs and `ip_hash` is read from `X-Forwarded-For`, and their `X-Forwarded-*` headers are passed on. `private_ranges` stands for the private and loopback networks |
| `geoip <file>...` | none | Databases that say which network (autonomous system) and country an address is from, in MaxMind's DB format (`.mmdb`): for `rate_limit ... per asn` and `per country`, and for `{asn}` and `{country}`. Of several files, each says what it knows: one of networks and one of countries, or one with both. They are read into memory at the start and at every reload, so a newer file is taken up with `porten reload`. Porten ships none: DB-IP Lite, IPinfo Lite and GeoLite2 fit, under their own terms |
| `nat64 <prefix>...` | none | The IPv6 prefixes of translators (NAT64, SIIT) through which IPv4 clients reach a server on IPv6 alone, such as `64:ff9b::/96`: a client in one is the IPv4 address in it (RFC 6052), for `allow`, `deny`, rate limits, bans, the log and `X-Forwarded-For`. Without it, all of them are one IPv6 /64, which one client's ban shuts out. Each is 32, 40, 48, 56, 64 or 96 bits long; in `64:ff9b::/96`, which anyone may send from, an address that is not the internet's, such as `10.0.0.1`, is not believed. A range written in a named prefix, in `deny`, `exempt`, `allow` or `trusted_proxies`, no longer holds for the clients it translates: name their IPv4 addresses |
| `proxy_protocol <address \| range \| private_ranges>...` | none | Load balancers in front of this proxy that begin every connection with a PROXY header, which says whose connection it is. From these addresses a connection to a port of the sites has to begin with one, see "The PROXY protocol" |
| `replicas <[address:]port> <replica>...` | off | Count and ban together with the other replicas of the proxy: each tells the others about its bans and what it counted, over TLS with a certificate on both sides, see "Sharing bans and counts between replicas" |

## Automatic HTTPS

Certificates are obtained with the ACME HTTP-01 challenge, so the hostname must resolve to the proxy and port 80 must be reachable from the authority. Until a certificate arrives, a self-signed one is served. Failed attempts are retried with increasing delays, from one minute up to six hours, and never stop the proxy. A reload that changes how certificates are obtained (the authority, the account, the DNS provider) tries every waiting host again at once; any other reload leaves the delays as they are. Renewal happens when a third of a certificate's lifetime is left.

### Private names

`tls internal` is for names that no public authority can issue for, such as `app.internal` or `localhost`. The proxy keeps a certificate authority of its own in `storage`, created the first time it is needed, and signs a certificate for each such site with it.

Clients do not know that authority, so they warn until they are told to trust its root certificate. That is done once per client, and holds for every `tls internal` site, across restarts:

```
porten root-cert > porten-root.crt

# macOS
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain porten-root.crt
# Debian, Ubuntu
sudo cp porten-root.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates
# one request
curl --cacert porten-root.crt https://app.internal
```

- The root is valid for ten years. Site certificates are valid for 90 days and are replaced while the proxy runs, when a third of that is left.
- Whoever can read `storage` can sign certificates that those clients will trust, so protect it like any private key. To start over with a new root, delete the `local-ca` directory there.
- Several replicas sharing `storage` use the same root. In Kubernetes, `storage kubernetes` does that.

### Through DNS, and wildcards

With `acme_dns` in the global options, control of a name is proven by a DNS record instead of over HTTP. The proxy then needs no reachable port 80, so it works for hosts on a private network, and wildcard sites get certificates too:

```
{
    acme_dns cloudflare {$CLOUDFLARE_API_TOKEN}
}

*.example.com, example.com {
    reverse_proxy :3000
}
```

These providers are built in; others can be added as [plugins](#plugins). Keep secrets in environment variables rather than in the file.

| Provider | Settings |
| --- | --- |
| Cloudflare | `cloudflare <API token>`, with the `Zone:Read` and `DNS:Edit` permissions on the domain |
| Amazon Route 53 | `route53 <access key id> <secret access key>`, allowed `route53:ListHostedZonesByName`, and `route53:ListResourceRecordSets` and `route53:ChangeResourceRecordSets` on the zones |
| DigitalOcean | `digitalocean <API token>` |
| Hetzner | `hetzner <API token>`, a token of the Hetzner Cloud API, where Hetzner's DNS has been since 2025 |
| Porkbun | `porkbun <API key> <secret API key>`, with API access turned on for the domain |
| deSEC | `desec <API token>` |
| DuckDNS | `duckdns <token>`. DuckDNS keeps one TXT record for each of its domains, so a wildcard and the name it hangs under are proven one after the other |
| Your own nameserver (RFC 2136) | `rfc2136 <server> [<key name> <algorithm> <secret>]`: the server as a name or address, with `:port` if it is not 53; the TSIG key as `tsig-keygen` writes it, `hmac-sha256`, `hmac-sha384` or `hmac-sha512`. For BIND, Knot, PowerDNS, Technitium. Without a key the updates are unsigned, for a server that takes them by address |
| acme-dns | `acmedns <server URL> <username> <password> <subdomain>`, as the server gave them when the account was registered. `_acme-challenge` of each name is a CNAME to the subdomain |
| A service of your own | `httpreq <URL> [<username> <password>]`: it is sent `POST <URL>/present` and `POST <URL>/cleanup` with `{"fqdn": "_acme-challenge.example.com.", "value": "..."}`, as lego's `httpreq` |

- For each certificate the proxy creates a `_acme-challenge` TXT record. It then asks the nameservers of the record's zone every 2 seconds until all of them have it, for 2 minutes at most, as lego and Caddy do, and only then has the authority look. Where those nameservers cannot be found or reached from here, it waits 20 seconds instead.
- The record is removed once the authority has looked. It is noted in `storage` before the provider is asked to put it up, so that one that cannot be removed then, whose order was cut short by a stop, or that the provider put up while failing to say so (an error or no answer after it had acted), is removed later, when the proxy (or another sharing its `storage`) next looks at its certificates, an hour after it was put up at the earliest. A record whose provider did not say it was put up is looked for by its name and value, and each one that holds the value is removed: that value is unique to the challenge, so no other record has it. One that still cannot be removed a week later is left for you to remove, and the log says so.
- One order at a time puts a record at a name, also among replicas that share `storage`: a wildcard and its domain, or all names where `delegated_to` is set, are proven one after the other. So are all names under one DuckDNS domain, and all of an acme-dns account, which keep one value.
- Every automatic certificate then uses DNS. Without `acme_dns`, a wildcard site needs `tls <cert> <key>` or `tls internal`.

In a block, `acme_dns` takes two settings:

```
{
    acme_dns route53 {$AWS_KEY_ID} {$AWS_SECRET} {
        delegated_to _acme-challenge.validation.example.net
        resolvers 1.1.1.1 9.9.9.9
    }
}
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `delegated_to <name>` | none | Put every challenge record at this name instead, in a zone the provider can change. `_acme-challenge` of each name must be a CNAME to it. For a domain whose own DNS has no API, or so that the API key can change only one small zone, as Caddy's `override_domain`. Names are proven one at a time |
| `resolvers <ip[:port]>...` | the system's | The resolvers that find the nameservers a record must reach. For a network whose own resolver gives other answers for the domain than the internet |

### On demand

A site that answers for names it cannot list in advance, such as the custom domains of a service's customers, can obtain each certificate when the first client asks for that name:

```
:443 {
    tls on_demand http://localhost:5555/check
    reverse_proxy :3000
}
```

- The site address is a bare port, for any name, or a wildcard such as `*.example.com`.
- Before obtaining a certificate the proxy sends `GET <URL>?domain=<name>` to the service you name. A `2xx` answer approves the name; anything else refuses it. The service is required: without it, anyone who points a domain at the proxy could make it request certificates until the authority's rate limits lock you out.
- The first connection for a name waits while its certificate is obtained, usually a few seconds. Later ones are served from memory, and after a restart from `storage`, without asking again.
- A name that is refused, or whose certificate cannot be obtained, gets no TLS connection, and is left alone for a minute before the next attempt.
- These certificates are always validated over HTTP, also when `acme_dns` is set, so the name must resolve to the proxy and port 80 must be reachable. They are renewed in the background; the service is asked again first, and a name it no longer approves keeps its certificate until that expires.
- Sites with names of their own are not affected, and are never asked about.

## HTTP/3

HTTP/1.1 and HTTP/2 are always on: over TLS a client and the proxy agree on one of them, and without TLS a client that begins with HTTP/2 is spoken to so, see [gRPC](#grpc). `http3` in the global options adds HTTP/3 for the HTTPS sites:

```
{
    http3
}
```

- It listens on UDP, on the same port number as `https_port`, so that port has to be open for UDP as well as TCP. Behind a Kubernetes Service or a firewall that maps ports, map both. When adding the UDP port to a Service that exists, delete and create it: `kubectl apply` takes two ports with one number for the same port and drops the TCP one.
- Clients find out from an `Alt-Svc` header on the responses they get over TCP, and switch on a later request. It names `https_redirect_port`, the port clients reach HTTPS on.
- Every directive works the same over HTTP/3, because each request is handed to the same code that serves the others. Each worker listens for it on its own, as for TCP, so it uses every processor the proxy has. It is off unless asked for.
- A connection stays with the worker that took it, and the connection ID the proxy gives it says which. A client whose address changes, as a phone's does between Wi-Fi and its mobile network or a home router's port at times, comes in on whichever worker's socket its new address leads to, and its packets are passed to the worker whose connection it is: it goes on over the same connection. Before, they were dropped there, and the connection died once the client gave up waiting.
- WebSockets are not carried over HTTP/3; clients use HTTP/1.1 for those by themselves. A name served by `tls on_demand` gets its certificate on its first TCP connection, which comes first anyway.
- A request is held to the same limits as over TCP: 64 KiB of headers and ten seconds for them to arrive. A client may have a megabyte in flight on a connection, a quarter of that on one stream, and as many connections are open at once as the proxy has room for over TCP; one more is refused, and the client falls back to TCP.
- A shutdown goes as over TCP: clients are told to ask nothing more on their connections, and what they have asked has the `grace_period` to be answered in. A connection that comes during those seconds is refused at once, and its client goes on over TCP. When the last answer on a connection has been passed on, the proxy waits until the client has acknowledged all of every answer on it, however long the client or its network takes, within the grace period. Then it waits for the client to close the connection, which a client that has everything it asked for does, and closes it itself after three seconds. A network that is gone for a while near the end of an answer costs the client nothing but the wait; before, the proxy closed such a connection at once, or three seconds after it had last sent something, and the end of the answer was lost. One thing is not right yet: a client whose request is still in progress when the grace period ends is not always told, and then waits for its own timeout.
- Turning it on or off needs a restart.

## gRPC

A gRPC call is a request over HTTP/2 with messages for a body, and goes through a `reverse_proxy` like any other request, once the upstream is spoken to over HTTP/2:

```
grpc.example.com {
    reverse_proxy h2c://10.0.0.7:50051 {
        health_check grpc
    }
}
```

- **The upstream** is written `h2c://host:port` where it has no TLS, which is how most gRPC servers behind a proxy run, and `https://host:port` where it has. Calls go over HTTP/2 either way.
- **Clients over TLS** need nothing: HTTP/2 is agreed on in the handshake, as for a browser.
- **Clients without TLS** begin with HTTP/2 from the first byte, which gRPC libraries do when given an address without TLS. Every port that speaks HTTP takes that: a connection is told by its first 24 bytes, which are the same for every HTTP/2 connection and are no request of HTTP/1.1, and everything else is HTTP/1.1 as before. The older way, a request over HTTP/1.1 that asks to switch (`Upgrade: h2c`), is not taken.
- **Calls of all four kinds** go through: one message or a stream of them, either way and both at once. Each message is passed on as it comes, and what the upstream says after its answer (the call's status) reaches the client.
- **`max_body` holds for each message** of a call and not for the call, which may be a stream without an end. A message over it ends the call with `RESOURCE_EXHAUSTED`. That is so where the route has an upstream that a call can go to, one written `h2c://`, `unix+h2c//` or `https://`: towards upstreams that are spoken to over HTTP/1.1 no call gets anywhere, and a request that says it is one has a body like any other request's, held to `max_body` as a whole and to the pace of a body, see [How it runs](#how-it-runs).
- **`timeout`** is how long either end of a call may say nothing, 60 seconds unless set. A stream that is quiet for longer is ended, so raise it for calls that stay open (`timeout 3600`).
- **`health_check grpc [service]`** asks the upstreams how they are the way gRPC servers are asked ([`grpc.health.v1.Health/Check`](https://github.com/grpc/grpc/blob/master/doc/health-checking.md)), about the server as a whole or about one service by name. One that says anything but `SERVING`, or has no such service, gets no calls. Without it they are checked by connecting, as ever.
- **What the proxy answers itself** it answers a call in gRPC's terms, a status and a few words with no body, so that a client says what happened where it would otherwise say that it got something that is no answer to a call:

  | What happened | HTTP would say | The call ends with |
  |---|---|---|
  | No upstream could be reached, or all are out | `502`, `503` | `UNAVAILABLE` |
  | The upstream said nothing for `timeout` | `504` | `DEADLINE_EXCEEDED` |
  | A message over `max_body`, a `rate_limit` used up | `413`, `429` | `RESOURCE_EXHAUSTED` |
  | `deny`, a ban, `protect` | `403` | `PERMISSION_DENIED` |
  | `basic_auth` without a password that fits | `401` | `UNAUTHENTICATED` |
  | No site or route for the call | `404` | `UNIMPLEMENTED` |
  | Anything else | | `INTERNAL` for `400`, `UNKNOWN` for the rest |

  A call that fails after its answer has begun is ended the same way, after what it has had.
- **A call counts as what its status stands for.** The HTTP status of a call is 200 however it went, so the proxy reads how it went and logs, counts and holds it against its client as the HTTP status that gRPC's own table gives that status: `UNAUTHENTICATED` is a `401`, `PERMISSION_DENIED` a `403`, `NOT_FOUND` a `404`, `UNAVAILABLE` a `503`. So `ban for 15m after 10 failures` counts logins that a gRPC server refuses, and the metrics show a failing gRPC upstream as `5xx`. The log line has both, `status` and `grpc_status`.
- **When the proxy stops**, a call that has been open for half a minute or more is taken for a stream, and is ended at a moment of its own in the grace period, as a WebSocket is, so that the clients of many streams do not all come back at once: see "WebSockets and event streams at shutdown". A younger call is left to end by itself, and has the grace period for it like any request.
- **`compress` leaves calls alone**: their messages say for themselves whether they are compressed.
- **`balance`, `max_requests`, `rate_limit`, `allow`, `deny` and the rest** work on calls as on requests: each call is one request, also where many share a connection, so calls are spread over the upstreams one by one. A call's path is `/package.Service/Method`, which path matchers take: `reverse_proxy /my.package.Users/* h2c://users:50051`.

## Ports for other protocols

A site whose address is `tcp://` and a port speaks no HTTP. What connects to the port is passed on to an upstream as it is, byte for byte and in both directions: a database, a mail server, MQTT, SSH.

```
tcp://:5432 {
    reverse_proxy 10.0.0.1:5432 10.0.0.2:5432
}
```

- **The address** is a port and no name, on the address that `bind` says. Several may share a block (`tcp://:5432, tcp://:5433`). A port either passes on what connects to it or serves sites over HTTP, not both.
- **Upstreams** are `host:port`, and what they speak is not the proxy's to know: TLS between a client and an upstream goes through unread, like everything else, unless the address has a name (see "TLS on a port"). They take turns unless `balance ip_hash`, `balance least_conn` or `balance random` inside the block says otherwise, and are checked every 5 seconds with a TCP connect, both as for sites: an upstream therefore sees a connection every 5 seconds on which nothing is said. One that refuses a connection, or does not take it within 3 seconds, is passed over for the next and for 5 seconds after. Once a connection has an upstream it stays with it.
- **`timeout <seconds>`** inside the block is how long both ends may say nothing before the connection is closed: 600 unless set. When one end has said all it had to say, the other is told so and may go on. The connection ends when that one has finished too, or has said nothing for 30 seconds.
- **`allow` and `deny`** say which addresses may connect, as on any site, without a path. A connection from any other is closed with nothing said. `deny banned` refuses an address that a site of the proxy has banned (see `ban`), for as long as that ban lasts, the bans that replicas tell each other of among them: a port has no requests to count failures of, and goes by what the sites found. It is asked when a connection or a session of datagrams begins, and one that is open then stays. Nothing else that a site may say applies here: there is no request to apply it to.
- **A line in the log** is written when a connection is over: `connection client=203.0.113.9 site=tcp://:5432 upstream=10.0.0.1:5432 ms=5310 sent=412 received=18830`, in bytes written to the upstream and to the client, with `error` saying why where it was the proxy that ended it. In the metrics it is among its site's requests, under `code="none"`, and among those in flight and the long-lived ones while it is open. It takes room like any connection, see "How it runs".
- **A reload** changes the upstreams and everything else in the block for the connections that come after it. Those that are open stay where they are. A change of the ports needs a restart.
- **When the proxy stops**, these connections are closed a few at a time over the grace period, as WebSockets are. With `websocket_handover` they go to the proxy that takes over instead, and are not closed: see "WebSockets that go to the new proxy", of which these are the plainest kind.

### TLS on a port

A `tcp://` address with a name shares its port with other names. The name that a client asks for as its TLS begins says whose site a connection is, as it does for sites over HTTPS.

```
tcp://mqtt.example.com:8883 {
    reverse_proxy 10.0.0.5:1883            # TLS ends here
}

tcp://db.example.com:8883 {
    tls passthrough                        # TLS ends at the upstream
    reverse_proxy 10.0.0.7:5432
}

tcp://:6379 {
    reverse_proxy tls://cache.internal:6380    # TLS towards the upstream
}
```

- **TLS that ends here** is the default for a name. The certificate comes as a site's does: by itself for a public name, for which the HTTP port is opened to prove the name unless `acme_dns` is set; from the proxy's own authority with `tls internal`; or from files with `tls <cert file> <key file>`. The upstream is spoken to in the clear, or over TLS of the proxy's own if it is written `tls://`.
- **`tls passthrough`** reads the name and nothing else. The connection goes on as it came, and the upstream ends its TLS with its own certificate: the proxy has none for the name and sees nothing of what is said.
- **A connection has to begin with TLS that names a host.** One that begins with anything else, that names a host no site of the port has, or that has not said its name within 5 seconds is closed, with nothing passed on, and the log says which. That leaves out protocols that begin in the clear and turn to TLS later, such as SMTP with STARTTLS and PostgreSQL without `sslnegotiation=direct`: pass those on whole, on a port of their own, and their TLS with them.
- **A port is shared by names or passed on whole**, not both. The addresses of one block all have names, or none has.
- **`alpn <protocol>...`** names the protocols that are agreed on in a handshake (ALPN), which some clients insist on: PostgreSQL with `sslnegotiation=direct` asks for `postgresql`. Where TLS ends here, a client that offers protocols is agreed with on the first of the block's that it offers, and refused if it offers none of them; one that offers none at all is served. An upstream written `tls://` is offered what the client was agreed with, or everything the block names where there is no such thing. Without `alpn`, the proxy offers and agrees on nothing.
- **`tls://host:port`** as an upstream is reached over TLS. Its certificate is held to the name it is written by and to the system's authorities, to which `SSL_CERT_FILE` and `SSL_CERT_DIR` add, as for the upstreams of sites. With `proxy_protocol` in the block, the PROXY header goes before TLS begins.
- **`proxy_protocol <addresses>`** in a block is for the whole port where the port is shared: the header comes before the name does.
- **At a replacement**, with `websocket_handover`, a connection through a port goes to the proxy that takes over whatever TLS it has. One whose TLS is passed through is two sockets and nothing else. Where the proxy speaks TLS itself, to the client, to the upstream or to both, that TLS is moved into the kernel as soon as the connection has its upstream, as it is for WebSockets and with what that brings (see "WebSockets that go to the new proxy"): a connection whose cipher the kernel does not do stays with the proxy that began it, which closes it over its grace period; a client or an upstream that renews its TLS 1.3 keys is closed at that moment; and a connection ends when its key has encrypted as much as its cipher allows. Without the setting, TLS stays in the proxy, and these connections are closed over the grace period like the others.

### Datagrams

A `udp://` address passes on datagrams. UDP has no connections, so the proxy makes sessions of what it sees: a client is an address and a port, its first datagram is given an upstream, and from then on what it sends goes to that upstream and what comes back goes to it, from the port it sent to.

```
udp://:53, tcp://:53 {
    reverse_proxy 10.0.0.9:53 {
        responses 1
    }
}
```

- **A session ends** when neither end has sent anything for the `timeout` of the block: 60 seconds unless set, and where the block has `tcp://` addresses too, what is set is for both. Whoever goes on after that has a new session, which may be with another upstream. `responses <n>` ends a session as soon as the upstream has sent that many datagrams, for protocols where that is known: one answer to one question, as with DNS.
- **Upstreams** take turns by session, or go by `balance` as above. Those of a block with only `udp://` addresses are not checked: whether something listens for datagrams cannot be asked. If the machine of an upstream says that nothing does, the session ends and that upstream is passed over for 5 seconds. With a `tcp://` address in the block, the upstreams are checked by connecting, as above.
- **The upstream sees the proxy's address**, and a port of the proxy for each session. `proxy_protocol` inside the `reverse_proxy` block puts a PROXY header of version 2 in front of every datagram that is passed on, which names the client: 28 bytes more for IPv4 and 52 for IPv6, and the upstream has to expect them. A header is not read from datagrams that arrive.
- **What cannot be passed on is dropped**, as a network would drop it: datagrams from addresses that `allow` and `deny` do not let in, those that find no upstream, and those of a client that has no room. The log says how many and why, every 10 seconds at the most.
- **Room.** Each session takes the room of a connection while it lasts, see "How it runs". One client may have 1,024 sessions at once on a port in each worker, an address or an IPv6 network of 64 bits as for rate limits, so that one client cannot take all the room by sending from many ports or addresses; and sessions take half of the room at the most, since anyone can send a datagram from any address, so that the other half is left to connections.
- **A session that was never carried on gives way.** One is carried on once its upstream has answered and the client has sent again, which a sender that uses addresses not its own cannot do, since the answer goes to the address and not to it. Where a client has as many sessions as it may, or sessions have their half of the room, the oldest that was never carried on ends to make room for the new one, once it is a second old: younger ones are left their round trip, and a datagram that finds only those is dropped as before. Such a session also ends after 30 seconds without a datagram, if the `timeout` is longer, as Linux's connection tracking has it. A protocol where only one end sends, as syslog and statsd do, or a stream that the client asks for once and the server then sends, has no session carried on, and its sessions are the first to go when there is no room. A sender that uses addresses not its own and sends twice from each, a round trip apart, carries its sessions on all the same, as it does with Linux's: that doubles what such a flood costs it, and is no more. The log says how many ended so.
- **A line in the log** is written when a session is over: `session client=203.0.113.9 site=udp://:53 upstream=10.0.0.9:53 ms=3 sent=45 received=120 datagrams_sent=1 datagrams_received=1`. In the metrics it is among its site's requests, under `code="none"`.
- **When the proxy stops or is replaced**, it stops reading the port at once and its sessions end. A proxy that takes over begins new ones: UDP sessions are not handed over, whatever `websocket_handover` says.

## The PROXY protocol

A load balancer that passes connections on without reading them, such as a network load balancer in a cloud or HAProxy in TCP mode, hides the client: every connection comes from the load balancer's address. With the [PROXY protocol](https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt) it says whose connection it passes on, in a few bytes at the beginning of the connection, before TLS and before any request. The proxy reads that from load balancers in front of it and writes it to upstreams behind a port, in both versions of the protocol.

```
{
    proxy_protocol 10.0.0.0/8      # the load balancers in front
}

example.com {
    reverse_proxy :3000
}

tcp://:5432 {
    proxy_protocol 10.0.0.0/8      # the same for this port
    reverse_proxy 10.1.0.5:5432 {
        proxy_protocol             # and the database is told too
    }
}
```

**From a load balancer.** `proxy_protocol <address | range | private_ranges>...` names who sends it: in the global options for the ports that sites are served on, HTTP and HTTPS alike, and in the block of a `tcp://` site for that port.

- A connection from a listed address has to begin with a header. Its client is then the one the header names, wherever the proxy asks who a client is: in the log, for `allow`, `deny`, rate limits and bans, for `ip_hash`, and in `X-Forwarded-For`. A load balancer's own connections, such as its health checks, say that they are its own, and are served as coming from it.
- A connection from a listed address that begins with anything else is closed, with nothing answered and nothing passed on, and the log says why. So is one whose header has not arrived whole within 5 seconds, and one whose header is not as the protocol has it.
- A connection from any other address is served as without the setting, and a header from there is no request. Whether a header is expected is never guessed from what a connection begins with: anybody could then claim to be anyone. List only addresses that nobody else can connect from.
- `trusted_proxies` is something else: it names proxies whose `X-Forwarded-For` is believed, which is said in each request. A load balancer that speaks the PROXY protocol reads no requests and needs no entry there. It should have none: a connection that it says is its own (`UNKNOWN`, or in version 2 `LOCAL` or no IP address) is served as coming from the load balancer, and from an address in `trusted_proxies` the `X-Forwarded-For` of such a connection would be believed.
- HTTP/3 is not covered: over UDP a load balancer has other ways, and what the proxy sees is the address the packets come from.

**To an upstream.** `proxy_protocol` inside the `reverse_proxy` block of a `tcp://` site begins every connection to its upstreams with a header: version 2 unless `proxy_protocol v1` says the older one, which is a line of text.

- It names the client and where the client had connected to. Where the proxy was told those by a load balancer in front, it passes on what it was told.
- The checks of such upstreams begin with a header too, one that says the connection is the proxy's own, so that an upstream does not log every check as an error.
- An upstream that is sent a header has to expect one: a database or mail server reads it as the beginning of what its client says, and refuses the connection. Most have a setting of their own for it.
- It is not sent to the upstreams of sites that speak HTTP. Their connections are kept open and used for one client after another, and the protocol is for connections that have one client. Those upstreams are told in `X-Forwarded-For`.

## Reloading

A reload replaces routes, upstreams and certificates without dropping connections. It is all or nothing: if the new config is invalid, the running one is kept and the reason is logged (and printed by `reload`).

Listening ports, `bind`, `admin`, `storage`, `grace_period`, `idle_timeout` and `replicas` are fixed at startup. A reload that changes them is refused; restart instead, or [replace the proxy while it runs](#replacing-a-running-proxy).

## Replacing a running proxy

A restart is a stop and a start: the proxy stops listening, gives what it has open up to its `grace_period` to finish, and is started again once it has left. With the default of ten seconds, the port answers nobody for up to ten seconds, and a longer grace period, which is what spreads the reconnects of WebSockets, is a longer outage.

```sh
porten run --replace
```

started while a proxy runs, as the same user and with the same storage, takes over from it instead. It asks the running proxy for the sockets it listens on and listens on those, so from then on the two answer side by side, on the same sockets. When the new one is ready it says so, and the old one stops accepting and leaves as it does for `SIGTERM`: requests in progress are finished, and WebSockets and event streams are closed a few at a time over its grace period. It leaves as soon as nothing is left to finish, and does not wait out the rest. Every connection is answered by one or the other. The new proxy may be another version, with another config, and have other ports: one that both serve is answered all along, one that only the old one had is closed when it hands over.

- **The grace period can be long now**, for a replacement. It no longer costs an outage, so `grace_period 3600` spreads the reconnects of the WebSockets a proxy had over an hour. A stop is still a stop: `systemctl restart`, `docker restart` and the like close the port for as long as the proxy takes to leave, and what stops the proxy must be willing to wait that long, see [whatever stops the proxy has to wait as long](#whatever-stops-the-proxy-has-to-wait-as-long).
- **From one version to the next, and back.** Every build is tested to take over from the last release, which is main's image as it is, and to be taken over by it: on one machine and as two pods, with requests coming in, a banned client and WebSockets open (`tests/versions.rs`, a step of its own in CI). An upgrade by one version hands over, and so does going back from it.
- **If the new one fails, nothing has changed.** A new proxy that cannot start, or goes away before it is ready, leaves the old one serving, and answering its commands. One that is not ready within five minutes is no longer waited for: it is told so when it is, and does not serve beside the old one. If the old one is gone before the new one is ready, the new one serves alone.
- **Connections that stay open are told, not cut.** Over HTTP/2 a client is told to ask nothing more on its connection, and sends what the old proxy did not take again on a new one. Over HTTP/1.1 the old proxy answers whatever is asked on a connection it still has, and says with the answer that it was the last (`Connection: close`). With clients 20 ms away that keep their connections, 60 replacements in a row lost none of 1.9 million requests over HTTP/1.1 and none of 1.9 million over HTTP/2; before the old proxy answered idle connections once more, the same runs lost 15 over HTTP/1.1. What is left: a connection that asks nothing for the whole grace period is closed with the old process, and a request on its way in that instant gets no answer, as on any idle connection that a server closes.
- **Who may.** The sockets are asked for through the socket that the commands use, which only the proxy's user can reach, and the proxy asks the system who is asking: another user is refused, root too. The new proxy does the same with what answers it, and listens on a socket it was given only if that socket is at the address it was given for.
- **One at a time.** While a proxy is taking over, another that asks is refused.
- **The commands and the health checks** reach the new proxy from the moment it is ready. The admin port is handed over like the others, so nothing that asks after `/readyz` sees the proxy go away.
- **Bans and counts go with it.** When the old proxy has stopped accepting, it tells the new one who is banned, which bans have ended and are remembered, and what it has counted towards `rate_limit` and towards bans: a client that was banned stays banned, and one that had a request left has a request left. A restart forgets all of that. The new proxy serves before that has arrived, so until it has, a request that it would check for a ban or a limit waits for it, 3 seconds at most, and 3 seconds at most from when the old one stopped accepting: a banned client is not let in meanwhile. A UDP port's sessions are not held so. The new proxy takes it as it takes the word of a replica, as far as its own rules go. For the moment in which both accept, before that word has come, the new one knows only what it has seen itself.
- **With nothing to replace**, `run --replace` starts as `run` does, so it can be how the proxy is always started.

### Upgrading a service

Where the proxy runs as a service, the new one has to be the service: started with its user, its limits and its environment, and watched over as it was. Nobody else can start such a process, so the proxy does it:

```sh
porten upgrade
```

asks the running proxy to start its successor. It runs the program it was started as, with the arguments it was started with and `--replace`: put the new version where the old one is, or point the link at it, and upgrade. The command is answered when the new proxy has taken over, with its process number, or when it has failed, with the reason; then the running one serves on as before. What the new proxy says as it starts goes where the old one's log goes. A changed config that a reload refuses, another port for one, is applied the same way with the same program.

Under systemd the unit has to be `Type=notify`. systemd follows a service by its first process, and when that one ends it takes the service for stopped and stops everything else the service started, the new proxy among it. A `Type=notify` service can say which process it is: the proxy says `READY=1` when it serves, and the old one names the new one (`MAINPID=`) as it hands over. In a unit of another type `porten upgrade` is refused, and says so.

```ini
[Service]
Type=notify
ExecStart=/usr/local/bin/porten run --config /etc/porten/Proxyfile
ExecReload=/usr/local/bin/porten reload --config /etc/porten/Proxyfile
RuntimeDirectory=porten
Restart=on-failure
# How long systemd waits for a stop before it kills the proxy with what is
# still open: more than `grace_period`. 90 seconds if not said.
TimeoutStopSec=90
```

The upgrade is run as the proxy's user, `sudo -u porten porten upgrade --config /etc/porten/Proxyfile`, as the other commands are. The command says nothing about what to run: what is started is the program on disk that the proxy was started as. So whoever can write that file, or the link the proxy was started by, decides what runs next as the proxy's user: keep both writable by the administrator alone, as for any service. `systemctl restart` stays what it was: a stop and a start. After an upgrade systemd logs that it supervises a process which is not its child and may not notice when it exits; systemd 255, which this was tried with, did notice when that process was killed, and started the service again.

In a container `porten upgrade` is refused: the proxy is the container's first process there, and the container ends with it.

What it does not do yet:

- **A proxy from before this** cannot be replaced while it runs: it does not know the question. The new one says so and does not start; stop the old one and start the new one, once.
- **HTTP/3 goes on, and its open connections stay with the old proxy.** A QUIC connection cannot leave the process that has it: its keys and streams are that process's. So the new proxy is given the UDP sockets as well and serves every new HTTP/3 connection from the moment it takes over, and the old one finishes its own, as Facebook's QUIC servers do: from then on only the new proxy reads the sockets, and each packet of a connection of the old one is passed to it, with the address it came from, over a socket of the old one's own; the old one answers on the UDP socket it still holds. The connection ID that a proxy gives a connection says which proxy it is, and which of its workers, with a keyed hash so that an ID a client chose is not taken for one; the key goes from proxy to proxy over the control socket, with that of the resets below. In the tests, a download of 48 MiB that was in progress at the replacement went on to its last byte without a pause between two pieces longer than a few milliseconds, while the new proxy answered new HTTP/3 connections within a second of taking over, and so through two replacements in a row while the first proxy still finished. A proxy that dies while it finishes, whose clients are told nothing, has them answered by the new one with a reset they believe, made with the same key, and they connect again at once where they would have waited out their idle timeout. `porten_http3_packets_passed_total{to}` counts what was passed on.
- **HTTP/3 has a gap where the two proxies are not both of this version, or the new one does not serve HTTP/3**: then the new proxy opens the UDP port when the old one has finished its HTTP/3 connections, as before. With nothing in progress over HTTP/3 that is a third of a second. But one request in progress keeps the old proxy on the port: a long download until it is done or the grace period is over, an event stream until its moment in the grace period (measured with `grace_period 120`: 120 seconds with one download open, 60 with one event stream). For that time the old proxy refuses a new HTTP/3 connection at once, and the client goes on over TCP, as it does whenever HTTP/3 fails: on one machine, a request from a client that tries HTTP/3 first took 1.7 ms in all, 4.5 ms at most, where it used to wait out its own patience first. The new proxy leaves HTTP/3 out of `Alt-Svc` until the port is its own, so nobody is sent there in between.
- **Not everything the old proxy counted is passed on.** The numbers in `/metrics` start again with the new proxy. Where requests wait for a place (`max_requests`), each proxy counts its own, so while the old one finishes there can be more in progress than the limit.
- **Open WebSockets are not handed to the new proxy** unless `websocket_handover` is set, see below. Without it they stay with the old one and are closed over its grace period, to reconnect to the new one. Event streams always do.
- **Once the old proxy has handed over, it does not come back.** If the new one fails after that, nobody listens until a proxy is started again.
- **In a container**, the new proxy has to be another container that shares the first one's network and the directory with its sockets; the process of a container cannot be replaced by another inside it without the container ending. The two have to tell each other which pod or container each is: by `POD_NAME` where it is set, and else by the ID of its container, which Docker and Podman let a container see (see [Docker](#docker)). Where neither is there, nothing is handed over and the new one starts beside the old: it serves on the same ports at once, takes the commands, and has the admin port, the replicas' port and HTTP/3 when the old one has let go of them, so that it neither fails nor is started again and again while the old one is still there. The WebSockets of the old one are then closed a few at a time when it is stopped, as without a hand-over. The same goes for a new one that finds nobody where it looks while the old one still has the ports, as when the two keep their sockets in different places. The old one does not leave when it has handed over: whatever runs containers would start it again. It holds nothing any more and waits to be stopped, and should it be started again all the same, it is known by its pod or container and given nothing back.
- **The number of workers** stays what the old proxy had, one for each socket, until a start from nothing.

### Ports from systemd

systemd can open the ports and pass them to the proxy as it starts it, which is socket activation. The proxy then needs no right to open them itself: 80 and 443 for a user that is not root, with no capability given, under systemd and under Podman alike. And the ports stay open while the proxy is started again: who connects in between waits for the next one, and is not refused.

```ini
# /etc/systemd/system/porten.socket, beside porten.service
[Socket]
ListenStream=80
ListenStream=443
# HTTP/3
ListenDatagram=443

[Install]
WantedBy=sockets.target
```

`systemctl enable --now porten.socket` then starts the proxy with the first connection, or `systemctl start porten` at once. The service needs no root and no `AmbientCapabilities=` for its ports.

- **A socket is used for what the config listens at its address**, as one that a running proxy hands over is: nothing in the config says where a port comes from. `ListenStream=443` is every address, IPv4 too, which is what the config listens at unless `bind` says otherwise; where `bind` names one address, give the socket that one (`ListenStream=192.0.2.10:443`). A socket the config does not listen at is said in the log and not used, and what systemd passed nothing for, the admin port say, the proxy opens itself.
- **The workers share each socket**, since systemd makes one for each address, and take connections from it in turns, as HAProxy's threads share one they are given. Over HTTP/3, what arrives at one worker for another's connection is passed on to that one.
- **`systemctl restart` refuses nobody.** It is still a stop and a start, but the ports stay open in between, and connections wait in their queue for the new proxy. Measured with Podman's Quadlet, two restarts while new connections over HTTP/1.1 came all the time: all 2,039 were answered, the one that waited longest after 0.57 s; the same restarts without the socket unit refused 39 of 2,068. The wait is as long as the old proxy takes to leave and the new one to start. The old one leaves as soon as it has nothing left; with WebSockets open that is the grace period, over which it closes them, and connections wait that long: replace the proxy while it runs instead.
- **`porten upgrade`** works as without sockets from systemd: the new proxy is given them by the running one.
- **`systemctl stop porten`** leaves the socket listening, and the next connection starts the proxy again. Stop `porten.socket` too.
- **Under Podman**, a socket unit of the same name beside a Quadlet `.container` has Podman pass the sockets into the container (Podman 3.4 and later; tried with Podman 6.2 and systemd 262, where the numbers above come from):

```ini
# /etc/containers/systemd/porten.container, and porten.socket as above
[Container]
Image=ghcr.io/avantexa/porten:latest
Exec=run --config /etc/porten/Proxyfile
Network=host
Volume=/etc/porten:/etc/porten:ro
Volume=porten-sockets:/run/porten
Volume=porten-data:/data
ReadOnly=true
DropCapability=all
NoNewPrivileges=true
# Podman takes no health check from an image in OCI format, which this one
# is. In exec form: the image has no shell.
HealthCmd=["/usr/local/bin/porten", "ready", "--config", "/etc/porten/Proxyfile"]
HealthInterval=30s
HealthStartupCmd=["/usr/local/bin/porten", "ready", "--config", "/etc/porten/Proxyfile"]
HealthStartupInterval=1s

[Service]
TimeoutStopSec=40
```

### WebSockets that go to the new proxy

```
{
    websocket_handover
}
```

With this, a WebSocket that is open when the proxy is replaced goes on with the new proxy, over the same connection: its client and its upstream notice nothing. It is off unless set, read when the proxy starts, and both proxies have to have it: the new one asks for the WebSockets, and only one that has the setting asks.

A WebSocket is two sockets and the bytes between them, and a socket can be given to another process. An upgrade on a `reverse_proxy` route is answered outside of Pingora's upstream side, over a connection of the proxy's own, and when the upstream agrees the client's connection is taken out of Pingora, setting or not (see `reverse_proxy`). With the setting on, if it speaks TLS, its TLS is moved into the kernel, which encrypts and decrypts from then on: Pingora and rustls still do the handshake and everything up to the upgrade, and the keys go from rustls to the kernel and nowhere else. An upstream reached over TLS is spoken to in the same way: the proxy does that handshake itself, as Pingora would (with the roots the system trusts, or those that `SSL_CERT_FILE` and `SSL_CERT_DIR` name, and the certificate held to the upstream's name), reads the upstream's TLS a record at a time so that rustls never holds part of one, and moves it into the kernel too once the upgrade is agreed, before the client is answered. What is left are two sockets with plain bytes on them. At a replacement they go to the new proxy over the control socket, with what was read from one end and not yet written to the other, and with what the proxy knows of the request, so that its line in the log is written by whichever proxy has it when it ends (`handed_over=1` says how often it moved).

They go over a few at a time, in the order they came, while the others go on: each stops only for as long as its own few take, and one that the old proxy would close in its grace period before its turn goes over then. Once all have gone, the old proxy leaves if nothing else is left for it to finish; if it stays, it hands the memory they used back to the system. On one machine of 16 cores and 16 GB of memory, with plain WebSockets and their clients and upstream on the same machine, 550,000 went over in seven seconds and none was cut; no message waited more than 1.6 s, and the old proxy, which held 1.9 GB, was gone 0.2 s after the last of them. That is as many as the machine has memory for with both ends of every WebSocket on it: 600,000 could not be opened. With 400,000, which went over in five seconds, no message waited more than 0.35 s.

To see it on a machine of your own, [bench/handover.sh](bench/handover.sh) opens 10,000 WebSockets over TLS through a proxy, replaces the proxy, and says every second how many are open and how many have closed. The recording at the top of this page is one run of it.

As it starts, the proxy asks the kernel what it does of TLS, and says so in the log. That needs Linux and the kernel's `tls` module (`modprobe tls`; in a container, on the host). Without it, WebSockets over TLS are served and closed as without the setting, and those without TLS are still handed over.

Handed over are WebSockets over HTTP/1.1, with or without TLS on either side: TLS 1.3 and 1.2, with AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305, which is every cipher the proxy offers. They are counted like the others: in `porten_long_lived_requests`, against the room for connections, by `least_conn` and `random` in the proxy that answered the upgrade, closed after the route's `timeout` without a word, and closed a few at a time over the grace period when a proxy is stopped with nobody to take over.

**Not handed over**, and served as without the setting, to be closed over the old proxy's grace period:

- a WebSocket whose client or upstream chose a cipher that the kernel does not do, which the log names at the start;
- one whose upstream is reached over TLS, where the proxy that takes over is of a version before such ones were handed over: it stays with the old proxy, which says so once in its log;
- one whose client sent anything before its upgrade was answered, see below;
- one whose request is not the upgrade that WebSocket clients send: `GET` with `Upgrade: websocket`, a `Connection` that names `Upgrade` and at most `keep-alive`, and no body. Anything else that asks for an upgrade is Pingora's to deal with, as without the setting, and what reaches the upstream is the same either way, byte for byte;
- streams of server-sent events, and everything over HTTP/2. HTTP/3 connections are not handed over either: they go on with the old proxy to their end, see "HTTP/3 goes on" above;
- everything on macOS, where the setting does nothing.

**What the setting changes for a connection, and what it can cost:**

- **A client that sends before the upgrade is answered is not handed over, and in one case is cut.** WebSocket clients wait for the answer, as their protocol says. One that does not may have sent the beginning of a TLS record that rustls has read, and nothing tells from outside whether rustls holds part of a record. So the proxy looks: what arrived with the request or before the answer leaves the connection with rustls for good, and after the answer the client's next bytes are looked at in its socket, without taking them, before its TLS is moved; if they are not the head of a record, it stays with rustls too. Counted over 2,100 connections that sent 100 bytes to 100 KB with their request, with the clients next to the proxy and 20 ms away: all were answered exactly, none was handed over, none was cut. What is left: the beginning of a record before the answer and its rest more than a second after it, or at the very moment the proxy is replaced. The kernel then refuses the rest, and the connection is closed at once, with nothing of that record passed on, a line in the log that names the client (`error="its client had sent part of a TLS record before its upgrade was answered"`) and a count (`porten_handover_closed_total{reason="early_record"}`). Without the setting it would have been served.
- **A client that renews its TLS keys is closed at that moment**, with the end of the stream and not a reset, and so is an upstream over TLS that does. The kernel was given one key and nobody gives it the next. Browsers and most clients do not renew within a connection's life; one that does reconnects. Counted as `key_update`.
- **A key is used for 16.7 million records and no more** (2^24, the limit rustls keeps for AES-GCM), counted as what was sent to the client, and to an upstream over TLS: a record for every message of up to 16 KiB. Without the setting rustls renews the key there and a TLS 1.3 connection goes on; with it the connection is closed before the limit and its client reconnects. At 1,000 messages a second to one client that is after four and a half hours, at ten a second after 19 days, and in bytes after 256 GiB at the most (a test sends that much through one connection and has it closed at 254). ChaCha20-Poly1305 has no such limit. A TLS 1.2 connection is closed there either way.
- **The keys of a connection can leave rustls.** With the setting on, that is allowed for every connection on the HTTPS port, and done for the WebSockets above, into the kernel, and for their connections to upstreams over TLS.
- **A WebSocket taken from the proxy before is not counted by `least_conn` or `random`** in the new one, and its upstream is not asked for again: it stays where it is, also if the new config no longer names that upstream.
- **An open WebSocket takes about 4 KiB** of the proxy's memory once its TLS is in the kernel, measured with 550,000, against 12 KiB where rustls keeps it in the proxy; the kernel holds some 8 KiB for its two sockets either way, and its TLS state beside them.

**On Kubernetes, with one proxy on each node.** A hand-over is between two processes on one machine, so it takes two pods on one node that share the node's network and a directory of it: a DaemonSet on the host's network, updated with a surge. [deploy/kubernetes-daemonset.yaml](deploy/kubernetes-daemonset.yaml) is that, see "One proxy on each node" under Kubernetes. With a Deployment, pods are replaced by pods elsewhere, and there the WebSockets are closed a few at a time over the grace period, as described under "WebSockets and event streams at shutdown".

## Error pages and maintenance

```
shop.example.com {
    errors 502 503 504 /srv/errors/down.html
    errors 404 /srv/errors/missing.html
    errors 5xx /srv/errors/broken.html {
        upstream
    }
    maintenance /srv/errors/maintenance.html {
        retry_after 30m
        allow 192.0.2.0/24
    }
    reverse_proxy app:3000
}
```

**`errors`** answers errors of those statuses with the file, in place of the few words the proxy says otherwise: an upstream it cannot reach or that takes too long (502, 504), a path nothing is served at (404), a limit (429), a refusal (403), a body too large (413), and those of `file_server` and `php_fastcgi`. A page for one status comes before one for its hundred (`5xx`).

- The files are read when the config is loaded, at a reload as well, and served from memory; a file that cannot be read stops the config from loading. A page may be 1 MB. Its type is told by its name: `.html` is `text/html`.
- `{status}` and `{text}` in a page are the status and its words, `503` and `Service Unavailable`. `{trace}` is the id of the trace the request is part of, as the log and the collector have it, so that someone who writes in with it leads you to the request; it is there for a request whose trace is not kept as well, and is empty where the site is not [traced](#tracing). Nothing the client wrote is written into a page.
- An error page says `Cache-Control: no-store`, and the headers the answer would have had stay with it, such as `WWW-Authenticate` for 401 and `Allow` for 405.
- A gRPC call is answered as a call, with a status of gRPC, and never with a page.

**`{ upstream }`** answers the errors that the site's upstreams send with the page as well, but only to a browser asking for a page: a request with `text/html` in its `Accept`, or `Sec-Fetch-Mode: navigate`. A program, which reads what the upstream says, gets that: a request that asks for anything else, a gRPC call, and an answer in JSON (`application/json`, `application/problem+json` and the like) are passed on as they are. What the upstream said in its body, such as a stack trace, does not reach the browser; the headers that are not about the body, cookies among them, do.

**`maintenance`** says what the site answers while it is down for maintenance, which a command begins and ends:

```sh
porten maintenance on shop.example.com
porten maintenance                       # which sites are down
porten maintenance off shop.example.com
```

- While the site is down, every request is answered `503` with the file, or else the site's page for 503, or else a few words, and with `Retry-After` if `retry_after` is set. Search engines take `503` with `Retry-After` for a pause of a day or two at most; a site that is down longer is better served by a page that says so with `200`.
- `allow` lets clients through all the same: those who do the work and look at it before it is open again.
- `/robots.txt` is passed on all the same, read with `GET` or `HEAD` and no query, and answered `404` if the upstream cannot answer it: a search engine that is told `503` there stops reading the whole site. A gRPC call is told `UNAVAILABLE`. A certificate is renewed as always.
- A site goes by its first address as the config writes it: `shop.example.com`, `*.example.com`, `:8080`. Only a site with `maintenance` in the config can be taken down.
- That a site is down is kept in the [storage](#global-options): it stays down across a restart and a reload, and replicas that share the storage take it from each other within ten seconds.

## Keeping responses

```
example.com {
    reverse_proxy app:8080
    cache
}
```

With `cache`, a response that its upstream allows to be kept is kept in memory, and the next request for the same page is answered from there without asking the upstream. `cache /static/*` does that for some paths only, and a site may have several.

- **The upstream decides.** A response is kept for as long as it says it is good: `Cache-Control: max-age=600` or `s-maxage`, or an `Expires`. One that says nothing is not kept. Many applications say nothing for pages and something for their scripts, styles and images, which is then what the cache holds.
- **What is for one client is never kept:** a response with `Cache-Control: private` or `no-store`, one that sets a cookie, and the response to a request with `Authorization` unless it says `public`, `s-maxage` or `must-revalidate`. Nor is anything on a path where the proxy itself asks who the client is (`basic_auth`, `forward_auth`, `client_cert`): those requests always go to the upstream.
- **A request with a cookie is answered from the cache like any other.** A page that differs from one client to the next has to say `private`. An application that does not say so for the pages of a logged-in user must not have `cache` on those paths.
- **Only what can be told apart.** A response is kept under its site, the port it was asked at, the host as the client wrote it, and the path and query, byte for byte: `/a?x=1` and `/a?x=2` are two pages (unless `query` in the block below says which parameters count), and so are `/a` and `/A`, and `example.com` and `example.com:443`. Behind `trusted_proxies`, what the proxy in front says of the request in `X-Forwarded-*` headers counts too, all but the client's address; a request that it sends with a `Forwarded` header, which names the client, is not answered from the cache. One whose `Vary` names anything but `Accept-Encoding` is not kept.
- **One coding for each client, as Fastly and Varnish have it.** Of what a client takes, one coding counts: where the site has `compress`, the one the proxy would compress with, Zstandard, then gzip, then Brotli; where it does not, gzip, then Brotli, then Zstandard, as upstreams that compress all speak gzip. The upstream is asked for that one alone (`Accept-Encoding: gzip`), or for none, whatever else the client wrote, and for `Vary: Accept-Encoding` a page is kept once for each: four times at most, and most often two or three. A compressed response without `Vary: Accept-Encoding`, or in another coding than was asked for, is not kept.
- **Only `GET` and `HEAD` without a body**, and only these statuses: `200`, `301`, `308`, `404` and `410`. An error is not kept, or one bad moment of the upstream would be every client's answer. A `POST`, `PUT`, `PATCH` or `DELETE` that the upstream accepts drops what is kept for its address.
- **When a response is past its time** the upstream is asked for it again. If the response had an `ETag` or `Last-Modified`, the upstream is asked whether it has changed, and need only say no. A response that is never good without asking (`no-cache`, `max-age=0`) is not kept.
- **A response past its time is still served in two cases, both the upstream's choice.** `stale-if-error=<seconds>` in its `Cache-Control` has it served when the upstream cannot answer: it cannot be reached, it fails, none is up, or none has a place for one more request (`max_requests`). While none is up or none has a place, for anybody, the page is served at once from where it is kept: nothing is asked for it, and its request takes no turn in the line from one that has nothing to be answered with. So a page is not renewed while that lasts: one long request on a route with `max_requests 1` keeps the pages of the route as they were, for as long as they may be served so. A client that waits because it has as many places as one client may (half of them) waits its turn as with any request, and is given the page as it was if the wait ends with nothing. A flood at a page that is kept meets the page as it was, and the upstream's places stay with what only it can answer. `stale <time>` in the block below says the same for responses that say nothing of it. `stale-while-revalidate=<seconds>` has it served at once while the new one is fetched for whoever asks next. That only for clients of HTTP/1.1: clients of HTTP/2 and HTTP/3 wait for the new one's head, and are then given the new one as it comes, or the old one where the new one's head does not say how long it is.
- **Many requests for a page that is not kept yet are one request to the upstream.** The rest wait for its head, for five seconds at most, and are then given the page as it comes, where its head says how long it is. It comes about as fast as the client of the first request takes it: the proxy reads from the upstream no more than a few hundred KB ahead of that client, as Pingora has it, so a slow first client slows the others too. A page that does not say how long it is may turn out larger than is kept: the others wait for all of it, for five seconds at most, and then ask the upstream themselves, as nginx has it. Where a page is kept for it that is past its time, they are given that instead: it is served while the new one comes where the upstream allows it (`stale-while-revalidate`), to clients of every version, and fetched again where it does not.
- **Requests go through everything else first.** `allow`, `deny`, rate limits, bans and `protect` apply to a request before the cache is looked at, and a request answered from the cache has a line in the log like any other, with `cache=hit`. A request on a path with `cache` has `cache=` on its line: `hit`, `miss`, `expired`, `revalidated`, `stale` or `pass`.
- **With `compress`, what is kept is kept compressed**, in the client's one coding, and served as it is kept: a page is compressed once for each coding, when it is fetched, and not again for every client it is given to. One kept before the site had `compress` is compressed on its way out, as before. Its `ETag` says that it is only weakly the upstream's, as its bytes are not, and still does after the upstream has said that the page has not changed.

In a block:

```
cache /static/* {
    ttl 1h          # keep what says nothing about a time for this long
    max_size 32MB   # the largest response that is kept (4MB)
    query none      # what of the query stays: all (as it is sent), none, or only <parameter>...
    stale 1h        # serve a response up to this long past its time when the upstream cannot answer
}
```

- `ttl <time>` keeps responses that name no time for this long. It does not keep what may not be kept: `private`, `no-store` and a cookie count as before, and a response that names a time is good for that time.
- `max_size <size>` is the largest body that is kept. A larger response is passed on to its client as always, and not kept. One that does not say how large it is is held up to that size while it comes; past it, it goes on to its client, what the client has had is let go, and nothing of it is kept. It is not fetched for the cache again until it has been seen to fit, as Pingora has it.
- `query none` and `query only <parameter>...` say which parameters of the query a page has. A request for a page then goes to the upstream without the others, and its answer is kept without them: `query only id lang` makes `/item?id=7&utm_source=mail` a request for `/item?id=7`, and `query none` asks for `/item`.
  - **Against a flood that adds something new to each request.** By default `/search?q=a&x=1`, `&x=2` and so on are as many pages, each of which the upstream is asked for: nothing is kept that is asked for twice. With the parameters named that the application reads, they are one page. It also keeps the links of newsletters and adverts, which differ by what they are tracked with, to one copy.
  - **The upstream does not see what is left out.** That is the point of it: what a page is kept by and what the upstream is sent are then one thing, and nobody can have a page kept for everybody that was made with a parameter the cache did not count ([web cache poisoning](https://portswigger.net/research/practical-web-cache-poisoning)). So name every parameter that the application reads on those paths; one that is forgotten shows at once, since the application never gets it. There is no way to leave a parameter out of what a page is kept by and still pass it on. A plugin of a custom build runs before the cache and reads the query as it was sent: one that copies a parameter into a header for the upstream passes on what no page is kept by, and has to answer for it.
  - **A name is written as it is in the query.** A query is taken apart at `&` and at nothing else, and a parameter stays where what is before its first `=` is the name, byte for byte: `ID=7` and `%69d=7` are not `id` and go. Nothing is decoded and no case is folded, so the names that PHP reads as one list are three here: `id[]`, `id[0]` and `id%5B%5D`. What stays, stays as it was sent, in its order and as often as it was sent: `id=1;x=2`, which some servers read as two parameters, stays whole, and is a page of its own.
  - **Only for requests that the cache answers,** a `GET` or `HEAD` without a body from a client that is not asked who it is: a `POST` keeps its query, and so does every request on a path with `basic_auth`, `forward_auth` or `client_cert`, a WebSocket's, a gRPC call, and one that a trusted proxy in front sends with `Forwarded`. An accepted `POST` to `/item?id=7&x=1` drops what is kept for `/item?id=7`.
  - **Rules before the cache see the query as it was sent**: `protect`, the matchers of the site's rules, `rewrite` and rate limits. What comes after has what is left: the upstream's request, `header_up` and `header_down` with their placeholders, `balance hash` by `uri` or `query`, and a mirror with its matcher. A query that a `rewrite` writes is held to the names too: with `rewrite /blog/* /index.php?page={rest}`, name `page`, or under `query none` every such page is `/index.php`.
  - **In the log,** a line of Apache's formats (`log common`, `log combined`) has the request as it was asked, so a flood's parameters are there to be seen. The fields `uri` and `query` of the other formats have what is left, as they have what a `rewrite` made.
  - Sorting parameters, or leaving named ones out and keeping the rest, is not there: the first does nothing against a flood, and the second leaves the attacker every name but those.
- `stale <time>` has a response served for up to that long past its time when the upstream cannot answer, as `stale-if-error` in the response would: when it cannot be reached or fails, when none is up, and when none has a place for one more request. It is for upstreams that say `max-age` and nothing more.
  - **What a response says of itself counts first.** One with `stale-if-error` is served for as long as that says, `stale-if-error=0` not at all. One with `must-revalidate`, `proxy-revalidate` or `s-maxage` is never served past its time, whatever is set here: the first two say so, and `s-maxage` is read as the RFC has it, as Squid and Cloudflare read it (nginx does not).
  - **A page that is not kept, or may not be served so, waits for its place as before,** and is answered `503` when there is none in time.
  - **It is said in the log** as `cache=stale`, and the response has its `Age`. Nothing is fetched for a page that nobody asks for.
  - A kept response can go before its time and its `stale` are up when the cache is full: what was asked for longest ago makes room.
- `cache_size <size>` in the global options is the memory that all kept responses may take together, `128MB` unless set. When that is full, responses that have not been asked for in a while go: roughly those asked for longest ago, not exactly, and with only a handful of large responses in a small cache it can be any of them.

What to know:

- **The cache is in memory, and each replica has its own.** It is empty after a restart, and after one proxy has [taken over from another](#replacing-a-running-proxy).
- **A reload keeps the cache.** What is kept is kept for a site and a route of it, so a route that is new or changed starts with nothing. A route whose upstreams change, as at every deploy, keeps what the old ones answered until its time is up; `porten purge` drops it at once.
- **A response is kept once all of it has come**, whether its client is still there or not: a client that leaves before the end does not end the fetch, as with nginx. Until then it is held beside the cache, up to `max_size` for each response on its way, and its client is given it from there as it comes. A response that breaks off is not kept, and the clients it was going to see their connection end, not a response that looks whole.
- **A request that wants less than the page has all of it fetched and kept**, as with nginx and Varnish: a `HEAD`, a request for a part of it (`Range`), and one from a client that has the page and asks whether it has changed (`If-None-Match`, `If-Modified-Since`). The upstream is asked for the whole page, the client is answered as it asked, and the page is kept. On HTTP/1.1 the client's next request on the same connection waits until the page has all come. A page that turns out larger than `max_size` is not fetched to its end for a client that has had all it asked for.
- **A page past its time is asked after with what the cache has of it** (its `ETag` or `Last-Modified`), also for a client that has the page itself, which is then told whether it has changed, as nginx's `proxy_cache_revalidate` does.
- **A request for a part that starts beyond `max_size` is passed on as it is:** the page is too large to keep, and fetching all of it would fetch more than was asked for, as nginx's `proxy_cache_max_range_offset` has it.
- **A response whose body ends where the upstream closes the connection is not kept:** over HTTP/1.1, one with neither `Content-Length` nor chunks. Whether all of it came cannot be told.
- **Not kept:** the responses of `php_fastcgi` and `file_server`, of gRPC calls, and trailers: a response answered from the cache has none.
- **`porten purge`** empties it. A response that should not have been kept is gone with that; there is no command for one page.
- **Headers that ask an application for another page are not passed on** with a `GET` or `HEAD` where responses are kept: `X-Original-URL`, `X-Rewrite-URL`, `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override`. A response to a request with one of them would be kept as the page that the request names.
- **The fetch behind a `stale-while-revalidate` response is a request of its client's:** it has a line in the log and counts towards the client's `rate_limit`.
- **A part of a response (`Range`) is not compressed**, from the cache or from an upstream: it says which bytes of the whole it is, and some bytes of a compressed page are of no use to anybody. A request for a part is answered from the page as kept for a client that takes no coding.

## A limit on requests in progress

```
ws.example.com {
    reverse_proxy ws-a:8080 ws-b:8080 {
        max_requests 50
    }
}
```

With `max_requests`, each upstream is given at most that many requests at once. The rest wait at the proxy and go on as places come free, instead of all reaching the upstreams in the instant they arrive. This is for upstreams that fall over when a wave hits them: a WebSocket service after a network failure made every client reconnect, or an application with a slow login after a deploy.

- **A WebSocket counts until its upgrade is answered**, not for as long as it stays open, and a stream of server-sent events until it has begun. What the upstream can only do so much of at once is the handshake, so `max_requests 50` with 20,000 open WebSockets is fine: it means 50 handshakes at a time.
- **Waiting has an end.** A request waits 30 seconds at most, then gets a 503. `queue <time>` changes that, `queue <time> <most>` also says how many may wait at once (unless given, a hundred for every request that can be in progress), and `queue off` turns every request away that finds no place.
- **A client that left is not waiting.** When the client of a waiting request hangs up, the request is gone and never reaches an upstream. Over HTTP/2 and HTTP/3 that includes a client that cancels the request and keeps its connection.
- **Clients take turns.** A place that comes free goes to the client whose turn it is, so one address with a thousand requests waiting delays itself and nobody else. One address can also have only as many waiting as there are places left in the queue, which keeps room for the next one: on its own it fills half the queue at most. An IPv6 client is counted by its /64, as the rate limits count it, since it has all of it to pick addresses from. Behind another proxy or load balancer, name it in `trusted_proxies`; otherwise every request appears to come from it, and all clients together are treated as that one address.
- **Those the site knows go first.** A flood from addresses that each ask once or twice fills any queue, and taking turns then helps nobody: nearly all who take them are the flood. So a place that comes free goes first to a client that `exempt` names, then to a regular, and only then to the rest; and when the queue is full, the newest of the rest is answered `503` to make room for one of those.
  - **A regular** is a client that was given a place twice, ten seconds apart or more, while nobody had to wait for others; or one that logged in at the proxy, with `basic_auth` or a certificate the site asked for: its address is one at once, for everybody behind it. An address that asks a few times in a row and goes is not one, and nobody becomes one by asking while the queue is in use or in the ten seconds after: a flood makes no regulars of its own. A browser that did the task of [a site under attack](#a-site-under-attack) is one for as long as the table has room. A regular stays one for as long as it comes back within a day.
  - **A regular goes ahead at the pace of a person:** with eight requests at once, and one more each second. What it asks beyond that waits with the rest. Coming back is all it takes to be a regular, and whoever means harm can do that too: an address that came back and then asks without end has one request a second ahead out of it, and takes turns with the rest for the others. Where the upstream answers about one request a second, that is still most of what it does.
  - **The rest keep a share.** One place in four that come free is theirs when they wait, and so is a quarter of the queue, for which a regular makes way if need be. A flood from many addresses that all came back beforehand gets most of the upstream, not all of it.
  - **A visitor who arrives during a flood waits with the flood,** for that share, unless its browser shows that it is one: see [A site under attack](#a-site-under-attack).
  - **A route whose queue is in use all day has no regulars,** but for those who log in, and everybody else waits in turn as before. The queue is for the wave, not the rule: if requests wait in ordinary hours, the limit is lower than what the upstreams manage, or they need help.
  - Each route knows up to 65,536 regulars, each replica its own, and none after a restart, when everybody waits in turn as before until they have come back. When the table is full, those that stayed away for an hour make room, and one that logs in is let in for one of the others.
- **One client holds half of the places at most**, of all the route's upstreams together (one at least): a request that is slow to send its body or to read its answer keeps its place as long, and a client that kept every place it was given would end up with all of them. Its other requests wait for one of its own to end, and the places it does not hold go to others.
- **A small body is read before a place is taken.** A request body that says its length, and is 64 KiB at the most, is read whole first, so a client that is slow to send it holds a connection meanwhile, not a place. A larger one, or one that does not say how long it is, goes to the upstream as it comes, and keeps to the pace below.
- **An upstream that is new starts gently.** One that appears while the proxy runs (a new pod, a new address behind a name) or that comes back after failing its health check has usually just started. It gets one request at a time at first and its full `max_requests` ten seconds later, growing evenly in between. `slow_start <time>` changes the ten seconds and `slow_start off` gives it everything at once. Upstreams that are there when the proxy itself starts are not held back.
- **`ip_hash` and `hash` give way.** When the upstream a key belongs to is full, the request goes to the next that the key ranks, with a place.
- **The upstream is told how long a request waited**: `X-Request-Start: t=<seconds>` says when it arrived at the proxy, which is the header application monitoring tools read as time spent queueing. A request that waited also has `queued_ms` on its line in the access log.

The counts are kept by each replica and survive a reload. Choose the number from what one upstream handles comfortably at once; the right value is often small.

## A site under attack

A flood that comes from thousands of addresses, each asking once or twice, stays under every limit that counts by client, and nobody in it is banned. What it cannot hide is that the site is asked more than it can answer: the queue of `max_requests` overflows. From then on Porten takes the site to be under attack, and a browser that asks for a page is given a small task first:

- **The task** is the one a browser at a banned address is given (see `ban` under [Directives](#directives)): the page works out a number, which takes a second or two on a phone, sends it in and asks for the page again, with nothing for the visitor to do. It needs JavaScript and a cookie. The answer is a `503`, which tells a search engine to come back later.
- **A browser that did it has a pass** for an hour, the cookie `__Host-porten_pass`, for its address. Its requests wait in the queue as a regular's do: ahead of the rest, at the pace of a person. So a visitor who arrives in the middle of a flood is served within a few seconds, where the flood's own tools, which run no page's script, wait behind it for the share that the rest have.
- **Nothing is refused for having no pass,** unless the site has limits for that time (below). Only a browser's request for a page gets the task: what a page loads comes with the pass of its page, and a program that reads an API, a feed, a webhook or `git` is passed on as before and waits as the rest do, since it could do nothing with a page. Name the addresses of such clients in `exempt`, or have them log in, where they must not wait behind a flood.
  - **A browser's request for a page** is one that says so (`Sec-Fetch-Mode: navigate`, as browsers have since 2020 to 2023), or a `GET` without that header whose `Accept` asks for `text/html` first. A reader of feeds or a preview of a link that would take a page for want of anything better is not given one.
- **Not for those the site knows:** a client that `exempt` names, one that logged in with `basic_auth` or showed a certificate the site asked for.
- **Only before an upstream is asked,** or the auth service of `forward_auth`, which is asked after the task. What the cache holds costs nothing to give and is given, as are files that Porten serves itself, redirects and what `php_fastcgi` runs, where no `forward_auth` is in front of them.
- **It begins by itself,** when 20 clients were refused for the queue within ten seconds, and ends when two minutes have passed without that; floods come in waves. Both are logged, and `porten_under_attack{site}` is 1 meanwhile. One client that asks for more than the queue gives it is refused as often as it likes and counts once: it takes twenty addresses to have a site hand out tasks (twenty /64s of IPv6), and what that gets them is that browsers wait a second or two, and that what asks for a page and runs no script gets the `503` for those minutes.
- **`under_attack on`** says the site is under attack until the config says otherwise, with or without `max_requests`: for an attack that the queue does not show, or crawlers that pose as browsers. It is for a site over HTTPS with a `reverse_proxy`, or one with limits for that time. **`under_attack off`** says it never is, for a site whose clients are browsers that cannot run a script.
- **Without `max_requests` it does not begin by itself.** The queue is how Porten knows what a site's upstreams can take. A site that has none and does not say `on` is never under attack: it has no metrics for it and takes no work.
- **Limits for that time.** What is given no task is passed on, and a flood made with tools is exactly that. A `rate_limit` with `under_attack` at its end holds it while the site is under attack, and counts nothing before:
  - **Whom it counts:** every request without a pass, with three kinds left out:
    - **A browser's request over HTTPS for a page of a `reverse_proxy`, or of a path with `forward_auth`.** It is given the task before an upstream or the auth service is asked, which costs the site nothing, or it is answered from the cache, which costs as little. So a visitor is never refused a page for what a flood used up, and with the pass that the page earns, nothing else of the visitor's is counted either.
    - **A request for a path with `basic_auth` or `client_cert`.** The site answers those itself or knows the client, who is given no task and so could never hold a pass. Guessing passwords is held by the limits of every day and by `ban`, as ever: a limit for that time counts nothing at such a path.
    - **What the proxy asks for itself** to renew what its cache holds.
  - **What is counted although it says it is a page:** one that no upstream is asked for and that comes with no task (a file, a redirect, what `php_fastcgi` runs, unless `forward_auth` is in front of it), and a request to be upgraded (a WebSocket). A page of a `reverse_proxy` that a plugin answers by itself is not counted.
  - **So the limit can be as wide as the flood is** (`per fingerprint`, `per asn`, `per subnet`) without refusing the visitors who share that fingerprint or network: they hold a pass.
  - **Whom it can refuse by mistake:** a browser without a pass that loads what a cached page names (the cache gives a page without a task; the browser's next page that is not cached gives it the task, and it can send the work in whatever the limit says), a browser that logged in (`basic_auth`, `client_cert`) for what it loads from paths that ask for neither; and programs: an API's clients, readers of feeds, `git`. Leave them room in the number, give the limit a path (`rate_limit /search* 5/s per fingerprint under_attack`), or name their addresses in `exempt`.
  - **Beside the limits of every day,** which count as ever. A request that both cover is refused by whichever is full, and one that is refused counts for none.
  - **Without HTTPS** a site gives no task and nobody has a pass: its limits for that time count every request. Such a site can say `under_attack on` for them.
  - **At a site that is never under attack** (`under_attack off`, or neither `max_requests` nor `under_attack on`) such a limit is a mistake in the config.
- **Two blocks for one name** (`shop.example.com` and `shop.example.com:8443`, say) are one site to the queue's count, and each gives tasks or not as its own line says. One of them that has no `max_requests` of its own gives none unless it says `on`.

```
shop.example.com {
    under_attack on
    exempt 10.0.0.0/8
    reverse_proxy app:8080 {
        max_requests 20
    }
}
```

And one that finds out by itself, with a limit for what no task holds:

```
shop.example.com {
    rate_limit 300/min
    rate_limit 20/s per fingerprint under_attack
    reverse_proxy app:8080 {
        max_requests 20
    }
}
```

What it is and is not:

- **A toll, not a lock.** The work tells a browser from a tool that does not run a page's script, which is most of what floods are made with. A program written to do the work does it in a fraction of the time a phone takes, so no more work is asked as an attack goes on: that would cost visitors half a minute and such a program a tenth of a second. What holds that program back is that a pass is for one address and gives it a regular's pace, one request a second ahead of the rest, and that the rest keep their share whoever is ahead.
- **Over HTTPS only.** The pass is a cookie that only this site is sent and only this site can set (`__Host-`), which a site without TLS cannot have. A site served without TLS gives no task.
- **A pass is for one address.** A browser whose requests leave from two, over IPv4 and IPv6 in turn or through a mobile network that changes it, does the task again when the address changes.
- **At the path `/.well-known/porten-clearance`** of a site that can be under attack, the proxy answers the page that sends its work there (a `POST` with the header `porten-pass`) and a page elsewhere that asks whether it may (`OPTIONS`); an upstream is not asked for those.
- **The table of regulars has an end** (65,536 addresses a route). An attacker with that many networks to send from, who does the work for each, fills it, and a visitor's pass then gives no standing until entries an hour old make room: the visitor waits with the rest, as without this.
- **A browser that follows a link from another site** and has a pass is passed on. One that has none does the task, and is then shown a link to click: a page that sent it there cannot have its request made again with the site's cookies.
- **Each replica finds out for itself,** from its own queue, and a pass from one is good at all of them: it is the work done, which any of them can check, with no key between them.
- The log line of a request that was given the task has `security` `challenged` and `rule` `under_attack`, unless a limit or `protect` noted something else about the request, which the line then says; the one that sent the work in has `passed`. `porten_attack_tasks_total{site}` and `porten_attack_passes_total{site}` count them: many tasks and few passes is a flood of tools that pose as browsers, and about as many of each is visitors.

### What the requests have in common

A flood is found by what its requests share, and the log is the wrong place to look for that while it grows by thousands of lines a second. `porten top` asks the running proxy:

```
$ porten top
The last 64 s: 61,902 requests, 967.2 a second; 0.1% errors, 71.3% refused by the proxy itself.

client               requests   share  errors  refused       bytes  change
192.0.2.17              1,033    1.7%    0.2%       0%    18.4 MiB
203.0.113.80                3      0%      0%     100%         0 B  new
...

subnet               requests   share  errors  refused       bytes  change
203.0.113.0/24         41,220   66.6%      0%    98.2%     1.1 MiB  new
198.51.100.0/24         9,014   14.6%      0%    97.9%   240.3 KiB  new
192.0.2.0/24            1,033    1.7%    0.2%       0%    18.4 MiB
(others)               10,635   17.2%

folder               requests   share  errors  refused       bytes  change
/search/               52,006     84%      0%    84.9%     2.9 MiB  x38.5
/                       6,120    9.9%    0.3%     1.1%    71.0 MiB
...
```

- **What is counted by:** `client` (an address, or a network of 64 bits of IPv6, as limits and bans count), `subnet` (/24, or /48 of IPv6, as `per subnet` counts), `fingerprint`, `asn` and `country` (as `per fingerprint`, `per asn` and `per country` count, see `rate_limit`), `host`, `folder` (the first part of the path: a flood that asks for a new path each time has that in common), `path` (without its query) and `agent` (the `User-Agent`). A value is written as a rule of the config takes it.
- **`porten top` shows five of each; `porten top subnet` twenty of one,** `--rows` another number. `--window` is how far back: `10s`, `1m` (the default) or `10m`. The time that is not over yet counts too, so a view is of up to ten seconds more, a minute more for `10m`, and says of how many.
- **`change`** compares the view with the rest of the last ten minutes: `new` for a value nearly all of whose requests in that time are in the view, `x38.5` for one that is asked for that many times as often as before the view. An attack that has gone on for ten minutes is no news any more, `--window 10m` has nothing to compare with, and neither has a proxy that has run for less than twice the view. Where a list is so full that a value was dropped from it and came back, it can read `new` though it is not, or a factor that is too large.
- **`refused`** is the share that the proxy answered itself with `401`, `403`, `429` or `503`: a limit, a ban, a rule, a full queue, the task of a site under attack. What an upstream, a PHP script or the service of `forward_auth` answers is theirs, whatever its status. **`errors`** is the share answered with a status from `500` otherwise, the proxy's or theirs. `bytes` is of the answers' bodies.
- **`(others)`** are the requests with values that are not shown, and **`(unknown)`** those that have none: no fingerprint, or an address that the database does not know.
- **`--json`** gives the same as JSON, with shares in percent.
- **Every request is counted,** written to the log or not, when it is over; a WebSocket when it begins. A request that the proxy makes itself to renew a page it keeps is not one. A connection that is closed before a request, as a banned client's is at the door, is in no list: `porten_banned_connections_closed_total` and `porten_connections_refused_total` count those.
- **The lists do not grow with what clients send.** Each keeps a few hundred values. When there are more, the values with the fewest requests go, and a count may then be too low, by no more than the line under the list says: with a thousand addresses asking once each and one asking a thousand times, the one is there. A path or a `User-Agent` is counted by its first 96 bytes, and ends in `…` where it was longer.
- **By `fingerprint` only where the config asks for fingerprints** (`{fingerprint}`, `per fingerprint`, or the log's field), and by `asn` and `country` only with a database for them, in which the clients are then looked up. A request through a proxy in front (`trusted_proxies`) has no fingerprint.
- **It is one proxy's view.** A replica shows its own; ask each, as with `kubectl exec`. It starts empty when the proxy does.
- **It is asked over the proxy's own socket, not the admin port:** it says who asks for what. See [the admin endpoint](#admin-endpoint) for who may.

## WebSockets and event streams at shutdown

A WebSocket has no request to wait for and a stream of server-sent events has no end, so a proxy that shuts down has to cut them. If every one is cut in the same instant, every client reconnects in the same instant, and that wave is what takes backends down after a restart of the proxy in front of them.

Porten closes them a few at a time instead: when shutdown begins, each WebSocket and each event stream is given a moment of its own in the grace period, at random, and is closed then. With `grace_period 60` and 6,000 open WebSockets, the backends see about 100 reconnects a second for a minute instead of 6,000 at once. Until its moment comes, each keeps working.

There is nothing to turn on. To spread the reconnects further, raise `grace_period`. `porten_long_lived_requests` in `/metrics` says how many of them are open, which is how many will reconnect.

**What the client of a WebSocket is told.** At its moment, a WebSocket's client is sent a close frame with code 1012, "Service Restart", and no reason, as AWS's API Gateway sends when it restarts. The client answers with its own close frame, and the connection is closed then, or after two seconds if no answer comes. The proxy waits for that before it leaves, but not past the end of its grace period. A browser then reports code 1012 instead of 1006, the code for a connection that was lost. Libraries that reconnect treat 1012 as they treat 1006: socket.io, reconnecting-websocket, partysocket, SignalR, Phoenix, graphql-ws (1012 is on its list of codes to retry after), mqtt.js, ActionCable, Home Assistant's and Centrifuge's (Grafana Live). Python's `websockets` raises the same `ConnectionClosedError` for it as for a connection that was cut. The exceptions are old validators that refuse codes they do not know: .NET 7 and before, and Node's `ws` 1.x, report a protocol error instead, which they also do not take for a clean close. 1001, "Going Away", was not chosen: Python's `websockets` takes it for a normal close and quietly ends a loop over the messages.

- **Only between two frames.** The proxy passes a WebSocket's bytes on without reading the messages. To know where one frame ends and the next begins, it follows the headers of the frames as they pass, from the switch on: a few bytes looked at for each frame, the rest counted. If the moment comes while a frame is only partly sent, nothing can be added, and the connection is closed without a close frame. The same happens when either end has already sent a close frame, or the connection uses an extension with framing the proxy does not know. Frames compressed by `permessage-deflate` are followed: a close frame is never compressed.
- **The upstream** sees its connection closed, as before, without a close frame.
- **With `websocket_handover`** the same goes for the WebSockets that the proxy carries itself. Where their frames stand goes with them to the proxy that takes over, so a WebSocket that has been handed over is told too. One that was handed over by a version from before this is closed without a close frame.
- **Event streams** have no close frame: they end, and an `EventSource` reconnects by itself, with `Last-Event-ID` if the server sent event IDs.

### Whatever stops the proxy has to wait as long

The grace period is the proxy's. What stops the proxy has a patience of its own, and when that is over it kills the proxy with everything it still has open, in one instant: the very thing the grace period is there to prevent. Each of these has to be longer than `grace_period`:

| What stops it | Its patience | Where to set it |
|---|---|---|
| systemd | 90 seconds | `TimeoutStopSec=` in the unit |
| Docker | 10 seconds | `docker run --stop-timeout`, `docker stop -t`, `stop_grace_period` in Compose |
| Kubernetes | 30 seconds, and the `preStop` sleep comes out of it | `terminationGracePeriodSeconds` of the pod |

What happens otherwise, as measured:

- **systemd**, `grace_period 3600` and the unit's 90 seconds, 500 WebSockets, `systemctl restart`: ten were closed one by one, 490 in the same half second when systemd killed the proxy, and the port answered nobody for those 90 seconds.
- **Docker**, the same with `docker restart` and its 10 seconds: 498 of 500 were cut within 20 milliseconds.
- **Kubernetes**, 3,000 WebSockets through four pods with `grace_period 120`, `kubectl rollout restart`: with `terminationGracePeriodSeconds: 150` they were closed over two minutes, the backend saw 38 of them reconnect in its busiest second, and no client failed to get back in. With the default of 30, 2,416 were cut within two seconds and the backend saw 1,183 reconnect in one second.

With a long grace period, do not restart the proxy by stopping it: [replace it while it runs](#replacing-a-running-proxy).

Where the proxy can find out how long it will be given, it does so as it starts, and if that is less than its `grace_period` it says so in the log and, at a stop, closes its WebSockets and event streams within the time there is, less a tenth, instead of having most of them cut at the end of it. It never asks for more time: how long a stop may take is yours to say.

- **Under systemd** it asks systemd, over D-Bus, for the `TimeoutStopSec` of its own unit. Any process may ask that, and no program is started for it. In the run above, with `grace_period 3600` and the unit's 90 seconds, the 500 WebSockets are then closed a few at a time over 81 seconds, 13 in the busiest second, and none is cut at the kill. On one machine that does not spread their return: the port is closed until the proxy is started again, and the clients all come back in that second. Only a replacement spares them that.
- **In Kubernetes**, where the other pods take the clients in as they come, it reads its own pod: `terminationGracePeriodSeconds`, less the `preStop` sleep. That takes leave to `get` pods in its namespace, which the manifests for Ingress and the Gateway API give it already; for the plain manifest it is a Role of one rule. Without it the proxy knows nothing and does nothing differently. A pod deleted with a grace period of its own (`kubectl delete --grace-period`) is not seen. It knows its pod by `POD_NAME` if that is set, and else by the host name, which is the pod's name except on the host's network: a pod there has the node's, and is to be told its own (`fieldRef: metadata.name`).
- **In Docker** a container is told nothing about its stop timeout, so there the table above is all there is.
- **After a replacement** the old proxy is stopped by nobody but itself, and spreads what it closes over its whole grace period, whatever these say.

An event stream is a response of type `text/event-stream`. Over HTTP/2 each stream is ended by itself and the other requests on its connection are left alone. A reload closes nothing.

### Behind a cloud load balancer

A load balancer in front of the proxy has its own way of ending connections to a target that goes away, and it can cut all of them at once.

- **AWS Network Load Balancer.** By default it closes every connection to a target as soon as the target fails its health check (`target_health_state.unhealthy.connection_termination.enabled`, true by default). If the health check asks `/readyz`, which turns 503 when shutdown begins, the WebSockets are then cut together at the start of the grace period. Turn that off and let the target drain for the whole grace period instead. Also set the deregistration delay to at least `grace_period`: it is how long the load balancer leaves the established connections to a target that has been taken out. With the AWS Load Balancer Controller, on the Service:

  ```yaml
  metadata:
    annotations:
      service.beta.kubernetes.io/aws-load-balancer-target-group-attributes: >-
        target_health_state.unhealthy.connection_termination.enabled=false,
        target_health_state.unhealthy.draining_interval_seconds=120,
        deregistration_delay.timeout_seconds=120
  ```

  with 120 standing for at least your `grace_period`. `draining_interval_seconds` can only be set where unhealthy termination is off. `deregistration_delay.connection_termination.enabled` is false by default, and should stay so.
- **AWS Application Load Balancer.** It has the deregistration delay alone (`alb.ingress.kubernetes.io/target-group-attributes: deregistration_delay.timeout_seconds=120`), 300 seconds by default. Keep it at least as long as `grace_period`.
- **Elsewhere**, look for the same two things: whether a target that fails its health check loses its connections at once, and how long a target that is taken out keeps them.

The time Kubernetes gives the pod has to cover all of this as well: see the table above.

## Sharing bans and counts between replicas

Each replica counts and bans on its own unless told otherwise. `replicas` in the global options has them do it together. A ban on one replica is a ban on all, and what counts towards a rate limit or a ban is counted by all of them as one: `rate_limit 100/min` is a hundred a minute, however many replicas answer.

```
{
    storage kubernetes
    replicas 9181 porten-replicas
}
```

- The first word is the port this replica listens on for the others. On a machine with several addresses, give the one to listen on with it (`replicas 10.0.0.5:9181 ...`); without one it listens on `bind`, which is every address unless set.
- The rest say where the replicas are: names that resolve to all of them, such as a headless Service in Kubernetes, or their addresses one by one (`replicas 9181 10.0.0.1 10.0.0.2`), with `:port` where a replica listens on another port. It does not matter that the list includes the replica itself. An address only says where to call: it makes nobody a replica.

```yaml
apiVersion: v1
kind: Service
metadata: {name: porten-replicas}
spec:
  clusterIP: None
  # A replica that is starting finds the others, and they it, before it serves.
  publishNotReadyAddresses: true
  selector: {app: porten}
  ports: [{port: 9181}]
```

### What makes a replica

Replicas talk over TLS 1.3 with a certificate on both sides. That cannot be turned off, and there is no key to put in the config. Each replica makes itself a private key when it starts; the key stays in its memory and is never written anywhere. Its certificate counts with the others in one of two ways:

- **By what is in the storage**, unless you say otherwise. Each replica publishes its certificate there, which is public, and takes for a replica whoever has one published there. So the replicas must share `storage`: `storage kubernetes`, or a directory on a volume they all mount. Being a replica takes being able to write to the storage; reading it gives nothing that could be used. A certificate is good for a day, and each replica makes itself a new one every eight hours.
- **By certificates you give**, for replicas that share no storage, or to use an authority of your own:

  ```
  {
      replicas 9181 10.0.0.1 10.0.0.2 {
          cert /etc/porten/replica.pem
          key  /etc/porten/replica-key.pem
          ca   /etc/porten/replicas-ca.pem
          name edge-replica
      }
  }
  ```

  A replica is then whoever shows a certificate that an authority in `ca` signed and that is for `name`, which is `porten-replica` if you give none. The name is what keeps out a certificate that the same authority signed for something else, or for the replicas of another setup. The replicas may share one certificate or have one each; it has to be good for both ends of a connection (server and client authentication). New files are picked up within seconds, without a restart.

### What it opens, and what a replica can do

The proxy also logs this when it starts.

- **It opens a port**, for the replicas only. Whoever connects has to prove to be a replica before anything they send is read: until then they deal with the TLS library and nothing else. Someone who cannot is cut off after 3 seconds, at most 16 can be at it at any time, and the log names whoever keeps trying. Still, keep the port off the internet: on a machine with a public address, listen on a private one or close the port in the firewall.
- **A replica is believed about bans and counts.** One that is taken over can therefore ban a client on all of them, lift a ban, or have a client refused as if it had used up its limits. It is believed only as far as the others could have gone themselves: a ban from another replica lasts no longer than the rule here bans for at the most, a client under `exempt` is never banned or limited, and a rule that this replica does not have is ignored. What a replica says it counted is only ever added to what the others counted themselves: it can make them refuse a client sooner, and never later than each of them would by itself. And a replica speaks for itself alone: what it says it counted is kept under the key it proved to hold when it connected, so it cannot pass for another replica and have the others stop listening to that one.
- **A replica that is taken over can keep the others from hearing each other.** Each replica takes a limited number of connections from replicas, and one of them can use them all up. The others then go on counting and banning, each by itself. It shows: the log says that a replica "is not listened to", and `porten_replicas_reached` in `/metrics` drops. Porten does not defend against this. A replica holds the sites' private keys, so one that is taken over can do worse, and the answer is to turn it out.
- **Turning a replica out.** Stop it, or take away its access to the storage, and remove what it published: the entry under its host name in `replicas/` of the storage directory, or in the Secret `porten-replicas-...` with `storage kubernetes`. The others drop their connections to it within some ten seconds, whatever it goes on sending them, and it cannot make new ones. A certificate in there that is good for longer than the day a replica makes its own for is not believed either, and the log names it: that is what a replica that was taken over would leave behind to come back with. With given certificates, a replica is out once its certificate has run out, or once `ca` no longer holds the authority that signed it.

### What is shared, and what is not

- **Bans.** A ban that starts on one replica is sent to the others at once, as is a ban lifted with `porten unban`. Where the rule makes bans longer for a client that comes back (`doubling`), the others are told how many came before it as well, so that the next one is longer whichever replica it begins on.
- **Counts.** What a replica counts for a client, towards a rate limit or towards a ban, it tells the others within 20 milliseconds, together with whatever else it counted in that time, and at once when the client is close to the limit. Each replica adds what the others last said to what it counted itself, and holds a request against the sum. A ban begins on the replica that sees the failure that is one too many, and its line in the log says if some of the failures were seen by other replicas.
- **No request waits for another replica**, so the sum is a moment behind, some two milliseconds close to a limit. A client that sends everything at once to all replicas can get the limit from each of them that one time; it is counted all the same, and held against the client for as long as any other request. If a replica cannot be reached, the others carry on with what they know, and it is told everything when it is back. The log says when a replica shuts down, when one is lost without having said so, which is a warning, and when it is reached again; `porten_replicas_reached` counts those that are.
- **A replica that starts is told** the bans in force, the ones that have ended and that a client's next ban would be longer for, and what the others have counted, by every replica it reaches, and again whenever a connection between two of them is made anew. Until all of them have told it, it answers `/readyz` with `503`, so that Kubernetes or a load balancer sends it no requests that it would count as if it were alone. That takes two or three seconds; a replica that cannot be asked, because it is down or starting itself, is waited for 5 seconds and no longer, and the log says so. What it had counted itself before it restarted it does not get back: the others go on knowing that until it is too old to matter, and a replica that starts later never hears of it.
- A ban that is lifted while a replica is out of reach comes back with that replica, which still has it. Lift it again once all are reached.
- Replicas must run the same config: a ban or a count is taken up by the rule with the same site and wording. While a rule with new wording is being rolled out, the replicas that have it and those that do not yet each count among themselves. Up to 32 other replicas are talked to.
- Their clocks must agree to within an hour, or they take each other's certificates for not yet good, or no longer. Counting together asks for no more than that. A browser at a banned address that showed one replica it was not the one banned is let in by another whose clock is no more than two seconds behind; one further behind asks it to show it again.
- A rule remembers some 130,000 clients at a time, as said above. While more than that are active, a replica keeps what it counted itself before what it only heard of. A client that it has not seen yet may then get from it all that a limit allows, whatever the client used up elsewhere; each replica still holds every client to what it sees itself.
- Counting together takes memory for each client that another replica counted lately: what that replica last said about it, next to the client's place in this replica's own table. On a test cluster, 100,000 clients that only another replica saw came to 14 MB. However many addresses there are, what is kept of one replica's word stays below some 6 MB for each rule.

## How it runs

Porten starts one worker per CPU available to it (a container's CPU limit counts). Each worker is a single thread with its own listening socket on every port, and the kernel spreads incoming connections across them. A request stays on one worker from start to finish, which is what keeps the CPU cost per request low.

Two things follow from that:

- A connection belongs to the worker that accepted it, so a client that sends everything over one connection is served by one CPU.
- Each worker keeps its own idle connections to the upstreams.

To the system every connection is an open file, and a proxied request holds two: the client's and the upstream's. A process is usually started with a limit of 1,024 open files, which some 500 WebSockets use up, so at startup Porten raises its own limit to the most it is allowed and logs the change. That ceiling belongs to whatever starts the proxy: `LimitNOFILE` in a systemd unit, `--ulimit nofile` for a container. In Kubernetes a container has the limit of the service that runs the container runtime, since containerd 2 sets none for its containers. Under systemd that is 1,048,576 for k3s's unit, and 524,288 for a unit that sets none, but where no systemd starts it, as with k3s on OpenRC, every container is left with the 4,096 the kernel starts with, and room for some 1,700 connections. Raise it there: `LimitNOFILE=1048576` in a drop-in for the systemd unit, or `rc_ulimit="-n 1048576"` in `/etc/conf.d/k3s` on OpenRC, then restart the service. Below 65,536 files the proxy says so with a warning when it starts, on every system but macOS, where no more than 10,240 can be had.

A process that has used up its files can accept nothing, not even the health check that says it is alive. So Porten works out from the limit how many connections it has room for, keeping some files back for everything else it opens, and says so in the log when it starts. When the room is used up it first closes connections that have had no request on them for a couple of seconds, the longest idle first, and after that closes new connections as they arrive. The admin port goes on answering throughout.

What is left when the room runs short goes to what was begun, not to what comes new:

- **The last sixteenth of the room is for requests on connections that are open.** A connection that got its place is of use only if what is asked on it can be passed on, and over HTTP/2 and HTTP/3 each request takes a file for its upstream when it comes. New connections stop at fifteen sixteenths, so clients that open connections and ask nothing, however many, do not take those files. They are kept from connections, not from a client that asks: requests that an upstream is slow to answer hold their files for as long, and so does one that waits for a place under `max_requests`. `max_requests` and `rate_limit` bound how many of them one client can have; nothing gives each client a share of them.
- **A request that still finds none waits its turn**, up to a quarter of a second, for one that another request gives back: the one that has waited longest is given it, and one that comes while others wait goes behind them. No more wait than a sixteenth of the room has files, between 16 and 1,024; one more is refused at once. Then it is refused before anything was done with it, in the words that say so (`REFUSED_STREAM` over HTTP/2, `H3_REQUEST_REJECTED` over HTTP/3): browsers and most libraries ask again by themselves, at once and with nothing shown, where a stream that was just dropped is an error page. The connection it came on stays as it was. `porten_requests_refused_total` counts them.
- **Connections that only came in go first.** Of the idle connections, those on which nothing was answered yet are closed before any that was kept open after an answer: one that was served is somebody's who may come back to it. A connection of HTTP/2 is idle while nothing is in flight on it, and is closed the same way: it is told first which request was the last it was answered (a GOAWAY with no error), so that what it sent in that moment is asked again on a new connection, which browsers do without showing anything. One with a request in flight is never closed for another, nor is one whose last answer is still on its way to a slow client, for ten seconds from when room was first sought at its cost: a client that has not taken all of an answer in that time is not waited for.

None of this goes by who the client is: a place kept for addresses that were seen before can be earned by an attacker before the attack, and one address is many people behind a shared one.

`porten_connection_room_used_ratio` in `/metrics` says how much of the room is taken: new connections are turned away from fifteen sixteenths (0.94), and requests at 1. If it gets near that, raise the open files limit.

A connection is a file from the moment it is accepted, which over TLS is before its handshake, and a client can stop there: connect, and say nothing or a byte now and then. So a handshake is counted against the room from the accept, and has `handshake_timeout` (10 seconds) for all of it: the PROXY header if one is expected, the client's opening message and the handshake itself. Half of the room at most is for handshakes under way, which is as many as there is room for once each is a proxied connection, and 10,000 of them whatever the room. When that many are, or there is no room, the handshake that has been under way longest is given up for the new connection, if it has been for a second or more: a client that means it is done in a few round trips. Before that second is over the new connection is closed instead. Once half of those places are taken, a client, an address or an IPv6 network of 64 bits, has an eighth of them: a new handshake of one that has its share has the client's own oldest given up for it, never another client's. What carries the connections of many, a sender of PROXY headers (`proxy_protocol`) or a proxy in front (`trusted_proxies`), has no share. A connection that has not yet said what a client of TLS says first has less than that second: the message comes with the connection or a round trip after it, so one that has been there for a fifth of a second and has said nothing is the likeliest to hold a place and no more, and it is given up before any handshake that is under way, once it is among the 256 connections that have been there longest. And clients of one program say that message alike, whatever addresses they come from (the fingerprint that `rate_limit ... per fingerprint` counts by is made of it). The last eighth of the places is not for a kind of client that has an eighth of them already: a new handshake of such a kind that would take one of them is closed as soon as it has said what it is, before anything is computed for it, unless a connection that says nothing or a handshake that has had its second can be given up for it. Until that last eighth a kind has as many places as there are, so a crowd of one browser after a restart loses no more than that eighth. For both rules, the message is read ahead of the handshake once an eighth of the places are taken, and not before. This keeps places for everybody else while a tool sends one message from many addresses, and it has limits: a tool that makes every message look different, or sends one too long to be read ahead of the handshake (16 KiB) or a warning of TLS before it, is of no kind, and is held by the rule for those that say nothing and by its second alone; one that says what a browser says takes that browser's places, and the browser's users are then closed while every other kind of client is served, where without the rule nobody was; and behind a proxy in front (`trusted_proxies`) every handshake is that proxy's, so nothing is counted by kind there. Where a site asks for client certificates the time is 60 seconds unless `handshake_timeout` says otherwise: a browser may keep the handshake open while its user picks a certificate. While more than half of the room is taken a handshake has less time, evenly less the fuller the room, down to four seconds for a full one and a little under five where new connections are first turned away; and so has the head of a request: what a client that says nothing holds, it holds until its time is over. Not where a site asks for client certificates: whoever picks one, or types the PIN of a card, has the time whatever the room. `porten_tls_handshakes` says how many are under way, and `porten_tls_handshakes_timed_out_total` how many ran out of time.

Over HTTP/3 a handshake has `handshake_timeout` as well, whatever the room, and a client's first packet can come from any address, since nothing has been sent back yet. So once 128 handshakes are under way, a new client is answered with a Retry: it shows that the address is its own by sending back what it was given, and takes a place only then. A connection whose address is shown may be one of an eighth of the places at most per client, an address or an IPv6 network of 64 bits, and 64 whatever the room. The proxies that hand over to each other take each other's Retry tokens.

A handshake that waits for a [certificate on demand](#on-demand) is not given up for another, and the wait is not counted against its time: it has 60 seconds from the accept, as before. Only so many wait at once, a sixteenth of the room, 4 at least and 256 at the most, and a handshake gives its place among them back when its certificate is there, to be a handshake as the others are again; one more gets no certificate and fails, and the client's next try finds what the others waited for. A client that leaves while it waits gives its connection back at once, and the certificate is obtained without it.

Access log lines are written in batches, up to 50 ms after the request. Everything else is written as soon as the thread that writes the log gets to it.

**Nobody who serves a request waits for the log.** Lines are handed to one thread that writes them, to standard output or to `log_file` and `access_log`, and that thread is the only one to wait when the log is not taken: a journal that pauses, a pipe that nobody reads for a while, a disk that is slow or full. Up to 4 MiB of request lines wait for it, which at ten thousand requests a second is two or three seconds' worth. Past that, request lines are dropped, also those of requests that were refused or failed, which the metrics count in any case. When the log is taken again it says so once, in a line such as `the log was not taken for 12 s: 61000 request lines were dropped`, and `porten_log_lines_dropped_total` counts them as they go. Warnings and errors have room of their own, are written first, and are dropped only when a megabyte of them waits. A proxy that stops gives the log two seconds to take what is still waiting, and ends without it after that.

Measured with the log going into a pipe whose reader stopped for twelve seconds, under 128 users of HTTP and 400 open WebSockets: before this, every user had a request unanswered and new connections no answer to their TLS handshake until the reader went on; with it, every request was answered and every connection taken, 508,800 requests in the ninety seconds of the run, and the log said afterwards `the log was not taken for 12 s: 35084 request lines were dropped`. Flat out the proxy is as fast as before.

In the text format a line is `time level message` followed by `name=value` fields. A value that is more than one word is written in quotes, as in JSON, so that nothing a client sent, such as a host or the name of a form field, can pass for a field or a line of the log's own.

Every request gets one log line. When it failed, the line carries the reason in an `error` field, and its level says whose problem it is: `info` for the client's (a body over `max_body`, a connection that broke), `warn` for an upstream's (refused, timed out), and `error` for the proxy's own. An attempt that is retried on another upstream gets a `warn` line of its own.

A client that leaves before its answer is over has not failed: it hung up, or let go of the request, as a browser does when its user goes to another page (an HTTP/2 stream reset with `NO_ERROR` or `CANCEL`, an HTTP/3 request stopped with `H3_REQUEST_CANCELLED` or `H3_NO_ERROR`, or a connection closed without an error). Whether the proxy was waiting for the upstream or in the middle of writing, its line says `ended=client` in place of an error, as HAProxy and Envoy mark such a request with a code of their own, and keeps the status it was answered with. So does, over HTTP/2, that of a page the cache goes on fetching after its client left (over HTTP/1.1 the proxy does not find out that its client left while it fetches the page). A stream of server-sent events ends no other way, so nothing at all is said of one whose client left: a site that keeps one open on every page, as Forgejo does, would otherwise log an error each time its user clicks a link. A client that lets go for another reason, a protocol error say, still has its line say so in `error`.

### The lines of requests

A request's line has `client`, `method`, `host`, `path`, `status`, `ms` and `upstream`, and the fields that say more where there is more to say: `grpc_status`, `queued_ms`, `cache`, `arm`, `error`, `security`, `rule`, `cleared`, `param`, `where`, `client_cert`, `trace_id`, `request_id`, `refused`, and `handed_over` for a WebSocket. A block after `log text` or `log json` picks others:

```
{
    log json {
        fields client method host uri status bytes ms upstream request_id
        request_header User-Agent Referer
        response_header Content-Type
    }
}
```

- **`fields`** names the fields the line has, and no others. Besides those above there are `bytes`, the bytes of the body sent to the client, `user`, who logged in with `basic_auth`, and every [placeholder](#placeholders) that is about the request: `uri`, `query`, `scheme`, `remote_host`, `remote_port`, `client_ip`, `server_port`, `tls_version`, `tls_cipher`, `tls_server_name`, `tls_client_subject`, `fingerprint`, `asn` and `country`. A field that has nothing to say for a request is left out of its line, except `request_id`, which is made for every request once it is named. The fields come in the order the proxy has them, whatever the order they are named in. Without `fields` the line has the fields above, and the headers named.
- **`request_header`** and **`response_header`** add headers, by the names nginx has for them: `http_user_agent`, `sent_http_content_type`. A header that comes more than once has its values joined with `, `, and a value is cut at 1 KiB. `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` are written as `REDACTED`, always: a log is read by more people than the passwords and sessions in it are for.
- **`log common`** and **`log combined`** write the lines of requests in Apache's Common and Combined Log Formats, as GoAccess, fail2ban, AWStats and the like read them, and everything else as text:

  ```
  192.0.2.7 - alice [07/Dec/2026:15:04:05 +0000] "GET /docs?page=2 HTTP/2.0" 200 5120 "https://example.com/" "Mozilla/5.0 ..."
  ```

  The request is as the client asked for it, before any rewrite; the user is who logged in with `basic_auth`, the time is in UTC, and a body of no bytes is `-`. A quote, a backslash and every byte that is not printable ASCII is written `\"`, `\\` and `\xHH`, as Apache writes them, so that nothing a client sends ends a field or the line. A request that failed has a text line besides, with the other lines, that says why: Apache's says nothing of it.
- **`access_log <path>`** among the global options writes the lines of requests to a file of their own, which is what the tools above read. Everything else goes to `log_file`, or to standard output.
- **`log off [path]`** in a site leaves out the lines of its requests, or of those on the path or [named matcher](#matching-on-more-than-the-path): health checks, metrics that are scraped. A request there has its line all the same where something was wrong with it: it failed, was answered with a status of 400 or above, or a line of `protect` or a limit noted it. And only a path that is one with no lines however it is read, see [how a path is read](#how-a-path-is-read): a client cannot hide what it asks for behind a path that some servers read as another.
- A WebSocket's line is written when it ends, as before, with what was known of it when it was answered.

A client that makes no progress for 60 seconds, whether sending a request or reading a response, has its connection closed. This limit is not configurable.

A method has to be a word in capital letters, as every client sends it; anything else is answered `400`. So is a request whose first line holds a space too many or a control character: in the path or the query as it is, not as its escape (`/a b` for `/a%20b`), or as a second space between the line's parts: the proxy does not correct the line and pass it on, and nginx, HAProxy and Caddy refuse it too. A body over HTTP/1.1 comes with its length or in chunks (`Transfer-Encoding: chunked`): another transfer coding before `chunked`, or `chunked` named more than once, is answered `501`, as nginx and Caddy answer it, and codings that do not end in `chunked` are answered `400`. `TRACE` is answered `405`: a server that honours it sends back the request it received, with whatever the proxy added for that server alone.

The head of a request, which is its first line and its headers, may be 64 KiB and has ten seconds to arrive, from its first byte to the empty line that ends it; fewer while the room for connections is more than half taken, down to four for a full one. A larger one is answered `431` and a slower one `408`, and the connection is closed. The log says who it was, as news and not as an error: nothing a client sends before it has made a request is an error in the log. A head is kept in memory and gone through again whenever more of it arrives, so one that is large and slow at once would cost the most a client can make a request cost; 64 KiB is also what a request may carry over HTTP/2, and more than most servers behind the proxy take (8 or 16 KiB is usual, nginx takes 32). Neither limit is configurable. A body is held to the route's `max_body`, and one that goes to an upstream or to a script to a pace: it has 20 seconds to begin, and from then on has to come at 500 bytes a second at least, on average from the time the proxy began to read it, or the request is answered `408` and the connection closed. The time a request waits for a place under `max_requests` is not counted: the proxy reads nothing of a large body until then. A client that sends a byte now and then would otherwise hold a connection, a place under `max_requests` and a worker of the application for as long as it liked: a megabyte at a byte every fifty seconds is a year and a half. These are Apache's defaults. The body of a gRPC call, on a route with an upstream that takes calls, see [gRPC](#grpc), and what a client sends after an upgrade, a WebSocket's messages, are streams that may be quiet for long, and have the route's `timeout` instead. An upgrade begins when the upstream has agreed to it: until then, a request that asks for one is a request, and a body that it says it has is held to the pace.

An answer can come before its request has ended: a body over `max_body` is refused with `413`, `protect` refuses what it has seen, an upstream answers `401` to an upload that is under way. Over HTTP/1.1 the connection is closed after such an answer, and a kernel answers what is sent into a closed connection with a reset, at which a client that sends all it has before it reads may lose the answer. So the proxy says that it is done, over TLS as TLS says the end of an answer that is whole, and takes what the client still sends and throws it away until the client has closed: for 5 seconds without a byte and 30 seconds in all, and for 2 seconds after a `408` and once the proxy is stopping or handing over. These are nginx's times, and Apache's for the 2 seconds; they are not configurable. What is thrown away is taken from the socket, without deciphering it. A connection that is waited on so holds one file of the room for connections, and no more than an eighth of the room is waited on at once: beyond that a connection is closed at once, as all were before, and when there is no room for a new connection the ones waited on are closed first, before idle ones. A connection that nobody sends into is closed at once, as always. Over HTTP/2 and HTTP/3 only the request is ended, with the word that tells the client to send no more of it, and the connection goes on; with an upstream spoken to over HTTP/1.1, an upload over HTTP/2 that the upstream answers early is still taken to its end. This is for requests and their answers: a raw TCP connection, and a WebSocket that is kept across a restart, end in their own way.

Over HTTP/2 a connection may have 100 requests under way, and a request that its client takes back (a reset of its stream) is one fewer to the protocol at once, while the work for it may go on. So what the proxy counts is the requests it is working on: at 100 it takes no new one from the connection until one is done. A request taken back before the proxy got to it is not served at all. And a connection whose requests are taken back within a second of being made, with no answer begun, is closed (`ENHANCE_YOUR_CALM`) once that is half of all it asked and at least 250: a browser whose user leaves a page takes back what the page was loading and stays far below that, while a client that asks only to take back, to have the upstream work for nothing, is gone after 250 requests. The rule and its numbers are Envoy's. The count is kept for as long as the connection lasts, and with the connection go the requests that were under way on it; the client opens another. A gRPC client whose deadlines are shorter than its upstream's answers is counted too, every call of it, and has a new connection about every 250 calls. Since it is the work that is counted and not the streams, a request whose work goes on after its answer (a `HEAD` that fills the cache) holds its place until the work is done.

Requests that a client sends one behind the other on a connection, without waiting for the answers, are each answered, in their order, and each is held to the same rules and limits as a request that comes alone. A head that came in part with the request before it and then stops has the connection's `idle_timeout` to go on, not the ten seconds.

A client may ask before it sends a body, with `Expect: 100-continue`, and wait to be told: curl does over HTTP/1.1 when it has a megabyte or more to send, and sends nothing for a second otherwise. The proxy tells it to go on, once the request has passed everything the proxy checks and its upstream is there to take it. A request that is refused gets the refusal instead, and the connection is closed, since the body that was never asked for is not waited for. The upstream is not asked and never sees the header, whatever it says, as with nginx and Envoy.

Over HTTP/2 and HTTP/3 a client may have 1 MiB of request bodies under way on a connection that the proxy has not passed on yet; what is beyond that waits at the client until there is room. A client sends no faster than this much for every round trip, so it is what lets an upload from far away go fast, and it is also what a connection can make the proxy keep of bodies while a request waits for its upstream. It is not configurable.

A route's `timeout` defaults to 60 seconds, the same as the other limits on waiting, and that is deliberate. While requests are flowing, each worker holds a small timer for every 10 ms up to the end of its longest timeout, and timeouts of the same length share them. Every other length in use (a route with `timeout 3600`) adds its own, about 25 KiB per second of timeout for each busy worker: 7 MiB per worker for 300 seconds. That memory is taken while there is traffic and reused afterwards. `idle_timeout` is not among these and may be as long as you like: the connections with no request on them are looked through once a second.

An open connection costs memory for as long as it is open, whether anything moves on it or not. For a WebSocket, count on 13 to 15 KiB over TLS and less without it, or about 4 KiB with `websocket_handover`, see there. The kernel adds about 4 KiB for each socket, and a proxied connection has two. Memory that connections used is kept by the process after they close and used again for the next ones. Each worker also keeps blocks of memory that its requests free, of the sizes requests take, and gives them to the next requests: as many as the requests it serves at once rise and fall by, and 1 MiB for a worker at the most. What it has not needed for a second goes back, so a worker with nothing to do keeps none, and all of it goes back before memory is handed back to the system. When a wave of connections has gone, with fewer than half of them left for five seconds, the proxy hands the memory they used back to the system and says so in its log. That is done on Linux with the GNU C library, which is what the container image has; elsewhere the proxy stays at the size the wave made it. There the proxy also turns transparent huge pages off for itself when it starts, whatever the system's setting: with them the memory handed back is filled again 2 MiB at a time, and the proxy ends up larger than if it had kept it.

## Tracing

With `tracing`, every request to a site is a span, sent to an OpenTelemetry collector over OTLP/HTTP, and the upstream is told which trace it is part of in `traceparent` ([W3C Trace Context](https://www.w3.org/TR/trace-context/)), so that its own spans join the trace:

```
{
    tracing http://otel-collector:4318 {
        sample 10%
    }
}

shop.example.com {
    tracing {
        sample 100%
    }
    reverse_proxy app:8080
}

static.example.com {
    tracing off
    file_server /srv/www
}
```

- **What is sent.** A request is a SERVER span named `GET /api/*` after the route that served it, with the method, path, scheme, host, client address, protocol and status. Each try at an upstream is a CLIENT span under it, with the upstream's address and its answer, or why it failed: a request that was sent to another upstream after the first failed has two. A try says whether its connection was made before, for another request (`porten.connection.reused`), and the version and cipher of its TLS (`tls.protocol.version`, `tls.cipher`); a WebSocket's does not, where it is [handed over](#websockets-that-go-to-the-new-proxy) and the proxy connects for it itself. Where its connection was made for it, a span under it shows when that was done, `connect`, and another its TLS handshake, `TLS handshake`, and the try has how long each took, in seconds, to add up and compare (`porten.connect.duration`, `porten.tls.handshake.duration`); a connection made before has no such times of its own. Names and attributes are OpenTelemetry's for HTTP; a gRPC call also has its `rpc.grpc.status_code`. Queries, headers and bodies are never sent, a path is kept to its first kilobyte, and a span is an error where the answer is a `5xx` (or, for an upstream, a `4xx` too), or broke off on its way. A WebSocket's spans end with its handshake.
- **Where to.** The URL of the collector, `http://` or `https://`; `/v1/traces` is added where it names no path. `header` adds a header to each export, such as a key the collector asks for; `service_name` is what the spans are said to come from (`porten`). A collector named by `https://` is checked against the machine's root certificates: where there are none, as in a container without them, the log says so, and its spans are lost until a try once a minute finds them; one named by `http://` needs none.
- **How many.** `sample` is the share of requests that start a trace here: `0.1` or `10%`, all of them by default. A site's `tracing { sample <share> }` has its own, and `tracing off` leaves it out, passing on whatever its clients say. A request that is not kept still tells its upstream of a trace, which says it is not kept.
- **Whom to believe.** A request from a proxy in front, one of `trust` (by default the `trusted_proxies`), whose `traceparent` names a trace, is part of that trace, and kept or not as it says. From anyone else, the trace is not taken up: a browser, or anyone, could name any trace, and say that it is to be kept. Its request starts a trace of its own, whose span links to the one named, and neither its `tracestate` nor B3's headers (`b3`, `X-B3-TraceId` and the rest) are passed on. Its `baggage` is, as what it says of itself.
- **When the collector is away.** Spans are sent in batches of 512, or every two seconds where fewer come, and an export that the collector refuses for a while (`429`, `502`, `503`, `504`) is tried again, as long as it says. A collector that cannot keep up costs spans, never the proxy's memory: at most 8,192 wait to be sent, besides the batch each thread is writing, and the log says how many were lost, once a minute at most.
- **In the log.** The line of a traced request in the access log has its `trace_id`.
- A change to `tracing` takes effect at a reload.

## Metrics

With `admin` set, `/metrics` on that address reports in the Prometheus text format:

| Metric | Meaning |
| --- | --- |
| `porten_requests_total{site, code}` | Requests handled, by site and response class (`2xx`, `4xx`, ...; `none` when the client left before a response) |
| `porten_request_duration_seconds{site}` | Histogram of the time from reading a request to finishing its response |
| `porten_requests_in_flight` | Requests being handled right now |
| `porten_long_lived_requests` | WebSockets and streams of server-sent events that are open right now |
| `porten_handover_websockets` | With `websocket_handover`: WebSockets that this proxy can hand to one that takes over |
| `porten_handover_total{direction}` | WebSockets handed to a proxy that took over (`given`), and taken from the proxy before (`taken`) |
| `porten_handover_stayed_total{reason}` | WebSockets served as without the setting: the client sent before it was answered (`sent_early`), the kernel does not do its cipher (`cipher`), or that of its upstream over TLS (`upstream_tls`), the request is not a plain WebSocket upgrade (`request`), the client or the upstream had sent all and closed its side by the time the client's TLS was to move into the kernel, which takes TLS only on a connection open both ways (`closing`) |
| `porten_http3_packets_passed_total{to}` | Packets of HTTP/3 connections that came to this proxy for another: for a proxy that it took over from, which finishes them (`proxy_before`), for another worker of its own, whose client's address changed (`worker`), and those that could not be passed on (`lost`). Where HTTP/3 is on |
| `porten_handover_closed_total{reason}` | WebSockets closed because of the setting: `early_record`, `record` (the kernel refused a later TLS record, as rustls would have), `key_update`, `key_limit`, `failed` |
| `porten_handover_taken_back_total` | Times this proxy took the work back from a proxy that had taken it over and ended, or was stopped, while this one stayed (see "One proxy on each node"): one for each pod it no longer hands over to |
| `porten_handover_refused_total{reason}` | Proxies that asked to take over from this one and were refused: of a pod this proxy took the work back from (`taken_back`), of the pod it took over from, started again (`came_back`), or another, as the log says (`other`) |
| `porten_cache_requests_total{result}` | Requests on paths with `cache`, by what the cache did: `hit` (answered from the cache), `miss` (fetched and kept), `expired` (past its time, fetched again), `revalidated` (past its time, and the upstream said it had not changed), `stale` (answered from the cache past its time, as the upstream allows), `pass` (not a response to keep). Only with a `cache` in the config, as the three below |
| `porten_cache_responses`, `porten_cache_bytes` | Responses in the cache, and the memory they take |
| `porten_cache_size_bytes` | The memory they may take (`cache_size`) |
| `porten_cache_evicted_total` | Responses dropped to make room for others |
| `porten_canary_requests_total{site,route,arm}` | Requests on routes with a `canary`, by who answered: the canary's upstreams (`canary`), the others (`stable`), or the others in place of the canary's because none of those was up (`fallback`) |
| `porten_mirror_requests_total{result}` | Copies of requests for `mirror`, by what came of them: `answered`, `failed`, `dropped` (too many under way), `cut` (too far behind on the body, or the request broke off). Only with a `mirror` in the config |
| `porten_queue_waiting{site,route}` | Requests waiting for a place on an upstream of a route with `max_requests` |
| `porten_queue_waited_total{site,route}` | Requests that waited and went on to an upstream |
| `porten_queue_wait_seconds_total{site,route}` | The time those requests waited, added up; divided by the count it is the average wait |
| `porten_queue_refused_total{site,route,reason}` | Requests answered 503 because the queue was full (`full`), their turn did not come in time (`timeout`), or the queue was full and they made way for another: for a client the route knows, or for the rest's part of the queue (`made_way`) |
| `porten_queue_regulars{site,route}` | Clients the route knows as regulars, whose requests wait ahead of the rest |
| `porten_under_attack{site}` | 1 while the site is under attack (`under_attack`): browsers are given a task before a page, and the limits for that time count. 0 otherwise. This and the two below are there for a site that can be: one with `max_requests` or `under_attack on` |
| `porten_attack_tasks_total{site}` | Requests answered with the task of a site under attack |
| `porten_attack_passes_total{site}` | Passes given to browsers that did the task |
| `porten_connection_room_used_ratio` | How much of the room for connections is taken, from 0 to 1. The room follows from the open files limit |
| `porten_connection_room_files` | Files that connections may take up, from the open files limit: a proxied connection takes two |
| `porten_connection_room_used_files` | Files that connections hold now, of that room |
| `process_max_fds` | The open files limit, as raised at the start: the name other software uses for it |
| `porten_connections_refused_total` | Connections closed on arrival because there was no room for them, or because the last places for TLS handshakes were not for their kind of client |
| `porten_requests_refused_total` | Requests on open HTTP/2 and HTTP/3 connections refused, for their clients to ask again, because there was no room for their upstream |
| `porten_banned_connections_closed_total` | Connections of banned clients that kept coming, closed before their TLS or QUIC handshake |
| `porten_log_lines_dropped_total{kind}` | Lines of the log that were dropped because the log did not take them: about requests (`request`), and others (`other`) |
| `porten_idle_connections_closed_total` | Idle connections closed to make room for new ones, and TLS handshakes given up for the same |
| `porten_delayed_requests` | Requests over a limit that are held now before they are told so (`delay` of a `rate_limit`) |
| `porten_delayed_requests_total` | Requests that were held so |
| `porten_requests_not_delayed_total{why}` | Requests over a limit with a `delay` that were told at once: as many were held as may be (`full`), more than half of the room for connections was taken (`room`), or a request of the same client was held (`client`) |
| `porten_lingering_connections` | Connections that were answered while their client still sent, an upload that was refused for one, and are open until the client has closed or their time is up (see [How it runs](#how-it-runs)) |
| `porten_lingered_connections_total` | Connections that were kept open so after their answer |
| `porten_lingering_connections_refused_total` | Connections that were closed at once after such an answer, because an eighth of the room for connections was kept open so already |
| `porten_tls_handshakes` | TLS handshakes under way: connections that were accepted and have not finished theirs |
| `porten_tls_handshakes_timed_out_total` | TLS handshakes given up because they were not done within `handshake_timeout` |
| `porten_replicas_reached` | The other replicas that this one is connected to and tells about bans and counts. Always `0` without `replicas` in the config |
| `porten_upstream_healthy{upstream}` | `1` while an upstream passes its health check, `0` otherwise |
| `porten_certificate_ready{host}` | `1` when a host serves its real certificate, `0` while an automatic one has not been obtained yet |
| `porten_certificate_expiry_timestamp_seconds{host}` | When the host's certificate expires, as a Unix time. Alert when it is less than, say, 14 days away: renewal starts 30 days before for a 90-day certificate, so that means it keeps failing |
| `porten_security_events_total{site, rule, action}` | Requests that a `rate_limit`, a `ban` or a `protect` finding applied to. `rule` is `rate_limit`, `ban` or the name of the finding; `action` is `refused`, `struck`, `noted`, or `counted` for count mode |
| `porten_config_reloads_total{result}` | Config reloads, `ok` or `failed` |
| `porten_build_info{version}` | The running version |

A site is labelled with its first address, and requests for hosts that no site serves are counted under `site="-"`. Counters survive a reload.

## Admin endpoint

With `admin` set, that address answers these, as plain HTTP:

| Request | Answer |
| --- | --- |
| `GET /healthz`, `GET /readyz` | Whether the process is alive, and whether it should get traffic |
| `GET /metrics` | The metrics above |
| `GET /upstreams` | Every upstream and whether it is healthy, as JSON |
| `GET /certificates` | Every site certificate, whether it is the real one, and when it expires, as JSON |

There is no login, and nothing here needs one: it is what probes and monitoring ask, open to whoever can reach the address, and nothing on it changes anything. A request from a page in a browser is answered `403` all the same.

What is for whoever runs the proxy is not asked over the network at all:

```
porten show-config             # the config that is running
porten reload                  # load the config file again
porten security                # the bans in force and how often each rule applied, as JSON
porten top                     # what the requests of the last minute have in common
porten unban 203.0.113.7       # lift the bans of a client
porten purge                   # drop everything the cache keeps
```

`porten security` lists each ban with its client, site, rule, the seconds it has left and how many bans came before it in a row (`earlier_bans`, for a rule with `doubling`).

- **Who may ask is who the system lets at the socket.** The commands go through a socket that only the user the proxy runs as can open. An address says where a request came from and not who sent it: on the machine itself that is every user, and every container that shares the proxy's network. So the port does not answer these, from `localhost` no more than from elsewhere, and says which command does.
- **In a container**, run them inside it: `docker exec <container> porten security`, `kubectl exec deploy/porten -- porten unban 203.0.113.7`. They work with `admin` off as well.
- **To replace the config**, write the file and run `porten reload`; `porten validate --config <new file>` checks one before it is put in place. A config with a mistake is refused with the mistake, and nothing changes.

### Where the proxy keeps its sockets

The socket for the commands, and those that requests over HTTP/3 are handed to the workers on, are kept on the machine the proxy runs on, in a directory that only its user can write to, with one directory in it for each storage:

1. under `/run/porten`, if that is there and the proxy's own, which is what `RuntimeDirectory=porten` in a systemd unit makes;
2. else under `/tmp/porten-<uid>`, which the proxy makes;
3. else in the storage directory, where nothing else can be written, as in a container with a read-only root.

The commands look in the same places, in that order, so there is nothing to set.

- **They are not kept with what is stored**, because several machines may share that, for their certificates, and a socket is a thing of one machine: each proxy that started would take the sockets of the one before from under it.
- **In a container with a read-only root whose storage is a volume that other machines share**, mount something writable at `/tmp`. Without it the sockets are in the storage, and of the proxies that share it only the one that started last is reached by the commands and serves HTTP/3.
- **Under systemd with `PrivateTmp=`**, the proxy's `/tmp` is not the one that a command run from a shell sees: give the unit `RuntimeDirectory=porten`.
- A directory under `/tmp` that someone else made first, or that others can write to, is not used, and the log says so.
- Of several proxies that share one storage on one machine, the commands reach the one that started first.
- A connection is served on its own and for ten seconds at most, sixteen at a time; one that says nothing makes way for the next, so no probe waits behind it.

## Plugins

A plugin is Rust code that is compiled into the proxy. There is nothing to load at run time: you make your own build, a small program that names its additions and then starts the proxy.

```toml
# Cargo.toml
[dependencies]
porten = { git = "<URL of this repository>" }
```

```rust
// src/main.rs
use std::sync::Arc;
use porten::plugin::{self, Action, Directive, Handler, Request, async_trait};

/// `hello <name>` adds a header to every response.
struct Hello(String);

#[async_trait]
impl Handler for Hello {
    async fn request(&self, request: &mut Request<'_>) -> Action {
        let _ = request.set_response_header("X-Hello", &self.0);
        Action::Continue
    }
}

fn main() -> std::process::ExitCode {
    plugin::directive("hello", |d: &Directive| match d.args.as_slice() {
        [name] => Ok(Arc::new(Hello(name.clone())) as Arc<dyn Handler>),
        _ => Err("usage: hello <name>".to_string()),
    });
    porten::main()
}
```

The result is used like the stock binary, with the same commands and the same Proxyfile. A plugin can add two things:

- **Site directives**, with `plugin::directive`. The directive is written like any other, `<name> [matcher] <arguments> { <block> }`, and the plugin gets the arguments and the block to make a handler from. What it returns as an error is reported with the file and line. The handler sees each request the matcher covers and can read it, change its headers, set headers for the response, or answer it itself with `Action::Respond`.
- **DNS providers** for `acme_dns`, with `plugin::dns_provider`: two functions, one that creates a TXT record and one that removes it. A record may be removed again after a failure or a stop, by any replica, so removing one that is gone already must be no error. A provider that keeps one value for a whole domain says so with `slot`. A third, `remove_value`, is optional: it removes every record at a name that holds a value, for a record that was put up while the create call failed to say so. Without it, such a record is left for you to check, and the log says so.

Good to know:

- Directives from plugins run in the order they are written, after the site's rewrites and access rules (`allow`, `deny`, `basic_auth`, `forward_auth`) and before `reverse_proxy`, `file_server` and the rest. A site may consist of plugin directives alone.
- As with every directive, a first argument that starts with `/` or `@`, or is `*`, is the matcher.
- A handler does not see request or response bodies.
- The function that makes a handler or provider runs every time the config is read, also by `validate`, so it should only check its input.
- The proxy brings its allocator (the system's, with a worker's freed blocks kept in front of it), so a custom build cannot name another with `#[global_allocator]`.

[examples/custom.rs](examples/custom.rs) is a complete build with two directives, `request_id` and `cors`; try it with `cargo run --example custom -- run`.

## Docker

The image is `ghcr.io/avantexa/porten`, and the [Dockerfile](Dockerfile) builds the same from the source: a small image that runs as a user that is not root and is the proxy's own (61443), and has no shell. The base image's user, 65532, is every "nonroot" image's: a process of another image on the host's network that ran as it could listen on the proxy's ports beside it and take a share of its connections, and reach its sockets. [deploy/docker-compose.yaml](deploy/docker-compose.yaml) runs it on the host's network, where a new container takes over from the old one without a connection being cut, as on one machine, see [replacing a running proxy](#replacing-a-running-proxy):

```sh
docker compose up -d       # the first time
docker rollout porten      # each time after: a new image, a new config
```

`docker rollout` is a plugin that is not Docker's, [docker-rollout](https://github.com/wowu/docker-rollout), a shell script: it starts a second container of the service beside the first, waits until Docker says the new one is healthy, and then stops the old one. Compose alone cannot do this: `docker compose up -d` stops the old container before it starts the new one, which closes the ports in between and cuts every WebSocket.

Without Compose, the same by hand:

```sh
start() {
  docker run -d --name "$1" --network host --restart unless-stopped \
    --read-only --cap-drop ALL --security-opt no-new-privileges --stop-timeout 20 \
    -v /etc/porten:/etc/porten:ro -v porten-sockets:/run/porten -v porten-data:/data \
    ghcr.io/avantexa/porten:latest run --config /etc/porten/Proxyfile --watch --replace
}
start porten-1        # the first time
# Each time after, the next beside the one before:
start porten-2
until [ "$(docker inspect -f '{{.State.Health.Status}}' porten-2)" = healthy ]; do sleep 1; done
docker stop porten-1 && docker rm porten-1
```

Measured on one machine with Docker 29, through two replacements each way, with 20 WebSockets over TLS 1.3 open, a new request over HTTP/1.1 all the time and a new HTTP/3 connection every 200 ms: by hand as above and with `docker rollout`, no WebSocket was cut, every one of the 12,062 and 11,905 new requests was answered, and every one of the 597 HTTP/3 connections each time, the slowest in 8 ms. Each new container was healthy 1.3 to 1.6 seconds after it was started. With a version before this one, which a container had to be named for (`POD_NAME`), the same `docker run` cut every WebSocket at each replacement, and HTTP/3 waited until the old proxy had gone. The same by hand with Podman 6.2, rootful, `podman` for `docker`: no WebSocket cut, every one of the 11,247 new requests and of the 597 HTTP/3 connections answered, the slowest in 7 ms, and the old container stopped in 0.16 and 0.18 seconds. Podman takes no health check from an image in OCI format, which this one is, so it is given with the container: `--health-cmd '["/usr/local/bin/porten", "ready", "--config", "/etc/porten/Proxyfile"]' --health-startup-cmd` with the same, and `--health-startup-interval 1s`, in exec form since the image has no shell; the new container was then healthy 2.2 to 2.4 seconds after it was started.

What it takes:

- **The host's network** for both containers, so that they listen on the same ports: the new one is given the old one's listening sockets, with the connections that wait in them.
- **One volume at `/run/porten` for both**, where the running proxy keeps its control socket and the new one finds it. A volume that Docker makes there is the proxy user's alone, mode 0700, as the image's directory is. A directory of the host is root's instead: give it to the proxy's user first, as the DaemonSet's first container does with `porten prepare-sockets`.
- **`--replace`** in the command. It has a new proxy ask the running one to hand over, and one that finds none starts as usual.
- **A stop timeout longer than `grace_period`**, see [whatever stops the proxy has to wait as long](#whatever-stops-the-proxy-has-to-wait-as-long); Docker's own is 10 seconds. A stop takes as long as the old proxy still has something to finish, and no longer: after a hand-over, with the WebSockets gone over and nothing else open, `docker stop` of the old container took 0.08 and 0.1 seconds in the runs above, and each `docker rollout` 2.2 to 2.3 seconds in all. Before, the old proxy waited out the rest of its grace period whatever was left: 28.8 and 28.9 of its 30 seconds, 31 seconds for a rollout.
- **Ports from 1024 up**, unless the host allows others: on the host's network a process that is not root cannot listen below 1024, with `--cap-add NET_BIND_SERVICE` or without (tried with Docker 29). Listen on 8080 and 8443 and have the host's firewall send 80 and 443 there, or lower the host's `net.ipv4.ip_unprivileged_port_start`, which lets every user of the host have those ports.
- **The kernel's `tls` module** on the host, for WebSockets over TLS.

How the two find and trust each other:

- **Each goes by its container's ID.** On the host's network a container's host name is the host's, the same for both. So a proxy reads which file was mounted at its `/etc/hostname`: Docker and Podman give each container one in a directory named by its ID. It says the first 12 digits, which `docker ps` shows, and says them only to a proxy in another container; `POD_NAME` comes first where it is set. A container that Docker starts again keeps its ID. So the old one, started again after handing over, is given nothing back; and a new one whose proxy ended after it had taken over is not handed over to again, as with pods in [one proxy on each node](#one-proxy-on-each-node).
- **The old one takes the work back** if the new one's proxy ends while the old container is still there and has not been told to stop. Measured: with the new proxy killed five seconds after its container was healthy, the old one had taken the work back a quarter of a second later, and all 6,993 new requests made meanwhile were answered; the 20 WebSockets the killed proxy had were cut, and came back to the old one. Docker started the killed container again, and its proxy was refused, serves nothing, and says why in the health check, so that the container never turns healthy. `docker rollout` stops the old container as soon as the new one is healthy, and from then on there is nothing to take the work back: a new proxy that ends then is started again by Docker, finds nobody, and starts as usual.
- **Who can take the connections over**: whoever can open that volume as the proxy's user. That is root on the host, whoever may run containers there, and the containers that mount it. Not other containers, nor other users of the host. A container on the host's network that runs as the proxy's user can listen on the proxy's ports beside it, and is then given a share of the new connections, as Linux lets any process of one user do: that too is for whoever may run containers there.
- **Healthy means this container's proxy serves.** The image has a health check, `porten ready`, which asks the proxy in its own container: yes once it serves, and has taken over if there was one to take over from. The old container stays healthy while the proxy it handed over to serves. Docker asks every second for the first minute (Docker 25 and later), so that `docker rollout` waits no longer than the new proxy takes, and then every 30 seconds. One given with `docker run --health-cmd` cannot work with this image: Docker runs that with a shell, and the image has none.

### Sites from container labels

With `docker` in the global options, a container can ask for a site with labels, as with Traefik and caddy-docker-proxy, and the proxy follows containers as they come and go:

```
{
    docker {
        hosts *.home.example.com
    }
}
```

```yaml
# compose.yaml of an application
services:
  blog:
    image: ghost:5
    labels:
      porten: blog.home.example.com
      porten.port: "2368"
```

- **`hosts` names what containers may claim**, by name or `*.` for all names under one, and is needed. Labels are written by whoever makes an image as well as by whoever runs it: without the list, an image could bring a label that takes one of your names. A container that asks for another name is not served, and the log says so.
- **The Proxyfile's sites come first.** A name that the Proxyfile has a site for, or a cluster's Ingress, is theirs, and so is every name under a `*.` site of theirs; a container asking for it is left out with a line in the log.
- **One service per name and path.** The containers of a Compose service that run the same image are its upstreams together, and requests are balanced over them. A container of another image is another service, whatever its Compose labels say: those can be written by anyone who starts a container or makes an image. If two services ask for the same name and path, the one that has had a container longest keeps it, so that a new container cannot take a name from one that serves it, and the log says who was left out. Two services can share a name with different paths.
- **Only running containers that are healthy** are upstreams: one that has a health check and is still starting or fails it is not. Until one is, the name is not served.
- **The containers are read once, then followed** by Docker's stream of events, a few at a time: a project that starts ten containers is one reload. Health checks running are not a change. If Docker is away or restarts, the sites stay as they were and the proxy asks again, every second at first and every 30 seconds after a while.
- `GET /config`, and `porten show-config`, show the sites that the labels became, below the Proxyfile's.

The labels:

| Label | Meaning |
| --- | --- |
| `porten=<name>...` | The names the container is served under, separated by spaces or commas. The only one needed |
| `porten.port=<port>` | The container's port. Not needed if it exposes only one (`EXPOSE`, `expose:`) |
| `porten.path=</path or /path/*>` | Only these paths, as `reverse_proxy /path/*` |
| `porten.network=<network>` | The network the container is reached on, if it is on several. `network <name>` in the `docker` block says it for all |
| `porten.scheme=<http \| h2c \| https>` | How the container is spoken to: `h2c` for gRPC without TLS. `http` unless said |
| `porten.health_check=</path \| grpc>` | As in `reverse_proxy` |
| `porten.balance=<round_robin \| least_conn \| ip_hash \| random [n]>` | As in `reverse_proxy` |
| `porten.sticky=[cookie]` | As in `reverse_proxy`; `true` for the cookie named `sticky` |
| `porten.import=<snippet> [args]...` | A [snippet](#snippets) of the Proxyfile for the site: everything else it should have |

Labels say where requests go and nothing else: no TLS, no rules for clients, no global options. What a site of theirs should have besides, such as `compress`, headers, `basic_auth` or `protect`, is written in a snippet of the Proxyfile: `snippet <name>` in the `docker` block for every site from labels, and `porten.import` for one. A value with anything in it that has a meaning in a config, such as a brace, a quote, a `$` or a line end, is refused.

```
{
    docker {
        hosts *.home.arpa
        snippet lab          # every site from labels has it
    }
}

(lab) {
    tls internal             # names that no public authority issues for
    compress
}

(public) {
    protect
}
```

```yaml
    labels:
      porten: shop.home.example.com
      porten.import: public
```

For the options of the services, Compose's labels are read: the containers of one service are those with the same `com.docker.compose.project` and `com.docker.compose.service` and the same image, and the oldest says how its route is set up. Where several services share a name, the site has the `porten.import` of the one that was there first, and the others' are passed over with a line in the log: a service that comes later cannot change what the site does for the first. A route of a later service that the site would not take, such as one whose labels ask for what its upstream cannot do, is left out alone, with a line in the log, and the rest of the site is served. A container on the host's network is reached at `127.0.0.1` and needs `porten.port`; others at their address on their network, which the proxy has to be able to reach: on the host's network, as in [the Compose file](deploy/docker-compose.yaml), it reaches every bridge network of the machine.

#### Docker's socket

Whoever can speak to Docker's socket is root on the machine, and mounting it `:ro` changes nothing: every call, `docker run --privileged` among them, is a request written to it. So the proxy, which faces the internet, is better not given it. `porten docker-gate`, in a container of its own with the socket, passes on the four calls the proxy makes, all of them reads of which containers there are (`GET /_ping`, `/version`, `/events`, `/containers/json`), and refuses everything else, the details of a container among them, where its environment and the secrets in it are. Each request is written anew to Docker, and only one goes over a connection. The proxy then reads the gate's socket in a volume the two share:

```yaml
services:
  docker-gate:
    image: ghcr.io/avantexa/porten:latest
    command: docker-gate --listen /run/docker-gate/docker.sock
    user: "61443:${DOCKER_GID}"      # the group that owns /var/run/docker.sock
    read_only: true
    cap_drop: [ALL]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - docker-gate:/run/docker-gate
  porten:
    # as in deploy/docker-compose.yaml, and:
    volumes:
      - docker-gate:/run/docker-gate
volumes:
  docker-gate:
```

```
{
    docker unix:///run/docker-gate/docker.sock {
        hosts *.home.example.com
    }
}
```

`--listen` also takes an address, `--listen 172.30.0.2:2375`, for a gate on a network of its own, with `docker tcp://172.30.0.2:2375` in the config; anything on that network can then read the list of containers and their labels. With Podman, the socket is `/run/podman/podman.sock`, or the user's for rootless Podman, and the same calls are made to it.

## Kubernetes

[deploy/kubernetes.yaml](deploy/kubernetes.yaml) is a working starting point, and the [Dockerfile](Dockerfile) builds a small non-root image.

- **Config** comes from a ConfigMap; `--watch` notices updates, which arrive as a symlink swap.
- **Probes**: `/readyz` turns 503 as soon as shutdown begins, while `/healthz` keeps answering. With `replicas`, `/readyz` is also 503 while a replica that has just started waits to hear what the others know, see "Sharing bans and counts between replicas".
- **Shutdown**: on `SIGTERM` the listeners close and in-flight requests get `grace_period` seconds. The manifest adds a short `preStop` sleep so the cluster stops routing here first. WebSockets and event streams are closed a few at a time during those seconds, see "WebSockets and event streams at shutdown"; with many of them, raise `grace_period` and the pod's `terminationGracePeriodSeconds` together: the pod's has to be the `preStop` sleep, the grace period and a few seconds more, or the kubelet kills the proxy with what is still open, all of it at once, see [whatever stops the proxy has to wait as long](#whatever-stops-the-proxy-has-to-wait-as-long). Behind a cloud load balancer, it can cut them at once too: see [behind a cloud load balancer](#behind-a-cloud-load-balancer).
- **Rate limits and bans** are counted by each replica on its own unless `replicas` is set, which has them count and ban together, see "Sharing bans and counts between replicas"; `deploy/kubernetes-storage.yaml` has the Service for it as a comment. Without it, `sessionAffinity: ClientIP` on the Service, which the manifest has as a comment, keeps a client on one replica so that the numbers in the config are the numbers a client gets.
- **Certificates**: with `storage kubernetes`, automatic certificates work with any number of replicas, see below. Without it, built-in ACME is correct for one replica, or for replicas sharing the storage directory on a common volume. Certificates from cert-manager can be mounted and used with `tls <cert> <key>`; rotated files are picked up by `--watch`.

### One proxy on each node

[deploy/kubernetes-daemonset.yaml](deploy/kubernetes-daemonset.yaml) runs the proxy as a DaemonSet on the nodes' own network. When it changes, with a new image or anything else of the pod, Kubernetes starts the new pod beside the old one on each node, and the new proxy takes over the old one's ports and open WebSockets as on one machine, see "WebSockets that go to the new proxy". Only when it serves is the old pod stopped. Measured on two nodes of a small cluster with 200 WebSockets over TLS 1.3 open, half of them through a Service in front: two rollouts a node at a time and one of both nodes at once cut none and lost no message, and each new proxy said it took the 50 of its node.

From an installation that ran as 65532, as Porten's images did until 2026-12: the new pods can neither take over from the old ones nor listen beside them, since their user is another. For that one rollout, have each node's old pod stopped before its new one starts: apply the new manifest with `maxSurge: 0` and `maxUnavailable: 1` in its `updateStrategy`, which leaves each node in turn without a proxy while its old pod stops and its new one starts, then apply it again as it is. Its first container gives the directory of the node to the new user (`--from 65532:65532`). `--from` can go once no pod of the old user is left, and a new installation needs none. Going back to an older image is the same, with one more step on each node, only once that node's pod has stopped: remove `/run/porten-node` there as root, which the older pod's first container makes again for its user. Until then that container fails, and is tried again. Removed while a pod runs, the directory takes that pod's control socket with it, and the pod is no longer ready.

How the two pods find and trust each other:

- **They meet in a directory of the node**, mounted in both at `/run/porten`, where the running proxy keeps its control socket. It is the proxy's user's alone, mode 0700. Kubernetes makes such a directory as root's, so a first container, `porten prepare-sockets`, gives it to the proxy's user: it runs as root with CAP_CHOWN and no other capability, does nothing but that, and leaves alone a directory that is someone else's, or a link. Give each installation a directory of its own; its name also takes in the namespace (`POD_NAMESPACE`), so that a manifest copied to a second namespace does not meet the first.
- **Who can take the connections over**: whoever can open that directory as the proxy's user. That is root on the node, or a pod that may mount the node's directories and run as that user, which may be root on the node anyway. Not other pods, nor other users of the node. A pod on the host's network that runs as the proxy's user (`hostNetwork: true` with `runAsUser: 61443`) can listen on the proxy's ports beside it without the directory or the key, and is then given a share of the new connections, as Linux lets any process of one user do. Pod Security allows the host's network only at its privileged level: keeping such pods out is the cluster's to do.
- **Only a pod with the key takes over.** A pod of another namespace that runs as the same user and mounts the same directory of the node, even only to read it, could ask for the sockets as a proxy does and be handed every client, and could send every command. So the manifest gives both pods a key from a Secret, `porten-handover-key`, mounted where only they look, and `handover_key` names it: a proxy hands over only to one that shows it has the key, takes over only from one that shows it too, and takes no command but `ready` without it. Make the Secret once, before the first pod: `kubectl create secret generic porten-handover-key --from-literal=key=$(openssl rand -hex 32)`. Without it the pod does not start. A config of your own that names no `handover_key` starts, and hands nothing over between pods: each new pod says so in its log and starts beside the old one, as where nothing can be handed over, and a pod that is asked for its sockets by another refuses, as it refuses another pod's commands (its config, lifting a ban, a reload), all but whether it is ready. Commands from its own container, as with `kubectl exec`, are taken as ever; another container of the same pod is another container, so one that reloads the proxy by a command needs the key too, or shares the pod's processes (`shareProcessNamespace`), or the proxy watches its config itself (`--watch`). A pod is in a cluster where the cluster says so (`KUBERNETES_SERVICE_HOST`), and another pod is one whose processes it does not see: a proxy's pod with `hostPID: true` sees them all and cannot tell, so with that setting there is no doing without the key. And a pod of another kind with `hostPID: true` that runs as the proxy's user sees the proxy's files through its process, the key among them: the key keeps out a pod that is given the directory, not one that is given the node's processes. A proof that a pod shows is good for a minute at every pod with the same key, so a pod that can pass on what two proxies say on one node (see below) could use what it heard on another, where it only reads the directory. Turned on in a rollout from proxies without a key, each new pod starts beside the old one instead of taking over, and that once the old one closes its WebSockets over its grace period. The key does not stop a pod that may write to that directory of the node: it could put a socket of its own in the old proxy's place and pass on what the two say. Pod Security allows a directory of the node only at its privileged level, where a pod can be root on the node anyway; a policy that lets a pod write to that one directory and to nothing else of the node lets it do this too. Keeping such pods out is the cluster's to do, not Porten's.
- **Each pod is told its name** (`POD_NAME`), and the two say it to each other. Between containers a proxy hands over only to another pod that says its name, never back to the one it took over from, and asks the kernel which container the other end is in: a process in another container has no number in this one.
- **Ready means this pod's proxy serves.** A probe of a port on the host's network is answered by whichever proxy has the port, the old one too. So the probe is a command, `porten ready`, which asks the proxy in its own pod: yes once it serves, and has taken over if there was one to take over from. The old pod stays ready while the proxy it handed over to serves, since the two have the same address, and the node always has a ready pod for a Service in front.
- **The old proxy stays until it is stopped.** It is the first process of its container, which would be started again if it ended; so it serves nothing and waits, with copies of its listening sockets (see the next list). Started again all the same, it is given nothing back.
- **Where nothing can be handed over** (no pod names, no hand-over key, a proxy from before this, a kernel without TLS), the new pod starts beside the old one on the same ports, waits for the admin port and HTTP/3 until the old one lets go of them, and the old one closes its WebSockets a few at a time when it is stopped, as without a hand-over.

What it takes, and what it does not do:

- **Pods on the host's network with a directory of the node**, which Pod Security allows at the `privileged` level only. Give the proxy a namespace of its own, labelled so.
- **The kernel's `tls` module on every node**, for WebSockets over TLS.
- **Ports from 1024 up.** The proxy is not root, and on the host's network a process that is not root may not listen below 1024: adding `NET_BIND_SERVICE` to the pod does not reach it. The manifest listens on 8080 and 8443 of each node and has a Service bring 80 and 443 there, with `externalTrafficPolicy: Local`.
- **`dnsPolicy: ClusterFirstWithHostNet`**, or the proxy asks the node's resolver, which knows no Services.
- **No liveness probe.** One of a port would reach the other pod's proxy, and would have the old pod, which waits to be stopped, killed and started again for nothing.
- **A node that is rebooted or replaced** has no new pod beside the old one: there the WebSockets are closed a few at a time over the grace period, and the pod waits five seconds (`preStop`) before it stops listening, for a load balancer in front to stop sending new connections there. (`kubectl drain` leaves a DaemonSet's pods where they are.) HTTP/2 connections are not handed over, on Kubernetes as on one machine, and HTTP/3 ones go on with the old pod where a new one is beside it, as on one machine.
- **A new pod whose proxy ends after it has taken over** takes its WebSockets with it. Until the new pod has been ready for `minReadySeconds` (30 s in the manifest) the old pod is still there, and its proxy kept its listening sockets, as nginx's old master process does in an upgrade: it takes the work back at once, by starting itself again in place on those sockets, keeping the bans and counts it had when it handed over (what the new pod's proxy banned or counted in its short life went with it). New connections that come in meanwhile wait and are not refused, and the old pod stays ready. What the old pod's proxy was itself still finishing at that moment, a request under way since before the hand-over or a WebSocket it could not hand over, ends there: it starts again with its listening sockets and nothing else. It does not hand over to that pod again, whose proxy then serves nothing and is not ready: Kubernetes keeps the old pod, and the rollout stops at this node until it is rolled back (`kubectl rollout undo`) or forward. That pod's probe says so, which `kubectl describe pod` shows, and `porten_handover_taken_back_total` and `porten_handover_refused_total{reason="taken_back"}` count it; should the proxy that took the work back be gone before, the held one starts again and serves. The same when the new pod is deleted in that time, as a rollback does; its WebSockets are then closed over its grace period. Measured on two nodes with 100 WebSockets open on each: with the first new pod's proxy killed five seconds after it was ready, the old one took the work back at once and stayed ready, the rollout went no further than that node, and all 30,924 new connections made meanwhile were answered; the 50 WebSockets the killed proxy had were cut and came back to the old one. Without this, Kubernetes deleted the old pod six seconds after the new one had died, and went on to the next node with the version that had just died.
- **A rollout begun right after a pod turned ready can stop and not go on.** The new pods are ready and serve, the old ones have handed over and are never stopped, and `kubectl rollout status` stays where it is, at "0 out of 3 new pods have been updated" or some nodes further. Clients notice nothing, but it does not end by itself. It is Kubernetes' DaemonSet controller and not the proxy: seen on 1.37, and the same in its code in December 2026. It looks again at a DaemonSet `minReadySeconds` after a pod turned ready, but keeps only one such look in wait, the soonest. So when a rollout begins less than `minReadySeconds` after one of the DaemonSet's pods turned ready, the look that was waiting for that pod comes too early for the new ones, and no other follows, since its count of the pods that are up takes only the oldest pod of each node. That is two changes applied one right after the other, or a pod replaced just before a change; a rollout begun when every pod has been ready for longer than that, as `kubectl rollout restart` of a settled DaemonSet is, goes through. To have it go on, change anything of its pods, which makes the controller look: `kubectl annotate pods -l app=porten-node rollout-nudge=$(date +%s) --overwrite`, in the proxy's namespace, and once more should it stop further on. A shorter `minReadySeconds` only shortens the time in which this can happen; 0 ends it, and with it the time in which the old pod takes the work back, see above.
- **This version or a later one.** The manifest's probe and its first container are commands that came with it, so a pod of an earlier version is never ready under it, and an earlier version cannot take over from this one: a rollout back to one waits, with the old pods serving. To go back, go back to a Deployment.

### Certificates in Secrets

```
{
    storage kubernetes
}
```

With this, the proxy keeps certificates, the ACME account, pending ACME challenges and the root of `tls internal` in Secrets of the namespace its pod runs in, instead of in a directory:

- **Replicas share them.** One replica obtains a certificate and the others pick it up; a challenge is answered by whichever replica the authority happens to reach. Only one replica orders a given certificate at a time.
- **Restarts lose nothing**, so the pod needs no persistent volume for certificates.
- **It needs permission.** [deploy/kubernetes-storage.yaml](deploy/kubernetes-storage.yaml) has the service account and the Role: `get`, `create` and `patch` on Secrets, and `get`, `create` and `delete` on Leases, which are the locks. Without it the proxy says at startup, or in its log, what it was not allowed to do.

Good to know:

- The Secrets are named `porten-<what they hold>-<tag>`, such as `porten-certs-letsencrypt-production-example-com-1a2b3c4d`, and carry the label `app.kubernetes.io/managed-by=porten`. `kubectl get secrets -l app.kubernetes.io/managed-by=porten` lists them.
- The Role lets the proxy read every Secret in its namespace, so give the proxy a namespace of its own.
- A lock left behind by a replica that crashed is taken over after ten minutes.
- `porten root-cert` works inside a pod: `kubectl exec <pod> -- porten root-cert`.
- The proxy's own sockets are kept in the pod, see [where the proxy keeps its sockets](#where-the-proxy-keeps-its-sockets): under `/tmp`, or with a read-only root in the default storage directory, `/data/porten` in the image.

### Ingress

```
{
    ingress
}
```

With this, the proxy serves the cluster's Ingress resources whose class is `porten`, next to whatever sites the Proxyfile has. Each host of an Ingress becomes a site, as if it had been written in the file:

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  namespace: shop
spec:
  ingressClassName: porten
  tls:
    - hosts: [shop.example.com]
      secretName: shop-tls
  rules:
    - host: shop.example.com
      http:
        paths:
          - path: /api
            pathType: Prefix
            backend: {service: {name: api, port: {number: 8080}}}
          - path: /
            pathType: Prefix
            backend: {service: {name: web, port: {name: http}}}
```

becomes, with two pods behind `web` and one behind `api`,

```
# Ingress shop/web
shop.example.com {
    tls "/data/porten/ingress/shop.shop-tls.crt" "/data/porten/ingress/shop.shop-tls.key"
    reverse_proxy 10.42.0.5:8080 10.42.1.7:8080
    reverse_proxy /api/* 10.42.2.3:8080
}
```

`porten show-config` in the proxy's pod shows the Proxyfile followed by the sites that the Ingresses became, which is the place to look when an Ingress does not do what was expected. Changes to Ingresses and to the pods behind them take effect within a second; Services and Secrets are looked at every 30 seconds.

- **HTTPS** is for hosts named under `tls`. With a `secretName`, the certificate comes from that Secret and is replaced when the Secret changes. Without one, the proxy obtains a certificate itself, as for a site in the Proxyfile; use `storage kubernetes` with that. A host not named under `tls` is served over plain HTTP.
- **A Secret that is missing or unusable** does not take the site down: it is served with a certificate of the proxy's own (`tls internal`) until the Secret is there, and the log says so.
- **Paths**: `Exact` matches that path, `Prefix` and `ImplementationSpecific` match the path and everything under it. The most specific path wins, as in a Proxyfile. A path is read as in a Proxyfile too, see "How a path is read": a request that some server would take for another of the host's paths, such as `/API/x` or `/api%2Fx` next to a path `/api`, is refused with `400`, where the Ingress specification would have it go by its letters to whatever path those match.
- **Backends** are Services, by port number or port name. Requests go straight to the pods behind the Service that are ready, and the proxy balances between them and checks their health itself. They are spoken to over HTTP/1.1, or over HTTP/2 without TLS where the Service's port says `appProtocol: kubernetes.io/h2c`, which is how an Ingress reaches a gRPC server. A pod that is being shut down gets no new requests. While no pod is ready, requests for that path fail.
- **`defaultBackend`** and rules without a host become the site for any other host on the HTTP port.
- **A host is one namespace's.** The oldest Ingress that serves something under a host has it for its namespace: Ingresses of the same namespace add their paths to it, and of two that want the same path the older one gets it. An Ingress of another namespace that names the host is left out and the log says so, for its paths and for what it says under `tls` alike, so that nobody takes `/login` on a host that is someone else's, or changes its certificate.
- **A host of the Proxyfile's is the Proxyfile's**, over HTTP and HTTPS alike, and so is every name under a `*.` of its. An Ingress for it is left out and the log says so.
- **A Service of type `ExternalName` is not followed.** It stands for whatever name its owner writes, which may be this machine, a Service of another namespace, or the address a cloud keeps credentials at, and the proxy would send requests there from where it stands. Name what is outside the cluster in the Proxyfile.
- **What cannot be served is left out and logged**, such as a Service that does not exist: one bad Ingress does not stop the others.
- **`ingress <class>`** serves another class. **`ingress in shop blog`** serves only those namespaces, which also needs fewer permissions.
- **`porten/timeout: "<seconds>"`** on an Ingress sets the [`timeout`](#directives) of its routes: how long their upstream may say nothing while a request waits on it, 60 seconds unless set. The number is rounded up to 10, 30, 60, 120, 300, 600, 1800, 3600 or `max_timeout`, and held to `max_timeout`, 300 unless the `ingress` option's block says otherwise:

  ```
  {
      ingress {
          max_timeout 3600
      }
  }
  ```

  Every length of a timeout in use costs memory while there is traffic, the more the longer it is (see "How it runs"), so whoever may write an Ingress picks from a few of them, up to what the Proxyfile allows. A value that is not a number of seconds is passed over, and one above `max_timeout` comes to `max_timeout`, each with a line in the log. A path that an older Ingress has keeps that Ingress's timeout.
- **The status of each Ingress** is given the address where clients reach the proxy, which is what `kubectl get ingress` shows and what tools that make DNS records read. The proxy takes it from the Services in front of its own pod: whatever addresses a load balancer gave them. If clients reach the proxy another way, such as a node port or a load balancer outside the cluster, say so with `ingress_address 203.0.113.5`. Without an address the status is left alone and the log says so once.
- **It needs permission.** [deploy/kubernetes-ingress.yaml](deploy/kubernetes-ingress.yaml) has the class, the service account and the roles.

**What else a site from an Ingress has** comes from [snippets](#snippets) of the Proxyfile, never from what the Ingress says, since whoever may write an Ingress in any namespace would otherwise set the rules for clients, or lift them:

```
{
    ingress {
        snippet everywhere
        offer public strict
    }
}

(everywhere) {
    rate_limit 600/min
}

(public) {
    protect
    rate_limit /user/login 10/min
}

(strict) {
    protect strict
}
```

- **`snippet <name> [args]...`** is imported by every site from an Ingress: what no Ingress can take away.
- **`offer <name>...`** are the snippets an Ingress may name for its site with the annotation `porten/import: public`, one of them and nothing else. An Ingress that names another, or anything that is not one of these names, is left out and the log says so: it asked for what its site is to have, and is not served without it.
- **A site has the snippet of the first Ingress** that serves something under its host. A later Ingress of the same namespace that asks for another, or for none where the first asked for one, has its paths there left out, with a line in the log, rather than served without what it asked for, or changing what the first one's are served with. The same goes for a later Ingress, of any namespace, for a name under the `*.` of an older one's host, such as `a.example.com` under `*.example.com`: it would take that name from the older site.
- **A site has the rules of both snippets**, as if they were written in it: a client is held to every `rate_limit` that covers its request, and of two `protect` lines the more specific one wins. A site cannot have the same rule twice, though: a `ban`, or a `rate_limit` or `protect` for the same path and condition, in both makes the site one that cannot be served, and it is left out with a line in the log. Put each such rule in one of the two.
- A name in `snippet` or `offer` has to be a snippet the Proxyfile defines, given the arguments it takes; an offered one is given none. A site of the Proxyfile for the same host is the Proxyfile's, as above.
- Sites from the Gateway API do not take these, the floor included, and neither does a route of theirs for a name under an Ingress's `*.` host, which is a site of its own. A route for the very host an Ingress serves joins that site, and has what it has. Where clients are held to rules, let Ingresses alone serve, or watch with `gateway in` only namespaces that may lift them.

Headers and other directives that are not in a snippet cannot be set from an Ingress; put a site for the host in the Proxyfile for those.

### Gateway API

```
{
    gateway
}
```

With this, the proxy serves the Gateways whose GatewayClass names `porten/gateway` as its controller, and the HTTPRoutes attached to them. The Gateway API must be installed in the cluster.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: main
  namespace: shop
spec:
  gatewayClassName: porten
  listeners:
    - name: web
      protocol: HTTP
      port: 80
      hostname: shop.example.com
    - name: secure
      protocol: HTTPS
      port: 443
      hostname: shop.example.com
      tls:
        certificateRefs: [{name: shop-tls}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: web
  namespace: shop
spec:
  parentRefs: [{name: main}]
  rules:
    - matches: [{path: {type: PathPrefix, value: /api}}]
      backendRefs: [{name: api, port: 8080}]
    - backendRefs: [{name: web, port: 80}]
```

becomes the same site as the Ingress above, and `porten show-config` shows it in the same way. What is said there about pods, a Secret that is missing, the proxy's address and how fast changes arrive holds here too.

- **Listeners** are `HTTP` or `HTTPS`. Their port numbers are not used: plain HTTP is served on `http_port` and HTTPS on `https_port`, whatever the Service in front maps to them.
- **A host with an HTTPS listener is served over HTTPS, and plain HTTP redirects there**, as for every site of the proxy. A route that only redirects HTTP to HTTPS is accepted and needs nothing done.
- **An HTTPS listener without `certificateRefs`** gets a certificate that the proxy obtains itself, as a site in the Proxyfile does. Use `storage kubernetes` with that.
- **Routes** match on the path (`PathPrefix`, `Exact`, `RegularExpression`), the method, headers and query parameters (`Exact`, `RegularExpression`), and send requests to the ready pods of one or more Services. A host is the namespace's whose Gateway had it first: routes of other namespaces come to it through that Gateway, where its listeners take them, and another namespace's Gateway or Ingress does not add to it.
- **A `RegularExpression` match** is a pattern of Rust's `regex`, as under [Matching on more than the path](#matching-on-more-than-the-path), held to the whole path or value, as Envoy Gateway holds it. Its path ranks as there: below `Exact`, above every `PathPrefix`, the longer pattern first. As every request for the host may be held to a route's patterns, and what a pattern costs a request grows with its size, one of a route may come to 4 KiB once built, about what Envoy allows by default; a route with more is not accepted, with the reason in its status. So is one with a pattern that holds `{$`, which a Proxyfile reads as an environment variable.
- **A `GRPCRoute`** attaches where an HTTPRoute does and sends gRPC calls to the ready pods of its Services, which are spoken to over HTTP/2 without TLS, as gRPC servers in a cluster are. It matches on a service (`shop.Orders`, every method of it), on a service and a method, and on headers; a match on a method alone, whatever its service, is not supported. Everything under [gRPC](#grpc) holds for it. A cluster whose Gateway API is from before the kind is served without it, and so is one where the proxy's role is from before it read GRPCRoutes, which the log then says: apply [deploy/kubernetes-gateway.yaml](deploy/kubernetes-gateway.yaml) again.
- **A `RequestMirror` filter** sends copies of what its rule serves to the pods of a Service, as a `mirror` inside the rule's `reverse_proxy` does, with its `percent` or `fraction`. The copies are spoken to over HTTP/1.1: a Service whose port speaks only HTTP/2 (`kubernetes.io/h2c`) cannot be a mirror, and the route says so in `ResolvedRefs`. A GRPCRoute takes none, as gRPC calls are not copied.
- **A Service says what its pods speak**: with `appProtocol: kubernetes.io/h2c` on a port, the pods behind it are spoken to over HTTP/2 without TLS by an HTTPRoute or an Ingress too. Every other port is spoken to over HTTP/1.1.
- **Status** is written on all three. The GatewayClass is `Accepted`. The Gateway says whether it is `Programmed`, its address, and how many routes each listener has. Each HTTPRoute and GRPCRoute says, for each Gateway, whether it was `Accepted` and whether its backends were found (`ResolvedRefs`). `kubectl describe httproute` is where to look when a route does nothing.
- **What the proxy cannot do, it refuses in whole.** A route that asks for something unsupported is not accepted, with the reason in its status, instead of being served in part. Unsupported for now: filters other than the redirect to HTTPS and `RequestMirror`, `timeouts` (a deadline for the whole request, where the proxy's `timeout` limits how long an upstream may say nothing), certificates and backends in another namespace (ReferenceGrant), and listeners that take routes from namespaces chosen by label. Weights are not followed either, except zero: requests are spread evenly over the pods of all backends.
- **`gateway in shop blog`** serves only those namespaces.

**Listeners that speak no HTTP** become sites that are a port, see "Ports for other protocols":

```
{
    gateway
    gateway_ports 5432 53/udp 8883
}
```

```yaml
  listeners:
    - name: db
      protocol: TCP
      port: 5432
    - name: dns
      protocol: UDP
      port: 53
    - name: mqtt
      protocol: TLS
      port: 8883
      hostname: "*.shop.example.com"
      tls: {mode: Passthrough}
---
apiVersion: gateway.networking.k8s.io/v1
kind: TCPRoute
metadata:
  name: db
  namespace: shop
spec:
  parentRefs: [{name: main, sectionName: db}]
  rules:
    - backendRefs: [{name: postgres, port: 5432}]
```

- **Their port numbers are used**, unlike those of HTTP listeners: what arrives on port 5432 of the proxy is the listener's. The proxy listens only on ports it knew of when it started, so each one is kept for the Gateways with `gateway_ports`, and the Service in front maps it to the same number. A listener on a port that is not kept is not accepted, with `PortUnavailable` and what to add in its status. Changing `gateway_ports` needs a restart; a route that comes or goes does not.
- **A `TCPRoute` or a `UDPRoute`** sends what arrives on its listener to the ready pods of its Services. It has one rule: there is nothing to tell one connection from another by. A listener goes to one route, the oldest that names it, and a later one is told so in its status.
- **A `TLS` listener** takes `TLSRoute`s, which say the host names they are for. With `mode: Passthrough` the TLS goes to the pods unread (`tls passthrough`). With `Terminate` it ends at the proxy, with the certificate of `certificateRefs` or one the proxy obtains itself, as for an HTTPS listener.
- **These kinds are asked for only when `gateway_ports` is set**, and a cluster whose Gateway API has none of a kind is served without it, which the log says. The roles in the file below cover them.
- **It needs permission.** [deploy/kubernetes-gateway.yaml](deploy/kubernetes-gateway.yaml) has the class, the service account and the roles.

## Development

```sh
cargo test          # unit tests, plus integration tests that run the real binary
cargo nextest run   # the same tests side by side, where cargo-nextest is installed
cargo build --profile quick    # optimised, in a fraction of the release build's time: to try a change, not to measure it
tools/optimised-build.sh       # the binary as the image has it: built twice, the second time for the traffic of tests/train.rs
tests/pebble.sh     # certificate issuance against a local Pebble server (needs Docker)
PORTEN_LAST_RELEASE=<binary> cargo test --test versions -- --ignored   # this build and the last release take over from each other
bench/run.sh        # Porten next to nginx, Caddy and HAProxy under the same load (needs Docker), see bench/README.md
```

The integration tests use the `openssl` command to inspect served certificates.

How to report a bug, and how a change gets in, is in [CONTRIBUTING.md](CONTRIBUTING.md).

The image's binary is built with profile-guided optimisation, as a release's are for x86-64 and 64-bit ARM; the one for 32-bit ARM is not, since no machine that builds a release can run it. A first build counts what it does while `tests/train.rs` sends it every kind of traffic a proxy sees, and the second is compiled with those counts, which makes a request cost a fifth to a quarter less CPU. Only what the training does counts as worth being fast: when a kind of traffic that matters is added to the proxy, add it there too. `cargo build --release` builds the same proxy without this, and so does `docker build --build-arg OPTIMISED=no .`.

## Security

How to report a hole, and what counts as one, is in [SECURITY.md](SECURITY.md).

## Licence

Porten is licensed under the [Apache License, Version 2.0](LICENSE).

The crates under `crates/` are based on [Pingora](https://github.com/cloudflare/pingora) 0.9.1, copyright Cloudflare, Inc., under the same licence. They were taken over and changed, and are kept up as Porten's own: [FORK.md](FORK.md) says what came from where. The crates under `vendor/` are other projects' work, changed, each under its own licence: see [vendor/README.md](vendor/README.md).
