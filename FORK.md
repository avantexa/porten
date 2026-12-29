# The code that was Pingora's

The crates under `crates/` began as [Pingora](https://github.com/cloudflare/pingora) 0.9.1, Cloudflare's framework for network services, which Porten was built on as a dependency until December 2026. They are now Porten's own code: nothing is fetched from Pingora when Porten is built, and what changes in them changes here. This file says where the code came from, what has been done to it, and how it is kept up with what Pingora does next.

Pingora is licensed under the Apache License, Version 2.0, as Porten is, and is copyright Cloudflare, Inc. Every source file that came with Cloudflare's notice keeps it at its top, followed by a line saying that the file was changed for Porten; five small files came without a notice and have none. Each crate's `Cargo.toml` says in its first line that it was changed. A copy of the licence is in each crate's directory and at the top of the repository. Pingora has no `NOTICE` file, so there is none to carry.

## Where it came from

- **Repository:** `https://github.com/cloudflare/pingora`
- **Tag:** `0.9.1`, commit `f86ffda5d3ae5c3baf5125682138b33b26c01b08`
- **Taken:** the fourteen crates Porten was built with, each crate's directory as the repository has it, tests included. Their `src/` was, file for file, what crates.io published as 0.9.1.
- **Not taken:** `pingora-openssl`, `pingora-boringssl`, `pingora-s2n`, `pingora-limits`, `pingora-memory-cache`, `pingora-prometheus`, `pingora-foundations`, `tinyufo`, and the user guide in `docs/`. (`pingora-http-parser`, which Pingora's main branch has now, did not exist at this tag.)

The take-over began with that copy and nothing else, so what differs between `crates/` and those directories at that tag (with the names below in mind) is everything Porten has done to it. It was done before Porten was published, and the history of that time is not in this repository: a commit of Porten's own that is named below and cannot be found here is of that time, and the text beside it says what it did.

## Names

The crates were renamed mechanically, so that a commit of Pingora's can be brought here by renaming it the same way, which `tools/upstream.sh patch <sha>` does.

| Pingora | Here |
| --- | --- |
| `pingora-cache`, `pingora-core`, `pingora-error`, `pingora-header-serde`, `pingora-http`, `pingora-load-balancing`, `pingora-lru`, `pingora-pool`, `pingora-proxy`, `pingora-runtime`, `pingora-rustls`, `pingora-timeout` | `porten-` in place of `pingora-`, in `crates/` |
| `pingora_core::` and the like, in code | `porten_core::` and the like |
| `pingora`, the crate that gathers the others | `porten-base` (`porten_base::` in code) |
| `pingora-ketama` | taken as `porten-ketama`, then removed (below) |

After the rename the code was formatted with rustfmt, since names of another length wrap and sort otherwise. Comments and strings that speak of Pingora were left as they are, and so were URLs; a string that held a crate's name was renamed with it, which is a socket path and a service name in the tests of `porten-proxy` and nothing in what is built. The crates keep the version `0.9.1` as a reminder of where they started; they are not published.

## What was removed

Porten is built with rustls, for Linux and other Unix systems. What it never built is gone:

- the examples and benchmarks of every crate, and the keys and certificates that only they or the removed backends used;
- the OpenSSL, BoringSSL and s2n TLS backends (features `openssl`, `boringssl`, `s2n`, `openssl_derived`);
- everything for Windows;
- Sentry (`sentry`), the dial9 runtime telemetry (`dial9`, `dial9-worker-s3`, `dial9-cpu-profiling`), the patched HTTP/1 parser (`patched_http1`), and pre-TLS connection filtering (`connection_filter`). Its no-op stand-in went later, with the functions nothing names (below).

Each crate's `rust-version` is gone too: as members of Porten's workspace they are built with the Rust the proxy is built with, and a `rust-version` on any member would hold back the versions cargo picks for every dependency in `Cargo.lock`.

Removing them changed nothing that is built: each crate, as the compiler sees it once `cfg` and macros are resolved, was the same before and after, on macOS and on Linux.

A commit of Pingora's that touches only these needs nothing here.

### Removed since, because nothing used it

Each of these was built, but nothing in the proxy or in the other crates referred to it (December 2026):

- **`porten-ketama`**, the crate for Ketama consistent hashing, with its features `v2` and `heap-prof`, and the selection built on it in `porten-load-balancing` (`selection::consistent`: `Consistent`, `KetamaHashing`, and the feature `v2`). Porten picks its upstream itself, and takes from `porten-load-balancing` the list of backends, their discovery and their health.
- **The cargo features of every crate.** `rustls`, `any_tls`, `proxy`, `lb`, `cache` and `upstream_modules` were always on and are now simply there. `trace` (the cache's spans handed to `cf_rustracing`), `time` and `document-features` were never on and are gone, and so is the build without TLS (`protocols/tls/noop_tls`). The cache still calls its tracing, on stand-ins that do nothing (`porten-cache/src/trace.rs`).
- **`porten-cache`'s `put` module** (a cache filled by PUT requests).
- **The asynchronous LRU**: `async_lru` in `porten-lru`, and the eviction manager on it in `porten-cache` (`eviction::async_lru`). Porten evicts with `eviction::lru`.
- **`porten-proxy`'s `subrequest::pipe`** (a subrequest fed from a saved body).
- **The binary that trains a compression dictionary** for cached headers (`porten-header-serde`, `trainer`).
- **What only those used:** `PreparedSubrequest` and `SubrequestSpawner::create_subrequest` in `porten-proxy`, `save_shards_async` and `LinkedList::peek_mut` in `porten-lru`.

With them went the dependencies that only they had: `Cargo.lock` is 38 packages shorter.

Two checks say that the proxy is the same without them:

- **For the features:** each crate, as the compiler sees it once `cfg` and macros are resolved (the library, the library with its unit tests, and each integration test), is the same before and after, but for reworded documentation comments and the line numbers of tests.
- **For everything:** the names in the proxy's binary are the same before and after. `tools/symbols.sh` prints them.

The second check found one thing. Gzip's CRC-32 is computed by `crc32fast`, which uses the processor's carry-less multiply only with its `std` feature. That feature was on because `porten-ketama` depended on `crc32fast`, and for no other reason: without Ketama the checksum would have been the table one. The proxy and `porten-core` now ask `flate2` for `runtime_detection`, which turns it on.

### Removed since, though the binary held it

These were linked into the proxy, and nothing they did had an effect there (December 2026). The proxy takes over from a running one in its own way and has its own command line and config; it does not put itself in the background at all, which is left to whatever runs it.

- **Pingora's own way of upgrading** (`porten-core`, `server/transfer_fd`): on `SIGQUIT` a server sent its listening sockets over a Unix socket to a process started with `--upgrade`, which took them there. With it went `upgrade_sock` and `upgrade_sock_connect_accept_max_retries` of the configuration, the phases `GracefulUpgradeTransferringFds` and `GracefulUpgradeCloseTimeout`, `ShutdownSignal::GracefulUpgrade`, and the closing of inherited sockets that no service claims (`Fds::close_unclaimed`, `Service::listen_addresses`, `Listeners::addresses`). The table of sockets by address is still there, as `server/fds`: Porten fills it itself, for a proxy that takes over (`src/takeover.rs`). `SIGQUIT` stops a server as `SIGTERM` does. In the proxy it had come to that already: its servers' own tables were empty, so a server went as far as finding nothing to send, and one at its start closed the unclaimed sockets of an empty table. The server's log no longer names a signal when it is told to stop.
- **Running in the background** (`server/daemon.rs`, the crate `daemonix`): forking, the pid file, the change of user and group, the working directory, the error log, and the wait for the child to be ready, with their settings in the configuration (`daemon`, `pid_file`, `user`, `group`, `working_directory`, `error_log`, `daemon_wait_for_ready` and its two timeouts). The timers' pause for the fork went with it (`porten-timeout`, `pause_for_fork`, `unpause`).
- **The command line and the YAML file** (`server/configuration`): `Opt` with `--conf`, `--daemon`, `--test`, `--upgrade` and `--nocapture`, the reading of a `ServerConf` from YAML and its writing (`serde_yaml`, which is no longer maintained), its `version`, and `validate`, which only what was read went through: nothing now refuses `max_blocking_threads: 0` (tokio panics on it) or more than 1024 buckets for the poll-time histogram, neither of which the proxy sets. A `ServerConf` is made in code, and `Server::new(conf)` takes it: Pingora's `Server::new(opt)` and `Server::new_with_opt_and_conf` are gone, with `Server::options`, `prelude::Opt` and `ServerConf::{new, new_with_opt_override, load_yaml_with_opt_override, merge_with_opt}`. The crates' tests that read `tests/pingora_conf.yaml` now say the same two settings in code.

`Cargo.lock` is 3 packages shorter (`daemonix`, `serde_yaml`, `unsafe-libyaml`). `porten-core` no longer depends on `clap` or `serde`, `porten-runtime` not on `serde` (`RuntimeMetricsPollTimeHistogramScale` is no longer read from a file), and `porten-proxy` not on `clap`, nor on `serde` for its tests, which did not use it. `ryu` stays in `Cargo.lock` for another crate and is no longer built into the proxy.

How it was checked: the names that left the proxy's binary (`tools/symbols.sh`, before and after) are those of the parts above and of what the standard library made for them, and the only new ones are the table of sockets under its new path and `Server::new`.

A commit of Pingora's that touches only what is listed here needs nothing here.

### Removed since: protocols of the application's own

Pingora lets an application bring a protocol that is neither HTTP/1.1 nor HTTP/2, on either side. Porten uses half of that: HTTP/3 comes in from clients as a custom session (`protocols/http/custom/server.rs`, and `src/http3.rs` in the proxy), and that half stays. The rest went (December 2026):

- **Custom upstreams**: the connector and the session an application gave for them (`connectors/http/custom`, `protocols/http/custom/client.rs`), which `Connector`, `HttpSession`, `HttpProxy` and `HttpHealthCheck` carried as a type parameter that was always the empty one, and the third way through the proxy, beside the ones for HTTP/1.1 and HTTP/2 (`porten-proxy`, `proxy_custom.rs`, with its three tests of the cache's predictor on that way). `HttpHealthCheck::new_custom` went; `set_connector` does what it did.
- **A connection handed to the application**: `HttpServerApp::process_custom_session`, `HttpServerOptions::force_custom`, `ProcessCustomSession`, and the two ways to set it and a custom connector, `http_proxy_service_with_name_custom` and `ProxyServiceBuilder`. Nothing used the builder, and it was the only caller of a service's override of the runtime's options, which went with it (`Service::set_runtime_opts_override`, `RuntimeOptsOverride`, and `runtime_opts_override` of the services' trait): every service runs with the server's options, as it did.
- **Messages beside the requests**: `CustomMessageWrite`, the five methods for them of the custom session's trait (`finish_custom`, and taking and restoring the reader and the writer), `ProxyHttp::custom_forwarding`, `downstream_custom_message_proxy_filter` and `upstream_custom_message_proxy_filter`, `Session::downstream_custom_message`, and the two arms for them in each of the proxy's loops (`proxy_handle_downstream`, `bidirection_down_to_up`). HTTP/3 gave neither a reader nor a writer, so the arms were never on.
- **A custom ALPN**: `ALPN::Custom` and `CustomALPN`. A listener or a peer is given its protocols as an `ALPN`, which is `h2`, `http/1.1` or both, so nothing else can be agreed on, and `selected_alpn_proto` answers `None` for anything else. For that to hold, `Acceptor::from_server_config` went too, and an `Acceptor`'s rustls acceptor is no longer a public field: either gave a listener a rustls configuration with whatever protocols that had, and nothing used them. With them left in, another protocol agreed on that way would have been spoken as HTTP/1.1, where it was handed to the application before.
- **The gRPC-web bridge** (`modules/http/grpc_web.rs`, `protocols/http/bridge`), a module that turned gRPC-web requests into gRPC ones. The proxy never registered it, and the binary did not hold it.
- **What only those used**: `BodyWrite`, `is_informational_except_101`, `drain_custom_messages`, `CUSTOM_MESSAGE_QUEUE_SIZE`, the macro `custom_session!`, and `as_custom` and `as_custom_mut` of both kinds of session. The proxy no longer names `futures-core` among its dependencies, nor `porten-core` `tokio-stream` outside its tests.

Twenty tests went, each of a part above: the eight of the gRPC-web bridge, the three of the cache's predictor on the custom way, `test_custom_client_custom_upstream` and `test_custom_client_non_custom_upstream`, `custom_session_shutdown_signals_an_incomplete_message` of a custom upstream's session (the one of that name for a custom client's session stays), the four of `CustomALPN`'s refusals, `peers_with_different_custom_alpns_do_not_share_connections` and `test_from_server_config_handshake`.

One test was made over: `test_refused_certificate_is_invalid_cert` (`connectors/http/mod.rs`) used a custom ALPN for a server and a client with no protocol in common. Its server now speaks HTTP/2 only and its second client HTTP/1.1 only. It fails with either of the two error types swapped.

`Cargo.lock` has the same packages; the proxy's own entry in it is one line shorter (`futures-core`).

How it was checked: the names in the proxy's binary before and after (`tools/symbols.sh`). Once the names that only lost the type parameter are matched, 667 left and 2 are new. Those that left are of the parts above and of what the standard library, tokio and futures made for them: the channels of messages, the join of four of the custom way, the override of the runtime's options, and one closure in each function that asked about a custom protocol. The 2 new ones are the drop code of the two loops' `select!`, which wait on two things fewer.

One thing does change in those two loops, in timing only. A `select!` that is not `biased` starts at a branch picked at random among all it declares, those switched off included, and goes on in order from there. With two branches fewer, which were always off, the order in which the ones left are first asked is spread differently: every order was possible before and is now, and how often each comes is not the same.

A commit of Pingora's that touches only what is listed here needs nothing here. One that touches the proxy's loops for HTTP/1.1 or HTTP/2 is ported without what it does for the messages.

### Removed since: what the proxy never turns on, and functions nothing names

A last pass, below the level of whole parts (December 2026). Five things went:

- **Subrequests of the application's own.** The cache makes a subrequest to bring a stale copy up to date in the background (`stale-while-revalidate`), and that stays with all it runs on. What let an application make its own went: `ProxyHttp::allow_spawning_subrequest`, `Session::subrequest_spawner`, a context of the application's on a subrequest (`UserCtx`, `user_ctx`, `user_ctx_mut`), and the choice of a subrequest that waits for a body (`subrequest::BodyMode`): the cache's never has one, so its request's body headers are always cleared, as they were.
- **A value carried from one request to the next on a connection**: `ProxyHttp::persist_connection_context` and `on_connection_reuse`, the place for it in `HttpPersistentSettings` (`set_user_context`, `take_user_context`) and in a session (`set_connection_user_context`, `take_connection_user_context`). A request that left its connection open asked the first hook once, and it always answered nothing.
- **Pools of threads for connecting and for TLS handshakes** (`offload.rs`): `ConnectorOptions::offload_threadpool`, `TlsSettings::set_offload_threadpool` and `set_offload_threadpool_from_server_conf`, the four settings of `ServerConf` for them with their two accessors, and `TimingDigest::offload_wait_duration`. Porten runs one worker of one thread to a core and set none of them, so a connection was always made, and a handshake always done, on the worker's own thread, as now.
- **Bootstrap as a service** (`Server::bootstrap_as_a_service`, `BootstrapService`): Porten calls `bootstrap()` itself.
- **Thirty-seven functions that nothing names**: neither binary of the proxy holds them (Linux and macOS), and no line of the tree names them but their own, tests included. In `porten-cache`: `has_key`, `get_shard_for_key`, `request_cacheable`, `get_shard_at_idx`, `hash_u8`, `primary_key`, `unwrap_meta`, `storage_type_is`, `set_cache_lock`, `enable_tracing` (and `CacheTraceCTX::enable`, which only it called), `spawn_async_purge`, `response_header_mut`, `add_owned_name_value`. In `porten-core`: `adjust_preserve_etag`, `adjust_algorithm_preserve_etag`, `as_subrequest`, `poll_read_response_header`, `poll_read_response_body`, `poll_read_body_bytes`, `take_response_body_writer`, `peer_certificate_der`, `set_connection_filter` (with `ConnectionFilter` and `AcceptAllFilter`, the stand-ins left of a cargo feature that went), `deny_upgrades`, `new_proxy`, `new_mtls`, `get_value`, `get_organization_serial`. In `porten-error`: `new_code`, `new_str`, `err_up`, `err_down`, `reason_str`, `source_str`. And `uri_file_extension` (`porten-http`), `set_backend_summary` (`porten-load-balancing`), `metrics_opts` (`porten-runtime`), `is_process_shutting_down` (`porten-proxy`). The last was the only reader of the shutdown flag a session carried, so the flag left the session: a request no longer copies it. The proxy's own flag, which decides whether a connection is kept, stays.

Nine tests went, each of a part above: one of the value carried between requests in the settings and two in a session, three of the pools (`test_connect_with_offload_timing`, `test_conn_timeout_with_offload`, `test_listen_tls_with_offload`) and two of their settings, and `test_bootstrap_waits_for_dependencies` with its file. `test_persistent_settings_no_user_context_by_default` stays as `test_persistent_settings_carry_the_keepalive`, with what it checks of the keepalive.

What was looked at and left in:

- **Purge by a request** (`ProxyHttp::is_purge`, `purge_action`, `purge_response_filter`, `proxy_purge.rs`). The proxy does not turn it on, but taking one address out of the cache is something it may come to offer, and this is the way to.
- **Settings the proxy leaves at their default** that the code reads (`max_retries`, `ca_file`, the addresses to bind to, the blocking threads, the timer threshold, tokio's poll-time histogram).
- **Functions only tests name** (58), such as `selector_generation` or `registered_waiters`: most are how a test sees inside something the proxy does use.
- **The rest of what the binary does not hold** (some 220 functions): each is named by another function, so they go, if at all, with the part they belong to.

How it was checked: the names in the proxy's binary before and after (`tools/symbols.sh`), 134,176 and 133,430 on macOS. 746 left and none is new. Of those that left, 734 are of the pools: the pools themselves, a second copy of connecting and of the handshake made to run on one, and the tokio tasks and channels for them. The other 12 are the two hooks of the value between requests with the places it was kept (8), and the subrequest's choices (4). The thirty-seven functions and the bootstrap service were in neither list.

A commit of Pingora's that touches only what is listed here needs nothing here.

## What Porten changed

These were Porten's patches to `pingora-core` and `pingora-proxy` while it still depended on them. They are commit `e4ece49`.

`porten-core`:

- **TLS handed to the kernel:** a setting that lets a connection's TLS secrets be taken out of rustls, and a way to take the rustls stream out of the TLS stream (`protocols/tls/rustls/stream.rs`, `listeners/tls/rustls/mod.rs`). With them a WebSocket over TLS is given to the kernel and handed to another process.
- **HTTP/2 answers without a body** (to HEAD, a 204 or a 304) end with their header (`protocols/http/v2/server.rs`).
- **Upstream connections kept in a list of the connector's own** (`connectors/mod.rs`, `Kept`), in place of `porten-pool`'s pool, which spent a task, a timer and a hand-over between tasks on each connection put back.
- **A read timeout for the body of an HTTP/2 request** (`protocols/http/v2/server.rs`).
- **Admission:** a service asked about each connection as it is accepted, in the loop that accepts (`services/listening.rs`, `Admission`).
- **A client that resets an HTTP/2 stream** while its answer is written is told of with the reason it gave (`protocols/http/v2/server.rs`).
- **A question at the end of a graceful shutdown's grace period** (`server/mod.rs`, `STAY`): whether to wait before the runtimes are ended.
- **The TLS versions, cipher suites and key exchanges of a listener** (`listeners/tls/rustls/mod.rs`, `TlsSettings::set_crypto`).
- **The read that ends a body handed on without a copy** (`protocols/http/v1/body.rs`, `take_body_bytes`).
- **Header names of HTTP/1 heads not kept as they came unless asked** (`protocols/http/v1/mod.rs`, `keep_header_case`).
- **A request's head and a body of the length it says in one write** (`protocols/http/v1/client.rs`, `write_request_header_and_body`).
- **A body read past the retry buffer's limit given back** (`protocols/http/body_buffer.rs`, `FixedBuffer::restore`, and `restore_retry_buffer` on each session).
- **Two commits of Pingora's main branch** that 0.9.1 does not have: `f8ecae9` and `8b91e00`, in the table below.

`porten-proxy`:

- **A direct way for a request without a body to an HTTP/1 upstream** (`proxy_h1.rs`, `proxy_1to1_direct`): one loop that sends, reads the response and writes it on, where Pingora joins two halves with two pipes for every request. It runs after the same header checks as the way it replaces.
- **A small request body that has all arrived goes with its head** (`proxy_h1.rs`, `whole_small_body`): it is read and run through the body filters before the head is written, the head says the length of what the filters gave (a `Content-Length`, whatever framing the request or a filter had), and the answer is taken the direct way. Pingora sends every body as it comes, chunked where the head has no length. A body still on its way goes as Pingora sends it.

Since the take-over:

- two lints of the current Rust (`de880f4`);
- **the TCP socket of a connection** (`porten-core`, `protocols/l4/stream.rs`, `Stream::as_tcp`), for the close that waits on a client that still sends (`494dcb2`, `src/linger.rs` of the proxy);
- **fewer allocations for a request** (`0f1fb5c` to `7d433b2`). A commit of Pingora that touches one of these is ported by hand:
  - the hooks of `ProxyHttp` (`porten-proxy`, `proxy_trait.rs`) and `HttpServerApp::process_new_http` (`porten-core`, `apps/mod.rs`) are plain functions that give a future, where `async_trait` made a box for every call; an implementation still writes `async fn`, without `#[async_trait]`. `ProxyHttp` is `Send + Sync`, and its `CTX` too wherever a hook is called;
  - the header and body filters of `HttpModule` and `HttpModuleCtx` (`porten-core`, `modules/http/mod.rs`) are not `async`: none of them waited for anything;
  - a timeout's timer is the one box it was given (`porten-timeout`, `lib.rs`);
  - a header line is set with its parsed name at hand (`porten-http`, `IntoCaseHeaderName::header_name`, a pair of the name as written and the `HeaderName`);
  - the state of a body being written is part of its writer (`porten-core`, `protocols/http/v1/body.rs`, `send_body_state`), and the buffer of a response's head is as long as the head (`protocols/http/v1/server.rs`, `resp_header_wire_len`), where it was 4 KiB;
  - a new connection to an upstream is made in a box of its own (`porten-core`, `connectors/mod.rs`, `new_stream`), so that a request on a kept one does not carry the room for it; `HttpPeer::new_from_sockaddr` is public;
  - the HTTP/1 loop of `ServerApp::process_new` (`apps/mod.rs`) waits for a request in one place.
- **a head is parsed without clearing the room for its lines first** (`porten-core`, `protocols/http/v1/common.rs`, `header_room`, `HeaderRefs`, `may_be_whole`; `server.rs`, `read_request`; `client.rs`, `read_response`). A commit of Pingora that touches the two loops is ported by hand:
  - httparse is given room it has not written to (`parse_with_uninit_headers`), where 256 places, 8 KiB, were cleared each time a head was looked at, for a request and for a response; where the lines are is kept on the stack, not in a `Vec`. hyper and actix-http give httparse such room;
  - a request's head that was not whole is parsed again only when an empty line has come since; the first piece is parsed as it was. hyper reads a head this way (`is_complete_fast`). Two things follow for a head that comes in pieces, and none for one that comes whole:
    - what is wrong with it is found when its end has come, where it was found with the piece that held it. A head that is wrong and never ends is not answered for that: the proxy's own limit on a head (`src/head.rs`, 64 KiB and 10 s) ends it, with a 431 or a 408 where it was a 400;
    - a request line with a space in its target is refused wherever it is cut: by the first piece if that shows it, and otherwise when the head's end has come (see below: such a line is no longer escaped).
- **a stream of HTTP/2 is served from a box** (`porten-core`, `apps/mod.rs`, where `process_new` spawns a task for a stream). A task of tokio holds its future and its output in one place, as large as the larger, and writes that place whole when the task is made, when it ends and when its output is taken: some seven copies of a few kilobytes for each stream. Of a box it copies a pointer. HTTP/3's streams were served so already (`src/http3.rs`);
- **what a worker does first** (`porten-runtime`, `at_worker_start`, given again by `porten-core` as `server::at_worker_start`): a function that every thread of a `NoStealRuntime` calls before it runs anything, with the runtime's name and the runtime that the thread runs; one for the process (`tests/a_worker_does_first_what_it_was_told.rs` of the crate). The proxy uses it to let the threads that serve connections, and no other thread, keep freed blocks of memory (`src/blocks.rs`).
- **fewer copies of what a request carries.** A commit of Pingora that touches one of these is ported by hand:
  - the head of an upstream's answer is handed on, not copied (`porten-core`, `protocols/http/v1/client.rs`, `hand_on_resp_header`, `HandedOn`): `read_response_task` gave a copy of the head and kept the head, for the questions asked of it later: the status, the version, whether the connection is kept and for how long. It now gives the head and keeps the answers to those. After it `resp_header()` is `None`; `read_response` and `read_response_header` keep the head as they did, and so does `read_resp_header_parts`, for a CONNECT;
  - a whole body goes with its head in the pieces it is held in (`protocols/http/v1/client.rs`, `write_request_header_and_body`, which takes `&[Bytes]`; `protocols/http/body_buffer.rs`, `FixedBuffer::pieces`; `retry_buffer_pieces` on each session; `porten-proxy`, `proxy_h1.rs`, `whole_small_body`): the retry buffer's pieces were joined into one block for it, a copy of every upload that came in more than one piece, as each does over HTTP/2. Each piece is run through the body filters, as when it is sent as it comes;
  - the end of an HTTP/2 request is remembered once seen (`protocols/http/v2/server.rs`, `request_ended`): `is_body_done` and `is_body_empty` asked h2 each time, which takes the connection's lock, several times a request.
- **small lists held in place** (`smallvec`, which the tree had already through its dependencies). Each was a `Vec`, a block of memory for every request; a commit of Pingora that touches one of these is ported by hand:
  - a connection's timings, one each for TCP and TLS (`porten-core`, `protocols/digest.rs`, `Timings`, which `GetTimingDigest::get_timing_digest` gives and `Digest::timing_digest` is);
  - the contexts of a request's modules (`modules/http/mod.rs`, `Contexts`);
  - the codings a request accepts (`protocols/http/compression/mod.rs`, `Accepted`), and `ResponseCompressionCtx::accept_only`, which is told the one coding in place of reading a request for it.
- **a session says whether it holds bytes of the client's beyond the head** (`porten-core`, `protocols/http/v1/server.rs`, `holds_client_bytes`), which the proxy asks before it takes a connection from Pingora for a WebSocket: a head that came behind another request is read with what followed it, which the proxy's own count of what came after the head does not see.
- **a chunk's line is read as RFC 9112 writes it** (`porten-core`, `protocols/http/v1/body.rs`, `parse_chunk_size`, in place of httparse's function of that name, for requests and for answers): one to 16 hex digits, space or tab, and after a `;` an extension of visible characters, spaces and tabs, to a CR and LF. httparse took any byte in an extension, a LF too, and a line with no digits as the last chunk; a proxy in front that reads those otherwise parts the body differently, which is how a request is smuggled. An upstream that writes such a line has its answer cut there, as an invalid chunk, where it ended as complete before. A commit of Pingora that touches `parse_chunked_buf` is ported by hand.
- **`chunked` is the one transfer coding a request may name, and once** (`porten-core`, `protocols/http/v1/server.rs`, `validate_request`, with `is_chunked_alone` in `common.rs`; `porten-proxy`, `lib.rs`, where a head that was refused with a status of its own is answered with it). Pingora took any list that ended in `chunked` for `chunked`, and wrote `chunked` to the upstream: `gzip, chunked` sent the body on compressed with no word of it, and `chunked, chunked` and `, chunked` were read as one `chunked` where whoever stands in front may have read them otherwise. Such a request is answered `501` (RFC 9112, section 6.1), as nginx and Caddy answer it; a list that does not end in `chunked` is answered `400`, as it was. `test_h1_upstream_normalizes_transfer_coding_to_chunked_when_sanitizing` (`porten-proxy`, `tests/test_upstream.rs`) sent `gzip, chunked` and now sends `Chunked`; `test_h1_refuses_a_transfer_coding_beside_chunked` is new; `test_request_multiple_transfer_encoding_headers` (`porten-core`, `v1/server.rs`), which had `gzip` on one line and `chunked` on the next, now expects the 501.
- **a client that agreed on HTTP/2 has a limit on beginning it** (`porten-core`, `apps/mod.rs`: `HttpServerOptions::h2_preface_timeout` around `server::handshake`): without it one that finished its TLS handshake with ALPN `h2` and sent no preface, or part of one, was waited for without end.
- **HTTP/2 requests taken back by their client** (`porten-core`, `protocols/http/v2/server.rs`, `accept_downstream_sessions`): no more sessions in flight than the connection may have streams (`ActiveSessions::is_full`; while full the connection is driven with `poll_closed` and nothing is accepted), a stream already reset when it is accepted is not served, and a connection is closed with `ENHANCE_YOUR_CALM` when the requests reset within a second, before an answer began, are half of all it asked and at least 250 (`too_many_early_resets`, counted in `Drop for HttpSession`). Pingora has none of this: a stream that is reset stops counting in h2 while its task runs on (CVE-2023-44487 past h2's own limit).
- **a request can ask that its connection ends** (`porten-core`, `protocols/http/server.rs`, `Session::leave_after_answer`): HTTP/1.1 is not kept alive; over HTTP/2 (`protocols/http/v2/server.rs`, `HttpSession::leave_after_answer`, `ActiveSessions::leave`) the accept loop does what it does at a shutdown, a GOAWAY, what was asked is answered and nothing new is taken. h2 goes on taking requests until the client acknowledges, and nothing ends a connection that the client leaves open, so one that was told to go is closed once it is idle for ten seconds (`LEFT_IDLE`), and with `ENHANCE_YOUR_CALM` after 128 more requests (`LEFT`), not counting those of the first second, which it sent before it heard (`LEFT_HEARD`). The proxy asks it for a banned client that keeps coming, so that its next request needs a connection, which is closed before its handshake (`src/shut.rs`).
- **a timer does not fire before its time** (`porten-timeout`, `timer.rs`, `From<Duration> for Time`): a time was cut down to the millisecond before it was rounded up to the step of ten, so one a part of a millisecond past a step stayed on it and its timer fired up to a millisecond early. A part of a millisecond now counts as a whole one. `test_timer_manager`, which takes a second to be a second, failed for it once in CI; with the timer asked for nine tenths of a millisecond into a step it failed 22 times of 360, and not once of 720 since.
- **an idle HTTP/2 connection goes when room is needed for another** (`porten-core`, `protocols/http/v2/server.rs`, `accept_downstream_sessions_or_go`, and `apps/mod.rs`, `HttpServerOptions::h2_asked_to_go`): while nothing is in flight the accept loop holds a future of the application's that is done when the connection is to go; it then sends a GOAWAY with no error (`abrupt_shutdown`, after the stream it looked for was not there, so the frame names the last one served), gives the client a second to take it and closes; not as at a shutdown, which would give the room back a round trip later than whoever needs it waits. One whose last answer h2 still holds for a slow client (`has_streams`) is not idle and stays, for `ON_ITS_WAY` (10 s) from when it was first asked so: a client that has not taken it all by then is not waited for, and a request that was taken back as it was made begins no new ten seconds. The idle timeout and this share one future (`left_idle`), since the sessions tell one waiter that the last of them is over. The proxy gives it its list of idle connections (`src/limits.rs`, `asked_to_go`): before, an HTTP/2 connection was on none, and kept its place until `idle_timeout` while new connections were turned away. `test_h2_idle_connection_goes_when_asked_to`, `test_h2_connection_with_an_answer_on_its_way_is_not_asked_to_go`.
- **a server says nothing of its own starting and stopping** (`porten-core`, `server/mod.rs`, `server/bootstrap_services.rs`, and `services/listening.rs` for a listener that shuts down): what Pingora logs there at `info` is `debug` here, which the proxy does not show. The proxy runs a server for every worker, so each line came once for each of them: some ninety lines for a start with sixteen workers, and as many for a stop. The proxy says in a line of its own what it listens on and that it was told to stop (`src/stop.rs`).
- **a request can be refused before anything was done with it** (`porten-core`, `protocols/http/server.rs`, `Session::refuse`): `REFUSED_STREAM` over HTTP/2, and a custom session is given that code for its own word (HTTP/3's `H3_REQUEST_REJECTED`, `src/http3.rs`). The proxy says it to a request that finds no file for its upstream (`src/drain.rs`), which it dropped before: that reset the stream with `CANCEL`, an error to a browser, where what is refused is asked again. A stream that this end resets after its client took it back stays the client's doing (`protocols/http/v2/server.rs`, `shutdown_with_reason`): it is counted with those taken back early, where a refusal would have hidden it from that count.
- **a connection keeps what was made of its first bytes** (`porten-core`, `protocols/digest.rs`, `SocketDigest::hello`): a number that the hook before TLS sets and the requests of the connection read. The proxy keeps its fingerprint of the ClientHello there (`src/hello.rs`).
- **the tasks of a turn are filtered where they are** (`porten-proxy`, `proxy_h1.rs`, `filter_and_write_tasks`): each is taken from the list, filtered and put back, where a second list was made for every turn of a response.
- **a request line with a space or a control byte in its target is refused** (`porten-core`, `protocols/http/v1/server.rs`, `read_request`). Pingora wrote such a byte as its escape and read the line again (`escape_illegal_request_line`): `GET /a b HTTP/1.1` was passed on as `/a%20b`, and a line with a second space before the version as `/a%20`; with one after the method the crate read `%20/a`, which the proxy refused for asking for no path. RFC 9112 (section 3) asks for a 400 and says not to correct the line, since whoever stands in front of the proxy may have read it otherwise; nginx, HAProxy and Caddy refuse it. With the escape went its regular expression, the suffix it set aside while it wrote the line anew, the crate `percent-encoding` for `porten-core`, a helper that one of its tests alone used (`HttpSession::get_body`), and its tests (`read_with_illegal`, here and for a subrequest in `protocols/http/subrequest/server.rs`, `escape_illegal`, `escaped_uri_pipeline_does_not_copy_following_requests`, `escaped_uri_with_bare_lf_keeps_all_pipelined_bytes`, `read_in_pieces_with_a_line_to_escape_keeps_the_body`); `read_cut_anywhere_with_a_space_in_the_target` and `a_target_with_a_space_or_a_control_byte_is_refused` say what holds now, and `a_head_with_bare_lf_keeps_what_follows_it` keeps what two of the removed tests showed beside the escape. A commit of Pingora that touches the escape is not needed.

## The tests

The crates came with Pingora's tests, which Porten had never run while it took the crates from crates.io, where they are left out. CI runs them after the proxy's own:

```
tools/crates-test.sh
tools/crates-test.sh -p porten-proxy --test test_upstream small_body
```

The crates have no cargo features: there is one way to build them, and the script only keeps the proxy out of the run.

- **They need OpenResty** on the `PATH`, as the upstream of `porten-proxy`'s tests (`tools/openresty.sh` installs it on Debian), and they listen on fixed ports (6145 to 6161, some from 7103 to 7779, and OpenResty on 8000, 8001 and 8443 to 8446): one run at a time on a machine, and not beside the proxy's own tests. The certificate of that upstream is `server.crt` as committed: Pingora copied the one of the TLS backend in use over it at each run, which left the tree changed.
- **Some need the Internet:** tests of the connectors in `porten-core` ask `1.1.1.1` and `one.one.one.one` for a page.

Five of them failed on the first run, each because of a change of Porten's above, and none because of a fault: Pingora 0.9.1 passes all five. They were changed with the take-over:

- **`test_reuse_rejects_fd_mismatch`** (`porten-core`): a kept connection is matched to its address without asking the peer when it was put back within the last second. The test now shows both: reused at once, refused after that second.
- **Four tests of a request body's framing** (`porten-proxy`, `tests/test_upstream.rs`: `..synthesizes_chunked_when_content_length_is_nominated`, `..synthesizes_chunked_after_filter_removes_framing`, `..finishes_chunked_body_when_filter_discards_body`, `..not_reused_after_request_body_finish_error`): they sent a five-byte body with its head, which Porten sends under a `Content-Length` of its own. They now send the body once the upstream has the head, so that it goes Pingora's way, and assert what they did. Beside each is a test named `..small_body..` that says what becomes of the body that is there: it reads all that the upstream is sent, so that a body sent twice or bytes after it would fail it.

Four more were changed because they failed, in CI or in a run of the crates' tests, and were at fault themselves:

- **`test_rx_timestamp`** (`porten-core`, `protocols/l4/stream.rs`): the kernel turns receive timestamps on for the whole machine when the first socket asks for them, from a work queue, and what arrives before that has none. The test slept 100 microseconds and read once. Where another socket has timestamps on already, as on most machines with a time daemon, that always passes; on CI's nodes none has, and the test lost the race on its first run there. It now reads the message until one has a timestamp. On such a node the first message had none in 94 of 200 runs, and the changed test passed all 200.
- **`test_tls_check` and `test_https_check`** (`porten-load-balancing`, `health_check.rs`): they check `one.one.one.one` on the Internet with the check's own timeouts, a second to connect and a second to read. In CI the job's container is on a Docker bridge that carries 1500 bytes, inside a pod whose link carries 1450: the server's certificate comes in segments too large for the way, and the handshake takes about 3.5 seconds until the server sends smaller ones. Both tests failed there every time (15 of 15 runs in a pod set up the same way). They now give the handshake and the answer ten seconds; so changed, 35 of 35 runs passed there, in about 3.6 seconds each. The tests of `porten-core` that reach the same host set no such timeout and pass.
- **`test_bind_to_port_range_on_connect`** (`porten-core`, `connectors/l4.rs`): its mock server took one connection, the one that the test's wait for the server makes, and closed its listener 100 ms later. That resets what waits in the listener's queue and frees the two ports the test confines itself to, so a connection the test made after those 100 ms was refused, which it takes for an unexpected error (1 run in 26 of the crates' tests on the bench VMs, 2026-12-25). The listener now lives as long as the test and takes nothing: a connection that the client closes and the server neither takes nor writes to keeps its port, which is what the test counts on. Pingora's is as it was.

Two say more when they fail, and are otherwise as they were:

- **`test_cache_lock_miss_hit` and `test_cache_lock_wait_timeout`** (`porten-proxy`, `tests/test_upstream.rs`): each failed once on Linux on 2026-12-24, in two whole runs of the crates' tests, on a time it judges and did not say: the first holds the wait for the lock between 900 and 1000 ms, the second to 2200 ms at most. Neither failed again, the first in 90 runs of itself and of its binary with the machine idle, its CPUs busy and its disk busy; why is not known. They now say how long they waited: over the time points at the writer or the mock origin, under it at readers that began late.

One was changed when Ketama was removed:

- **`thread_safety::test_consistency`** (`porten-load-balancing`): it showed that backends are never seen before the selection built for them, and relied on the Ketama ring of 3000 backends taking milliseconds to build. It now builds a round-robin selection that sleeps 20 ms first. With the two steps put the wrong way round it fails every time.

A test that Porten adds or changes in these crates says so in a comment that starts with `Porten:`, as its changes in the code do.

A path of Porten's own beside Pingora's, such as the direct way above, does not get a fix that Pingora makes to the path it stands beside. Whoever ports a fix looks for such a path and asks whether it needs the fix too.

## Keeping up with Pingora

Pingora goes on, and its fixes are not Porten's until someone brings them here. Three things make that harder than waiting for a release:

- **Fixes for security reach its main branch weeks to months before an advisory names them**, as commits like any other, with nothing in the message that says so. Reading the advisories is too late: main is what to read.
- **They land in the files Porten changed most**: the HTTP/1 and HTTP/2 code of `porten-core`, and `proxy_h1.rs` and `proxy_common.rs` of `porten-proxy`.
- **`cargo audit` and the RustSec database know these crates by Pingora's names.** An advisory for `pingora-core` will not be reported for `porten-core`.

So every commit of Pingora's main branch that touches a crate taken here gets a line in the table below, saying what was done about it. So does one that touches Pingora's workspace manifest, where the versions of what the crates depend on are and from where Porten's `Cargo.toml` copied them, or `pingora-http-parser`, the HTTP/1 parser that main has moved into a crate of its own, which Porten has not taken: of that change (`5641e50`) it has the strict reading of an answer's head, with the parser it had.

- **ported**, with the commit of Porten's that did it (see [where it came from](#where-it-came-from) for those that are not in this repository); **ported in part** says which part, and why not the rest;
- **not needed**, and why: it is only in what Porten removed, it changes what Porten replaced, or it is a feature that is off unless asked for and that Porten does not ask for. Such a feature was read for what it changes when it is off, since a fix can come inside one;
- **in 0.9.1**: the release already had it;
- **open**: not looked at yet, or looked at and still to do.

`tools/upstream.sh new` lists the commits that have no line yet and fails if there are any. A scheduled job runs it every week (`.forgejo/workflows/upstream.yml`), so a red run there means Pingora has moved and someone has to read what it did. `tools/upstream.sh patch <sha>` gives a commit as a patch for this tree, with Porten's paths and names:

```
tools/upstream.sh patch 018abe0 | git apply --3way --exclude=Cargo.toml --exclude='pingora-http-parser/*' \
  --exclude='*/examples/*' --exclude='*/benches/*'
```

The first two excludes leave out what the commit does to Pingora's own workspace manifest and to `pingora-http-parser`. Those parts are in the patch under Pingora's paths, to be read and done by hand: without the excludes the first would land on Porten's own `Cargo.toml`, or stop the whole patch from applying.

A fix is ported with the tests Pingora gave it. Security fixes in `porten-core`, `porten-proxy` and `porten-http` come first.

The table starts at `702f690`, the commit that 0.9.0 was released from, where the 0.9.1 tag and main part.

| Commit | Date | What | Crates | State |
| --- | --- | --- | --- | --- |
| `018abe0` | 2026-09-11 | feat: make response filter functions asynchronous in pingora | proxy | not needed: makes three response filters `async` and changes nothing else. Porten's do not wait, and it would cost a boxed future for every piece of a body. Later commits are written against it: their call sites are done by hand |
| `6cc56b6` | 2026-09-11 | Document async response filter requirements | proxy | not needed: the documentation of `018abe0` |
| `6dad9c4` | 2026-09-11 | Parameterize custom downstream sessions | cache, core, proxy | not needed: types only. Custom downstream sessions become a type parameter of `Session`, `ProxyHttp` and the services; Porten's HTTP/3 is one, as a `Box<dyn Session>`. Later commits are written against it |
| `bfb9c1f` | 2026-09-11 | add owned HTTP test origin | proxy | not needed: test origins in Rust, in Pingora's `pingora-test-utils`, which Porten did not take; the tests here use OpenResty |
| `4487f7b` | 2026-09-11 | Abort tls offload tasks when dropped | core | not needed: the TLS handshake on other threads (`offload_threadpool`), which Porten did not set and which has gone since (the pools of threads, above) |
| `b62452f` | 2026-10-19 | Stop polling completed upgraded custom sessions | proxy | not needed: only for custom upstream sessions (`proxy_custom.rs`, the custom client), which Porten has none of |
| `5641e50` | 2026-10-19 | Add HTTP parser compatibility layer and configurable limits | cache, core, header-serde, http | ported in part (596789a): a space before a header's colon and a folded header are refused in an upstream's answer and in what the cache kept. Not the `pingora-http-parser` crate around httparse, nor the limit on the number of headers that can be set (256 stays), nor the limit on the head's size in `cache::put`, which Porten does not call |
| `62b3227` | 2026-10-19 | Expose Dial9 profiling runtime options | base, core, runtime | not needed: only in what Porten removed (dial9) |
| `81463f8` | 2026-10-19 | Preserve reset detection after custom upgrade half-close | core, proxy | not needed: only for custom upstream sessions (`proxy_custom.rs`, the custom client), which Porten has none of |
| `327cc69` | 2026-10-19 | Add callback-based LRU data-peek helper | lru | not needed: a new function of `porten-lru` that nothing here calls |
| `27e90f9` | 2026-10-19 | Propagate LRU serialization errors | cache | ported (2c21e19) |
| `1f59e57` | 2026-10-19 | Clarify LRU serialization error context | cache | ported (2c21e19) |
| `3658daf` | 2026-10-19 | Restart the mock origin only after the previous one exits | proxy | ported (9f2e960), with one difference (b718cb0): the wait for the old one also ends when nothing answers on port 8000, since where nobody collects a process that has ended it can be signalled for good, and each test binary would wait five seconds (not seen here: read from the code). Late: the first sync left it out as a change to Pingora's test scripts, and it is how every test binary of `porten-proxy` starts OpenResty. Its fault was met here on 2026-12-24: twelve tests of `test_basic` found nobody at the origin's ports, in one run of eleven |
| `42df06a` | 2026-10-19 | Expose the downstream socket fd to the TLS certificate callback |  | not needed: only in what Porten removed (another TLS backend or Windows) |
| `989ed97` | 2026-10-19 | Notify applications when downstream abandons a cache fill, behind an opt-in | cache, core, proxy | not needed: an opt-in (`should_handle_downstream_abandonment`) that Porten does not take; without it every path does as before |
| `0741cf0` | 2026-10-19 | Let applications cancel an abandoned cache fill early, behind the opt-in | cache, proxy | not needed: more of the same opt-in. The one thing it changes without it, in `custom_lock_status`, is for a reason only its own code gives |
| `565ec1e` | 2026-10-19 | Watch the client during a stalled cache hit, behind the opt-in | proxy | open |
| `ac7cf04` | 2026-10-19 | Watch the client during a subrequest pipe, behind the opt-in | core, proxy | not needed: more of `989ed97`'s opt-in, in `pipe_subrequest`, which Porten does not use. The one thing it changes without the opt-in, keep-alive off after a failed read there, is in the same unused path |
| `9c58933` | 2026-10-19 | add conditional and paired lru mutations | lru | not needed: new functions of `porten-lru` that nothing here calls; `insert_tail` does as before |
| `10a8345` | 2026-10-19 | Ignore empty writes in chunked encoding | core, proxy | ported (c5989e8), with a test of Porten's own through the proxy (`tests/chunked_end.rs`) in place of Pingora's, which needs its new test origin |
| `11b9eb3` | 2026-10-19 | Let storage complete eviction accounting and add conditional LRU weight updates | cache, lru, proxy | ported in part (007602a): a change of weight as one step, in three places. The rest is a feature: storage that reports its own evictions and a conditional `set_weight`, which nothing of Porten's calls; its test is here without the arm for that |
| `c1c4a0d` | 2026-10-19 | fix(limits): use wrapping addition for estimator increments | cache | in 0.9.1 |
| `a554e71` | 2026-10-19 | fix(h1): prevent panic on non-UTF-8 response headers in trace logging | core | ported (1a4017a) |
| `7010f0d` | 2026-10-19 | Add regression tests for seven cache and HTTP behaviours | cache, header-serde, http | ported (f00fa17) |
| `a884c5b` | 2026-10-19 | test: cover HTTP/2 rejection across codec versions | core | in 0.9.1 |
| `9b88c0f` | 2026-10-24 | Test that late frames on cancelled h2 streams keep the connection | core | ported (cd470ce): the test is marked `ignore`, since it fails with every released h2 (the fix, hyperium/h2#983, is in none). Until an h2 with it is taken, an upstream connection on which the proxy has cancelled 1,024 streams that were already answered is closed, and the requests on it fail |
| `d316bab` | 2026-10-24 | migrate HTTP proxy tests off OpenResty | proxy | not needed: moves Pingora's proxy tests to those origins |
| `7de472d` | 2026-10-24 | Preserve early responses after custom upload failures | core, proxy | not needed: only for custom upstream sessions (`proxy_custom.rs`, the custom client), which Porten has none of |
| `5dc98c4` | 2026-10-24 | Add runtime groups so services can share one runtime | core, proxy | not needed: runtimes shared by services that name a group; Porten names none, and a service without one runs as before |
| `5b30d71` | 2026-10-24 | Keep zero-capacity L4 read buffers working on tokio 1.54 | core | in 0.9.1 |
| `80b68c3` | 2026-10-30 | Fix reused_stream losing healthy pooled connections (race with idle poller) | core | not needed: Porten keeps idle upstream connections itself (`Kept` in `connectors/mod.rs`) and takes one without the lock and the `Arc::try_unwrap` this is about |
| `56965c3` | 2026-10-30 | Poll the pooled stream directly and test the hand-off race | core, pool | not needed: as `80b68c3` |
| `cb16c87` | 2026-10-30 | Add a TLS verify callback for upstream connections | core | not needed: only in what Porten removed (another TLS backend) |
| `b0c6e44` | 2026-10-30 | Add opt-in coalescing of vectored TLS writes | core | not needed: only in what Porten removed (another TLS backend); its option in `PeerOptions` does nothing with rustls |
| `95857fe` | 2026-10-30 | Compile daemon group lookup on illumos and Solaris --- Refuse SO_REUSEPORT on illumos and Solaris instead of failing to compile | core | not needed: for illumos and Solaris, which Porten is not built for |
| `8d1adda` | 2026-10-30 | Bump zstd to 0.14.3 for RUSTSEC-2026-0403 | core, header-serde | in 0.9.1 |
| `da2af11` | 2026-10-30 | Support early request body buffering before upstream peer selection | base, core, proxy | not needed: reading a request body before the peer is chosen, behind a cargo feature and an opt-in; Porten reads bodies for `protect` its own way. Its one change without them, a real `100 Continue` over HTTP/2, is not reached: Porten sends none over HTTP/2 on purpose |
| `9836342` | 2026-10-30 | Say when the buffered body becomes available in early_request_body_buffer_limit | proxy | not needed: the documentation of `da2af11` |
| `7b709f1` | 2026-10-30 | Drop Transfer-Encoding when body_routing replaces the body |  | not needed: only in what Porten removed (examples) |
| `b5dea5a` | 2026-10-30 | test: add strict brotli stream completeness regression tests --- fix(compression): finish brotli streams before returning output | core | ported (1812e0b) |
| `e479d66` | 2026-10-30 | Enable Tokio unstable APIs for docs.rs | base | in 0.9.1 |
| `1adcb38` | 2026-10-30 | fix(load-balancing): avoid zero weight panic | load-balancing | ported (5976de5) |
| `f8ecae9` | 2026-11-09 | release empty read buffers while waiting for input | core | ported, with Porten's changes (e4ece49) |
| `33a9e21` | 2026-11-09 | Abandon unfinished custom upstream responses | proxy | not needed: only for custom upstream sessions (`proxy_custom.rs`, the custom client), which Porten has none of |
| `f2fca31` | 2026-11-09 | Add randomized tests for the HTTP/1 body reader | core | ported (6bc77f2) |
| `8b91e00` | 2026-11-09 | Keep the retry buffer as Bytes chunks instead of copying | core | ported, with Porten's changes (e4ece49) |
| `2578e3a` | 2026-11-09 | Add WrappedX509::parse for building certs from DER bytes | core | not needed: a new `WrappedX509::parse` that nothing here calls |
| `9c7b63c` | 2026-11-09 | Reject trailing bytes in WrappedX509::parse | core | not needed: a fix to `2578e3a` |
| `0358ae7` | 2026-11-09 | fix(runtime): do not hand a thread a shut-down no-steal runtime | runtime | ported (6040703) |
| `790916e` | 2026-11-09 | Keep the no-steal runtime registration in std thread_local! | runtime | ported (6040703) |
| `4a9d66d` | 2026-11-09 | Report downstream connection lifetime through a listener Tracer | core | not needed: an opt-in tracer on listeners |
| `5104a3e` | 2026-11-09 | Add opt-in accept limits to listening endpoints | core | not needed: opt-in limits on accepting. Porten has its own in the same loop (`Admission`, `GiveUp` in `services/listening.rs`), which this would have to be merged with |
| `4f20393` | 2026-11-09 | Document `upgrade_sock_connect_accept_max_retries` in user guide configuration options | core | not needed: documentation of a setting for Pingora's own passing of sockets to a new process (`transfer_fd`), which Porten has removed |
| `47613cc` | 2026-11-09 | Fix wrong log-level when FD transfer is failed at once | core | not needed: a log level in the receiving half of `transfer_fd`, which Porten has removed |
| `b44baef` | 2026-11-09 | handle invalid address Result --- cargo fmt --- keep whitespaces | core, load-balancing, proxy | not needed: `HttpPeer::new` gives an error where it panicked on an address that cannot be resolved. An API change over 35 files; Porten only gives it socket addresses |
| `c261234` | 2026-11-09 | Document error and panic behavior of HttpPeer::new and new_mtls | core | not needed: the documentation of `b44baef`; `new_mtls` has gone since (the functions nothing names, above) |
| `394ae31` | 2026-11-23 | Drain the downstream body after an HTTP/2 upstream upload failure | proxy | ported in part (bc6c2c7): an upload that an HTTP/2 upstream stops leaves the downstream `ReadingStopped` and not errored, in the loop and for a retried attempt's kept body, and an upload's error keeps why the response was cut short, on Porten's direct path too. With its tests in `proxy_common.rs`, `proxy_h1.rs` and `proxy_h2.rs`, a `MemCache` in place of its test support. Not what is for a body that the application buffered early (`da2af11`, not taken), nor its tests in `tests/test_upstream.rs`, which need Pingora's new test origin: the proxy's own `tests/linger.rs` asks the same of the whole proxy. Porten closes an HTTP/1 connection after an early answer where Pingora's test application drains it, and waits on the client (`src/linger.rs`) |
| `0720194` | 2026-11-23 | Test HTTP/2 clients when an HTTP/2 upstream stops the upload early | proxy | ported in part (bc6c2c7): tests only. Those of `proxy_h2.rs` are taken, but for an early-buffered body; that of `tests/test_upstream.rs` is not, as with `394ae31` |
| `66c1364` | 2026-11-23 | Note lingering close as a TODO when closing HTTP/1 sessions | core | not needed: a comment |
| `adf9946` | 2026-11-23 | Add ServerSession::downstream_gone | core | not needed: `downstream_gone`, a way for an application to ask whether the client has left, which Porten does not call. The one thing it changes otherwise is for HTTP/1 sessions with pipelining off, and Porten turns it on for every session (`src/drain.rs`) |
| `5825456` | 2026-11-23 | Document how to stop retries when the client is gone | proxy | not needed: documentation and a test of `adf9946` |
| `18cf8dd` | 2026-11-23 | timeout: prevent lost wakeup in TimerStub::poll | timeout | ported (989f762) |
| `40e1d17` | 2026-11-23 | Fix rustdoc link errors in public docs | cache, core, pool, proxy | ported (3a996d5) |
| `9cc79fd` | 2026-12-07 | Add opt-in connection admission to the connector | core, pool | not needed: an opt-in queue for upstream connections, built on the pool that Porten replaced; Porten has its own (`gate`), which stops waiting when the client leaves |
| `fb3c639` | 2026-12-07 | Report rejected server certificates as InvalidCert on rustls and s2n | core | ported in part (f475ef8): the rustls part. The rest is s2n, which Porten removed, and a test of the admission queue (`9cc79fd`), which is not taken |
| `79b44fa` | 2026-12-07 | Allow custom clients to drive transport on the request task | core, proxy | not needed: only for custom upstream sessions (`proxy_custom.rs`, the custom client), which Porten has none of |
| `298e06a` | 2026-12-07 | Give each ALPN class its own HttpPeer reuse hash | core | ported (c40f056) |
| `17f5ac9` | 2026-12-07 | Retry h2 downgrades over HTTP/1.1 | proxy | ported (527eae7). Which requests are retried stays Porten's rule (`error_while_proxy`): one that may be repeated; a POST that is sent back gets its 502 |
| `1889a63` | 2026-12-07 | validate multipart framing and share it with callers | proxy | ported (645534e), without its change to tests of the proxy that told two fetches apart by their time: those are other tests here |
| `037d47e` | 2026-12-07 | Link to the user guide from the crate docs | base, proxy | not needed: a link in the crate documentation |
| `e55d680` | 2026-12-07 | Add regression tests for five load balancing, pool and eviction behaviours | cache, ketama, load-balancing, pool | ported (8b781a7); its two tests of Ketama went with Ketama |
| `c0521b3` | 2026-12-07 | Fix compilation of pingora-core on 32-bit Windows | core | not needed: only in what Porten removed (Windows) |
| `ac63f3d` | 2026-12-07 | lru: Stop mixed iteration when cursors meet | lru | ported (23a8455) |
| `df2257c` | 2026-12-07 | Add a boringssl_relax_cert_validation feature | base, core | not needed: only in what Porten removed (another TLS backend) |
| `59f0c42` | 2026-12-07 | Update pingora-lru's counts under the shard lock | lru | ported (90722fd); its test uses `remove` for Pingora's `remove_if`, which is not here |
| `2642b03` | 2026-12-07 | Add Lru::unload to free an index's memory | lru | not needed: a new function of `porten-lru` that nothing here calls |
| `4fa603e` | 2026-12-07 | Replace upstream_tls_verify_callback with a cert verify hook | core | not needed: only in what Porten removed (another TLS backend) |
| `8f6abe2` | 2026-12-07 | Keep an h1 upgraded stream open when the 101 is read before the request end | proxy | ported (ca7efe6) |
| `f993e8a` | 2026-12-07 | Stop admission waits for clients that left in pingora-proxy | core, proxy | not needed: `9cc79fd`'s admission queue, which is not taken, told that the client left through `adf9946`'s `downstream_gone` |
| `69b58ed` | 2026-12-07 | Keep an HTTP/1 upgrade open when the request body ends after the 101. | proxy | ported (ca7efe6) |
| `1f0925b` | 2026-12-07 | Build test_non_ascii's Cache-Control value from bytes | cache | ported (883599d) |
| `bc4bdf8` | 2026-12-07 | Allow clippy::large_enum_variant on the server Session enum | core | ported (c8b34a3) |
| `34bda86` | 2026-12-07 | Use the aws-lc-rs crypto provider in pingora-rustls | core, rustls | not needed: Porten stays on ring. aws-lc-rs was measured in its place on 2026-12-12 and was no faster (within 2%); to look at again before rustls goes to 0.23.48, which deprecates `ring::default_provider` (the lock has 0.23.46): every use of it would then warn, and CI's clippy refuses warnings |
| `496e1ce` | 2026-12-22 | refactor(core): format cached HTTP dates with httpdate | core | ported (e43acd4): `chrono` is no longer among what the crates depend on |
| `168a394` | 2026-12-22 | Fix a race that hangs a load-balancing selector test | load-balancing | ported (c9e139f) |
| `0241c2f` | 2026-12-22 | feat(core): expose the downstream h2 stream id on the session | core | not needed: new functions (`stream_id`, `h2_stream_id`) that nothing here calls |
| `80dbd41` | 2026-12-22 | Remove the idle-watcher wait from pooled HTTP/1 checkout | core, pool, timeout | ported in part (5f21220, 5819b09): the timer's rounding of a time of zero, and a connection put back with an idle time of zero is closed and not kept, here in the list Porten keeps in the pool's place, with Pingora's two tests of it (one with room for a single connection, since the list gives out the last one put back first). The rest is the pool's idle watcher, which Porten replaced: a kept connection has no task of its own here, so taking one waits on none. And the admission queue (`9cc79fd`), which is not taken, and `idle_poll_with`, a new function of `porten-pool` that nothing here calls |
| `b0578fa` | 2026-12-22 | fix(load-balancing): stop advancing selectors at the iteration limit | load-balancing | ported (cfeab87) |
| `f5a53de` | 2026-12-22 | feat(rustls): expose the negotiated key exchange group to callbacks | core, rustls | not needed: a new function (`negotiated_key_exchange_group`) that nothing here calls |
| `2f0c499` | 2026-12-22 | Reuse scratch buffer and recover record_len in TLS WriteCoalescer | core | not needed: only in what Porten removed (another TLS backend) |
| `8880898` | 2026-12-22 | Box the request future so idle keep-alive connections stay small | proxy | ported (88e21d9): in the proxy an idle HTTP/1 connection held 14,168 bytes for it and holds 2,120 (a debug build on macOS); a request costs one allocation more. Since `6b02e5e` the future of `process_new_http` is no box of its own but part of the connection's task, which holds 4,512 bytes in all where it held 3,848 and boxes of 464 and 2,120 |
| `fc9b10e` | 2026-12-22 | fix(proxy): answer 504 for upstream timeouts in default fail_to_proxy | proxy | ported (5b67135), with tests of its own: Pingora's go through a helper of `0741cf0`, which is not taken. Porten's own `fail_to_proxy` answered 504 already |
| `cdf55a0` | 2026-12-22 | docs(proxy): describe the 504 default in the failover guide | proxy | ported (5b67135): the copy of the default in the tests' server. Its other half is Pingora's user guide, which is not here |

