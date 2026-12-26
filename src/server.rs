//! Builds and runs the Pingora server from a validated config.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use porten_base::apps::{HttpServerApp, HttpServerOptions, ServerApp};
use porten_base::listeners::tls::TlsSettings;
use porten_base::listeners::{L4BufferSettings, ListenerConfig, TcpSocketOptions};
use porten_base::protocols::http::v2::server::default_h2_options;
use porten_base::server::configuration::ServerConf;
use porten_base::server::{ListenFds, Server, ShutdownWatch};
use porten_base::services::background::{BackgroundService, background_service};
use porten_base::services::listening::Service;

use crate::admin::Admin;
use crate::drain::{Drain, Staggered};
use crate::limits::{self, Capped, Ports};
use crate::logger;
use crate::memory::{self, Ebb};
use crate::provider::ConfigProvider;
use crate::proxy::Proxy;
use crate::reload::Reloader;
use crate::state::{Runtime, State};
use crate::tls::acme::Acme;
use crate::tls::storage::{self, Storage};
use crate::tls::store::CertStore;

/// Bytes of the buffer each client connection is read through.
const READ_BUFFER: usize = 4096;

/// What a client may have under way over HTTP/2 that the proxy has not taken
/// yet, on one request and on all the requests of a connection together.
///
/// A client sends no faster than one such window for every round trip, so
/// the 64 KiB that HTTP/2 starts with held an upload from 40 ms away to
/// 1.5 MiB a second, where HTTP/1.1 on the same path made 23. It is also
/// what a client can make the proxy keep for it while a request waits for
/// its upstream, which is why the connection gets no more than one request
/// does. hyper and Go's server give 1 MiB to both as well; nginx and H2O
/// give more once a body is being read.
pub(crate) const WINDOW: u32 = 1024 * 1024;

/// The name of the service that serves connections, and so of its threads.
const SERVING: &str = "HTTP proxy";

/// What a thread of a service does first: one that serves connections
/// keeps the blocks of memory it frees, and no other does.
fn worker_started(service: &str, worker: &tokio::runtime::Handle) {
    if service == SERVING {
        crate::blocks::open(worker);
    }
}

/// Runs health checks and DNS refreshes for the pools of the current config,
/// and whatever else is done once a second.
struct Upkeep {
    state: Arc<State>,
    /// Seconds a client connection may stay open with no request on it.
    idle_timeout: u64,
}

#[async_trait]
impl BackgroundService for Upkeep {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        crate::drain::announced_by(shutdown.clone());
        // The spans of requests, sent on as they come, to the collector
        // that the config of the moment names.
        let state = self.state.clone();
        let settings = move || state.runtime.load().config.global.tracing.clone();
        tokio::spawn(crate::trace::export(settings, shutdown.clone()));
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        // A second that was missed, while the upkeep of one before took
        // long, is not made up for by doing it all again at once.
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut ebb = Ebb::default();
        let mut stopping = false;
        let mut seconds: u64 = 0;
        loop {
            tokio::select! {
                _ = shutdown.changed(), if !stopping => stopping = true,
                _ = tick.tick() => {
                    limits::second_passed();
                    crate::top::gather();
                    // A connection that nothing is asked on does not stay
                    // open for good.
                    limits::close_idle(self.idle_timeout);
                    // In a shutdown that is all there is left to keep up:
                    // the connections that are left to ask once more have
                    // their idle time and no more, however long the grace
                    // period is.
                    if stopping {
                        continue;
                    }
                    // What a crowd of connections used goes back to the
                    // system once it has left.
                    if ebb.second(limits::ROOM.files()) {
                        memory::hand_back("connections have left");
                    }
                    let runtime = self.state.runtime.load_full();
                    // Which sites are down for maintenance, as another
                    // replica may have said, every ten seconds.
                    seconds += 1;
                    if seconds.is_multiple_of(10)
                        && runtime.config.sites.iter().any(|site| site.maintenance.is_some())
                    {
                        let storage = self.state.storage.clone();
                        tokio::spawn(async move {
                            if let Err(e) = crate::pages::refresh(storage.as_ref()).await {
                                log::warn!("cannot read which sites are down for maintenance: {e}");
                            }
                        });
                    }
                    // A site whose attack is over is said to be.
                    crate::attack::look();
                    let mut tasks = tokio::task::JoinSet::new();
                    for pool in &runtime.pools {
                        let pool = pool.clone();
                        tasks.spawn(async move { pool.maintain().await });
                    }
                    tasks.join_all().await;
                }
            }
        }
    }
}

pub fn run(provider: Arc<dyn ConfigProvider>, replace: bool) -> Result<(), String> {
    // Both pingora and the ACME client use rustls; pin its crypto backend.
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Pingora owns the long-lived runtimes; this one only prepares the first
    // snapshot (reading the config, resolving upstreams, loading certificates).
    let startup = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start: {e}"))?;
    let config = startup.block_on(provider.load())?;
    logger::set_output(
        logger::open(config.global.log_file.as_ref())?,
        logger::open_requests(
            config.global.access_log.as_ref(),
            config.global.log_file.as_ref(),
        )?,
    );
    let global = &config.global;
    // What TLS offers is fixed from here on.
    crate::tls::crypto::offer(global);
    crate::client::set_nat64(&global.nat64);
    porten_base::protocols::http::v1::keep_header_case(global.keep_header_case);
    logger::set_fields(global.log_fields.as_ref());
    logger::init(global.log, global.log_color, global.log_file.is_none());

    let listeners = config.listeners();
    // The ports that pass on what connects to them, which speak no HTTP.
    let tcp_ports = config.tcp_ports();
    // And those that pass on datagrams.
    let udp_ports = config.udp_ports();
    if listeners.is_empty() && tcp_ports.is_empty() && udp_ports.is_empty() {
        return Err("the config defines no sites, so there is nothing to serve".into());
    }
    // The sockets systemd passed, if it started this proxy with some, for
    // whatever the config listens at: see `activation`.
    {
        let bind = config.global.bind;
        let mut wanted: Vec<_> = (listeners.keys().chain(&tcp_ports))
            .map(|port| (std::net::SocketAddr::new(bind, *port), false))
            .collect();
        wanted.extend(config.global.admin.map(|admin| (admin, false)));
        let https = config.global.https_port;
        if config.global.http3 && listeners.get(&https) == Some(&true) {
            wanted.push((std::net::SocketAddr::new(bind, https), true));
        }
        wanted
            .extend((udp_ports.iter()).map(|port| (std::net::SocketAddr::new(bind, *port), true)));
        crate::activation::take(&wanted);
    }
    // The key that a proxy which takes over shows, where one is set: this
    // one shows it to the one it takes over from, and asks it of the one
    // that takes over from it.
    crate::handover_key::load(config.global.handover_key.as_deref())?;
    // WebSockets that go to a proxy which takes over, where that is asked
    // for. Said before the running proxy is asked for anything, which is
    // asked for its WebSockets too, and before a connection is served.
    let keys_leave = config.global.websocket_handover && crate::tunnel::begin();
    // And HTTP/3 connections, where it is served: the running proxy is told
    // that this one takes its UDP sockets.
    let serves_http3 =
        config.global.http3 && listeners.get(&config.global.https_port) == Some(&true);
    crate::relay::begin(serves_http3);
    // A proxy that is to replace the running one listens on that one's
    // sockets, and has as many workers, one for each of them: a socket
    // that nobody accepts on would keep its share of the connections
    // waiting.
    use crate::takeover::Found;
    // One that was started again to take the work back does so whatever its
    // command line says.
    let before = match replace || crate::takeback::came() {
        true => match crate::takeover::take_over(&config.global.storage)? {
            Found::Gave(workers) => {
                log::info!("taking over from the running proxy: listening on its sockets");
                Some(workers)
            }
            Found::TookBack(workers) => {
                log::info!(
                    "taking the work back: listening on the sockets this proxy kept when it handed over"
                );
                Some(workers)
            }
            Found::Nobody => {
                log::info!("no proxy runs here to be replaced: starting as usual");
                None
            }
            // Why, the log has said.
            Found::Beside => None,
            // A proxy that handed over, ended and was started again: by
            // whatever runs its container, which stops it too. The work is
            // where it gave it, and stays there.
            Found::HandedOver => {
                return aside(
                    &config.global.storage,
                    &format!(
                        "the proxy that runs took over from this {}: this one was started again after handing over, serves nothing, and waits to be told to stop",
                        crate::container::word()
                    ),
                );
            }
            // And one that ended after taking over, from a proxy that took
            // the work back: see `takeback`.
            Found::Refused => {
                return aside(
                    &config.global.storage,
                    &format!(
                        "the proxy that runs took the work back from this {}, whose proxy ended after taking over: this one serves nothing, and waits to be told to stop",
                        crate::container::word()
                    ),
                );
            }
        },
        false => None,
    };
    let bind = config.global.bind;
    let admin = config.global.admin;
    let grace_period = config.global.grace_period;
    let idle_timeout = config.global.idle_timeout;
    let (config_http3, https_port) = (config.global.http3, config.global.https_port);
    // What the proxy before passed on of its HTTP/3 connections. One that
    // takes the work back after a successor ended has lost its own.
    if serves_http3 && !crate::takeback::taken_back() {
        crate::relay::inherit(std::net::SocketAddr::new(bind, https_port));
    }
    // The process's own sockets are kept on this machine, apart from a
    // storage that others may share.
    let sockets_dir = crate::sockets::place(&config.global.storage);
    log::info!(
        "the proxy's own sockets are kept in {}",
        sockets_dir.display()
    );

    let replicas = config.global.replicas.clone();
    let storage_named = match config.global.storage_kind {
        crate::config::StorageKind::Kubernetes => "Secrets of this namespace".to_string(),
        crate::config::StorageKind::Directory => config.global.storage.display().to_string(),
    };

    let storage: Arc<dyn Storage> = storage::open(&config.global)?;
    let certs = Arc::new(CertStore::default());
    let runtime = startup.block_on(async {
        let authorities = crate::client_cert::load(&config)?;
        certs.apply(&config, storage.as_ref()).await?;
        authorities.publish();
        crate::sticky::ready(storage.as_ref(), &config).await?;
        let pages = crate::pages::load(&config)?;
        crate::upstream_tls::load(&config)?.publish();
        crate::geo::load(&config)?.publish();
        // Which sites are down for maintenance, as a proxy before this
        // one, or another replica, left them.
        if config.sites.iter().any(|site| site.maintenance.is_some())
            && let Err(e) = crate::pages::refresh(storage.as_ref()).await
        {
            log::warn!("cannot read which sites are down for maintenance: {e}");
        }
        Ok::<_, String>(Runtime::build(config, pages).await)
    })?;
    let stopper = startup.block_on(crate::stopper::find());
    drop(startup);
    let state = State::new(runtime, certs.clone(), storage.clone());
    *state.source.lock().unwrap() = provider.source();

    // Before any port is bound, so that the commands are answered by the
    // time anyone can find the proxy listening: a proxy that is to replace
    // this one asks for its sockets there.
    let reloader = Reloader::new(state.clone(), provider);

    // The proxy takes as many connections as the files it may open leave
    // room for, and no more: past that it could accept nothing at all.
    // No more than a proxy that takes over from this one takes its word for.
    let workers = before
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(2, |n| n.get()))
        .min(crate::takeover::MOST_WORKERS);
    crate::takeover::set_workers(workers);
    memory::small_pages();
    let files = limits::open_files();
    let others = replicas.as_ref().map_or(0, |_| crate::replicas::FILES);
    // With HTTP/3 on, each worker also listens on a UDP socket of its own.
    let http3 = config_http3 && listeners.get(&https_port) == Some(&true);
    let listening = listeners.len() + tcp_ports.len() + udp_ports.len() + usize::from(http3);
    let plan = limits::plan(files, workers, listening, others);
    limits::ROOM.set(plan.room);
    if plan.room != usize::MAX && limits::few(files) {
        log::warn!(
            "room for about {} connections at once, from an open files limit of {files}: few for a proxy. \
             The limit comes from whatever started the proxy: LimitNOFILE in its systemd unit, \
             --ulimit nofile for a container, and in Kubernetes the limit of the service that runs \
             the container runtime (k3s, containerd), such as rc_ulimit on OpenRC",
            plan.room / 2
        );
    } else if plan.room != usize::MAX {
        log::info!(
            "room for about {} connections at once, from an open files limit of {files}",
            plan.room / 2
        );
    }
    let upstream_pool = plan.pool;

    // The threads that serve connections keep the blocks of memory that a
    // request frees, for the next one.
    porten_base::server::at_worker_start(worker_started);

    let conf = move || ServerConf {
        threads: 1,
        // A runtime made for one thread. Pingora's default is tokio's
        // runtime for many threads, which with a single thread still pays
        // for being ready to hand work to another one. Measured on the
        // same binary: a request costs 62 µs of CPU instead of 71 flat
        // out, and 140 instead of 150 at 2,000 requests a second, and
        // about as much less over TLS and over HTTP/2. The control socket
        // counts on it too: there, one that gives way lets what it just
        // started run before it goes on (see where `reload` lets
        // connections in, and its test with many that wait together).
        work_stealing: false,
        grace_period_seconds: Some(grace_period),
        graceful_shutdown_timeout_seconds: Some(5),
        upstream_keepalive_pool_size: upstream_pool,
        ..ServerConf::default()
    };

    // One single-threaded proxy per core, each with its own listening
    // sockets on the same ports. The kernel spreads connections over them, and
    // a request then stays on one thread from start to finish. Sharing one
    // multi-threaded runtime instead costs a thread wake-up or two per
    // request, which was a quarter of the CPU the proxy used.
    //
    // Each worker is a Pingora server of its own because services of one
    // server that listen on the same address are handed the same socket.
    let mut shared_port = TcpSocketOptions::default();
    shared_port.so_reuseport = Some(true);
    let mut worker_servers = Vec::new();
    let mut worker_sockets: Vec<ListenFds> = Vec::new();
    let http3_reset = match http3 {
        true => Some(crate::relay::reset_key()),
        false => None,
    };
    // The port may be another proxy's still, which this one was to
    // replace and did not take over from.
    if http3 {
        crate::takeover::wait_for_udp(std::net::SocketAddr::new(bind, https_port));
    }
    // Shared by the workers, so that a name is only obtained once.
    let on_demand = crate::tls::on_demand::OnDemand::new(state.clone());
    // Every client connection has a buffer that what it sends is read into.
    // Pingora makes it 64 KiB, held for as long as the connection is open,
    // busy or not: with thousands of WebSockets or idle connections that is
    // a large part of the memory the proxy uses. A page is enough for it.
    // Measured: after 1,700 WebSockets have come and gone three times the
    // proxy holds 184 MiB instead of 304, and CPU per request is the same
    // for plain requests, for TLS, and for uploads over TLS, where a large
    // buffer was supposed to help. Whoever reads a lot at once reads past
    // this buffer anyway.
    let read_buffer = L4BufferSettings::default().read(READ_BUFFER);
    // What stops this proxy may give it less time than its grace period.
    // Where that can be found out, it is said now, and a stop closes the
    // long-lived connections within what it will be given.
    crate::stopper::warn(stopper.as_ref(), Duration::from_secs(grace_period));
    let drain = Drain::stopped_within(
        Duration::from_secs(grace_period),
        stopper.as_ref().map(crate::stopper::Stopper::within),
    );
    crate::drain::spread_by(drain.clone());
    for index in 0..workers {
        let mut worker = Server::new(conf());
        worker.bootstrap();
        let mut app = porten_base::proxy::http_proxy(
            &worker.configuration,
            Proxy {
                state: state.clone(),
                no_site: crate::metrics::site(crate::metrics::NO_SITE),
            },
        );
        // HTTP/2 connections get the same idle limit as HTTP/1 ones.
        let mut options = HttpServerOptions::default();
        options.h2_idle_timeout = Some(Duration::from_secs(idle_timeout));
        // A client that agreed on HTTP/2 in its TLS handshake has to begin
        // it in the time a request's head has.
        options.h2_preface_timeout = Some(crate::head::LONGEST);
        // One with nothing in flight makes room for another connection as
        // an idle HTTP/1.1 connection does.
        options.h2_asked_to_go = Some(crate::limits::asked_to_go);
        app.server_options = Some(options);
        let mut http2 = default_h2_options();
        http2.initial_window_size(WINDOW);
        http2.initial_connection_window_size(WINDOW);
        app.h2_options = Some(http2);
        // WebSockets are closed a few at a time during a shutdown, and
        // connections are taken only while there is room for them.
        let requests = Arc::new(Staggered::new(app, drain.clone()));
        // A connection to a port that passes on what connects to it never
        // reaches what speaks HTTP.
        let ports = Ports::new(Capped::new(requests.clone()), state.clone());
        let mut proxy = Service::new(SERVING.to_string(), ports);
        proxy.threads = Some(1);
        for port in &tcp_ports {
            let addr = std::net::SocketAddr::new(bind, *port).to_string();
            proxy.endpoints().add_listener(
                ListenerConfig::tcp(&addr)
                    .tcp_socket_options(shared_port.clone())
                    .l4_buffer(read_buffer),
            );
        }
        for (port, tls) in &listeners {
            let addr = std::net::SocketAddr::new(bind, *port).to_string();
            if *tls {
                // Certificates come from the resolver. A client is asked
                // for one where a site on the port wants that, and what it
                // shows is kept with its connection.
                let shown = Box::new(crate::client_cert::Handshakes { port: *port });
                let mut settings = TlsSettings::with_callbacks(shown)
                    .map_err(|e| format!("cannot set up TLS on {addr}: {e}"))?;
                settings.set_cert_resolver(certs.clone());
                let offered = crate::tls::crypto::offered();
                settings.set_crypto(offered.provider, offered.tls12, offered.tls13);
                settings.set_client_cert_verifier(Arc::new(crate::client_cert::Asks::new(*port)));
                settings.enable_h2();
                // Where WebSockets are handed over, a connection's TLS is
                // moved into the kernel (`tunnel`), and for that its keys
                // have to be let out of rustls. Nowhere else.
                settings.set_secret_extraction(keys_leave);
                proxy.endpoints().add_listener(
                    ListenerConfig::tcp(&addr)
                        .tcp_socket_options(shared_port.clone())
                        .tls(settings)
                        .l4_buffer(read_buffer),
                );
            } else {
                proxy.endpoints().add_listener(
                    ListenerConfig::tcp(&addr)
                        .tcp_socket_options(shared_port.clone())
                        .l4_buffer(read_buffer),
                );
            }
        }
        proxy.endpoints().set_pre_tls_callback(on_demand.clone());
        // A TLS handshake is counted and timed from the accept.
        proxy.set_admission(Arc::new(limits::Door::new(state.clone())));
        // Requests over HTTP/3 arrive at the worker's own QUIC listener and
        // are served like its others.
        let http3 = match &http3_reset {
            Some(reset) => {
                let grace = Duration::from_secs(grace_period);
                let (certs, reset) = (certs.clone(), reset.clone());
                let listener = crate::http3::Http3::bind(
                    bind,
                    https_port,
                    index,
                    certs,
                    reset,
                    (grace, Duration::from_secs(idle_timeout)),
                    state.clone(),
                )?;
                Some((listener, requests))
            }
            None => None,
        };
        // The sockets this worker listens on, which it is given further
        // down, when everything else is in place.
        let sockets = Arc::new(parking_lot::Mutex::new(porten_base::server::Fds::new()));
        worker_sockets.push(sockets.clone());
        // And a socket of this worker's own on each UDP port that is
        // passed on.
        let mut udp = Vec::new();
        for port in &udp_ports {
            let at = std::net::SocketAddr::new(bind, *port);
            udp.extend(crate::udp::Listener::bind(at, index, state.clone())?);
        }
        worker.add_service(Serving {
            tcp: proxy,
            http3,
            udp,
            sockets,
        });
        worker_servers.push(worker);
    }
    for (port, tls) in &listeners {
        let scheme = if *tls { "https" } else { "http" };
        let addr = std::net::SocketAddr::new(bind, *port);
        log::info!("listening on {scheme}://{addr} with {workers} workers");
    }
    if http3 {
        log::info!("listening for HTTP/3 on UDP port {https_port} with {workers} workers");
    }
    for port in &tcp_ports {
        let addr = std::net::SocketAddr::new(bind, *port);
        log::info!("listening on tcp://{addr} with {workers} workers");
    }
    for port in &udp_ports {
        let addr = std::net::SocketAddr::new(bind, *port);
        log::info!("listening on udp://{addr} with {workers} workers");
    }

    // Everything that is not on the request path runs in one more server.
    let mut server = Server::new(conf());
    server.bootstrap();
    server.add_service(background_service(
        "upkeep",
        Upkeep {
            state: state.clone(),
            idle_timeout,
        },
    ));
    server.add_service(background_service(
        "acme",
        Acme {
            state: state.clone(),
        },
    ));
    if let Some(addr) = admin {
        server.add_service(background_service(
            "admin",
            Admin::bind(state.clone(), addr)?,
        ));
        log::info!("health endpoints on http://{addr}/healthz and /readyz, metrics on /metrics");
    }
    if let Some(replicas) = &replicas {
        let service = crate::replicas::Replicas::bind(bind, replicas, storage)?;
        // Not ready for requests until the other replicas have been heard.
        let _ = state.caught_up.set(service.caught_up());
        server.add_service(background_service("replicas", service));
        // From here on, what is counted is noted for the other replicas.
        crate::security::share();
        log::info!(
            "{}",
            crate::replicas::Replicas::notice(bind, replicas, &storage_named)
        );
    }
    server.add_service(background_service("reload", reloader));

    // The ports are opened last and all together, so that whoever finds
    // one open finds a proxy that is about to answer on it. They are opened
    // here and handed to Pingora, which listens on a socket it is given in
    // place of opening its own: opened here, they can be given to the
    // proxy that replaces this one, or be those that the proxy before this
    // one gave.
    for (index, sockets) in worker_sockets.iter().enumerate() {
        for port in listeners.keys().chain(&tcp_ports) {
            let at = std::net::SocketAddr::new(bind, *port);
            let addr = at.to_string();
            let name = crate::takeover::worker(&addr, index);
            let socket = crate::takeover::listener(&name, at, true)
                .map_err(|e| format!("cannot listen on {addr}: {e}"))?;
            (sockets.lock()).add(addr, std::os::fd::IntoRawFd::into_raw_fd(socket));
        }
    }
    // A port that one that took the work back kept and no longer has: no
    // proxy that takes over is to be given it either.
    if crate::takeback::taken_back() {
        crate::takeover::forget_given();
        // And what it knew of its clients is known again, before the first
        // is served.
        crate::takeback::state_back();
    }

    // The signals to stop are taken in one place, before the first worker
    // runs, and every server is told from there: see `stop`. Each returns
    // at the end of the grace period once a stop has begun, or later while
    // the proxy's WebSockets go over, and the proxy leaves before that if
    // nothing is left to finish: see `leave`.
    crate::stop::listen()?;
    crate::leave::ask_here();
    let mut threads = Vec::new();
    let servers = worker_servers.into_iter().chain([server]);
    for (i, server) in servers.enumerate() {
        let name = match i < workers {
            true => format!("worker-{}", i + 1),
            false => "background".to_string(),
        };
        let thread = std::thread::Builder::new()
            .name(name)
            .spawn(move || server.run(crate::stop::args()))
            .map_err(|e| format!("cannot start a server thread: {e}"))?;
        threads.push(thread);
    }
    crate::leave::when_done(threads, Duration::from_secs(grace_period));
    Ok(())
}

/// How often a proxy that serves nothing looks whether the one that serves
/// is still there.
const LOOK_FOR_THE_ONE_THAT_SERVES: Duration = Duration::from_secs(2);

/// What a proxy that is not to serve does, `why` being why: it waits to be
/// told to stop, which is Kubernetes deleting its pod. If the proxy that
/// serves is gone before that, nobody serves here, and this one starts
/// again, in place, to serve.
fn aside(storage: &std::path::Path, why: &str) -> Result<(), String> {
    log::info!("{why}");
    log::logger().flush();
    crate::stop::listen()?;
    loop {
        if crate::stop::wait_for_signal_within(LOOK_FOR_THE_ONE_THAT_SERVES) {
            log::info!("told to stop: leaving");
            return Ok(());
        }
        if !crate::takeover::someone_runs(storage) {
            log::info!("the proxy that served here is gone: this one starts again, to serve");
            let e = crate::takeback::start_again();
            if crate::stop::signal_came() {
                log::info!("told to stop: leaving");
                return Ok(());
            }
            return Err(format!("cannot start again: {e}"));
        }
    }
}

/// What a worker serves: Pingora's service, which listens on the TCP ports,
/// and with HTTP/3 on a QUIC listener next to it. The listener is started
/// from inside the service, so that it runs in the worker's runtime and its
/// requests are served on the worker's thread like the others.
struct Serving<A, R> {
    tcp: Service<A>,
    /// The listener, and what its requests are handed to.
    http3: Option<(crate::http3::Http3, Arc<R>)>,
    /// The UDP ports that are passed on, each read from here on.
    udp: Vec<crate::udp::Listener>,
    /// The sockets to listen on for TCP, by address.
    sockets: ListenFds,
}

#[async_trait]
impl<A, R> porten_base::services::Service for Serving<A, R>
where
    A: ServerApp + Send + Sync + 'static,
    R: HttpServerApp + Send + Sync + 'static,
{
    async fn start_service(
        &mut self,
        _: Option<ListenFds>,
        shutdown: ShutdownWatch,
        listeners_per_fd: usize,
    ) {
        if let Some((http3, requests)) = self.http3.take() {
            tokio::spawn(http3.serve(requests, shutdown.clone()));
        }
        for listener in self.udp.drain(..) {
            tokio::spawn(listener.serve(shutdown.clone()));
        }
        let sockets = Some(self.sockets.clone());
        porten_base::services::Service::start_service(
            &mut self.tcp,
            sockets,
            shutdown,
            listeners_per_fd,
        )
        .await
    }

    fn name(&self) -> &str {
        porten_base::services::Service::name(&self.tcp)
    }

    fn threads(&self) -> Option<usize> {
        porten_base::services::Service::threads(&self.tcp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_thread_that_serves_connections_keeps_freed_blocks() {
        let kept = |service: &'static str| {
            let worker = std::thread::spawn(move || {
                let mut runtime = tokio::runtime::Builder::new_current_thread();
                let runtime = runtime.enable_all().build().expect("a runtime");
                worker_started(service, runtime.handle());
                crate::blocks::kept_here()
            });
            worker.join().expect("the thread ends")
        };
        assert!(kept(SERVING));
        for other in ["upkeep", "acme", "admin", "replicas", "reload"] {
            assert!(!kept(other), "{other}");
        }
    }
}
