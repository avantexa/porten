//! Upstream pools: round-robin load balancing, health checks and periodic
//! DNS re-resolution, built on porten-load-balancing.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use porten_base::lb::discovery::ServiceDiscovery;
use porten_base::lb::health_check::{HealthCheck, HttpHealthCheck, TcpHealthCheck};
use porten_base::lb::selection::{BackendIter, BackendSelection, RoundRobin};
use porten_base::lb::{Backend, Backends, LoadBalancer};
use porten_base::prelude::*;

pub use porten_base::protocols::l4::socket::SocketAddr as PeerAddr;

use crate::config::{Balance, HeaderOp, ProxyRoute, Upstream};
use crate::gate::Gate;
use crate::headers::Edits;

const HEALTH_INTERVAL: Duration = Duration::from_secs(5);
const DNS_INTERVAL: Duration = Duration::from_secs(10);
/// How long an upstream that refused a request's connection is passed over
/// before a request tries it again.
const REST: Duration = Duration::from_secs(5);

/// Attached to every backend so the proxy knows how to connect to it.
#[derive(Clone)]
pub struct Meta {
    pub tls: bool,
    pub host: String,
    /// Whether it speaks HTTP/2 without TLS, and nothing else.
    pub h2c: bool,
}

/// How long a name of SRV records may have none before its upstreams are
/// let go: an answer of a server that is being changed is not the last word.
const SRV_GONE: Duration = Duration::from_secs(30);

/// Resolves the configured upstreams to socket addresses. If a lookup fails,
/// the addresses from the last successful lookup stay in use.
struct Resolver {
    upstreams: Vec<Upstream>,
    /// The share of requests that each is given, beside the others.
    weights: Vec<u32>,
    /// Who is asked for SRV records: the system's resolvers unless the
    /// route names others.
    dns: Vec<SocketAddr>,
    /// Each upstream's addresses, with the share of each beside the
    /// others of the upstream: 1 but where SRV records say.
    resolved: Mutex<Vec<Vec<(SocketAddr, u32)>>>,
    /// Since when a name of SRV records has had none.
    none_since: Mutex<Vec<Option<Instant>>>,
    /// The addresses of the targets of each name of SRV records, as last
    /// learned.
    known: Mutex<Vec<crate::srv::Known>>,
}

impl Resolver {
    async fn refresh(&self) {
        for (i, u) in self.upstreams.iter().enumerate() {
            // A socket is known by its path.
            if u.unix.is_some() {
                continue;
            }
            if let Some(name) = &u.srv {
                self.refresh_srv(i, u, name).await;
                continue;
            }
            match tokio::net::lookup_host((u.host.as_str(), u.port)).await {
                Ok(addrs) => {
                    let share = self.address_share();
                    let mut addrs: Vec<(SocketAddr, u32)> = addrs.map(|a| (a, share)).collect();
                    addrs.sort();
                    self.resolved.lock().unwrap()[i] = addrs;
                }
                Err(e) => log::warn!("cannot resolve upstream {u}: {e}"),
            }
        }
    }

    /// What an address of a name, or a socket, counts for beside the
    /// others: 1, but 100 where the route has an upstream named by SRV
    /// records, whose addresses are given 100 on average. Not 100
    /// everywhere: what a backend is known by holds its weight, and a
    /// client's `sticky` cookie with it.
    fn address_share(&self) -> u32 {
        match self.upstreams.iter().any(|u| u.srv.is_some()) {
            true => 100,
            false => 1,
        }
    }

    async fn refresh_srv(&self, i: usize, u: &Upstream, name: &str) {
        let mut known = std::mem::take(&mut self.known.lock().unwrap()[i]);
        let found = crate::srv::lookup(&self.dns, name, &mut known).await;
        self.known.lock().unwrap()[i] = known;
        match found {
            Ok(Some(targets)) => {
                self.none_since.lock().unwrap()[i] = None;
                if targets.is_empty() {
                    log::warn!("upstream {u}: its SRV records say there is no such service");
                }
                self.resolved.lock().unwrap()[i] =
                    targets.into_iter().map(|t| (t.addr, t.weight)).collect();
            }
            Ok(None) => {
                let since = *self.none_since.lock().unwrap()[i].get_or_insert_with(Instant::now);
                if since.elapsed() >= SRV_GONE {
                    let mut resolved = self.resolved.lock().unwrap();
                    if !resolved[i].is_empty() {
                        log::warn!(
                            "upstream {u} has had no SRV records for {SRV_GONE:?}: its upstreams are let go"
                        );
                        resolved[i].clear();
                    }
                } else if self.resolved.lock().unwrap()[i].is_empty() {
                    log::warn!("upstream {u} has no SRV records");
                }
            }
            Err(e) => log::warn!("cannot look up the SRV records of upstream {u}: {e}"),
        }
    }

    fn backends(&self) -> BTreeSet<Backend> {
        let resolved = self.resolved.lock().unwrap();
        let mut set = BTreeSet::new();
        let weighed = self.upstreams.iter().zip(&self.weights);
        for ((u, weight), addrs) in weighed.zip(resolved.iter()) {
            if let Some(path) = &u.unix {
                let mut ext = porten_base::lb::Extensions::new();
                ext.insert(Meta {
                    tls: false,
                    host: u.host.clone(),
                    h2c: u.h2c,
                });
                set.insert(Backend {
                    addr: unix_addr(path),
                    weight: (*weight * self.address_share()) as usize,
                    ext,
                });
                continue;
            }
            for (addr, share) in addrs {
                let mut b = Backend::new(&addr.to_string()).expect("a socket address parses");
                // Every address of a name has the weight of the name, and
                // of its SRV record's share.
                b.weight = (*weight * share) as usize;
                b.ext.insert(Meta {
                    tls: u.tls,
                    host: u.host.clone(),
                    h2c: u.h2c,
                });
                set.insert(b);
            }
        }
        set
    }
}

/// The address of a socket by its path, which the config has said is one
/// that fits.
pub fn unix_addr(path: &str) -> PeerAddr {
    let addr = std::os::unix::net::SocketAddr::from_pathname(path);
    PeerAddr::Unix(addr.expect("a path that the config took"))
}

/// A peer that requests go to at `addr`, over TCP or a Unix socket, with
/// TLS and the name of its certificate where `tls` says.
pub fn http_peer(addr: &PeerAddr, tls: bool, name: String) -> HttpPeer {
    // Not `HttpPeer::new`, which takes only an address of the internet,
    // and parses it: this is done for every request.
    HttpPeer::new_from_sockaddr(addr.clone(), tls, name)
}

/// An upstream's address as the config writes it, for a log: `unix//path`
/// for a socket.
pub fn shown(addr: &PeerAddr) -> String {
    match addr {
        PeerAddr::Inet(addr) => addr.to_string(),
        PeerAddr::Unix(addr) => match addr.as_pathname() {
            Some(path) => format!("unix/{}", path.display()),
            None => "unix".to_string(),
        },
    }
}

struct Discovery(Arc<Resolver>);

#[async_trait]
impl ServiceDiscovery for Discovery {
    async fn discover(&self) -> Result<(BTreeSet<Backend>, HashMap<u64, bool>)> {
        Ok((self.0.backends(), HashMap::new()))
    }
}

/// TCP connect check, or an HTTP GET when a health check path is configured.
struct Probe {
    tcp: Box<TcpHealthCheck>,
    /// Keyed by upstream host and how it is reached, since the request
    /// differs per host.
    http: Option<HashMap<(String, bool, bool), HttpHealthCheck>>,
    /// What a check begins with where the upstreams expect every connection
    /// to begin with a PROXY header: one that says the connection is the
    /// proxy's own. An upstream would log a check without it as an error.
    hello: Option<Vec<u8>>,
    /// Whether nothing is checked: every upstream is taken to be up.
    unchecked: bool,
    /// `health_check grpc`: asked the way gRPC servers are.
    grpc: Option<Asked>,
}

/// The health check of gRPC ([the protocol]): a call that every gRPC
/// library has a service for, answered with whether the server, or one
/// service of it, is serving.
///
/// [the protocol]: https://github.com/grpc/grpc/blob/master/doc/health-checking.md
struct Asked {
    connector: porten_base::connectors::http::Connector,
    /// The call's one message, which names the service.
    question: bytes::Bytes,
    /// The route's `tls` block, if it has one.
    tls: Option<Arc<crate::upstream_tls::Ready>>,
}

impl Asked {
    fn about(service: &str, tls: Option<Arc<crate::upstream_tls::Ready>>) -> Asked {
        // `HealthCheckRequest { string service = 1; }`, after the five
        // bytes every message of a call comes after. A service's name is
        // short enough for its length to be one byte.
        let mut message = Vec::new();
        if !service.is_empty() {
            message.extend([0x0A, service.len() as u8]);
            message.extend(service.as_bytes());
        }
        let mut question = vec![0u8];
        question.extend((message.len() as u32).to_be_bytes());
        question.extend(message);
        Asked {
            connector: porten_base::connectors::http::Connector::new(None),
            question: question.into(),
            tls,
        }
    }

    async fn check(&self, target: &Backend) -> Result<()> {
        use porten_base::protocols::http::client::HttpSession;
        let not = |why: &'static str| Error::explain(ErrorType::Custom("gRPC health check"), why);
        let meta = (target.ext.get::<Meta>()).ok_or_else(|| not("nothing is known of it"))?;
        let name = if meta.tls { meta.host.as_str() } else { "" };
        let mut peer = http_peer(&target.addr, meta.tls, name.to_string());
        if let Some(tls) = &self.tls {
            tls.apply(&mut peer);
        }
        peer.options.connection_timeout = Some(CHECKED_WITHIN);
        peer.options.read_timeout = Some(CHECKED_WITHIN);
        peer.options.write_timeout = Some(CHECKED_WITHIN);
        // Over HTTP/2 whatever requests go over, as the calls themselves.
        Speaks::Two.set(&mut peer.options, false);
        let (session, _) = self.connector.get_http_session(&peer).await?;
        let HttpSession::H2(mut session) = session else {
            return Err(not("it does not speak HTTP/2, which gRPC is spoken over"));
        };
        let mut request = RequestHeader::build("POST", b"/grpc.health.v1.Health/Check", Some(3))?;
        request.insert_header("Host", &meta.host)?;
        request.insert_header("Content-Type", "application/grpc")?;
        request.insert_header("TE", "trailers")?;
        session.write_request_header(Box::new(request), false)?;
        session
            .write_request_body(self.question.clone(), true)
            .await?;
        session.read_response_header().await?;
        let head = session.response_header().expect("just read");
        if head.status != 200 {
            return Err(not("it answered with an HTTP status that is not 200"));
        }
        let mut went = crate::grpc::status(&head.headers);
        let mut answer = Vec::new();
        while let Some(piece) = session.read_response_body().await? {
            if answer.len() + piece.len() > 1024 {
                return Err(not("its answer is no answer to the question"));
            }
            answer.extend_from_slice(&piece);
        }
        if let Some(trailers) = session.read_trailers().await? {
            went = crate::grpc::status(&trailers).or(went);
        }
        // Left as it is found: the next check asks on the same connection.
        (self.connector)
            .release_http_session(HttpSession::H2(session), &peer, None)
            .await;
        match went {
            Some(0) => {}
            // UNIMPLEMENTED: it has no such service to ask.
            Some(12) => return Err(not("it has no health service")),
            // NOT_FOUND: the service asked about is none of its own.
            Some(5) => return Err(not("it does not know the service")),
            _ => return Err(not("the call failed")),
        }
        match serving(answer.get(5..).unwrap_or_default()) {
            Some(true) => Ok(()),
            Some(false) => Err(not("it says it is not serving")),
            None => Err(not("its answer is no answer to the question")),
        }
    }
}

/// Whether a `HealthCheckResponse { ServingStatus status = 1; }` says
/// SERVING, which is 1. `None` when the bytes are no such message.
fn serving(mut message: &[u8]) -> Option<bool> {
    fn number(from: &mut &[u8]) -> Option<u64> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let (byte, rest) = from.split_first()?;
            *from = rest;
            value |= u64::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }
    // A field left out has its default, which is UNKNOWN.
    let mut status = 0;
    while !message.is_empty() {
        let key = number(&mut message)?;
        match (key >> 3, key & 7) {
            (1, 0) => status = number(&mut message)?,
            (_, 0) => drop(number(&mut message)?),
            // A field of some length, which a later version may add.
            (_, 2) => {
                let length = usize::try_from(number(&mut message)?).ok()?;
                message = message.get(length..)?;
            }
            _ => return None,
        }
    }
    Some(status == 1)
}

/// How long an upstream has for a check that begins with a PROXY header,
/// which is what Pingora gives its own.
const CHECKED_WITHIN: Duration = Duration::from_secs(1);

#[async_trait]
impl HealthCheck for Probe {
    async fn check(&self, target: &Backend) -> Result<()> {
        let http = self.http.as_ref().and_then(|map| {
            let meta = target.ext.get::<Meta>()?;
            map.get(&(meta.host.clone(), meta.tls, meta.h2c))
        });
        if self.unchecked {
            return Ok(());
        }
        if let Some(asked) = &self.grpc {
            return asked.check(target).await;
        }
        // Only ports say hello, and their upstreams are not sockets.
        if let (Some(hello), Some(to)) = (&self.hello, target.addr.as_inet()) {
            use tokio::io::AsyncWriteExt;
            let said = async {
                let mut conn = tokio::net::TcpStream::connect(to).await?;
                conn.write_all(hello).await?;
                conn.shutdown().await
            };
            return match tokio::time::timeout(CHECKED_WITHIN, said).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(porten_base::Error::because(
                    porten_base::ErrorType::ConnectError,
                    format!("checking {to}"),
                    e,
                )),
                Err(_) => Err(porten_base::Error::explain(
                    porten_base::ErrorType::ConnectTimedout,
                    format!("checking {to}"),
                )),
            };
        }
        match http {
            Some(check) => check.check(target).await,
            None => self.tcp.check(target).await,
        }
    }

    async fn health_status_change(&self, target: &Backend, healthy: bool) {
        if healthy {
            log::info!("upstream {} is healthy again", shown(&target.addr));
        } else {
            log::warn!(
                "upstream {} is unhealthy, taking it out of rotation",
                shown(&target.addr)
            );
        }
    }

    /// One success brings a backend back; it takes two failures to remove it.
    fn health_threshold(&self, success: bool) -> usize {
        if success { 1 } else { 2 }
    }
}

/// The load balancer of a pool, in one of the supported flavours.
enum Balancer {
    RoundRobin(LoadBalancer<RoundRobin>),
    /// By a hash of what the request has, the client's address or a header
    /// say, with `hashed`: the load balancer only tracks the backends and
    /// their health. A request with none of it goes by the fallback.
    Hash(LoadBalancer<RoundRobin>, crate::config::Fallback),
    /// Picked by `Pool::least_busy`; the load balancer only tracks the
    /// backends and their health.
    LeastConn(LoadBalancer<RoundRobin>),
    /// Picked by `drawn`, of as many upstreams as it says, drawn at random:
    /// the load balancer only tracks the backends and their health.
    Random(LoadBalancer<RoundRobin>, u8),
}

/// One request in progress on an upstream, counted until it is dropped.
pub struct InFlight(Arc<AtomicUsize>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn balancer<S>(resolver: &Arc<Resolver>, probe: Probe) -> LoadBalancer<S>
where
    S: BackendSelection + 'static,
    S::Iter: BackendIter,
{
    let mut lb = LoadBalancer::from_backends(Backends::new(Box::new(Discovery(resolver.clone()))));
    lb.set_health_check(Box::new(probe));
    // Discovery only reads the resolver's cache, so this cannot fail.
    let _ = lb.update().await;
    lb
}

/// Runs `$body` with `$lb` bound to whichever load balancer the pool has.
macro_rules! with_lb {
    ($balancer:expr, $lb:ident => $body:expr) => {
        match $balancer {
            Balancer::RoundRobin($lb) => $body,
            Balancer::Hash($lb, _) => $body,
            Balancer::LeastConn($lb) => $body,
            Balancer::Random($lb, _) => $body,
        }
    };
}

/// An upstream as requests are given to it: where it is, how to connect to
/// it, and whether it is in rotation.
#[derive(Clone)]
pub struct Up {
    pub addr: PeerAddr,
    pub tls: bool,
    /// The name it was configured by, which its certificate is held to.
    pub name: Arc<str>,
    /// Which versions of HTTP it is reached by.
    pub speaks: Speaks,
    ready: bool,
    /// Its share of the requests beside the others'. With 0 it is given
    /// none but those of clients that stay with it (`sticky`).
    pub weight: u32,
    /// What the cookie of a client that stays with this upstream says,
    /// on a route with `sticky`.
    pub token: Option<Arc<str>>,
    /// Its requests in progress, where the route balances by them.
    busy: Option<Arc<AtomicUsize>>,
    /// What it is known by when requests are hashed to upstreams: of its
    /// address, so that every replica and every version knows it so.
    node: u64,
}

impl Up {
    /// How many requests it has in progress.
    fn busy(&self) -> u64 {
        (self.busy.as_ref()).map_or(0, |busy| busy.load(Ordering::Relaxed) as u64)
    }
}

/// The versions of HTTP an upstream is reached by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Speaks {
    /// HTTP/1.1.
    One,
    /// HTTP/2 where the upstream agrees to it in its TLS handshake, and
    /// HTTP/1.1 where it does not.
    Either,
    /// HTTP/2 and nothing else: without TLS, where nothing is agreed on
    /// and it has to be so, and for a gRPC call over TLS, which no other
    /// version carries.
    Two,
}

impl Speaks {
    fn of(tls: bool, h2c: bool, http2: bool) -> Speaks {
        match (tls, h2c) {
            (true, _) if http2 => Speaks::Either,
            (false, true) => Speaks::Two,
            _ => Speaks::One,
        }
    }

    /// Sets a connection up for it. A request that asks for another
    /// protocol on its connection, as a WebSocket does, is HTTP/1.1's
    /// alone: over HTTP/2 an upstream is not asked for that.
    pub fn set(self, peer: &mut porten_base::upstreams::peer::PeerOptions, upgrade: bool) {
        match self {
            Speaks::One => return,
            Speaks::Either | Speaks::Two if upgrade => return,
            Speaks::Either => peer.set_http_version(2, 1),
            Speaks::Two => peer.set_http_version(2, 2),
        }
        peer.max_h2_streams = STREAMS;
        peer.h2_stream_window_size = Some(STREAM_WINDOW);
        peer.h2_connection_window_size = Some(CONNECTION_WINDOW);
    }
}

/// How many requests share a connection to an upstream over HTTP/2, at
/// most; the upstream may allow fewer. Beyond it another connection is made.
pub const STREAMS: usize = 100;

/// How much of a response the proxy takes from an upstream over HTTP/2
/// before the client has taken it: what a slow client can make the proxy
/// hold of one response. It is also what an upstream sends in one round
/// trip, so over 20 ms it allows some 50 MiB a second.
const STREAM_WINDOW: u32 = 1 << 20;

/// The same for all the requests on a connection together. As much as its
/// requests may hold one by one: with less, a few slow clients would stop
/// the responses to everyone else whose request shares their connection.
const CONNECTION_WINDOW: u32 = STREAMS as u32 * STREAM_WINDOW;

pub struct Pool {
    lb: Balancer,
    /// What requests are hashed by, in order, where the route hashes them.
    hash_by: Vec<crate::config::HashBy>,
    /// The upstreams as the load balancer has them, with their health, set
    /// down whenever either may have changed: picking one for a request
    /// then reads a short list and nothing else.
    ups: ArcSwap<Ups>,
    /// Requests in progress per upstream, kept for `least_conn` and
    /// `random` only.
    in_flight: Mutex<HashMap<PeerAddr, Arc<AtomicUsize>>>,
    /// Where the search for the least busy upstream starts, so that equally
    /// busy ones take turns.
    turn: AtomicUsize,
    /// Upstreams that just failed a real request, and when. This notices a
    /// dead upstream at once, where the periodic health check takes two
    /// rounds.
    resting: Mutex<HashMap<PeerAddr, Instant>>,
    /// The size of `resting`, so that the usual case takes no lock.
    resting_count: AtomicUsize,
    /// How long an upstream may stay silent while a request waits on it.
    pub timeout: Duration,
    /// Largest request body in bytes.
    pub max_body: u64,
    /// A leading part of the path that the upstream does not see.
    pub strip_prefix: Option<String>,
    /// Changes to the request sent upstream.
    pub header_up: Edits,
    /// Changes to the response: the site's, then the route's.
    pub header_down: Edits,
    resolver: Arc<Resolver>,
    /// False when every upstream is an IP address.
    uses_dns: bool,
    last_health: Mutex<Option<Instant>>,
    last_dns: Mutex<Instant>,
    /// The limit on requests in progress per upstream, if the route has one.
    pub gate: Option<Arc<Gate>>,
    /// Whether HTTP/2 is offered to upstreams reached over TLS.
    http2: bool,
    /// Whether any upstream can be spoken to over HTTP/2, and so be given
    /// a gRPC call: one with TLS, or one written `h2c://` or `unix+h2c//`.
    calls: bool,
    /// How the cookies are made by which clients stay with an upstream,
    /// on a route with `sticky`.
    sticky: Option<crate::sticky::Sticky>,
    /// Other upstreams that answer a share of the route's clients.
    canary: Option<crate::canary::Canary>,
    /// Where copies of the requests that the route serves go.
    pub mirrors: Vec<Arc<crate::mirror::Mirror>>,
    /// `tls { ... }`: how the upstreams over TLS are spoken to.
    pub tls: Option<Arc<crate::upstream_tls::Ready>>,
}

impl Pool {
    pub async fn new(
        route: &ProxyRoute,
        site_headers: &[HeaderOp],
        gate: Option<Arc<Gate>>,
    ) -> Pool {
        let resolver = Arc::new(Resolver {
            upstreams: route.upstreams.clone(),
            weights: route.weights.clone(),
            dns: match route.resolvers.is_empty() {
                true => crate::tls::dns::lookup::system_resolvers(),
                false => route.resolvers.clone(),
            },
            resolved: Mutex::new(vec![Vec::new(); route.upstreams.len()]),
            none_since: Mutex::new(vec![None; route.upstreams.len()]),
            known: Mutex::new(vec![Default::default(); route.upstreams.len()]),
        });
        resolver.refresh().await;
        let tls = route.tls.as_deref().map(crate::upstream_tls::ready);

        let http = route.health_check.as_ref().map(|path| {
            let mut map = HashMap::new();
            for u in &route.upstreams {
                let mut check = HttpHealthCheck::new(&u.host, u.tls);
                if let Some(tls) = &tls {
                    tls.apply(&mut check.peer_template);
                }
                // Asked the way requests are: an upstream that speaks only
                // HTTP/2 has no answer to anything else.
                let speaks = Speaks::of(u.tls, u.h2c, route.http2);
                speaks.set(&mut check.peer_template.options, false);
                check.req = RequestHeader::build("GET", path.as_bytes(), None)
                    .expect("a validated path builds a request");
                check
                    .req
                    .append_header("Host", &u.host)
                    .expect("a validated hostname is a valid header");
                map.insert((u.host.clone(), u.tls, u.h2c), check);
            }
            map
        });

        let probe = Probe {
            tcp: TcpHealthCheck::new(),
            http,
            hello: route.proxy_protocol.map(crate::proxy_protocol::own),
            unchecked: route.unchecked,
            grpc: (route.health_grpc.as_deref()).map(|service| Asked::about(service, tls.clone())),
        };
        let lb = match &route.balance {
            Balance::RoundRobin => Balancer::RoundRobin(balancer(&resolver, probe).await),
            Balance::Hash { fallback, .. } => {
                Balancer::Hash(balancer(&resolver, probe).await, *fallback)
            }
            Balance::LeastConn => Balancer::LeastConn(balancer(&resolver, probe).await),
            Balance::Random(draws) => Balancer::Random(balancer(&resolver, probe).await, *draws),
        };

        let pool = Pool {
            lb,
            hash_by: match &route.balance {
                Balance::Hash { by, .. } => by.clone(),
                _ => Vec::new(),
            },
            ups: ArcSwap::from_pointee(Ups::default()),
            in_flight: Mutex::new(HashMap::new()),
            turn: AtomicUsize::new(0),
            resting: Mutex::new(HashMap::new()),
            resting_count: AtomicUsize::new(0),
            timeout: Duration::from_secs(route.timeout),
            max_body: route.max_body,
            strip_prefix: route.strip_prefix.clone(),
            header_up: Edits::new(&[&route.header_up]),
            header_down: Edits::new(&[site_headers, &route.header_down]),
            mirrors: (route.mirrors.iter())
                .map(|rule| Arc::new(crate::mirror::Mirror::new(rule)))
                .collect(),
            uses_dns: route
                .upstreams
                .iter()
                .any(|u| u.unix.is_none() && u.host.parse::<std::net::IpAddr>().is_err()),
            resolver,
            last_health: Mutex::new(None),
            last_dns: Mutex::new(Instant::now()),
            gate,
            http2: route.http2,
            calls: route.upstreams.iter().any(|u| u.tls || u.h2c),
            sticky: None,
            canary: None,
            tls,
        };
        pool.note();
        pool
    }

    /// Sets down the upstreams and their health as they are now.
    fn note(&self) {
        let counted = self.by_load();
        let mut in_flight = self.in_flight.lock().unwrap();
        let ups = with_lb!(&self.lb, lb => {
            let backends = lb.backends();
            let all = backends.get_backend();
            let up = |b: &Backend| {
                let meta = b.ext.get::<Meta>();
                Up {
                    addr: b.addr.clone(),
                    tls: meta.is_some_and(|meta| meta.tls),
                    name: meta.map_or("", |meta| meta.host.as_str()).into(),
                    speaks: meta.map_or(Speaks::One, |meta| {
                        Speaks::of(meta.tls, meta.h2c, self.http2)
                    }),
                    ready: backends.ready(b),
                    weight: b.weight as u32,
                    token: (self.sticky.as_ref())
                        .map(|sticky| sticky.token(&b.addr.to_string())),
                    busy: counted.then(|| in_flight.entry(b.addr.clone()).or_default().clone()),
                    node: mixed(fnv(b.addr.to_string().as_bytes())),
                }
            };
            all.iter().map(up).collect::<Vec<Up>>()
        });
        drop(in_flight);
        let turns = turns(&ups.iter().map(|up| up.weight).collect::<Vec<u32>>());
        self.ups.store(Arc::new(Ups { all: ups, turns }));
    }

    /// Has clients stay with the upstream that answered them first.
    pub fn stick(&mut self, sticky: crate::sticky::Sticky) {
        self.sticky = Some(sticky);
        self.note();
    }

    pub fn sticky(&self) -> Option<&crate::sticky::Sticky> {
        self.sticky.as_ref()
    }

    /// Has a share of the route's clients answered by other upstreams.
    pub fn split(&mut self, canary: crate::canary::Canary) {
        self.canary = Some(canary);
    }

    pub fn canary(&self) -> Option<&crate::canary::Canary> {
        self.canary.as_ref()
    }

    /// Whether a gRPC call can get anywhere from here: only HTTP/2 carries
    /// one, and an upstream without TLS that is not written `h2c://` (or
    /// `unix+h2c//`, on a socket) is spoken to over HTTP/1.1. Where none
    /// can, a request that says it is a call is a request like any other
    /// that says so of itself.
    pub fn carries_calls(&self) -> bool {
        self.calls
    }

    /// Whether any upstream is up that is given new clients, and has not
    /// just refused a connection.
    pub fn any_up(&self) -> bool {
        let resting = self.resting();
        let ups = self.ups.load();
        (ups.all.iter()).any(|up| up.ready && up.weight > 0 && !resting.contains(&up.addr))
    }

    /// Whether any of the route's upstreams is reached over TLS.
    pub fn any_tls(&self) -> bool {
        self.ups.load().all.iter().any(|up| up.tls)
    }

    /// The upstream that a request's cookies name, if they name one of
    /// this route's. Whether it can take the request is another question,
    /// see `usable`.
    pub fn named<'a>(&self, mut said: impl Iterator<Item = &'a str>) -> Option<PeerAddr> {
        let ups = self.ups.load();
        said.find_map(|said| {
            let named = (ups.all.iter()).find(|up| up.token.as_deref() == Some(said))?;
            Some(named.addr.clone())
        })
    }

    /// An upstream by its address, if a request can be given to it now:
    /// it is up, has not just refused a connection, and has not refused
    /// this very request.
    pub fn usable(&self, addr: &PeerAddr, failed: &[PeerAddr]) -> Option<Up> {
        if failed.contains(addr) || self.resting().contains(addr) {
            return None;
        }
        let ups = self.ups.load();
        (ups.all.iter())
            .find(|up| up.ready && up.addr == *addr)
            .cloned()
    }

    /// Whether one of the backends that can be asked fits `free`, without
    /// choosing one: no turn is taken.
    pub fn any(&self, free: &dyn Fn(&PeerAddr) -> bool) -> bool {
        let ups = self.ups.load();
        ups.all.iter().any(|up| up.ready && free(&up.addr))
    }

    /// Picks a healthy backend for a client, or `None` when all are down.
    /// Backends in `failed` already refused this request and are skipped.
    pub fn select(&self, client: Option<std::net::IpAddr>, failed: &[PeerAddr]) -> Option<Up> {
        self.select_where(client, failed, &|_| true)
    }

    /// As `select`, among the backends that `free` lets through. Where
    /// requests are hashed, by the client's address.
    pub fn select_where(
        &self,
        client: Option<std::net::IpAddr>,
        failed: &[PeerAddr],
        free: &dyn Fn(&PeerAddr) -> bool,
    ) -> Option<Up> {
        let key = client.map(|ip| keyed(&address_key(ip)));
        self.select_by(key, failed, free)
    }

    /// As `select_where`, by what `key_of` gave for the request.
    pub fn select_for(
        &self,
        key: Option<&[u8]>,
        failed: &[PeerAddr],
        free: &dyn Fn(&PeerAddr) -> bool,
    ) -> Option<Up> {
        self.select_by(key.map(keyed), failed, free)
    }

    fn select_by(
        &self,
        key: Option<u64>,
        failed: &[PeerAddr],
        free: &dyn Fn(&PeerAddr) -> bool,
    ) -> Option<Up> {
        use crate::config::Fallback;
        let ups = self.ups.load();
        let resting = self.resting();
        let pick = |skip_resting: bool| {
            let fit = |addr: &PeerAddr| {
                !failed.contains(addr) && !(skip_resting && resting.contains(addr)) && free(addr)
            };
            let accept = |up: &Up| up.ready && fit(&up.addr);
            match &self.lb {
                Balancer::RoundRobin(_) => in_turn(&ups, &self.turn, accept).cloned(),
                Balancer::LeastConn(_) => self.least_busy(&ups, accept),
                Balancer::Random(_, draws) => {
                    drawn(&ups, *draws, accept, &mut |below| fastrand::u64(..below))
                }
                // The upstream that the key ranks first of those that can
                // be had; and with nothing to hash, as the fallback says.
                Balancer::Hash(_, fallback) => match (key, fallback) {
                    (Some(key), _) => hashed(&ups, key, accept).cloned(),
                    (None, Fallback::RoundRobin) => in_turn(&ups, &self.turn, accept).cloned(),
                    (None, Fallback::LeastConn) => self.least_busy(&ups, accept),
                    (None, Fallback::Random) => {
                        drawn(&ups, 2, accept, &mut |below| fastrand::u64(..below))
                    }
                },
            }
        };
        // A resting upstream is better than none at all.
        match pick(true) {
            None if !resting.is_empty() => pick(false),
            found => found,
        }
    }

    /// What a request is hashed by on this route: the first of what
    /// `balance hash` names that it has. None where it has none of them, or
    /// the route does not hash.
    pub fn key_of(
        &self,
        request: &RequestHeader,
        client: Option<std::net::IpAddr>,
    ) -> Option<Vec<u8>> {
        use crate::config::HashBy;
        let key = |by: &HashBy| match by {
            HashBy::Uri => Some(
                (request.uri.path_and_query())
                    .map_or("/", |uri| uri.as_str())
                    .as_bytes()
                    .to_vec(),
            ),
            HashBy::Path => Some(request.uri.path().as_bytes().to_vec()),
            HashBy::Ip => client.map(|ip| address_key(ip).to_vec()),
            // Every line of it, in order, as one: a client that sends it
            // twice is not hashed by whichever one is looked at.
            HashBy::Header(name) => {
                let mut lines = request.headers.get_all(name.as_str()).iter();
                let first = lines.next()?;
                let mut key = first.as_bytes().to_vec();
                for line in lines {
                    key.extend_from_slice(b", ");
                    key.extend_from_slice(line.as_bytes());
                }
                Some(key)
            }
            // Every one of the name, as one, as with a header.
            HashBy::Cookie(name) => {
                let mut key: Option<Vec<u8>> = None;
                let cookies = (request.headers.get_all(http::header::COOKIE).iter())
                    .flat_map(|cookies| cookies.as_bytes().split(|byte| *byte == b';'));
                for cookie in cookies {
                    let named = cookie.trim_ascii().strip_prefix(name.as_bytes());
                    if let Some(value) = named.and_then(|named| named.strip_prefix(b"=")) {
                        let key = key.get_or_insert_with(Vec::new);
                        if !key.is_empty() {
                            key.push(b';');
                        }
                        key.extend_from_slice(value);
                    }
                }
                key
            }
            // Every value of it, as one, as with a header.
            HashBy::Query(name) => {
                let query = request.uri.query()?;
                let mut key: Option<Vec<u8>> = None;
                for pair in query.split('&') {
                    let (named, value) = pair.split_once('=').unwrap_or((pair, ""));
                    if named == name {
                        let key = key.get_or_insert_with(Vec::new);
                        if !key.is_empty() {
                            key.push(b',');
                        }
                        key.extend_from_slice(value.as_bytes());
                    }
                }
                key
            }
        };
        // One that is there but says nothing is as one that is not: all such
        // requests would go to one upstream.
        (self.hash_by.iter()).find_map(|by| key(by).filter(|key| !key.is_empty()))
    }

    /// Notes that a request could not connect to `addr`, so that the next
    /// ones go elsewhere for a while.
    pub fn failed_to_connect(&self, addr: &PeerAddr) {
        let mut resting = self.resting.lock().unwrap();
        resting.insert(addr.clone(), Instant::now());
        self.resting_count.store(resting.len(), Ordering::Relaxed);
    }

    /// The upstreams being passed over right now.
    fn resting(&self) -> Vec<PeerAddr> {
        if self.resting_count.load(Ordering::Relaxed) == 0 {
            return Vec::new();
        }
        let mut resting = self.resting.lock().unwrap();
        resting.retain(|_, since| since.elapsed() < REST);
        self.resting_count.store(resting.len(), Ordering::Relaxed);
        resting.keys().cloned().collect()
    }

    fn least_busy(&self, ups: &Ups, accept: impl Fn(&Up) -> bool) -> Option<Up> {
        // How busy each upstream is, asked once for each: `None` for one
        // that cannot be given the request. Read from the upstreams as they
        // are set down, without a lock that every request would take.
        let busy: Vec<Option<u64>> = (ups.all.iter())
            .map(|up| accept(up).then(|| up.busy()))
            .collect();
        // The least busy for its weight: one with twice the weight of
        // another is as busy as that one with twice the requests. Of
        // those that are equally busy, the one whose turn comes first
        // counting from this request's: they take turns by their weights,
        // as they do without `least_conn`, which is what this comes to
        // while no two requests overlap.
        let start = self.turn.fetch_add(1, Ordering::Relaxed) % ups.turns.len().max(1);
        let (before, from) = ups.turns.split_at(start.min(ups.turns.len()));
        (from.iter().chain(before))
            .filter_map(|at| {
                let at = usize::from(*at);
                Some((ups.all.get(at)?, (*busy.get(at)?)?))
            })
            .min_by(|(a, a_busy), (b, b_busy)| {
                (a_busy * u64::from(b.weight)).cmp(&(b_busy * u64::from(a.weight)))
            })
            .map(|(up, _)| up.clone())
    }

    /// Whether the pool balances by the requests in progress.
    fn by_load(&self) -> bool {
        use crate::config::Fallback;
        matches!(
            self.lb,
            Balancer::LeastConn(_)
                | Balancer::Random(..)
                | Balancer::Hash(_, Fallback::LeastConn | Fallback::Random)
        )
    }

    /// Counts a request as in progress on an upstream until the returned
    /// value is dropped. `None` for pools that do not balance by load.
    pub fn begin(&self, addr: &PeerAddr) -> Option<InFlight> {
        if !self.by_load() {
            return None;
        }
        // The count of an upstream as it is set down; one that has gone
        // from there since it was picked has its count in the list.
        let ups = self.ups.load();
        let count =
            match (ups.all.iter()).find_map(|up| up.busy.as_ref().filter(|_| up.addr == *addr)) {
                Some(count) => count.clone(),
                None => {
                    let mut counts = self.in_flight.lock().unwrap();
                    counts.entry(addr.clone()).or_default().clone()
                }
            };
        count.fetch_add(1, Ordering::Relaxed);
        Some(InFlight(count))
    }

    /// Every backend's address and whether it is in rotation.
    pub fn health(&self) -> Vec<(String, bool)> {
        with_lb!(&self.lb, lb => {
            let backends = lb.backends();
            let all = backends.get_backend();
            all.iter()
                .map(|b| (shown(&b.addr), backends.ready(b)))
                .collect()
        })
    }

    /// Runs whatever upkeep is due. Called about once a second.
    pub async fn maintain(&self) {
        // The gate learns which upstreams there are to give requests to: one
        // that is new gets them gradually, and one that came back has
        // places nobody announced.
        if let Some(gate) = &self.gate {
            let up: Vec<PeerAddr> = with_lb!(&self.lb, lb => {
                let backends = lb.backends();
                let all = backends.get_backend();
                all.iter()
                    .filter(|b| backends.ready(b))
                    .map(|b| b.addr.clone())
                    .collect()
            });
            gate.seen(&up);
        }
        let dns_due = self.uses_dns && due(&mut self.last_dns.lock().unwrap(), DNS_INTERVAL);
        if dns_due {
            self.resolver.refresh().await;
            let _ = with_lb!(&self.lb, lb => lb.update().await);
            // Forget upstreams that are gone and have nothing in progress,
            // and whose count nobody holds: not the upstreams as they are
            // set down, which a request may still pick until they are set
            // down again, and count itself on.
            let current = with_lb!(&self.lb, lb => lb.backends().get_backend());
            self.in_flight.lock().unwrap().retain(|addr, count| {
                Arc::strong_count(count) > 1
                    || count.load(Ordering::Relaxed) > 0
                    || current.iter().any(|b| &b.addr == addr)
            });
        }
        let health_due = {
            let mut last = self.last_health.lock().unwrap();
            let is_due = last.is_none_or(|t| t.elapsed() >= HEALTH_INTERVAL);
            if is_due {
                *last = Some(Instant::now());
            }
            is_due
        };
        if health_due {
            with_lb!(&self.lb, lb => lb.backends().run_health_check(true).await);
        }
        if dns_due || health_due {
            self.note();
        }
    }
}

/// The upstreams of a pool as requests are given to them.
#[derive(Default)]
struct Ups {
    all: Vec<Up>,
    /// Whose turn it is, turn after turn: the places in `all` of the
    /// upstreams, each as often as its weight says and spread as evenly
    /// as can be. With equal weights that is each of them once.
    turns: Vec<u16>,
}

/// The order in which upstreams of these weights take turns: nginx's
/// smooth weighted round robin, written down for one round. Of weights 5,
/// 1 and 1 it makes `a a b a c a a`, where repeating each as often as its
/// weight would send five requests in a row to one upstream.
///
/// Every upstream gains its weight each turn, the one that has most takes
/// the turn, and gives back the sum of all weights.
fn turns(weights: &[u32]) -> Vec<u16> {
    let gcd = |a: u32, b: u32| {
        let (mut a, mut b) = (a, b);
        while b != 0 {
            (a, b) = (b, a % b);
        }
        a
    };
    let common = weights.iter().copied().fold(0, gcd).max(1);
    let weights: Vec<i64> = weights.iter().map(|w| i64::from(w / common)).collect();
    let all: i64 = weights.iter().sum();
    let mut has = vec![0i64; weights.len()];
    let mut turns = Vec::with_capacity(all as usize);
    for _ in 0..all {
        let mut most = 0;
        for (i, weight) in weights.iter().enumerate() {
            has[i] += weight;
            if has[i] > has[most] {
                most = i;
            }
        }
        has[most] -= all;
        turns.push(most as u16);
    }
    turns
}

/// FNV-1a, 64 bits: a hash that has no seed and is written down, so that
/// every replica, and every version, hashes a key to the same upstream.
fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// MurmurHash3's last step, which spreads every bit of `k` over all of
/// them: FNV alone leaves its high bits alike for keys that differ late.
fn mixed(mut k: u64) -> u64 {
    k ^= k >> 33;
    k = k.wrapping_mul(0xff51_afd7_ed55_8ccd);
    k ^= k >> 33;
    k = k.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    k ^ (k >> 33)
}

/// The hash of a key to hash a request by.
fn keyed(key: &[u8]) -> u64 {
    mixed(fnv(key))
}

/// What a client's address is hashed as.
fn address_key(ip: std::net::IpAddr) -> [u8; 16] {
    match ip {
        std::net::IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        std::net::IpAddr::V6(ip) => ip.octets(),
    }
}

/// The upstream that `key` ranks first, of those that `accept` lets have
/// it and that are given new requests: rendezvous hashing, weighed, where
/// each upstream draws a number for the key and the largest wins, an
/// upstream of twice the weight as often as two. One that is out has its
/// keys spread over the others by their weights, and gets them back when
/// it is in again; nobody else's move.
fn hashed(ups: &Ups, key: u64, accept: impl Fn(&Up) -> bool) -> Option<&Up> {
    let score = |up: &Up| {
        // A number in (0, 1) of the key and the upstream together, and of
        // it what makes the weights the shares: w / -ln(u).
        let drawn = ((mixed(key ^ up.node) >> 11) as f64 + 0.5) / (1u64 << 53) as f64;
        f64::from(up.weight) / -drawn.ln()
    };
    (ups.all.iter())
        .filter(|up| up.weight > 0 && accept(up))
        .max_by(|a, b| score(a).total_cmp(&score(b)))
}

/// The upstream whose turn it is, if `accept` takes it. Every call moves
/// the turn on by one.
///
/// A turn of one that cannot be given the request goes to one of the
/// others, each as likely as its weight says. Not to whoever is next in
/// the round: of weights 5, 1 and 1 that would give the second most of
/// the first one's turns, and the third hardly any.
fn in_turn<'a>(ups: &'a Ups, turn: &AtomicUsize, accept: impl Fn(&Up) -> bool) -> Option<&'a Up> {
    let turn = turn.fetch_add(1, Ordering::Relaxed);
    let at = |turn: &u16| ups.all.get(usize::from(*turn));
    let whose = at(ups.turns.get(turn % ups.turns.len().max(1))?)?;
    if accept(whose) {
        return Some(whose);
    }
    let able: Vec<bool> = ups.all.iter().map(accept).collect();
    let able = |turn: &&u16| able.get(usize::from(**turn)).is_some_and(|able| *able);
    let open = ups.turns.iter().filter(able).count();
    if open == 0 {
        return None;
    }
    // Which of them, spread over the turns that fall to others: by the
    // number of the turn, stirred so that turns that come at a regular
    // distance do not all fall to the same one.
    let stirred = (turn as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
    at(ups.turns.iter().filter(able).nth(stirred as usize % open)?)
}

/// Of `draws` upstreams drawn at random among those that `accept` takes,
/// each as likely as its weight says and none twice, the one with the
/// fewest requests in progress for its weight: the power of two choices
/// (Mitzenmacher), as nginx's `random two` and HAProxy's `random` have it.
/// Each draw is as likely to be the first as the second, so of two that
/// are equally busy either is taken as often. `random(below)` is a number
/// under `below`.
fn drawn(
    ups: &Ups,
    draws: u8,
    accept: impl Fn(&Up) -> bool,
    random: &mut dyn FnMut(u64) -> u64,
) -> Option<Up> {
    let able: Vec<bool> = (ups.all.iter())
        .map(|up| up.weight > 0 && accept(up))
        .collect();
    let mut left: u64 = (ups.all.iter().zip(&able))
        .filter(|(_, able)| **able)
        .map(|(up, _)| u64::from(up.weight))
        .sum();
    let mut drawn = [usize::MAX; crate::config::MOST_DRAWS as usize];
    let mut best: Option<(&Up, u64)> = None;
    for n in 0..usize::from(draws).min(drawn.len()) {
        if left == 0 {
            break;
        }
        let mut at = random(left);
        let found = (ups.all.iter().enumerate()).find(|(i, up)| {
            if !able[*i] || drawn[..n].contains(i) {
                return false;
            }
            let weight = u64::from(up.weight);
            match at < weight {
                true => true,
                false => {
                    at -= weight;
                    false
                }
            }
        });
        let Some((i, up)) = found else {
            break;
        };
        drawn[n] = i;
        left -= u64::from(up.weight);
        let busy = up.busy();
        // Busier for its weight than the best so far: `busy / weight`
        // against the other's, without a division.
        best = match best {
            Some((other, other_busy))
                if other_busy * u64::from(up.weight) <= busy * u64::from(other.weight) =>
            {
                Some((other, other_busy))
            }
            _ => Some((up, busy)),
        };
    }
    best.map(|(up, _)| up.clone())
}

fn due(last: &mut Instant, interval: Duration) -> bool {
    if last.elapsed() >= interval {
        *last = Instant::now();
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::config::Config;

    #[test]
    fn a_health_answer_says_whether_the_server_serves() {
        assert_eq!(serving(&[0x08, 0x01]), Some(true));
        // NOT_SERVING, SERVICE_UNKNOWN, and UNKNOWN, which is no field.
        assert_eq!(serving(&[0x08, 0x02]), Some(false));
        assert_eq!(serving(&[0x08, 0x03]), Some(false));
        assert_eq!(serving(&[]), Some(false));
        // Fields that a later version may add, before it and after.
        assert_eq!(serving(&[0x12, 0x02, b'o', b'k', 0x08, 0x01]), Some(true));
        assert_eq!(serving(&[0x08, 0x01, 0x18, 0xAC, 0x02]), Some(true));
        // What is no such message.
        assert_eq!(serving(&[0x08]), None);
        assert_eq!(serving(&[0x12, 0x09, b'x']), None);
        assert_eq!(serving(&[0x0D, 1, 2, 3, 4]), None);
        assert_eq!(serving(&[0xFF; 12]), None);
    }

    #[test]
    fn the_health_question_names_the_service() {
        assert_eq!(&Asked::about("", None).question[..], [0, 0, 0, 0, 0]);
        assert_eq!(
            &Asked::about("a.B", None).question[..],
            [0, 0, 0, 0, 5, 0x0A, 3, b'a', b'.', b'B']
        );
    }

    /// Where "alice" goes of 10.0.0.1:80 to 10.0.0.3:80, as written down once:
    /// a change of the hash would move every key, in every replica, at once.
    const PINNED_ALICE: &str = "10.0.0.2:80";

    async fn pool(balance: &str) -> Pool {
        let config = Config::parse(&format!(
            ":80 {{\n reverse_proxy 10.0.0.1:80 10.0.0.2:80 10.0.0.3:80 {{\n  balance {balance}\n }}\n}}"
        ))
        .unwrap();
        let crate::config::Handler::Proxy(route) = &config.sites[0].routes[0].handler else {
            panic!()
        };
        Pool::new(route, &[], None).await
    }

    /// An upstream named by SRV records: its targets with their shares,
    /// held to the name the records are of; kept when a lookup fails, kept
    /// a while when the name has none, and let go at once where a record
    /// says there is no such service.
    #[tokio::test]
    async fn srv_targets_are_kept_as_long_as_they_should_be() {
        use crate::tls::dns::lookup::{
            name,
            tests::{Zone, fake_server, rr},
        };
        use hickory_proto::rr::rdata::{A, SRV};
        use hickory_proto::rr::{RData, RecordType};
        let srv = |weight: u16, port: u16, target: &str| {
            RData::SRV(SRV::new(0, weight, port, name(target).unwrap()))
        };
        let zone = Zone::default();
        let at = "_https._tcp.app.test";
        rr(&zone, at, srv(3, 8080, "a.app.test"));
        rr(&zone, at, srv(1, 8081, "b.app.test"));
        rr(&zone, "a.app.test", RData::A(A([10, 0, 0, 1].into())));
        rr(&zone, "b.app.test", RData::A(A([10, 0, 0, 2].into())));
        let (server, _) = fake_server(zone.clone(), vec!["app.test"]).await;
        let config = Config::parse(&format!(
            ":80 {{\n reverse_proxy https://{at} 10.0.0.9:80 {{\n  resolvers {server}\n }}\n}}"
        ))
        .unwrap();
        let crate::config::Handler::Proxy(route) = &config.sites[0].routes[0].handler else {
            panic!()
        };
        let resolver = Resolver {
            upstreams: route.upstreams.clone(),
            weights: route.weights.clone(),
            dns: route.resolvers.clone(),
            resolved: Mutex::new(vec![Vec::new(); 2]),
            none_since: Mutex::new(vec![None; 2]),
            known: Mutex::new(vec![Default::default(); 2]),
        };
        let backends = |resolver: &Resolver| -> Vec<(String, usize, String, bool)> {
            (resolver.backends().into_iter())
                .map(|b| {
                    let meta = b.ext.get::<Meta>().unwrap();
                    (b.addr.to_string(), b.weight, meta.host.clone(), meta.tls)
                })
                .collect()
        };
        resolver.refresh().await;
        let found = vec![
            (
                "10.0.0.1:8080".to_string(),
                150,
                "app.test".to_string(),
                true,
            ),
            (
                "10.0.0.2:8081".to_string(),
                50,
                "app.test".to_string(),
                true,
            ),
            // An address beside them counts as much as one of theirs.
            (
                "10.0.0.9:80".to_string(),
                100,
                "10.0.0.9".to_string(),
                false,
            ),
        ];
        assert_eq!(backends(&resolver), found);

        // No answer: what was found stays.
        let resolver = Resolver {
            dns: vec![
                tokio::net::UdpSocket::bind("127.0.0.1:0")
                    .await
                    .unwrap()
                    .local_addr()
                    .unwrap(),
            ],
            ..resolver
        };
        resolver.refresh().await;
        assert_eq!(backends(&resolver), found);

        // No records: they stay 30 seconds.
        let resolver = Resolver {
            dns: vec![server],
            ..resolver
        };
        zone.lock()
            .unwrap()
            .remove(&(name(at).unwrap(), RecordType::SRV));
        resolver.refresh().await;
        assert_eq!(backends(&resolver), found);
        resolver.none_since.lock().unwrap()[0] = Some(Instant::now() - SRV_GONE);
        resolver.refresh().await;
        assert_eq!(backends(&resolver), found[2..]);

        // Records again, and then one that says there is no such service:
        // gone at once.
        rr(&zone, at, srv(1, 8080, "a.app.test"));
        resolver.refresh().await;
        assert_eq!(backends(&resolver).len(), 2);
        assert_eq!(resolver.none_since.lock().unwrap()[0], None);
        zone.lock()
            .unwrap()
            .insert((name(at).unwrap(), RecordType::SRV), vec![srv(0, 0, ".")]);
        resolver.refresh().await;
        assert_eq!(backends(&resolver), found[2..]);
    }

    #[tokio::test]
    async fn a_call_gets_somewhere_only_over_http2() {
        for (upstreams, carries) in [
            ("10.0.0.1:80", false),
            ("unix//run/app.sock", false),
            ("h2c://10.0.0.1:80", true),
            ("unix+h2c//run/grpc.sock", true),
            ("https://10.0.0.1", true),
            ("10.0.0.1:80 unix+h2c//run/grpc.sock", true),
        ] {
            let config = Config::parse(&format!(":80 {{\n reverse_proxy {upstreams}\n}}")).unwrap();
            let crate::config::Handler::Proxy(route) = &config.sites[0].routes[0].handler else {
                panic!()
            };
            let pool = Pool::new(route, &[], None).await;
            assert_eq!(pool.carries_calls(), carries, "{upstreams}");
        }
    }

    /// A request with a key goes where its key does, the same for every
    /// request with it, and keys are shared out evenly. When an upstream is
    /// out, only its keys move, over the others, and they come back to it
    /// when it is in again. A request with nothing to hash by goes by the
    /// fallback, round robin unless said.
    #[tokio::test]
    async fn requests_go_where_their_key_does() {
        let pool = pool("hash header x-user").await;
        let pick = |key: &str, failed: &[PeerAddr]| {
            (pool.select_for(Some(key.as_bytes()), failed, &|_| true))
                .unwrap()
                .addr
                .to_string()
        };
        let keys: Vec<String> = (0..3000).map(|n| format!("user-{n}")).collect();
        let first: Vec<String> = keys.iter().map(|key| pick(key, &[])).collect();
        let mut share: HashMap<&str, u32> = HashMap::new();
        for (key, up) in keys.iter().zip(&first) {
            assert_eq!(&pick(key, &[]), up, "{key} moved");
            *share.entry(up.as_str()).or_default() += 1;
        }
        assert_eq!(share.len(), 3, "{share:?}");
        assert!(
            share.values().all(|&n| (850..=1150).contains(&n)),
            "{share:?}"
        );
        // The same upstream for the same key in every replica and every
        // version: the hash has no seed.
        assert_eq!(pick("alice", &[]), PINNED_ALICE);

        let out: PeerAddr = "10.0.0.2:80".parse().unwrap();
        for (key, up) in keys.iter().zip(&first) {
            let now = pick(key, std::slice::from_ref(&out));
            match up.as_str() {
                "10.0.0.2:80" => assert_ne!(now, *up, "{key}"),
                _ => assert_eq!(now, *up, "{key} moved for another's being out"),
            }
            assert_eq!(&pick(key, &[]), up, "{key} did not come back");
        }

        // Nothing to hash by: in turn.
        let turns: std::collections::HashSet<String> = (0..3)
            .map(|_| {
                pool.select_for(None, &[], &|_| true)
                    .unwrap()
                    .addr
                    .to_string()
            })
            .collect();
        assert_eq!(turns.len(), 3, "{turns:?}");
    }

    /// What a request is hashed by: the first of what the route names that
    /// it has, every line or value of it as one.
    #[tokio::test]
    async fn the_key_of_a_request() {
        let pool = pool("hash cookie sid header x-user query t uri fallback least_conn").await;
        let request = |uri: &str, headers: &[(&str, &str)]| {
            let mut request = RequestHeader::build("GET", uri.as_bytes(), None).unwrap();
            for (name, value) in headers {
                request.append_header(name.to_string(), *value).unwrap();
            }
            request
        };
        let key = |uri: &str, headers: &[(&str, &str)]| {
            (pool.key_of(&request(uri, headers), None)).map(|key| String::from_utf8(key).unwrap())
        };
        let cookies = [
            ("cookie", "a=1; sid=s1"),
            ("cookie", "sid=s2"),
            ("x-user", "u"),
        ];
        assert_eq!(key("/", &cookies).as_deref(), Some("s1;s2"));
        // An empty one is none: the next is the key.
        assert_eq!(
            key("/", &[("cookie", "sid="), ("x-user", "u")]).as_deref(),
            Some("u")
        );
        assert_eq!(key("/a?t=", &[]).as_deref(), Some("/a?t="));
        assert_eq!(
            key("/", &[("x-user", "u1"), ("x-user", "u2")]).as_deref(),
            Some("u1, u2")
        );
        assert_eq!(key("/a?t=1&b=2&t=3", &[]).as_deref(), Some("1,3"));
        assert_eq!(key("/a?b=2", &[]).as_deref(), Some("/a?b=2"));
        // A cookie whose name only begins as the one named is another.
        assert_eq!(key("/x", &[("cookie", "sids=1")]).as_deref(), Some("/x"));
        // Nothing to hash by: the fallback's to say.
        let pool = super::tests::pool("hash header x-user").await;
        assert_eq!(pool.key_of(&request("/", &[]), None), None);
        assert!(
            pool.key_of(&request("/", &[]), Some([10, 0, 0, 1].into()))
                .is_none()
        );
    }

    async fn weighed(balance: &str, weights: &str) -> Pool {
        let config = Config::parse(&format!(
            ":80 {{\n reverse_proxy 10.0.0.1:80 10.0.0.2:80 10.0.0.3:80 {{\n  balance {balance}\n{weights} }}\n}}"
        ))
        .unwrap();
        let crate::config::Handler::Proxy(route) = &config.sites[0].routes[0].handler else {
            panic!()
        };
        Pool::new(route, &[], None).await
    }

    #[test]
    fn turns_are_spread_as_evenly_as_the_weights_allow() {
        assert_eq!(turns(&[5, 1, 1]), [0, 0, 1, 0, 2, 0, 0]);
        // Equal weights are each in turn, whatever the weight.
        assert_eq!(turns(&[1, 1, 1]), [0, 1, 2]);
        assert_eq!(turns(&[7, 7]), [0, 1]);
        // What the weights have in common does not make the round longer.
        assert_eq!(turns(&[2, 4]), [1, 0, 1]);
        assert_eq!(turns(&[50, 100]), [1, 0, 1]);
        // One that is given nothing has no turn.
        assert_eq!(turns(&[0, 3]), [1]);
        assert_eq!(turns(&[3, 0, 3]), [0, 2]);
        assert_eq!(turns(&[0, 0]), Vec::<u16>::new());
        assert_eq!(turns(&[]), Vec::<u16>::new());
        // Each as often as its weight, and the heavy one never all at once.
        let round = turns(&[100, 7, 1]);
        assert_eq!(round.len(), 108);
        for (at, weight) in [100, 7, 1].iter().enumerate() {
            assert_eq!(
                round
                    .iter()
                    .filter(|turn| usize::from(**turn) == at)
                    .count(),
                *weight
            );
        }
        let light: Vec<usize> = (0..108).filter(|at| round[*at] != 0).collect();
        assert!(
            light.windows(2).all(|pair| pair[1] - pair[0] <= 16),
            "{light:?}"
        );
    }

    #[tokio::test]
    async fn upstreams_take_turns_by_their_weights() {
        let pool = weighed("round_robin", "  weight 10.0.0.1:80 5\n").await;
        let picks = |n: usize, failed: &[PeerAddr]| -> Vec<String> {
            (0..n)
                .map(|_| pool.select(None, failed).unwrap().addr.to_string())
                .collect()
        };
        let count = |picks: &[String], addr: &str| picks.iter().filter(|p| *p == addr).count();
        let seventy = picks(70, &[]);
        assert_eq!(count(&seventy, "10.0.0.1:80"), 50);
        assert_eq!(count(&seventy, "10.0.0.2:80"), 10);
        assert_eq!(count(&seventy, "10.0.0.3:80"), 10);
        // Never five in a row to the heavy one, which a round has.
        let runs = seventy.split(|p| p != "10.0.0.1:80").map(<[String]>::len);
        assert!(runs.max().unwrap() <= 4, "{seventy:?}");
        // Without the heavy one the others share what there is.
        let heavy: PeerAddr = "10.0.0.1:80".parse().unwrap();
        let rest = picks(70, std::slice::from_ref(&heavy));
        assert_eq!(count(&rest, "10.0.0.1:80"), 0);
        assert!((25..=45).contains(&count(&rest, "10.0.0.2:80")), "{rest:?}");
    }

    #[tokio::test]
    async fn an_upstream_of_no_weight_is_given_nobody_new() {
        for balance in ["round_robin", "least_conn", "ip_hash", "random", "random 1"] {
            let pool = weighed(balance, "  weight 10.0.0.2:80 0\n").await;
            for n in 0..=255u8 {
                let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, n));
                let picked = pool.select(Some(ip), &[]).unwrap();
                assert_ne!(picked.addr.to_string(), "10.0.0.2:80", "{balance}");
            }
            // Nor when the others have refused the request.
            let others: Vec<PeerAddr> = ["10.0.0.1:80", "10.0.0.3:80"]
                .iter()
                .map(|addr| addr.parse().unwrap())
                .collect();
            assert!(pool.select(None, &others).is_none(), "{balance}");
            // It is there for who stays with it, all the same.
            let drained: PeerAddr = "10.0.0.2:80".parse().unwrap();
            assert_eq!(pool.usable(&drained, &[]).unwrap().weight, 0, "{balance}");
        }
    }

    #[tokio::test]
    async fn the_least_busy_is_the_least_busy_for_its_weight() {
        let pool = weighed("least_conn", "  weight 10.0.0.1:80 3\n").await;
        // Ten requests that stay in progress: six, two and two.
        let mut held = Vec::new();
        let mut on: HashMap<String, u32> = HashMap::new();
        for _ in 0..10 {
            let picked = pool.select(None, &[]).unwrap();
            held.push(pool.begin(&picked.addr));
            *on.entry(picked.addr.to_string()).or_default() += 1;
        }
        assert_eq!(on["10.0.0.1:80"], 6, "{on:?}");
        assert_eq!((on["10.0.0.2:80"], on["10.0.0.3:80"]), (2, 2), "{on:?}");
    }

    /// Of two drawn, the less busy: the busiest of three is never given a
    /// request while the other two are idle, since one of them is always
    /// drawn.
    #[tokio::test]
    async fn of_two_drawn_the_less_busy_takes_the_request() {
        let pool = weighed("random", "").await;
        let busy: PeerAddr = "10.0.0.1:80".parse().unwrap();
        let held: Vec<_> = (0..5).map(|_| pool.begin(&busy)).collect();
        let mut to: HashMap<String, u32> = HashMap::new();
        for _ in 0..300 {
            let picked = pool.select(None, &[]).unwrap();
            *to.entry(picked.addr.to_string()).or_default() += 1;
        }
        assert_eq!(to.get("10.0.0.1:80"), None, "{to:?}");
        // The other two share what there is, as their draws fall.
        assert!((100..=200).contains(&to["10.0.0.2:80"]), "{to:?}");
        // When those are over, it is drawn as often as the others.
        drop(held);
        let mut to: HashMap<String, u32> = HashMap::new();
        for _ in 0..3000 {
            let picked = pool.select(None, &[]).unwrap();
            *to.entry(picked.addr.to_string()).or_default() += 1;
        }
        assert!((800..=1200).contains(&to["10.0.0.1:80"]), "{to:?}");
    }

    /// One draw is plain random, by the weights.
    #[tokio::test]
    async fn one_draw_goes_by_the_weights() {
        let pool = weighed("random 1", "  weight 10.0.0.1:80 3\n").await;
        let busy: PeerAddr = "10.0.0.1:80".parse().unwrap();
        // How busy it is does not matter with nothing to weigh it against.
        let _held: Vec<_> = (0..5).map(|_| pool.begin(&busy)).collect();
        let heavy = (0..5000)
            .filter(|_| pool.select(None, &[]).unwrap().addr == busy)
            .count();
        assert!((2750..=3250).contains(&heavy), "{heavy}");
    }

    /// Busy for its weight: of two drawn, one with three times the weight
    /// is less busy with twice the requests.
    #[tokio::test]
    async fn the_less_busy_is_the_less_busy_for_its_weight() {
        let pool = weighed("random", "  weight 10.0.0.1:80 3\n").await;
        let addr = |at: &str| -> PeerAddr { at.parse().unwrap() };
        let _held: Vec<_> = [("10.0.0.1:80", 2), ("10.0.0.2:80", 1), ("10.0.0.3:80", 1)]
            .iter()
            .flat_map(|(at, n)| (0..*n).map(|_| pool.begin(&addr(at))))
            .collect();
        let ups = pool.ups.load();
        // Drawn: the second, then the first, of weights 1 and 3.
        let mut said = [3u64, 0].into_iter();
        let picked = drawn(&ups, 2, |_| true, &mut |_| said.next().unwrap()).unwrap();
        assert_eq!(picked.addr, addr("10.0.0.1:80"));
        // Of the second and the third, equally busy, the one drawn first.
        // Draws count over the weights of those not drawn yet: 3 for the
        // first, then 1 and 1.
        for (first, then) in [(3u64, 3u64), (4, 3)] {
            let mut said = [first, then].into_iter();
            let picked = drawn(&ups, 2, |_| true, &mut |_| said.next().unwrap()).unwrap();
            let expected = if first == 3 {
                "10.0.0.2:80"
            } else {
                "10.0.0.3:80"
            };
            assert_eq!(picked.addr, addr(expected));
        }
        // One that may not be given the request is not drawn, wherever it
        // stands among those of weight.
        let third = addr("10.0.0.3:80");
        let only_third = |up: &Up| up.addr == third;
        assert_eq!(drawn(&ups, 1, only_third, &mut |_| 0).unwrap().addr, third);
        // None is drawn twice, and nothing is drawn where none may be.
        let mut said = [0u64, 0, 0].into_iter();
        let only_first = |up: &Up| up.addr == addr("10.0.0.1:80");
        let picked = drawn(&ups, 3, only_first, &mut |_| said.next().unwrap()).unwrap();
        assert_eq!(picked.addr, addr("10.0.0.1:80"));
        assert!(drawn(&ups, 2, |_| false, &mut |_| unreachable!()).is_none());
    }

    #[tokio::test]
    async fn requests_that_do_not_overlap_go_by_the_weights_too() {
        let pool = weighed("least_conn", "  weight 10.0.0.1:80 3\n").await;
        let mut to: HashMap<String, u32> = HashMap::new();
        for _ in 0..40 {
            // Each is over before the next comes.
            let picked = pool.select(None, &[]).unwrap();
            drop(pool.begin(&picked.addr));
            *to.entry(picked.addr.to_string()).or_default() += 1;
        }
        assert_eq!(to["10.0.0.1:80"], 24, "{to:?}");
        assert_eq!((to["10.0.0.2:80"], to["10.0.0.3:80"]), (8, 8), "{to:?}");
    }

    #[tokio::test]
    async fn a_light_upstream_is_found_when_a_heavy_one_is_out() {
        let weights = "  weight 10.0.0.1:80 100\n  weight 10.0.0.2:80 0\n";
        let pool = weighed("ip_hash", weights).await;
        let heavy: PeerAddr = "10.0.0.1:80".parse().unwrap();
        for n in 0..2000u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0xC000_0200 + n * 13));
            let picked = pool.select(Some(ip), std::slice::from_ref(&heavy));
            let picked = picked.unwrap_or_else(|| panic!("nobody for {ip}"));
            assert_eq!(picked.addr.to_string(), "10.0.0.3:80");
        }
    }

    #[tokio::test]
    async fn clients_are_hashed_to_upstreams_by_their_weights() {
        let pool = weighed("ip_hash", "  weight 10.0.0.1:80 4\n").await;
        let mut share: HashMap<String, u32> = HashMap::new();
        for n in 0..3000u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0xC000_0200 + n * 7));
            let first = pool.select(Some(ip), &[]).unwrap().addr;
            assert_eq!(pool.select(Some(ip), &[]).unwrap().addr, first);
            *share.entry(first.to_string()).or_default() += 1;
        }
        // Four parts of six, give or take what hashing gives and takes.
        let heavy = share["10.0.0.1:80"];
        assert!((1700..=2300).contains(&heavy), "{share:?}");
        assert!(
            share["10.0.0.2:80"] > 250 && share["10.0.0.3:80"] > 250,
            "{share:?}"
        );
    }

    #[tokio::test]
    async fn ip_hash_is_sticky_and_spreads_clients() {
        let pool = pool("ip_hash").await;
        let pick = |ip: IpAddr, failed: &[PeerAddr]| pool.select(Some(ip), failed).unwrap().addr;

        let mut share: HashMap<String, u32> = HashMap::new();
        for n in 0..=255u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, n));
            let first = pick(ip, &[]);
            assert_eq!(pick(ip, &[]), first, "{ip} moved between requests");
            *share.entry(first.to_string()).or_default() += 1;
        }
        // Every upstream gets a fair part of 256 clients.
        assert_eq!(share.len(), 3, "{share:?}");
        assert!(share.values().all(|&n| n > 40), "{share:?}");

        // A client whose upstream refuses the connection goes to another
        // one, and stays there for as long as the first is out.
        let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let home = pick(ip, &[]);
        let fallback = pick(ip, std::slice::from_ref(&home));
        assert_ne!(fallback, home);
        assert_eq!(pick(ip, std::slice::from_ref(&home)), fallback);
        // A client with no known address is still served.
        assert!(pool.select(None, &[]).is_some());
    }

    #[tokio::test]
    async fn least_conn_prefers_idle_upstreams() {
        let pool = pool("least_conn").await;
        let pick = || pool.select(None, &[]).unwrap();

        // Three requests in progress land on three different upstreams.
        let (a, b, c) = (pick(), pick(), pick());
        let mut held = vec![pool.begin(&a.addr), pool.begin(&b.addr)];
        let third = pick();
        assert!(third.addr != a.addr && third.addr != b.addr);
        held.push(pool.begin(&third.addr));
        let _ = c;

        // With all equally busy they take turns; a fourth makes one busier.
        let fourth = pick();
        held.push(pool.begin(&fourth.addr));
        for _ in 0..4 {
            assert_ne!(pick().addr, fourth.addr);
        }
        // When a request finishes, its upstream is the least busy again.
        let finished = held.remove(0);
        drop(finished);
        for _ in 0..4 {
            assert_eq!(pick().addr, a.addr);
        }
        // An upstream that refused the request is skipped however idle.
        assert_ne!(
            pool.select(None, std::slice::from_ref(&a.addr))
                .unwrap()
                .addr,
            a.addr
        );
    }

    #[tokio::test]
    async fn a_failed_upstream_rests() {
        let pool = pool("round_robin").await;
        let picks = |n: usize| -> BTreeSet<String> {
            (0..n)
                .map(|_| pool.select(None, &[]).unwrap().addr.to_string())
                .collect()
        };
        let down = pool.select(None, &[]).unwrap().addr;
        pool.failed_to_connect(&down);
        let used = picks(9);
        assert_eq!(used.len(), 2, "{used:?}");
        assert!(!used.contains(&down.to_string()));

        // After the rest it is tried again.
        let long_ago = Instant::now() - REST * 2;
        pool.resting.lock().unwrap().insert(down.clone(), long_ago);
        assert_eq!(picks(9).len(), 3);
        assert_eq!(pool.resting_count.load(Ordering::Relaxed), 0);

        // With every upstream resting, requests are still attempted.
        for _ in 0..3 {
            let next = pool.select(None, &[]).unwrap().addr;
            pool.failed_to_connect(&next);
        }
        assert_eq!(pool.resting.lock().unwrap().len(), 3);
        assert!(pool.select(None, &[]).is_some());
    }

    #[tokio::test]
    async fn round_robin_ignores_the_client() {
        let pool = pool("round_robin").await;
        assert!(pool.begin(&pool.select(None, &[]).unwrap().addr).is_none());
        let ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let seen: BTreeSet<String> = (0..3)
            .map(|_| pool.select(ip, &[]).unwrap().addr.to_string())
            .collect();
        assert_eq!(seen.len(), 3);
    }
}
