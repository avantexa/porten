//! The validated configuration model. Everything outside this module works
//! with [`Config`] and never sees Proxyfile syntax, so other config sources
//! (for example a Kubernetes controller) can produce the same model.

pub mod lexer;
mod pattern;
mod template;
pub use pattern::{Group, Pattern};
pub use template::{Capture, Of, Template, Values, Var};
pub mod parser;
pub mod snippets;
pub mod source;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use http::request::Parts;

use crate::client::{Net, PRIVATE_RANGES};
use crate::protect::{Action, Finding};
use lexer::Pos;
use parser::{Directive, Word};

/// The project name, read from Cargo.toml only here.
pub const APP: &str = env!("CARGO_PKG_NAME");
pub const DEFAULT_FILE: &str = "Proxyfile";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub pos: Option<Pos>,
    pub msg: String,
}

impl ConfigError {
    pub fn at(pos: Pos, msg: impl Into<String>) -> Self {
        Self {
            pos: Some(pos),
            msg: msg.into(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.pos {
            Some(p) => write!(f, "{}:{}: {}", p.line, p.col, self.msg),
            None => f.write_str(&self.msg),
        }
    }
}

impl std::error::Error for ConfigError {}

type Result<T> = std::result::Result<T, ConfigError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub global: Global,
    pub sites: Vec<Site>,
    /// The sites that are a port and speak no HTTP: `tcp://:5432`.
    pub ports: Vec<PortSite>,
}

/// Where certificates and the ACME account are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StorageKind {
    /// Files under `storage`.
    #[default]
    Directory,
    /// Secrets in the namespace the proxy's pod runs in, which replicas
    /// share.
    Kubernetes,
}

/// Which Ingress resources of the cluster become sites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ingress {
    pub class: String,
    /// Empty for all namespaces.
    pub namespaces: Vec<String>,
    /// The longest `timeout` an Ingress may ask for, in seconds.
    pub max_timeout: u64,
    /// What every site from an Ingress imports, as an `import` line: what
    /// no Ingress can take away.
    pub snippet: Option<String>,
    /// The snippets that an Ingress may name for its site, with
    /// `porten/import`.
    pub offer: Vec<String>,
}

/// The longest `timeout` an Ingress may ask for unless `max_timeout` says
/// otherwise. Every length of a timeout in use costs memory while there is
/// traffic, more the longer it is (see "How it runs").
pub const MAX_TIMEOUT: u64 = 300;

impl Default for Ingress {
    fn default() -> Self {
        Ingress {
            class: APP.to_string(),
            namespaces: Vec::new(),
            max_timeout: MAX_TIMEOUT,
            snippet: None,
            offer: Vec::new(),
        }
    }
}

/// Where the Docker API is reached.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DockerEndpoint {
    /// A Unix socket: Docker's own, or that of `porten docker-gate`.
    Unix(PathBuf),
    /// `host:port`, spoken to in plain HTTP: `porten docker-gate` on a
    /// network of its own.
    Tcp(String),
}

impl fmt::Display for DockerEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DockerEndpoint::Unix(path) => write!(f, "unix://{}", path.display()),
            DockerEndpoint::Tcp(address) => write!(f, "tcp://{address}"),
        }
    }
}

/// Sites from the labels of Docker containers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Docker {
    pub endpoint: DockerEndpoint,
    /// The names that labels may claim. Never empty.
    pub hosts: Vec<HostPattern>,
    /// The network that upstreams are reached on, where a container is on
    /// more than one and its labels do not say.
    pub network: Option<String>,
    /// A snippet that every site from labels imports, with its arguments:
    /// `import` and what follows it.
    pub import: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Global {
    pub email: Option<String>,
    pub acme_ca: AcmeCa,
    /// PEM file with the root certificate of a private ACME authority.
    pub acme_ca_root: Option<PathBuf>,
    /// Prove control of domains through DNS records instead of over HTTP.
    pub acme_dns: Option<Dns>,
    /// The local directory for certificates and the ACME account, and for
    /// the sockets the proxy's own processes talk over.
    pub storage: PathBuf,
    /// Databases that say where an address is from: `crate::geo`.
    pub geoip: Vec<PathBuf>,
    /// Where certificates and the ACME account are kept.
    pub storage_kind: StorageKind,
    /// Serve Kubernetes Ingress resources as sites.
    pub ingress: Option<Ingress>,
    /// Serve Gateway API resources as sites, in these namespaces; in all if
    /// none is given.
    pub gateway: Option<Vec<String>>,
    /// The ports kept for what the cluster's Gateways pass on, which are
    /// listened on from the start: whether each is of UDP, and its number.
    pub gateway_ports: Vec<(bool, u16)>,
    /// Where clients reach the proxy, for the status of those Ingresses and
    /// Gateways. Empty to find out from the cluster.
    pub ingress_address: Vec<String>,
    /// Serve sites that Docker containers ask for with labels.
    pub docker: Option<Docker>,
    /// Where the spans of requests are sent, and which are.
    pub tracing: Option<Tracing>,
    pub bind: IpAddr,
    pub http_port: u16,
    pub https_port: u16,
    /// Port that HTTP-to-HTTPS redirects send clients to. It differs from
    /// `https_port` when something in front maps ports, such as a
    /// Kubernetes Service exposing 443 for a container that listens on 8443.
    pub https_redirect_port: u16,
    pub admin: Option<SocketAddr>,
    pub log: LogFormat,
    /// Which fields the line of a request has, where the config picks them.
    pub log_fields: Option<LogFields>,
    pub log_color: LogColor,
    /// Write the log to a file instead of standard output.
    pub log_file: Option<LogFile>,
    /// Write the lines of requests to a file of their own.
    pub access_log: Option<LogFile>,
    /// How long in-flight requests get to finish after SIGTERM.
    pub grace_period: u64,
    /// Hand open WebSockets to a proxy that takes over from this one.
    pub websocket_handover: bool,
    /// A file with a key that a proxy which asks to take over has to show
    /// it has; made there if there is none. See `handover_key`.
    pub handover_key: Option<PathBuf>,
    /// Send each HTTP/1 header name on as it came (`header_case preserve`).
    pub keep_header_case: bool,
    /// Seconds a client connection may stay open without a request on it.
    pub idle_timeout: u64,
    /// Seconds a client has for its TLS handshake, from when it connected,
    /// if the configuration says.
    pub handshake_timeout: Option<u64>,
    /// Largest request body, in bytes, a route accepts unless it says otherwise.
    pub max_body: u64,
    /// How many bytes of responses the cache keeps, for all sites together.
    pub cache_size: u64,
    /// Proxies in front of this one whose `X-Forwarded-*` headers are believed.
    pub trusted_proxies: Vec<Net>,
    /// Where connections to the ports of sites come from that begin with a
    /// PROXY header, which says whose they are.
    pub proxy_protocol: Vec<Net>,
    /// The prefixes of the translators (NAT64, SIIT) that IPv4 clients come
    /// through: a client in one is the IPv4 address in it.
    pub nat64: Vec<crate::client::Nat64>,
    /// Also serve HTTPS sites over HTTP/3, on the UDP port of the same number.
    pub http3: bool,
    /// `tls_protocols`: whether TLS 1.2 and TLS 1.3 are offered.
    pub tls12: bool,
    pub tls13: bool,
    /// `tls_ciphers`: the cipher suites offered, by IANA's names; all that
    /// rustls has where empty.
    pub tls_ciphers: Vec<String>,
    /// `tls_curves`: the key exchanges offered; all where empty.
    pub tls_curves: Vec<String>,
    /// Tell the other replicas of the proxy what this one knows, and hear
    /// from them.
    pub replicas: Option<Replicas>,
}

/// The name in a replica's certificate that says it is one, unless
/// certificates are given with another.
pub const REPLICA_NAME: &str = concat!(env!("CARGO_PKG_NAME"), "-replica");

/// `replicas <[address:]port> <replica>...`, with certificates in its block
/// if the replicas are given theirs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replicas {
    /// Where this replica listens for the others: on this port, and on
    /// this address if one is given, else on `bind`.
    pub listen: Option<IpAddr>,
    pub port: u16,
    /// Names or addresses of the replicas, each with its port.
    pub peers: Vec<(String, u16)>,
    /// The certificates the replicas prove themselves with. Without them
    /// each replica makes its own and publishes it in `storage`.
    pub given: Option<GivenCertificates>,
}

/// `cert`, `key`, `ca` and `name` in the block of `replicas`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GivenCertificates {
    /// This replica's certificate, with whatever lies between it and `ca`.
    pub cert: PathBuf,
    pub key: PathBuf,
    /// The authorities whose certificates make a replica.
    pub ca: PathBuf,
    /// The name a certificate must be for.
    pub name: String,
}

/// `acme_dns <provider> <settings>...`, and in its block:
/// `delegated_to <name>`, `resolvers <address>...`.
#[derive(Clone)]
pub struct Dns {
    pub name: String,
    settings: Vec<String>,
    pub provider: Arc<dyn crate::plugin::DnsProvider>,
    /// Where every challenge record is put, where `_acme-challenge` of
    /// each name is a CNAME to it, in a zone the provider can change.
    pub delegated_to: Option<String>,
    /// The resolvers that find the nameservers a record must reach; this
    /// machine's own where none are said.
    pub resolvers: Vec<std::net::SocketAddr>,
}

impl Dns {
    /// The name the record that answers the challenge for `host` is put
    /// at.
    pub fn record_name(&self, host: &str) -> String {
        (self.delegated_to.clone()).unwrap_or_else(|| crate::tls::dns::challenge_name(host))
    }
}

/// The same lines in the config file are the same provider.
impl PartialEq for Dns {
    fn eq(&self, other: &Dns) -> bool {
        self.name == other.name
            && self.settings == other.settings
            && self.delegated_to == other.delegated_to
            && self.resolvers == other.resolvers
    }
}

impl Eq for Dns {}

/// Never prints the settings, which hold the provider's credentials.
impl fmt::Debug for Dns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

/// A directive from a plugin, with the handler made for it.
#[derive(Clone)]
pub struct Plugged {
    pub matcher: Matcher,
    pub when: When,
    /// The directive as written, which is what tells two of them apart.
    source: Directive,
    pub handler: Arc<dyn crate::plugin::Handler>,
}

impl PartialEq for Plugged {
    fn eq(&self, other: &Plugged) -> bool {
        self.matcher == other.matcher && self.when == other.when && self.source == other.source
    }
}

impl Eq for Plugged {}

impl fmt::Debug for Plugged {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.source.name.text)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeCa {
    Production,
    Staging,
    Url(String),
}

/// `log_file <path> [size] [files kept]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFile {
    pub path: PathBuf,
    /// The file is set aside and a new one started before it grows past
    /// this many bytes.
    pub max_size: u64,
    /// How many files that were set aside are kept.
    pub keep: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
    /// Apache's Common Log Format for the lines of requests, and text for
    /// the rest.
    Common,
    /// The same with the referer and the user agent at the end.
    Combined,
}

/// The fields of a request's line: those named in `fields`, or those it has
/// unless the config says, with the headers named after them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFields {
    /// `None` for the fields the line has unless the config says.
    pub fields: Option<Vec<LogField>>,
    pub request_headers: Vec<http::HeaderName>,
    pub response_headers: Vec<http::HeaderName>,
}

/// A field of a request's line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogField {
    /// One of the proxy's own, by its name in `crate::logger::FIELDS`.
    Own(&'static str),
    /// A placeholder, under its name.
    Var(&'static str, Var),
}

/// Requests that have no line in the log: `log off [matcher]` in a site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quiet {
    pub matcher: Matcher,
    pub when: When,
}

/// Whether the level of a text line is in colour: on a terminal only,
/// unless the config says always or never.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogColor {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub addresses: Vec<Address>,
    /// Sorted most specific first.
    pub routes: Vec<Route>,
    /// Changes to the headers of every response the site sends.
    pub headers: Vec<HeaderOp>,
    /// Compress responses for clients that accept it.
    pub compress: bool,
    /// `tls_protocols tls1.3`: clients that cannot speak TLS 1.3 are not
    /// served.
    pub tls13_only: bool,
    /// Paths whose responses from upstreams are kept and served again.
    /// Sorted most specific first.
    pub caches: Vec<Cache>,
    /// Client addresses that may or may not use the site.
    pub address_rules: Vec<AddressRule>,
    /// Users that paths of the site ask a password from.
    pub users: Vec<User>,
    /// Paths of the site that ask a certificate of the client.
    pub client_certs: Vec<ClientCert>,
    /// Services that decide whether requests may proceed.
    pub forward_auth: Vec<ForwardAuth>,
    /// Upstreams that are sent a copy of requests, whose answers nobody
    /// reads.
    pub mirrors: Vec<Mirror>,
    /// Paths that are served as if another had been asked for. Sorted most
    /// specific first.
    pub rewrites: Vec<Rewrite>,
    /// Directives from plugins, in the order they are written.
    pub plugins: Vec<Plugged>,
    /// How many requests a client may make. Sorted most specific first.
    pub rate_limits: Vec<RateLimit>,
    /// When a client that keeps being refused is shut out.
    pub ban: Option<Ban>,
    /// What is looked for in requests. Sorted least specific first: each
    /// one changes what those before it set. Of lines that rank the same,
    /// the one written first comes last.
    pub protect: Vec<Protect>,
    /// Clients that are never limited, refused by `protect`, or banned.
    pub exempt: Vec<Net>,
    /// Pages for errors, in the order written.
    pub errors: Vec<ErrorPage>,
    /// What the site says while it is down for maintenance.
    pub maintenance: Option<Maintenance>,
    /// Whether browsers are given a task before a page while the site is
    /// asked more than it can answer.
    pub under_attack: UnderAttack,
    /// Its own share of requests traced, or none at all: the global one
    /// where it says nothing.
    pub tracing: Option<Sample>,
    /// Requests that have no line in the log.
    pub quiet: Vec<Quiet>,
}

/// `under_attack [auto | on | off]`: whether a browser that asks for a page
/// is given a task first, and its address a place ahead in the queue of
/// `max_requests` for having done it (`crate::attack`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UnderAttack {
    /// While requests are refused for the queue of `max_requests`.
    #[default]
    Auto,
    /// Now, until the config says otherwise.
    On,
    Off,
}

/// The statuses an error page is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Statuses {
    One(u16),
    /// `4xx` or `5xx`: the hundreds.
    Class(u16),
}

impl Statuses {
    pub fn covers(&self, status: u16) -> bool {
        match *self {
            Statuses::One(one) => one == status,
            Statuses::Class(class) => status / 100 == class,
        }
    }
}

/// `errors <status | 4xx | 5xx>... <file> [{ upstream }]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorPage {
    pub statuses: Vec<Statuses>,
    pub file: PathBuf,
    /// Whether the errors of upstreams are answered with it as well, and
    /// not only the proxy's own.
    pub upstream: bool,
}

/// A share of requests, in millionths: `1_000_000` is all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample(pub u32);

impl Sample {
    pub const ALL: Sample = Sample(1_000_000);
}

/// `tracing <http(s)://collector[:port][/path]> { sample <share>;
/// service_name <name>; header <name> <value>; trust <address | range>... }`:
/// where the spans of requests are sent, over OTLP/HTTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tracing {
    /// The collector's URL for traces: `/v1/traces` where none is named.
    pub endpoint: String,
    /// The share of requests that start a trace here; one that a trusted
    /// proxy says is traced, or not, is as it says.
    pub sample: Sample,
    pub service_name: String,
    /// Sent with each export, such as a key the collector asks for.
    pub headers: Vec<(String, String)>,
    /// Whose `traceparent` is taken up: `trusted_proxies` where it is not
    /// said. From anyone else it starts a new trace, which links to it.
    pub trust: Option<Vec<Net>>,
}

/// `maintenance [file] { retry_after <time>; allow <address | range>... }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Maintenance {
    /// The page; the site's page for 503, or a few words, if none.
    pub file: Option<PathBuf>,
    /// Seconds, for `Retry-After`.
    pub retry_after: Option<u64>,
    /// Clients that are served all the same: those who do the work.
    pub allow: Vec<Net>,
}

/// `protect [matcher] [on | strict | count | off]`, with a block of
/// `<finding> <refuse | strike | log | off>` lines, `body <on | off>` and
/// `headers <on | off>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protect {
    pub matcher: Matcher,
    pub when: When,
    /// What the line says about the requests it covers as a whole. Without
    /// it they stay as the lines covering more of the site left them, and
    /// are protected if none did.
    pub mode: Option<ProtectMode>,
    /// The findings that do something else than they do by default.
    pub findings: Vec<(Finding, Action)>,
    /// Whether the bodies of requests are read too, if the line says.
    pub body: Option<bool>,
    /// Whether cookies, `User-Agent` and `Referer` are looked at, if the
    /// line says.
    pub headers: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectMode {
    /// Findings do what they are set to.
    On,
    /// Findings that would strike refuse the request instead.
    Strict,
    /// Findings are noted, with what they would have done.
    Count,
    /// Nothing is looked for.
    Off,
}

/// Seconds in which failures are counted towards a ban, unless it says.
const BAN_WINDOW: u64 = 600;

/// The ban that `protect` brings when the site has none of its own. Only
/// what `protect` finds counts towards it.
const PROTECT_BAN: (u32, u64, &str) = (10, 900, "ban for 15m after 10 failures");

/// `rate_limit [matcher] <number>/<s | min | h> [count]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimit {
    pub matcher: Matcher,
    pub when: When,
    /// Requests in every `window` seconds, for each of those that `per`
    /// tells apart.
    pub limit: u32,
    pub window: u64,
    /// What requests are counted together by, after `per`. Nothing is the
    /// client, which `per client` says too.
    pub per: Vec<Per>,
    /// Only note the requests that are over the limit.
    pub count: bool,
    /// A limit for the time of an attack (`under_attack` at its end): it
    /// counts nothing until the site is under attack, and then what comes
    /// without a pass and is not given the task.
    pub attack: bool,
    /// For how long a request that is refused is held before it is told
    /// so (`delay <time>`), see `crate::delay`.
    pub delay: Option<Duration>,
    /// The rule as written, for the log.
    pub text: String,
}

/// What a rate limit counts requests together by, where that is not the
/// client's address alone. In the order they are kept in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Per {
    /// The client's address, said with something else.
    Client,
    /// The part of the net the address is in: a /24 of IPv4, a /48 of
    /// IPv6.
    Subnet,
    /// What the client's opening message of TLS looks like: the kind of
    /// program it is (`crate::hello`).
    Fingerprint,
    /// The autonomous system that the client's address is of, and the
    /// country it is registered in: from a database that `geoip` names
    /// (`crate::geo`).
    Asn,
    Country,
}

/// `ban for <time> [doubling up to <time>] after <number> failures
/// [in <time>] [count]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ban {
    /// Refused requests within `window` seconds that lead to a ban of
    /// `duration` seconds.
    pub failures: u32,
    pub window: u64,
    pub duration: u64,
    /// How long a ban gets at the most, in seconds, with `doubling`: a
    /// client that is banned again and again is banned for twice as long
    /// each time. As long as `duration` without it.
    pub longest: u64,
    /// The response statuses that count as a refused request.
    pub statuses: Vec<u16>,
    /// Only note the requests of clients that would be banned.
    pub count: bool,
    /// Whether a browser that asks for a page from a banned address over
    /// HTTPS is given a task to do instead of a refusal, and let in once it
    /// has done it: see `challenge`. On unless `challenge off`.
    pub challenge: bool,
    /// The rule as written, for the log.
    pub text: String,
}

impl Site {
    /// The path of every line of the site that has one.
    pub fn matchers(&self) -> impl Iterator<Item = &Matcher> {
        let routes = self.routes.iter().map(|r| &r.matcher);
        let access = (self.address_rules.iter().map(|r| &r.matcher))
            .chain(self.users.iter().map(|r| &r.matcher))
            .chain(self.client_certs.iter().map(|r| &r.matcher))
            .chain(self.forward_auth.iter().map(|r| &r.matcher));
        let security = (self.rate_limits.iter().map(|r| &r.matcher))
            .chain(self.protect.iter().map(|r| &r.matcher));
        let changes = (self.rewrites.iter().map(|r| &r.matcher))
            .chain(self.plugins.iter().map(|r| &r.matcher))
            .chain(self.caches.iter().map(|r| &r.matcher))
            .chain(self.mirrors.iter().map(|r| &r.matcher));
        routes.chain(access).chain(security).chain(changes)
    }

    /// The lines that say where a request goes or what is done with it on
    /// the way, and are for their path as it is written, by the directive's
    /// name: those whose path has a capital, or is one path with a slash
    /// at its end, see `Matcher::written_loosely`. The rules that restrict
    /// are not among them, see `Matcher::restricts`, nor are the routes for
    /// gRPC calls.
    pub fn written_otherwise(&self) -> Vec<(&'static str, String)> {
        // The path of a call is written with its capitals by every client,
        // `/package.Service/Method`: a route to what speaks HTTP/2 and
        // nothing else, which a server of calls is, says nothing by having
        // them. One path with a slash at its end is no call's.
        let calls = |route: &Route| match &route.handler {
            Handler::Proxy(proxy) => {
                let mut upstreams = (proxy.upstreams.iter())
                    .chain(proxy.canary.iter().flat_map(|canary| &canary.upstreams));
                let slash =
                    matches!(&route.matcher, Matcher::Exact(p) if p != "/" && p.ends_with('/'));
                !proxy.upstreams.is_empty() && !slash && upstreams.all(|u| u.h2c)
            }
            _ => false,
        };
        let routes = (self.routes.iter())
            .filter(|r| !calls(r))
            .map(|r| ("a route", &r.matcher));
        let lines = (self.rewrites.iter().map(|r| ("rewrite", &r.matcher)))
            .chain(self.plugins.iter().map(|r| ("a plugin's", &r.matcher)))
            .chain(self.caches.iter().map(|r| ("cache", &r.matcher)))
            .chain(self.mirrors.iter().map(|r| ("mirror", &r.matcher)))
            .chain(self.protect.iter().map(|r| ("protect", &r.matcher)));
        routes
            .chain(lines)
            .filter(|(_, matcher)| !matcher.written_loosely())
            .map(|(directive, matcher)| (directive, matcher.named()))
            .collect()
    }
}

/// `cache [path matcher]`: responses that an upstream says may be kept
/// are, and are served again without asking it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cache {
    pub matcher: Matcher,
    /// What else must hold for a request, beyond its path.
    pub when: When,
    /// For how many seconds a response is kept that does not say itself
    /// for how long it is good. Without this, such a response is not kept.
    pub ttl: Option<u64>,
    /// A response with a body of more bytes than this is not kept.
    pub max_size: u64,
    /// What of a request's query stays.
    pub query: Query,
    /// For how many seconds past its time a response may be served when
    /// the upstream cannot answer, where the response does not say.
    pub stale: Option<u32>,
}

/// `query` of a `cache`: what of the query of a request for a page stays,
/// for the upstream and for what its answer is kept under alike.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Query {
    /// All of it, as it was sent.
    #[default]
    All,
    /// None of it.
    None,
    /// The parameters with these names, written as they are here.
    Only(Arc<[Box<str>]>),
}

impl Query {
    /// The query that a request is left with, where that is another than
    /// the one it has: an empty one for none at all.
    ///
    /// A query is taken apart at `&` and nowhere else, and a parameter is
    /// one of those named where the bytes before its first `=` are the
    /// name's: nothing is decoded and no case is folded, since that is
    /// where a proxy and the server behind it come to read one request two
    /// ways. What an upstream reads as a second parameter inside one that
    /// stays (`id=1;x=2`) stays with it, and the answer is kept under all
    /// of it. Parameters stay in their order, each as often as it was
    /// sent.
    pub fn leaves(&self, query: Option<&str>) -> Option<String> {
        let (query, names) = match (self, query) {
            (Query::All, _) | (_, None) => return None,
            (Query::None, Some(_)) => return Some(String::new()),
            (Query::Only(names), Some(query)) => (query, names),
        };
        let named = |part: &&str| {
            let name = part.split_once('=').map_or(*part, |(name, _)| name);
            !part.is_empty() && names.iter().any(|kept| **kept == *name)
        };
        // Most requests have nothing to leave out, and nothing is made
        // for them.
        if query.split('&').all(|part| named(&part)) {
            return None;
        }
        Some(query.split('&').filter(named).collect::<Vec<_>>().join("&"))
    }
}

/// The size of the cache that nothing less than is taken for one.
const SMALLEST_CACHE: u64 = 1024 * 1024;

/// The largest body that is kept, unless a `cache` says otherwise.
const LARGEST_KEPT: u64 = 4 * 1024 * 1024;

/// `rewrite [path matcher] <target>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rewrite {
    pub matcher: Matcher,
    /// What else must hold for a request, beyond its path.
    pub when: When,
    /// The new path, and query if it has a `?`, with placeholders such as
    /// `{path}`, `{rest}` and `{query}`.
    pub to: Template,
}

impl Rewrite {
    /// Whether this rule covers the request, with its path read one way.
    pub fn covers(&self, req: &Parts, reading: crate::path::Reading) -> bool {
        self.matcher.reads(reading) && self.when.matches(req)
    }

    /// The path and query to serve instead, if this rule covers `path`.
    /// The placeholders of the request itself are filled in from `req`, the
    /// others from `values`.
    pub fn apply(&self, req: &Parts, values: &dyn Values) -> Option<String> {
        let (path, query) = (req.uri.path(), req.uri.query());
        if !(self.matcher.matches(path) && self.when.matches(req)) {
            return None;
        }
        let rest = match &self.matcher {
            Matcher::Prefix(p) => path.strip_prefix(p.as_str()).unwrap_or(""),
            _ => "",
        };
        struct Rewriting<'a> {
            req: &'a Parts,
            rest: &'a str,
            values: &'a dyn Values,
        }
        impl Values for Rewriting<'_> {
            fn value(&self, var: &Var, out: &mut String) {
                let uri = &self.req.uri;
                match var {
                    Var::Path => out.push_str(uri.path()),
                    Var::Query => out.push_str(uri.query().unwrap_or("")),
                    Var::Uri => out.push_str(uri.path_and_query().map_or("/", |p| p.as_str())),
                    Var::Rest => out.push_str(self.rest),
                    var => self.values.value(var, out),
                }
            }
        }
        let mut out = self.to.render_target(&Rewriting { req, rest, values });
        // A target without a query of its own keeps the request's.
        if let (false, Some(q)) = (out.contains('?'), query) {
            out.push('?');
            out.push_str(q);
        }
        Some(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardAuth {
    pub matcher: Matcher,
    /// What else must hold for a request, beyond its path.
    pub when: When,
    pub upstream: Upstream,
    /// The path of the service's verification endpoint.
    pub uri: String,
    /// Headers of its answer that are passed on to the upstream.
    pub copy_headers: Vec<String>,
}

/// `mirror [path matcher] <upstream>... { percent <n>; max_requests <n>;
/// header_up ... }`: a copy of requests that go to an upstream, to another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mirror {
    pub matcher: Matcher,
    /// What else must hold for a request, beyond its path.
    pub when: When,
    /// Each copy goes to one of them, chosen at random.
    pub upstreams: Vec<Upstream>,
    /// Of every million requests, how many are copied.
    pub per_million: u32,
    /// How many copies may be under way at once; one more is not made.
    pub max_requests: usize,
    /// Changes to the headers of a copy, after those of the route.
    pub header_up: Vec<HeaderOp>,
}

/// A site that is a port and not a name, `tcp://:5432`: what connects to
/// it is passed on to an upstream as it is, byte for byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortSite {
    /// Its addresses in the order written: whether each is of UDP, its
    /// port, and the name where it has one (`tcp://mqtt.example.com:8883`).
    pub listens: Vec<PortAddress>,
    /// What is done with the TLS of connections that ask for its names.
    /// `None` for a site without names, where nothing is known of TLS.
    pub tls: Option<PortTls>,
    /// The protocols that are agreed on by ALPN where the proxy speaks
    /// TLS: offered to clients whose TLS ends here, and to upstreams that
    /// are reached over TLS.
    pub alpn: Vec<String>,
    /// The ports it listens on for connections, in the order written.
    pub ports: Vec<u16>,
    /// And those for datagrams, `udp://:53`.
    pub udp_ports: Vec<u16>,
    /// Seconds that neither end of a UDP session may send anything.
    pub udp_quiet: u64,
    /// How many datagrams of an upstream end a UDP session, where that is
    /// known: one for a protocol of one question and one answer.
    pub responses: Option<u32>,
    /// Its upstreams and how one is picked. Of the rest of a route only
    /// `timeout` means anything here: the seconds both ends may say nothing.
    pub proxy: ProxyRoute,
    /// `allow` (true) and `deny`, in the order written.
    pub rules: Vec<(bool, Vec<Net>)>,
    /// `deny banned`: an address that is banned from any site of the proxy
    /// is refused here too.
    pub deny_banned: bool,
    /// Where connections come from that begin with a PROXY header.
    pub proxy_from: Vec<Net>,
}

impl PortSite {
    /// What it is called in the log and in the metrics: its first address.
    pub fn name(&self) -> String {
        let (udp, port, host) = &self.listens[0];
        let scheme = if *udp { "udp" } else { "tcp" };
        match host {
            Some(host) => format!("{scheme}://{host}:{port}"),
            None => format!("{scheme}://:{port}"),
        }
    }

    /// Whether a client at this address may connect: as `allow` and `deny`
    /// say on any site, a `deny` that lists it refuses it, and where there
    /// is an `allow` only what one lists is let in. One with no known
    /// address, reset before it was asked, may be one denied: where there
    /// is any rule, it is refused.
    pub fn admits(&self, client: Option<IpAddr>) -> bool {
        if client.is_none() && !self.rules.is_empty() {
            return false;
        }
        let listed =
            |nets: &[Net]| client.is_some_and(|ip| nets.iter().any(|net| net.contains(ip)));
        let mut allowed = None;
        for (allow, nets) in &self.rules {
            match (allow, listed(nets)) {
                (true, listed) => allowed = Some(allowed.unwrap_or(false) || listed),
                (false, true) => return false,
                (false, false) => {}
            }
        }
        allowed.unwrap_or(true)
    }
}

/// An address of a site that is a port: whether it is of UDP, its port,
/// and its name where it has one.
pub type PortAddress = (bool, u16, Option<HostPattern>);

/// What a site with names does with the TLS of its connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortTls {
    /// It is ended here, with a certificate for the name, and what was in
    /// it is passed on.
    Ended(TlsMode),
    /// Nothing but the name that a client asks for is read: the
    /// connection is passed on as it is, and the upstream ends its TLS.
    Passthrough,
}

/// How long both ends of a connection through a port may say nothing,
/// unless `timeout` says: ten minutes, which is what nginx gives one.
const PORT_QUIET: u64 = 600;
/// And how long neither end of a UDP session may send anything: a minute,
/// which is what Envoy gives one. There is no end of a session to wait
/// for, and whoever goes on finds a new one.
const UDP_QUIET: u64 = 60;

/// `allow` or `deny` for the paths a matcher covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressRule {
    pub matcher: Matcher,
    /// What else must hold for a request, beyond its path.
    pub when: When,
    pub allow: bool,
    pub nets: Vec<Net>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub matcher: Matcher,
    /// What else must hold for a request, beyond its path.
    pub when: When,
    pub name: String,
    /// The bcrypt hash of the password, as `hash-password` prints it.
    pub hash: String,
}

/// `client_cert [matcher] signed by <authority file>...`, with
/// `revoked <file>...` and `tell_upstream` in a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCert {
    pub matcher: Matcher,
    /// What else must hold for a request, beyond its path.
    pub when: When,
    /// Files with the certificates of authorities, in PEM. A client's
    /// certificate has to be signed by one of them.
    pub authorities: Vec<PathBuf>,
    /// Files with lists of the certificates that those authorities took
    /// back, in PEM or DER.
    pub revoked: Vec<PathBuf>,
    /// Whether the upstream is told which certificate the client showed.
    pub tell: bool,
}

/// Sets a header, or removes it when there is no value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderOp {
    pub name: String,
    pub value: Option<Template>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub host: HostPattern,
    pub port: u16,
    /// `None` means plain HTTP.
    pub tls: Option<TlsMode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HostPattern {
    /// Matches every host (a bare `:port` address).
    Any,
    Exact(String),
    /// `*.example.com`, stored as the suffix `.example.com`.
    Wildcard(String),
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostPattern::Any => Ok(()),
            HostPattern::Exact(h) => f.write_str(h),
            HostPattern::Wildcard(s) => write!(f, "*{s}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsMode {
    /// Certificate obtained and renewed through ACME.
    Auto,
    /// Certificate signed by the proxy's own authority.
    Internal,
    /// Certificates obtained through ACME for whatever name a client asks
    /// for, the first time it does, if the service at this URL agrees.
    OnDemand {
        ask: String,
    },
    Manual {
        cert: PathBuf,
        key: PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub matcher: Matcher,
    /// What else must hold for a request, beyond its path.
    pub when: When,
    pub handler: Handler,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Matcher {
    Any,
    Exact(String),
    /// `/v1/*` is stored as `/v1/`. A prefix ending in `/` also matches the
    /// path without the trailing slash (`/v1`).
    Prefix(String),
    /// `path_regexp <pattern>` of a named matcher.
    Regex(Pattern),
}

impl Matcher {
    pub fn matches(&self, path: &str) -> bool {
        match self {
            Matcher::Any => true,
            Matcher::Exact(p) => path == p,
            Matcher::Prefix(p) => {
                path.starts_with(p.as_str()) || p.strip_suffix('/').is_some_and(|bare| path == bare)
            }
            Matcher::Regex(pattern) => pattern.is_match(path.as_bytes()),
        }
    }

    /// Whether this is the matcher for a path in a loose reading, which is
    /// held against the matcher read the same way: see `crate::path`. A
    /// path matches as if without the slash it ended in (`slash`), as the
    /// reading has it, and a pattern with and without it.
    pub fn covers(&self, loose: &[u8], slash: bool) -> bool {
        match self {
            Matcher::Any => true,
            Matcher::Exact(p) => *crate::path::loosely(p) == *loose,
            Matcher::Prefix(p) => {
                // `/admin/*` is for `/admin` and what is under it. `/admin*`
                // is for whatever begins so, as it is when the path is
                // read as it stands: the rest of a name too.
                let Some(bare) = p.strip_suffix('/') else {
                    // Nearly every such prefix is its own loosest reading.
                    let as_written = !["//", "./", " /"].iter().any(|odd| p.contains(odd))
                        && !p
                            .bytes()
                            .any(|byte| matches!(byte, b'A'..=b'Z' | b'%' | b';' | b'\\'));
                    return match as_written {
                        true => loose.starts_with(p.as_bytes()),
                        false => loose.starts_with(&begins_loosely(p)),
                    };
                };
                let bare = crate::path::loosely(bare);
                let under = |rest: &[u8]| rest.is_empty() || rest[0] == b'/';
                // Everything is under the root.
                *bare == *b"/" || bare.is_empty() || loose.strip_prefix(&*bare).is_some_and(under)
            }
            Matcher::Regex(pattern) => pattern.covers(loose, slash),
        }
    }

    /// Whether this is the matcher of a rule that restricts, for a path as
    /// it is read one way: `reads`, and besides, a path as it stands is
    /// held to the matcher as loosely as a loose reading is. A path in
    /// lower case with nothing to decode is its own loosest reading, and
    /// has no other, while the rule may be written with a capital or a
    /// slash at its end: `deny /Admin/*` is for `/admin/x` as it is for
    /// `/ADMIN/x`. Where a request goes is another matter, see `reads`: a
    /// route for `/Admin/*` is not the route of `/admin/x`.
    pub fn restricts(&self, reading: crate::path::Reading) -> bool {
        match reading {
            crate::path::Reading::Plain(path) => {
                self.matches(path) || self.covers(path.as_bytes(), false)
            }
            loose => self.reads(loose),
        }
    }

    /// Whether this is the matcher for a path as it is read one way.
    pub fn reads(&self, reading: crate::path::Reading) -> bool {
        match reading {
            crate::path::Reading::Plain(path) => self.matches(path),
            crate::path::Reading::Loose(path, slash) => self.covers(path, slash),
        }
    }

    /// Whether the path is written in lower case and, where it is one path
    /// and no prefix, with no slash at its end: as a request's path is
    /// that has no other reading than as it stands. One that is not is
    /// still for the path as written where it says where a request goes,
    /// see `reads`: a request for the same path in lower case, or without
    /// that slash, is then not one for it. A pattern is not looked into.
    pub fn written_loosely(&self) -> bool {
        // A capital that is a digit of an escape (`%2F`) is none, and one
        // that is written as an escape (`%41`) is one.
        let capital = |path: &str| {
            let mut bytes = path.as_bytes();
            while let Some((&first, rest)) = bytes.split_first() {
                let escaped = match (first, rest) {
                    (b'%', [high, low, ..]) => {
                        let digit = |hex: &u8| (*hex as char).to_digit(16);
                        digit(high)
                            .zip(digit(low))
                            .map(|(high, low)| high * 16 + low)
                    }
                    _ => None,
                };
                let (letter, read) = match escaped {
                    Some(byte) => (byte as u8, 3),
                    None => (first, 1),
                };
                if letter.is_ascii_uppercase() {
                    return true;
                }
                bytes = &bytes[read..];
            }
            false
        };
        match self {
            Matcher::Any | Matcher::Regex(_) => true,
            Matcher::Exact(p) => !capital(p) && (p == "/" || !p.ends_with('/')),
            Matcher::Prefix(p) => !capital(p),
        }
    }

    /// Higher is more specific: exact, then patterns, longer ones first,
    /// then prefixes, longer ones first, then catch-all. As nginx and
    /// Envoy Gateway have it: a pattern is written for the paths it is for,
    /// and comes before a prefix that also covers them.
    fn specificity(&self) -> usize {
        match self {
            Matcher::Any => 0,
            Matcher::Prefix(p) => p.len(),
            Matcher::Regex(pattern) => usize::MAX / 2 + pattern.source().len(),
            Matcher::Exact(_) => usize::MAX,
        }
    }

    /// How the matcher is written where a route is named: in logs, traces
    /// and the names that things are kept by over a reload.
    pub fn named(&self) -> String {
        match self {
            Matcher::Any => "/*".to_string(),
            Matcher::Exact(path) => path.clone(),
            Matcher::Prefix(prefix) => format!("{prefix}*"),
            Matcher::Regex(pattern) => format!("~{}", pattern.source()),
        }
    }
}

/// How the loose reading of a path begins that begins with `prefix`, which
/// ends in the middle of a name (`/wp-login*`): the prefix in its loosest
/// reading, but for what that reading drops at the end of a name, as
/// `/file.` is the start of `/file.txt` and not of `/files`. Where that
/// cannot be told, the prefix as it stands.
fn begins_loosely(prefix: &str) -> Vec<u8> {
    // A letter after it makes the end of the prefix the middle of a name.
    let before = |letter: char| {
        let mut longer = String::with_capacity(prefix.len() + 1);
        longer.push_str(prefix);
        longer.push(letter);
        let read = crate::path::loosely(&longer);
        read.strip_suffix(&[letter as u8]).map(<[u8]>::to_vec)
    };
    // Where the reading drops what follows the prefix, as it does after a
    // `;`, the letter at its end is the prefix's own, and no two letters
    // are that.
    match (before('x'), before('y')) {
        (Some(begins), Some(same)) if begins == same => begins,
        _ => prefix.as_bytes().to_vec(),
    }
}

/// What a condition on a header or a query parameter asks of its value.
#[derive(Clone, PartialEq, Eq)]
pub enum Want {
    /// That there is one.
    Any,
    /// This value.
    Is(String),
    /// A value that the pattern matches.
    Like(Pattern),
}

/// Written as the `Option<String>` it was before patterns were, as the
/// names that sticky cookies, canary arms and gates are kept by are made
/// of it: a route keeps its names across the upgrade.
impl fmt::Debug for Want {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Want::Any => write!(f, "None"),
            Want::Is(value) => write!(f, "Some({value:?})"),
            Want::Like(pattern) => write!(f, "Like({pattern:?})"),
        }
    }
}

/// The host a request asks for, as the proxy reads it to pick a site: in
/// lower case, without its port and without a dot at its end. Its
/// authority where it has one, as over HTTP/2 and HTTP/3, its `Host`
/// otherwise; empty where it has neither.
pub fn request_host(req: &Parts) -> String {
    let raw = (req.uri.host())
        .or_else(|| req.headers.get(http::header::HOST)?.to_str().ok())
        .unwrap_or("");
    bare_host(raw)
}

/// Whether what a request names as its host is written as one is: a name
/// or an address, then nothing or a colon and a port, which is digits or
/// nothing. `request_host` reads the name off whatever is there, and the
/// upstream is sent it as it was written: with `:80@evil.example`,
/// `:80/path` or `:80, other.example` after the name, the proxy would pick
/// the site of the name, and an application that builds a link from its
/// `Host` would point it elsewhere. nginx, HAProxy and Caddy refuse these.
///
/// A name has no colon in it, and what stands in brackets is an IPv6
/// address: `evil.example:x.shop.example:80` and `[x.shop.example]` end as
/// a wildcard's names do, and an application that reads a host up to its
/// first colon would read `evil.example`. A request that names no host is
/// written well; one that names an empty one (`:80`) is not.
pub fn host_written_well(req: &Parts) -> bool {
    let raw = match (req.uri.authority(), req.headers.get(http::header::HOST)) {
        (Some(authority), _) => authority.as_str(),
        (None, Some(host)) => match host.to_str() {
            Ok(host) => host,
            Err(_) => return false,
        },
        (None, None) => return true,
    };
    // A name and a password before the host, which a `Host` never has and
    // an authority no longer may.
    if raw.contains('@') {
        return false;
    }
    let port = match raw.strip_prefix('[') {
        // "[::1]:8080": an address, and what follows the bracket.
        Some(v6) => match v6.split_once(']') {
            Some((address, after)) if address.parse::<std::net::Ipv6Addr>().is_ok() => {
                match after.strip_prefix(':') {
                    Some(port) => port,
                    None => return after.is_empty(),
                }
            }
            _ => return false,
        },
        // At the first colon: a second one is then in the port, and is no
        // digit.
        None => {
            let (name, port) = raw.split_once(':').unwrap_or((raw, ""));
            if name.is_empty() || name == "." {
                return false;
            }
            port
        }
    };
    // Digits alone: `parse` would take a `+` before them.
    port.bytes().all(|b| b.is_ascii_digit()) && (port.is_empty() || port.parse::<u16>().is_ok())
}

/// A host as written, in lower case, without its port, the brackets of an
/// IPv6 address and the dot at its end.
fn bare_host(raw: &str) -> String {
    let host = match raw.strip_prefix('[') {
        // "[::1]:8080" -> "::1"
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None => raw.rsplit_once(':').map_or(raw, |(h, _)| h),
    };
    // A name written out in full ends with a dot, and is the same name.
    let host = host.strip_suffix('.').unwrap_or(host);
    host.to_ascii_lowercase()
}

/// Conditions on a request other than its path. All of them must hold; an
/// empty one holds for every request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct When {
    /// The request uses one of these methods.
    pub methods: Vec<http::Method>,
    /// Each header is present, with a value as wanted.
    pub headers: Vec<(http::HeaderName, Want)>,
    /// Each query parameter is present, with a value as wanted.
    pub query: Vec<(String, Want)>,
}

impl When {
    pub fn is_empty(&self) -> bool {
        self.methods.is_empty() && self.headers.is_empty() && self.query.is_empty()
    }

    pub fn matches(&self, req: &Parts) -> bool {
        let method = self.methods.is_empty() || self.methods.contains(&req.method);
        let headers = || {
            self.headers.iter().all(|(name, want)| {
                // The host is the one the proxy picks the site by: one that
                // is written otherwise, in capitals or with a dot at its
                // end, is still the same host.
                if name == http::header::HOST && !matches!(want, Want::Any) {
                    let host = request_host(req);
                    if host.is_empty() {
                        return false;
                    }
                    return match want {
                        Want::Is(want) => bare_host(want) == host,
                        Want::Like(pattern) => pattern.is_match(host.as_bytes()),
                        Want::Any => true,
                    };
                }
                let mut values = req.headers.get_all(name).iter();
                match want {
                    Want::Any => values.next().is_some(),
                    Want::Is(want) => values.any(|v| v.as_bytes() == want.as_bytes()),
                    Want::Like(pattern) => values.any(|v| pattern.is_match(v.as_bytes())),
                }
            })
        };
        // A parameter is the same one however it is encoded: an application
        // decodes it before it looks.
        let query = || {
            self.query.iter().all(|(key, want)| {
                req.uri.query().unwrap_or("").split('&').any(|pair| {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    same_parameter(k, key)
                        && match want {
                            Want::Any => true,
                            Want::Is(want) => same_parameter(v, want),
                            Want::Like(pattern) => {
                                pattern.is_match(&form_decoded(v).collect::<Vec<u8>>())
                            }
                        }
                })
            })
        };
        method && headers() && query()
    }
}

/// Whether a name or value of the query, as a request has it, is the one a
/// matcher asks for, once both are decoded as a form is: `%xx` and `+`.
fn same_parameter(sent: &str, wanted: &str) -> bool {
    sent == wanted || form_decoded(sent).eq(form_decoded(wanted))
}

/// A name or value of the query decoded as a form is: `%xx` and `+`.
fn form_decoded(text: &str) -> impl Iterator<Item = u8> + '_ {
    {
        let bytes = text.as_bytes();
        let mut at = 0;
        std::iter::from_fn(move || {
            let byte = *bytes.get(at)?;
            let hex = |at: usize| bytes.get(at).and_then(|b| (*b as char).to_digit(16));
            Some(match (byte, hex(at + 1), hex(at + 2)) {
                (b'%', Some(high), Some(low)) => {
                    at += 3;
                    (high << 4 | low) as u8
                }
                (b'+', ..) => {
                    at += 1;
                    b' '
                }
                _ => {
                    at += 1;
                    byte
                }
            })
        })
    }
}

/// The named matchers of a site (`@name`), and which of them were used.
#[derive(Default)]
struct Named {
    defs: HashMap<String, (Matcher, When, Pos)>,
    used: std::cell::RefCell<std::collections::HashSet<String>>,
}

pub(crate) const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// `@name { path ...; method ...; header ...; query ... }`, or one
/// condition on the same line: `@name method POST`.
fn named_matcher(d: &Directive) -> Result<(Matcher, When)> {
    let name = &d.name.text;
    if name.len() < 2
        || !name[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ConfigError::at(
            d.name.pos,
            format!("invalid matcher name \"{name}\" (use letters, digits, - and _ after the @)"),
        ));
    }
    let inline;
    let conditions: &[Directive] = match (&d.block, d.args.split_first()) {
        (Some(block), None) => block,
        (None, Some((first, rest))) => {
            inline = [Directive {
                name: first.clone(),
                args: rest.to_vec(),
                block: None,
            }];
            &inline
        }
        _ => {
            return Err(ConfigError::at(
                d.name.pos,
                format!(
                    "usage: {name} {{ path | path_regexp | method | header | header_regexp | query | query_regexp ... }}, or one of them on this line"
                ),
            ));
        }
    };
    let mut path: Option<(Matcher, &str)> = None;
    let mut when = When::default();
    let pattern = |word: &Word, read: fn(&str) -> std::result::Result<Pattern, String>| {
        read(&word.text).map_err(|e| {
            ConfigError::at(word.pos, format!("invalid pattern \"{}\": {e}", word.text))
        })
    };
    for c in conditions {
        no_block(c)?;
        // A matcher has one path, which decides where it ranks.
        let one_path = |set: &Option<(Matcher, &str)>| match set {
            None => Ok(()),
            Some((_, was)) if *was == c.name.text => Err(ConfigError::at(
                c.name.pos,
                format!("\"{was}\" is set twice"),
            )),
            Some(_) => Err(ConfigError::at(
                c.name.pos,
                "\"path\" and \"path_regexp\" are both set, and a matcher has one path: write the prefix into the pattern, as in ^/api/.*\\.json$",
            )),
        };
        match c.name.text.as_str() {
            "path_regexp" => {
                args(c, 1, "<pattern>")?;
                one_path(&path)?;
                let read = pattern(&c.args[0], Pattern::for_path)?;
                path = Some((Matcher::Regex(read), "path_regexp"));
            }
            "header_regexp" => {
                let [name, value] = c.args.as_slice() else {
                    return Err(ConfigError::at(
                        c.name.pos,
                        "usage: header_regexp <Name> <pattern>",
                    ));
                };
                let Ok(header) = http::HeaderName::from_bytes(name.text.as_bytes()) else {
                    return Err(ConfigError::at(
                        name.pos,
                        format!("invalid header name \"{}\"", name.text),
                    ));
                };
                when.headers
                    .push((header, Want::Like(pattern(value, Pattern::new)?)));
            }
            "query_regexp" => {
                let [name, value] = c.args.as_slice() else {
                    return Err(ConfigError::at(
                        c.name.pos,
                        "usage: query_regexp <name> <pattern>",
                    ));
                };
                if name.text.is_empty() || name.text.contains(['&', '#', '?', '=']) {
                    return Err(ConfigError::at(
                        name.pos,
                        format!("invalid query parameter name \"{}\"", name.text),
                    ));
                }
                let read = pattern(value, Pattern::new)?;
                when.query.push((name.text.clone(), Want::Like(read)));
            }
            "path" => {
                let parsed = match c.args.as_slice() {
                    [p] if p.text.starts_with('/') || p.text == "*" => {
                        matcher(std::slice::from_ref(p), &Named::default())?.0
                    }
                    _ => {
                        return Err(ConfigError::at(
                            c.name.pos,
                            "usage: path <a path such as /api/* or /login>",
                        ));
                    }
                };
                one_path(&path)?;
                path = Some((parsed, "path"));
            }
            "method" => {
                if c.args.is_empty() {
                    return Err(ConfigError::at(
                        c.name.pos,
                        "usage: method <GET | POST | ...>...",
                    ));
                }
                for m in &c.args {
                    let upper = m.text.to_ascii_uppercase();
                    if !METHODS.contains(&upper.as_str()) {
                        return Err(ConfigError::at(
                            m.pos,
                            format!(
                                "unknown method \"{}\" (expected one of: {})",
                                m.text,
                                METHODS.join(", ")
                            ),
                        ));
                    }
                    when.methods
                        .push(http::Method::from_bytes(upper.as_bytes()).expect("a known method"));
                }
            }
            "header" => {
                let (name, value) = match c.args.as_slice() {
                    [name] => (name, Want::Any),
                    [name, value] => (name, Want::Is(value.text.clone())),
                    _ => return Err(ConfigError::at(c.name.pos, "usage: header <Name> [value]")),
                };
                let Ok(header) = http::HeaderName::from_bytes(name.text.as_bytes()) else {
                    return Err(ConfigError::at(
                        name.pos,
                        format!("invalid header name \"{}\"", name.text),
                    ));
                };
                when.headers.push((header, value));
            }
            "query" => {
                if c.args.is_empty() {
                    return Err(ConfigError::at(
                        c.name.pos,
                        "usage: query <name>[=value]...",
                    ));
                }
                for q in &c.args {
                    let (key, value) = match q.text.split_once('=') {
                        Some((k, v)) => (k, Want::Is(v.to_string())),
                        None => (q.text.as_str(), Want::Any),
                    };
                    if key.is_empty() || q.text.contains(['&', '#', '?']) {
                        return Err(ConfigError::at(
                            q.pos,
                            format!(
                                "invalid query condition \"{}\" (expected name or name=value)",
                                q.text
                            ),
                        ));
                    }
                    when.query.push((key.to_string(), value));
                }
            }
            other => {
                return Err(ConfigError::at(
                    c.name.pos,
                    format!(
                        "unknown condition \"{other}\" (expected one of: path, path_regexp, method, header, header_regexp, query, query_regexp)"
                    ),
                ));
            }
        }
    }
    Ok((path.map_or(Matcher::Any, |(path, _)| path), when))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handler {
    Php(PhpRoute),
    /// Boxed: it is much the largest.
    Proxy(Box<ProxyRoute>),
    Files(FileRoute),
    Redirect(RedirectRoute),
}

/// `php_fastcgi [matcher] <address> { root <dir> ... }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhpRoute {
    pub address: FastCgiAddress,
    /// The directory of the application.
    pub root: PathBuf,
    /// Seconds the FastCGI server may stay silent.
    pub timeout: u64,
    /// Largest request body in bytes.
    pub max_body: u64,
    /// Extra variables for every script.
    pub env: Vec<(String, String)>,
}

/// Where a FastCGI server listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FastCgiAddress {
    Tcp(String, u16),
    Unix(PathBuf),
}

impl fmt::Display for FastCgiAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FastCgiAddress::Tcp(host, port) => write!(f, "{host}:{port}"),
            FastCgiAddress::Unix(path) => write!(f, "unix/{}", path.display()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectRoute {
    /// Where to send the client, with placeholders such as `{uri}`, the
    /// path and query of the request.
    pub to: Template,
    pub code: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyRoute {
    pub upstreams: Vec<Upstream>,
    /// `resolvers <address>...`: who is asked for the SRV records of the
    /// upstreams named by them, in place of the system's resolvers.
    pub resolvers: Vec<std::net::SocketAddr>,
    /// The share of requests that each upstream is given beside the
    /// others, in the order of `upstreams`: 1 unless `weight` says
    /// otherwise, and 0 for one that is given no new clients.
    pub weights: Vec<u32>,
    /// HTTP path to probe; without it a TCP connect check is used.
    pub health_check: Option<String>,
    /// `health_check grpc [service]`: the upstreams are asked how they are
    /// the way gRPC servers are, about this service of theirs, or about
    /// the server as a whole where it is empty.
    pub health_grpc: Option<String>,
    /// Seconds an upstream may stay silent while a request waits on it.
    pub timeout: u64,
    /// Largest request body in bytes.
    pub max_body: u64,
    pub balance: Balance,
    /// A leading part of the path, such as `/api`, that the upstream does
    /// not see.
    pub strip_prefix: Option<String>,
    /// Changes to the request sent upstream.
    pub header_up: Vec<HeaderOp>,
    /// Changes to the response sent to the client, after the site's own.
    pub header_down: Vec<HeaderOp>,
    /// How many requests each upstream is given at once, if that is limited.
    pub limit: Option<Limit>,
    /// On a port that passes on what connects to it: the version of the
    /// PROXY header that each connection to an upstream begins with.
    pub proxy_protocol: Option<crate::proxy_protocol::Version>,
    /// Whether its upstreams are never checked, and always taken to be up:
    /// those of a site that passes on datagrams only.
    pub unchecked: bool,
    /// `http2 on`: HTTP/2 is offered to the upstreams that are reached
    /// over TLS, which then say what they speak. Without it they are
    /// spoken to over HTTP/1.1, but for gRPC calls, which are HTTP/2's.
    pub http2: bool,
    /// `sticky [name]`: a client stays with the upstream that answered it
    /// first, by a cookie of this name.
    pub sticky: Option<String>,
    /// `canary`: other upstreams for a share of the clients. Apart from
    /// the rest of the route, which most routes are all of.
    pub canary: Option<Box<Canary>>,
    /// `mirror <upstream>...`: where copies of the requests that the route
    /// serves go, whatever their path.
    pub mirrors: Vec<Mirror>,
    /// `tls { ... }`: how the upstreams reached over TLS are spoken to,
    /// where that is not as the proxy's other upstreams are.
    pub tls: Option<Box<UpstreamTls>>,
}

/// `tls` in a `reverse_proxy` block. The files are named here and read as
/// the config is put to use, at every reload: see `crate::upstream_tls`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UpstreamTls {
    /// `ca <file>...`: the authorities that the upstreams' certificates
    /// are held to, in place of those the system trusts.
    pub ca: Vec<PathBuf>,
    /// `client_cert <cert file> <key file>`: what the proxy proves itself
    /// with to upstreams that ask.
    pub client_cert: Option<(PathBuf, PathBuf)>,
    /// `server_name <name>`: the name asked for and held to, in place of
    /// the upstream's as it is written.
    pub server_name: Option<String>,
    /// False with `verify off`: any certificate is taken.
    pub verify: bool,
}

/// `canary <upstream>... <percent>% [header <name> <value>]` of a
/// `reverse_proxy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Canary {
    pub upstreams: Vec<Upstream>,
    /// How many of a hundred clients are answered by them.
    pub percent: u32,
    /// A header and its value by which a request asks for them.
    pub header: Option<(http::HeaderName, String)>,
}

/// `max_requests <n>` and `queue <time> [<most>]` of a `reverse_proxy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    /// Requests one upstream answers at once.
    pub each: usize,
    /// Seconds a request may wait for its turn.
    pub wait: u64,
    /// Requests that may be waiting at once.
    pub waiting: usize,
    /// Seconds over which an upstream that is new, or back, gets its full
    /// share of requests. 0 gives it all at once.
    pub slow_start: u64,
}

/// How long a request waits for a place on an upstream unless `queue` says.
const QUEUE_WAIT: u64 = 30;
/// How many may wait unless `queue` says, for each request in progress.
const QUEUE_FOR_EACH: usize = 100;
/// How long an upstream takes to get its full share unless `slow_start` says.
const SLOW_START: u64 = 10;

/// How a route picks an upstream for a request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Balance {
    /// Each upstream in turn.
    #[default]
    RoundRobin,
    /// The upstream with the fewest requests in progress.
    LeastConn,
    /// Of so many upstreams drawn at random by their weights, the one with
    /// the fewest requests in progress: two unless the config says.
    Random(u8),
    /// The same key always goes to the same upstream: of the first of
    /// `by` that a request has. One that has none is picked by `fallback`.
    /// `ip_hash` is this by the client's address.
    Hash { by: Vec<HashBy>, fallback: Fallback },
}

/// What a request is hashed by, with `balance hash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashBy {
    /// Its path and query.
    Uri,
    /// Its path, without the query.
    Path,
    /// Its client's address.
    Ip,
    /// The values of a header, all of them.
    Header(String),
    /// The first cookie of this name.
    Cookie(String),
    /// The values of a query parameter, all of them.
    Query(String),
}

/// How a request with nothing to hash by is balanced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Fallback {
    #[default]
    RoundRobin,
    LeastConn,
    Random,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Upstream {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    /// Written `h2c://`: it speaks HTTP/2 without TLS, and so nothing
    /// else, since without TLS there is nothing to agree on a version by.
    pub h2c: bool,
    /// Written `unix//path`: a socket on this machine, by its path. Its
    /// host is then `localhost`, for what asks for one, and its port 0.
    pub unix: Option<String>,
    /// Written as a name of DNS SRV records, `_http._tcp.app.example.com`,
    /// and no port: the upstreams are the targets that its records name,
    /// on their ports. Its host is then the name the records are of,
    /// `app.example.com`, which a certificate is held to, and its port 0.
    pub srv: Option<String>,
}

/// The longest path of a Unix socket, without the zero that ends it: what
/// the system has room for (`sun_path` is 108 bytes on Linux, 104 on macOS
/// and the BSDs).
pub const UNIX_PATH_MOST: usize = if cfg!(target_os = "linux") { 107 } else { 103 };

impl fmt::Display for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(path) = &self.unix {
            let scheme = if self.h2c { "unix+h2c/" } else { "unix/" };
            return write!(f, "{scheme}{path}");
        }
        let scheme = match (self.tls, self.h2c) {
            (true, _) => "https://",
            (false, true) => "h2c://",
            (false, false) => "",
        };
        if let Some(srv) = &self.srv {
            return write!(f, "{scheme}{srv}");
        }
        if self.host.contains(':') {
            write!(f, "{scheme}[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{scheme}{}:{}", self.host, self.port)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRoute {
    pub root: PathBuf,
    /// List the contents of directories that have no `index.html`.
    pub browse: bool,
    /// A file under the root to serve when the requested one is missing.
    pub fallback: Option<PathBuf>,
    /// Serve `file.br`, `file.zst` or `file.gz` in place of `file` to
    /// clients that accept that encoding.
    pub precompressed: bool,
}

impl Config {
    pub fn parse(src: &str) -> Result<Config> {
        Self::parse_with_env(src, |name| std::env::var(name).ok())
    }

    /// Like `parse`, with the environment supplied by the caller.
    pub fn parse_with_env(src: &str, env: impl Fn(&str) -> Option<String>) -> Result<Config> {
        let src = expand_env(src, env)?;
        let parsed = parser::parse(&src)?;
        // The snippets, with how many arguments each takes.
        let defined: HashMap<String, usize> = (parsed.sites.iter())
            .filter_map(|block| {
                let first = block.addresses.first()?;
                let name = first.text.strip_prefix('(')?.strip_suffix(')')?;
                Some((name.to_string(), snippets::arguments(&block.directives)))
            })
            .collect();
        offered_are_snippets(&parsed.global, &defined)?;
        let file = snippets::expand(parsed)?;
        let global = global(&file.global)?;
        let mut sites = Vec::new();
        let mut seen: HashMap<(HostPattern, u16), Pos> = HashMap::new();
        let mut ports: BTreeMap<u16, (bool, Pos)> = BTreeMap::new();

        let mut port_sites: Vec<PortSite> = Vec::new();
        let mut port_words: Vec<(PortAddress, &Word, &str)> = Vec::new();
        for block in &file.sites {
            // A block whose addresses are ports and no names.
            if parts(&block.addresses).any(|(_, part)| of_a_port(part)) {
                let site = port_site(block, &global)?;
                for (port, (word, part)) in site.listens.iter().zip(parts(&block.addresses)) {
                    if let Some((_, first, _)) = port_words.iter().find(|(p, ..)| p == port) {
                        return Err(ConfigError::at(
                            word.pos,
                            format!(
                                "address \"{part}\" is already defined on line {}",
                                first.pos.line
                            ),
                        ));
                    }
                    // A port is one site's whole, or shared by names.
                    let shared = port_words.iter().find(|((udp, at, host), ..)| {
                        !udp && !port.0 && *at == port.1 && host.is_some() != port.2.is_some()
                    });
                    if let Some((_, first, _)) = shared {
                        return Err(ConfigError::at(
                            word.pos,
                            format!(
                                "port {} is passed on whole on line {} or shared by names, not both: \"{part}\" needs a name too, or a port of its own",
                                port.1, first.pos.line
                            ),
                        ));
                    }
                    port_words.push((port.clone(), word, part));
                }
                port_sites.push(site);
                continue;
            }
            let site = site(block, &global)?;
            for (addr, word) in site.addresses.iter().zip(&block.addresses) {
                if let Some(first) = seen.insert((addr.host.clone(), addr.port), word.pos) {
                    return Err(ConfigError::at(
                        word.pos,
                        format!(
                            "address \"{}\" is already defined on line {}",
                            word.text, first.line
                        ),
                    ));
                }
                let tls = addr.tls.is_some();
                let (first_tls, first) = *ports.entry(addr.port).or_insert((tls, word.pos));
                if first_tls != tls {
                    return Err(ConfigError::at(
                        word.pos,
                        format!(
                            "port {} cannot serve both HTTP and HTTPS (see line {})",
                            addr.port, first.line
                        ),
                    ));
                }
            }
            sites.push(site);
        }

        let config = Config {
            global,
            sites,
            ports: port_sites,
        };
        // The certificates the proxy makes and obtains have ECDSA keys,
        // which TLS 1.2 signs with only in suites of ECDSA.
        let g = &config.global;
        let suites = || {
            g.tls_ciphers
                .iter()
                .filter_map(|name| crate::tls::crypto::suite(name))
        };
        if g.tls12
            && !g.tls_ciphers.is_empty()
            && !suites().any(|suite| {
                !crate::tls::crypto::of_tls13(&suite)
                    && (suite.suite().as_str()).is_some_and(|name| name.contains("ECDSA"))
            })
            && (config.tls_names()).any(|(_, mode)| !matches!(mode, TlsMode::Manual { .. }))
        {
            return Err(ConfigError {
                pos: None,
                msg: "tls_ciphers names no suite of TLS 1.2 for ECDSA keys, which the certificates the proxy makes and obtains have: name one (TLS_ECDHE_ECDSA_WITH_...), or leave TLS 1.2 out with tls_protocols".into(),
            });
        }
        let listeners = config.listeners();
        if let Some(admin) = config.global.admin
            && (listeners.contains_key(&admin.port())
                || (port_words.iter()).any(|((udp, at, _), ..)| !udp && *at == admin.port()))
        {
            return Err(ConfigError {
                pos: None,
                msg: format!("admin port {} is also used by a site", admin.port()),
            });
        }
        // A port passes on what connects to it, or speaks HTTP: not both.
        let http3 = config.global.http3 && listeners.get(&config.global.https_port) == Some(&true);
        for (udp, port) in &config.global.gateway_ports {
            let taken = match udp {
                false if listeners.contains_key(port) => {
                    Some("is where sites are served over HTTP")
                }
                false
                    if config
                        .global
                        .admin
                        .is_some_and(|admin| admin.port() == *port) =>
                {
                    Some("is the admin port")
                }
                true if http3 && *port == config.global.https_port => {
                    Some("is where the sites are served over HTTP/3")
                }
                _ => None,
            };
            if let Some(taken) = taken {
                return Err(ConfigError {
                    pos: None,
                    msg: format!(
                        "port {port} of gateway_ports {taken}: keep another for the Gateways"
                    ),
                });
            }
        }
        for ((udp, port, _), word, part) in &port_words {
            if !udp && listeners.contains_key(port) {
                return Err(ConfigError::at(
                    word.pos,
                    format!(
                        "port {port} is also where sites are served over HTTP: \"{part}\" needs a port of its own"
                    ),
                ));
            }
            if *udp && http3 && *port == config.global.https_port {
                return Err(ConfigError::at(
                    word.pos,
                    format!(
                        "UDP port {port} is where the sites are served over HTTP/3: \"{part}\" needs a port of its own"
                    ),
                ));
            }
        }
        Ok(config)
    }

    /// Ports to listen on, and whether each one speaks TLS. When any site is
    /// served on the HTTPS port, the HTTP port is opened too, for redirects
    /// and ACME challenges.
    pub fn listeners(&self) -> BTreeMap<u16, bool> {
        let mut out = BTreeMap::new();
        for addr in self.sites.iter().flat_map(|s| &s.addresses) {
            out.insert(addr.port, addr.tls.is_some());
        }
        // On-demand certificates are always validated over HTTP.
        let on_demand = self
            .sites
            .iter()
            .flat_map(|s| &s.addresses)
            .any(|a| matches!(a.tls, Some(TlsMode::OnDemand { .. })));
        if out.get(&self.global.https_port) == Some(&true) || on_demand || self.a_port_asks_acme() {
            out.entry(self.global.http_port).or_insert(false);
        }
        // An Ingress or a Gateway may bring a site for either port at any
        // time, and listeners cannot be added to a running proxy.
        if self.global.ingress.is_some() || self.global.gateway.is_some() {
            out.entry(self.global.http_port).or_insert(false);
            out.entry(self.global.https_port).or_insert(true);
        }
        out
    }

    /// The ports where what connects is passed on as it is, in order:
    /// those of the sites, and those kept for the cluster's Gateways.
    pub fn tcp_ports(&self) -> BTreeSet<u16> {
        let kept = self.global.gateway_ports.iter().filter(|(udp, _)| !udp);
        (self.ports.iter())
            .flat_map(|site| site.ports.iter().copied())
            .chain(kept.map(|(_, port)| *port))
            .collect()
    }

    /// The UDP ports whose datagrams are passed on, in order.
    pub fn udp_ports(&self) -> BTreeSet<u16> {
        let kept = self.global.gateway_ports.iter().filter(|(udp, _)| *udp);
        (self.ports.iter())
            .flat_map(|site| site.udp_ports.iter().copied())
            .chain(kept.map(|(_, port)| *port))
            .collect()
    }

    /// Every name that TLS is ended for here, with where its certificate
    /// comes from: those of the sites, and those of the ports that end TLS.
    pub fn tls_names(&self) -> impl Iterator<Item = (&HostPattern, &TlsMode)> {
        let of_sites = (self.sites.iter())
            .flat_map(|s| &s.addresses)
            .filter_map(|a| Some((&a.host, a.tls.as_ref()?)));
        let of_ports = self.ports.iter().flat_map(|site| {
            let mode = match &site.tls {
                Some(PortTls::Ended(mode)) => Some(mode),
                _ => None,
            };
            (site.listens.iter()).filter_map(move |(.., host)| Some((host.as_ref()?, mode?)))
        });
        of_sites.chain(of_ports)
    }

    /// Whether a port that ends TLS gets a certificate through ACME, which
    /// is proven over HTTP unless `acme_dns` says otherwise.
    fn a_port_asks_acme(&self) -> bool {
        (self.ports.iter()).any(|site| site.tls == Some(PortTls::Ended(TlsMode::Auto)))
    }

    /// Hostnames whose certificates are managed through ACME.
    pub fn acme_hosts(&self) -> Vec<String> {
        let mut hosts: Vec<String> = self
            .tls_names()
            .filter(|(_, mode)| **mode == TlsMode::Auto)
            .map(|(host, _)| host)
            .filter_map(|host| match host {
                HostPattern::Exact(h) => Some(h.clone()),
                HostPattern::Wildcard(suffix) => Some(format!("*{suffix}")),
                HostPattern::Any => None,
            })
            .collect();
        hosts.sort();
        hosts.dedup();
        hosts
    }
}

fn default_storage() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join(APP);
    }
    match std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        Some(home) => PathBuf::from(home).join(".local/share").join(APP),
        None => PathBuf::from(format!(".{APP}")),
    }
}

fn args(d: &Directive, n: usize, usage: &str) -> Result<()> {
    if d.args.len() == n {
        Ok(())
    } else {
        Err(ConfigError::at(
            d.name.pos,
            format!("usage: {} {usage}", d.name.text),
        ))
    }
}

/// The block of `acme_dns`: where the challenge is delegated to, and which
/// resolvers to ask.
fn dns_block(d: &Directive) -> Result<(Option<String>, Vec<std::net::SocketAddr>)> {
    let (mut delegated_to, mut resolvers) = (None, Vec::new());
    for line in d.block.iter().flatten() {
        no_block(line)?;
        match (line.name.text.as_str(), &line.args[..]) {
            ("delegated_to", [name]) if delegated_to.is_none() => {
                let parsed = crate::tls::dns::lookup::name(&name.text)
                    .map_err(|e| ConfigError::at(name.pos, e))?;
                delegated_to = Some(crate::tls::dns::lookup::text(&parsed));
            }
            ("resolvers", addresses) if !addresses.is_empty() && resolvers.is_empty() => {
                resolvers = resolver_addresses(addresses)?;
            }
            ("delegated_to" | "resolvers", _) => {
                return Err(ConfigError::at(
                    line.name.pos,
                    match line.name.text.as_str() {
                        "delegated_to" => "usage: delegated_to <name>, once",
                        _ => "usage: resolvers <ip address[:port]>..., once",
                    },
                ));
            }
            (other, _) => {
                return Err(ConfigError::at(
                    line.name.pos,
                    format!(
                        "unknown acme_dns option \"{other}\" (expected one of: delegated_to, resolvers)"
                    ),
                ));
            }
        }
    }
    Ok((delegated_to, resolvers))
}

/// `log_file` and `access_log`: `<path> [size] [files kept]`.
fn log_file(d: &Directive) -> Result<LogFile> {
    no_block(d)?;
    let (path, limits) = match d.args.split_first() {
        Some((path, limits)) if limits.len() <= 2 && !path.text.is_empty() => (path, limits),
        _ => {
            return Err(ConfigError::at(
                d.name.pos,
                format!(
                    "usage: {} <path> [size to start a new file at] [old files to keep]",
                    d.name.text
                ),
            ));
        }
    };
    let max_size = match limits.first() {
        Some(w) => match size(w)? {
            0 => return Err(ConfigError::at(w.pos, "the size must not be 0")),
            n => n,
        },
        None => 100 * 1024 * 1024,
    };
    let keep = match limits.get(1) {
        Some(w) => match w.text.parse::<u32>() {
            Ok(n) if (1..=1000).contains(&n) => n,
            _ => {
                return Err(ConfigError::at(
                    w.pos,
                    format!(
                        "invalid number of files \"{}\" (expected 1 to 1000)",
                        w.text
                    ),
                ));
            }
        },
        None => 10,
    };
    Ok(LogFile {
        path: PathBuf::from(&path.text),
        max_size,
        keep,
    })
}

/// The block of `log text` or `log json`: which fields a request's line has.
fn log_fields(block: &[Directive]) -> Result<LogFields> {
    let mut picked = LogFields {
        fields: None,
        request_headers: Vec::new(),
        response_headers: Vec::new(),
    };
    for d in block {
        no_block(d)?;
        if d.args.is_empty() {
            return Err(ConfigError::at(
                d.name.pos,
                format!("usage: {} <name>...", d.name.text),
            ));
        }
        match d.name.text.as_str() {
            "fields" => {
                if picked.fields.is_some() {
                    return Err(ConfigError::at(d.name.pos, "\"fields\" is set twice"));
                }
                let mut fields = Vec::new();
                for w in &d.args {
                    let field = log_field(&w.text).ok_or_else(|| {
                        ConfigError::at(
                            w.pos,
                            format!(
                                "unknown log field \"{}\" (expected one of: {})",
                                w.text,
                                log_field_names().join(", ")
                            ),
                        )
                    })?;
                    if fields.contains(&field) {
                        return Err(ConfigError::at(
                            w.pos,
                            format!("the field \"{}\" is named twice", w.text),
                        ));
                    }
                    fields.push(field);
                }
                picked.fields = Some(fields);
            }
            which @ ("request_header" | "response_header") => {
                for w in &d.args {
                    let name = http::HeaderName::from_bytes(w.text.as_bytes()).map_err(|_| {
                        ConfigError::at(w.pos, format!("invalid header name \"{}\"", w.text))
                    })?;
                    let list = match which {
                        "request_header" => &mut picked.request_headers,
                        _ => &mut picked.response_headers,
                    };
                    if list.contains(&name) {
                        return Err(ConfigError::at(
                            w.pos,
                            format!("the header \"{}\" is named twice", w.text),
                        ));
                    }
                    list.push(name);
                }
            }
            other => {
                return Err(ConfigError::at(
                    d.name.pos,
                    format!(
                        "unknown log option \"{other}\" (expected one of: fields, request_header, response_header)"
                    ),
                ));
            }
        }
    }
    Ok(picked)
}

/// A field of a request's line by its name: one of the proxy's own, or a
/// placeholder that is about the request.
fn log_field(name: &str) -> Option<LogField> {
    if let Some(own) = crate::logger::FIELDS.iter().find(|own| **own == name) {
        return Some(LogField::Own(own));
    }
    let (name, var) = template::log_var(name)?;
    Some(LogField::Var(name, var))
}

/// Every name a field can be picked by.
fn log_field_names() -> Vec<&'static str> {
    let own = crate::logger::FIELDS;
    let mut names = own.to_vec();
    names.extend(template::log_var_names().filter(|name| !own.contains(name)));
    names
}

/// `log off [matcher]` in a site.
fn quiet(d: &Directive, named: &Named) -> Result<Quiet> {
    no_block(d)?;
    let usage = || ConfigError::at(d.name.pos, "usage: log off [path matcher]");
    let Some((off, rest)) = d.args.split_first() else {
        return Err(usage());
    };
    if off.text != "off" {
        return Err(ConfigError::at(
            off.pos,
            "\"log\" in a site turns the lines of requests off: log off [path matcher]; how lines are written is a global option",
        ));
    }
    let (matcher, when) = match rest {
        [] => (Matcher::Any, When::default()),
        [path] => match matcher(std::slice::from_ref(path), named)? {
            (m, when, []) => (m, when),
            _ => return Err(usage()),
        },
        _ => return Err(usage()),
    };
    Ok(Quiet { matcher, when })
}

fn no_block(d: &Directive) -> Result<()> {
    match d.block {
        None => Ok(()),
        Some(_) => Err(ConfigError::at(
            d.name.pos,
            format!("\"{}\" does not take a block", d.name.text),
        )),
    }
}

fn port(w: &Word, text: &str) -> Result<u16> {
    match text.parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => Err(ConfigError::at(
            w.pos,
            format!("invalid port \"{text}\" (expected 1-65535)"),
        )),
    }
}

/// A timeout in whole seconds. Zero would fail every request, so it is
/// refused instead of being read as "no timeout".
fn timeout(w: &Word) -> Result<u64> {
    match w.text.parse() {
        Ok(0) | Err(_) => Err(ConfigError::at(
            w.pos,
            format!(
                "invalid timeout \"{}\" (expected a number of seconds, at least 1)",
                w.text
            ),
        )),
        Ok(seconds) => Ok(seconds),
    }
}

/// A size in bytes, or with a unit: `512KB`, `10MB`, `2GB`. Units are
/// powers of 1024 and their case does not matter.
fn size(w: &Word) -> Result<u64> {
    let text = w.text.to_ascii_uppercase();
    let (digits, unit) = match text.find(|c: char| !c.is_ascii_digit()) {
        Some(i) => text.split_at(i),
        None => (text.as_str(), ""),
    };
    let factor: Option<u64> = match unit {
        "" | "B" => Some(1),
        "KB" => Some(1024),
        "MB" => Some(1024 * 1024),
        "GB" => Some(1024 * 1024 * 1024),
        _ => None,
    };
    digits
        .parse::<u64>()
        .ok()
        .zip(factor)
        .and_then(|(n, f)| n.checked_mul(f))
        .ok_or_else(|| {
            ConfigError::at(
                w.pos,
                format!(
                    "invalid size \"{}\" (expected a number of bytes, or a number followed by KB, MB or GB)",
                    w.text
                ),
            )
        })
}

/// Replaces `{$NAME}` with the value of that environment variable, and
/// `{$NAME:fallback}` with the fallback when the variable is not set. The
/// text is replaced before it is parsed, so a value with spaces becomes
/// several words unless the reference is in quotes. Comment lines are left
/// alone.
fn expand_env(src: &str, env: impl Fn(&str) -> Option<String>) -> Result<String> {
    let mut out = String::with_capacity(src.len());
    for (number, line) in src.split_inclusive('\n').enumerate() {
        if line.trim_start().starts_with('#') {
            out.push_str(line);
            continue;
        }
        let mut rest = line;
        while let Some(start) = rest.find("{$") {
            let at = Pos {
                line: number + 1,
                col: line.len() - rest.len() + start + 1,
            };
            out.push_str(&rest[..start]);
            let Some(len) = rest[start..].find('}') else {
                return Err(ConfigError::at(
                    at,
                    "unclosed environment variable: expected {$NAME}",
                ));
            };
            let reference = &rest[start + 2..start + len];
            let (name, fallback) = match reference.split_once(':') {
                Some((name, fallback)) => (name, Some(fallback)),
                None => (reference, None),
            };
            let valid = !name.is_empty()
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !name.as_bytes()[0].is_ascii_digit();
            if !valid {
                return Err(ConfigError::at(
                    at,
                    format!("invalid environment variable name \"{name}\""),
                ));
            }
            match env(name).or_else(|| fallback.map(str::to_string)) {
                Some(value) => out.push_str(&value),
                None => {
                    return Err(ConfigError::at(
                        at,
                        format!(
                            "environment variable {name} is not set (use {{${name}:fallback}} to make it optional)"
                        ),
                    ));
                }
            }
            rest = &rest[start + len + 1..];
        }
        out.push_str(rest);
    }
    Ok(out)
}

/// Addresses and ranges, with `private_ranges` standing for the private
/// and loopback networks. `what` names the thing in error messages.
fn nets(words: &[Word], what: &str) -> Result<Vec<Net>> {
    let mut nets = Vec::new();
    for w in words {
        if w.text == "private_ranges" {
            nets.extend(PRIVATE_RANGES.iter().flat_map(|r| r.parse::<Net>()));
        } else {
            nets.push(w.text.parse().map_err(|_| {
                ConfigError::at(
                    w.pos,
                    format!(
                        "invalid {what} \"{}\" (expected an address, a range such as 10.0.0.0/8, or private_ranges)",
                        w.text
                    ),
                )
            })?);
        }
    }
    Ok(nets)
}

/// That what `tls_protocols`, `tls_ciphers` and `http3` say can be served:
/// a suite of each version that is offered, and TLS 1.3 for HTTP/3.
fn tls_offered(g: &Global) -> Result<()> {
    let fail = |msg: String| Err(ConfigError { pos: None, msg });
    if g.http3 && !g.tls13 {
        return fail("http3 is spoken over TLS 1.3 alone, which tls_protocols leaves out".into());
    }
    if g.tls_ciphers.is_empty() {
        return Ok(());
    }
    let suites: Vec<_> = (g.tls_ciphers.iter())
        .filter_map(|name| crate::tls::crypto::suite(name))
        .collect();
    let has13 = suites.iter().any(crate::tls::crypto::of_tls13);
    let has12 = suites.iter().any(|s| !crate::tls::crypto::of_tls13(s));
    for (on, has, version) in [(g.tls12, has12, "1.2"), (g.tls13, has13, "1.3")] {
        if on && !has {
            return fail(format!(
                "tls_ciphers names no cipher suite of TLS {version}, which is offered: name one, or leave TLS {version} out with tls_protocols"
            ));
        }
    }
    Ok(())
}

/// `tls_protocols <tls1.2 | tls1.3>...`: whether each is offered.
fn tls_protocols(d: &Directive) -> Result<(bool, bool)> {
    if d.args.is_empty() {
        return Err(ConfigError::at(
            d.name.pos,
            "usage: tls_protocols <tls1.2 | tls1.3>...",
        ));
    }
    let (mut tls12, mut tls13) = (false, false);
    for a in &d.args {
        match a.text.to_ascii_lowercase().as_str() {
            "tls1.2" => tls12 = true,
            "tls1.3" => tls13 = true,
            other => {
                let why = match other {
                    "tls1.0" | "tls1.1" | "tls1" | "ssl3" | "sslv3" => {
                        " (TLS 1.0 and 1.1 are broken, and the proxy does not speak them)"
                    }
                    _ => "",
                };
                return Err(ConfigError::at(
                    a.pos,
                    format!(
                        "unknown TLS version \"{}\"{why} (expected tls1.2 or tls1.3)",
                        a.text
                    ),
                ));
            }
        }
    }
    Ok((tls12, tls13))
}

fn global(directives: &[Directive]) -> Result<Global> {
    let mut g = Global {
        email: None,
        acme_ca: AcmeCa::Production,
        acme_dns: None,
        acme_ca_root: None,
        storage: default_storage(),
        geoip: Vec::new(),
        storage_kind: StorageKind::default(),
        ingress: None,
        gateway: None,
        gateway_ports: Vec::new(),
        ingress_address: Vec::new(),
        docker: None,
        tracing: None,
        bind: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        http_port: 80,
        https_port: 443,
        https_redirect_port: 443,
        admin: None,
        log: LogFormat::Text,
        log_fields: None,
        log_color: LogColor::Auto,
        log_file: None,
        access_log: None,
        http3: false,
        tls12: true,
        tls13: true,
        tls_ciphers: Vec::new(),
        tls_curves: Vec::new(),
        replicas: None,
        grace_period: 10,
        websocket_handover: false,
        handover_key: None,
        keep_header_case: false,
        // The same length as the other timeouts, which keeps memory down:
        // see UPSTREAM_IDLE in proxy.rs.
        idle_timeout: 60,
        handshake_timeout: None,
        max_body: 10 * 1024 * 1024,
        cache_size: 128 * 1024 * 1024,
        trusted_proxies: Vec::new(),
        proxy_protocol: Vec::new(),
        nat64: Vec::new(),
    };
    let mut seen: HashMap<&str, ()> = HashMap::new();
    let mut admin: Option<&Word> = None;
    let mut redirect_port: Option<u16> = None;

    for d in directives {
        // The options with a block: one that may be given files, and one
        // that lists names.
        if !matches!(
            d.name.text.as_str(),
            "replicas" | "docker" | "tracing" | "acme_dns" | "log" | "ingress"
        ) {
            no_block(d)?;
        }
        if seen.insert(&d.name.text, ()).is_some() {
            return Err(ConfigError::at(
                d.name.pos,
                format!("global option \"{}\" is set twice", d.name.text),
            ));
        }
        match d.name.text.as_str() {
            "email" => {
                args(d, 1, "<address>")?;
                g.email = Some(d.args[0].text.clone());
            }
            "acme_ca" => {
                args(d, 1, "staging | production | <directory URL>")?;
                let a = &d.args[0];
                g.acme_ca = match a.text.as_str() {
                    "production" => AcmeCa::Production,
                    "staging" => AcmeCa::Staging,
                    url if url.starts_with("https://") || url.starts_with("http://") => {
                        AcmeCa::Url(url.to_string())
                    }
                    other => {
                        return Err(ConfigError::at(
                            a.pos,
                            format!(
                                "invalid acme_ca \"{other}\" (expected staging, production or a directory URL)"
                            ),
                        ));
                    }
                };
            }
            "acme_dns" => {
                let Some((provider, settings)) = d.args.split_first() else {
                    return Err(ConfigError::at(
                        d.name.pos,
                        format!(
                            "usage: acme_dns <provider> <its settings> (this build has: {})",
                            crate::plugin::dns_names().join(", ")
                        ),
                    ));
                };
                let settings: Vec<String> = settings.iter().map(|w| w.text.clone()).collect();
                let made = crate::plugin::dns(&provider.text, &settings).ok_or_else(|| {
                    ConfigError::at(
                        provider.pos,
                        // Where the provider's name was forgotten, what
                        // stands there is its token, which is not for a
                        // log or for whoever asked for a reload. Only what
                        // looks like a name is repeated.
                        match provider.text.len() <= 16
                            && (provider.text.chars())
                                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                        {
                            true => format!(
                                "unknown DNS provider \"{}\" (this build has: {})",
                                provider.text,
                                crate::plugin::dns_names().join(", ")
                            ),
                            false => format!(
                                "the first word after acme_dns is not a DNS provider (this build has: {}); usage: acme_dns <provider> <its settings>",
                                crate::plugin::dns_names().join(", ")
                            ),
                        },
                    )
                })?;
                let (delegated_to, resolvers) = dns_block(d)?;
                g.acme_dns = Some(Dns {
                    name: provider.text.clone(),
                    settings,
                    provider: made.map_err(|e| ConfigError::at(provider.pos, e))?,
                    delegated_to,
                    resolvers,
                });
            }
            "acme_ca_root" => {
                args(d, 1, "<pem file>")?;
                g.acme_ca_root = Some(PathBuf::from(&d.args[0].text));
            }
            "storage" => {
                args(d, 1, "<directory | kubernetes>")?;
                // A directory of that name is written "./kubernetes".
                if d.args[0].text == "kubernetes" {
                    g.storage_kind = StorageKind::Kubernetes;
                } else {
                    g.storage = PathBuf::from(&d.args[0].text);
                }
            }
            "geoip" => {
                if d.args.is_empty() {
                    return Err(ConfigError::at(d.name.pos, "usage: geoip <file>..."));
                }
                no_block(d)?;
                for (nth, file) in d.args.iter().enumerate() {
                    if d.args[..nth].iter().any(|before| before.text == file.text) {
                        return Err(ConfigError::at(
                            file.pos,
                            format!("\"{}\" is named twice", file.text),
                        ));
                    }
                }
                g.geoip = d.args.iter().map(|a| PathBuf::from(&a.text)).collect();
            }
            "bind" => {
                args(d, 1, "<ip address>")?;
                let a = &d.args[0];
                g.bind = a.text.parse().map_err(|_| {
                    ConfigError::at(a.pos, format!("invalid IP address \"{}\"", a.text))
                })?;
            }
            "http_port" => {
                args(d, 1, "<port>")?;
                g.http_port = port(&d.args[0], &d.args[0].text)?;
            }
            "https_port" => {
                args(d, 1, "<port>")?;
                g.https_port = port(&d.args[0], &d.args[0].text)?;
            }
            "https_redirect_port" => {
                args(d, 1, "<port>")?;
                redirect_port = Some(port(&d.args[0], &d.args[0].text)?);
            }
            "admin" => {
                args(d, 1, "[ip]:<port>")?;
                admin = Some(&d.args[0]);
            }
            "log" => {
                let usage = || {
                    ConfigError::at(
                        d.name.pos,
                        "usage: log <text | json | common | combined> [{ fields <field>...; request_header <name>...; response_header <name>... }]",
                    )
                };
                let [a] = d.args.as_slice() else {
                    return Err(usage());
                };
                g.log = match a.text.as_str() {
                    "text" => LogFormat::Text,
                    "json" => LogFormat::Json,
                    "common" => LogFormat::Common,
                    "combined" => LogFormat::Combined,
                    other => {
                        return Err(ConfigError::at(
                            a.pos,
                            format!(
                                "invalid log format \"{other}\" (expected text, json, common or combined)"
                            ),
                        ));
                    }
                };
                if let Some(block) = &d.block {
                    if matches!(g.log, LogFormat::Common | LogFormat::Combined) {
                        return Err(ConfigError::at(
                            d.name.pos,
                            format!(
                                "\"log {}\" is Apache's format as it is: fields are picked for text or json",
                                a.text
                            ),
                        ));
                    }
                    g.log_fields = Some(log_fields(block)?);
                }
            }
            "log_color" => {
                args(d, 1, "auto | always | never")?;
                let a = &d.args[0];
                g.log_color = match a.text.as_str() {
                    "auto" => LogColor::Auto,
                    "always" => LogColor::Always,
                    "never" => LogColor::Never,
                    other => {
                        return Err(ConfigError::at(
                            a.pos,
                            format!(
                                "invalid log_color \"{other}\" (expected auto, always or never)"
                            ),
                        ));
                    }
                };
            }
            "log_file" | "access_log" => {
                let file = log_file(d)?;
                let other = match d.name.text.as_str() {
                    "log_file" => &g.access_log,
                    _ => &g.log_file,
                };
                if other.as_ref().is_some_and(|other| other.path == file.path) {
                    return Err(ConfigError::at(
                        d.name.pos,
                        "\"access_log\" and \"log_file\" name the same file: leave out access_log to have every line there",
                    ));
                }
                match d.name.text.as_str() {
                    "log_file" => g.log_file = Some(file),
                    _ => g.access_log = Some(file),
                }
            }
            "ingress" => {
                let usage =
                    || ConfigError::at(d.name.pos, "usage: ingress [class] [in <namespace>...]");
                // Names as Kubernetes allows them.
                let name = |a: &parser::Word, what: &str| {
                    let valid = !a.text.is_empty()
                        && a.text.chars().all(|c| {
                            c.is_ascii_lowercase() || c.is_ascii_digit() || "-.".contains(c)
                        });
                    match valid {
                        true => Ok(a.text.clone()),
                        false => Err(ConfigError::at(
                            a.pos,
                            format!("\"{}\" is not the name of {what}", a.text),
                        )),
                    }
                };
                let (class, rest) = match d.args.split_first() {
                    Some((first, rest)) if first.text != "in" => {
                        (name(first, "an ingress class")?, rest)
                    }
                    _ => (APP.to_string(), &d.args[..]),
                };
                let namespaces = match rest.split_first() {
                    None => Vec::new(),
                    Some((word, names)) if word.text == "in" && !names.is_empty() => names
                        .iter()
                        .map(|a| name(a, "a namespace"))
                        .collect::<Result<_>>()?,
                    Some(_) => return Err(usage()),
                };
                let mut max_timeout = None;
                let mut snippet = None;
                let mut offer: Vec<String> = Vec::new();
                for line in d.block.iter().flatten() {
                    no_block(line)?;
                    match line.name.text.as_str() {
                        "snippet" => {
                            if snippet.replace(import_line(line, "Ingresses")?).is_some() {
                                return Err(ConfigError::at(
                                    line.name.pos,
                                    "\"snippet\" is set twice",
                                ));
                            }
                        }
                        "offer" => {
                            if line.args.is_empty() {
                                return Err(ConfigError::at(
                                    line.name.pos,
                                    "usage: offer <snippet>...",
                                ));
                            }
                            for a in &line.args {
                                if !snippets::valid_name(&a.text) {
                                    return Err(ConfigError::at(
                                        a.pos,
                                        format!("\"{}\" is not the name of a snippet", a.text),
                                    ));
                                }
                                if !offer.contains(&a.text) {
                                    offer.push(a.text.clone());
                                }
                            }
                        }
                        "max_timeout" => {
                            args(line, 1, "<seconds>")?;
                            if max_timeout.replace(timeout(&line.args[0])?).is_some() {
                                return Err(ConfigError::at(
                                    line.name.pos,
                                    "\"max_timeout\" is set twice",
                                ));
                            }
                        }
                        other => {
                            return Err(ConfigError::at(
                                line.name.pos,
                                format!(
                                    "unknown ingress option \"{other}\" (expected: max_timeout, snippet, offer)"
                                ),
                            ));
                        }
                    }
                }
                g.ingress = Some(Ingress {
                    class,
                    namespaces,
                    max_timeout: max_timeout.unwrap_or(MAX_TIMEOUT),
                    snippet,
                    offer,
                });
            }
            "gateway" => {
                let usage = || ConfigError::at(d.name.pos, "usage: gateway [in <namespace>...]");
                let namespaces = match d.args.split_first() {
                    None => &[][..],
                    Some((word, names)) if word.text == "in" && !names.is_empty() => names,
                    Some(_) => return Err(usage()),
                };
                for a in namespaces {
                    let valid = !a.text.is_empty()
                        && a.text.chars().all(|c| {
                            c.is_ascii_lowercase() || c.is_ascii_digit() || "-.".contains(c)
                        });
                    if !valid {
                        return Err(ConfigError::at(
                            a.pos,
                            format!("\"{}\" is not the name of a namespace", a.text),
                        ));
                    }
                }
                g.gateway = Some(namespaces.iter().map(|a| a.text.clone()).collect());
            }
            "gateway_ports" => {
                no_block(d)?;
                if d.args.is_empty() {
                    return Err(ConfigError::at(
                        d.name.pos,
                        "usage: gateway_ports <port>[/udp]...",
                    ));
                }
                for a in &d.args {
                    let (number, udp) = match a.text.split_once('/') {
                        Some((number, kind)) if kind.eq_ignore_ascii_case("udp") => (number, true),
                        Some((number, kind)) if kind.eq_ignore_ascii_case("tcp") => (number, false),
                        Some(_) => {
                            return Err(ConfigError::at(
                                a.pos,
                                format!(
                                    "\"{}\" is not a port of the Gateways: write <port>, <port>/tcp or <port>/udp",
                                    a.text
                                ),
                            ));
                        }
                        None => (a.text.as_str(), false),
                    };
                    let at = (udp, port(a, number)?);
                    if g.gateway_ports.contains(&at) {
                        return Err(ConfigError::at(
                            a.pos,
                            format!("port \"{}\" is listed twice", a.text),
                        ));
                    }
                    g.gateway_ports.push(at);
                }
            }
            "ingress_address" => {
                if d.args.is_empty() {
                    return Err(ConfigError::at(
                        d.name.pos,
                        "usage: ingress_address <ip address or host name>...",
                    ));
                }
                for a in &d.args {
                    let host = !a.text.is_empty()
                        && a.text.chars().all(|c| {
                            c.is_ascii_lowercase() || c.is_ascii_digit() || "-.".contains(c)
                        });
                    if !host && a.text.parse::<IpAddr>().is_err() {
                        return Err(ConfigError::at(
                            a.pos,
                            format!("\"{}\" is not an IP address or a host name", a.text),
                        ));
                    }
                }
                g.ingress_address = d.args.iter().map(|a| a.text.clone()).collect();
            }
            "handover_key" => {
                args(d, 1, "<file>")?;
                let a = &d.args[0];
                let file = PathBuf::from(&a.text);
                if !file.is_absolute() {
                    return Err(ConfigError::at(
                        a.pos,
                        format!("\"{}\": the file has to be named in full", a.text),
                    ));
                }
                g.handover_key = Some(file);
            }
            "grace_period" => {
                args(d, 1, "<seconds>")?;
                let a = &d.args[0];
                g.grace_period = a.text.parse().map_err(|_| {
                    ConfigError::at(a.pos, format!("invalid number of seconds \"{}\"", a.text))
                })?;
            }
            "websocket_handover" => {
                if let Some(extra) = d.args.first() {
                    return Err(ConfigError::at(
                        extra.pos,
                        "\"websocket_handover\" takes no arguments",
                    ));
                }
                g.websocket_handover = true;
            }
            "header_case" => {
                no_block(d)?;
                args(d, 1, "preserve")?;
                if d.args[0].text != "preserve" {
                    return Err(ConfigError::at(
                        d.args[0].pos,
                        "usage: header_case preserve (without it, header names go on in lower case, the most common ones capitalised)",
                    ));
                }
                g.keep_header_case = true;
            }
            "idle_timeout" => {
                args(d, 1, "<seconds>")?;
                g.idle_timeout = timeout(&d.args[0])?;
            }
            "handshake_timeout" => {
                args(d, 1, "<seconds>")?;
                let seconds = timeout(&d.args[0])?;
                // Pingora gives a handshake no longer, whatever is said.
                if seconds > 60 {
                    return Err(ConfigError::at(
                        d.args[0].pos,
                        "\"handshake_timeout\" is 60 seconds at the most",
                    ));
                }
                g.handshake_timeout = Some(seconds);
            }
            "max_body" => {
                args(d, 1, "<size>")?;
                g.max_body = size(&d.args[0])?;
            }
            "cache_size" => {
                args(d, 1, "<size>")?;
                g.cache_size = size(&d.args[0])?;
                if g.cache_size < SMALLEST_CACHE {
                    return Err(ConfigError::at(
                        d.args[0].pos,
                        "a cache of less than 1MB keeps next to nothing",
                    ));
                }
            }
            "tls_protocols" => {
                no_block(d)?;
                (g.tls12, g.tls13) = tls_protocols(d)?;
            }
            "tls_ciphers" | "tls_curves" => {
                no_block(d)?;
                let ciphers = d.name.text == "tls_ciphers";
                let (known, expected): (fn(&str) -> bool, String) = match ciphers {
                    true => (
                        |name| crate::tls::crypto::suite(name).is_some(),
                        crate::tls::crypto::SUITES.join(", "),
                    ),
                    false => (
                        |name| crate::tls::crypto::curve(name).is_some(),
                        crate::tls::crypto::CURVES.join(", "),
                    ),
                };
                if d.args.is_empty() {
                    return Err(ConfigError::at(
                        d.name.pos,
                        format!("usage: {} <name>... (of: {expected})", d.name.text),
                    ));
                }
                let names = match ciphers {
                    true => &mut g.tls_ciphers,
                    false => &mut g.tls_curves,
                };
                for a in &d.args {
                    if !known(&a.text) {
                        return Err(ConfigError::at(
                            a.pos,
                            format!(
                                "unknown {} \"{}\" (expected one of: {expected})",
                                if ciphers {
                                    "cipher suite"
                                } else {
                                    "key exchange"
                                },
                                a.text
                            ),
                        ));
                    }
                    let name = match ciphers {
                        true => a.text.to_ascii_uppercase(),
                        false => a.text.to_ascii_lowercase(),
                    };
                    if !names.contains(&name) {
                        names.push(name);
                    }
                }
                // What is offered does not follow the order written, and a
                // reload is not to think it changed when that does.
                names.sort();
            }
            "http3" => {
                if let Some(extra) = d.args.first() {
                    return Err(ConfigError::at(extra.pos, "\"http3\" takes no arguments"));
                }
                g.http3 = true;
            }
            "replicas" => g.replicas = Some(replicas(d)?),
            "docker" => g.docker = Some(docker(d)?),
            "tracing" => {
                if g.tracing.replace(tracing(d)?).is_some() {
                    return Err(ConfigError::at(d.name.pos, "\"tracing\" is set twice"));
                }
            }
            "nat64" => {
                no_block(d)?;
                if d.args.is_empty() {
                    return Err(ConfigError::at(
                        d.name.pos,
                        "usage: nat64 <prefix>... (a translator's IPv6 prefix, such as 64:ff9b::/96)",
                    ));
                }
                g.nat64 = (d.args.iter())
                    .map(|w| w.text.parse().map_err(|why| ConfigError::at(w.pos, why)))
                    .collect::<Result<_>>()?;
            }
            "trusted_proxies" => {
                no_block(d)?;
                if d.args.is_empty() {
                    return Err(ConfigError::at(
                        d.name.pos,
                        "usage: trusted_proxies <address | range | private_ranges>...",
                    ));
                }
                g.trusted_proxies = nets(&d.args, "proxy")?;
            }
            "proxy_protocol" => {
                no_block(d)?;
                if d.args.is_empty() {
                    return Err(ConfigError::at(
                        d.name.pos,
                        "usage: proxy_protocol <address | range | private_ranges>...",
                    ));
                }
                g.proxy_protocol = nets(&d.args, "sender")?;
            }
            other => {
                return Err(ConfigError::at(
                    d.name.pos,
                    format!(
                        "unknown global option \"{other}\" (expected one of: email, acme_ca, acme_ca_root, acme_dns, storage, ingress, gateway, docker, tracing, ingress_address, bind, http_port, https_port, https_redirect_port, http3, tls_protocols, tls_ciphers, tls_curves, admin, log, log_color, log_file, access_log, grace_period, websocket_handover, handover_key, header_case, idle_timeout, handshake_timeout, max_body, cache_size, trusted_proxies, nat64, proxy_protocol, gateway_ports, replicas)"
                    ),
                ));
            }
        }
    }

    g.https_redirect_port = redirect_port.unwrap_or(g.https_port);
    if g.http_port == g.https_port {
        return Err(ConfigError {
            pos: None,
            msg: format!("http_port and https_port are both {}", g.http_port),
        });
    }
    tls_offered(&g)?;
    if let Some(a) = admin {
        // ":9180" listens on the bind address.
        let full = match a.text.strip_prefix(':') {
            Some(p) => SocketAddr::new(g.bind, port(a, p)?),
            None => a.text.parse().map_err(|_| {
                ConfigError::at(
                    a.pos,
                    format!(
                        "invalid admin address \"{}\" (expected [ip]:<port>)",
                        a.text
                    ),
                )
            })?,
        };
        g.admin = Some(full);
    }
    Ok(g)
}

/// What the `tls` directive of a site says.
enum TlsDirective {
    Off,
    Mode(TlsMode),
}

fn site(block: &parser::SiteBlock, g: &Global) -> Result<Site> {
    let first = &block.addresses[0];
    let mut tls: Option<(TlsDirective, Pos)> = None;
    let mut tls13_only: Option<(bool, Pos)> = None;
    let mut routes: Vec<(Route, Pos)> = Vec::new();
    let mut headers = Vec::new();
    let mut compress = false;
    let mut caches: Vec<(Cache, Pos)> = Vec::new();
    let (mut address_rules, mut users) = (Vec::new(), Vec::new());
    let mut client_certs: Vec<(ClientCert, Pos)> = Vec::new();
    let mut forward_auths = Vec::new();
    let mut mirrors = Vec::new();
    let mut rewrites: Vec<(Rewrite, Pos)> = Vec::new();
    let mut plugins = Vec::new();
    let mut rate_limits: Vec<(RateLimit, Pos)> = Vec::new();
    let mut ban: Option<Ban> = None;
    let mut protects: Vec<(Protect, Pos)> = Vec::new();
    let mut exempt: Option<(Vec<Net>, Pos)> = None;
    let mut errors: Vec<ErrorPage> = Vec::new();
    let mut maintenance: Option<Maintenance> = None;
    let mut under_attack: Option<(UnderAttack, Pos)> = None;
    let mut tracing: Option<Option<Sample>> = None;
    let mut quiet_ones = Vec::new();

    // Named matchers first, so that they can be used above their definition.
    let mut named = Named::default();
    for d in block
        .directives
        .iter()
        .filter(|d| d.name.text.starts_with('@'))
    {
        let (path, when) = named_matcher(d)?;
        let def = (path, when, d.name.pos);
        if named.defs.insert(d.name.text.clone(), def).is_some() {
            return Err(ConfigError::at(
                d.name.pos,
                format!("matcher \"{}\" is defined twice", d.name.text),
            ));
        }
    }
    let named = &named;

    for d in block
        .directives
        .iter()
        .filter(|d| !d.name.text.starts_with('@'))
    {
        match d.name.text.as_str() {
            "tls" => {
                no_block(d)?;
                if tls.is_some() {
                    return Err(ConfigError::at(d.name.pos, "\"tls\" is set twice"));
                }
                let usage =
                    "usage: tls off | internal | on_demand <URL to ask> | <cert file> <key file>";
                let dir = match d.args.as_slice() {
                    [a, ask] if a.text == "on_demand" => {
                        let valid = ask.text.parse::<http::Uri>().is_ok_and(|uri| {
                            matches!(uri.scheme_str(), Some("http" | "https"))
                                && uri.host().is_some()
                        });
                        if !valid {
                            return Err(ConfigError::at(
                                ask.pos,
                                format!(
                                    "invalid URL \"{}\" (expected the http:// or https:// address of the service that says which names may get a certificate)",
                                    ask.text
                                ),
                            ));
                        }
                        TlsDirective::Mode(TlsMode::OnDemand {
                            ask: ask.text.clone(),
                        })
                    }
                    [a] if a.text == "on_demand" => {
                        return Err(ConfigError::at(
                            a.pos,
                            "on_demand needs the URL of a service to ask which names may get a certificate: tls on_demand <URL>",
                        ));
                    }
                    [a] if a.text == "off" => TlsDirective::Off,
                    [a] if a.text == "internal" => TlsDirective::Mode(TlsMode::Internal),
                    [cert, key] => TlsDirective::Mode(TlsMode::Manual {
                        cert: PathBuf::from(&cert.text),
                        key: PathBuf::from(&key.text),
                    }),
                    _ => return Err(ConfigError::at(d.name.pos, usage)),
                };
                tls = Some((dir, d.name.pos));
            }
            "tls_protocols" => {
                no_block(d)?;
                let (tls12, tls13) = tls_protocols(d)?;
                if !tls13 {
                    return Err(ConfigError::at(
                        d.name.pos,
                        "a site can leave TLS 1.2 out, not TLS 1.3: what is offered to all is the global tls_protocols",
                    ));
                }
                if !g.tls13 {
                    return Err(ConfigError::at(
                        d.name.pos,
                        "TLS 1.3 is left out by the global tls_protocols",
                    ));
                }
                if tls13_only.replace((!tls12, d.name.pos)).is_some() {
                    return Err(ConfigError::at(
                        d.name.pos,
                        "\"tls_protocols\" is set twice",
                    ));
                }
            }
            "reverse_proxy" => routes.push((reverse_proxy(d, g, named)?, d.name.pos)),
            "file_server" => routes.push((file_server(d, named)?, d.name.pos)),
            "php_fastcgi" => routes.push((php_fastcgi(d, g, named)?, d.name.pos)),
            "redirect" => routes.push((redirect(d, named)?, d.name.pos)),
            "rewrite" => rewrites.push((rewrite(d, named)?, d.name.pos)),
            "header" => headers.push(header_op(d, true, named)?),
            "allow" | "deny" => {
                no_block(d)?;
                let (matcher, when, rest) = matcher(&d.args, named)?;
                if rest.is_empty() {
                    return Err(ConfigError::at(
                        d.name.pos,
                        format!(
                            "usage: {} [path matcher] <address | range | private_ranges>...",
                            d.name.text
                        ),
                    ));
                }
                address_rules.push(AddressRule {
                    matcher,
                    when,
                    allow: d.name.text == "allow",
                    nets: nets(rest, "address")?,
                });
            }
            "forward_auth" => forward_auths.push(forward_auth(d, named)?),
            "mirror" => mirrors.push(mirror(d, named)?),
            "rate_limit" => rate_limits.push((rate_limit(d, named)?, d.name.pos)),
            "ban" => {
                if ban.replace(ban_rule(d)?).is_some() {
                    return Err(ConfigError::at(d.name.pos, "\"ban\" is set twice"));
                }
            }
            "protect" => protects.push((protect(d, named)?, d.name.pos)),
            "exempt" => {
                no_block(d)?;
                if d.args.is_empty() {
                    return Err(ConfigError::at(
                        d.name.pos,
                        "usage: exempt <address | range | private_ranges>...",
                    ));
                }
                exempt
                    .get_or_insert((Vec::new(), d.name.pos))
                    .0
                    .extend(nets(&d.args, "address")?);
            }
            "client_cert" => client_certs.push((client_cert(d, named)?, d.name.pos)),
            "basic_auth" => {
                no_block(d)?;
                let (matcher, when, rest) = matcher(&d.args, named)?;
                let [name, hash] = rest else {
                    return Err(ConfigError::at(
                        d.name.pos,
                        "usage: basic_auth [path matcher] <user> <password hash>",
                    ));
                };
                if name.text.is_empty() || name.text.contains(':') {
                    return Err(ConfigError::at(
                        name.pos,
                        format!(
                            "invalid user name \"{}\" (it must not be empty or contain ':')",
                            name.text
                        ),
                    ));
                }
                if !crate::access::valid_hash(&hash.text) {
                    return Err(ConfigError::at(
                        hash.pos,
                        format!(
                            "this is not a password hash; create one with: {APP} hash-password"
                        ),
                    ));
                }
                users.push(User {
                    matcher,
                    when,
                    name: name.text.clone(),
                    hash: hash.text.clone(),
                });
            }
            "cache" => caches.push((cache(d, named, g)?, d.name.pos)),
            "errors" => {
                let page = error_page(d)?;
                for statuses in &page.statuses {
                    let twice = (errors.iter().flat_map(|e| &e.statuses)).any(|s| s == statuses);
                    if twice {
                        return Err(ConfigError::at(
                            d.name.pos,
                            "a status has a page twice".to_string(),
                        ));
                    }
                }
                errors.push(page);
            }
            "tracing" => {
                if g.tracing.is_none() {
                    return Err(ConfigError::at(
                        d.name.pos,
                        "\"tracing\" in a site needs the global option \"tracing\", which says where spans go",
                    ));
                }
                if tracing.replace(site_tracing(d)?).is_some() {
                    return Err(ConfigError::at(d.name.pos, "\"tracing\" is set twice"));
                }
            }
            "log" => quiet_ones.push(quiet(d, named)?),
            "maintenance" => {
                if maintenance.replace(maintenance_of(d)?).is_some() {
                    return Err(ConfigError::at(d.name.pos, "\"maintenance\" is set twice"));
                }
            }
            "under_attack" => {
                no_block(d)?;
                let said = match d.args.as_slice() {
                    [] => UnderAttack::Auto,
                    [word] => match word.text.as_str() {
                        "auto" => UnderAttack::Auto,
                        "on" => UnderAttack::On,
                        "off" => UnderAttack::Off,
                        _ => {
                            return Err(ConfigError::at(
                                word.pos,
                                "usage: under_attack [auto | on | off]",
                            ));
                        }
                    },
                    [_, extra, ..] => {
                        return Err(ConfigError::at(
                            extra.pos,
                            "usage: under_attack [auto | on | off]",
                        ));
                    }
                };
                if under_attack.replace((said, d.name.pos)).is_some() {
                    return Err(ConfigError::at(d.name.pos, "\"under_attack\" is set twice"));
                }
            }
            "compress" => {
                no_block(d)?;
                if let Some(extra) = d.args.first() {
                    return Err(ConfigError::at(
                        extra.pos,
                        "\"compress\" takes no arguments",
                    ));
                }
                if std::mem::replace(&mut compress, true) {
                    return Err(ConfigError::at(d.name.pos, "\"compress\" is set twice"));
                }
            }
            other => {
                let plugins_have = crate::plugin::directive_names();
                if !plugins_have.iter().any(|name| name == other) {
                    let mut known = "reverse_proxy, file_server, php_fastcgi, redirect, rewrite, tls, tls_protocols, header, compress, cache, allow, deny, basic_auth, client_cert, forward_auth, mirror, rate_limit, ban, protect, exempt, errors, maintenance, tracing, log".to_string();
                    for name in plugins_have {
                        known.push_str(", ");
                        known.push_str(&name);
                    }
                    return Err(ConfigError::at(
                        d.name.pos,
                        format!("unknown directive \"{other}\" (expected one of: {known})"),
                    ));
                }
                let (matcher, when, rest) = matcher(&d.args, named)?;
                let handler = crate::plugin::handler(&plugin_directive(d, rest))
                    .map_err(|e| ConfigError::at(d.name.pos, e))?;
                plugins.push(Plugged {
                    matcher,
                    when,
                    source: d.clone(),
                    handler,
                });
            }
        }
    }

    // A directive from a plugin may answer every request by itself.
    if routes.is_empty() && plugins.is_empty() {
        return Err(ConfigError::at(
            first.pos,
            format!(
                "site \"{}\" has nothing to serve (add reverse_proxy, file_server or php_fastcgi)",
                first.text
            ),
        ));
    }
    for (i, (route, pos)) in routes.iter().enumerate() {
        if routes[..i]
            .iter()
            .any(|(r, _)| r.matcher == route.matcher && r.when == route.when)
        {
            return Err(ConfigError::at(
                *pos,
                "another directive in this site already handles the same requests",
            ));
        }
    }
    // Among routes for the same path, one with conditions goes first.
    routes.sort_by_key(|(r, _)| std::cmp::Reverse((r.matcher.specificity(), !r.when.is_empty())));
    if let Some((name, (_, _, pos))) = named
        .defs
        .iter()
        .filter(|(name, _)| !named.used.borrow().contains(*name))
        .min_by_key(|(_, (_, _, pos))| (pos.line, pos.col))
    {
        return Err(ConfigError::at(
            *pos,
            format!("matcher \"{name}\" is never used"),
        ));
    }
    for (i, (rule, pos)) in rewrites.iter().enumerate() {
        if rewrites[..i]
            .iter()
            .any(|(r, _)| r.matcher == rule.matcher && r.when == rule.when)
        {
            return Err(ConfigError::at(
                *pos,
                "another rewrite in this site already covers the same path",
            ));
        }
    }
    rewrites.sort_by_key(|(r, _)| std::cmp::Reverse((r.matcher.specificity(), !r.when.is_empty())));
    for (i, (rule, pos)) in caches.iter().enumerate() {
        if (caches[..i].iter()).any(|(c, _)| c.matcher == rule.matcher && c.when == rule.when) {
            return Err(ConfigError::at(
                *pos,
                "another cache in this site already covers the same path",
            ));
        }
        // Only what an upstream answers is kept: files are read from
        // disk as they are asked for, and a script's answer is its own.
        if !(routes.iter()).any(|(route, _)| matches!(route.handler, Handler::Proxy(_))) {
            return Err(ConfigError::at(
                *pos,
                "\"cache\" keeps what upstreams answer, and this site has no reverse_proxy",
            ));
        }
    }
    caches.sort_by_key(|(c, _)| std::cmp::Reverse((c.matcher.specificity(), !c.when.is_empty())));
    for (i, (rule, pos)) in rate_limits.iter().enumerate() {
        if rate_limits[..i].iter().any(|(r, _)| {
            // One for every day and one for the time of an attack may
            // cover the same requests.
            r.matcher == rule.matcher
                && r.when == rule.when
                && r.per == rule.per
                && r.attack == rule.attack
        }) {
            return Err(ConfigError::at(
                *pos,
                "another rate_limit in this site already covers the same requests",
            ));
        }
    }
    rate_limits
        .sort_by_key(|(r, _)| std::cmp::Reverse((r.matcher.specificity(), !r.when.is_empty())));
    for (i, (rule, pos)) in protects.iter().enumerate() {
        if protects[..i]
            .iter()
            .any(|(p, _)| p.matcher == rule.matcher && p.when == rule.when)
        {
            return Err(ConfigError::at(
                *pos,
                "another protect in this site already covers the same requests",
            ));
        }
    }
    // The most specific last, as each line changes what those before it
    // set. Of two that rank the same, the one written first has the last
    // word, as it is the one used among routes: the sort keeps the order
    // of those, so they go in turned around.
    protects.reverse();
    protects.sort_by_key(|(p, _)| (p.matcher.specificity(), !p.when.is_empty()));
    // Where requests wait for a place on an upstream, an exempt client
    // waits ahead of the others. And where a person says the site is under
    // attack, it is given no task.
    let queues = (routes.iter())
        .any(|(route, _)| matches!(&route.handler, Handler::Proxy(proxy) if proxy.limit.as_ref().is_some_and(|limit| limit.waiting > 0)));
    if let Some((_, pos)) = &exempt
        && rate_limits.is_empty()
        && ban.is_none()
        && protects.is_empty()
        && !queues
        && !matches!(under_attack, Some((UnderAttack::On, _)))
    {
        return Err(ConfigError::at(
            *pos,
            "\"exempt\" has no effect: this site has no rate_limit, no ban, no protect, no max_requests and no \"under_attack on\"",
        ));
    }
    // A client that keeps being caught is shut out, also when nobody wrote
    // a ban.
    if ban.is_none()
        && protects
            .iter()
            .any(|(p, _)| p.mode != Some(ProtectMode::Off))
    {
        let (failures, duration, text) = PROTECT_BAN;
        ban = Some(Ban {
            failures,
            window: BAN_WINDOW,
            duration,
            longest: duration,
            statuses: Vec::new(),
            count: false,
            challenge: true,
            text: text.to_string(),
        });
    }

    let mut addresses = Vec::new();
    for word in &block.addresses {
        // Addresses may be separated by commas, spaces, or both.
        for part in word.text.split(',').filter(|p| !p.is_empty()) {
            addresses.push(address(word, part, tls.as_ref().map(|(d, _)| d), g)?);
        }
    }
    // A certificate is shown in a TLS handshake, and nowhere else: over
    // plain HTTP the paths would be closed to everyone.
    if let Some((_, pos)) = client_certs.first()
        && let Some(plain) = addresses.iter().find(|a| a.tls.is_none())
    {
        return Err(ConfigError::at(
            *pos,
            format!(
                "\"client_cert\" needs HTTPS, and this site is served over plain HTTP at {}:{}",
                plain.host, plain.port
            ),
        ));
    }
    if let Some((true, pos)) = &tls13_only
        && let Some(plain) = addresses.iter().find(|a| a.tls.is_none())
    {
        return Err(ConfigError::at(
            *pos,
            format!(
                "\"tls_protocols tls1.3\" serves this site over TLS 1.3 alone, and it is served over plain HTTP at {}:{}",
                plain.host, plain.port
            ),
        ));
    }
    // What a site under attack does: it gives browsers a task before a
    // request goes to an upstream, over HTTPS, where the pass is a cookie
    // that only this site is sent; and its limits for the time of an
    // attack count.
    let limits_then = rate_limits.iter().find(|(rule, _)| rule.attack);
    if let Some((UnderAttack::On, pos)) = &under_attack
        && limits_then.is_none()
    {
        if addresses.iter().all(|a| a.tls.is_none()) {
            return Err(ConfigError::at(
                *pos,
                "\"under_attack on\" needs HTTPS, and every address of this site is http://",
            ));
        }
        if !(routes.iter()).any(|(r, _)| matches!(r.handler, Handler::Proxy(_))) {
            return Err(ConfigError::at(
                *pos,
                "\"under_attack on\" has no effect: this site has no reverse_proxy",
            ));
        }
    }
    // And a limit for the time of an attack, at a site that is never
    // under one.
    if let Some((_, pos)) = limits_then {
        let queue = (routes.iter())
            .any(|(r, _)| matches!(&r.handler, Handler::Proxy(p) if p.limit.is_some()));
        let never = match under_attack {
            Some((UnderAttack::Off, _)) => Some("it says \"under_attack off\""),
            Some((UnderAttack::On, _)) => None,
            _ if queue => None,
            _ => Some(
                "it has no max_requests to tell an attack by, and does not say \"under_attack on\"",
            ),
        };
        if let Some(why) = never {
            return Err(ConfigError::at(
                *pos,
                format!(
                    "a rate_limit for \"under_attack\" has no effect: this site is never under attack, since {why}"
                ),
            ));
        }
    }
    if let Some((TlsDirective::Mode(_), pos)) = &tls
        && addresses.iter().all(|a| a.tls.is_none())
    {
        return Err(ConfigError::at(
            *pos,
            "\"tls\" has no effect: every address of this site is http://",
        ));
    }

    Ok(Site {
        addresses,
        routes: routes.into_iter().map(|(r, _)| r).collect(),
        headers,
        compress,
        tls13_only: tls13_only.is_some_and(|(only, _)| only),
        caches: caches.into_iter().map(|(c, _)| c).collect(),
        address_rules,
        users,
        client_certs: client_certs.into_iter().map(|(c, _)| c).collect(),
        forward_auth: forward_auths,
        mirrors,
        rewrites: rewrites.into_iter().map(|(r, _)| r).collect(),
        plugins,
        rate_limits: rate_limits.into_iter().map(|(r, _)| r).collect(),
        ban,
        protect: protects.into_iter().map(|(p, _)| p).collect(),
        exempt: exempt.map(|(nets, _)| nets).unwrap_or_default(),
        errors,
        maintenance,
        under_attack: under_attack.map(|(said, _)| said).unwrap_or_default(),
        tracing: match tracing {
            Some(own) => own,
            None => g.tracing.as_ref().map(|t| t.sample),
        },
        quiet: quiet_ones,
    })
}

/// `sample <share>`: `0.1`, or `10%`.
fn sample(d: &Directive) -> Result<Sample> {
    no_block(d)?;
    let usage = "usage: sample <share>, such as 0.1 or 10%";
    let [share] = &d.args[..] else {
        return Err(ConfigError::at(d.name.pos, usage));
    };
    let (text, scale) = match share.text.strip_suffix('%') {
        Some(percent) => (percent, 100.0),
        None => (share.text.as_str(), 1.0),
    };
    match text.parse::<f64>() {
        Ok(n) if n.is_finite() && (0.0..=scale).contains(&n) => {
            Ok(Sample((n / scale * 1_000_000.0).round() as u32))
        }
        _ => Err(ConfigError::at(share.pos, usage)),
    }
}

/// A site's `tracing off`, or `tracing { sample <share> }`.
fn site_tracing(d: &Directive) -> Result<Option<Sample>> {
    let usage = "usage: tracing off, or tracing { sample <share> }";
    match (&d.args[..], &d.block) {
        ([off], None) if off.text == "off" => Ok(None),
        ([], Some(block)) => {
            let mut share = None;
            for line in block {
                match line.name.text.as_str() {
                    "sample" => {
                        if share.replace(sample(line)?).is_some() {
                            return Err(ConfigError::at(line.name.pos, "\"sample\" is set twice"));
                        }
                    }
                    other => {
                        return Err(ConfigError::at(
                            line.name.pos,
                            format!(
                                "unknown tracing option \"{other}\" in a site (expected: sample)"
                            ),
                        ));
                    }
                }
            }
            share
                .map(Some)
                .ok_or_else(|| ConfigError::at(d.name.pos, usage))
        }
        _ => Err(ConfigError::at(d.name.pos, usage)),
    }
}

/// The global `tracing`.
fn tracing(d: &Directive) -> Result<Tracing> {
    let usage = "usage: tracing <http(s)://collector:4318> { sample <share>; service_name <name>; header <name> <value>; trust <address | range>... }";
    let [url] = &d.args[..] else {
        return Err(ConfigError::at(d.name.pos, usage));
    };
    let parsed = url.text.parse::<http::Uri>().ok().filter(|uri| {
        matches!(uri.scheme_str(), Some("http" | "https"))
            && uri.host().is_some_and(|host| !host.is_empty())
            && uri.query().is_none()
    });
    let Some(parsed) = parsed else {
        return Err(ConfigError::at(
            url.pos,
            format!(
                "\"{}\" is not the URL of a collector, such as http://collector:4318",
                url.text
            ),
        ));
    };
    let endpoint = match parsed.path() {
        "" | "/" => format!("{}/v1/traces", url.text.trim_end_matches('/')),
        _ => url.text.clone(),
    };
    let mut tracing = Tracing {
        endpoint,
        sample: Sample::ALL,
        service_name: "porten".to_string(),
        headers: Vec::new(),
        trust: None,
    };
    let mut seen = BTreeSet::new();
    for line in d.block.iter().flatten() {
        let name = line.name.text.as_str();
        if name != "header" && !seen.insert(name.to_string()) {
            return Err(ConfigError::at(
                line.name.pos,
                format!("\"{name}\" is set twice"),
            ));
        }
        match name {
            "sample" => tracing.sample = sample(line)?,
            "service_name" => {
                no_block(line)?;
                let [service] = &line.args[..] else {
                    return Err(ConfigError::at(line.name.pos, "usage: service_name <name>"));
                };
                tracing.service_name = service.text.clone();
            }
            "header" => {
                no_block(line)?;
                let [name, value] = &line.args[..] else {
                    return Err(ConfigError::at(
                        line.name.pos,
                        "usage: header <name> <value>",
                    ));
                };
                if http::HeaderName::from_bytes(name.text.as_bytes()).is_err() {
                    return Err(ConfigError::at(
                        name.pos,
                        format!("\"{}\" is not a header name", name.text),
                    ));
                }
                if http::HeaderValue::from_str(&value.text).is_err() {
                    return Err(ConfigError::at(value.pos, "not a header value"));
                }
                tracing
                    .headers
                    .push((name.text.clone(), value.text.clone()));
            }
            "trust" => {
                no_block(line)?;
                if line.args.is_empty() {
                    return Err(ConfigError::at(
                        line.name.pos,
                        "usage: trust <address | range | private_ranges>...",
                    ));
                }
                tracing.trust = Some(nets(&line.args, "proxy")?);
            }
            other => {
                return Err(ConfigError::at(
                    line.name.pos,
                    format!(
                        "unknown tracing option \"{other}\" (expected one of: sample, service_name, header, trust)"
                    ),
                ));
            }
        }
    }
    Ok(tracing)
}

fn error_page(d: &Directive) -> Result<ErrorPage> {
    let usage = || {
        ConfigError::at(
            d.name.pos,
            "usage: errors <status | 4xx | 5xx>... <file> [{ upstream }]",
        )
    };
    let Some((file, statuses)) = d.args.split_last() else {
        return Err(usage());
    };
    if statuses.is_empty() {
        return Err(usage());
    }
    let mut found = Vec::new();
    for w in statuses {
        let one = match w.text.as_str() {
            "4xx" => Statuses::Class(4),
            "5xx" => Statuses::Class(5),
            text => match text.parse::<u16>() {
                Ok(status) if (400..=599).contains(&status) && text.len() == 3 => {
                    Statuses::One(status)
                }
                _ => {
                    return Err(ConfigError::at(
                        w.pos,
                        format!(
                            "\"{}\" is not a status of an error (expected 400 to 599, 4xx or 5xx)",
                            w.text
                        ),
                    ));
                }
            },
        };
        if found.contains(&one) {
            return Err(ConfigError::at(
                w.pos,
                format!("\"{}\" is given twice", w.text),
            ));
        }
        found.push(one);
    }
    let mut upstream = false;
    for sub in d.block.iter().flatten() {
        no_block(sub)?;
        match (sub.name.text.as_str(), sub.args.is_empty()) {
            ("upstream", true) if !upstream => upstream = true,
            ("upstream", true) => {
                return Err(ConfigError::at(sub.name.pos, "\"upstream\" is set twice"));
            }
            ("upstream", false) => {
                return Err(ConfigError::at(
                    sub.args[0].pos,
                    "\"upstream\" takes no arguments",
                ));
            }
            (other, _) => {
                return Err(ConfigError::at(
                    sub.name.pos,
                    format!("unknown errors option \"{other}\" (expected: upstream)"),
                ));
            }
        }
    }
    Ok(ErrorPage {
        statuses: found,
        file: PathBuf::from(&file.text),
        upstream,
    })
}

fn maintenance_of(d: &Directive) -> Result<Maintenance> {
    let file = match &d.args[..] {
        [] => None,
        [file] => Some(PathBuf::from(&file.text)),
        _ => {
            return Err(ConfigError::at(
                d.name.pos,
                "usage: maintenance [file] { retry_after <time>; allow <address | range>... }",
            ));
        }
    };
    let (mut retry_after, mut allow) = (None, Vec::new());
    for sub in d.block.iter().flatten() {
        no_block(sub)?;
        match sub.name.text.as_str() {
            "retry_after" => {
                let [w] = &sub.args[..] else {
                    return Err(ConfigError::at(sub.name.pos, "usage: retry_after <time>"));
                };
                if retry_after.replace(duration(w)?).is_some() {
                    return Err(ConfigError::at(
                        sub.name.pos,
                        "\"retry_after\" is set twice",
                    ));
                }
            }
            "allow" => {
                if sub.args.is_empty() {
                    return Err(ConfigError::at(
                        sub.name.pos,
                        "usage: allow <address | range | private_ranges>...",
                    ));
                }
                allow.extend(nets(&sub.args, "client")?);
            }
            other => {
                return Err(ConfigError::at(
                    sub.name.pos,
                    format!(
                        "unknown maintenance option \"{other}\" (expected: retry_after, allow)"
                    ),
                ));
            }
        }
    }
    Ok(Maintenance {
        file,
        retry_after,
        allow,
    })
}

/// `cache [path matcher]`, with a block for `ttl`, `max_size`, `query` and `stale`.
fn cache(d: &Directive, named: &Named, g: &Global) -> Result<Cache> {
    let (matcher, when, rest) = matcher(&d.args, named)?;
    if let Some(extra) = rest.first() {
        return Err(ConfigError::at(extra.pos, "usage: cache [path matcher]"));
    }
    let (mut ttl, mut max_size, mut query, mut stale) = (None, None, None, None);
    for sub in d.block.iter().flatten() {
        no_block(sub)?;
        let twice = || {
            let twice = format!("\"{}\" is set twice", sub.name.text);
            Err(ConfigError::at(sub.name.pos, twice))
        };
        match sub.name.text.as_str() {
            "ttl" => {
                args(sub, 1, "<time>")?;
                if ttl.replace(duration(&sub.args[0])?).is_some() {
                    return twice();
                }
            }
            "max_size" => {
                args(sub, 1, "<size>")?;
                if max_size
                    .replace((size(&sub.args[0])?, sub.args[0].pos))
                    .is_some()
                {
                    return twice();
                }
            }
            "stale" => {
                args(sub, 1, "<time>")?;
                let time = u32::try_from(duration(&sub.args[0])?).unwrap_or(u32::MAX);
                if stale.replace(time).is_some() {
                    return twice();
                }
            }
            "query" => {
                let usage = "usage: query all | none | only <parameter>...";
                let names: Vec<&Word> = sub.args.iter().skip(1).collect();
                let kept = match sub.args.first().map(|word| word.text.as_str()) {
                    Some("all") if names.is_empty() => Query::All,
                    Some("none") if names.is_empty() => Query::None,
                    Some("only") if !names.is_empty() => {
                        // A name with one of these in it is the name of no
                        // parameter, as a query is taken apart.
                        let no_name = |word: &&&Word| {
                            word.text.is_empty() || word.text.contains(['&', '=', '#', ' '])
                        };
                        if let Some(word) = names.iter().find(no_name) {
                            let no_name = format!(
                                "\"{}\" is not the name of a parameter (it is written as in the query, without \"=\" and what follows)",
                                word.text
                            );
                            return Err(ConfigError::at(word.pos, no_name));
                        }
                        Query::Only(names.iter().map(|word| word.text.as_str().into()).collect())
                    }
                    _ => return Err(ConfigError::at(sub.name.pos, usage)),
                };
                if query.replace(kept).is_some() {
                    return twice();
                }
            }
            other => {
                return Err(ConfigError::at(
                    sub.name.pos,
                    format!(
                        "unknown cache option \"{other}\" (expected one of: ttl, max_size, query, stale)"
                    ),
                ));
            }
        }
    }
    // One response may not be all the cache has room for.
    if let Some((size, pos)) = max_size
        && size > g.cache_size / 2
    {
        return Err(ConfigError::at(
            pos,
            "\"max_size\" is more than half of the cache (see \"cache_size\" in the global options)",
        ));
    }
    Ok(Cache {
        matcher,
        when,
        ttl,
        max_size: max_size.map_or(LARGEST_KEPT.min(g.cache_size / 2), |(size, _)| size),
        query: query.unwrap_or_default(),
        stale,
    })
}

/// Whether a site address is one of a port: `tcp://:5432`, `udp://:53`.
fn of_a_port(address: &str) -> bool {
    address.starts_with("tcp://") || address.starts_with("udp://")
}

/// The addresses of a block, each with the word it is written in: they
/// may be separated by commas, spaces, or both.
fn parts(addresses: &[Word]) -> impl Iterator<Item = (&Word, &str)> {
    (addresses.iter())
        .flat_map(|word| (word.text.split(',').filter(|p| !p.is_empty())).map(move |p| (word, p)))
}

/// The port of `tcp://:5432` or `udp://:53`, whether it is of UDP, and the
/// name of `tcp://mqtt.example.com:8883`.
fn port_address(w: &Word, text: &str) -> Result<PortAddress> {
    let usage = || {
        ConfigError::at(
            w.pos,
            format!(
                "\"{text}\" is not a port to pass on: write tcp://:<port> or udp://:<port>, such as tcp://:5432"
            ),
        )
    };
    let (udp, rest) = match (text.strip_prefix("tcp://"), text.strip_prefix("udp://")) {
        (Some(rest), _) => (false, rest),
        (_, Some(rest)) => (true, rest),
        _ => return Err(usage()),
    };
    let (host, port) = split_host_port(w, rest)?;
    let Some(port) = port else {
        return Err(usage());
    };
    let host = host.to_ascii_lowercase();
    let name = match host.as_str() {
        "" | "*" => return Ok((udp, port, None)),
        host => match host.strip_prefix("*.") {
            Some(base) if valid_hostname(base) => HostPattern::Wildcard(format!(".{base}")),
            None if valid_hostname(host) => HostPattern::Exact(host.to_string()),
            _ => {
                return Err(ConfigError::at(
                    w.pos,
                    format!("invalid hostname \"{host}\""),
                ));
            }
        },
    };
    // A name is what a client asks for as its TLS begins, and datagrams
    // have no such beginning.
    if udp {
        return Err(ConfigError::at(
            w.pos,
            format!("\"{text}\" names a host, and a udp:// address is a port: write udp://:{port}"),
        ));
    }
    Ok((udp, port, Some(name)))
}

/// What a site that is a port may say, and what each directive of the other
/// sites is refused with: those are about requests, and here are none.
fn port_site(block: &parser::SiteBlock, g: &Global) -> Result<PortSite> {
    let mut listens = Vec::new();
    for (w, part) in parts(&block.addresses) {
        if !of_a_port(part) {
            return Err(ConfigError::at(
                w.pos,
                format!(
                    "\"{part}\" speaks HTTP and cannot share a block with a port that passes on what connects to it: give it a block of its own"
                ),
            ));
        }
        let at = port_address(w, part)?;
        if listens.contains(&at) {
            return Err(ConfigError::at(
                w.pos,
                format!("address \"{part}\" is listed twice"),
            ));
        }
        listens.push(at);
    }
    let of = |udp: bool| -> Vec<u16> {
        let mut ports = Vec::new();
        for (_, port, _) in listens.iter().filter(|(of_udp, ..)| *of_udp == udp) {
            if !ports.contains(port) {
                ports.push(*port);
            }
        }
        ports
    };
    let (ports, udp_ports) = (of(false), of(true));
    // With a name, every address of the block has one: what is done with
    // TLS is said once for the block.
    let named = listens.iter().filter(|(.., host)| host.is_some()).count();
    if named > 0 && named < listens.len() {
        let (w, part) = (parts(&block.addresses).zip(&listens))
            .find(|(_, (.., host))| host.is_none())
            .map(|(written, _)| written)
            .expect("one has no name");
        return Err(ConfigError::at(
            w.pos,
            format!(
                "\"{part}\" has no name in a block whose other addresses have one: give it one, or a block of its own"
            ),
        ));
    }
    let mut tls: Option<(Option<PortTls>, Pos)> = None;
    let mut alpn: Option<(Vec<String>, Pos)> = None;
    let mut deny_banned = false;
    let mut proxy: Option<(ProxyRoute, PortOptions)> = None;
    let mut rules = Vec::new();
    let mut proxy_from = None;
    for d in &block.directives {
        match d.name.text.as_str() {
            "reverse_proxy" => {
                if proxy.is_some() {
                    return Err(ConfigError::at(
                        d.name.pos,
                        "\"reverse_proxy\" is set twice: a port has one set of upstreams, list them all on one line",
                    ));
                }
                proxy = Some(port_proxy(d, g, !ports.is_empty(), !udp_ports.is_empty())?);
            }
            "allow" | "deny" => {
                no_block(d)?;
                if d.args.is_empty() {
                    return Err(ConfigError::at(
                        d.name.pos,
                        format!(
                            "usage: {} <address | range | private_ranges>..., and for deny: banned",
                            d.name.text
                        ),
                    ));
                }
                // `banned` among those that are denied: whoever a site of
                // the proxy has banned.
                let allow = d.name.text == "allow";
                let (banned, listed): (Vec<&Word>, Vec<&Word>) =
                    d.args.iter().partition(|a| a.text == "banned");
                if let (true, Some(word)) = (allow, banned.first()) {
                    return Err(ConfigError::at(
                        word.pos,
                        "\"banned\" is whom the sites of the proxy have banned, and goes with deny: deny banned",
                    ));
                }
                deny_banned |= !banned.is_empty();
                let listed: Vec<Word> = listed.into_iter().cloned().collect();
                if !listed.is_empty() {
                    rules.push((allow, nets(&listed, "address")?));
                }
            }
            "alpn" => {
                no_block(d)?;
                if d.args.is_empty() {
                    return Err(ConfigError::at(d.name.pos, "usage: alpn <protocol>..."));
                }
                // A name of one to 255 bytes, as it goes into a handshake.
                if let Some(a) = d
                    .args
                    .iter()
                    .find(|a| a.text.is_empty() || a.text.len() > 255)
                {
                    return Err(ConfigError::at(
                        a.pos,
                        format!("\"{}\" is not the name of a protocol", a.text),
                    ));
                }
                let names = d.args.iter().map(|a| a.text.clone()).collect();
                if alpn.replace((names, d.name.pos)).is_some() {
                    return Err(ConfigError::at(d.name.pos, "\"alpn\" is set twice"));
                }
            }
            "tls" => {
                no_block(d)?;
                if named == 0 {
                    return Err(ConfigError::at(
                        d.name.pos,
                        "\"tls\" is for a port with a name, which a client asks for as its TLS begins: write the address as tcp://<name>:<port>",
                    ));
                }
                let mode = match d.args.as_slice() {
                    [a] if a.text == "passthrough" => Some(PortTls::Passthrough),
                    [a] if a.text == "internal" => Some(PortTls::Ended(TlsMode::Internal)),
                    [cert, key] => Some(PortTls::Ended(TlsMode::Manual {
                        cert: PathBuf::from(&cert.text),
                        key: PathBuf::from(&key.text),
                    })),
                    _ => {
                        return Err(ConfigError::at(
                            d.name.pos,
                            "usage: tls passthrough | internal | <cert file> <key file>",
                        ));
                    }
                };
                if tls.replace((mode, d.name.pos)).is_some() {
                    return Err(ConfigError::at(d.name.pos, "\"tls\" is set twice"));
                }
            }
            "proxy_protocol" => {
                no_block(d)?;
                if d.args.is_empty() {
                    return Err(ConfigError::at(
                        d.name.pos,
                        "usage: proxy_protocol <address | range | private_ranges>...: where the connections come from that begin with a PROXY header",
                    ));
                }
                // Said once at the beginning of a connection: a datagram
                // has no beginning that another would not have.
                if ports.is_empty() {
                    return Err(ConfigError::at(
                        d.name.pos,
                        "\"proxy_protocol\" with addresses says who begins a connection with a PROXY header, and this site has no tcp:// address: over UDP none is read",
                    ));
                }
                if proxy_from.replace(nets(&d.args, "sender")?).is_some() {
                    return Err(ConfigError::at(
                        d.name.pos,
                        "\"proxy_protocol\" is set twice",
                    ));
                }
            }
            other => {
                return Err(ConfigError::at(
                    d.name.pos,
                    format!(
                        "\"{other}\" is not for a port that passes on what connects to it: no requests are read there (expected one of: reverse_proxy, allow, deny, proxy_protocol, tls, alpn)"
                    ),
                ));
            }
        }
    }
    let Some((proxy, options)) = proxy else {
        return Err(ConfigError::at(
            block.addresses[0].pos,
            format!(
                "\"{}\" has no upstream: add reverse_proxy <host:port>...",
                block.addresses[0].text
            ),
        ));
    };
    // Without `tls`, a name gets a certificate like a site's: one that a
    // public authority can issue for, by itself.
    let tls = match (named, tls) {
        (0, _) => None,
        (_, Some((mode, _))) => mode,
        (_, None) => {
            let (w, part) = parts(&block.addresses).next().expect("an address");
            for (.., host) in &listens {
                let public = match host {
                    Some(HostPattern::Exact(h)) => !is_local(h),
                    Some(HostPattern::Wildcard(suffix)) => {
                        g.acme_dns.is_some() && !is_local(&suffix[1..])
                    }
                    _ => false,
                };
                if !public {
                    return Err(ConfigError::at(
                        w.pos,
                        format!(
                            "\"{part}\" cannot get an automatic certificate for every name of its block: add \"tls internal\", \"tls <cert file> <key file>\", or \"tls passthrough\" to leave TLS to the upstream"
                        ),
                    ));
                }
            }
            Some(PortTls::Ended(TlsMode::Auto))
        }
    };
    // TLS that is passed on unread is the upstream's to end: the proxy
    // has nothing to wrap in TLS of its own.
    if tls == Some(PortTls::Passthrough) && proxy.upstreams.iter().any(|u| u.tls) {
        return Err(ConfigError::at(
            block.addresses[0].pos,
            "\"tls passthrough\" passes the client's TLS on to the upstream as it is: write its upstreams as host:port, without tls://",
        ));
    }
    // A protocol is agreed on in a handshake, and the proxy has to be in
    // one for that: with a client, or with an upstream.
    let speaks_tls =
        matches!(tls, Some(PortTls::Ended(_))) || proxy.upstreams.iter().any(|u| u.tls);
    if let Some((_, pos)) = alpn.as_ref().filter(|_| !speaks_tls) {
        return Err(ConfigError::at(
            *pos,
            "\"alpn\" is for TLS that the proxy speaks, and here it speaks none: it ends no TLS of clients on this port and reaches no upstream over tls://",
        ));
    }
    Ok(PortSite {
        listens,
        tls,
        alpn: alpn.map(|(names, _)| names).unwrap_or_default(),
        ports,
        udp_ports,
        udp_quiet: options.udp_quiet,
        responses: options.responses,
        proxy,
        rules,
        deny_banned,
        proxy_from: proxy_from.unwrap_or_default(),
    })
}

/// What `reverse_proxy` of a site that is a port says that is of the site
/// and not of its upstreams.
struct PortOptions {
    udp_quiet: u64,
    responses: Option<u32>,
}

/// `reverse_proxy <host:port>...` of a site that is a port, with `balance`
/// and `timeout` in a block, and `responses` where it listens on UDP.
fn port_proxy(
    d: &Directive,
    g: &Global,
    tcp: bool,
    udp: bool,
) -> Result<(ProxyRoute, PortOptions)> {
    if d.args.is_empty() {
        return Err(ConfigError::at(
            d.name.pos,
            "usage: reverse_proxy <host:port>...",
        ));
    }
    let mut upstreams = Vec::new();
    for w in &d.args {
        // What the upstream speaks is not the proxy's to know, so there
        // is no scheme, and no port that could be meant without saying.
        // `tls://` before it: the proxy speaks TLS to the upstream.
        let (over_tls, rest) = match w.text.strip_prefix("tls://") {
            Some(rest) => (true, rest),
            None => (false, w.text.as_str()),
        };
        if rest.starts_with("unix/") || rest.starts_with("unix+") {
            return Err(ConfigError::at(
                w.pos,
                format!(
                    "\"{}\" is a Unix socket, which a port does not pass on to: write host:port, or put the socket behind a site",
                    w.text
                ),
            ));
        }
        if rest.contains("://") || rest.starts_with('/') || rest.starts_with('@') {
            return Err(ConfigError::at(
                w.pos,
                format!(
                    "\"{}\" is not an upstream of a port: write host:port, or tls://host:port",
                    w.text
                ),
            ));
        }
        if over_tls && udp {
            return Err(ConfigError::at(
                w.pos,
                format!(
                    "\"{}\" is reached over TLS, which datagrams are not sent in: a site with a udp:// address has upstreams of host:port",
                    w.text
                ),
            ));
        }
        let (host, port) = split_host_port(w, rest)?;
        // A name of SRV records says the ports.
        if port.is_none() && !host.starts_with('_') {
            return Err(ConfigError::at(
                w.pos,
                format!("upstream \"{}\" needs a port: host:port", w.text),
            ));
        }
        let bare = Word {
            text: rest.to_string(),
            pos: w.pos,
        };
        let mut u = upstream(&bare)?;
        u.tls = over_tls;
        if upstreams.contains(&u) {
            return Err(ConfigError::at(
                w.pos,
                format!("upstream \"{}\" is listed twice", w.text),
            ));
        }
        upstreams.push(u);
    }
    let (mut wait, mut balance, mut announce, mut responses) = (None, None, None, None);
    for sub in d.block.iter().flatten() {
        no_block(sub)?;
        match sub.name.text.as_str() {
            "responses" => {
                args(sub, 1, "<datagrams>")?;
                if !udp {
                    return Err(ConfigError::at(
                        sub.name.pos,
                        "\"responses\" says how many datagrams of an upstream end a UDP session, and this site has no udp:// address",
                    ));
                }
                let a = &sub.args[0];
                let count = a.text.parse::<u32>().ok().filter(|n| *n > 0);
                let count = count.ok_or_else(|| {
                    ConfigError::at(
                        a.pos,
                        format!(
                            "invalid responses \"{}\" (expected a number above 0)",
                            a.text
                        ),
                    )
                })?;
                if responses.replace(count).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"responses\" is set twice"));
                }
            }
            "proxy_protocol" => {
                use crate::proxy_protocol::Version;
                let version = match sub.args.as_slice() {
                    [] => Version::V2,
                    [a] if a.text == "v2" => Version::V2,
                    // A line of version 1 names TCP and nothing else.
                    [a] if a.text == "v1" && udp => {
                        return Err(ConfigError::at(
                            a.pos,
                            "version 1 of the PROXY protocol cannot say that a datagram is one: a site with a udp:// address sends version 2",
                        ));
                    }
                    [a] if a.text == "v1" => Version::V1,
                    _ => {
                        return Err(ConfigError::at(
                            sub.name.pos,
                            "usage: proxy_protocol [v1 | v2]",
                        ));
                    }
                };
                if announce.replace(version).is_some() {
                    return Err(ConfigError::at(
                        sub.name.pos,
                        "\"proxy_protocol\" is set twice",
                    ));
                }
            }
            "timeout" => {
                args(sub, 1, "<seconds>")?;
                if wait.replace(timeout(&sub.args[0])?).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"timeout\" is set twice"));
                }
            }
            "balance" => {
                let method = balance_method(sub)?;
                // A port has no request: only its client to hash by.
                if let Balance::Hash { by, .. } = &method
                    && by.iter().any(|by| *by != HashBy::Ip)
                {
                    return Err(ConfigError::at(
                        sub.name.pos,
                        "a port has no request to hash by, only its client: \"balance hash ip\" or \"balance ip_hash\"",
                    ));
                }
                if balance.replace(method).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"balance\" is set twice"));
                }
            }
            other => {
                return Err(ConfigError::at(
                    sub.name.pos,
                    format!(
                        "\"{other}\" is not a reverse_proxy option of a port that passes on what connects to it (expected one of: timeout, balance, proxy_protocol, responses)"
                    ),
                ));
            }
        }
    }
    let route = ProxyRoute {
        weights: vec![1; upstreams.len()],
        resolvers: Vec::new(),
        upstreams,
        health_check: None,
        health_grpc: None,
        timeout: wait.unwrap_or(PORT_QUIET),
        max_body: g.max_body,
        balance: balance.unwrap_or_default(),
        strip_prefix: None,
        header_up: Vec::new(),
        header_down: Vec::new(),
        limit: None,
        proxy_protocol: announce,
        // Whether an upstream that takes datagrams also takes connections
        // nobody can know: where a site passes on connections too, its
        // upstreams are checked by one, and where it does not, not at all.
        unchecked: !tcp,
        http2: false,
        sticky: None,
        canary: None,
        mirrors: Vec::new(),
        tls: None,
    };
    let options = PortOptions {
        udp_quiet: wait.unwrap_or(UDP_QUIET),
        responses,
    };
    Ok((route, options))
}

/// The most upstreams that `balance random` draws.
pub const MOST_DRAWS: u8 = 5;

/// `balance round_robin`, `ip_hash`, `least_conn`, or `random [draws]`.
fn balance_method(d: &Directive) -> Result<Balance> {
    no_block(d)?;
    let usage = || {
        ConfigError::at(
            d.name.pos,
            "usage: balance <round_robin | ip_hash | least_conn | random [draws] | hash <uri | path | ip | header <name> | cookie <name> | query <name>>... [fallback <round_robin | least_conn | random>]>",
        )
    };
    if d.args.first().is_some_and(|a| a.text == "hash") {
        return hashed_by(d, &d.args[1..]).ok_or_else(usage)?;
    }
    let (a, draws) = match d.args.as_slice() {
        [a] => (a, None),
        [a, draws] if a.text == "random" => (a, Some(draws)),
        _ => return Err(usage()),
    };
    match a.text.as_str() {
        "round_robin" => Ok(Balance::RoundRobin),
        "ip_hash" => Ok(Balance::Hash {
            by: vec![HashBy::Ip],
            fallback: Fallback::RoundRobin,
        }),
        "least_conn" => Ok(Balance::LeastConn),
        "random" => match draws {
            None => Ok(Balance::Random(2)),
            Some(w) => match w.text.parse::<u8>() {
                Ok(n) if (1..=MOST_DRAWS).contains(&n) && w.text == n.to_string() => {
                    Ok(Balance::Random(n))
                }
                _ => Err(ConfigError::at(
                    w.pos,
                    format!(
                        "invalid number of upstreams to draw \"{}\" (expected 1 to {MOST_DRAWS})",
                        w.text
                    ),
                )),
            },
        },
        other => Err(ConfigError::at(
            a.pos,
            format!(
                "invalid balance method \"{other}\" (expected round_robin, ip_hash, least_conn, random or hash)"
            ),
        )),
    }
}

/// What `balance hash` is followed by: what to hash by, in order, and what
/// to fall back to. None where it is not that; an error where a word is
/// wrong in a way worth saying.
fn hashed_by(d: &Directive, words: &[Word]) -> Option<Result<Balance>> {
    let mut by = Vec::new();
    let mut fallback = None;
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let named = |words: &mut std::slice::Iter<'_, Word>| {
            words
                .next()
                .filter(|name| !name.text.is_empty())
                .map(|name| name.text.clone())
        };
        by.push(match word.text.as_str() {
            "uri" => HashBy::Uri,
            "path" => HashBy::Path,
            "ip" => HashBy::Ip,
            "header" => {
                let name = named(&mut words)?;
                if http::HeaderName::from_bytes(name.as_bytes()).is_err() {
                    return Some(Err(ConfigError::at(
                        word.pos,
                        format!("invalid header name \"{name}\""),
                    )));
                }
                HashBy::Header(name)
            }
            "cookie" => HashBy::Cookie(named(&mut words)?),
            "query" => HashBy::Query(named(&mut words)?),
            "fallback" if fallback.is_none() => {
                let method = words.next()?;
                fallback = Some(match method.text.as_str() {
                    "round_robin" => Fallback::RoundRobin,
                    "least_conn" => Fallback::LeastConn,
                    "random" => Fallback::Random,
                    other => {
                        return Some(Err(ConfigError::at(
                            method.pos,
                            format!(
                                "invalid fallback \"{other}\" (expected round_robin, least_conn or random)"
                            ),
                        )));
                    }
                });
                // It comes last.
                if words.len() > 0 {
                    return None;
                }
                continue;
            }
            other => {
                return Some(Err(ConfigError::at(
                    word.pos,
                    format!(
                        "invalid thing to hash by \"{other}\" (expected uri, path, ip, header, cookie or query)"
                    ),
                )));
            }
        });
    }
    if by.is_empty() {
        return None;
    }
    let _ = d;
    Some(Ok(Balance::Hash {
        by,
        fallback: fallback.unwrap_or_default(),
    }))
}

fn client_cert(d: &Directive, named: &Named) -> Result<ClientCert> {
    let usage = || {
        ConfigError::at(
            d.name.pos,
            "usage: client_cert [path matcher] signed by <authority file>..., and in a block: revoked <file>..., tell_upstream",
        )
    };
    let (matcher, when, rest) = matcher(&d.args, named)?;
    let authorities = match rest {
        [signed, by, files @ ..]
            if signed.text == "signed" && by.text == "by" && !files.is_empty() =>
        {
            files
        }
        _ => return Err(usage()),
    };
    let (mut revoked, mut tell) = (Vec::new(), false);
    for line in d.block.iter().flatten() {
        no_block(line)?;
        match line.name.text.as_str() {
            "revoked" if !line.args.is_empty() => {
                revoked.extend(line.args.iter().map(|file| PathBuf::from(&file.text)));
            }
            "tell_upstream" if line.args.is_empty() => tell = true,
            "tell_upstream" => {
                return Err(ConfigError::at(
                    line.args[0].pos,
                    "\"tell_upstream\" takes no arguments",
                ));
            }
            "revoked" => {
                return Err(ConfigError::at(
                    line.name.pos,
                    "usage: revoked <file>..., the lists of certificates that the authorities took back",
                ));
            }
            other => {
                return Err(ConfigError::at(
                    line.name.pos,
                    format!(
                        "unknown client_cert option \"{other}\" (expected one of: revoked, tell_upstream)"
                    ),
                ));
            }
        }
    }
    Ok(ClientCert {
        matcher,
        when,
        authorities: authorities
            .iter()
            .map(|file| PathBuf::from(&file.text))
            .collect(),
        revoked,
        tell,
    })
}

fn protect(d: &Directive, named: &Named) -> Result<Protect> {
    let usage = || {
        ConfigError::at(
            d.name.pos,
            "usage: protect [matcher] [on | strict | count | off], and in a block: <finding> <refuse | strike | log | off>, body <on | off>",
        )
    };
    let (matcher, when, rest) = matcher(&d.args, named)?;
    let mode = match rest {
        [] => None,
        [word] => Some(match word.text.as_str() {
            "on" => ProtectMode::On,
            "strict" => ProtectMode::Strict,
            "count" => ProtectMode::Count,
            "off" => ProtectMode::Off,
            _ => return Err(usage()),
        }),
        _ => return Err(usage()),
    };
    let mut findings: Vec<(Finding, Action)> = Vec::new();
    let mut body = None;
    let mut headers = None;
    for line in d.block.iter().flatten() {
        no_block(line)?;
        if mode == Some(ProtectMode::Off) {
            return Err(ConfigError::at(
                line.name.pos,
                "\"protect off\" looks for nothing, so there is nothing to set in a block",
            ));
        }
        if line.name.text == "body" {
            let read = match line.args.as_slice() {
                [word] if word.text == "on" => true,
                [word] if word.text == "off" => false,
                _ => {
                    return Err(ConfigError::at(
                        line.name.pos,
                        "usage: body <on | off>, whether forms and JSON in request bodies are read too",
                    ));
                }
            };
            if body.replace(read).is_some() {
                return Err(ConfigError::at(line.name.pos, "\"body\" is set twice"));
            }
            continue;
        }
        if line.name.text == "headers" {
            let read = match line.args.as_slice() {
                [word] if word.text == "on" => true,
                [word] if word.text == "off" => false,
                _ => {
                    return Err(ConfigError::at(
                        line.name.pos,
                        "usage: headers <on | off>, whether cookies, User-Agent and Referer are looked at",
                    ));
                }
            };
            if headers.replace(read).is_some() {
                return Err(ConfigError::at(line.name.pos, "\"headers\" is set twice"));
            }
            continue;
        }
        let Some(finding) = Finding::named(&line.name.text) else {
            let known: Vec<_> = Finding::ALL.into_iter().map(Finding::name).collect();
            return Err(ConfigError::at(
                line.name.pos,
                format!(
                    "unknown finding \"{}\" (known: {})",
                    line.name.text,
                    known.join(", ")
                ),
            ));
        };
        let [action] = line.args.as_slice() else {
            return Err(ConfigError::at(
                line.name.pos,
                format!("usage: {} <refuse | strike | log | off>", line.name.text),
            ));
        };
        let Some(does) = Action::named(&action.text) else {
            return Err(ConfigError::at(
                action.pos,
                format!(
                    "invalid action \"{}\" (expected refuse, strike, log or off)",
                    action.text
                ),
            ));
        };
        if does == Action::Refuse && finding.known_from_answer() {
            return Err(ConfigError::at(
                action.pos,
                format!(
                    "\"{}\" is known only once the request is answered, so it cannot refuse it: use strike, log or off",
                    line.name.text
                ),
            ));
        }
        if findings.iter().any(|(f, _)| *f == finding) {
            return Err(ConfigError::at(
                line.name.pos,
                format!("\"{}\" is set twice", line.name.text),
            ));
        }
        findings.push((finding, does));
    }
    Ok(Protect {
        matcher,
        when,
        mode,
        findings,
        body,
        headers,
    })
}

/// A directive as written, on one line, for the log.
fn as_written(d: &Directive) -> String {
    let mut text = d.name.text.clone();
    for arg in &d.args {
        text.push(' ');
        text.push_str(&arg.text);
    }
    text
}

/// A trailing `count`, which makes a rule note what it would do.
fn count_mode(args: &[Word]) -> (&[Word], bool) {
    match args.split_last() {
        Some((last, rest)) if last.text == "count" => (rest, true),
        _ => (args, false),
    }
}

/// The shortest and the longest that a request over its limit is held:
/// less is no delay to a program, and more is past the patience of many
/// clients, which would ask again and be held twice.
const SHORTEST_DELAY: Duration = Duration::from_millis(100);
const LONGEST_DELAY: Duration = Duration::from_secs(10);

fn rate_limit(d: &Directive, named: &Named) -> Result<RateLimit> {
    no_block(d)?;
    let (matcher, when, rest) = matcher(&d.args, named)?;
    let (rest, count) = count_mode(rest);
    // What is refused is held for a while first.
    let (rest, delay) = match rest {
        [rest @ .., word, time] if word.text == "delay" => {
            if count {
                return Err(ConfigError::at(
                    word.pos,
                    "a limit that only counts refuses nothing, and holds nothing: leave out \"delay\" or \"count\"",
                ));
            }
            let held = humantime::parse_duration(&time.text).ok();
            let held = held.filter(|held| (SHORTEST_DELAY..=LONGEST_DELAY).contains(held));
            let Some(held) = held else {
                return Err(ConfigError::at(
                    time.pos,
                    format!(
                        "\"{}\" is no time to hold a request for (expected 100ms to 10s, such as 2s)",
                        time.text
                    ),
                ));
            };
            (rest, Some(held))
        }
        _ => (rest, None),
    };
    // For the time of an attack alone.
    let (rest, attack) = match rest.split_last() {
        Some((last, rest)) if last.text == "under_attack" => (rest, true),
        _ => (rest, false),
    };
    let usage = || {
        ConfigError::at(
            d.name.pos,
            "usage: rate_limit [matcher] <number>/<s | min | h> [per <client | subnet | fingerprint | asn | country>...] [under_attack] [delay <time> | count], for example: rate_limit 100/min",
        )
    };
    let (rate, by) = match rest {
        [rate] => (rate, Vec::new()),
        [rate, per, by @ ..] if per.text == "per" && !by.is_empty() => {
            let mut parts = Vec::new();
            for word in by {
                let part = match word.text.as_str() {
                    "client" => Per::Client,
                    "subnet" => Per::Subnet,
                    "fingerprint" => Per::Fingerprint,
                    "asn" => Per::Asn,
                    "country" => Per::Country,
                    _ => {
                        return Err(ConfigError::at(
                            word.pos,
                            format!(
                                "\"{}\" is nothing a rate limit counts by (expected client, subnet, fingerprint, asn or country)",
                                word.text
                            ),
                        ));
                    }
                };
                if parts.contains(&part) {
                    return Err(ConfigError::at(
                        word.pos,
                        format!("\"{}\" is said twice", word.text),
                    ));
                }
                parts.push(part);
            }
            // A client is in one subnet: the two together are the client.
            if parts.contains(&Per::Client) && parts.contains(&Per::Subnet) {
                return Err(ConfigError::at(
                    per.pos,
                    "\"client\" tells requests apart further than \"subnet\" said with it: say one of them",
                ));
            }
            // And in one network and one country, a subnet as well.
            let narrow = [Per::Client, Per::Subnet];
            let wide = [Per::Asn, Per::Country];
            if narrow.iter().any(|part| parts.contains(part))
                && wide.iter().any(|part| parts.contains(part))
            {
                return Err(ConfigError::at(
                    per.pos,
                    "a client or a subnet is in one network and one country: \"asn\" and \"country\" tell nothing more apart, leave them out",
                ));
            }
            // In one order however they were said, and the client alone is
            // what a limit counts by anyway.
            parts.sort_unstable();
            if parts == [Per::Client] {
                parts.clear();
            }
            (rate, parts)
        }
        _ => return Err(usage()),
    };
    let invalid = || {
        ConfigError::at(
            rate.pos,
            format!(
                "invalid rate \"{}\" (expected a number of requests per s, min or h, such as 100/min)",
                rate.text
            ),
        )
    };
    let (limit, every) = rate.text.split_once('/').ok_or_else(invalid)?;
    let limit = match limit.parse::<u32>() {
        Ok(n) if n > 0 && limit.bytes().all(|b| b.is_ascii_digit()) => n,
        _ => return Err(invalid()),
    };
    let window = match every {
        "s" => 1,
        "min" | "m" => 60,
        "h" => 3600,
        _ => return Err(invalid()),
    };
    Ok(RateLimit {
        matcher,
        when,
        limit,
        window,
        per: by,
        count,
        attack,
        delay,
        text: as_written(d),
    })
}

/// The longest time that the config may give, in seconds: times are
/// counted in milliseconds, which have to fit, and none of them is meant
/// to be longer (a ban for good is `deny`).
const LONGEST_TIME: u64 = 365 * 24 * 3600;

/// A length of time such as `30s`, `15m` or `1h`, in whole seconds, and a
/// year at the most.
fn duration(w: &Word) -> Result<u64> {
    match humantime::parse_duration(&w.text) {
        Ok(d) if d.as_secs() > LONGEST_TIME && d.subsec_nanos() == 0 => Err(ConfigError::at(
            w.pos,
            format!("a time is a year at the most, not {}", w.text),
        )),
        Ok(d) if d.as_secs() > 0 && d.subsec_nanos() == 0 => Ok(d.as_secs()),
        _ => Err(ConfigError::at(
            w.pos,
            format!(
                "invalid time \"{}\" (expected a length such as 30s, 15m or 1h)",
                w.text
            ),
        )),
    }
}

fn ban_rule(d: &Directive) -> Result<Ban> {
    let usage = || {
        ConfigError::at(
            d.name.pos,
            "usage: ban for <time> [doubling up to <time>] after <number> failures [in <time>] [count], for example: ban for 15m after 10 failures",
        )
    };
    let (args, count) = count_mode(&d.args);
    let [for_, time, rest @ ..] = args else {
        return Err(usage());
    };
    if for_.text != "for" {
        return Err(usage());
    }
    let (longest, rest) = match rest {
        [doubling, up, to, longest, rest @ ..]
            if doubling.text == "doubling" && up.text == "up" && to.text == "to" =>
        {
            (Some(longest), rest)
        }
        _ => (None, rest),
    };
    let (number, window) = match rest {
        [after, number, failures] if after.text == "after" && failures.text == "failures" => {
            (number, None)
        }
        [after, number, failures, in_, window]
            if after.text == "after" && failures.text == "failures" && in_.text == "in" =>
        {
            (number, Some(window))
        }
        _ => return Err(usage()),
    };
    let failures = match number.text.parse::<u32>() {
        Ok(n) if n > 0 => n,
        _ => {
            return Err(ConfigError::at(
                number.pos,
                format!(
                    "invalid number of failures \"{}\" (expected 1 or more)",
                    number.text
                ),
            ));
        }
    };
    let mut statuses = vec![401, 403];
    let mut challenge = true;
    for line in d.block.iter().flatten() {
        no_block(line)?;
        match line.name.text.as_str() {
            "status" if !line.args.is_empty() => {
                statuses.clear();
                for code in &line.args {
                    match code.text.parse::<u16>() {
                        Ok(n) if (400..600).contains(&n) => statuses.push(n),
                        _ => {
                            return Err(ConfigError::at(
                                code.pos,
                                format!(
                                    "invalid status \"{}\" (expected one from 400 to 599)",
                                    code.text
                                ),
                            ));
                        }
                    }
                }
            }
            "status" => {
                return Err(ConfigError::at(
                    line.name.pos,
                    "usage: status <code>..., the responses that count as failures (401 and 403 unless set)",
                ));
            }
            "challenge" => match line.args.as_slice() {
                [word] if word.text == "on" || word.text == "off" => {
                    challenge = word.text == "on";
                }
                _ => {
                    return Err(ConfigError::at(
                        line.name.pos,
                        "usage: challenge on | off, whether a browser at a banned address may show it is not the one that was banned (on unless set)",
                    ));
                }
            },
            other => {
                return Err(ConfigError::at(
                    line.name.pos,
                    format!("unknown ban option \"{other}\" (expected: status, challenge)"),
                ));
            }
        }
    }
    let first = duration(time)?;
    let longest = match longest {
        Some(word) => match duration(word)? {
            longest if longest > first => longest,
            _ => {
                return Err(ConfigError::at(
                    word.pos,
                    format!(
                        "\"doubling up to {}\" has to name a longer time than the ban itself, {}",
                        word.text, time.text
                    ),
                ));
            }
        },
        None => first,
    };
    Ok(Ban {
        failures,
        // Long enough to see an attacker who paces himself: fail2ban looks
        // back ten minutes as well.
        window: window.map(duration).transpose()?.unwrap_or(BAN_WINDOW),
        duration: first,
        longest,
        statuses,
        count,
        challenge,
        text: as_written(d),
    })
}

/// A directive as a plugin sees it: plain words, and `args` in place of
/// the arguments, which leaves the matcher out.
fn plugin_directive(d: &Directive, args: &[Word]) -> crate::plugin::Directive {
    crate::plugin::Directive {
        name: d.name.text.clone(),
        args: args.iter().map(|w| w.text.clone()).collect(),
        block: d
            .block
            .iter()
            .flatten()
            .map(|line| plugin_directive(line, &line.args))
            .collect(),
    }
}

/// Names that a public certificate authority cannot issue for.
fn is_local(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
        || !host.contains('.')
        || [
            ".localhost",
            ".local",
            ".internal",
            ".home.arpa",
            ".test",
            ".example",
            ".invalid",
        ]
        .iter()
        .any(|s| host.ends_with(s))
}

pub fn valid_hostname(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
        || (!host.is_empty()
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            }))
}

/// Splits `host:port`, `[v6]:port`, `host`, or `:port`.
/// `replicas <[address:]port> <replica>... [{ cert, key, ca, name }]`.
/// A name Docker allows for a network.
pub(crate) fn network_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && (name.bytes()).all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        && !name.starts_with(['.', '-'])
}

/// Whether what the `ingress` option names for its sites are snippets,
/// each with the arguments it takes: one that is none would be a file, read
/// where the proxy runs, and one that is not well named or given would
/// leave out every site that imports it.
fn offered_are_snippets(global: &[Directive], defined: &HashMap<String, usize>) -> Result<()> {
    let ingress = global.iter().filter(|d| d.name.text == "ingress");
    for line in ingress.flat_map(|d| d.block.iter().flatten()) {
        // The name, and the arguments it is given.
        let named: Vec<(&Word, usize)> = match line.name.text.as_str() {
            "snippet" => line
                .args
                .first()
                .map(|name| (name, line.args.len() - 1))
                .into_iter()
                .collect(),
            "offer" => line.args.iter().map(|name| (name, 0)).collect(),
            _ => continue,
        };
        for (name, given) in named {
            // Said where the option is read.
            if !snippets::valid_name(&name.text) {
                continue;
            }
            let Some(&takes) = defined.get(&name.text) else {
                return Err(ConfigError::at(
                    name.pos,
                    format!(
                        "no snippet named \"{0}\" (define it as ({0}) {{ ... }} outside the sites)",
                        name.text
                    ),
                ));
            };
            if takes != given {
                return Err(ConfigError::at(
                    name.pos,
                    format!(
                        "snippet \"{}\" takes {takes} argument(s), but {} given{}",
                        name.text,
                        given,
                        if line.name.text == "offer" {
                            ": an offered one is given none"
                        } else {
                            ""
                        }
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// The `import` line that `snippet <name> [args]...` asks to write into
/// each of `sites`.
fn import_line(line: &Directive, sites: &str) -> Result<String> {
    if line.args.is_empty() {
        return Err(ConfigError::at(
            line.name.pos,
            "usage: snippet <name> [args]...",
        ));
    }
    // Written again into the sites' text, so only words that need no
    // quotes there.
    for a in &line.args {
        let plain = !a.text.is_empty()
            && (a.text.bytes()).all(|b| b.is_ascii_alphanumeric() || b"_.:/-".contains(&b));
        if !plain {
            return Err(ConfigError::at(
                a.pos,
                format!("\"{}\" cannot be written into the {sites}", a.text),
            ));
        }
    }
    if !snippets::valid_name(&line.args[0].text) {
        return Err(ConfigError::at(
            line.args[0].pos,
            format!("\"{}\" is not the name of a snippet", line.args[0].text),
        ));
    }
    let words: Vec<&str> = line.args.iter().map(|a| a.text.as_str()).collect();
    Ok(format!("import {}", words.join(" ")))
}

fn docker(d: &Directive) -> Result<Docker> {
    let usage =
        "usage: docker [unix:///var/run/docker.sock | tcp://<host>:<port>] { hosts <name>... }";
    let endpoint = match &d.args[..] {
        [] => DockerEndpoint::Unix(PathBuf::from("/var/run/docker.sock")),
        [a] => match (
            a.text.strip_prefix("unix://"),
            a.text.strip_prefix("tcp://"),
        ) {
            (Some(path), _) if path.starts_with('/') => DockerEndpoint::Unix(PathBuf::from(path)),
            (_, Some(address)) => {
                let (host, port) = split_host_port(a, address)?;
                if host.is_empty() || port.is_none() {
                    return Err(ConfigError::at(a.pos, usage));
                }
                DockerEndpoint::Tcp(address.to_string())
            }
            _ if a.text.starts_with('/') => DockerEndpoint::Unix(PathBuf::from(&a.text)),
            _ => return Err(ConfigError::at(a.pos, usage)),
        },
        _ => return Err(ConfigError::at(d.name.pos, usage)),
    };
    let mut hosts = Vec::new();
    let mut network = None;
    let mut import = None;
    for line in d.block.iter().flatten() {
        no_block(line)?;
        match line.name.text.as_str() {
            "hosts" => {
                if line.args.is_empty() {
                    return Err(ConfigError::at(
                        line.name.pos,
                        "usage: hosts <name | *.name>...",
                    ));
                }
                for a in &line.args {
                    let host = a.text.to_ascii_lowercase();
                    let pattern = match host.strip_prefix("*.") {
                        Some(base) if valid_hostname(base) => {
                            HostPattern::Wildcard(format!(".{base}"))
                        }
                        None if valid_hostname(&host) => HostPattern::Exact(host),
                        _ => {
                            return Err(ConfigError::at(
                                a.pos,
                                format!("invalid hostname \"{}\"", a.text),
                            ));
                        }
                    };
                    hosts.push(pattern);
                }
            }
            "network" => {
                let [name] = &line.args[..] else {
                    return Err(ConfigError::at(line.name.pos, "usage: network <name>"));
                };
                if !network_name(&name.text) {
                    return Err(ConfigError::at(
                        name.pos,
                        format!("\"{}\" is not the name of a Docker network", name.text),
                    ));
                }
                if network.replace(name.text.clone()).is_some() {
                    return Err(ConfigError::at(line.name.pos, "\"network\" is set twice"));
                }
            }
            "snippet" => {
                if import
                    .replace(import_line(line, "sites from labels")?)
                    .is_some()
                {
                    return Err(ConfigError::at(line.name.pos, "\"snippet\" is set twice"));
                }
            }
            other => {
                return Err(ConfigError::at(
                    line.name.pos,
                    format!(
                        "unknown docker option \"{other}\" (expected: hosts, network, snippet)"
                    ),
                ));
            }
        }
    }
    if hosts.is_empty() {
        return Err(ConfigError::at(
            d.name.pos,
            "docker needs the names that containers may claim: docker { hosts *.home.example.com }",
        ));
    }
    Ok(Docker {
        endpoint,
        hosts,
        network,
        import,
    })
}

fn replicas(d: &Directive) -> Result<Replicas> {
    let usage = "usage: replicas <[address:]port> <name or address of the replicas>..., for example: replicas 9181 porten-replicas";
    let (listen, peers) = match d.args.split_first() {
        Some((listen, peers)) if !peers.is_empty() => (listen, peers),
        _ => return Err(ConfigError::at(d.name.pos, usage)),
    };
    // A port, or an address of this machine with one.
    let (address, own) = match listen.text.parse::<SocketAddr>() {
        Ok(addr) if addr.port() > 0 => (Some(addr.ip()), addr.port()),
        _ => (None, port(listen, &listen.text)?),
    };
    let mut found = Replicas {
        listen: address,
        port: own,
        peers: Vec::new(),
        given: None,
    };
    for peer in peers {
        let (host, peer_port) = split_host_port(peer, &peer.text)?;
        if host.is_empty() {
            return Err(ConfigError::at(
                peer.pos,
                format!(
                    "invalid replica \"{}\" (expected a name or an address, with :port if it is not {own})",
                    peer.text
                ),
            ));
        }
        found
            .peers
            .push((host.to_string(), peer_port.unwrap_or(own)));
    }

    let Some(block) = &d.block else {
        return Ok(found);
    };
    let (mut cert, mut key, mut ca, mut name) = (None, None, None, None);
    for line in block {
        no_block(line)?;
        let slot = match line.name.text.as_str() {
            "cert" => &mut cert,
            "key" => &mut key,
            "ca" => &mut ca,
            "name" => &mut name,
            other => {
                return Err(ConfigError::at(
                    line.name.pos,
                    format!("unknown replicas option \"{other}\" (expected: cert, key, ca, name)"),
                ));
            }
        };
        let [value] = line.args.as_slice() else {
            let what = match line.name.text.as_str() {
                "name" => "<the name the replicas' certificates are for>",
                _ => "<file>",
            };
            return Err(ConfigError::at(
                line.name.pos,
                format!("usage: {} {what}", line.name.text),
            ));
        };
        if slot.replace(value).is_some() {
            return Err(ConfigError::at(
                line.name.pos,
                format!("\"{}\" is set twice", line.name.text),
            ));
        }
    }
    // All three files or none: a replica that could not prove itself, or
    // that believed anyone, would be worse than no sharing at all.
    let (Some(cert), Some(key), Some(ca)) = (cert, key, ca) else {
        return Err(ConfigError::at(
            d.name.pos,
            "replicas that are given certificates need all of: cert <file>, key <file> and ca <file>. Without the block each replica makes its own and publishes it in the storage",
        ));
    };
    let name = match name {
        None => REPLICA_NAME.to_string(),
        Some(name) => {
            let plain = !name.text.is_empty()
                && name.text.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                });
            if !plain || name.text.len() > 253 {
                return Err(ConfigError::at(
                    name.pos,
                    format!(
                        "invalid name \"{}\" (expected a host name, as in the certificates)",
                        name.text
                    ),
                ));
            }
            name.text.to_ascii_lowercase()
        }
    };
    found.given = Some(GivenCertificates {
        cert: PathBuf::from(&cert.text),
        key: PathBuf::from(&key.text),
        ca: PathBuf::from(&ca.text),
        name,
    });
    Ok(found)
}

fn split_host_port<'a>(w: &Word, s: &'a str) -> Result<(&'a str, Option<u16>)> {
    if let Some(rest) = s.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(ConfigError::at(w.pos, format!("missing ']' in \"{s}\"")));
        };
        return match after.strip_prefix(':') {
            Some(p) => Ok((host, Some(port(w, p)?))),
            None if after.is_empty() => Ok((host, None)),
            None => Err(ConfigError::at(w.pos, format!("invalid address \"{s}\""))),
        };
    }
    match s.rsplit_once(':') {
        Some((host, p)) => Ok((host, Some(port(w, p)?))),
        None => Ok((s, None)),
    }
}

fn address(w: &Word, text: &str, tls: Option<&TlsDirective>, g: &Global) -> Result<Address> {
    let (scheme, rest) = match text.split_once("://") {
        Some(("http", rest)) => (Some(false), rest),
        Some(("https", rest)) => (Some(true), rest),
        Some((other, _)) => {
            return Err(ConfigError::at(
                w.pos,
                format!(
                    "unsupported scheme \"{other}://\" in site address (use http://, https://, or tcp:// and udp:// for a port that is passed on)"
                ),
            ));
        }
        None => (None, text),
    };
    if rest.contains('/') {
        return Err(ConfigError::at(
            w.pos,
            format!(
                "site address \"{text}\" must not contain a path (use a path matcher on the directive instead)"
            ),
        ));
    }
    let (host, explicit_port) = split_host_port(w, rest)?;
    let host = host.to_ascii_lowercase();

    let pattern = if host.is_empty() || host == "*" {
        if explicit_port.is_none() {
            return Err(ConfigError::at(
                w.pos,
                format!("site address \"{text}\" needs a host or a port"),
            ));
        }
        HostPattern::Any
    } else if let Some(base) = host.strip_prefix("*.") {
        if !valid_hostname(base) {
            return Err(ConfigError::at(
                w.pos,
                format!("invalid hostname \"{host}\""),
            ));
        }
        HostPattern::Wildcard(format!(".{base}"))
    } else if valid_hostname(&host) {
        HostPattern::Exact(host.clone())
    } else {
        return Err(ConfigError::at(
            w.pos,
            format!("invalid hostname \"{host}\""),
        ));
    };

    // A public hostname can get a certificate from an ACME authority.
    // A wildcard only can when control is proven through DNS.
    let public = match &pattern {
        HostPattern::Exact(h) => !is_local(h),
        HostPattern::Wildcard(suffix) => g.acme_dns.is_some() && !is_local(&suffix[1..]),
        HostPattern::Any => false,
    };

    let mode = match (scheme, tls) {
        (Some(false), _) => None,
        (Some(true), Some(TlsDirective::Off)) => {
            return Err(ConfigError::at(
                w.pos,
                format!("\"{text}\" is https:// but the site says \"tls off\""),
            ));
        }
        (None, Some(TlsDirective::Off)) => None,
        (_, Some(TlsDirective::Mode(m @ TlsMode::OnDemand { .. }))) => {
            let unknown_names = match &pattern {
                HostPattern::Any => true,
                HostPattern::Wildcard(suffix) => !is_local(&suffix[1..]),
                HostPattern::Exact(_) => false,
            };
            if !unknown_names {
                return Err(ConfigError::at(
                    w.pos,
                    format!(
                        "\"tls on_demand\" is for sites that answer for names not known in advance, such as :443 or *.example.com; \"{text}\" is not one"
                    ),
                ));
            }
            Some(m.clone())
        }
        (_, Some(TlsDirective::Mode(m))) => Some(m.clone()),
        (None, None) if public => Some(TlsMode::Auto),
        (None, None) => None,
        (Some(true), None) if public => Some(TlsMode::Auto),
        (Some(true), None) => match &pattern {
            HostPattern::Exact(_) => Some(TlsMode::Internal),
            _ => {
                return Err(ConfigError::at(
                    w.pos,
                    format!(
                        "\"{text}\" needs a certificate: add \"tls <cert file> <key file>\" or \"tls internal\""
                    ),
                ));
            }
        },
    };
    // A local wildcard defaults to plain HTTP like any local name, but a
    // public one would silently lose HTTPS, so it must say what it wants.
    if scheme.is_none()
        && tls.is_none()
        && g.acme_dns.is_none()
        && let HostPattern::Wildcard(suffix) = &pattern
        && !is_local(&suffix[1..])
    {
        return Err(ConfigError::at(
            w.pos,
            format!(
                "wildcard \"{text}\" cannot get an automatic certificate without \"acme_dns\" in the global options: set it, or add \"tls <cert file> <key file>\", \"tls internal\" or \"tls off\""
            ),
        ));
    }

    let port = explicit_port.unwrap_or(if mode.is_some() {
        g.https_port
    } else {
        g.http_port
    });
    Ok(Address {
        host: pattern,
        port,
        tls: mode,
    })
}

/// Splits off a leading matcher from the arguments: a path (`/x`, `/x/*`
/// or `*`) or the name of one defined in the site (`@name`).
fn matcher<'a>(args: &'a [Word], named: &Named) -> Result<(Matcher, When, &'a [Word])> {
    let Some(first) = args.first() else {
        return Ok((Matcher::Any, When::default(), args));
    };
    if first.text.starts_with('@') {
        let Some((path, when, _)) = named.defs.get(&first.text) else {
            return Err(ConfigError::at(
                first.pos,
                format!("matcher \"{}\" is not defined in this site", first.text),
            ));
        };
        named.used.borrow_mut().insert(first.text.clone());
        return Ok((path.clone(), when.clone(), &args[1..]));
    }
    let m = if first.text == "*" {
        Matcher::Any
    } else if first.text.starts_with('/') {
        match first.text.strip_suffix('*') {
            Some(prefix) if prefix.contains('*') => {
                return Err(ConfigError::at(
                    first.pos,
                    "a path matcher may only use '*' at the end",
                ));
            }
            Some("/") => Matcher::Any,
            Some(prefix) => Matcher::Prefix(prefix.to_string()),
            None if first.text.contains('*') => {
                return Err(ConfigError::at(
                    first.pos,
                    "a path matcher may only use '*' at the end",
                ));
            }
            None => Matcher::Exact(first.text.clone()),
        }
    } else {
        return Ok((Matcher::Any, When::default(), args));
    };
    Ok((m, When::default(), &args[1..]))
}

/// `<ip address[:port]>...`: DNS resolvers, on port 53 unless said.
fn resolver_addresses(addresses: &[Word]) -> Result<Vec<std::net::SocketAddr>> {
    (addresses.iter())
        .map(|address| {
            let parsed = (address.text.parse::<std::net::SocketAddr>().ok()).or_else(|| {
                let ip = address.text.parse::<std::net::IpAddr>().ok()?;
                Some(std::net::SocketAddr::new(ip, 53))
            });
            parsed.ok_or_else(|| {
                ConfigError::at(
                    address.pos,
                    format!("\"{}\" is not an IP address", address.text),
                )
            })
        })
        .collect()
}

/// An upstream that is not named by SRV records: for what sends to one
/// address it looks up as a name.
fn plain_upstream(w: &Word, of: &str) -> Result<Upstream> {
    let u = upstream(w)?;
    if u.srv.is_some() {
        return Err(ConfigError::at(
            w.pos,
            format!(
                "\"{}\" is a name of SRV records, which {of} does not look up: write host:port",
                w.text
            ),
        ));
    }
    Ok(u)
}

fn upstream(w: &Word) -> Result<Upstream> {
    // `unix//path`, as Caddy writes it: the path whole after the scheme.
    let socket = (w.text.strip_prefix("unix/").map(|path| (false, path)))
        .or_else(|| w.text.strip_prefix("unix+h2c/").map(|path| (true, path)));
    if let Some((h2c, path)) = socket {
        return unix_upstream(w, path, h2c);
    }
    if w.text.starts_with("unix+") {
        return Err(ConfigError::at(
            w.pos,
            format!(
                "invalid upstream \"{}\": a Unix socket is spoken to without TLS (expected unix//path, or unix+h2c//path for HTTP/2)",
                w.text
            ),
        ));
    }
    let (tls, h2c, rest) = match w.text.split_once("://") {
        Some(("http", rest)) => (false, false, rest),
        Some(("https", rest)) => (true, false, rest),
        Some(("h2c", rest)) => (false, true, rest),
        Some((other, _)) => {
            return Err(ConfigError::at(
                w.pos,
                format!(
                    "unsupported scheme \"{other}://\" in upstream (use http://, https://, or h2c:// for HTTP/2 without TLS)"
                ),
            ));
        }
        None => (false, false, w.text.as_str()),
    };
    if rest.contains('/') {
        return Err(ConfigError::at(
            w.pos,
            format!("upstream \"{}\" must not contain a path", w.text),
        ));
    }
    let (host, p) = split_host_port(w, rest)?;
    // ":3000" is shorthand for this machine.
    let host = if host.is_empty() { "127.0.0.1" } else { host };
    if !valid_hostname(host) {
        return Err(ConfigError::at(
            w.pos,
            format!("invalid upstream \"{}\" (expected host:port)", w.text),
        ));
    }
    // A name of SRV records, `_service._proto.name`, whose records say
    // where the upstreams are, ports and all.
    if host.starts_with('_') {
        let mut labels = host.splitn(3, '.');
        let (service, proto, of) = (labels.next(), labels.next(), labels.next());
        let Some(of) = of.filter(|of| {
            service.is_some_and(|s| s.len() > 1)
                && proto.is_some_and(|p| p.len() > 1 && p.starts_with('_'))
                && !of.starts_with('_')
        }) else {
            return Err(ConfigError::at(
                w.pos,
                format!(
                    "invalid upstream \"{}\": a name of SRV records is _service._proto.name, as _http._tcp.app.example.com",
                    w.text
                ),
            ));
        };
        if p.is_some() {
            return Err(ConfigError::at(
                w.pos,
                format!(
                    "upstream \"{}\" is a name of SRV records, whose records say the ports: write it without one",
                    w.text
                ),
            ));
        }
        return Ok(Upstream {
            host: of.to_ascii_lowercase(),
            port: 0,
            tls,
            h2c,
            unix: None,
            srv: Some(host.to_ascii_lowercase()),
        });
    }
    Ok(Upstream {
        host: host.to_ascii_lowercase(),
        port: p.unwrap_or(if tls { 443 } else { 80 }),
        tls,
        h2c,
        unix: None,
        srv: None,
    })
}

/// An upstream on a Unix socket: a path from the root, as it is written,
/// that fits where the kernel keeps one. No socket in Linux's abstract
/// names (`@name`), which anyone on the machine may take first, and no
/// TLS, which a socket on the same machine has no use for.
fn unix_upstream(w: &Word, path: &str, h2c: bool) -> Result<Upstream> {
    let usage = |why: &str| {
        ConfigError::at(
            w.pos,
            format!(
                "invalid upstream \"{}\": {why} (expected unix//path/to/socket)",
                w.text
            ),
        )
    };
    if path.starts_with('@') {
        return Err(usage("a socket of an abstract name is not taken"));
    }
    if !path.starts_with('/') || path.starts_with("//") {
        return Err(usage("the path of a socket is written from the root"));
    }
    if path.len() > UNIX_PATH_MOST {
        return Err(usage(&format!(
            "the path is {} bytes, and a socket's has room for {UNIX_PATH_MOST}",
            path.len()
        )));
    }
    if path.ends_with('/')
        || path.chars().any(|c| c.is_control())
        || std::os::unix::net::SocketAddr::from_pathname(path).is_err()
    {
        return Err(usage("that is no path of a socket"));
    }
    Ok(Upstream {
        host: "localhost".to_string(),
        port: 0,
        tls: false,
        h2c,
        unix: Some(path.to_string()),
        srv: None,
    })
}

/// `canary <upstream>... <percent>% [header <name> <value>]`.
fn canary_of(d: &Directive, stable: &[Upstream]) -> Result<Canary> {
    let usage = || {
        ConfigError::at(
            d.name.pos,
            "usage: canary <upstream>... <percent>% [header <name> <value>], for example: canary app-v2:8080 10%",
        )
    };
    let share = d.args.iter().position(|w| w.text.ends_with('%'));
    let share = share.filter(|at| *at > 0).ok_or_else(usage)?;
    let mut upstreams = Vec::new();
    for w in &d.args[..share] {
        let u = upstream(w)?;
        if upstreams.contains(&u) || stable.contains(&u) {
            return Err(ConfigError::at(
                w.pos,
                format!("upstream \"{}\" is listed twice", w.text),
            ));
        }
        upstreams.push(u);
    }
    let said = &d.args[share];
    let digits = said.text.trim_end_matches('%');
    let written = said.text.len() == digits.len() + 1 && digits.bytes().all(|b| b.is_ascii_digit());
    let percent = match digits.parse::<u32>() {
        Ok(percent) if percent <= 100 && written => percent,
        _ => {
            return Err(ConfigError::at(
                said.pos,
                format!("invalid share \"{}\" (expected 0% to 100%)", said.text),
            ));
        }
    };
    let header = match &d.args[share + 1..] {
        [] => None,
        [word, name, value] if word.text == "header" => {
            let parsed = http::HeaderName::from_bytes(name.text.as_bytes());
            let name = parsed.map_err(|_| {
                ConfigError::at(name.pos, format!("invalid header name \"{}\"", name.text))
            })?;
            Some((name, value.text.clone()))
        }
        _ => return Err(usage()),
    };
    if percent == 0 && header.is_none() {
        return Err(ConfigError::at(
            said.pos,
            "a canary of 0% that no header asks for is given nobody",
        ));
    }
    Ok(Canary {
        upstreams,
        percent,
        header,
    })
}

fn reverse_proxy(d: &Directive, g: &Global, named: &Named) -> Result<Route> {
    let (matcher, when, rest) = matcher(&d.args, named)?;
    if rest.is_empty() {
        return Err(ConfigError::at(
            d.name.pos,
            "usage: reverse_proxy [path matcher] <upstream>...",
        ));
    }
    let mut upstreams = Vec::new();
    for w in rest {
        let u = upstream(w)?;
        if upstreams.contains(&u) {
            return Err(ConfigError::at(
                w.pos,
                format!("upstream \"{}\" is listed twice", w.text),
            ));
        }
        upstreams.push(u);
    }

    let mut health_check = None;
    let mut health_grpc: Option<String> = None;
    let mut wait = None;
    let mut max_body = None;
    let mut balance = None;
    let mut sticky = None;
    let mut weights: Vec<Option<u32>> = vec![None; upstreams.len()];
    let mut canary = None;
    let (mut header_up, mut header_down) = (Vec::new(), Vec::new());
    let mut strip_prefix = None;
    let (mut max_requests, mut queue, mut slow_start) = (None, None, None);
    let mut resolvers: Option<Vec<std::net::SocketAddr>> = None;
    let mut http2 = None;
    let mut mirrors = Vec::new();
    let mut tls: Option<(UpstreamTls, Pos)> = None;
    for sub in d.block.iter().flatten() {
        if sub.name.text != "mirror" && sub.name.text != "tls" {
            no_block(sub)?;
        }
        match sub.name.text.as_str() {
            "tls" => {
                if tls.replace((upstream_tls(sub)?, sub.name.pos)).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"tls\" is set twice"));
                }
            }
            "mirror" => {
                let usage = "usage: mirror <upstream>...";
                mirrors.push(mirror_to(
                    sub,
                    Matcher::Any,
                    When::default(),
                    &sub.args,
                    usage,
                    named,
                )?);
            }
            "http2" => {
                args(sub, 1, "<on | off>")?;
                let a = &sub.args[0];
                let on = match a.text.as_str() {
                    "on" => true,
                    "off" => false,
                    other => {
                        return Err(ConfigError::at(
                            a.pos,
                            format!("invalid http2 \"{other}\" (expected on or off)"),
                        ));
                    }
                };
                if let Some(u) = upstreams.iter().find(|u| u.h2c && !on) {
                    return Err(ConfigError::at(
                        a.pos,
                        format!(
                            "\"{u}\" speaks HTTP/2 and nothing else, which \"http2 off\" leaves it nothing to be reached by: write it without h2c:// (or unix// for unix+h2c//)"
                        ),
                    ));
                }
                if http2.replace(on).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"http2\" is set twice"));
                }
            }
            "max_requests" => {
                args(sub, 1, "<requests in progress per upstream>")?;
                let a = &sub.args[0];
                let each = a.text.parse::<usize>().ok().filter(|n| *n > 0);
                let each = each.ok_or_else(|| {
                    ConfigError::at(
                        a.pos,
                        format!(
                            "invalid max_requests \"{}\" (expected a number above 0)",
                            a.text
                        ),
                    )
                })?;
                if max_requests.replace(each).is_some() {
                    return Err(ConfigError::at(
                        sub.name.pos,
                        "\"max_requests\" is set twice",
                    ));
                }
            }
            "queue" => {
                if sub.args.is_empty() || sub.args.len() > 2 {
                    return Err(ConfigError::at(
                        sub.name.pos,
                        "usage: queue <time> [<most waiting>], or queue off",
                    ));
                }
                let set = if sub.args[0].text == "off" && sub.args.len() == 1 {
                    (0, Some(0))
                } else {
                    let most = match sub.args.get(1) {
                        Some(a) => Some(a.text.parse::<usize>().map_err(|_| {
                            ConfigError::at(
                                a.pos,
                                format!("invalid number of waiting requests \"{}\"", a.text),
                            )
                        })?),
                        None => None,
                    };
                    (duration(&sub.args[0])?, most)
                };
                if queue.replace(set).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"queue\" is set twice"));
                }
            }
            "resolvers" => {
                no_block(sub)?;
                if sub.args.is_empty() {
                    return Err(ConfigError::at(
                        sub.name.pos,
                        "usage: resolvers <ip address[:port]>...",
                    ));
                }
                if resolvers.replace(resolver_addresses(&sub.args)?).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"resolvers\" is set twice"));
                }
            }
            "slow_start" => {
                args(sub, 1, "<time | off>")?;
                let a = &sub.args[0];
                let seconds = if a.text == "off" { 0 } else { duration(a)? };
                if slow_start.replace(seconds).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"slow_start\" is set twice"));
                }
            }
            "health_check" if sub.args.first().is_some_and(|a| a.text == "grpc") => {
                if sub.args.len() > 2 {
                    return Err(ConfigError::at(
                        sub.name.pos,
                        "usage: health_check grpc [<service>]",
                    ));
                }
                // The name of a service as gRPC has them, `package.Service`,
                // or none for the server as a whole.
                let service = sub.args.get(1).map_or("", |a| a.text.as_str());
                let named = service.len() <= 100
                    && (service.bytes()).all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
                if !named {
                    return Err(ConfigError::at(
                        sub.args[1].pos,
                        format!(
                            "invalid service \"{service}\" (expected the name of a gRPC service, such as my.package.Service)"
                        ),
                    ));
                }
                if health_grpc.replace(service.to_string()).is_some() || health_check.is_some() {
                    return Err(ConfigError::at(
                        sub.name.pos,
                        "\"health_check\" is set twice",
                    ));
                }
            }
            "health_check" => {
                args(sub, 1, "<path>, or grpc [<service>]")?;
                let a = &sub.args[0];
                if !a.text.starts_with('/') {
                    return Err(ConfigError::at(
                        a.pos,
                        "health_check path must start with '/'",
                    ));
                }
                if health_grpc.is_some() {
                    return Err(ConfigError::at(
                        sub.name.pos,
                        "\"health_check\" is set twice",
                    ));
                }
                if health_check.replace(a.text.clone()).is_some() {
                    return Err(ConfigError::at(
                        sub.name.pos,
                        "\"health_check\" is set twice",
                    ));
                }
            }
            "timeout" => {
                args(sub, 1, "<seconds>")?;
                if wait.replace(timeout(&sub.args[0])?).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"timeout\" is set twice"));
                }
            }
            "max_body" => {
                args(sub, 1, "<size>")?;
                if max_body.replace(size(&sub.args[0])?).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"max_body\" is set twice"));
                }
            }
            "strip_prefix" => {
                if let Some(extra) = sub.args.first() {
                    return Err(ConfigError::at(
                        extra.pos,
                        "\"strip_prefix\" takes no arguments: it removes the path the directive matches",
                    ));
                }
                // "/api/*" is stored as "/api/"; what is removed is "/api".
                let prefix = match &matcher {
                    Matcher::Prefix(p) if p.ends_with('/') => p.trim_end_matches('/'),
                    _ => {
                        return Err(ConfigError::at(
                            sub.name.pos,
                            "\"strip_prefix\" needs a reverse_proxy with a path such as /api/*",
                        ));
                    }
                };
                if strip_prefix.replace(prefix.to_string()).is_some() {
                    return Err(ConfigError::at(
                        sub.name.pos,
                        "\"strip_prefix\" is set twice",
                    ));
                }
            }
            "header_up" => header_up.push(header_op(sub, false, named)?),
            "header_down" => header_down.push(header_op(sub, true, named)?),
            "balance" => {
                if balance.replace(balance_method(sub)?).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"balance\" is set twice"));
                }
            }
            "weight" => {
                no_block(sub)?;
                let [of, weight] = &sub.args[..] else {
                    return Err(ConfigError::at(
                        sub.name.pos,
                        "usage: weight <upstream> <0 to 100>",
                    ));
                };
                let named = upstream(of)?;
                if named.srv.is_some() {
                    return Err(ConfigError::at(
                        of.pos,
                        format!(
                            "\"{}\" is a name of SRV records, whose records say the weights",
                            of.text
                        ),
                    ));
                }
                let Some(at) = upstreams.iter().position(|u| *u == named) else {
                    return Err(ConfigError::at(
                        of.pos,
                        format!("\"{}\" is not an upstream of this reverse_proxy", of.text),
                    ));
                };
                let digits = weight.text.bytes().all(|b| b.is_ascii_digit());
                let weight = match weight.text.parse::<u32>() {
                    Ok(weight) if weight <= 100 && digits => weight,
                    _ => {
                        return Err(ConfigError::at(
                            weight.pos,
                            format!(
                                "invalid weight \"{}\" (expected a number from 0 to 100)",
                                weight.text
                            ),
                        ));
                    }
                };
                if weights[at].replace(weight).is_some() {
                    return Err(ConfigError::at(
                        of.pos,
                        format!("the weight of \"{}\" is set twice", of.text),
                    ));
                }
            }
            "canary" => {
                no_block(sub)?;
                if canary
                    .replace(Box::new(canary_of(sub, &upstreams)?))
                    .is_some()
                {
                    return Err(ConfigError::at(sub.name.pos, "\"canary\" is set twice"));
                }
            }
            "sticky" => {
                no_block(sub)?;
                let name = match &sub.args[..] {
                    [] => crate::sticky::NAME,
                    [name] if crate::sticky::valid_name(&name.text) => name.text.as_str(),
                    [name] => {
                        return Err(ConfigError::at(
                            name.pos,
                            format!("\"{}\" cannot be the name of a cookie", name.text),
                        ));
                    }
                    _ => return Err(ConfigError::at(sub.name.pos, "usage: sticky [cookie name]")),
                };
                if sticky.replace(name.to_string()).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"sticky\" is set twice"));
                }
            }
            other => {
                return Err(ConfigError::at(
                    sub.name.pos,
                    format!(
                        "unknown reverse_proxy option \"{other}\" (expected one of: health_check, timeout, max_body, balance, weight, canary, sticky, max_requests, queue, slow_start, strip_prefix, header_up, header_down, http2, mirror, tls, resolvers)"
                    ),
                ));
            }
        }
    }
    // Somebody has to be given the requests of clients that are new.
    let weights: Vec<u32> = weights.into_iter().map(|w| w.unwrap_or(1)).collect();
    let srv = |u: &Upstream| u.srv.is_some();
    if resolvers.is_some()
        && !upstreams.iter().any(srv)
        && !canary.as_ref().is_some_and(|c| c.upstreams.iter().any(srv))
    {
        return Err(ConfigError::at(
            d.name.pos,
            "\"resolvers\" are asked for SRV records, and no upstream of this reverse_proxy is named by them (_service._proto.name)",
        ));
    }
    if weights.iter().all(|weight| *weight == 0) {
        return Err(ConfigError::at(
            d.name.pos,
            "every upstream of this reverse_proxy has a weight of 0, which leaves nobody to give requests to",
        ));
    }
    // gRPC is spoken over HTTP/2, and an upstream is asked how it is the
    // way it is spoken to.
    // What holds for the upstreams of the route holds for its canary's.
    let of_canary = || canary.iter().flat_map(|canary| canary.upstreams.iter());
    if http2 == Some(false)
        && let Some(u) = of_canary().find(|u| u.h2c)
    {
        return Err(ConfigError::at(
            d.name.pos,
            format!(
                "\"{u}\" speaks HTTP/2 and nothing else, which \"http2 off\" leaves it nothing to be reached by: write it without h2c:// (or unix// for unix+h2c//)"
            ),
        ));
    }
    let http2 = http2.unwrap_or(false);
    // Settings that nothing would be spoken to with are a mistake, such as
    // an upstream written without https://.
    if let Some((_, at)) = &tls
        && !upstreams.iter().chain(of_canary()).any(|u| u.tls)
    {
        return Err(ConfigError::at(
            *at,
            "\"tls\" is for upstreams reached over TLS, and this reverse_proxy has none: write them https://",
        ));
    }
    let tls = tls.map(|(tls, _)| Box::new(tls));
    if health_grpc.is_some()
        && let Some(u) = upstreams
            .iter()
            .chain(of_canary())
            .find(|u| !(u.h2c || u.tls))
    {
        return Err(ConfigError::at(
            d.name.pos,
            format!(
                "\"health_check grpc\" asks over HTTP/2, which \"{u}\" is not spoken to over: write it h2c://{u} (unix+h2c//path for a socket), or https:// where it has TLS"
            ),
        ));
    }
    if max_requests.is_none() && slow_start.is_some() {
        return Err(ConfigError::at(
            d.name.pos,
            "\"slow_start\" needs \"max_requests\": it is that limit an upstream grows into",
        ));
    }
    let limit = match (max_requests, queue) {
        (None, None) => None,
        (None, Some(_)) => {
            return Err(ConfigError::at(
                d.name.pos,
                "\"queue\" needs \"max_requests\": without a limit nothing ever waits",
            ));
        }
        (Some(each), queue) => {
            let (wait, most) = queue.unwrap_or((QUEUE_WAIT, None));
            let waiting = most.unwrap_or(each * upstreams.len() * QUEUE_FOR_EACH);
            Some(Limit {
                each,
                wait,
                waiting,
                slow_start: slow_start.unwrap_or(SLOW_START),
            })
        }
    };
    Ok(Route {
        matcher,
        when,
        handler: Handler::Proxy(Box::new(ProxyRoute {
            upstreams,
            resolvers: resolvers.unwrap_or_default(),
            weights,
            health_check,
            health_grpc,
            timeout: wait.unwrap_or(60),
            max_body: max_body.unwrap_or(g.max_body),
            balance: balance.unwrap_or_default(),
            strip_prefix,
            header_up,
            header_down,
            limit,
            proxy_protocol: None,
            unchecked: false,
            http2,
            sticky,
            canary,
            mirrors,
            tls,
        })),
    })
}

/// The `tls` block of a `reverse_proxy`.
fn upstream_tls(d: &Directive) -> Result<UpstreamTls> {
    let usage = "usage: tls { ca <file>...  client_cert <cert file> <key file>  server_name <name>  verify off }";
    if let Some(extra) = d.args.first() {
        return Err(ConfigError::at(extra.pos, usage));
    }
    let block = match &d.block {
        Some(block) if !block.is_empty() => block,
        _ => return Err(ConfigError::at(d.name.pos, usage)),
    };
    let mut tls = UpstreamTls {
        ca: Vec::new(),
        client_cert: None,
        server_name: None,
        verify: true,
    };
    let (mut ca, mut verify) = (None, None);
    for line in block {
        no_block(line)?;
        let twice = || {
            ConfigError::at(
                line.name.pos,
                format!("\"{}\" is set twice", line.name.text),
            )
        };
        match line.name.text.as_str() {
            "ca" => {
                if line.args.is_empty() {
                    return Err(ConfigError::at(line.name.pos, "usage: ca <file>..."));
                }
                if ca.replace(line.name.pos).is_some() {
                    return Err(twice());
                }
                tls.ca = line.args.iter().map(|a| PathBuf::from(&a.text)).collect();
            }
            "client_cert" => {
                let [cert, key] = line.args.as_slice() else {
                    return Err(ConfigError::at(
                        line.name.pos,
                        "usage: client_cert <cert file> <key file>",
                    ));
                };
                let files = (PathBuf::from(&cert.text), PathBuf::from(&key.text));
                if tls.client_cert.replace(files).is_some() {
                    return Err(twice());
                }
            }
            "server_name" => {
                args(line, 1, "<name>")?;
                let a = &line.args[0];
                // As rustls takes it: a name, or an address, which is held
                // to the addresses that the certificate is for.
                let name = a.text.to_ascii_lowercase();
                if name.is_empty()
                    || name.contains('_')
                    || rustls::pki_types::ServerName::try_from(name.as_str()).is_err()
                {
                    return Err(ConfigError::at(
                        a.pos,
                        format!(
                            "invalid server_name \"{}\" (expected a host name or an IP address)",
                            a.text
                        ),
                    ));
                }
                if tls.server_name.replace(name).is_some() {
                    return Err(twice());
                }
            }
            "verify" => {
                args(line, 1, "off")?;
                let a = &line.args[0];
                if a.text != "off" {
                    return Err(ConfigError::at(
                        a.pos,
                        format!(
                            "invalid verify \"{}\" (expected off: certificates are checked unless it is said)",
                            a.text
                        ),
                    ));
                }
                if verify.replace(line.name.pos).is_some() {
                    return Err(twice());
                }
                tls.verify = false;
            }
            other => {
                return Err(ConfigError::at(
                    line.name.pos,
                    format!(
                        "unknown tls option \"{other}\" (expected one of: ca, client_cert, server_name, verify)"
                    ),
                ));
            }
        }
    }
    if let (Some(_), Some(at)) = (ca, verify) {
        return Err(ConfigError::at(
            at,
            "\"verify off\" takes any certificate, so the authorities of \"ca\" would not be asked: leave out one of the two",
        ));
    }
    Ok(tls)
}

/// Headers that describe the connection or the framing of the message.
/// Changing them would corrupt the exchange instead of customising it.
const FIXED_HEADERS: [&str; 7] = [
    "connection",
    "content-length",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// `<Name> <value>` sets a header and `-<Name>` removes it. `response` says
/// whether the directive changes responses or requests.
fn header_op(d: &Directive, response: bool, named: &Named) -> Result<HeaderOp> {
    no_block(d)?;
    let usage = || {
        ConfigError::at(
            d.name.pos,
            format!(
                "usage: {0} <Name> <value> to set a header (quote a value with spaces), or {0} -<Name> to remove one",
                d.name.text
            ),
        )
    };
    let (word, value) = match d.args.as_slice() {
        [name] if name.text.starts_with('-') => (name, None),
        [name, value] if !name.text.starts_with('-') => (name, Some(value)),
        _ => return Err(usage()),
    };
    let name = word.text.trim_start_matches('-');
    if http::HeaderName::from_bytes(name.as_bytes()).is_err() {
        return Err(ConfigError::at(
            word.pos,
            format!("invalid header name \"{name}\""),
        ));
    }
    if FIXED_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
        return Err(ConfigError::at(
            word.pos,
            format!("the \"{name}\" header is managed by the proxy and cannot be changed"),
        ));
    }
    // Pingora stamps every response with the current date after the
    // config's changes are applied, so this one would silently do nothing.
    if response && name.eq_ignore_ascii_case("date") {
        return Err(ConfigError::at(
            word.pos,
            format!(
                "the \"{name}\" header is set by the proxy on every response and cannot be changed"
            ),
        ));
    }
    if let Some(v) = value
        && http::HeaderValue::from_str(&v.text).is_err()
    {
        return Err(ConfigError::at(
            v.pos,
            format!("invalid value for the \"{name}\" header"),
        ));
    }
    let value = match value {
        None => None,
        Some(v) => Some(
            Template::parse(&v.text, false, &|of, group| capture_of(named, of, group))
                .map_err(|e| ConfigError::at(v.pos, e))?,
        ),
    };
    Ok(HeaderOp {
        name: name.to_string(),
        value,
    })
}

/// What `{re.<matcher>.<group>}` stands for: a group of the one pattern of
/// the named matcher, as it matches the request.
fn capture_of(named: &Named, matcher: &str, group: &str) -> std::result::Result<Capture, String> {
    let written = format!("{{re.{matcher}.{group}}}");
    let key = format!("@{matcher}");
    let Some((path, when, _)) = named.defs.get(&key) else {
        return Err(format!(
            "{written}: matcher \"{key}\" is not defined in this site"
        ));
    };
    named.used.borrow_mut().insert(key.clone());
    let mut patterns = Vec::new();
    if let Matcher::Regex(pattern) = path {
        patterns.push(Of::Path(pattern.clone()));
    }
    for (name, want) in &when.headers {
        if let Want::Like(pattern) = want {
            patterns.push(Of::Header(name.clone(), pattern.clone()));
        }
    }
    for (name, want) in &when.query {
        if let Want::Like(pattern) = want {
            patterns.push(Of::Query(name.clone(), pattern.clone()));
        }
    }
    let of = match patterns.len() {
        1 => patterns.remove(0),
        0 => {
            return Err(format!(
                "{written}: \"{key}\" has no pattern (path_regexp, header_regexp or query_regexp) to capture with"
            ));
        }
        _ => {
            return Err(format!(
                "{written}: \"{key}\" has more than one pattern, and a capture is of a matcher with one: give each pattern a matcher of its own"
            ));
        }
    };
    let group = Group::read(group);
    let (Of::Path(pattern) | Of::Header(_, pattern) | Of::Query(_, pattern)) = &of;
    if !pattern.has(&group) {
        return Err(format!(
            "{written}: the pattern of \"{key}\" has no such group (groups are counted from 1, 0 is the whole match, and a named one is written (?P<name>...))"
        ));
    }
    Ok(Capture { of, group })
}

/// `forward_auth [path matcher] <upstream> { uri <path>; copy_headers <Name>... }`.
fn forward_auth(d: &Directive, named: &Named) -> Result<ForwardAuth> {
    let (matcher, when, rest) = matcher(&d.args, named)?;
    let [target] = rest else {
        return Err(ConfigError::at(
            d.name.pos,
            "usage: forward_auth [path matcher] <upstream>",
        ));
    };
    let mut uri = None;
    let mut copy_headers = Vec::new();
    for sub in d.block.iter().flatten() {
        no_block(sub)?;
        match sub.name.text.as_str() {
            "uri" => {
                args(sub, 1, "<path>")?;
                let a = &sub.args[0];
                if !a.text.starts_with('/') || a.text.parse::<http::Uri>().is_err() {
                    return Err(ConfigError::at(
                        a.pos,
                        format!(
                            "invalid uri \"{}\" (expected a path such as /api/verify)",
                            a.text
                        ),
                    ));
                }
                if uri.replace(a.text.clone()).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"uri\" is set twice"));
                }
            }
            "copy_headers" => {
                if sub.args.is_empty() {
                    return Err(ConfigError::at(
                        sub.name.pos,
                        "usage: copy_headers <Name>...",
                    ));
                }
                for a in &sub.args {
                    if http::HeaderName::from_bytes(a.text.as_bytes()).is_err() {
                        return Err(ConfigError::at(
                            a.pos,
                            format!("invalid header name \"{}\"", a.text),
                        ));
                    }
                    copy_headers.push(a.text.clone());
                }
            }
            other => {
                return Err(ConfigError::at(
                    sub.name.pos,
                    format!(
                        "unknown forward_auth option \"{other}\" (expected one of: uri, copy_headers)"
                    ),
                ));
            }
        }
    }
    Ok(ForwardAuth {
        matcher,
        when,
        upstream: plain_upstream(target, "forward_auth")?,
        uri: uri.unwrap_or_else(|| "/".to_string()),
        copy_headers,
    })
}

/// How many copies of requests may be under way to a mirror at once, where
/// its `max_requests` does not say.
pub const MIRROR_REQUESTS: usize = 100;
/// The most a mirror may have under way: far more than any needs.
pub const MIRROR_MOST: usize = 1_000_000;

/// `mirror [path matcher] <upstream>... { percent <n>; max_requests <n>;
/// header_up ... }`.
fn mirror(d: &Directive, named: &Named) -> Result<Mirror> {
    let (matcher, when, rest) = matcher(&d.args, named)?;
    let usage = "usage: mirror [path matcher] <upstream>...";
    mirror_to(d, matcher, when, rest, usage, named)
}

/// A mirror of the requests that `matcher` and `when` cover, to the
/// upstreams `rest`, with the options in the block of `d`.
fn mirror_to(
    d: &Directive,
    matcher: Matcher,
    when: When,
    rest: &[Word],
    usage: &str,
    named: &Named,
) -> Result<Mirror> {
    if rest.is_empty() {
        return Err(ConfigError::at(d.name.pos, usage));
    }
    let mut upstreams = Vec::new();
    for target in rest {
        let up = plain_upstream(target, "mirror")?;
        // A copy is sent over HTTP/1.1, which such an upstream does not
        // speak.
        if up.h2c {
            return Err(ConfigError::at(
                target.pos,
                "a mirror is sent requests over HTTP/1.1, and cannot be h2c://",
            ));
        }
        upstreams.push(up);
    }
    let (mut per_million, mut max_requests, mut header_up) = (None, None, Vec::new());
    for sub in d.block.iter().flatten() {
        no_block(sub)?;
        match sub.name.text.as_str() {
            "percent" => {
                args(sub, 1, "<share of requests, 0 to 100>")?;
                let a = &sub.args[0];
                let share = (a.text.parse::<f64>().ok())
                    .filter(|n| n.is_finite() && (0.0..=100.0).contains(n));
                let share = share.ok_or_else(|| {
                    ConfigError::at(
                        a.pos,
                        format!(
                            "invalid percent \"{}\" (expected a number from 0 to 100)",
                            a.text
                        ),
                    )
                })?;
                if per_million
                    .replace((share * 10_000.0).round() as u32)
                    .is_some()
                {
                    return Err(ConfigError::at(sub.name.pos, "\"percent\" is set twice"));
                }
            }
            "max_requests" => {
                args(sub, 1, "<copies under way at once>")?;
                let a = &sub.args[0];
                let most = a.text.parse::<usize>().ok();
                let most = most.filter(|n| (1..=MIRROR_MOST).contains(n));
                let most = most.ok_or_else(|| {
                    ConfigError::at(
                        a.pos,
                        format!(
                            "invalid max_requests \"{}\" (expected a number from 1 to {MIRROR_MOST})",
                            a.text
                        ),
                    )
                })?;
                if max_requests.replace(most).is_some() {
                    return Err(ConfigError::at(
                        sub.name.pos,
                        "\"max_requests\" is set twice",
                    ));
                }
            }
            "header_up" => header_up.push(header_op(sub, false, named)?),
            other => {
                return Err(ConfigError::at(
                    sub.name.pos,
                    format!(
                        "unknown mirror option \"{other}\" (expected one of: percent, max_requests, header_up)"
                    ),
                ));
            }
        }
    }
    Ok(Mirror {
        matcher,
        when,
        upstreams,
        per_million: per_million.unwrap_or(1_000_000),
        max_requests: max_requests.unwrap_or(MIRROR_REQUESTS),
        header_up,
    })
}

/// `redirect [path matcher] <target> [status]`.
fn redirect(d: &Directive, named: &Named) -> Result<Route> {
    no_block(d)?;
    let usage = || {
        ConfigError::at(
            d.name.pos,
            "usage: redirect [path matcher] <target> [301 | 302 | 303 | 307 | 308]",
        )
    };
    // A trailing number is the status; what is left is the target, with
    // the matcher before it if there are two words.
    let (words, code) = match d.args.split_last() {
        Some((last, rest)) if !rest.is_empty() && last.text.bytes().all(|b| b.is_ascii_digit()) => {
            let code = match last.text.as_str() {
                "301" => 301,
                "302" => 302,
                "303" => 303,
                "307" => 307,
                "308" => 308,
                other => {
                    return Err(ConfigError::at(
                        last.pos,
                        format!(
                            "invalid redirect status \"{other}\" (expected 301, 302, 303, 307 or 308)"
                        ),
                    ));
                }
            };
            (rest, code)
        }
        _ => (d.args.as_slice(), 302),
    };
    let (matcher, when, target) = match words {
        [target] => (Matcher::Any, When::default(), target),
        [path, target] => match matcher(std::slice::from_ref(path), named)? {
            (m, when, []) => (m, when, target),
            _ => {
                return Err(ConfigError::at(
                    path.pos,
                    format!(
                        "invalid path matcher \"{}\" (expected a path such as /old or /old/*, or a named matcher)",
                        path.text
                    ),
                ));
            }
        },
        _ => return Err(usage()),
    };
    let to = &target.text;
    let template = Template::parse(to, false, &|of, group| capture_of(named, of, group))
        .map_err(|e| ConfigError::at(target.pos, e))?;
    let absolute = ["https://", "http://", "{scheme}://"]
        .iter()
        .any(|start| to.starts_with(start));
    if !(absolute || to.starts_with('/')) || http::HeaderValue::from_str(to).is_err() {
        return Err(ConfigError::at(
            target.pos,
            format!(
                "invalid redirect target \"{to}\" (expected a path or an http:// or https:// URL)"
            ),
        ));
    }
    Ok(Route {
        matcher,
        when,
        handler: Handler::Redirect(RedirectRoute { to: template, code }),
    })
}

/// `rewrite [path matcher] <target>`.
fn rewrite(d: &Directive, named: &Named) -> Result<Rewrite> {
    no_block(d)?;
    let (matcher, when, target) = match d.args.as_slice() {
        [target] => (Matcher::Any, When::default(), target),
        [path, target] => match matcher(std::slice::from_ref(path), named)? {
            (m, when, []) => (m, when, target),
            _ => {
                return Err(ConfigError::at(
                    path.pos,
                    format!(
                        "invalid path matcher \"{}\" (expected a path such as /old or /old/*, or a named matcher)",
                        path.text
                    ),
                ));
            }
        },
        _ => {
            return Err(ConfigError::at(
                d.name.pos,
                "usage: rewrite [path matcher] <new path>",
            ));
        }
    };
    let to = &target.text;
    let template = Template::parse(to, true, &|of, group| capture_of(named, of, group))
        .map_err(|e| ConfigError::at(target.pos, e))?;
    let rest = template.vars().any(|var| *var == Var::Rest);
    if rest && !matches!(&matcher, Matcher::Prefix(p) if p.ends_with('/')) {
        return Err(ConfigError::at(
            target.pos,
            "{rest} is what a matcher such as /old/* matched after the last slash; this rewrite has no such matcher",
        ));
    }
    // With its placeholders filled in, it must be a path.
    struct Sample;
    impl Values for Sample {
        fn value(&self, var: &Var, out: &mut String) {
            match var {
                Var::Path | Var::Uri => out.push('/'),
                Var::Rest | Var::Query => {}
                _ => out.push('x'),
            }
        }
    }
    let sample = template.render(&Sample);
    if !to.starts_with('/') || sample.parse::<http::uri::PathAndQuery>().is_err() {
        return Err(ConfigError::at(
            target.pos,
            format!("invalid rewrite target \"{to}\" (expected a path starting with /)"),
        ));
    }
    Ok(Rewrite {
        matcher,
        when,
        to: template,
    })
}

/// `php_fastcgi [matcher] <address> { root, timeout, max_body, env }`.
fn php_fastcgi(d: &Directive, g: &Global, named: &Named) -> Result<Route> {
    let (matcher, when, rest) = matcher(&d.args, named)?;
    let [target] = rest else {
        return Err(ConfigError::at(
            d.name.pos,
            "usage: php_fastcgi [path matcher] <host:port | unix/<socket path>>",
        ));
    };
    if matches!(matcher, Matcher::Exact(_)) {
        return Err(ConfigError::at(
            d.args[0].pos,
            format!(
                "php_fastcgi serves an application: use \"{}/*\" to serve everything under that path",
                d.args[0].text.trim_end_matches('/')
            ),
        ));
    }
    let address = match target.text.strip_prefix("unix/") {
        Some(path) if path.starts_with('/') => FastCgiAddress::Unix(PathBuf::from(path)),
        Some(_) => {
            return Err(ConfigError::at(
                target.pos,
                format!(
                    "invalid socket \"{}\" (expected unix/ followed by a full path, such as unix//run/php/php-fpm.sock)",
                    target.text
                ),
            ));
        }
        None => match split_host_port(target, &target.text)? {
            (host, Some(port)) if host.is_empty() || valid_hostname(host) => {
                // ":9000" is shorthand for this machine.
                let host = if host.is_empty() { "127.0.0.1" } else { host };
                FastCgiAddress::Tcp(host.to_ascii_lowercase(), port)
            }
            _ => {
                return Err(ConfigError::at(
                    target.pos,
                    format!(
                        "invalid FastCGI address \"{}\" (expected host:port or unix/<socket path>)",
                        target.text
                    ),
                ));
            }
        },
    };
    let mut root = None;
    let (mut wait, mut max_body) = (None, None);
    let mut env = Vec::new();
    for sub in d.block.iter().flatten() {
        no_block(sub)?;
        match sub.name.text.as_str() {
            "root" => {
                args(sub, 1, "<directory>")?;
                if root.replace(PathBuf::from(&sub.args[0].text)).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"root\" is set twice"));
                }
            }
            "timeout" => {
                args(sub, 1, "<seconds>")?;
                if wait.replace(timeout(&sub.args[0])?).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"timeout\" is set twice"));
                }
            }
            "max_body" => {
                args(sub, 1, "<size>")?;
                if max_body.replace(size(&sub.args[0])?).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"max_body\" is set twice"));
                }
            }
            "env" => {
                args(sub, 2, "<NAME> <value>")?;
                let name = &sub.args[0];
                let valid = !name.text.is_empty()
                    && name
                        .text
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
                if !valid {
                    return Err(ConfigError::at(
                        name.pos,
                        format!(
                            "invalid variable name \"{}\" (use capital letters, digits and _)",
                            name.text
                        ),
                    ));
                }
                env.push((name.text.clone(), sub.args[1].text.clone()));
            }
            other => {
                return Err(ConfigError::at(
                    sub.name.pos,
                    format!(
                        "unknown php_fastcgi option \"{other}\" (expected one of: root, timeout, max_body, env)"
                    ),
                ));
            }
        }
    }
    Ok(Route {
        matcher,
        when,
        handler: Handler::Php(PhpRoute {
            address,
            root: root.unwrap_or_else(|| PathBuf::from(".")),
            timeout: wait.unwrap_or(60),
            max_body: max_body.unwrap_or(g.max_body),
            env,
        }),
    })
}

fn file_server(d: &Directive, named: &Named) -> Result<Route> {
    let (matcher, when, rest) = matcher(&d.args, named)?;
    if !rest.is_empty() {
        return Err(ConfigError::at(
            rest[0].pos,
            "usage: file_server [path matcher] { root <directory> }",
        ));
    }
    if matches!(matcher, Matcher::Exact(_)) {
        return Err(ConfigError::at(
            d.args[0].pos,
            format!(
                "file_server serves a directory: use \"{}/*\" to serve everything under that path",
                d.args[0].text.trim_end_matches('/')
            ),
        ));
    }
    let mut root = None;
    let mut browse = false;
    let mut fallback = None;
    let mut precompressed = false;
    for sub in d.block.iter().flatten() {
        no_block(sub)?;
        match sub.name.text.as_str() {
            "root" => {
                args(sub, 1, "<directory>")?;
                if root.replace(PathBuf::from(&sub.args[0].text)).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"root\" is set twice"));
                }
            }
            "browse" => {
                if let Some(extra) = sub.args.first() {
                    return Err(ConfigError::at(extra.pos, "\"browse\" takes no arguments"));
                }
                browse = true;
            }
            "precompressed" => {
                if let Some(extra) = sub.args.first() {
                    return Err(ConfigError::at(
                        extra.pos,
                        "\"precompressed\" takes no arguments",
                    ));
                }
                precompressed = true;
            }
            "fallback" => {
                args(sub, 1, "<file>")?;
                let word = &sub.args[0];
                let file = match crate::files::resolve(&Matcher::Any, &word.text) {
                    crate::files::Resolved::File(p)
                        if word.text.starts_with('/') && !p.as_os_str().is_empty() =>
                    {
                        p
                    }
                    _ => {
                        return Err(ConfigError::at(
                            word.pos,
                            format!(
                                "invalid fallback \"{}\" (expected a file under the root, such as /index.html)",
                                word.text
                            ),
                        ));
                    }
                };
                if fallback.replace(file).is_some() {
                    return Err(ConfigError::at(sub.name.pos, "\"fallback\" is set twice"));
                }
            }
            other => {
                return Err(ConfigError::at(
                    sub.name.pos,
                    format!(
                        "unknown file_server option \"{other}\" (expected one of: root, browse, fallback, precompressed)"
                    ),
                ));
            }
        }
    }
    Ok(Route {
        matcher,
        when,
        handler: Handler::Files(FileRoute {
            root: root.unwrap_or_else(|| PathBuf::from(".")),
            browse,
            fallback,
            precompressed,
        }),
    })
}

#[cfg(test)]
mod tests;
