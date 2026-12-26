//! The request path: route the request, then either answer it directly
//! (redirects, static files, errors) or hand it to an upstream.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use porten_base::http::{RequestHeader, ResponseHeader};
use porten_base::modules::http::{HttpModule, HttpModuleBuilder, HttpModules, Module};
use porten_base::prelude::*;
use porten_base::protocols::http::ServerSession;
use porten_base::protocols::http::compression::{Algorithm, ResponseCompressionCtx};
use porten_base::protocols::l4::socket::SocketAddr as PeerAddr;
use porten_base::proxy::{FailToProxy, ProxyHttp, ProxyWarnLogContext, Session};

use crate::access::Login;
use crate::client_cert::{self, Shown};
use crate::files;
use crate::forward_auth::{Asked, Verdict};
use crate::gate::{Pick, Refused};
use crate::metrics::{self, SiteStats};
use crate::path::{self, Loose, Reading, Unreadable};
use crate::plugin::{self, Action};
use crate::router::{Lookup, Site, Target};
use crate::state::State;
use crate::tls::acme;
use crate::upstream::Pool;

/// The headers looked up or written for every request, by names made once:
/// a name given as text is read and checked each time it is used.
mod names {
    use http::HeaderName;

    pub static FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
    pub static FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
    pub static FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
    pub static REQUEST_START: HeaderName = HeaderName::from_static("x-request-start");
    pub static CLIENT_CERT: HeaderName = HeaderName::from_static(crate::client_cert::HEADER);
    pub static CLIENT_CERT_CHAIN: HeaderName =
        HeaderName::from_static(crate::client_cert::CHAIN_HEADER);
}

/// Puts back in `upstream` what `said` holds under a name, where the two
/// differ. `written` is the name as it is sent.
fn restore<'a, N: ?Sized>(
    said: &RequestHeader,
    upstream: &mut RequestHeader,
    name: &'a N,
    written: &str,
) -> Result<()>
where
    &'a N: http::header::AsHeaderName,
{
    let said = said.headers.get_all(name);
    if upstream.headers.get_all(name).iter().ne(said.iter()) {
        upstream.remove_header(name);
        for value in said {
            upstream.append_header(written.to_string(), value.clone())?;
        }
    }
    Ok(())
}

/// What asks for a part of an answer, or for it only if it changed: of a
/// request whose answer is kept, the cache writes these itself.
const FOR_THE_CACHE: [&str; 6] = [
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-range",
    "if-unmodified-since",
    "range",
];

/// The headers that are for one connection and no further, which Pingora
/// takes out of a request for an upstream whoever wrote them.
const ENDS_AT_A_HOP: [&str; 10] = [
    "connection",
    "http2-settings",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Short, so that an upstream that silently drops packets (a pod that was
/// just deleted, say) costs little before the next one is tried.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a client may make no progress sending a request or taking a
/// response before its connection is closed.
const CLIENT_STALL: Duration = Duration::from_secs(60);
/// How long a client has to begin to send a request body, and the slowest
/// it may send it from then on, in bytes a second: Apache's default
/// (`RequestReadTimeout body=20,MinRate=500`). A stall limit alone stops
/// none that sends a byte now and then, and such a body holds a
/// connection, a place on an upstream under `max_requests`, and a worker
/// of the application, for as long as it lasts: a megabyte at a byte every
/// fifty seconds is a year and a half.
const BODY_GRACE: Duration = Duration::from_secs(20);
const BODY_RATE: u64 = 500;
/// How long an unused upstream connection is kept for the next request.
///
/// The same length as `CLIENT_STALL` and the default of a route's
/// `timeout`, on purpose. Pingora keeps a timer per 10 ms and thread until
/// it is due, shared by every timeout that ends at that moment. Timeouts of
/// one length share them all; each further length adds some 25 KiB per
/// second of timeout to every busy thread.
const UPSTREAM_IDLE: Duration = Duration::from_secs(60);
/// The ways a response is compressed, with the name a client asks for each
/// by and the effort put in: the middle of each one's range, where most of
/// the size is saved for a fraction of the CPU of the top levels.
///
/// A client that takes several gets the first of them here, which is the
/// one that costs the proxy least: browsers list gzip first and take all
/// three. A page of 33 KB, compressed and passed on, cost 676 µs of CPU with
/// Zstandard, 1,079 with gzip and 1,621 with Brotli, and came out as 11.4,
/// 11.2 and 11.3 KB (2026-11-24, HTTP/2, four cores).
pub(crate) const COMPRESSION: [(Algorithm, &str, u32); 3] = [
    (Algorithm::Zstd, "zstd", 3),
    (Algorithm::Gzip, "gzip", 5),
    (Algorithm::Brotli, "br", 4),
];

/// Whether a client takes a content coding, going by its `Accept-Encoding`
/// headers. One listed with `q=0` is refused, not accepted.
pub fn accepts(headers: &[&str], coding: &str) -> bool {
    headers.iter().flat_map(|h| h.split(',')).any(|item| {
        let mut parts = item.split(';');
        let named = parts.next().unwrap_or("").trim();
        let refused = parts.any(|p| {
            let p = p.trim().to_ascii_lowercase();
            p.strip_prefix("q=")
                .and_then(|q| q.trim().parse::<f32>().ok())
                .is_some_and(|q| q == 0.0)
        });
        named.eq_ignore_ascii_case(coding) && !refused
    })
}
/// How many upstreams to try when connections fail.
const MAX_TRIES: u8 = 3;

pub struct Proxy {
    pub state: Arc<State>,
    /// Counters for requests that match no site.
    pub no_site: Arc<SiteStats>,
}

pub struct Ctx {
    start: Instant,
    host: String,
    /// Who the request is from, looking past trusted proxies.
    client: Option<IpAddr>,
    /// The peer is a trusted proxy, so what it says about the request counts.
    via_trusted: bool,
    tls: bool,
    pool: Option<Arc<Pool>>,
    /// The route's `header_up` with its placeholders filled in for this
    /// request, where it has any: made before an upstream is asked for.
    header_up: Option<crate::headers::Edits>,
    upstream: Option<PeerAddr>,
    /// The upstream being tried, and the ones that refused this request.
    trying: Option<PeerAddr>,
    failed: Vec<PeerAddr>,
    tries: u8,
    /// Whether the mirrors have been looked at for the request: once, as it
    /// first goes to an upstream.
    mirrored: bool,
    /// The copies of the request whose body is still to come.
    mirrors: Vec<crate::mirror::Feed>,
    /// Request body bytes read from the client so far, whatever the tries.
    body_bytes: u64,
    /// When the proxy began to read the request body, which has come at
    /// `BODY_RATE` since, or the request is ended (`pace`).
    body_from: Option<Instant>,
    /// Those that the try under way has been given, which begins with what
    /// the tries before had.
    body_this_try: u64,
    /// Whether the request is a gRPC call, and where its body stands in
    /// the call's messages.
    grpc: bool,
    messages: crate::grpc::Messages,
    /// Whether it is a call on a route that can carry one, see
    /// `Pool::carries_calls`: only then is its body a stream of messages,
    /// held to the size of each and to no pace. Elsewhere a client would
    /// buy any body that room and that time with a content type.
    stream: bool,
    /// How the call went, as its answer said: in its headers when it
    /// failed before it had answered anything, in its trailers otherwise.
    grpc_status: Option<u32>,
    /// The HTTP status of what the proxy answered a call itself, which
    /// went out as the status of a call.
    meant: Option<u16>,
    /// Counts the request against its upstream for as long as it runs.
    in_flight: Option<crate::upstream::InFlight>,
    /// The request's place on an upstream that takes only so many at once,
    /// and how long it waited for it.
    place: Option<crate::gate::Place>,
    queued: Option<std::time::Duration>,
    /// Where the request is counted, once it has been seen at all.
    stats: Option<Arc<SiteStats>>,
    /// Its connection has left Pingora and is carried as a WebSocket
    /// (`tunnel`): the line of the request is written when that ends.
    carried: bool,
    /// Its answer is a stream of server-sent events, which lasts until its
    /// client leaves.
    event_stream: bool,
    /// Its client left while its answer was being kept, which the cache
    /// went on fetching.
    left_while_kept: std::sync::atomic::AtomicBool,
    /// The path the client asked for, when a rewrite replaced it.
    asked_path: Option<String>,
    /// The path and query as asked for, where they were changed.
    asked_uri: Option<String>,
    /// Whether the request has no line in the log.
    quiet: bool,
    /// Whether something other than an error status turned the request
    /// away: `forward_auth`, which may send a client to its login page, or
    /// a plugin.
    turned_away: bool,
    /// Whether the answer is another program's: an upstream's, a script's
    /// or an auth service's. An answer that is not is the proxy's own.
    theirs: bool,
    /// Who logged in with a password.
    user: Option<String>,
    /// Whether the client is one the site exempts from its limits.
    exempt: bool,
    /// Whether it logged in at the proxy, with a name and password.
    logged_in: bool,
    /// Whether its browser did the task of a site under attack, and sends
    /// the pass for it.
    passed: Option<bool>,
    /// The request was answered with the task of a site under attack:
    /// that is no refusal, and what was found in it still counts.
    task: bool,
    /// Made when a placeholder asks for it, and logged from then on.
    request_id: crate::placeholders::RequestId,
    /// The address the request arrived from: the other end of the
    /// connection, or of the QUIC connection for HTTP/3.
    peer: Option<IpAddr>,
    /// The site, when it has rules about clients, and the client if those
    /// rules apply to it: what it is refused counts towards a ban.
    watched: Option<(Arc<Site>, Option<IpAddr>)>,
    /// Whether the request offered no login and was asked for one, with
    /// the proxy's own `401`: nobody failed at anything, and it does not
    /// count towards a ban as a wrong password does.
    asked: bool,
    /// Whether `protect` refused the request for a header's value that the
    /// client was seen with lately: the refusal counts towards no ban, by
    /// its status neither, or one odd cookie would ban its browser.
    refused_seen: bool,
    /// The request was refused by a limit that counts more than its client
    /// together, which is not held against the client: `Hit::shared`.
    refused_with_others: bool,
    /// What a banned client's refusals count under, for the cookie that let
    /// it in: see `challenge`. For the log.
    cleared: Option<IpAddr>,
    /// The rate limit, ban or finding that applied, for the log: what it
    /// did, and the rule as written or the name of the finding.
    security: Option<(&'static str, String)>,
    /// The query parameter or body field a finding was in, for the log,
    /// and whether it was in the body.
    param: Option<String>,
    in_body: bool,
    /// Whether something was found in the request, and whether that
    /// counts towards a ban whatever the answer is.
    found: Option<bool>,
    /// Whether what was found is about what the request asks for, which
    /// its answer then says nothing new about.
    found_in_path: bool,
    /// Whose certificate the client showed, where the site asked for one
    /// and took it; or why the request was refused for want of one.
    client_cert: Option<std::sync::Arc<str>>,
    no_client_cert: Option<String>,
    /// The request headers that the site's plugins set: theirs to say, and
    /// not the client's to take back.
    plugged: Vec<http::HeaderName>,
    /// The site that serves the request.
    site: Option<Arc<Site>>,
    /// Its pages for errors and maintenance.
    pages: Option<Arc<crate::pages::Pages>>,
    /// Whether the request is for `/robots.txt` of a site that is down for
    /// maintenance, which is passed on all the same.
    robots_while_down: bool,
    /// The page that an upstream's error is answered with in place of its
    /// own body.
    replaced: Option<Bytes>,
    /// Whether an upstream's body is replaced: all of it, after the page.
    replacing: bool,
    /// Whether more of the upstream's body after the page that replaces it
    /// ends the request: see `banned_since`.
    cut: bool,
    /// Whether any site asks clients for certificates, so that what a
    /// request says of one is the proxy's to say.
    certs: bool,
    /// How the path may be read other than as it stands, see `path`.
    loose: Loose,
    /// What `protect` does for the request.
    policy: Option<crate::security::Policy>,
    /// A body that was not waited for, to be looked at as it passes.
    late: Option<Late>,
    /// The request passed a check of who its client is: a certificate, a
    /// password, an auth service. What it is answered may be for that
    /// client alone, and is neither kept nor looked up in the cache.
    personal: bool,
    /// The upstream has just said that the answer the cache keeps for
    /// the request has not changed.
    not_modified: bool,
    /// Whether the upstream's answer, as it sent it, ends its body by
    /// closing the connection (`cache::ends_by_closing`).
    upstream_closes: bool,
    /// The cache has begun to keep the upstream's answer.
    filling: bool,
    /// A page past its time is served while its new one comes, or since
    /// no upstream can be asked for a new one (`cache_hit_filter`): stale,
    /// though Pingora is told it is good.
    stale_while_renewed: bool,
    /// Whether the request was not passed on because no upstream could be
    /// asked, none being there or none having a place for it: as good as
    /// an upstream that fails, for a page that may be served past its
    /// time then.
    unasked: bool,
    /// Whether the request was over a limit that holds what it refuses
    /// (`delay` of a `rate_limit`), held or not. It was refused, whether
    /// its client waited to be told or not: one that left meanwhile, or
    /// that cannot be written to any more, counts towards a ban as the
    /// answer would have.
    held: bool,
    /// Whether the request is answered by the canary of its route.
    canary: bool,
    /// The cookie to give the client, on a route where clients stay with
    /// their upstream, if it has none for the upstream that answers it.
    stick: Option<String>,
    /// Set where the answer to the request may be in the cache, and may
    /// be kept there: what `cache` says for it, and which route it takes.
    cache: Option<Cached>,
    /// The request's trace, where its site is traced.
    trace: Option<Box<crate::trace::Trace>>,
}

/// What the cache needs to know of a request.
#[derive(Clone)]
struct Cached {
    /// Whether the request asks for a page, and may be answered one that
    /// is kept. One that does not may change the page: what is kept of
    /// it is dropped when the upstream has taken the request.
    asks: bool,
    /// The route of its site that the request takes, by what the route
    /// is for and not by where it stands: a reload may put another route
    /// in its place, which is not to be answered what was kept for it.
    /// With a mark for the canary of the route, whose answers are kept
    /// apart from those of the others.
    route: Arc<str>,
    /// The port the request came in at.
    port: u16,
    /// The one coding its answer is asked for and kept in.
    coding: Option<&'static str>,
    /// For how long an answer is kept that names no time itself.
    ttl: Option<u64>,
    /// The largest body that is kept.
    max_size: u64,
    /// What of the query a page is asked for and kept with.
    query: crate::config::Query,
    /// For how long past its time an answer that does not say is served
    /// when the upstream cannot answer.
    stale: Option<u32>,
}

/// Whether a request for parts of a page asks for one that starts beyond
/// the largest page that is kept, or for its end, wherever that is: the
/// page is then not one that is, or may not be, and fetching all of it for
/// the cache would fetch more than was asked for, maybe much more. nginx
/// has the same (`proxy_cache_max_range_offset`).
fn beyond(req: &RequestHeader, largest: u64) -> bool {
    let range = req.headers.get(http::header::RANGE);
    let Some(range) = range.and_then(|range| range.to_str().ok()) else {
        return false;
    };
    let range = range.trim_start();
    let Some(ranges) = (range.get(..6))
        .filter(|unit| unit.eq_ignore_ascii_case("bytes="))
        .map(|_| &range[6..])
    else {
        return false;
    };
    let starts = ranges.split(',').filter_map(|range| range.split_once('-'));
    starts.into_iter().any(|(start, _)| {
        let start = start.trim();
        start.is_empty() || start.parse::<u64>().is_ok_and(|start| start >= largest)
    })
}

/// Headers by which a client asks some applications for another page, or
/// with another method, than its request names. The cache knows a request
/// by what it names, so where answers are kept these are not passed on:
/// an answer to one of them would be kept as the answer for everybody.
const ASKS_FOR_ANOTHER: [&str; 5] = [
    "x-original-url",
    "x-rewrite-url",
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

impl Ctx {
    /// The key that the answer to the request is kept under, where
    /// answers on its path are kept.
    ///
    /// The parts are everything of a request that an upstream is told and
    /// that is not the same for every request of the route:
    ///
    /// - the site, the port the request came in at, and whether that was
    ///   over TLS, which the upstream is told and may answer a redirect
    ///   to one and a page to the other;
    /// - the route of the site that the request takes;
    /// - the host as the client wrote it, port, case and all: that is what
    ///   the upstream reads, and may build its links from. It is in `Host`,
    ///   or for a request over HTTP/2 in its address, from which the
    ///   upstream's `Host` is made;
    /// - the path and query as the upstream is sent them, byte for byte,
    ///   since two paths that one server takes for the same are two pages
    ///   to another: after a `rewrite`, and with what the `cache` leaves
    ///   of the query (`query`);
    /// - what a trusted proxy in front says of the request in
    ///   `X-Forwarded-*`, which is passed on as it says it. From anyone
    ///   else those headers are replaced by what the parts above say.
    ///
    /// Not the client's address, which the upstream is told as well: an
    /// answer that depends on who asks has to say `private`.
    fn cache_key(&self, req: &RequestHeader) -> Option<porten_base::cache::CacheKey> {
        let (cached, site) = (self.cache.as_ref()?, self.site.as_ref()?);
        let asked = req.uri.path_and_query().map_or("/", |asked| asked.as_str());
        // A request that asks for a page has been left with the query that
        // the page is kept with, and is taken as it stands: were it ever
        // not, its answer would be kept under what the upstream was sent,
        // and found by nobody, not under less than that. One that may
        // change a page has its own query, and what is forgotten for it
        // is the page as it is kept.
        let left = match cached.asks {
            true => None,
            false => cached.query.leaves(req.uri.query()),
        };
        let left = left.map(|left| with_query(req.uri.path(), &left));
        let asked = left.as_deref().unwrap_or(asked);
        let host = req.headers.get(http::header::HOST);
        let host = host.map(|host| host.as_bytes());
        let host = host.or(req
            .uri
            .authority()
            .map(|authority| authority.as_str().as_bytes()));
        let port = cached.port.to_be_bytes();
        let mut parts: Vec<&[u8]> = vec![
            site.name.as_bytes(),
            &port,
            if self.tls { b"s" } else { b"" },
            cached.route.as_bytes(),
            host.unwrap_or_default(),
            asked.as_bytes(),
        ];
        if self.via_trusted {
            // Each with its name, so that what one says is not taken for
            // what another says. Not the client's address, see above.
            for (name, said) in req.headers.iter() {
                let name = name.as_str();
                if name.starts_with("x-forwarded-") && name != "x-forwarded-for" {
                    parts.extend([name.as_bytes(), said.as_bytes()]);
                }
            }
        }
        Some(crate::cache::key(parts))
    }

    /// What is known of the request, for what carries its connection from
    /// here on as a WebSocket. With this the request leaves the proxy's
    /// books: it is counted and its line written when the WebSocket ends.
    fn carried(
        &mut self,
        session: &Session,
        timeout: std::time::Duration,
    ) -> crate::tunnel::Request {
        self.carried = true;
        // Its spans end here, with the handshake: what the connection
        // carries after it is no request, and may be carried on by another
        // proxy.
        if let Some(trace) = &mut self.trace {
            trace.answered(101);
        }
        let trace_id = (self.trace.as_ref()).map(|trace| crate::trace::hex(&trace.trace));
        self.finish_trace(session, None);
        let req = session.req_header();
        let path = self.asked_path.as_deref().unwrap_or(req.uri.path());
        crate::tunnel::Request {
            client: self.client.or_else(|| peer_ip(session)),
            method: req.method.as_str().to_string(),
            host: self.host.clone(),
            path: path.to_string(),
            site: (self.site.as_ref())
                .map_or(metrics::NO_SITE, |site| &site.name)
                .to_string(),
            upstream: (self.upstream.as_ref()).map_or("-".to_string(), crate::upstream::shown),
            began: self.start,
            timeout,
            stats: self.stats.take(),
            in_flight: self.in_flight.take(),
            queued: self.queued,
            client_cert: self.client_cert.as_deref().map(str::to_string),
            security: (self.security.as_ref()).map(|(what, rule)| (what.to_string(), rule.clone())),
            cleared: self.cleared.map(|cleared| cleared.to_string()),
            trace_id,
            lined: self.lined(session),
        }
    }

    /// What the line of a carried connection's request says that is known
    /// as it is answered.
    fn lined(&self, session: &Session) -> crate::tunnel::Lined {
        use crate::config::Values;
        let req = session.req_header();
        let shape = crate::logger::shape();
        let combined = shape == crate::logger::Shape::Common { combined: true };
        let header = |name: &http::HeaderName| match combined {
            true => crate::logger::header_value(&req.headers, name),
            false => None,
        };
        let picked = crate::logger::picked();
        let mut fields = Vec::new();
        // As the line of a request has it: where the config names it, made
        // for it.
        if picked.named && crate::logger::has("request_id") {
            fields.push(("request_id".to_string(), self.request_id.get().to_string()));
        }
        let facts = facts(session, self);
        for (name, var) in &picked.vars {
            let mut value = String::new();
            facts.value(var, &mut value);
            if !value.is_empty() {
                fields.push((name.to_string(), crate::logger::cut(value)));
            }
        }
        for (key, name) in &picked.request_headers {
            if let Some(value) = crate::logger::header_value(&req.headers, name) {
                fields.push((key.clone(), value));
            }
        }
        if let Some(response) = session.response_written() {
            for (key, name) in &picked.response_headers {
                if let Some(value) = crate::logger::header_value(&response.headers, name) {
                    fields.push((key.clone(), value));
                }
            }
        }
        // Apache's request line only where the lines are Apache's.
        let (target, version) = match shape {
            crate::logger::Shape::Common { .. } => {
                let asked = (req.uri.path_and_query()).map_or("/", |asked| asked.as_str());
                let target = self.asked_uri.as_deref().unwrap_or(asked).to_string();
                (
                    crate::logger::cut(target),
                    version_text(req.version).to_string(),
                )
            }
            crate::logger::Shape::Fields => (String::new(), String::new()),
        };
        crate::tunnel::Lined {
            quiet: self.quiet && self.security.is_none(),
            user: self.user.clone(),
            target,
            version,
            referer: header(&http::header::REFERER),
            agent: header(&http::header::USER_AGENT),
            fields,
        }
    }
}

impl crate::tunnel::Traced for Ctx {
    fn traced_answer(&mut self, status: u16) {
        // What a tunnel passes on is its upstream's answer, a refusal of
        // the upgrade too.
        self.theirs = true;
        if let Some(trace) = &mut self.trace {
            trace.answered(status);
        }
    }

    fn traced_untried(&mut self) {
        if let Some(trace) = &mut self.trace {
            trace.untried();
        }
    }
}

impl Ctx {
    /// The id of the trace the request is part of, where it is traced.
    fn trace_id(&self) -> Option<&crate::trace::TraceId> {
        self.trace.as_deref().map(|trace| &trace.trace)
    }

    /// What the request's errors are answered with.
    fn errors(&self) -> crate::pages::Errors<'_> {
        crate::pages::Errors {
            pages: self.pages.as_deref(),
            trace: self.trace_id(),
        }
    }

    /// The request's spans are done, and go to the collector.
    fn finish_trace(&mut self, session: &Session, e: Option<&Error>) {
        let Some(mut trace) = self.trace.take() else {
            return;
        };
        // A try that broke off where Pingora's hooks did not see it, as in
        // the tunnel, failed all the same.
        if let Some(e) = e
            && *e.esource() == ErrorSource::Upstream
        {
            trace.failed(e.etype().as_str());
        }
        let req = session.req_header();
        let protocol = match req.version {
            http::Version::HTTP_10 => "1.0",
            http::Version::HTTP_2 => "2",
            http::Version::HTTP_3 => "3",
            _ => "1.1",
        };
        // What was written, as the conventions have it: how a gRPC call
        // went is said beside it, not in its place.
        let status = match (session.response_written(), self.carried) {
            (_, true) => 101,
            (Some(written), _) => written.status.as_u16(),
            (None, _) => 0,
        };
        trace.finish(&crate::trace::Request {
            method: req.method.as_str(),
            scheme: if self.tls { "https" } else { "http" },
            path: self.asked_path.as_deref().unwrap_or(req.uri.path()),
            host: &self.host,
            protocol,
            client: self.client,
            status,
            grpc: self.grpc_status,
            error: e
                .filter(|e| *e.esource() != ErrorSource::Downstream)
                .map(|e| e.etype().as_str()),
        });
    }
}

/// Whether a response is a stream of server-sent events, which stays open
/// for as long as the client listens.
fn is_event_stream(response: &ResponseHeader) -> bool {
    const KIND: &[u8] = b"text/event-stream";
    response
        .headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|kind| kind.as_bytes().get(..KIND.len()))
        .is_some_and(|kind| kind.eq_ignore_ascii_case(KIND))
}

/// Whether a request asks to switch to a WebSocket, or an answer agrees to.
/// The tokens of `Upgrade` are case-insensitive.
fn is_websocket(headers: &http::HeaderMap) -> bool {
    headers
        .get_all(http::header::UPGRADE)
        .iter()
        .flat_map(|value| value.as_bytes().split(|b| *b == b','))
        .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"websocket"))
}

/// Returns when the client of a request goes away. Over HTTP/1.1 that can
/// only be told of one that has sent all it had to send; for any other this
/// never returns. Over HTTP/2 a client that leaves resets the request's
/// stream, and over HTTP/3 stops it, whatever it had sent.
async fn client_left(session: &mut Session) {
    let downstream = session.as_downstream_mut();
    let done = downstream.is_body_done();
    let gone = match downstream {
        ServerSession::H2(_) => match downstream.watch_h2_stream_close() {
            Some(closed) => {
                let _ = closed.await;
                true
            }
            None => false,
        },
        // This proxy's own session waits without reading (`crate::http3`).
        ServerSession::Custom(_) => downstream.read_body_or_idle(true).await.is_err(),
        _ if done => downstream.read_body_or_idle(true).await.is_err(),
        _ => false,
    };
    if !gone {
        std::future::pending().await
    }
}

/// Tells a client to send its body, if it waits to be told: one that sent
/// `Expect: 100-continue`, as curl does over HTTP/1.1 with a megabyte or
/// more, sends nothing for a second or until it reads `100 Continue`.
///
/// The proxy says it, when it is about to read the body and not before:
/// whatever it refuses by itself it has refused by then, and that answer
/// comes in place of this one. The upstream is never asked to say it (the
/// header is not passed on), as with nginx, Envoy and H2O. One that is
/// asked may answer or may not, and it is where the proxy and the upstream
/// read such an exchange differently that requests have been smuggled.
///
/// Only over HTTP/1.1: HTTP/1.0 has no such answer, and over HTTP/2 and
/// HTTP/3 Pingora and this proxy send none, as nginx does not.
pub async fn go_on(session: &mut Session) -> Result<()> {
    let request = session.req_header();
    let waits = request.version == http::Version::HTTP_11
        && (request.headers.get(http::header::EXPECT))
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue"));
    if !waits || session.response_written().is_some() {
        return Ok(());
    }
    // Pingora takes whatever is written before the body has come for an
    // answer that ends the connection. This is not that answer: one that
    // does come before the body still ends it.
    let kept = session.get_keepalive();
    session.write_continue_response().await?;
    session.set_keepalive(kept);
    Ok(())
}

/// Whether a request's body is held to `BODY_RATE`. The body of a gRPC
/// call is a stream that may be quiet for long, and has the route's time
/// for that instead. So has what follows an upgrade, which is no body of
/// the request and begins when the upstream has agreed to it: until then,
/// a request that asks for an upgrade is a request, and what body it says
/// it has is held to the pace like any other.
fn paced(ctx: &Ctx) -> bool {
    !ctx.stream
}

/// Holds a request body to its pace, from `from`: sets how long the next
/// read of it may wait, which is until the body would be behind, or ends
/// the request if it is already.
pub fn pace(session: &mut Session, from: Instant) -> Result<()> {
    let read = session.as_downstream().body_bytes_read() as u64;
    let allowed = BODY_GRACE + Duration::from_millis(read.saturating_mul(1000) / BODY_RATE);
    match allowed.checked_sub(from.elapsed()) {
        Some(left) if !left.is_zero() => {
            session.set_read_timeout(Some(left.min(CLIENT_STALL)));
            Ok(())
        }
        _ => slow_body(),
    }
}

fn slow_body<T>() -> Result<T> {
    Error::e_explain(
        HTTPStatus(408),
        format!("the request body came slower than {BODY_RATE} bytes a second"),
    )
}

/// A body that was not waited for (see `Unsaid::Read` and `Left`): it is looked at
/// as it passes, as far as bodies are read, and what is in it is found
/// once it has ended. A client that stops for a second before the body
/// it sends would otherwise have what it sends looked at by nobody, and
/// count towards no ban (the second look at the review of 2026-12-13).
pub(crate) struct Late {
    reading: crate::protect::Reading,
    site: Arc<Site>,
    exempt: bool,
    /// What passed, up to what is read of a body: a second copy of it,
    /// beside the one kept for another try, for as long as the body takes.
    held: Vec<u8>,
    /// Longer than bodies are read: nothing of it is looked at.
    long: bool,
    /// It says it is compressed, or in a character set of its own: a
    /// finding besides what is found in it as it is.
    coded: bool,
}

/// What was found in a late body, as the request filter keeps a finding.
pub(crate) struct LateFound {
    refused: bool,
    strike: bool,
    what: &'static str,
    rule: String,
    param: Option<String>,
}

impl Late {
    /// Takes a piece that passes.
    fn take(&mut self, piece: &[u8]) {
        if self.long {
            return;
        }
        if self.held.len() + piece.len() > crate::protect::BODY_LIMIT {
            self.long = true;
            self.held = Vec::new();
        } else {
            self.held.extend_from_slice(piece);
        }
    }

    /// What `protect` makes of it, now that it has `ended` or the request
    /// is over. One that ended within what is read is found as one read at
    /// once. Of a part, what was found in it counts; and that the rest
    /// could be anything is the finding otherwise, as for a body that was
    /// never read.
    fn found(self, policy: crate::security::Policy, ended: bool) -> Option<LateFound> {
        let whole = ended && !self.long;
        let found = (whole || !self.held.is_empty())
            .then(|| self.reading.inspect(&self.held))
            .filter(|found| whole || found.in_values().next().is_some());
        let security = &self.site.security;
        let hit = security.inspect_body_under(policy, found.as_ref(), self.coded, self.exempt)?;
        Some(LateFound {
            refused: hit.refused,
            strike: hit.strike,
            what: hit.what,
            rule: hit.rule.to_string(),
            param: hit.param.map(|p| p.chars().take(64).collect()),
        })
    }
}

/// Keeps what was found in a late body with the request, for the log and
/// for what counts towards a ban when it is answered. Whether the request
/// is to be refused.
fn keep_late(ctx: &mut Ctx, found: Option<LateFound>) -> bool {
    let Some(found) = found else {
        return false;
    };
    ctx.found = Some(found.strike || ctx.found == Some(true));
    if found.refused || ctx.security.is_none() {
        ctx.security = Some((found.what, found.rule));
        ctx.param = found.param;
        ctx.in_body = true;
    }
    found.refused
}

/// What becomes of a body that does not say how long it is, as a chunked
/// one does, or one over HTTP/2 or 3 without a `Content-Length`.
#[derive(Clone, Copy, PartialEq)]
enum Unsaid {
    /// It is not read here.
    Left,
    /// It is read to its end, if that is within what is read: one that is
    /// longer is refused, so what was taken of it is lost to nobody.
    Refused,
    /// It is read to its end, if that is within what is read and comes
    /// soon, without the client stopping for long. Otherwise what was read
    /// of it goes on, before the rest, and the body counts as not read. A
    /// client may send a part and wait for an answer before the rest, or
    /// send a stream.
    Read,
}

/// How long a client may stop sending a body that does not say how long it
/// is before it is let go on unread: a little longer than a request takes
/// to come, without waiting on one that waits for its answer.
const UNSAID_STOP: Duration = Duration::from_secs(1);

/// How long such a body is waited for at all: one that comes slowly, in
/// small pieces, is a stream, which is not held back for longer.
const UNSAID_WAIT: Duration = Duration::from_secs(3);

/// Reads the body of a request whole, if it says how long it is and that
/// is no more than is read; or one that does not say, as `unsaid` has it.
/// The session keeps what was read, and gives it to the upstream, or to the
/// FastCGI server, in place of what is no longer on the connection. A body
/// that is to keep a pace keeps it from `from`.
async fn read_body(
    session: &mut Session,
    from: Option<Instant>,
    unsaid: Unsaid,
) -> Result<Option<Vec<u8>>> {
    let limit = crate::protect::BODY_LIMIT;
    let said = (session.req_header().headers).contains_key(http::header::CONTENT_LENGTH);
    let length = content_length(&session.req_header().headers);
    let length = match length {
        Some(n) if n <= limit => Some(n),
        None if !said && unsaid != Unsaid::Left => None,
        _ => return Ok(None),
    };
    session.enable_retry_buffering();
    go_on(session).await?;
    let mut body = Vec::with_capacity(length.unwrap_or(0));
    let until = Instant::now() + UNSAID_WAIT;
    loop {
        let next = next_of_body(session, from);
        let chunk = match (length, unsaid) {
            (None, Unsaid::Read) => {
                let wait = until
                    .saturating_duration_since(Instant::now())
                    .min(UNSAID_STOP);
                match tokio::time::timeout(wait, next).await {
                    Ok(chunk) => chunk?,
                    // What was read is in the session's buffer, which it fits.
                    Err(_) => return Ok(None),
                }
            }
            _ => next.await?,
        };
        let Some(chunk) = chunk else {
            return Ok(Some(body));
        };
        if body.len() + chunk.len() > limit {
            if length.is_some() {
                return Error::e_explain(HTTPStatus(400), "request body longer than it said");
            }
            if unsaid == Unsaid::Read {
                // The session's buffer let go of what it held: it gets all
                // of it back, to send before the rest.
                body.extend_from_slice(&chunk);
                session
                    .as_downstream_mut()
                    .restore_retry_buffer(body.into());
            }
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
}

/// The length of a body as Pingora frames it: every `Content-Length`, and
/// every value in one (`5, 5`), the same number in digits; none otherwise.
fn content_length(headers: &http::HeaderMap) -> Option<usize> {
    let mut length = None;
    for line in headers.get_all(http::header::CONTENT_LENGTH) {
        for value in line.to_str().ok()?.split(',') {
            let value = value.trim();
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let n = value.parse::<usize>().ok()?;
            if length.is_some_and(|before| before != n) {
                return None;
            }
            length = Some(n);
        }
    }
    length
}

/// Reads the next piece of the request's body, `None` at its end. A body
/// that has been read since `from` keeps the pace (see `pace`) or the
/// request is answered 408; at its end the client has its usual time again.
pub async fn next_of_body(session: &mut Session, from: Option<Instant>) -> Result<Option<Bytes>> {
    if let Some(from) = from {
        pace(session, from)?;
    }
    match session.read_request_body().await {
        Ok(Some(chunk)) => Ok(Some(chunk)),
        Ok(None) => {
            if from.is_some() {
                session.set_read_timeout(Some(CLIENT_STALL));
            }
            Ok(None)
        }
        Err(e) if from.is_some() && e.etype() == &ReadTimedout => slow_body(),
        // A client that breaks off is no error of the proxy.
        Err(e) => Err(e.into_down()),
    }
}

/// What the ban of a site comes to for a request.
enum Banned {
    /// The client is banned, and was answered.
    Answered,
    /// It would be, and that was noted.
    Counted,
    Not,
}

/// Turns a request away if its client is banned: with a page for a browser
/// to show it is not the one that was, where the ban lets it, else with a
/// `403`. A browser that did show it is let in, and what it is refused from
/// then on counts against its cookie.
async fn turned_away(
    session: &mut Session,
    ctx: &mut Ctx,
    site: &Arc<Site>,
    guarded: Option<IpAddr>,
) -> Result<Banned> {
    ctx.watched = None;
    let req = session.req_header();
    let cleared = guarded.filter(|_| ctx.tls).and_then(|client| {
        (crate::challenge::cookies(req, crate::challenge::COOKIE))
            .find_map(|value| site.security.cleared(client, value))
    });
    ctx.cleared = cleared;
    // What it is answered from here on is looked at, unless that is that it
    // is banned.
    let watch = |ctx: &mut Ctx| {
        if site.security.active() {
            ctx.watched = Some((site.clone(), cleared.or(guarded)));
        }
    };
    // Bans that the proxy before this one passes on are waited for.
    if guarded.is_some() && cleared.is_none() {
        crate::takeover::bans_known().await;
    }
    let hit = guarded
        .filter(|_| cleared.is_none())
        .and_then(|client| Some((client, site.security.banned(client)?)));
    let Some((client, hit)) = hit else {
        watch(ctx);
        return Ok(Banned::Not);
    };
    ctx.security = Some((hit.what, hit.rule.to_string()));
    let until = (hit.refused && ctx.tls)
        .then(|| site.security.challenged(client))
        .flatten();
    // It is told that it is banned. One that was told once too often has
    // the door shut to it (`shut`), and this connection closed after the
    // answer, so that what it asks next has to come to the door.
    // - Not a connection of a proxy in front, which carries the requests
    //   of many: nothing is closed at the door there either.
    // - Not where a browser may be on its way to show that it is not the
    //   one that was banned: it sends the work in over this connection.
    //   What says it is a browser is what gets the page (`navigation`).
    let page = until.is_some() && crate::challenge::navigation(req);
    let browser = until.is_some() && req.headers.contains_key("sec-fetch-mode");
    let once_too_often = hit.refused && !ctx.via_trusted && {
        // Whether somebody behind the address showed itself and is let in:
        // the door is shut to such an address at another pace.
        let shown = !site.security.keeps_out(client);
        crate::shut::told(&site.name, client, shown)
    };
    if once_too_often && !browser {
        session.leave_after_answer();
    }
    if let Some(until) = until
        && page
    {
        ctx.security = Some(("challenged", hit.rule.to_string()));
        let subject = crate::security::subject(client);
        let by_hand = crate::challenge::by_hand(session.req_header());
        let page = crate::challenge::page(crate::challenge::Why::Ban, subject, until, by_hand);
        challenge_page(session, 403, page).await?;
        return Ok(Banned::Answered);
    }
    if hit.refused {
        refuse(session, ctx, 403, &[], "Forbidden\n").await?;
        return Ok(Banned::Answered);
    }
    watch(ctx);
    Ok(Banned::Counted)
}

/// Whether the client of a request that was let in is banned now: other
/// requests of its, under way at the same time, may have had it banned while
/// this one was looked at or answered. 2,000 guesses at a password sent at
/// once are let in together, and a right one that is answered after the ban
/// began does not get through. Not a client that showed it was not the one
/// banned: what it is refused counts against its cookie.
fn banned_since(ctx: &mut Ctx) -> bool {
    let Some(said) = ban_now(ctx) else {
        return false;
    };
    ctx.security = Some(said);
    true
}

/// The same, and what the log says of it, for whoever cannot change the
/// request's context.
fn ban_now(ctx: &Ctx) -> Option<(&'static str, String)> {
    let Some((site, Some(client))) = &ctx.watched else {
        return None;
    };
    if ctx.cleared.is_some() {
        return None;
    }
    let hit = site.security.banned_since(*client)?;
    Some((hit.what, hit.rule.to_string()))
}

/// Writes a complete response with a small text body.
///
/// What it awaits is boxed, as it is in `refuse`: a filter that may answer
/// by itself would otherwise carry all of this in its own future, which
/// Pingora boxes and copies for every request, answered here or not.
pub async fn respond(
    session: &mut Session,
    status: u16,
    headers: &[(&'static str, String)],
    body: impl Into<Bytes>,
) -> Result<()> {
    Box::pin(write_small(session, status, headers, body.into())).await
}

/// Writes an answer made elsewhere: its head, which may end it, and then
/// its body, if it has one, in full.
async fn answer_whole(
    session: &mut Session,
    header: Box<ResponseHeader>,
    ends_with_head: bool,
    body: Option<Bytes>,
) -> Result<()> {
    session
        .write_response_header(header, ends_with_head)
        .await?;
    session.write_response_body(body, true).await
}

async fn write_small(
    session: &mut Session,
    status: u16,
    headers: &[(&'static str, String)],
    body: Bytes,
) -> Result<()> {
    let mut header = ResponseHeader::build(status, Some(headers.len() + 2))?;
    for (name, value) in headers {
        header.insert_header(*name, value)?;
    }
    header.insert_header("Content-Length", body.len().to_string())?;
    if !body.is_empty() {
        header.insert_header("Content-Type", "text/plain; charset=utf-8")?;
    }
    let head = session.req_header().method == http::Method::HEAD;
    if body.is_empty() || head {
        session
            .write_response_header(Box::new(header), true)
            .await?;
        session.write_response_body(None, true).await
    } else {
        session
            .write_response_header(Box::new(header), false)
            .await?;
        session.write_response_body(Some(body), true).await
    }
}

/// Refuses a request with `status`: as `respond` does, or, where the
/// request is a gRPC call, with the status of a call that says the same.
///
/// What it awaits is boxed. The request filter awaits a refusal in some
/// twenty places, and without the box it would carry a kilobyte more in
/// its future, which Pingora boxes and copies for every request, refused
/// or not.
async fn refuse(
    session: &mut Session,
    ctx: &mut Ctx,
    status: u16,
    headers: &[(&'static str, String)],
    said: &'static str,
) -> Result<()> {
    if !ctx.grpc {
        return Box::pin(crate::pages::respond(
            session,
            ctx.errors(),
            status,
            headers,
            said,
        ))
        .await;
    }
    ctx.meant = Some(status);
    let answered = Box::pin(crate::grpc::answer(session, status, headers, said)).await?;
    ctx.grpc_status = Some(answered);
    Ok(())
}

/// Answers the page of a challenge: the work it did, or `check` for whether
/// the cookie the browser holds lets it in already. 204 if it is let in,
/// with the cookie if it was not before; 403 if not. A client that is not
/// banned is let in as it is.
async fn clearance(
    session: &mut Session,
    ctx: &mut Ctx,
    site: &Site,
    client: Option<IpAddr>,
    rule: String,
    work: &str,
) -> Result<()> {
    let req = session.req_header();
    let security = &site.security;
    let until = client.and_then(|client| security.challenged(client));
    let (Some(client), Some(until)) = (client, until) else {
        return respond(session, 204, &[], "").await;
    };
    let from_the_page = crate::challenge::from_the_page(req);
    let held = (crate::challenge::cookies(req, crate::challenge::COOKIE))
        .find_map(|value| security.cleared(client, value));
    let made = match (from_the_page, held) {
        (true, None) => security.cleared(client, work).map(|_| work),
        _ => None,
    };
    let (status, headers) = match (from_the_page, held, made) {
        (true, Some(_), _) => (204, vec![]),
        (true, None, Some(work)) => {
            let seconds = until.saturating_sub(crate::security::seconds_now());
            let cookie = crate::challenge::set_cookie(work, seconds);
            (204, vec![("Set-Cookie", cookie)])
        }
        _ => (403, vec![]),
    };
    ctx.security = Some((
        if status == 204 {
            "cleared"
        } else {
            "challenged"
        },
        rule,
    ));
    respond(session, status, &headers, "").await
}

/// Answers the page of a site under attack: the work it did, or `check`
/// for whether the browser holds a pass already. 204 if it does, with the
/// pass if it did not before; 403 if not. It is answered whether the site
/// is under attack now or not: a pass is good for its time at every
/// replica, and they do not find themselves under attack at the same
/// moment.
async fn pass(session: &mut Session, ctx: &mut Ctx, site: &Site, work: &str) -> Result<()> {
    let req = session.req_header();
    let subject = ctx.client.map(crate::security::subject);
    let from_the_page = crate::challenge::from_the_page(req);
    let good = |value: &str| subject.and_then(|subject| crate::attack::passes(value, subject));
    let held =
        crate::challenge::cookies(req, crate::attack::COOKIE).any(|value| good(value).is_some());
    let (status, headers) = match (from_the_page, held, good(work)) {
        (true, true, _) => (204, vec![]),
        (true, false, Some(until)) => {
            let seconds = until.saturating_sub(crate::security::seconds_now());
            site.attack.passed();
            (
                204,
                vec![("Set-Cookie", crate::attack::set_cookie(work, seconds))],
            )
        }
        _ => (403, vec![]),
    };
    let what = if status == 204 {
        "passed"
    } else {
        "challenged"
    };
    ctx.security = Some((what, crate::attack::RULE.to_string()));
    respond(session, status, &headers, "").await
}

/// Whether the client holds a pass of its site: its browser did the task.
/// Looked for once a request, and only where it says something: before a
/// task is given, and where a request has to wait for a place.
fn holds_pass(session: &Session, ctx: &mut Ctx) -> bool {
    if let Some(passed) = ctx.passed {
        return passed;
    }
    let holds = || {
        let site = ctx.site.as_ref()?;
        if !site.tasks || !ctx.tls || session.subrequest_ctx.is_some() {
            return None;
        }
        let subject = crate::security::subject(ctx.client?);
        let mut held = crate::challenge::cookies(session.req_header(), crate::attack::COOKIE);
        Some(held.any(|value| crate::attack::passes(value, subject).is_some()))
    };
    let passed = holds().unwrap_or(false);
    ctx.passed = Some(passed);
    passed
}

/// Whether no upstream of the request's route can be asked right now,
/// whoever asks: none is there, or where requests wait for a place
/// (`max_requests`), none has one or others wait already.
fn nobody_to_ask(ctx: &Ctx) -> bool {
    let Some(pool) = &ctx.pool else {
        return false;
    };
    match &pool.gate {
        Some(gate) => gate.crowded(|free| pool.any(free)),
        None => !pool.any(&|_| true),
    }
}

/// Whether a request that is over a limit may be held before it is told
/// so (`delay` of a `rate_limit`). Not one that:
///
/// - brings a body of more than a form's worth, or of a length it does
///   not say: its client is still sending, and the answer to that is one
///   that is waited on after it (`linger`), not before. A form with a
///   password in it is held, and nothing of it is read;
/// - is a call of gRPC, whose client has a deadline and reads the status;
/// - holds a pass of a site under attack: it is a browser's, and what is
///   held there is a person's page;
/// - the proxy asks for itself.
fn may_be_held(session: &mut Session, ctx: &mut Ctx) -> bool {
    session.subrequest_ctx.is_none()
        && (session.is_body_empty() || brings_a_form(session, ctx))
        && !crate::grpc::call(session.req_header())
        && !holds_pass(session, ctx)
}

/// The longest body that a request may bring and be held all the same.
const A_FORM: u64 = 8 * 1024;

/// Whether a request says how long its body is, and it is no longer than
/// a form: what a login sends. Not one of many on a connection of a
/// proxy in front: what is not read of them is taken from the window
/// that all the clients behind that proxy send through.
fn brings_a_form(session: &Session, ctx: &Ctx) -> bool {
    let req = session.req_header();
    if ctx.via_trusted && req.version >= http::Version::HTTP_2 {
        return false;
    }
    let length = |value: &http::HeaderValue| value.to_str().ok()?.trim().parse::<u64>().ok();
    !req.headers.contains_key(http::header::TRANSFER_ENCODING)
        && (req.headers.get(http::header::CONTENT_LENGTH))
            .and_then(length)
            .is_some_and(|length| length <= A_FORM)
}

/// Whether a request is spared the limits that a site has for the time
/// of an attack:
///
/// - Its browser did the task.
/// - It is a browser's for a page of a route with upstreams, or of a path
///   that an auth service is asked about: it is given the task before
///   either is asked. A page that the site makes itself (`php_fastcgi`) is
///   given none, and neither is a file or a redirect, nor what asks to be
///   upgraded: those are counted.
/// - It is for a path where the site asks for a password or a certificate.
///   The access rules answer it themselves, or know the client then, who
///   is given no task and so can hold no pass.
/// - The proxy asks for it itself, to renew what its cache holds: the
///   request it does that for was looked at.
fn spared(session: &Session, ctx: &mut Ctx, site: &Site) -> bool {
    if session.subrequest_ctx.is_some() || holds_pass(session, ctx) {
        return true;
    }
    let req = session.req_header();
    let readings = || path::readings(req.uri.path(), &ctx.loose);
    let page = site.tasks
        && ctx.tls
        && !ctx.grpc
        && !session.is_upgrade_req()
        && crate::attack::asks_for_a_page(req)
        && {
            let route = site.route(req, Reading::Plain(req.uri.path()));
            matches!(route, Some((_, route)) if matches!(route.target, Target::Proxy(_)))
                || !site.access.forward_auth(req, readings()).is_empty()
        };
    page || readings().any(|reading| {
        site.access.needs_login(req, reading) || site.access.needs_cert(req, reading)
    })
}

/// The page with the task of a site under attack, if this request is to
/// do it before it is passed on: a browser's for a page, over HTTPS, of a
/// client that the site knows nothing of. Not one it exempts from its
/// limits, nor one that logged in here or showed a certificate.
///
/// What is not a browser's for a page is never given it, under attack or
/// not: a program can do nothing with a page, and what a page loads comes
/// with the pass of its page. Those wait behind what has a pass, where the
/// route has a queue.
fn task_first(session: &Session, ctx: &mut Ctx) -> Option<String> {
    let site = ctx.site.as_ref()?;
    if !site.tasks {
        return None;
    }
    let site = site.clone();
    let req = session.req_header();
    if ctx.grpc || !crate::attack::asks_for_a_page(req) || !site.attack.on(site.under_attack) {
        return None;
    }
    // Over HTTPS: a pass is a cookie that is kept from other sites.
    if !ctx.tls || session.subrequest_ctx.is_some() {
        return None;
    }
    let subject = crate::security::subject(ctx.client?);
    if ctx.exempt || ctx.logged_in || ctx.client_cert.is_some() || holds_pass(session, ctx) {
        return None;
    }
    site.attack.asked();
    // It was not refused, it was asked to wait: the answer is not held
    // against it, and what was found in the request is, as ever.
    ctx.task = true;
    let rule = crate::attack::RULE.to_string();
    ctx.security.get_or_insert(("challenged", rule));
    let by_hand = crate::challenge::by_hand(req);
    let until = crate::attack::good_until();
    Some(crate::challenge::page(
        crate::challenge::Why::Attack,
        subject,
        until,
        by_hand,
    ))
}

/// Writes the page that does the task: as the answer of a ban, or of a
/// site under attack, which is no refusal but for the moment.
async fn challenge_page(session: &mut Session, status: u16, page: String) -> Result<()> {
    let mut header = ResponseHeader::build(status, Some(5))?;
    for (name, value) in crate::challenge::PAGE_HEADERS {
        header.insert_header(name, value)?;
    }
    header.insert_header("Content-Length", page.len().to_string())?;
    session
        .write_response_header(Box::new(header), false)
        .await?;
    session
        .write_response_body(Some(Bytes::from(page)), true)
        .await
}

/// What `protect` found in a request, kept past the request it was found
/// in.
struct Found {
    refused: bool,
    strike: bool,
    what: &'static str,
    rule: String,
    /// The parameter it was in. A name can be as long as the client likes.
    param: Option<String>,
}

impl Found {
    fn of(hit: crate::security::Hit) -> Found {
        Found {
            refused: hit.refused,
            strike: hit.strike,
            what: hit.what,
            rule: hit.rule.to_string(),
            param: hit.param.map(|p| p.chars().take(64).collect()),
        }
    }

    /// How much it leads to: a refusal more than a strike, a strike more
    /// than a note.
    fn weight(&self) -> u8 {
        1 + u8::from(self.strike) + 2 * u8::from(self.refused)
    }
}

/// Why a request cannot be served for what its path picks: a route, a
/// rewrite, a plugin or a line of `protect`.
const TWO_PAGES: &str = "the path is another page to some servers, which is served otherwise";

/// Whether `holds` for the request under every reading of its path.
fn however_read<'a>(
    req: &'a http::request::Parts,
    loose: &'a Loose,
    holds: impl FnMut(Reading<'a>) -> bool,
) -> bool {
    path::readings(req.uri.path(), loose).all(holds)
}

/// What `pick` picks for the request, if that is the same under every
/// reading of its path.
fn same_however_read<'a, T: PartialEq>(
    req: &'a http::request::Parts,
    loose: &'a Loose,
    pick: impl Fn(Reading<'a>) -> T,
) -> Option<T> {
    let mut readings = path::readings(req.uri.path(), loose);
    let first = pick(readings.next()?);
    readings
        .all(|reading| pick(reading) == first)
        .then_some(first)
}

/// Whether the request is for a path, as it has to be: `/...`, or a whole
/// URL, of which Pingora has taken the path and held the host to `Host`.
/// What else a client may write there (`*`, `x:/admin`, `admin`) Pingora
/// reads as `/` and passes on as written, which some servers then read as
/// the path it holds.
fn asks_for_a_path(req: &RequestHeader) -> bool {
    let target = req.raw_path();
    let begins =
        |with: &[u8]| target.len() >= with.len() && target[..with.len()].eq_ignore_ascii_case(with);
    let as_read = (req.uri.path_and_query()).is_some_and(|read| read.as_str().as_bytes() == target);
    match as_read {
        true => target.starts_with(b"/"),
        false => begins(b"http://") || begins(b"https://"),
    }
}

/// Puts another path in the place of the request's, keeping its query.
fn set_path(req: &mut RequestHeader, path: &str) -> Result<()> {
    let target = match req.uri.query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_string(),
    };
    set_target(req, &target)
}

/// A path with a query, or alone where the query is empty.
fn with_query(path: &str, query: &str) -> String {
    match query {
        "" => path.to_string(),
        query => format!("{path}?{query}"),
    }
}

/// Puts another path and query in the place of the request's. Scheme and
/// authority, which HTTP/2 requests carry, are kept.
fn set_target(req: &mut RequestHeader, target: &str) -> Result<()> {
    let invalid = "the path is not valid";
    let mut parts = req.uri.clone().into_parts();
    parts.path_and_query = Some(target.parse().or_err(HTTPStatus(400), invalid)?);
    let uri = http::Uri::from_parts(parts).or_err(HTTPStatus(400), invalid)?;
    req.set_uri(uri);
    Ok(())
}

/// The host the client asked for: lowercase, without a port.
fn request_host(req: &RequestHeader) -> String {
    crate::config::request_host(req)
}

/// Whether a host, as `request_host` made it, is a name or an address:
/// letters, digits, hyphens, underscores and dots, or the colons of an IPv6
/// address. Anything else is not a host that a site answers for, though a
/// wildcard that only looks at how a name ends would take
/// `evil.example/.shop.example` for one of its own, and pass it on to an
/// application that builds links from it.
fn is_host(host: &str) -> bool {
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Compression of a response, for the requests that get it: what Pingora's
/// own module does, set up when a request turns out to want it and not for
/// every request there is.
#[derive(Default)]
struct Compress {
    /// Pingora's own, which decides whether a response is compressed, says
    /// so in its head, and compresses a body as it comes.
    stream: Option<Box<ResponseCompressionCtx>>,
    /// Whether the head of an answer to the request has passed.
    begun: bool,
    /// Which of `COMPRESSION` the client is given.
    chosen: Option<usize>,
    /// What compresses the body where that is Brotli: the proxy's own.
    /// Pingora's wrote all of a body and never the end of the stream, which
    /// Brotli has: what came out was cut short for whoever read it, and the
    /// decoder that Brotli comes with called it corrupt. Pingora has since
    /// mended that (its b5dea5a, which `crates/` has); this one stays, with
    /// the tests that were written for it.
    brotli: Option<Box<brotli::CompressorWriter<Vec<u8>>>>,
    /// A body that is compressed in one go when all of it is here: what
    /// has come of it so far, and how long its head said it is. See
    /// `WHOLE`.
    whole: Option<(Vec<u8>, usize)>,
}

/// The largest body that is compressed in one go, when its length is known
/// from the start. A body is otherwise compressed as it comes, with a
/// context that is made when the head arrives and lives until the body has
/// ended: some 800 KiB that are touched for Zstandard, whatever the body's
/// size. One response at a time that is nothing, the memory is the same
/// again and again. But the responses of an upstream over HTTP/2 come in
/// together, as do those of upstreams that are slower than the proxy, and
/// then every one of them holds a context: 160 pages of 33 KB under way
/// had the proxy hold 120 MiB where it otherwise held 20, and compress
/// each in twice the time, in memory that no cache had seen.
///
/// So a body of a known length up to this is kept until it is whole,
/// which takes as much memory as it is long, and compressed then: with
/// Zstandard by the worker's own context, which is made once. A client
/// waits no longer for it, since a body whose length an upstream knows
/// follows its head. A longer body, and one that does not say how long it
/// is, is compressed as it comes.
const WHOLE: usize = 256 * 1024;

/// Compresses a whole body with the coding `chosen` of `COMPRESSION`.
/// `None` if that fails, which it does for no input.
fn compressed(chosen: usize, body: &[u8]) -> Option<Bytes> {
    use std::cell::RefCell;
    use std::io::Write;
    thread_local! {
        /// The worker's context for Zstandard, with its tables: the cost
        /// of a context is making it, and a body takes what it needs of it.
        static ZSTD: RefCell<Option<zstd::bulk::Compressor<'static>>> = const { RefCell::new(None) };
    }
    let (algorithm, _, level) = COMPRESSION[chosen];
    match algorithm {
        Algorithm::Zstd => ZSTD.with(|kept| {
            let mut kept = kept.borrow_mut();
            if kept.is_none() {
                *kept = zstd::bulk::Compressor::new(level as i32).ok();
            }
            let out = kept.as_mut()?.compress(body);
            if out.is_err() {
                // Not what the next body is compressed with.
                *kept = None;
            }
            out.ok().map(Bytes::from)
        }),
        Algorithm::Gzip => {
            let out = Vec::with_capacity(body.len() / 3 + 64);
            let mut gzip = flate2::write::GzEncoder::new(out, flate2::Compression::new(level));
            gzip.write_all(body).ok()?;
            gzip.finish().ok().map(Bytes::from)
        }
        Algorithm::Brotli => {
            // As for a body that comes in pieces: a window of 512 KiB.
            let mut out = Vec::with_capacity(body.len() / 4 + 64);
            let params = brotli::enc::BrotliEncoderParams {
                quality: level as i32,
                lgwin: 19,
                size_hint: body.len(),
                ..Default::default()
            };
            brotli::BrotliCompress(&mut &body[..], &mut out, &params).ok()?;
            Some(Bytes::from(out))
        }
        _ => None,
    }
}

/// As `compressed`, and an error where that fails: an answer that is cut
/// short says that something went wrong, an empty one that is said to be
/// whole does not.
fn in_one_go(chosen: Option<usize>, body: &[u8]) -> Result<Bytes> {
    chosen
        .and_then(|chosen| compressed(chosen, body))
        .ok_or_else(|| Error::explain(InternalError, "a body could not be compressed"))
}

struct CompressBuilder;

impl HttpModuleBuilder for CompressBuilder {
    fn init(&self) -> Module {
        Box::new(Compress::default())
    }

    /// After most other filters, as Pingora's own.
    fn order(&self) -> i16 {
        i16::MIN / 2
    }
}

impl HttpModule for Compress {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }

    fn response_header_filter(
        &mut self,
        response: &mut ResponseHeader,
        end_of_stream: bool,
    ) -> Result<()> {
        // A second answer to the one request: the proxy's own, where an
        // upstream failed once its answer had begun, or that of another
        // upstream the request was given to. What compresses takes one
        // answer and panics at a second, and what it has of the first is
        // of no use to this one, which goes out as it is.
        //
        // A head before the answer's own, as 103 with what the page will
        // want, is not that: the answer is still to come.
        let early = response.status.is_informational()
            && response.status != http::StatusCode::SWITCHING_PROTOCOLS;
        if early {
            return Ok(());
        }
        // A part of a response is passed on as it is: it says which bytes
        // of the whole it is, and compressed it would be others.
        if response.status == http::StatusCode::PARTIAL_CONTENT {
            self.begun = true;
            self.stream = None;
            self.brotli = None;
            self.whole = None;
            return Ok(());
        }
        if std::mem::replace(&mut self.begun, true) {
            self.stream = None;
            self.brotli = None;
            self.whole = None;
            return Ok(());
        }
        let Some(compression) = &mut self.stream else {
            return Ok(());
        };
        // How long the body is, which the head no longer says once it
        // says that the body is compressed.
        let length = (response.headers.get(http::header::CONTENT_LENGTH))
            .and_then(|length| length.to_str().ok()?.parse::<usize>().ok());
        let was = response
            .headers
            .contains_key(http::header::CONTENT_ENCODING);
        compression.response_header_filter(response, end_of_stream);
        // Whether it is to be compressed, and with what the client was
        // chosen: Pingora has then said so in the head.
        let coding = response.headers.get(http::header::CONTENT_ENCODING);
        let ours = (self.chosen).filter(|chosen| {
            let name = COMPRESSION[*chosen].1.as_bytes();
            !was && !end_of_stream && coding.is_some_and(|coding| coding.as_bytes() == name)
        });
        match (ours.map(|chosen| COMPRESSION[chosen]), length) {
            (Some(_), Some(length)) if length <= WHOLE => {
                self.whole = Some((Vec::with_capacity(length), length));
                self.stream = None;
            }
            (Some((Algorithm::Brotli, _, level)), _) => {
                // As Pingora's own: pieces of 4 KiB, a window of 512 KiB.
                let writer = brotli::CompressorWriter::new(Vec::new(), 4096, level, 19);
                self.brotli = Some(Box::new(writer));
                self.stream = None;
            }
            _ => {}
        }
        Ok(())
    }

    fn response_body_filter(
        &mut self,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<()> {
        if let Some((whole, length)) = &mut self.whole {
            // No more of it than its head said, as of a body that is not
            // compressed: what is kept is kept in memory, and an
            // application that says a hundred bytes and writes on for
            // ever would have all of that kept.
            let piece = body.as_deref().unwrap_or_default();
            let piece = &piece[..piece.len().min(*length - whole.len())];
            // All of it at once, as a short body often comes: compressed
            // from where it is.
            if end_of_stream && whole.is_empty() && !piece.is_empty() {
                let all = in_one_go(self.chosen, piece)?;
                self.whole = None;
                *body = Some(all);
                return Ok(());
            }
            whole.extend_from_slice(piece);
            // Nothing goes out before the end, and then all of it.
            *body = Some(match end_of_stream {
                true => self.all()?.unwrap_or_default(),
                false => Bytes::new(),
            });
            return Ok(());
        }
        if let Some(brotli) = &mut self.brotli {
            use std::io::Write;
            if let Some(piece) = body.as_ref() {
                (brotli.write_all(piece)).or_err(InternalError, "while compressing with Brotli")?;
            }
            *body = Some(match end_of_stream {
                true => self.ended().unwrap_or_default(),
                false => std::mem::take(brotli.get_mut()).into(),
            });
            return Ok(());
        }
        if let Some(compression) = self.stream.as_mut().filter(|c| c.is_enabled())
            && let Some(compressed) = compression.response_body_filter(body.as_ref(), end_of_stream)
        {
            *body = Some(compressed);
        }
        Ok(())
    }

    /// An answer that ends with trailers, as one from an upstream over
    /// HTTP/2 may: its body has not been said to end, and what is left of
    /// it, which is all of it where it was kept whole, has to go out
    /// before them. Pingora writes what a module returns here in place of
    /// the trailers, so a compressed answer goes on without its trailers:
    /// with them and without the end of its body it was of no use.
    fn response_trailer_filter(
        &mut self,
        _trailers: &mut Option<Box<http::HeaderMap>>,
    ) -> Result<Option<Bytes>> {
        self.rest()
    }

    /// Whatever is left to write when the response is complete.
    fn response_done_filter(&mut self) -> Result<Option<Bytes>> {
        self.rest()
    }
}

impl Compress {
    /// The whole body compressed, once: nothing for a body of which
    /// nothing came, as the answer to a HEAD request has none.
    fn all(&mut self) -> Result<Option<Bytes>> {
        match self.whole.take() {
            Some((whole, _)) if !whole.is_empty() => in_one_go(self.chosen, &whole).map(Some),
            _ => Ok(None),
        }
    }

    /// What is left to write of a body whose end was not said with its
    /// last piece, once: nothing where none is being compressed.
    fn rest(&mut self) -> Result<Option<Bytes>> {
        if self.whole.is_some() {
            return self.all();
        }
        if self.brotli.is_some() {
            return Ok(self.ended());
        }
        let compression = self.stream.take().filter(|c| c.is_enabled());
        Ok(compression.and_then(|mut c| c.response_body_filter(None, true)))
    }

    /// What is left of a body compressed with Brotli, with the end of its
    /// stream, which is written when the writer is given up.
    fn ended(&mut self) -> Option<Bytes> {
        Some(self.brotli.take()?.into_inner().into())
    }
}

/// Has the response to the session's request compressed, if its client
/// takes that, or left as it is.
pub fn set_compression(session: &mut Session, on: bool) {
    let (stream, chosen) = match on {
        true => compression(session),
        false => (None, None),
    };
    if let Some(module) = session.downstream_modules_ctx.get_mut::<Compress>() {
        module.stream = stream;
        module.chosen = chosen;
    }
}

/// What compresses the response to the session's request for its client,
/// and which of `COMPRESSION` that is: the first of ours that the client
/// takes; none, and the response is left as it is.
fn compression(session: &Session) -> (Option<Box<ResponseCompressionCtx>>, Option<usize>) {
    let request = session.downstream_session.req_header();
    let headers = request.headers.get_all(http::header::ACCEPT_ENCODING);
    // In place: a request has one such header, seldom two.
    let headers: smallvec::SmallVec<[&str; 2]> =
        headers.iter().filter_map(|h| h.to_str().ok()).collect();
    compression_taking(&headers)
}

/// As `compression`, for a client that takes what `headers` say.
fn compression_taking(headers: &[&str]) -> (Option<Box<ResponseCompressionCtx>>, Option<usize>) {
    let mut compression = Box::new(ResponseCompressionCtx::new(0, false, false));
    for (algorithm, _, level) in COMPRESSION {
        compression.adjust_algorithm_level(algorithm, level);
    }
    let chosen = COMPRESSION
        .iter()
        .position(|(_, name, _)| accepts(headers, name));
    if let Some(chosen) = chosen {
        // Pingora compresses with the first coding a request names,
        // whatever it costs and whatever the client said of it: so it
        // is told the one that was chosen here, not shown the request.
        compression.accept_only(COMPRESSION[chosen].0);
    }
    (Some(compression), chosen)
}

/// Has the response to the session's request compressed as it comes from
/// the upstream, before the cache keeps it: what is kept is kept
/// compressed, in the one coding the client is told apart by
/// (`cache::coding`), and is served as it is kept, without being compressed
/// again for every client that is given it.
///
/// It is compressed on its way to the client as well, where it was not
/// before: a page kept before the site compressed, which says nothing of
/// codings, and the proxy's own answers. One that is compressed already
/// is passed on as it is.
///
/// A request for a part is for the page as it is (`cache::coding`): its
/// page is fetched and kept as for a client that takes no coding.
fn compress_before_the_cache(session: &mut Session) {
    let (stream, chosen) = match session
        .req_header()
        .headers
        .contains_key(http::header::RANGE)
    {
        true => compression_taking(&[]),
        false => compression(session),
    };
    if let Some(up) = session.upstream_modules_ctx.get_mut::<Compress>() {
        up.stream = stream;
        up.chosen = chosen;
    }
}

/// Why a request failed, in a few words: the kind of error and what the
/// code that raised it had to say, without the layers added on the way up.
pub(crate) fn reason(e: &Error) -> String {
    let mut root = e;
    while let Some(inner) = root
        .cause
        .as_ref()
        .and_then(|c| c.downcast_ref::<Box<Error>>())
    {
        root = inner;
    }
    let detail = match (&root.context, &root.cause) {
        (Some(context), Some(cause)) => Some(format!("{} ({cause})", context.as_str())),
        (Some(context), None) => Some(context.as_str().to_string()),
        (None, Some(cause)) => Some(cause.to_string()),
        (None, None) => None,
    };
    match (root.etype(), detail) {
        // The status is in the log line already.
        (HTTPStatus(_), Some(detail)) => detail,
        (kind, Some(detail)) => format!("{}: {detail}", kind.as_str()),
        (kind, None) => kind.as_str().to_string(),
    }
}

/// How loudly a failed request is logged. A client that misbehaves or goes
/// away is business as usual; an upstream that fails deserves a look; and
/// anything else is a fault of the proxy.
fn severity(e: &Error, status: u16) -> log::Level {
    let client_error = |code: &u16| (400..500).contains(code);
    if *e.esource() == ErrorSource::Downstream
        || client_error(&status)
        || matches!(e.root_etype(), HTTPStatus(code) if client_error(code))
    {
        log::Level::Info
    } else if *e.esource() == ErrorSource::Upstream || status == 502 || status == 504 {
        log::Level::Warn
    } else {
        log::Level::Error
    }
}

/// Whether a request failed only in that its client left before its answer
/// was over: it hung up, or let go of the request (an HTTP/2 stream reset
/// with NO_ERROR or CANCEL, an HTTP/3 request stopped), as a browser does
/// when its user goes to another page. Nothing went wrong then: nginx logs
/// such a request with the status it was given, HAProxy and Envoy with a
/// code that says the client ended it.
///
/// A client that resets a stream for another reason, a protocol error say,
/// is not only leaving: it says something was wrong.
///
/// Over HTTP/3 the session tells which it was where it finds out
/// (`http3::let_go`): a client that only let go is a `ConnectionClosed`.
fn left_by_client(e: &Error) -> bool {
    *e.esource() == ErrorSource::Downstream && let_go(e)
}

/// Whether `e`, of the client's side, says that the client let go: as
/// `left_by_client`, for an error not marked as the client's, such as one
/// that Pingora passes over (`suppress_proxy_warn_log`).
fn let_go(e: &Error) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof};
    let mut root = e;
    while let Some(inner) = (root.cause.as_ref()).and_then(|c| c.downcast_ref::<Box<Error>>()) {
        root = inner;
    }
    if *root.etype() == ConnectionClosed {
        return true;
    }
    let hung_up = |io: &std::io::Error| {
        matches!(
            io.kind(),
            BrokenPipe | ConnectionReset | ConnectionAborted | UnexpectedEof
        )
    };
    let let_go =
        |reason: h2::Reason| reason == h2::Reason::NO_ERROR || reason == h2::Reason::CANCEL;
    // Pingora says that an HTTP/2 client reset the stream in words only,
    // with the reason that it gave, whether it was found waiting or
    // writing.
    let said =
        (root.context.as_ref()).and_then(|c| c.as_str().strip_prefix("Client closed H2, reason: "));
    if let Some(said) = said {
        return [h2::Reason::NO_ERROR, h2::Reason::CANCEL]
            .into_iter()
            .any(|reason| reason.to_string() == said);
    }
    let Some(cause) = root.cause.as_ref() else {
        return false;
    };
    if let Some(io) = cause.downcast_ref::<std::io::Error>() {
        return hung_up(io);
    }
    if let Some(said) = cause.downcast_ref::<h2::Error>() {
        return match (said.get_io(), said.reason()) {
            (Some(io), _) => hung_up(io),
            (None, Some(reason)) => said.is_remote() && let_go(reason),
            (None, None) => false,
        };
    }
    false
}

/// Whether an upstream over HTTP/2 has said that it did not look at the
/// request that failed: by refusing its stream, or by closing the
/// connection in good order with this request beyond the last it took.
fn unseen(e: &Error) -> bool {
    let mut root = e;
    while let Some(inner) = (root.cause.as_ref()).and_then(|c| c.downcast_ref::<Box<Error>>()) {
        root = inner;
    }
    let said = (root.cause.as_ref()).and_then(|cause| cause.downcast_ref::<h2::Error>());
    said.is_some_and(|said| {
        let left = said.is_go_away() && said.reason() == Some(h2::Reason::NO_ERROR);
        let refused = said.is_reset() && said.reason() == Some(h2::Reason::REFUSED_STREAM);
        said.is_remote() && (left || refused)
    })
}

/// Whether the client of the request that is answered now has some of it
/// still to send: its body was not read to the end, and is not known to
/// have arrived whole. A connection over HTTP/1 that is closed after such
/// an answer is one whose client is waited on (`linger`).
fn still_sending(session: &mut Session) -> bool {
    // A WebSocket's bytes are no request's body, and it ends otherwise.
    if session.is_body_done() || session.was_upgraded() {
        return false;
    }
    let declared = (session.req_header().headers)
        .get(http::header::CONTENT_LENGTH)
        .and_then(|length| length.to_str().ok()?.trim().parse::<usize>().ok());
    match (declared, crate::head::beyond()) {
        // All of it is here, read or not: nothing more comes for it.
        (Some(declared), Some(came)) => came < declared,
        _ => true,
    }
}

/// What ends the fetch of a page that the cache has given up, for a client
/// that has had all it is to have of it (`upstream_response_body_filter`).
const GIVEN_UP: &str = "the rest of a page that nobody reads";

fn given_up(e: &Error) -> bool {
    let mut at = Some(e);
    while let Some(e) = at {
        if e.context
            .as_ref()
            .is_some_and(|said| said.as_str() == GIVEN_UP)
        {
            return true;
        }
        at = (e.cause.as_ref()).and_then(|cause| cause.downcast_ref::<Box<Error>>().map(|e| &**e));
    }
    false
}

/// The address at the other end of the connection.
/// The path and query as asked for, kept where a line of Apache's says
/// them, and the request is about to be changed.
fn asked_uri(req: &RequestHeader) -> Option<String> {
    match crate::logger::shape() {
        crate::logger::Shape::Common { .. } => {
            (req.uri.path_and_query()).map(|asked| asked.to_string())
        }
        crate::logger::Shape::Fields => None,
    }
}

/// A version of HTTP as the request line of Apache's log has it.
pub fn version_text(version: http::Version) -> &'static str {
    match version {
        http::Version::HTTP_09 => "HTTP/0.9",
        http::Version::HTTP_10 => "HTTP/1.0",
        http::Version::HTTP_2 => "HTTP/2.0",
        http::Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

/// The address of the connection's other end, as the address it is
/// (`client::canonical`): what `X-Forwarded-For` is given, and what the
/// client is found from.
fn peer_ip(session: &Session) -> Option<IpAddr> {
    session
        .client_addr()
        .and_then(|a| a.as_inet())
        .map(|a| crate::client::canonical(a.ip()))
}

/// What the request's placeholders are filled in from.
fn facts<'a>(session: &'a Session, ctx: &'a Ctx) -> crate::placeholders::Facts<'a> {
    crate::placeholders::Facts {
        req: session.req_header(),
        host: &ctx.host,
        tls: ctx.tls,
        peer: session.client_addr().and_then(|a| a.as_inet()).copied(),
        client: ctx.client,
        server_port: local_port(session),
        digest: (session.digest()).and_then(|digest| digest.ssl_digest.as_deref()),
        client_subject: ctx.client_cert.as_deref(),
        fingerprint: fingerprint(session, ctx),
        request_id: &ctx.request_id,
    }
}

/// What the client's opening message of TLS looked like, where the config
/// asks for it (`crate::hello`). A request that came through a trusted
/// proxy has none: the connection is that proxy's, and so is what it looks
/// like, for every client behind it.
fn fingerprint(session: &Session, ctx: &Ctx) -> Option<u64> {
    if ctx.via_trusted {
        return None;
    }
    let digest = session.digest()?.socket_digest.as_ref()?;
    digest.hello.get().copied()
}

fn local_port(session: &Session) -> u16 {
    session
        .server_addr()
        .and_then(|a| a.as_inet())
        .map_or(0, |a| a.port())
}

impl ProxyHttp for Proxy {
    type CTX = Ctx;

    fn new_ctx(&self) -> Ctx {
        Ctx {
            start: Instant::now(),
            host: String::new(),
            client: None,
            via_trusted: false,
            tls: false,
            pool: None,
            header_up: None,
            upstream: None,
            trying: None,
            failed: Vec::new(),
            tries: 0,
            mirrored: false,
            mirrors: Vec::new(),
            body_bytes: 0,
            body_from: None,
            body_this_try: 0,
            grpc: false,
            stream: false,
            messages: Default::default(),
            grpc_status: None,
            meant: None,
            in_flight: None,
            place: None,
            queued: None,
            stats: None,
            asked_path: None,
            asked_uri: None,
            quiet: false,
            turned_away: false,
            theirs: false,
            user: None,
            exempt: false,
            logged_in: false,
            passed: None,
            task: false,
            request_id: Default::default(),
            peer: None,
            watched: None,
            asked: false,
            refused_seen: false,
            refused_with_others: false,
            cleared: None,
            security: None,
            param: None,
            in_body: false,
            found: None,
            found_in_path: false,
            carried: false,
            event_stream: false,
            left_while_kept: Default::default(),
            client_cert: None,
            no_client_cert: None,
            plugged: Vec::new(),
            site: None,
            pages: None,
            robots_while_down: false,
            replaced: None,
            replacing: false,
            cut: false,
            certs: false,
            loose: Loose::default(),
            policy: None,
            late: None,
            personal: false,
            not_modified: false,
            upstream_closes: false,
            filling: false,
            stale_while_renewed: false,
            unasked: false,
            held: false,
            canary: false,
            stick: None,
            cache: None,
            trace: None,
        }
    }

    /// Compression, for the answers that are kept compressed: switched on
    /// per request, for the routes that keep them.
    fn init_upstream_modules(&self, modules: &mut HttpModules) {
        modules.add_module(Box::new(CompressBuilder));
    }

    fn init_downstream_modules(&self, modules: &mut HttpModules) {
        // Switched on per request, for the sites that compress.
        modules.add_module(Box::new(CompressBuilder));
        // Only a build with plugins pays for what they may ask for.
        if !plugin::directive_names().is_empty() {
            modules.add_module(Box::new(plugin::ResponseHeadersBuilder));
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Ctx) -> Result<bool> {
        crate::drain::busy();
        session.set_read_timeout(Some(CLIENT_STALL));
        session.set_write_timeout(Some(CLIENT_STALL));
        // A head is held to its size as its bytes arrive (`head`). But
        // the first bytes of one that a client sent right behind another
        // request arrived with that one, and were not counted for this:
        // some four kilobytes at most, by which a head could be over the
        // limit. So the size of the head as it was read is looked at here
        // as well, and the limit is the same wherever a request stands.
        let head = (session.as_downstream().as_http1()).map(|h1| h1.get_headers_raw_bytes().len());
        if head.is_some_and(|head| head > crate::head::LARGEST) {
            session.set_keepalive(None);
            refuse(session, ctx, 431, &[], "").await?;
            return Ok(true);
        }

        ctx.grpc = crate::grpc::call(session.req_header());
        let port = local_port(session);
        ctx.host = request_host(session.req_header());
        // Over HTTP/1.1 a request names its host (RFC 9112, section 3.2):
        // one that does not is not given to the site that answers for the
        // whole port. HTTP/1.0 has no `Host` to ask for, but a target
        // written in full (`GET http://name/`) names a host too, and the
        // upstream is sent a `Host` made of it: with a `Host` the two say
        // the same and the `Host` is looked at here, without one nothing
        // was.
        let unnamed = ctx.host.is_empty() && {
            let req = session.req_header();
            let target = req.raw_path();
            req.version == http::Version::HTTP_11
                || !(target.starts_with(b"/")
                    || target == b"*"
                    || req.method == http::Method::CONNECT)
        };
        if unnamed || !is_host(&ctx.host) || !crate::config::host_written_well(session.req_header())
        {
            ctx.host = String::new();
            refuse(session, ctx, 400, &[], "Bad request\n").await?;
            return Ok(true);
        }
        // Held, not cloned, for the first steps: a clone would have every
        // worker count the same snapshot up and down on every request. It
        // is held over no wait. arc-swap has a few places on each thread for
        // loads like this one, and a snapshot held over a wait that a client
        // or a service can draw out would keep one taken, so that every load
        // on that thread, of anything, counted shared memory up and down.
        let mut runtime = self.state.runtime.load();
        ctx.tls = runtime.router.is_tls(port);
        ctx.peer = peer_ip(session);
        if let Some(peer) = ctx.peer {
            // Read part by part: what a trusted proxy wrote at the end of
            // a line stands, whatever the client put before it. A line
            // left out whole for one bad byte would take the proxy's own
            // entry with it, and the proxy would pass for the client.
            let forwarded = &session.req_header().headers;
            let forwarded = forwarded.get_all(&names::FORWARDED_FOR);
            let forwarded: Vec<_> = (forwarded.iter())
                .map(|v| String::from_utf8_lossy(v.as_bytes()))
                .collect();
            let (client, via_trusted) = crate::client::resolve(
                peer,
                forwarded.iter().map(|v| &**v),
                &runtime.config.global.trusted_proxies,
            );
            ctx.client = Some(client);
            ctx.via_trusted = via_trusted;
        }

        // ACME validation requests are answered for any host, before routing,
        // so that a site that redirects everything still validates.
        let path = session.req_header().uri.path();
        if path.starts_with(acme::CHALLENGE_PATH) {
            // The storage may be asked over the network, and the answer
            // waits for its client: over that, the same snapshot is held by
            // a count of its own.
            runtime = arc_swap::Guard::from_inner(arc_swap::Guard::into_inner(runtime));
            if let Some(body) = acme::challenge_response(self.state.storage.as_ref(), path).await {
                respond(session, 200, &[], body).await?;
                return Ok(true);
            }
        }

        metrics::IN_FLIGHT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let found = runtime.router.lookup(port, &ctx.host);
        ctx.stats = Some(match &found {
            Lookup::Site(site) => site.stats.clone(),
            _ => self.no_site.clone(),
        });
        let site = match found {
            Lookup::Site(site) => site,
            Lookup::RedirectHttps { port } => {
                let uri = &session.req_header().uri;
                let path = uri.path_and_query().map_or("/", |p| p.as_str());
                let location = if port == 443 {
                    format!("https://{}{path}", ctx.host)
                } else {
                    format!("https://{}:{port}{path}", ctx.host)
                };
                drop(runtime);
                respond(session, 308, &[("Location", location)], "").await?;
                return Ok(true);
            }
            Lookup::NotFound => {
                drop(runtime);
                refuse(
                    session,
                    ctx,
                    404,
                    &[],
                    "No site is configured for this host\n",
                )
                .await?;
                return Ok(true);
            }
        };
        // A site served over TLS 1.3 alone, asked for on a connection of
        // TLS 1.2: one made for another site's name, or by a client that
        // offered TLS 1.3 and settled for less. Its certificate keeps most
        // such clients out of the handshake (`tls::store`). Before anything
        // of the site is answered, its pages too.
        if site.tls13_only
            && (session.digest())
                .and_then(|digest| digest.ssl_digest.as_ref())
                .is_some_and(|tls| tls.version != "TLSv1_3")
        {
            drop(runtime);
            refuse(session, ctx, 421, &[], "Misdirected request\n").await?;
            return Ok(true);
        }
        // Its pages, for every refusal from here on.
        ctx.pages = runtime.pages.load().get(site.index).cloned();
        // And its trace, which what serves it is told of as an upstream
        // is. What a client that is not trusted says it is part of is
        // linked to, and nothing of it is passed on.
        let sample = (runtime.config.sites.get(site.index)).and_then(|site| site.tracing);
        if let (Some(tracing), Some(sample)) = (&runtime.config.global.tracing, sample) {
            let trust = (tracing.trust.as_ref()).unwrap_or(&runtime.config.global.trusted_proxies);
            let trusted = ctx
                .peer
                .is_some_and(|peer| trust.iter().any(|net| net.contains(peer.to_canonical())));
            let req = session.req_header_mut();
            let trace =
                crate::trace::Trace::begin(&req.headers, trusted, sample, ctx.start.elapsed());
            req.insert_header(crate::trace::TRACEPARENT, trace.traceparent(&trace.span))?;
            // Nor what it says in the headers of other kinds of tracing,
            // by which an upstream that reads them would join its trace.
            if !trusted {
                req.remove_header(crate::trace::TRACESTATE);
                let b3 = |name: &&http::HeaderName| {
                    name.as_str() == "b3" || name.as_str().starts_with("x-b3-")
                };
                if req.headers.keys().any(|name| b3(&name)) {
                    let others: Vec<http::HeaderName> =
                        req.headers.keys().filter(b3).cloned().collect();
                    for name in others {
                        req.remove_header(&name);
                    }
                }
            }
            ctx.trace = Some(Box::new(trace));
        }
        // The last of what the snapshot is asked, before what follows waits
        // for anything: an upload read through, a login checked, an auth
        // service, a plugin, a file, PHP or a tunnel served whole.
        let asks_certs = runtime.router.asks_certs;
        drop(runtime);

        // Not a gRPC call, whatever its client says it accepts: the
        // messages of a call say for themselves whether they are compressed.
        if site.compress && !ctx.grpc {
            set_compression(session, true);
        }

        // A client that is refused is told nothing about why; the log is.
        let guarded = site.security.subject(ctx.client);
        // A client with no address is no exempt one: it may be anyone.
        let exempt = site.security.exempts(ctx.client);
        ctx.exempt = exempt;
        // A browser at a banned address may show it is not the one that was
        // banned, over HTTPS, where its cookie can be kept from other sites.
        let req = session.req_header();
        if ctx.tls
            && req.uri.path() == crate::challenge::PATH
            && let Some(rule) = site.security.challenges()
        {
            // Asked by a page elsewhere whether it may send the work, the
            // upstream is not asked: nobody may.
            let work = req.headers.get(crate::challenge::HEADER);
            if req.method == http::Method::OPTIONS {
                ctx.security = Some(("challenged", rule.to_string()));
                refuse(session, ctx, 403, &[], "Forbidden\n").await?;
                return Ok(true);
            }
            if req.method == http::Method::POST
                && let Some(work) = work
            {
                let rule = rule.to_string();
                let work = work.to_str().unwrap_or_default().to_string();
                Box::pin(clearance(session, ctx, &site, guarded, rule, &work)).await?;
                return Ok(true);
            }
        }
        // Not in a box of its own: every request comes this way, and this
        // filter's future is part of the request's, not a box by itself.
        let ban_seen = match turned_away(session, ctx, &site, guarded).await? {
            Banned::Answered => return Ok(true),
            Banned::Counted => true,
            Banned::Not => false,
        };
        // A browser that asks a site under attack shows that it is one, to
        // be known in its queue: its page sends the work the same way,
        // under another name. A banned client has been turned away by now.
        let req = session.req_header();
        if ctx.tls && req.uri.path() == crate::challenge::PATH && site.tasks {
            // Asked by a page elsewhere whether it may send the work, the
            // upstream is not asked: nobody may.
            if req.method == http::Method::OPTIONS {
                ctx.security = Some(("challenged", crate::attack::RULE.to_string()));
                refuse(session, ctx, 403, &[], "Forbidden\n").await?;
                return Ok(true);
            }
            if req.method == http::Method::POST
                && let Some(work) = req.headers.get(crate::attack::HEADER)
            {
                let work = work.to_str().unwrap_or_default().to_string();
                pass(session, ctx, &site, &work).await?;
                return Ok(true);
            }
        }
        // A method is a word in capitals, as every client sends it. One
        // that is not would pass a rule for `POST` as `post`, on its way to
        // an application that takes the two for the same. And TRACE has an
        // upstream say back what it was sent, with what the proxy added for
        // the upstream's eyes: a key from `header_up`, a certificate, what
        // an auth service said.
        let method = session.req_header().method.as_str();
        let word = !method.is_empty()
            && method.len() <= 32
            && method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-');
        let trace = method == "TRACE";
        if !word || trace {
            ctx.no_client_cert = Some("the method is not one to pass on".to_string());
            let status = if word { 405 } else { 400 };
            let said = if word {
                "Method not allowed\n"
            } else {
                "Bad request\n"
            };
            refuse(session, ctx, status, &[], said).await?;
            return Ok(true);
        }
        ctx.site = Some(site.clone());

        // How the path is read: as it stands once `.` and `..` are resolved,
        // and as loosely as a server might read it, see `path`. One that
        // cannot be read is not served, but `protect` gets to see it first.
        let req = session.req_header();
        let read = match asks_for_a_path(req) {
            true => path::plain(req.uri.path()),
            false => Err(Unreadable::NoPath),
        };
        let read = read.and_then(|plain| {
            let loose = match site.goes_by_path() {
                true => path::loose(&plain)?,
                false => Loose::default(),
            };
            Ok((plain, loose))
        });
        let mut unreadable = read.as_ref().err().map(|unreadable| unreadable.why());
        ctx.policy = match &read {
            Ok((plain, loose)) => {
                let policy = site
                    .security
                    .policy_however_read(req, path::readings(plain, loose));
                // A line of `protect` for one reading and not the other.
                policy.unwrap_or_else(|()| {
                    unreadable = Some(TWO_PAGES);
                    site.security.policy_anywhere(req)
                })
            }
            Err(_) => site.security.policy_anywhere(req),
        };
        // What the client sent is looked at before anything changes it.
        let mut hit = ctx
            .policy
            .and_then(|policy| (site.security).inspect_under(req, policy, exempt, guarded))
            .map(Found::of);
        // And as it is passed on, where that is not what was sent: what its
        // dots led around is asked for all the same.
        if let (Some(policy), Ok((plain, _))) = (ctx.policy, &read)
            && plain.as_ref() != req.uri.path()
            && !hit.as_ref().is_some_and(|found| found.refused)
            && let Ok(passed_on) = plain.parse::<http::Uri>()
        {
            let seen = hit.as_ref().map(|found| found.rule.as_str());
            let later = site
                .security
                .inspect_uri(&passed_on, policy, exempt, seen)
                .map(Found::of);
            // Whichever leads to more.
            let more = |found: &Option<Found>| found.as_ref().map_or(0, Found::weight);
            if more(&later) > more(&hit) {
                hit = later;
            }
        }
        if let Some(found) = hit {
            let Found {
                refused,
                strike,
                what,
                rule,
                param,
            } = found;
            ctx.found = Some(strike);
            // A refusal that does not strike is one of a value seen lately.
            ctx.refused_seen = refused && !strike;
            ctx.found_in_path = matches!(
                rule.as_str(),
                "scanner_path" | "path_traversal" | "null_byte"
            );
            // A ban that is only counted is the bigger news.
            if refused || ctx.security.is_none() {
                ctx.security = Some((what, rule));
                ctx.param = param;
            }
            if refused {
                refuse(session, ctx, 403, &[], "Forbidden\n").await?;
                return Ok(true);
            }
        }
        if let Some(why) = unreadable {
            ctx.no_client_cert = Some(why.to_string());
            refuse(session, ctx, 400, &[], "Bad request\n").await?;
            return Ok(true);
        }
        if let Ok((plain, loose)) = read {
            // What is passed on is what was read: without the dots, from
            // one slash, and as a path where the client sent a whole URL.
            let as_read = (req.uri.path_and_query())
                .is_some_and(|read| read.as_str().as_bytes() == req.raw_path());
            let changed = (!as_read || plain != req.uri.path()).then(|| plain.into_owned());
            ctx.loose = loose;
            if let Some(plain) = changed {
                ctx.asked_path = Some(req.uri.path().to_string());
                ctx.asked_uri = asked_uri(req);
                set_path(session.req_header_mut(), &plain)?;
            }
        }
        // A request has no line in the log only where its path, however it
        // is read, is one that has none: a path that only some read so
        // cannot hide what it asks for.
        let req = session.req_header();
        ctx.quiet = however_read(req, &ctx.loose, |reading| site.quiet(req, reading));

        // Rewrites come first, so everything below, access rules included,
        // sees the path that is actually served.
        let req = session.req_header();
        let Some(rewrite) = same_however_read(req, &ctx.loose, |r| site.rewrite(req, r)) else {
            ctx.no_client_cert = Some(TWO_PAGES.to_string());
            refuse(session, ctx, 400, &[], "Bad request\n").await?;
            return Ok(true);
        };
        let to = match rewrite {
            Some(_) => site.rewritten(req, &facts(session, ctx)),
            None => None,
        };
        if let Some(to) = to {
            ctx.asked_path
                .get_or_insert_with(|| req.uri.path().to_string());
            if ctx.asked_uri.is_none() {
                ctx.asked_uri = asked_uri(req);
            }
            set_target(session.req_header_mut(), &to)?;
            // The new path is read like the one that was asked for.
            let req = session.req_header();
            let read = path::plain(req.uri.path()).and_then(|plain| {
                let loose = path::loose(&plain)?;
                Ok((plain.into_owned(), loose))
            });
            match read {
                Ok((plain, loose)) => {
                    ctx.loose = loose;
                    if plain != req.uri.path() {
                        set_path(session.req_header_mut(), &plain)?;
                    }
                }
                Err(unreadable) => {
                    ctx.no_client_cert = Some(unreadable.why().to_string());
                    refuse(session, ctx, 400, &[], "Bad request\n").await?;
                    return Ok(true);
                }
            }
        }

        // A connection whose address could not be read, reset before it was
        // asked, may be from a client that is banned or over its limit:
        // where a rule that goes by the address could refuse it, it is.
        if ctx.client.is_none()
            && (site.security).refuses_by_address(session.req_header(), &ctx.loose)
        {
            ctx.security = Some(("refused", "its address could not be read".into()));
            refuse(session, ctx, 403, &[], "Forbidden\n").await?;
            return Ok(true);
        }

        // The limits for the time of an attack count what comes without a
        // pass and is not given the task: what is not asked to show that
        // it is a browser is held to what its kind may ask.
        let attacked = guarded.is_some()
            && site.security.limits_under_attack()
            && site.attack.on(site.under_attack)
            && !spared(session, ctx, &site);
        // Before the access rules, so that guessing passwords is limited.
        if let Some(client) = guarded
            && let Some(hit) = (site.security).limited_however_read(
                session.req_header(),
                &ctx.loose,
                client,
                fingerprint(session, ctx),
                attacked,
            )
        {
            // A ban that is only counted is the bigger news.
            ctx.security.get_or_insert((hit.what, hit.rule.to_string()));
            if hit.refused {
                ctx.security = Some((hit.what, hit.rule.to_string()));
                ctx.refused_with_others = hit.shared;
                // Held for a while first, where the limit says so: what
                // asks again as soon as it is answered then asks that much
                // less often. Within bounds, see `crate::delay`.
                if let Some(time) = hit.delay
                    && may_be_held(session, ctx)
                {
                    let alone = !matches!(
                        session.as_downstream(),
                        ServerSession::H2(_) | ServerSession::Custom(_)
                    );
                    let whose = crate::security::subject(client);
                    // Boxed: every request carries what this function
                    // may come to wait on, and few wait here.
                    let held = Box::pin(async {
                        tokio::select! {
                            biased;
                            ended = crate::delay::hold(whose, time) => Some(ended),
                            // Nobody is waiting for the answer any more.
                            () = client_left(session) => None,
                        }
                    });
                    // Refused, whether it waits to be told or not.
                    ctx.held = true;
                    let Some(ended) = held.await else {
                        return Err(Error::explain(
                            ConnectionClosed,
                            "client left while its request was held over a limit",
                        )
                        .into_down());
                    };
                    // Room was needed, or the proxy stops: the connection
                    // goes with the answer, and its file with it.
                    if ended == crate::delay::Ended::Asked && alone {
                        session.leave_after_answer();
                    }
                }
                refuse(session, ctx, 429, &[], "Too many requests\n").await?;
                return Ok(true);
            }
        }

        // Where the site reads bodies, this one is read whole before anyone
        // else gets it. The session keeps it for whoever does. A client
        // over its limit is refused first: its body is not waited for.
        if !session.is_body_empty()
            && let Some(reading) =
                (site.security).reads_body_under(session.req_header(), ctx.policy)
        {
            // Before the route is known, and so whether it carries calls:
            // what is read here is short, and is no stream whatever it is,
            // so it keeps the pace of a body. A gRPC call is a stream, which
            // may wait for an answer before it ends: it is not waited for,
            // and where that is refused, it is at once. That it is a call
            // is the client's word, by the type it says, to any route and
            // any application: it is looked at as it passes, as any body
            // that was not waited for.
            let from = paced(ctx).then(Instant::now);
            let unsaid = if crate::grpc::call(session.req_header()) {
                Unsaid::Left
            } else if (ctx.policy)
                .is_some_and(|policy| site.security.refuses_unread(policy, exempt))
            {
                Unsaid::Refused
            } else {
                Unsaid::Read
            };
            let body = Box::pin(read_body(session, from, unsaid)).await?;
            let found = body.as_deref().map(|body| reading.inspect(body));
            // One that did not say how long it is and was not waited for
            // has not ended yet, or is longer than is read: which, shows
            // as it passes. It is looked at then, and found then: but for
            // one that is refused for not being read, or for the coding it
            // says it is in, which is refused here and now, whatever is in
            // it.
            let said = (session.req_header().headers).contains_key(http::header::CONTENT_LENGTH);
            let refused_unseen = ctx.policy.is_none_or(|policy| {
                site.security.refuses_unread(policy, exempt)
                    || (reading.coded && site.security.refuses_coded(policy, exempt))
            });
            let late = body.is_none() && !said && !refused_unseen;
            if late {
                ctx.late = Some(Late {
                    reading: reading.clone(),
                    site: site.clone(),
                    exempt,
                    held: Vec::new(),
                    long: false,
                    coded: reading.coded,
                });
            }
            // A body that cannot be read is noted whatever its type, and
            // refused where that is asked for: what is past what was read
            // could be anything.
            let hit = ctx
                .policy
                .filter(|_| !late)
                .and_then(|policy| {
                    let coded = reading.coded;
                    (site.security).inspect_body_under(policy, found.as_ref(), coded, exempt)
                })
                .map(|hit| {
                    let param = hit.param.map(|p| p.chars().take(64).collect::<String>());
                    (hit.refused, hit.strike, hit.what, hit.rule, param)
                });
            if let Some((refused, strike, what, rule, param)) = hit {
                ctx.found = Some(strike || ctx.found == Some(true));
                if refused || ctx.security.is_none() {
                    ctx.security = Some((what, rule.to_string()));
                    ctx.param = param;
                    ctx.in_body = true;
                }
                if refused {
                    // A body that was not read is not waited for either.
                    if body.is_none() {
                        session.set_keepalive(None);
                    }
                    refuse(session, ctx, 403, &[], "Forbidden\n").await?;
                    return Ok(true);
                }
            }
        }

        // The access rules hold for a path however it is read: a request
        // has to pass them under each reading.
        let req = session.req_header();
        if !however_read(req, &ctx.loose, |r| {
            site.access.address_allowed(req, r, ctx.client)
        }) {
            if ctx.client.is_none() {
                ctx.security = Some(("refused", "its address could not be read".into()));
            }
            refuse(session, ctx, 403, &[], "Forbidden\n").await?;
            return Ok(true);
        }
        // A site down for maintenance answers so, but to the clients it
        // lets through, and for `/robots.txt`: a search engine that is
        // told 503 there stops reading the whole site.
        if crate::pages::is_down(&site.name)
            && let Some(pages) = ctx.pages.clone()
            && let Some((page, retry_after)) = pages.down_for(ctx.client)
        {
            let req = session.req_header();
            // To be read, and nothing else: no other method, and no query,
            // which an application may route by on any path.
            let robots = req.uri.path() == "/robots.txt"
                && req.uri.query().is_none()
                && matches!(req.method, http::Method::GET | http::Method::HEAD);
            if robots {
                ctx.robots_while_down = true;
            } else if ctx.grpc {
                let wait = retry_after.map(|seconds| ("Retry-After", seconds.to_string()));
                let wait: Vec<_> = wait.into_iter().collect();
                refuse(session, ctx, 503, &wait, "Down for maintenance\n").await?;
                return Ok(true);
            } else {
                Box::pin(crate::pages::down(
                    session,
                    page,
                    retry_after,
                    ctx.trace_id(),
                ))
                .await?;
                return Ok(true);
            }
        }
        // Which certificate a client showed, an upstream is told by the
        // proxy and by nobody else: where any site asks for certificates,
        // a client that says so itself is not passed on, to any site. A
        // proxy in front that is trusted is believed about this as about
        // the client's address, on the sites that ask for none themselves.
        ctx.certs = asks_certs;
        if ctx.certs && (site.access.asks_certs() || !ctx.via_trusted) {
            let req = session.req_header_mut();
            req.remove_header(client_cert::HEADER);
            req.remove_header(client_cert::CHAIN_HEADER);
        }
        if site.access.asks_certs() {
            // What a client showed is kept with its connection, see
            // `client_cert`. One that came in over HTTP/3 showed nothing
            // to anyone who could tell.
            let shown = session
                .digest()
                .and_then(|digest| digest.ssl_digest.as_ref())
                .and_then(|tls| tls.extension.get::<Shown>());
            // Every reading of the path has to be content with what was
            // shown; the first that is not decides.
            let req = session.req_header();
            let mut asked = client_cert::Asked::No;
            for reading in path::readings(req.uri.path(), &ctx.loose) {
                match site.access.client_cert(req, reading, &ctx.host, shown) {
                    client_cert::Asked::No => {}
                    good @ client_cert::Asked::Good(..) => asked = good,
                    refused => {
                        asked = refused;
                        break;
                    }
                }
            }
            let req = session.req_header_mut();
            match asked {
                client_cert::Asked::No => {}
                client_cert::Asked::Good(subject, header) => {
                    ctx.client_cert = Some(subject);
                    ctx.personal = true;
                    if let Some(header) = header {
                        req.insert_header(client_cert::HEADER, header)?;
                    }
                }
                client_cert::Asked::Refused(why) => {
                    ctx.no_client_cert = Some(why);
                    refuse(session, ctx, 403, &[], "Forbidden\n").await?;
                    return Ok(true);
                }
                // The client may do better on a connection of its own, and
                // this answer has a browser make one.
                client_cert::Asked::Elsewhere(why) => {
                    ctx.no_client_cert = Some(why);
                    refuse(session, ctx, 421, &[], "Misdirected request\n").await?;
                    return Ok(true);
                }
            }
        }
        let req = session.req_header();
        let mut login = None;
        for reading in path::readings(req.uri.path(), &ctx.loose) {
            if login.is_none_or(|l| l == Login::In) && site.access.needs_login(req, reading) {
                ctx.personal = true;
                let authorization =
                    (req.headers.get(http::header::AUTHORIZATION)).and_then(|v| v.to_str().ok());
                login = Some(
                    site.access
                        .logged_in(req, reading, authorization, ctx.client)
                        .await,
                );
            }
        }
        ctx.logged_in = login == Some(Login::In);
        // Who it is, for the line of the request where that says.
        if login == Some(Login::In) && crate::logger::wants_user() {
            ctx.user = (session
                .req_header()
                .headers
                .get(http::header::AUTHORIZATION))
            .and_then(|v| v.to_str().ok())
            .and_then(crate::access::user_name);
        }
        match login {
            None => {}
            // A check takes its time, and other guesses of the client's may
            // have had it banned meanwhile, or its cookie: a right one that
            // comes in after the ban does not get through. Looked at again
            // only where the ban was not found before, which it counts.
            Some(Login::In) if !ban_seen => {
                if let Banned::Answered =
                    Box::pin(turned_away(session, ctx, &site, guarded)).await?
                {
                    return Ok(true);
                }
            }
            Some(Login::In) => {}
            Some(Login::Out) => {
                // Asked, where it offered nothing: a browser's first
                // request, or a program's that looks whether a login is
                // needed. Whatever is sent for a login and is not one that
                // fits has failed.
                ctx.asked =
                    !(session.req_header().headers).contains_key(http::header::AUTHORIZATION);
                let challenge = ("WWW-Authenticate", "Basic realm=\"restricted\"".to_string());
                refuse(session, ctx, 401, &[challenge], "Unauthorized\n").await?;
                return Ok(true);
            }
            // Not a 401, which would have a browser ask for the password
            // again: it was not looked at.
            Some(Login::Busy(429)) => {
                let wait = [("Retry-After", "1".to_string())];
                refuse(session, ctx, 429, &wait, "Too many requests\n").await?;
                return Ok(true);
            }
            Some(Login::Busy(status)) => {
                let wait = [("Retry-After", "5".to_string())];
                refuse(session, ctx, status, &wait, "Service unavailable\n").await?;
                return Ok(true);
            }
        }
        // What an auth service of the site says about a client, the client
        // does not say itself: not on the paths that the service is asked
        // about, and not on the others either, which lead to the same
        // application.
        for name in site.access.vouched() {
            session.req_header_mut().remove_header(name);
        }
        let req = session.req_header();
        let auths = (site.access).forward_auth(req, path::readings(req.uri.path(), &ctx.loose));
        for auth in auths {
            ctx.personal = true;
            // The auth service is asked as an upstream is: at a site
            // under attack, a browser does the task first.
            if let Some(page) = task_first(session, ctx) {
                challenge_page(session, 503, page).await?;
                return Ok(true);
            }
            let asked = Asked {
                client: ctx.client,
                tls: ctx.tls,
                host: &ctx.host,
            };
            // Boxed, as everything is below that this filter awaits on
            // the way of only some requests: the filter's future is boxed
            // and copied for every request, and it would be as large as
            // the largest of them, which this is, at some ten kilobytes.
            match Box::pin(auth.check(session.req_header(), &asked)).await? {
                Verdict::Allowed(headers) => {
                    // What the auth service says about the user replaces
                    // anything the client claimed under the same names.
                    let req = session.req_header_mut();
                    for name in auth.copied() {
                        req.remove_header(name.as_str());
                    }
                    for (name, value) in headers {
                        req.append_header(name, value)?;
                    }
                }
                Verdict::Denied(header, body) => {
                    ctx.turned_away = true;
                    ctx.theirs = true;
                    let head = session.req_header().method == http::Method::HEAD;
                    let body = (!head && !body.is_empty()).then_some(body);
                    Box::pin(answer_whole(session, header, false, body)).await?;
                    return Ok(true);
                }
            }
        }
        let mut next = 0;
        loop {
            let req = session.req_header();
            let passed = |r| site.plugin(next, req, r).map(|(i, _)| i);
            let Some(passed) = same_however_read(req, &ctx.loose, passed) else {
                ctx.no_client_cert = Some(TWO_PAGES.to_string());
                refuse(session, ctx, 400, &[], "Bad request\n").await?;
                return Ok(true);
            };
            let Some((i, plugged)) =
                passed.and_then(|_| site.plugin(next, req, Reading::Plain(req.uri.path())))
            else {
                break;
            };
            next = i + 1;
            let mut request =
                plugin::Request::new(session.req_header_mut(), ctx.client, &ctx.host, ctx.tls);
            let action = plugged.handler.request(&mut request).await;
            let (headers, set) = request.into_parts();
            for name in set {
                if !ctx.plugged.contains(&name) {
                    ctx.plugged.push(name);
                }
            }
            if let Some(kept) = session
                .downstream_modules_ctx
                .get_mut::<plugin::ResponseHeaders>()
            {
                kept.add(headers);
            }
            if let Action::Respond(response) = action {
                let head = response.head()?;
                // Sent elsewhere, as to log in. An error is wrong anyway,
                // and a page the plugin serves itself is as any other.
                ctx.turned_away = head.status.is_redirection();
                let body = (!response.bodiless()
                    && !response.body.is_empty()
                    && session.req_header().method != http::Method::HEAD)
                    .then_some(response.body);
                let ends = body.is_none();
                Box::pin(answer_whole(session, Box::new(head), ends, body)).await?;
                return Ok(true);
            }
        }
        let req = session.req_header();
        let Some(route) =
            same_however_read(req, &ctx.loose, |r| site.route(req, r).map(|(i, _)| i))
        else {
            ctx.no_client_cert = Some(TWO_PAGES.to_string());
            refuse(session, ctx, 400, &[], "Bad request\n").await?;
            return Ok(true);
        };
        let route = route.and_then(|_| site.route(req, Reading::Plain(req.uri.path())));
        // What only a span says, only for a trace that is kept.
        if let (Some(trace), Some((_, route))) = (&mut ctx.trace, &route)
            && trace.sampled
        {
            trace.route = match &route.matcher {
                crate::config::Matcher::Any => None,
                matcher => Some(matcher.named()),
            };
        }
        match route {
            Some((_, route)) => match &route.target {
                Target::Proxy(pool) => {
                    // A share of the route's clients has upstreams of its
                    // own, where the route has a canary.
                    let (pool, canary) = match pool.canary() {
                        Some(canary) => canary.arm(pool, session.req_header(), ctx.client),
                        None => (pool, false),
                    };
                    ctx.canary = canary;
                    // An answer that may be kept is looked for in the
                    // cache before any upstream is asked. What the canary
                    // answers is kept apart from what the others do.
                    if !ctx.grpc
                        && !session.is_upgrade_req()
                        && let Some(rule) = site.cache(session.req_header())
                    {
                        let bodiless = session.is_body_empty();
                        let req = session.req_header();
                        // Who the client is may decide the answer where
                        // the proxy has asked, or a proxy in front has.
                        let personal =
                            ctx.personal || req.headers.contains_key(client_cert::HEADER);
                        // A question with a body is not the question that
                        // its path and query spell.
                        let asks = matches!(req.method, http::Method::GET | http::Method::HEAD)
                            && bodiless;
                        // `Forwarded` from a proxy in front names the
                        // client among what it says: no two clients ask
                        // the same, so nothing is kept for the next.
                        let per_client = ctx.via_trusted && req.headers.contains_key("forwarded");
                        let asks = asks && !per_client;
                        ctx.cache = Some(Cached {
                            asks: asks && !personal,
                            route: match canary {
                                true => format!("{}|canary", route.id).into(),
                                false => route.id.clone(),
                            },
                            port,
                            coding: crate::cache::coding(req, site.compress),
                            ttl: rule.ttl,
                            max_size: rule.max_size,
                            query: rule.query.clone(),
                            stale: rule.stale,
                        });
                        // A request for a page goes on with the query that
                        // the page is kept with, so that what the upstream
                        // is asked and what its answer is kept under cannot
                        // be two things: a parameter that the answer is not
                        // kept by is one the upstream does not see.
                        let left = match asks && !personal {
                            true => rule.query.leaves(req.uri.query()),
                            false => None,
                        };
                        if let Some(left) = left {
                            if ctx.asked_uri.is_none() {
                                ctx.asked_uri = asked_uri(req);
                            }
                            let target = with_query(req.uri.path(), &left);
                            set_target(session.req_header_mut(), &target)?;
                        }
                        // What is kept is kept compressed, and served as
                        // it is kept.
                        if site.compress {
                            compress_before_the_cache(session);
                        }
                    }
                    // A WebSocket client may have nothing to say for long
                    // stretches, so it gets the route's patience instead.
                    // So may the client of a gRPC call, which can be a
                    // stream that says something now and then.
                    // A call that both ends are silent on is the upstream's
                    // to end, a moment sooner, and is then told as one that
                    // ran out of time.
                    // Only where a call can get anywhere: see `stream`.
                    ctx.stream = ctx.grpc && pool.carries_calls();
                    if session.is_upgrade_req() {
                        session.set_read_timeout(Some(pool.timeout));
                    } else if ctx.stream {
                        session.set_read_timeout(Some(pool.timeout + Duration::from_secs(1)));
                    }
                    // A declared length is refused before anything is sent
                    // upstream; bodies without one are counted as they pass.
                    let declared = session
                        .req_header()
                        .headers
                        .get(http::header::CONTENT_LENGTH)
                        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
                    // A call has no length to go by: it is held to the
                    // size of each message, as they pass.
                    if !ctx.stream && declared.is_some_and(|n| n > pool.max_body) {
                        // The rest of the body is not read, so the
                        // connection cannot serve another request.
                        session.set_keepalive(None);
                        refuse(session, ctx, 413, &[], "Request body too large\n").await?;
                        return Ok(true);
                    }
                    // What `header_up` sends is made here, before a place
                    // in the queue or a connection to an upstream is taken
                    // for the request: a value that no header can have is
                    // the client's doing, and found later it would cost the
                    // upstream a connection for each such request, since
                    // Pingora does not keep one that it took and did not
                    // use.
                    let made = pool.header_up.resolved(&facts(session, ctx))?;
                    if let std::borrow::Cow::Owned(made) = made {
                        ctx.header_up = Some(made);
                    }
                    ctx.pool = Some(pool.clone());
                    // An upgrade is answered by the tunnel, and its
                    // connection leaves Pingora: carried there, an idle
                    // WebSocket holds no buffer.
                    if session.is_upgrade_req() {
                        // As before a request goes to an upstream through
                        // Pingora: see `banned_since`.
                        if banned_since(ctx) {
                            session.set_keepalive(None);
                            refuse(session, ctx, 403, &[], "Forbidden\n").await?;
                            return Ok(true);
                        }
                        let timeout = pool.timeout;
                        let upstream_tls = pool.any_tls();
                        let about =
                            |session: &Session, ctx: &mut Ctx| ctx.carried(session, timeout);
                        let served = Box::pin(crate::tunnel::serve(
                            self,
                            session,
                            ctx,
                            upstream_tls,
                            about,
                        ))
                        .await?;
                        if let Some(done) = served {
                            return Ok(done);
                        }
                    }
                    Ok(false)
                }
                Target::Php(php) => {
                    // A script reads its headers as an upstream does.
                    let ours = [client_cert::HEADER, client_cert::CHAIN_HEADER];
                    let ours = ours.into_iter().chain(site.access.vouched());
                    let ours = ours.chain(ctx.plugged.iter().map(http::HeaderName::as_str));
                    let req = session.req_header_mut();
                    crate::headers::remove_claims(req, ctx.via_trusted, ours);
                    let headers = php.files.headers.resolved(&facts(session, ctx))?;
                    // As before a request goes to an upstream, and before
                    // its answer is passed on: see `banned_since`.
                    if banned_since(ctx) {
                        session.set_keepalive(None);
                        refuse(session, ctx, 403, &[], "Forbidden\n").await?;
                        return Ok(true);
                    }
                    let late = std::sync::Mutex::new(ctx.late.take());
                    let meanwhile = std::sync::OnceLock::new();
                    let banned = || {
                        let said = ban_now(ctx);
                        said.map(|said| meanwhile.get_or_init(|| said)).is_some()
                    };
                    // A body that was not waited for is read whole for the
                    // script: it is found then, before the script runs.
                    let policy = ctx.policy;
                    let late_found = std::sync::OnceLock::new();
                    let body_read = |body: &[u8]| {
                        let late = late.lock().unwrap_or_else(|e| e.into_inner()).take();
                        let (Some(mut late), Some(policy)) = (late, policy) else {
                            return false;
                        };
                        late.take(body);
                        let found = late.found(policy, true);
                        let refused = found.as_ref().is_some_and(|found| found.refused);
                        let _ = late_found.set(found);
                        refused
                    };
                    let request = crate::fastcgi::Request {
                        errors: ctx.errors(),
                        client: ctx.client,
                        host: &ctx.host,
                        port,
                        tls: ctx.tls,
                        headers: &headers,
                        banned: &banned,
                        body_read: &body_read,
                    };
                    let served = Box::pin(php.serve(session, &route.matcher, &request)).await;
                    let said = meanwhile.into_inner();
                    // One whose body was never read, as for a script that
                    // is not there, is found when the request is over.
                    ctx.late = late.into_inner().unwrap_or_else(|e| e.into_inner());
                    let found = late_found.into_inner();
                    let refused = found.is_some_and(|found| keep_late(ctx, found));
                    // What is answered is the script's, unless the client
                    // was banned meanwhile or its body refused, which the
                    // proxy says itself. The page for a script that could
                    // not be asked has a status from 500: an error either
                    // way.
                    ctx.theirs = said.is_none() && !refused;
                    if let Some(said) = said {
                        ctx.security = Some(said);
                    }
                    served?;
                    Ok(true)
                }
                Target::Files(files) => {
                    let headers = files.headers.resolved(&facts(session, ctx))?;
                    let serving =
                        files::serve(session, files, &headers, &route.matcher, ctx.errors());
                    Box::pin(serving).await?;
                    Ok(true)
                }
                Target::Redirect(to, code) => {
                    let location = to.render_target(&facts(session, ctx));
                    // What came of a placeholder may be no header's value,
                    // or another site's address: `//evil.example` is a
                    // host to a browser, and so is `/\\evil.example`.
                    let other_site = |at: &str| at.starts_with("//") || at.starts_with("/\\");
                    // Unless it was written so, as a URL without a scheme.
                    let elsewhere = other_site(&location) && !other_site(to.source());
                    if elsewhere || http::HeaderValue::from_str(&location).is_err() {
                        refuse(session, ctx, 400, &[], "Bad request\n").await?;
                        return Ok(true);
                    }
                    respond(session, *code, &[("Location", location)], "").await?;
                    Ok(true)
                }
            },
            None => {
                refuse(session, ctx, 404, &[], "Not found\n").await?;
                Ok(true)
            }
        }
    }

    fn request_cache_filter(&self, session: &mut Session, ctx: &mut Ctx) -> Result<()> {
        if let (Some(cached), Some(cache)) = (&ctx.cache, crate::cache::get())
            && cached.asks
        {
            cache.serves(&mut session.cache);
        }
        Ok(())
    }

    /// A request that the cache has no page for fetches it, and the page
    /// is kept: also one for its head alone, for a part of it, or from a
    /// client that has it and asks whether it has changed. Pingora asks the
    /// upstream for the whole page, answers the client as it asked, and
    /// goes on fetching for the cache once the client has its answer. But
    /// for a part beyond the largest page kept (`beyond`).
    fn cache_miss(&self, session: &mut Session, ctx: &mut Ctx) {
        let largest = ctx
            .cache
            .as_ref()
            .map_or(u64::MAX, |cached| cached.max_size);
        match beyond(session.req_header(), largest) {
            true => session
                .cache
                .disable(porten_base::cache::NoCacheReason::Custom("part")),
            false => session.cache.cache_miss(),
        }
    }

    /// What was found in the cache is served as Pingora sees fit, but for
    /// one case: the request that Pingora makes up to fetch a page behind
    /// the back of a client that is served the old one
    /// (`should_serve_stale`) fetches it even if another has done so a
    /// moment ago. It was given the mark that says the page is being
    /// fetched, and Pingora takes that from it only when it fetches.
    async fn cache_hit_filter(
        &self,
        session: &mut Session,
        meta: &porten_base::cache::CacheMeta,
        _hit: &mut porten_base::cache::storage::HitHandler,
        is_fresh: bool,
        ctx: &mut Ctx,
    ) -> Result<Option<porten_base::cache::ForcedFreshness>> {
        use porten_base::cache::ForcedFreshness::{ForceExpired, ForceFresh};
        if session.subrequest_ctx.is_some() {
            return Ok(is_fresh.then_some(ForceExpired));
        }
        // A page past its time whose new one is on its way, where the
        // upstream lets it be served meanwhile, is served as it is, and
        // not fetched again: Pingora lets go of its lock as soon as the
        // head of the new one has come, and each request after would fetch
        // the page anew. nginx has the same (`proxy_cache_use_stale
        // updating`). Only one that does not say how long it is is found
        // so: one that does is given as it comes (`cache::Store::lookup`).
        // To a client of any version: no request is made up from its own
        // (see `should_serve_stale`).
        if !is_fresh
            && meta.serve_stale_while_revalidate(std::time::SystemTime::now())
            && crate::cache::get().is_some_and(|cache| cache.renewing(session.cache.cache_key()))
        {
            ctx.stale_while_renewed = true;
            return Ok(Some(ForceFresh));
        }
        // And so is a page that may be served past its time when the
        // upstream cannot answer, where no upstream can be asked: none is
        // there, or none has a place for one more request. From here, and
        // not after the request has gone on to find that out: on its way
        // it would take the lock of its page, which every other request
        // for the page then waits for in turn, and be answered as after
        // an error, with its connection closed. nginx serves what it
        // keeps so from where it looks it up (`proxy_cache_use_stale`),
        // and Varnish for as long as the backend is sick (`grace`).
        if !is_fresh
            && meta.serve_stale_if_error(std::time::SystemTime::now())
            && nobody_to_ask(ctx)
        {
            ctx.stale_while_renewed = true;
            return Ok(Some(ForceFresh));
        }
        Ok(None)
    }

    fn cache_key_callback(
        &self,
        session: &Session,
        ctx: &mut Ctx,
    ) -> Result<porten_base::cache::CacheKey> {
        match ctx.cache_key(session.req_header()) {
            Some(key) => Ok(key),
            None => Error::e_explain(InternalError, "a request with no key for the cache"),
        }
    }

    fn response_cache_filter(
        &self,
        session: &Session,
        response: &ResponseHeader,
        ctx: &mut Ctx,
    ) -> Result<porten_base::cache::RespCacheable> {
        let ttl = ctx.cache.as_ref().and_then(|cached| cached.ttl);
        let stale = ctx.cache.as_ref().and_then(|cached| cached.stale);
        let coding = ctx.cache.as_ref().and_then(|cached| cached.coding);
        let asked_after = std::mem::take(&mut ctx.not_modified);
        let closes = std::mem::take(&mut ctx.upstream_closes);
        let largest = ctx
            .cache
            .as_ref()
            .map_or(u64::MAX, |cached| cached.max_size);
        let mut keeps = crate::cache::keeps(
            session.req_header(),
            response,
            ttl,
            stale,
            asked_after,
            coding,
            closes,
        );
        if let porten_base::cache::RespCacheable::Cacheable(meta) = &mut keeps {
            match crate::cache::fits(response, largest) {
                Some(fits) => {
                    meta.extensions_mut().insert(fits);
                }
                None => {
                    let larger = porten_base::cache::NoCacheReason::ResponseTooLarge;
                    return Ok(porten_base::cache::RespCacheable::Uncacheable(larger));
                }
            }
        }
        Ok(keeps)
    }

    /// What comes of the upstream's answer, as the cache sees it. A page
    /// the cache has begun to keep and then given up (`cache::Miss`), for a
    /// client that has had all it is to have of it (its head, or word that
    /// it has not changed) or has gone, is fetched no further: nobody would
    /// read the rest. Pingora would read it to its end, which may not come.
    fn upstream_response_body_filter(
        &self,
        session: &mut Session,
        _body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Ctx,
    ) -> Result<Option<Duration>> {
        use porten_base::cache::CachePhase;
        match session.cache.phase() {
            CachePhase::Miss | CachePhase::Expired => ctx.filling = true,
            CachePhase::Disabled(_) if ctx.filling => {
                return Error::e_explain(InternalError, GIVEN_UP);
            }
            _ => {}
        }
        Ok(None)
    }

    /// The upstream's answer as it sent it, before it is compressed to be
    /// kept: how its body ends, which compressed it no longer says.
    async fn adjust_upstream_modules(
        &self,
        _session: &mut Session,
        response: &ResponseHeader,
        _end_of_stream: bool,
        ctx: &mut Ctx,
    ) -> Result<()> {
        if !response.status.is_informational() {
            ctx.upstream_closes = crate::cache::ends_by_closing(response);
        }
        Ok(())
    }

    /// The try under way has its connection: how it was made goes into
    /// the trace, where the trace is kept.
    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        reused: bool,
        _peer: &HttpPeer,
        #[cfg(unix)] _fd: std::os::unix::io::RawFd,
        #[cfg(windows)] _sock: std::os::windows::io::RawSocket,
        digest: Option<&porten_base::protocols::Digest>,
        ctx: &mut Ctx,
    ) -> Result<()> {
        if let Some(trace) = &mut ctx.trace
            && trace.sampled
        {
            trace.connected(reused, digest);
        }
        Ok(())
    }

    /// What the upstream answered, before the cache makes of it what the
    /// client gets: whether it said that what is kept has not changed.
    async fn upstream_response_filter(
        &self,
        session: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut Ctx,
    ) -> Result<()> {
        ctx.theirs = true;
        ctx.not_modified = response.status == http::StatusCode::NOT_MODIFIED;
        // A page that turned out larger than is kept, and does not say how
        // large it is now, is not fetched for the cache again until it has
        // been seen to fit: Pingora holds it back and lets it in again where
        // it is told the size, which it is not otherwise, as it would end a
        // fill that grows larger with an error, not pass it on.
        if session.cache.bypassing()
            && session.cache.predicted_uncacheable_reason()
                == Some(porten_base::cache::NoCacheReason::ResponseTooLarge)
            && !response.headers.contains_key(http::header::CONTENT_LENGTH)
            && let Some(cached) = &ctx.cache
        {
            let largest = usize::try_from(cached.max_size).unwrap_or(usize::MAX);
            session.cache.set_max_file_size_bytes(largest);
        }
        // A page kept compressed by the proxy says that it is only weakly
        // the upstream's: its bytes are not the ones the upstream's tag is
        // for. The upstream, asked whether it has changed, says that tag
        // again, which would take the place of the one kept.
        if ctx.not_modified
            && let Some(kept) = session.cache.maybe_cache_meta()
            && let Some(kept) = kept.headers().get(http::header::ETAG)
            && let Some(said) = response.headers.get(http::header::ETAG)
            && kept.as_bytes().strip_prefix(b"W/") == Some(said.as_bytes())
        {
            let kept = kept.clone();
            response.insert_header(http::header::ETAG, kept)?;
        }
        if let Some(trace) = &mut ctx.trace {
            trace.answered(response.status.as_u16());
        }
        Ok(())
    }

    fn cache_vary_filter(
        &self,
        meta: &porten_base::cache::CacheMeta,
        ctx: &mut Ctx,
        _request: &RequestHeader,
    ) -> Option<porten_base::cache::key::HashBinary> {
        let coding = ctx.cache.as_ref().and_then(|cached| cached.coding);
        crate::cache::variant(meta.headers(), coding)
    }

    /// An answer that is no longer good is served where the upstream has
    /// allowed it: when the upstream fails (`stale-if-error`), or while a
    /// new one is fetched (`stale-while-revalidate`). Pingora asks only
    /// within the time the answer gave for either.
    ///
    /// The second only for a client that speaks HTTP/1: the fetch behind
    /// its back is a request that Pingora makes up from the client's, and
    /// from one of HTTP/2 it makes one that it cannot read itself
    /// (Pingora's issue 1033). Such a client waits for the new answer, as
    /// it does for any that is past its time; unless that is already
    /// coming, and does not say how long it is, when it is given the old
    /// one too (`cache_hit_filter`), as nothing is made up from its request
    /// for that.
    fn should_serve_stale(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        error: Option<&Error>,
    ) -> bool {
        match error {
            // An upstream that fails, or has no place: both are what a 503
            // comes of (RFC 5861, 4).
            Some(e) => e.esource() == &ErrorSource::Upstream || ctx.unasked,
            None => session.req_header().version <= http::Version::HTTP_11,
        }
    }

    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Ctx,
    ) -> Result<()> {
        // What a client sends after an upgrade is no request body: the
        // messages of a WebSocket come this way too, and have no end to
        // add up to. Counted, they closed every WebSocket whose client
        // had sent as much as a request body may be large, in all.
        if session.was_upgraded() {
            return Ok(());
        }
        if let Some(from) = ctx.body_from {
            // A body that has all been read has kept its pace, whatever
            // the time since: its pieces are given here one by one when
            // it goes with its head, on a later try as on the first.
            match end_of_stream || session.as_downstream_mut().is_body_done() {
                true => session.set_read_timeout(Some(CLIENT_STALL)),
                // As the client's doing, which it is: Pingora would take
                // it for the upstream's otherwise, and wait for its answer.
                false => pace(session, from).map_err(|e| e.into_down())?,
            }
        }
        // A try after the first is given again, from its start, what the
        // tries before had of the body, which Pingora kept to send again.
        // Only what is past that is new: to the copies, to the messages of
        // a gRPC call, and to the limit.
        let length = body.as_ref().map_or(0, |piece| piece.len() as u64);
        let had = ctx.body_bytes.saturating_sub(ctx.body_this_try).min(length);
        ctx.body_this_try += length;
        ctx.body_bytes += length - had;
        let new = match (body.as_ref(), had) {
            (piece, 0) => piece.cloned(),
            (Some(piece), had) => Some(piece.slice(had as usize..)),
            (None, _) => None,
        };
        // A body that was not waited for is looked at as it passes, and
        // found at its end. Where that is refused, the request ends here,
        // and what the upstream answers reaches nobody: but the upstream
        // has what was sent by then, all but the end of it, and one that
        // acts on a body before it has ended has acted. To hold a body
        // back until it was seen is to wait for it, which `strict` does.
        if let Some(late) = ctx.late.as_mut() {
            if let Some(piece) = &new {
                late.take(piece);
            }
            let end = end_of_stream || body.is_none();
            if (end || late.long)
                && let (Some(late), Some(policy)) = (ctx.late.take(), ctx.policy)
                && keep_late(ctx, late.found(policy, end))
            {
                return Err(Error::explain(HTTPStatus(403), "request body refused").into_down());
            }
        }
        // A copy is given each piece as it comes, and let go once it has
        // the end, or is too far behind.
        if !ctx.mirrors.is_empty() {
            let end = end_of_stream || body.is_none();
            ctx.mirrors.retain_mut(|feed| feed.give(new.as_ref(), end));
        }
        // The body of a gRPC call is a row of messages that may have no
        // end, so what is held to the limit is each of them.
        if ctx.stream {
            return match (&ctx.pool, new) {
                (Some(pool), Some(piece)) => ctx.messages.take(&piece, pool.max_body),
                _ => Ok(()),
            };
        }
        match &ctx.pool {
            // The client's doing, and said to be: towards an upstream over
            // HTTP/2, Pingora takes any other failure of a body for the
            // upstream's, and waits for an answer that then never comes.
            Some(pool) if ctx.body_bytes > pool.max_body => Err(Error::explain(
                HTTPStatus(413),
                "request body over the route's max_body",
            )
            .into_down()),
            _ => Ok(()),
        }
    }

    /// A request whose client has been banned since it was let in goes no
    /// further: its body may have taken its time, or a check of a password.
    ///
    /// And a browser that asks a site under attack for a page does a task
    /// first (`task_first`). Here, where only what goes to an upstream
    /// comes by: a page that the cache holds costs nothing to give.
    async fn proxy_upstream_filter(&self, session: &mut Session, ctx: &mut Ctx) -> Result<bool> {
        if banned_since(ctx) {
            // What is left of its body is not waited for.
            session.set_keepalive(None);
            refuse(session, ctx, 403, &[], "Forbidden\n").await?;
            return Ok(false);
        }
        if let Some(page) = task_first(session, ctx) {
            challenge_page(session, 503, page).await?;
            return Ok(false);
        }
        Ok(true)
    }

    async fn upstream_peer(&self, session: &mut Session, ctx: &mut Ctx) -> Result<Box<HttpPeer>> {
        // A second try gives up the place the first one had.
        ctx.place = None;
        // When this began, for a request with a body still to come.
        let entered = (!session.as_downstream_mut().is_body_done()).then(Instant::now);
        // Where requests wait for a place, one whose browser did the task
        // of the site is known.
        let gated = ctx.pool.as_ref().is_some_and(|pool| pool.gate.is_some());
        let passed = gated && holds_pass(session, ctx);
        let pool = ctx
            .pool
            .as_ref()
            .ok_or_else(|| Error::explain(InternalError, "no upstream pool for this request"))?;
        let nothing = || Error::explain(HTTPStatus(502), "no healthy upstream");
        // On a route where clients stay with their upstream: the one that
        // this client's cookie names. It gets the request if it can take
        // one at all, and any other does if it cannot.
        let stays_with = pool
            .sticky()
            .and_then(|sticky| pool.named(sticky.said(session.req_header())));
        let its_own = || (stays_with.as_ref()).and_then(|addr| pool.usable(addr, &ctx.failed));
        // What it is hashed by, where the route hashes requests.
        let key = pool.key_of(session.req_header(), ctx.client);
        let key = key.as_deref();
        // Whether the client's own upstream is there and only has no
        // place for this request.
        let mut crowded = false;
        let backend = match &pool.gate {
            None => {
                let found = its_own().or_else(|| pool.select_for(key, &ctx.failed, &|_| true));
                match found {
                    Some(found) => found,
                    None => {
                        ctx.unasked = true;
                        return Err(nothing());
                    }
                }
            }
            // The upstreams take only so many requests at once: this one
            // gets a place on one of them, after waiting its turn if need be.
            Some(gate) => {
                // A small body is read before a place is taken: a client
                // that is slow to send it holds a connection meanwhile, and
                // not a place.
                if !session.as_downstream_mut().is_body_done() {
                    let from = paced(ctx).then(Instant::now);
                    Box::pin(read_body(session, from, Unsaid::Left)).await?;
                }
                let mut chosen = None;
                let mut pick = |free: &dyn Fn(&PeerAddr) -> bool| {
                    // A client that stays with an upstream is given a
                    // place there if there is one. If that upstream is
                    // full, this request goes where there is a place, as
                    // anybody's does: the places are waited for in one
                    // line, and a request that waited for one upstream
                    // alone would hold up those behind it that any
                    // upstream could take.
                    let own = its_own();
                    crowded = own.is_some();
                    let picked = match own {
                        Some(own) if free(&own.addr) => {
                            crowded = false;
                            Some(own)
                        }
                        _ => pool.select_for(key, &ctx.failed, free),
                    };
                    match picked {
                        Some(backend) => {
                            let addr = backend.addr.clone();
                            chosen = Some(backend);
                            Pick::Use(addr)
                        }
                        None if pool.select_for(key, &ctx.failed, &|_| true).is_some() => {
                            Pick::Busy
                        }
                        None => Pick::Nothing,
                    }
                };
                // A client the site vouches for waits ahead of the others:
                // one it exempts from its limits, or one that logged in
                // here, with a password or a certificate.
                let who = crate::gate::Who {
                    client: ctx.client,
                    exempt: ctx.exempt,
                    known: ctx.logged_in || ctx.client_cert.is_some(),
                    passed,
                };
                let entered = match gate.enter_now(who, &mut pick) {
                    Some(entered) => entered,
                    // No place right now: the request waits its turn, for
                    // as long as its client does.
                    None => {
                        let began = Instant::now();
                        let entered = tokio::select! {
                            biased;
                            entered = gate.enter(who, &mut pick) => entered,
                            // Nobody is waiting for the answer any more.
                            () = client_left(session) => {
                                return Err(Error::explain(
                                    ConnectionClosed,
                                    "client left while waiting for an upstream",
                                )
                                .into_down());
                            }
                        };
                        ctx.queued = Some(began.elapsed());
                        entered
                    }
                };
                // A site whose queue has no room for what it is asked is
                // asked more than it can answer.
                if matches!(
                    entered,
                    Err(Refused::Full | Refused::TimedOut | Refused::MadeWay)
                ) {
                    ctx.unasked = true;
                    if let Some(site) = &ctx.site {
                        site.attack.refused(site.under_attack, ctx.client);
                    }
                }
                match entered {
                    Ok(place) => ctx.place = Some(place),
                    Err(Refused::Nothing) => {
                        ctx.unasked = true;
                        return Err(nothing());
                    }
                    Err(Refused::Full) => {
                        return Error::e_explain(
                            HTTPStatus(503),
                            "too many requests are waiting for an upstream",
                        );
                    }
                    Err(Refused::TimedOut) => {
                        return Error::e_explain(
                            HTTPStatus(503),
                            "no upstream had a place for the request in time",
                        );
                    }
                    Err(Refused::MadeWay) => {
                        return Error::e_explain(
                            HTTPStatus(503),
                            "too many requests are waiting for an upstream, and this one made way for another",
                        );
                    }
                }
                chosen.ok_or_else(nothing)?
            }
        };
        // A client that is not with this upstream yet is from now on.
        // Unless it is here only because its own was full: it keeps the
        // cookie it has, and is back there with its next request.
        ctx.stick = pool
            .sticky()
            .zip(backend.token.as_deref())
            .filter(|_| !crowded)
            .and_then(|(sticky, token)| {
                let has = sticky.said(session.req_header()).any(|said| said == token);
                (!has).then(|| sticky.cookie(token, ctx.tls))
            });
        ctx.upstream = Some(backend.addr.clone());
        ctx.trying = Some(backend.addr.clone());
        if let Some(trace) = &mut ctx.trace {
            let at = backend.addr.as_inet().map(|at| (at.ip(), at.port()));
            trace.attempt(at);
        }
        ctx.in_flight = pool.begin(&backend.addr);
        // The name is what a certificate is asked for by and held to: a
        // connection without TLS has no use for it.
        let name = match backend.tls {
            true => backend.name.to_string(),
            false => String::new(),
        };
        let mut peer = crate::upstream::http_peer(&backend.addr, backend.tls, name);
        if let Some(tls) = &pool.tls {
            tls.apply(&mut peer);
        }
        peer.options.connection_timeout = Some(CONNECT_TIMEOUT);
        peer.options.read_timeout = Some(pool.timeout);
        peer.options.write_timeout = Some(pool.timeout);
        peer.options.idle_timeout = Some(UPSTREAM_IDLE);
        // A gRPC call is HTTP/2's, whatever other requests go over.
        let speaks = match ctx.grpc && backend.tls {
            true => crate::upstream::Speaks::Two,
            false => backend.speaks,
        };
        speaks.set(&mut peer.options, session.is_upgrade_req());
        // What Pingora reads of the body from here on keeps its pace too.
        // The time is the client's from here: not what the request waited
        // for a place, or for whoever was asked about it, with nothing
        // read of its body. Nor that of a second try, on one whose body
        // had begun.
        if let Some(entered) = entered
            && paced(ctx)
        {
            let from = match ctx.body_from {
                Some(from) if session.as_downstream().body_bytes_read() > 0 => {
                    from + entered.elapsed()
                }
                _ => Instant::now(),
            };
            ctx.body_from = Some(from);
            pace(session, from)?;
        }
        Ok(Box::new(peer))
    }

    /// Whether a request that failed on its way to an upstream is sent
    /// again. Pingora's own answer, but for one case: it never sends again
    /// what is not safe to do twice, a POST above all, and an upstream
    /// over HTTP/2 can say that it has not looked at a request at all.
    /// Such a request was not done once, and is sent again whatever it is,
    /// as [RFC 9113, 8.7] has it, if what the client has sent of its body
    /// is still here. An upstream says so whenever it closes a connection
    /// in good order: nginx does after every 1,000 requests, and a gRPC
    /// server when a connection has reached its age.
    ///
    /// [RFC 9113, 8.7]: https://www.rfc-editor.org/rfc/rfc9113#section-8.7
    fn error_while_proxy(
        &self,
        peer: &HttpPeer,
        session: &mut Session,
        e: Box<Error>,
        ctx: &mut Ctx,
        client_reused: bool,
    ) -> Box<Error> {
        // A client that left is not the upstream's failure.
        if let Some(trace) = &mut ctx.trace
            && *e.esource() == ErrorSource::Upstream
        {
            trace.failed(e.etype().as_str());
        }
        let mut e = e.more_context(format!("Peer: {peer}"));
        let whole = !session.as_ref().retry_buffer_truncated();
        if whole && unseen(&e) {
            e.set_retry(true);
        } else if !whole || !session.req_header().method.is_idempotent() {
            e.set_retry(false);
        } else {
            e.retry.decide_reuse(client_reused);
        }
        e
    }

    /// A refused or timed-out connection is retried on the next upstream.
    fn fail_to_connect(
        &self,
        _session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Ctx,
        mut e: Box<Error>,
    ) -> Box<Error> {
        ctx.tries += 1;
        if let Some(trace) = &mut ctx.trace {
            trace.failed(e.etype().as_str());
        }
        if let (Some(pool), Some(addr)) = (&ctx.pool, &ctx.trying) {
            pool.failed_to_connect(addr);
        }
        ctx.failed.extend(ctx.trying.take());
        // Only when there is another upstream to try; otherwise this error
        // is the answer, and says more than "nothing left" would.
        let another = ctx
            .pool
            .as_ref()
            .is_some_and(|pool| pool.select(ctx.client, &ctx.failed).is_some());
        if ctx.tries < MAX_TRIES && another {
            e.set_retry(true);
        }
        e
    }

    /// The defaults of `porten-proxy`, where an upstream that ran out of time
    /// is a 504 and any other failure of one a 502.
    async fn fail_to_proxy(&self, session: &mut Session, e: &Error, ctx: &mut Ctx) -> FailToProxy {
        // The client has had its answer: there is nothing to tell it.
        if given_up(e) {
            return FailToProxy {
                error_code: 0,
                can_reuse_downstream: false,
            };
        }
        let code = match (e.etype(), e.esource()) {
            (HTTPStatus(code), _) => *code,
            (
                ConnectTimedout | TLSHandshakeTimedout | ReadTimedout | WriteTimedout,
                ErrorSource::Upstream,
            ) => 504,
            // Its body did not come in time (`pace`).
            (ReadTimedout, ErrorSource::Downstream) if ctx.body_from.is_some() => 408,
            (_, ErrorSource::Upstream) => 502,
            // The connection is already dead, or the client let go of the
            // request, so there is nobody to answer.
            (WriteError | ReadError | ConnectionClosed, ErrorSource::Downstream) => 0,
            _ if left_by_client(e) => 0,
            (_, ErrorSource::Downstream) => 400,
            (_, ErrorSource::Internal | ErrorSource::Unset) => 500,
        };
        // Whether an answer of the proxy's own went out, where none had.
        let mut wrote = false;
        if code > 0 && ctx.grpc {
            // A call is told in a call's terms: one that had begun to be
            // answered after what it has been sent, where a client looks
            // for how a call went.
            ctx.meant = Some(code);
            ctx.grpc_status = match session.response_written() {
                None => crate::grpc::answer(session, code, &[], "").await.ok(),
                Some(_) => crate::grpc::end(session, code).await.ok(),
            };
        } else if code > 0 && session.response_written().is_some() {
            // An answer had begun: there is no place left for another, and
            // the connection ends with what it has had.
            session.set_keepalive(None);
        } else if code >= 500 && ctx.robots_while_down {
            // The `/robots.txt` of a site down for maintenance, when its
            // upstream cannot say: none, which lets a search engine go on.
            session.set_keepalive(None);
            wrote = respond(session, 404, &[], "Not found\n").await.is_ok();
        } else if let Some(page) = (ctx.pages.as_ref()).and_then(|pages| pages.error(code, false))
            && code >= 400
        {
            session.set_keepalive(None);
            wrote = crate::pages::page_answer(session, code, &[], page, ctx.trace_id())
                .await
                .is_ok();
        } else if code > 0 {
            // Said like every other answer of the proxy's own, and saying
            // as little about what it is built on.
            session.set_keepalive(None);
            if let Ok(mut header) = ResponseHeader::build(code, Some(2)) {
                let _ = header.insert_header("Content-Length", "0");
                let _ = header.insert_header("Cache-Control", "private, no-store");
                let head = session.write_response_header(Box::new(header), true).await;
                // The head does not end a stream of HTTP/2 by itself, and
                // Pingora does not end one for a request that failed: left
                // at that, the stream is reset when it is let go of, and a
                // client that reads on past the head is told of an error
                // of the connection in place of this answer. Nothing ends
                // where no head went out.
                if head.is_ok() {
                    wrote = session.write_response_body(None, true).await.is_ok();
                }
            }
        }
        // How the connection is closed after this (`linger`): an answer
        // that went out whole ends as one, though the request ends in an
        // error, and a client that was too slow is not waited on for long.
        if wrote {
            crate::head::whole();
        }
        if code == 408 {
            crate::head::slow();
        }
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream: &mut RequestHeader,
        ctx: &mut Ctx,
    ) -> Result<()> {
        // What the proxy itself says of the client, the upstream hears from
        // the proxy alone: which certificate it showed, and what an auth
        // service said of it. Pingora has by now removed whatever the
        // client named in `Connection`, which may be these very headers, so
        // they are put back as the request filter left them.
        //
        // First what a plugin set, so that what the proxy writes below
        // under the same name stands. A header that ends at each hop is
        // not put back: it says nothing to the upstream, and one of them
        // on a request over HTTP/2 has the request refused.
        // Nor, of an answer that is kept, what asks for a part of it or
        // for none: the cache has taken those out and written its own.
        let kept = session.cache.enabled();
        for name in &ctx.plugged {
            let name_of = name.as_str();
            if !ENDS_AT_A_HOP.contains(&name_of) && !(kept && FOR_THE_CACHE.contains(&name_of)) {
                restore(session.req_header(), upstream, name, name_of)?;
            }
        }
        if ctx.cache.as_ref().is_some_and(|cached| cached.asks) {
            // With an underscore for a hyphen too, which is the same
            // header to an application that reads them as CGI does.
            let another: Vec<http::HeaderName> = (upstream.headers.keys())
                .filter(|name| {
                    let name = name.as_str();
                    (ASKS_FOR_ANOTHER.iter())
                        .any(|ours| name == *ours || crate::headers::is_twin(name, ours))
                        || crate::headers::is_twin(name, "accept-encoding")
                })
                .cloned()
                .collect();
            for name in another {
                upstream.remove_header(&name);
            }
            // The upstream is asked for the coding the answer is kept in.
            match ctx.cache.as_ref().and_then(|cached| cached.coding) {
                Some(coding) => upstream.insert_header(http::header::ACCEPT_ENCODING, coding)?,
                None => drop(upstream.remove_header(&http::header::ACCEPT_ENCODING)),
            };
        }
        // The try under way is the parent of what the upstream does.
        if let Some(trace) = &ctx.trace {
            upstream.insert_header(
                crate::trace::TRACEPARENT,
                trace.traceparent(trace.current()),
            )?;
        }
        let said = session.req_header();
        if ctx.certs {
            let (cert, chain) = (&names::CLIENT_CERT, &names::CLIENT_CERT_CHAIN);
            restore(said, upstream, cert, client_cert::HEADER)?;
            restore(said, upstream, chain, client_cert::CHAIN_HEADER)?;
        }
        let vouched = ctx.site.as_ref().map(|site| site.access.vouched());
        let vouched = vouched.into_iter().flatten();
        for name in vouched.clone() {
            restore(said, upstream, name, name)?;
        }
        let vouched = vouched.chain(ctx.plugged.iter().map(http::HeaderName::as_str));
        // What a trusted proxy says about the request is kept and added to.
        // From anyone else it is a claim by the client: gone, with every
        // other header a proxy says such things in, and replaced with what
        // this proxy saw itself.
        let ours = [client_cert::HEADER, client_cert::CHAIN_HEADER];
        crate::headers::remove_claims(upstream, ctx.via_trusted, ours.into_iter().chain(vouched));
        if let Some(ip) = ctx.peer {
            // An address takes 45 bytes at most.
            let mut text = [0u8; 64];
            let length = match ip {
                IpAddr::V4(ip) => {
                    let (short, _) = text.split_first_chunk_mut().expect("64 is more than 15");
                    crate::client::v4_text(ip, short)
                }
                IpAddr::V6(_) => {
                    use std::io::Write;
                    let mut rest = &mut text[..];
                    let _ = write!(rest, "{ip}");
                    64 - rest.len()
                }
            };
            let own = &text[..length];
            // Only a trusted proxy has left anything to add to.
            let prior = (ctx.via_trusted).then(|| upstream.headers.get_all(&names::FORWARDED_FOR));
            let value = match prior.filter(|prior| prior.iter().next().is_some()) {
                Some(prior) => {
                    let mut all = Vec::with_capacity(128);
                    for value in prior {
                        all.extend_from_slice(String::from_utf8_lossy(value.as_bytes()).as_bytes());
                        all.extend_from_slice(b", ");
                    }
                    all.extend_from_slice(own);
                    http::HeaderValue::from_bytes(&all)
                }
                None => http::HeaderValue::from_bytes(own),
            };
            let value = value.or_err(InternalError, "the forwarded addresses are no header")?;
            upstream.insert_header(("X-Forwarded-For", &names::FORWARDED_FOR), value)?;
        }
        // The request is on its way to the upstream, so a client that waits
        // to be told to send the body is told now. The upstream is not
        // asked whether it wants the body, whatever the client expects.
        upstream.remove_header(&http::header::EXPECT);
        go_on(session).await?;
        // The length of the body in one spelling: not `3, 3`, `03` or two
        // lines, which the next server may read as another number.
        let lengths = upstream.headers.get_all(http::header::CONTENT_LENGTH);
        let mut lengths = lengths.iter();
        if let Some(first) = lengths.next() {
            let said = first.to_str().ok().and_then(|said| {
                let mut numbers = said.split(',').map(|n| n.trim().parse::<u64>());
                let length = numbers.next()?.ok()?;
                numbers.all(|n| n == Ok(length)).then_some(length)
            });
            if let Some(length) = said {
                let plain = length.to_string();
                if lengths.next().is_some() || first.as_bytes() != plain.as_bytes() {
                    upstream.insert_header(http::header::CONTENT_LENGTH, plain)?;
                }
            }
        }
        // From a trusted proxy these may be there already, and stand.
        let trusted = ctx.via_trusted;
        if !(trusted && upstream.headers.contains_key(&names::FORWARDED_PROTO)) {
            let scheme = if ctx.tls { "https" } else { "http" };
            let scheme = http::HeaderValue::from_static(scheme);
            upstream.insert_header(("X-Forwarded-Proto", &names::FORWARDED_PROTO), scheme)?;
        }
        if !ctx.host.is_empty()
            && !(trusted && upstream.headers.contains_key(&names::FORWARDED_HOST))
        {
            // Most often the host is what the request says in so many
            // bytes, which are then passed on without a copy.
            let said = upstream.headers.get(http::header::HOST);
            let said = said.filter(|said| said.as_bytes() == ctx.host.as_bytes());
            match said.cloned() {
                Some(host) => {
                    upstream.insert_header(("X-Forwarded-Host", &names::FORWARDED_HOST), host)?
                }
                None => upstream
                    .insert_header(("X-Forwarded-Host", &names::FORWARDED_HOST), &ctx.host)?,
            }
        }
        let Some(pool) = &ctx.pool else {
            return Ok(());
        };
        // Where requests may have waited, the upstream is told when this
        // one arrived, in the form its tools already read as time spent in
        // a queue. A trusted proxy in front knows an earlier moment.
        if pool.gate.is_some() {
            if !ctx.via_trusted {
                upstream.remove_header(&names::REQUEST_START);
            }
            if !upstream.headers.contains_key(&names::REQUEST_START) {
                let arrived = std::time::SystemTime::now() - ctx.start.elapsed();
                let since = arrived
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                upstream.insert_header(
                    "X-Request-Start",
                    format!("t={}.{:03}", since.as_secs(), since.subsec_millis()),
                )?;
            }
        }
        if let Some(prefix) = &pool.strip_prefix {
            let uri = upstream.uri.path_and_query().map_or("/", |p| p.as_str());
            // "/api/users?x=1" becomes "/users?x=1", and "/api?x=1" "/?x=1".
            if let Some(rest) = uri.strip_prefix(prefix.as_str()) {
                let stripped = if rest.starts_with('/') {
                    rest.to_string()
                } else {
                    format!("/{rest}")
                };
                let uri = stripped
                    .parse()
                    .or_err(InternalError, "the path is not valid without its prefix")?;
                upstream.set_uri(uri);
            }
        }
        // Last, so that the config can replace or drop the headers above.
        // Its placeholders were filled in when the route was chosen.
        match &ctx.header_up {
            Some(made) => made.request(upstream, &())?,
            None => pool.header_up.request(upstream, &facts(session, ctx))?,
        }
        // The body begins again for each try.
        ctx.body_this_try = 0;
        // A copy of the request as the upstream gets it, for the mirrors of
        // the site that cover it and those of its route, once whatever the
        // tries. Not of an upgrade or a gRPC call, which go on beyond a
        // request and an answer.
        if !ctx.mirrored {
            ctx.mirrored = true;
            let body = !session.is_body_empty();
            let req = session.req_header();
            let skip = ctx.grpc
                || session.is_upgrade_req()
                || req.method == http::Method::CONNECT
                || crate::stop::stopping();
            if !skip && let Some(site) = &ctx.site {
                for mirror in site.mirrors(req).chain(&pool.mirrors) {
                    let feed = mirror.start(upstream, &facts(session, ctx), body);
                    if let Some(feed) = feed {
                        ctx.mirrors.push(feed);
                    }
                }
            }
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut Ctx,
    ) -> Result<()> {
        // From here on the connection is a WebSocket or the like, with no
        // request left to wait for when the proxy shuts down.
        // A WebSocket, or a stream of server-sent events: from here on there
        // is no end to wait for when the proxy shuts down. And what an
        // upstream can only do so much of at once is answering one, so its
        // place is given back here.
        // A request that may have changed a page, and was taken: what is
        // kept of the page is not the page any more.
        let safe = [
            http::Method::GET,
            http::Method::HEAD,
            http::Method::OPTIONS,
            http::Method::TRACE,
        ];
        if ctx.cache.is_some()
            && !safe.contains(&session.req_header().method)
            && (response.status.is_success() || response.status.is_redirection())
            && let Some(cache) = crate::cache::get()
            && let Some(key) = ctx.cache_key(session.req_header())
        {
            cache.forget(&key);
        }
        // An answer to a client that has been banned since it asked is not
        // passed on, nor what it sets: the ban's is, with no body where the
        // upstream's has none.
        if !response.status.is_informational() && banned_since(ctx) {
            // The answer from here on is the proxy's own.
            ctx.theirs = false;
            let empty = session.req_header().method == http::Method::HEAD
                || matches!(response.status.as_u16(), 204 | 304)
                || (response.headers.get(http::header::CONTENT_LENGTH)).is_some_and(|n| n == "0");
            let names: Vec<_> = response.headers.keys().cloned().collect();
            for name in names {
                response.remove_header(&name);
            }
            response.set_status(403)?;
            response.insert_header(http::header::CACHE_CONTROL, "no-store")?;
            if empty {
                response.insert_header(http::header::CONTENT_LENGTH, "0")?;
            } else {
                // Its length, so that the answer is whole once it is sent,
                // and the upstream is let go of then: it may be a stream
                // with no end.
                let forbidden = Bytes::from_static(b"Forbidden\n");
                response.insert_header(http::header::CONTENT_LENGTH, forbidden.len())?;
                response.insert_header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")?;
                session.set_keepalive(None);
                ctx.replaced = Some(forbidden);
                (ctx.replacing, ctx.cut) = (true, true);
            }
            return Ok(());
        }
        let upgraded = response.status.as_u16() == 101 && session.is_upgrade_req();
        // What the client sends from here on is no body of its request, and
        // not held to the pace that a body it had was held to: it has the
        // route's patience again, which that pace had taken the place of.
        if upgraded
            && ctx.body_from.take().is_some()
            && let Some(pool) = &ctx.pool
        {
            session.set_read_timeout(Some(pool.timeout));
        }
        ctx.event_stream = is_event_stream(response);
        if upgraded
            && is_websocket(&session.req_header().headers)
            && is_websocket(&response.headers)
        {
            crate::head::websocket();
        }
        if upgraded || ctx.event_stream {
            crate::drain::long_lived();
            ctx.place = None;
        }
        // A call that fails before it has answered anything says so here.
        // And a call may be a stream, which at a shutdown is ended like the
        // other things that have no end.
        if ctx.grpc {
            ctx.grpc_status = crate::grpc::status(&response.headers);
            crate::drain::call(ctx.start);
        }
        if let Some(pool) = &ctx.pool {
            pool.header_down.response(response, &facts(session, ctx))?;
        }
        // After what the config does to the headers, which is not meant
        // for this one. A response that sets it is for this client alone:
        // a cache between the proxy and its clients is told so, or it may
        // hand the cookie to everybody.
        // Not on a head that only announces the response.
        let announces = response.status.is_informational() && response.status.as_u16() != 101;
        if !announces && let Some(cookie) = ctx.stick.take() {
            response.append_header(http::header::SET_COOKIE, cookie)?;
            response.append_header(http::header::CACHE_CONTROL, "private")?;
        }
        // An upstream's error, for a browser, is answered with the site's
        // page for it, where the site says so. Not for a program, which
        // reads what the upstream says.
        let status = response.status.as_u16();
        // One that says it has no body is passed on as it is: a page in
        // its place would have to be written with a body that Pingora may
        // never be asked for.
        let empty = response
            .headers
            .get(http::header::CONTENT_LENGTH)
            .is_some_and(|n| n == "0");
        if status >= 400
            && !empty
            && !ctx.grpc
            && let Some(page) = (ctx.pages.as_ref()).and_then(|pages| pages.error(status, true))
            && crate::pages::browsing(session.req_header())
            && !crate::pages::for_programs(response)
        {
            let body = page.body(status, ctx.trace_id());
            for name in crate::pages::OF_THE_BODY {
                response.remove_header(*name);
            }
            // No length either: the page goes with the first part of the
            // upstream's body, and if none comes the answer ends empty,
            // where a length with nothing behind it would break it. In
            // chunks, as Pingora sends what has no length, so that the
            // connection is kept; HTTP/2 and 3 leave the word out.
            // An HTTP/1.0 client knows no chunks: its answer ends with
            // the connection.
            if session.req_header().version >= http::Version::HTTP_11 {
                response.set_version(http::Version::HTTP_11);
                response.insert_header(http::header::TRANSFER_ENCODING, "chunked")?;
            }
            response.insert_header(http::header::CONTENT_TYPE, page.content_type())?;
            response.insert_header(http::header::CACHE_CONTROL, "no-store")?;
            ctx.replaced = Some(body);
            ctx.replacing = true;
        }
        Ok(())
    }

    /// The body of an upstream's error that a page replaces is not passed
    /// on, and the page is, at its end.
    fn response_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Ctx,
    ) -> Result<Option<Duration>> {
        // In place of the first part of the upstream's body, whether or not
        // it is the last: of an answer kept in the cache and served again,
        // none is said to be.
        if ctx.replacing {
            let head = session.req_header().method == http::Method::HEAD;
            let first = ctx.replaced.is_some();
            *body = ctx.replaced.take().filter(|_| !head);
            // Over HTTP/2 and 3 an answer ends with the upstream's, whatever
            // its length says: more of an upstream that may have no end cuts
            // the request short, after the page.
            if ctx.cut && !first && !end_of_stream {
                return Error::e_explain(
                    ErrorType::ConnectionClosed,
                    "the client was banned while it was answered",
                );
            }
        }
        let _ = end_of_stream;
        Ok(None)
    }

    /// How a gRPC call went is said after its body.
    async fn response_trailer_filter(
        &self,
        _session: &mut Session,
        trailers: &mut http::HeaderMap,
        ctx: &mut Ctx,
    ) -> Result<Option<Bytes>> {
        if ctx.grpc {
            ctx.grpc_status = crate::grpc::status(trailers).or(ctx.grpc_status);
        }
        Ok(None)
    }

    /// Failures are reported by `logging`, on the request's own line.
    fn suppress_error_log(&self, _session: &Session, _ctx: &Ctx, _e: &Error) -> bool {
        true
    }

    /// Replaces Pingora's line about an attempt that will be retried, and
    /// about a client's error passed over so that its page can be kept.
    fn suppress_proxy_warn_log(
        &self,
        session: &Session,
        ctx: &Ctx,
        e: &Error,
        context: ProxyWarnLogContext,
    ) -> bool {
        // A client that left while its page was being kept: the page is
        // fetched to its end all the same, and nothing failed. The line of
        // the request says that the client ended it. One that failed
        // otherwise is the client's problem, said as such.
        if context == ProxyWarnLogContext::DownstreamCache {
            match let_go(e) {
                true => ctx
                    .left_while_kept
                    .store(true, std::sync::atomic::Ordering::Relaxed),
                false => log::info!(
                    "a client of {}{} failed while its page was being kept, which is fetched all the same: {}",
                    ctx.host,
                    ctx.asked_path
                        .as_deref()
                        .unwrap_or(session.req_header().uri.path()),
                    reason(e)
                ),
            }
            return true;
        }
        // An upstream that closes a connection in good order has not
        // failed, and each request it had not looked at would say so.
        if unseen(e) {
            return true;
        }
        log::warn!(
            "upstream {} failed, trying again: {}",
            (ctx.upstream.as_ref()).map_or("-".to_string(), crate::upstream::shown),
            reason(e)
        );
        true
    }

    async fn logging(&self, session: &mut Session, e: Option<&Error>, ctx: &mut Ctx) {
        // A client that has not sent all of this request is waited on if
        // its connection is closed now that it is answered.
        if still_sending(session) {
            crate::head::sending();
        }
        // A fetch that ends because nobody reads it has not failed.
        let e = e.filter(|e| !given_up(e));
        let req = session.req_header();
        let status = session.response_written().map_or(0, |r| r.status.as_u16());
        // A gRPC call says how it went beside its HTTP status, which is 200
        // whatever happened: it is counted, logged and held against its
        // client as the status that stands for how it went. What the proxy
        // answered itself is what it meant.
        let status = match (ctx.meant, ctx.grpc_status) {
            (Some(meant), _) => meant,
            (None, Some(went)) if status == 200 => crate::grpc::stands_for(went),
            _ => status,
        };
        if let Some(stats) = ctx.stats.take() {
            metrics::IN_FLIGHT.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            stats.record(status, ctx.start.elapsed());
        }
        // A body that was not waited for and never ended, or that nobody
        // read: what passed of it is found now.
        if let (Some(late), Some(policy)) = (ctx.late.take(), ctx.policy) {
            // Nothing is refused any more: what would have been, struck.
            let found = late.found(policy, false).map(|found| LateFound {
                what: match found.refused {
                    true => "struck",
                    false => found.what,
                },
                refused: false,
                ..found
            });
            keep_late(ctx, found);
        }
        // What the site refused counts towards a ban, except the refusals
        // of a ban itself.
        if let Some((site, client)) = ctx.watched.take()
            && !matches!(ctx.security, Some(("banned" | "challenged" | "cleared", _)))
        {
            let path = ctx.asked_path.as_deref().unwrap_or(req.uri.path());
            // A finding that struck nobody and is about something else,
            // such as an odd escape in the query, does not make the request
            // any less of a probe: a scanner would add `?x=%` to all it
            // asks for.
            let found = match ctx.found {
                Some(false) if !ctx.found_in_path => None,
                found => found,
            };
            // Being asked for a password is no failure, see `asked`: what
            // was found in the request still counts.
            // Nor is being given a task, which a request that something
            // was found in is too.
            let asked = ctx.asked || ctx.task;
            let counted = if asked || ctx.refused_seen || ctx.refused_with_others {
                0
            } else if ctx.held && status == 0 {
                429
            } else {
                status
            };
            let answered = (site.security).answered_under(path, counted, client, found, ctx.policy);
            if let Some(hit) = answered {
                ctx.security.get_or_insert((hit.what, hit.rule.to_string()));
            }
        }
        // What the requests of the moment have in common is counted of
        // every one, written to the log or not: `porten top`. Not of one
        // that the proxy made itself, to renew a page it keeps.
        if session.subrequest_ctx.is_none() {
            let agent = req.headers.get(http::header::USER_AGENT);
            let agent = agent.map(|agent| String::from_utf8_lossy(agent.as_bytes()));
            crate::top::record(&crate::top::Seen {
                client: ctx.client.or_else(|| peer_ip(session)),
                fingerprint: fingerprint(session, ctx),
                host: match ctx.host.as_str() {
                    "" => "-",
                    host => host,
                },
                path: ctx.asked_path.as_deref().unwrap_or(req.uri.path()),
                agent: agent.as_deref(),
                status,
                theirs: ctx.theirs,
                bytes: session.body_bytes_sent() as u64,
            });
        }
        // Not over yet: what carries its connection says when it is.
        if ctx.carried {
            return;
        }
        let trace_id = (ctx.trace.as_ref()).map(|trace| crate::trace::hex(&trace.trace));
        ctx.finish_trace(session, e);
        // What the cache did is counted whether or not it is written.
        let phase = match session.cache.phase() {
            porten_base::cache::CachePhase::Hit if ctx.stale_while_renewed => {
                porten_base::cache::CachePhase::StaleUpdating
            }
            phase => phase,
        };
        let did = (ctx.cache.as_ref()).map(|_| crate::cache::outcome(phase));
        let level = e.map_or(log::Level::Info, |e| severity(e, status));
        if level > log::max_level() {
            return;
        }
        // A request on a path with no lines has one all the same where
        // something was wrong with it: it failed, was answered with an
        // error, was turned away otherwise, or a rule noted it.
        let wrong = e.is_some() || status >= 400 || ctx.turned_away || ctx.security.is_some();
        if ctx.quiet && !wrong {
            return;
        }
        let req = session.req_header();
        let client = ctx.client.or_else(|| peer_ip(session));
        let (shape, formatted) = crate::logger::shape_now();
        let mut line = match shape {
            crate::logger::Shape::Fields => {
                crate::logger::Line::request(level).written_as(formatted)
            }
            crate::logger::Shape::Common { combined } => {
                let header = |name: &http::HeaderName| match combined {
                    true => crate::logger::header_value(&req.headers, name),
                    false => None,
                };
                let (referer, agent) = (
                    header(&http::header::REFERER),
                    header(&http::header::USER_AGENT),
                );
                let asked = (req.uri.path_and_query()).map_or("/", |asked| asked.as_str());
                crate::logger::Common {
                    client,
                    user: ctx.user.as_deref(),
                    at: std::time::SystemTime::now() - ctx.start.elapsed(),
                    method: req.method.as_str(),
                    target: ctx.asked_uri.as_deref().unwrap_or(asked),
                    version: version_text(req.version),
                    status,
                    bytes: session.body_bytes_sent() as u64,
                    referer: referer.as_deref(),
                    agent: agent.as_deref(),
                    combined,
                    formatted,
                }
                .write();
                // Apache's line says nothing of why a request failed: the
                // other lines do.
                match e {
                    Some(_) => crate::logger::Line::failed_request(level),
                    None => return,
                }
            }
        };
        // A request that failed before it was routed has only its peer.
        match client {
            Some(client) => line.address("client", client, None),
            None => line.text("client", ""),
        }
        line.text("method", req.method.as_str());
        line.text("host", &ctx.host);
        let path = ctx.asked_path.as_deref().unwrap_or(req.uri.path());
        line.text("path", path);
        line.number("status", u64::from(status));
        if let Some(went) = ctx.grpc_status {
            line.number("grpc_status", u64::from(went));
        }
        line.number("ms", ctx.start.elapsed().as_millis() as u64);
        match (
            &ctx.upstream,
            ctx.upstream.as_ref().and_then(|up| up.as_inet()),
        ) {
            (_, Some(upstream)) => line.address("upstream", upstream.ip(), Some(upstream.port())),
            (Some(upstream), None) => line.text("upstream", &crate::upstream::shown(upstream)),
            (None, _) => line.text("upstream", "-"),
        }
        if let Some(queued) = ctx.queued {
            line.number("queued_ms", queued.as_millis() as u64);
        }
        if let Some(did) = did {
            line.text("cache", did);
        }
        if ctx.canary {
            line.text("arm", "canary");
        }
        // A client that left while its page was kept has had its error
        // passed over (`suppress_proxy_warn_log`).
        let left = e.map_or(
            ctx.left_while_kept
                .load(std::sync::atomic::Ordering::Relaxed),
            left_by_client,
        );
        match e {
            // A stream of events ends no other way: there is nothing to say
            // of it.
            _ if left && ctx.event_stream => {}
            _ if left => line.text("ended", "client"),
            Some(e) => line.text("error", &reason(e)),
            None => {}
        }
        if let Some((what, rule)) = &ctx.security {
            line.text("security", what);
            line.text("rule", rule);
        }
        if let Some(cleared) = &ctx.cleared {
            line.text("cleared", &cleared.to_string());
        }
        if let Some(param) = &ctx.param {
            line.text("param", param);
        }
        if ctx.in_body {
            line.text("where", "body");
        }
        if let Some(subject) = &ctx.client_cert {
            line.text("client_cert", subject);
        }
        if let Some(trace_id) = &trace_id {
            line.text("trace_id", trace_id);
        }
        let picked = crate::logger::picked();
        // Made for the line where the config asks for it by name: the
        // line of every request has one then, as with nginx's.
        let id = match picked.named && crate::logger::has("request_id") {
            true => Some(ctx.request_id.get()),
            false => ctx.request_id.made(),
        };
        if let Some(id) = id {
            line.text("request_id", id);
        }
        if let Some(why) = &ctx.no_client_cert {
            line.text("refused", why);
        }
        if crate::logger::has("bytes") {
            line.number("bytes", session.body_bytes_sent() as u64);
        }
        if let Some(user) = ctx.user.as_ref().filter(|_| crate::logger::has("user")) {
            line.text("user", user);
        }
        if !picked.vars.is_empty() {
            use crate::config::Values;
            let facts = facts(session, ctx);
            let mut value = String::new();
            for (name, var) in &picked.vars {
                value.clear();
                facts.value(var, &mut value);
                if !value.is_empty() {
                    line.text(name, &value);
                }
            }
        }
        let req = session.req_header();
        for (key, name) in &picked.request_headers {
            if let Some(value) = crate::logger::header_value(&req.headers, name) {
                line.text(key, &value);
            }
        }
        if let Some(response) = session.response_written() {
            for (key, name) in &picked.response_headers {
                if let Some(value) = crate::logger::header_value(&response.headers, name) {
                    line.text(key, &value);
                }
            }
        }
        line.write();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_length_is_read_as_pingora_frames_it() {
        let length = |values: &[&str]| {
            let mut headers = http::HeaderMap::new();
            for value in values {
                headers.append(http::header::CONTENT_LENGTH, value.parse().unwrap());
            }
            content_length(&headers)
        };
        assert_eq!(length(&["5"]), Some(5));
        assert_eq!(length(&["5, 5"]), Some(5));
        assert_eq!(length(&["5", " 5 "]), Some(5));
        for unframed in [&["5, 6"][..], &["5", "6"], &["+5"], &["5,"], &["-1"], &[]] {
            assert_eq!(length(unframed), None, "{unframed:?}");
        }
    }

    fn host(uri: &str, header: Option<&str>) -> String {
        let mut req = RequestHeader::build("GET", uri.as_bytes(), None).unwrap();
        if let Some(h) = header {
            req.insert_header("Host", h).unwrap();
        }
        request_host(&req)
    }

    #[test]
    fn failures_are_summarised() {
        // What request_body_filter raises, wrapped the way Pingora wraps it.
        let too_large = Error::explain(HTTPStatus(413), "request body over the route's max_body")
            .more_context("Peer: addr: 10.0.0.1:80");
        assert_eq!(reason(&too_large), "request body over the route's max_body");
        // Still the client's doing when the upstream had answered first.
        assert_eq!(severity(&too_large, 200), log::Level::Info);

        let refused = Error::because(
            ConnectRefused,
            "connecting to 10.0.0.1:80",
            std::io::Error::other("connection refused"),
        )
        .into_up()
        .more_context("Peer: addr: 10.0.0.1:80");
        assert_eq!(
            reason(&refused),
            "ConnectRefused: connecting to 10.0.0.1:80 (connection refused)"
        );
        assert_eq!(severity(&refused, 502), log::Level::Warn);
        let bare = Error::new_up(ConnectTimedout).more_context("Peer: addr: 10.0.0.1:80");
        assert_eq!(reason(&bare), "ConnectTimedout");
        assert_eq!(severity(&bare, 504), log::Level::Warn);

        let none_healthy = Error::explain(HTTPStatus(502), "no healthy upstream");
        assert_eq!(reason(&none_healthy), "no healthy upstream");
        assert_eq!(severity(&none_healthy, 502), log::Level::Warn);

        let gone = Error::new_down(ConnectionClosed);
        assert_eq!(severity(&gone, 0), log::Level::Info);
        let bug = Error::explain(InternalError, "no upstream pool for this request");
        assert_eq!(
            reason(&bug),
            "InternalError: no upstream pool for this request"
        );
        assert_eq!(severity(&bug, 500), log::Level::Error);
    }

    #[test]
    fn a_client_that_leaves_is_told_from_one_that_fails() {
        use std::io::{Error as Io, ErrorKind};
        let down = |e: Box<Error>| e.into_down();
        let closed = |reason: h2::Reason| {
            down(Error::explain(
                H2Error,
                format!("Client closed H2, reason: {reason}"),
            ))
        };
        let left = [
            Error::new_down(ConnectionClosed),
            // Wrapped on the way up.
            down(Error::because(
                InternalError,
                "proxying",
                Error::explain(ConnectionClosed, "the client stopped the request"),
            )),
            closed(h2::Reason::NO_ERROR),
            closed(h2::Reason::CANCEL),
            down(Error::because(
                WriteError,
                "writing",
                Io::from(ErrorKind::BrokenPipe),
            )),
            down(Error::because(
                ReadError,
                "idle",
                Io::from(ErrorKind::ConnectionReset),
            )),
            down(Error::because(
                ReadError,
                "tls",
                Io::from(ErrorKind::UnexpectedEof),
            )),
        ];
        for e in &left {
            assert!(left_by_client(e), "{e}");
        }
        let failed = [
            // The upstream's, not the client's.
            Error::new_up(ConnectionClosed),
            Error::because(WriteError, "to upstream", Io::from(ErrorKind::BrokenPipe)).into_up(),
            // A client that says something was wrong.
            closed(h2::Reason::PROTOCOL_ERROR),
            closed(h2::Reason::INTERNAL_ERROR),
            // h2 telling of a reason it found itself, not one it was sent.
            down(Error::because(
                H2Error,
                "writing",
                h2::Error::from(h2::Reason::CANCEL),
            )),
            // Too slow, or wrong.
            Error::new_down(ReadTimedout),
            Error::new_down(WriteTimedout),
            down(Error::because(
                ReadError,
                "tls",
                Io::other("bad record mac"),
            )),
            Error::new_down(InvalidHTTPHeader),
        ];
        for e in &failed {
            assert!(!left_by_client(e), "{e}");
        }
    }

    #[test]
    fn request_host_forms() {
        assert_eq!(host("/", Some("Example.com")), "example.com");
        assert_eq!(host("/", Some("example.com:8080")), "example.com");
        assert_eq!(host("/", Some("[::1]:8080")), "::1");
        assert_eq!(host("/", Some("[::1]")), "::1");
        // HTTP/2 carries the host in the URI instead of a Host header.
        let mut h2 = RequestHeader::build("GET", b"/", None).unwrap();
        h2.set_uri("https://H2.example.com:8443/x".parse().unwrap());
        assert_eq!(request_host(&h2), "h2.example.com");
        assert_eq!(host("/", None), "");
    }

    #[test]
    fn a_host_is_written_with_nothing_or_a_port_after_it() {
        let written = |host: &str| {
            let mut req = RequestHeader::build("GET", b"/", None).unwrap();
            req.insert_header("Host", host).unwrap();
            crate::config::host_written_well(&req)
        };
        for well in [
            "example.com",
            "example.com.",
            "example.com:8080",
            "example.com:",
            "example.com:65535",
            "[::1]",
            "[::1]:8080",
            "[::1]:",
            "[2001:db8::1]:443",
            "192.0.2.1:80",
        ] {
            assert!(written(well), "{well}");
        }
        for badly in [
            "example.com:abc",
            "example.com:80/path",
            "example.com:80, other.example",
            "example.com:80@evil.example",
            "evil.example@example.com",
            "example.com:65536",
            "example.com:+80",
            "example.com: 80",
            "[::1",
            "[::1]8080",
            "[::1]:80x",
            "[::1]x:80",
            // A name with a colon in it, and a name in brackets, which a
            // wildcard would take for a name of its own.
            "evil.example:x.example.com:80",
            "evil.example:x.example.com",
            "[x.example.com]",
            "[evil.example:x.example.com]:80",
            "::1",
            // No name at all before the port.
            ":80",
            ".",
            ".:80",
        ] {
            assert!(!written(badly), "{badly}");
        }
        // HTTP/2 and HTTP/3 carry it in the URI.
        let over_h2 = |uri: &str| {
            let mut req = RequestHeader::build("GET", b"/", None).unwrap();
            req.set_uri(uri.parse().unwrap());
            crate::config::host_written_well(&req)
        };
        assert!(over_h2("https://h2.example.com:8443/x"));
        assert!(over_h2("https://h2.example.com/x"));
        assert!(!over_h2("https://h2.example.com:abc/x"));
        assert!(!over_h2("https://user@h2.example.com/x"));
        // None at all is for the caller to mind.
        let none = RequestHeader::build("GET", b"/", None).unwrap();
        assert!(crate::config::host_written_well(&none));
    }
}
