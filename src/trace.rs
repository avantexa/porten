//! Spans of requests, sent to an OpenTelemetry collector over OTLP/HTTP.
//!
//! A request is one SERVER span, and each time it is sent to an upstream one
//! CLIENT span under it, whose id the upstream is told in `traceparent`
//! ([W3C Trace Context]). Names and attributes are those of OpenTelemetry's
//! stable conventions for HTTP. What a client says it is part of is taken up
//! only from a proxy that is trusted: from anyone else, it is linked to, and
//! a trace of the proxy's own is started.
//!
//! The spans are written in protobuf by hand: the few messages of the export
//! need no generated code, and the proxy no crate for it.
//!
//! [W3C Trace Context]: https://www.w3.org/TR/trace-context/

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fmt::Display;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::{HeaderMap, HeaderValue};
use porten_base::protocols::Digest;
use porten_base::protocols::tls::SslDigest;

use crate::config::{Sample, Tracing};

pub type TraceId = [u8; 16];
pub type SpanId = [u8; 8];

pub const TRACEPARENT: &str = "traceparent";
pub const TRACESTATE: &str = "tracestate";

/// The trace a request says it is part of, as `traceparent` says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parent {
    pub trace: TraceId,
    pub span: SpanId,
    pub sampled: bool,
}

/// One `traceparent`, if it is one: lower-case hex, no id of zeros, and of
/// a version after 00 what 00 has, which is all that is known of it.
pub fn parse(value: &[u8]) -> Option<Parent> {
    if value.len() < 55 {
        return None;
    }
    let version = hex_byte(&value[0..2])?;
    let exact = version == 0;
    if version == 0xff
        || (exact && value.len() != 55)
        || (!exact && value.len() > 55 && value[55] != b'-')
    {
        return None;
    }
    if value[2] != b'-' || value[35] != b'-' || value[52] != b'-' {
        return None;
    }
    let mut trace = [0u8; 16];
    for (i, byte) in trace.iter_mut().enumerate() {
        *byte = hex_byte(&value[3 + 2 * i..5 + 2 * i])?;
    }
    let mut span = [0u8; 8];
    for (i, byte) in span.iter_mut().enumerate() {
        *byte = hex_byte(&value[36 + 2 * i..38 + 2 * i])?;
    }
    let flags = hex_byte(&value[53..55])?;
    if trace == [0; 16] || span == [0; 8] {
        return None;
    }
    Some(Parent {
        trace,
        span,
        sampled: flags & 1 == 1,
    })
}

fn hex_byte(two: &[u8]) -> Option<u8> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    Some(digit(two[0])? << 4 | digit(two[1])?)
}

pub fn hex(bytes: &[u8]) -> String {
    let mut text = vec![0; bytes.len() * 2];
    hex_into(&mut text, bytes);
    String::from_utf8(text).expect("hex digits")
}

/// The bytes in lower-case hex, into `out`, which is twice as long.
fn hex_into(out: &mut [u8], bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for (two, byte) in out.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
        two[0] = DIGITS[usize::from(byte >> 4)];
        two[1] = DIGITS[usize::from(byte & 15)];
    }
}

thread_local! {
    /// Each thread's ids: a count, hashed with a key of the thread's own,
    /// which the system chose. A client may be shown the id of its trace
    /// (`{trace}` on a page), and must not be able to tell from it what
    /// those of other requests are, or will be: they could be quoted as
    /// its own. A generator whose next number follows from the last one
    /// tells that; SipHash with a key that is not known does not, and
    /// costs some 20 ns, where a call to the system for each id would cost
    /// more than all the rest of a span.
    static NEXT: (std::hash::RandomState, Cell<u64>) =
        (std::hash::RandomState::new(), Cell::new(0));
}

fn random() -> u64 {
    use std::hash::BuildHasher;
    NEXT.with(|(key, count)| {
        let n = count.get().wrapping_add(1);
        count.set(n);
        key.hash_one(n)
    })
}

fn span_id() -> SpanId {
    loop {
        let id = random();
        if id != 0 {
            return id.to_be_bytes();
        }
    }
}

fn trace_id() -> TraceId {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&random().to_be_bytes());
    id[8..].copy_from_slice(&span_id());
    id
}

/// Whether a trace that starts here is kept: by the last 56 bits of its id,
/// which are random as W3C Trace Context's second level has them, so that
/// every replica keeps the same traces.
fn chosen(trace: &TraceId, sample: Sample) -> bool {
    let last = u64::from_be_bytes(trace[8..].try_into().expect("8 bytes")) >> 8;
    let threshold = (u128::from(sample.0) << 56) / 1_000_000;
    u128::from(last) < threshold
}

/// A try at an upstream: a CLIENT span.
#[derive(Debug)]
struct Attempt {
    span: SpanId,
    start: SystemTime,
    end: Option<SystemTime>,
    address: Option<(IpAddr, u16)>,
    status: Option<u16>,
    error: Option<&'static str>,
    /// How a gRPC call it made went, where not well.
    grpc_failed: Option<u32>,
    /// The connection it went over, where it got one.
    connection: Option<Connection>,
}

/// The connection a try went over.
#[derive(Debug)]
struct Connection {
    /// Whether it was made before, for another request.
    reused: bool,
    /// Its TLS, where it has any.
    tls: Option<Arc<SslDigest>>,
    /// When it was made, and how long that took: of a connection made for
    /// the try. One made before still carries the times of when it was.
    connect: Option<(SystemTime, Duration)>,
    /// When its TLS handshake began, and how long it took.
    handshake: Option<(SystemTime, Duration)>,
}

/// What is known of a request's trace while it is served.
#[derive(Debug)]
pub struct Trace {
    pub trace: TraceId,
    /// The SERVER span.
    pub span: SpanId,
    parent: Option<SpanId>,
    /// The trace a client that is not trusted said it was part of.
    link: Option<Parent>,
    pub sampled: bool,
    start: SystemTime,
    /// The path pattern of the route that served it.
    pub route: Option<String>,
    attempts: Vec<Attempt>,
}

impl Trace {
    /// The trace of a request with these headers, which come from a
    /// trusted proxy or not, started `ago`.
    pub fn begin(headers: &HeaderMap, trusted: bool, sample: Sample, ago: Duration) -> Trace {
        let mut said = headers.get_all(TRACEPARENT).iter();
        let parent = match (said.next(), said.next()) {
            (Some(one), None) => parse(one.as_bytes()),
            _ => None,
        };
        let start = SystemTime::now() - ago;
        let span = span_id();
        match parent {
            Some(parent) if trusted => Trace {
                trace: parent.trace,
                span,
                parent: Some(parent.span),
                link: None,
                sampled: parent.sampled,
                start,
                route: None,
                attempts: Vec::new(),
            },
            _ => {
                let trace = trace_id();
                Trace {
                    trace,
                    span,
                    parent: None,
                    link: parent,
                    sampled: chosen(&trace, sample),
                    start,
                    route: None,
                    attempts: Vec::new(),
                }
            }
        }
    }

    /// What `traceparent` says for a span of this trace.
    pub fn traceparent(&self, span: &SpanId) -> HeaderValue {
        let mut text = *b"00-00000000000000000000000000000000-0000000000000000-00";
        hex_into(&mut text[3..35], &self.trace);
        hex_into(&mut text[36..52], span);
        if self.sampled {
            text[54] = b'1';
        }
        HeaderValue::from_bytes(&text).expect("hex digits")
    }

    /// The span that the request in hand is to name to its upstream: the
    /// try under way, or the request's own.
    pub fn current(&self) -> &SpanId {
        match self.attempts.last() {
            Some(attempt) if attempt.end.is_none() => &attempt.span,
            _ => &self.span,
        }
    }

    /// A try at an upstream starts; one before it that is still open has
    /// failed on the way.
    pub fn attempt(&mut self, address: Option<(IpAddr, u16)>) {
        self.failed("retried");
        self.attempts.push(Attempt {
            span: span_id(),
            start: SystemTime::now(),
            end: None,
            address,
            status: None,
            error: None,
            grpc_failed: None,
            connection: None,
        });
    }

    /// The try under way has its connection to the upstream: one `reused`,
    /// or one made for it, of which `digest` says when and how.
    pub fn connected(&mut self, reused: bool, digest: Option<&Digest>) {
        let Some(attempt) = self.attempts.last_mut() else {
            return;
        };
        if attempt.end.is_some() {
            return;
        }
        let tls = digest.and_then(|digest| digest.ssl_digest.clone());
        // Of each layer, beginning with the one nearest the network: when
        // it began and how long it took, where that was measured. When is
        // told by when it was done, which Pingora notes a moment before the
        // end of what it measures for the connection: a little early, and
        // never before the try itself began.
        let began = attempt.start;
        let mut layers = (digest.filter(|_| !reused))
            .into_iter()
            .flat_map(|digest| &digest.timing_digest)
            .map(|layer| {
                let layer = layer.as_ref()?;
                let took = layer.establishment_duration?;
                let start = layer.established_ts.checked_sub(took)?;
                Some((start.max(began), took))
            });
        let connect = layers.next().flatten();
        let handshake = layers.next().flatten().filter(|_| tls.is_some());
        attempt.connection = Some(Connection {
            reused,
            tls,
            connect,
            handshake,
        });
    }

    /// The try under way is not one after all: the request is given back
    /// to Pingora, which makes it again.
    pub fn untried(&mut self) {
        if self
            .attempts
            .last()
            .is_some_and(|attempt| attempt.end.is_none())
        {
            self.attempts.pop();
        }
    }

    /// The try under way has failed, as `why` says.
    pub fn failed(&mut self, why: &'static str) {
        if let Some(attempt) = self.attempts.last_mut()
            && attempt.end.is_none()
        {
            attempt.error.get_or_insert(why);
            attempt.end = Some(SystemTime::now());
        }
    }

    /// The upstream has answered. What it says before its answer, such as
    /// `103 Early Hints`, is not the answer.
    pub fn answered(&mut self, status: u16) {
        if (100..200).contains(&status) && status != 101 {
            return;
        }
        if let Some(attempt) = self.attempts.last_mut()
            && attempt.end.is_none()
        {
            attempt.status = Some(status);
        }
    }

    /// The request is done: its spans go to the collector, if the trace is
    /// kept, written for it by the thread that served the request.
    pub fn finish(mut self, request: &Request) {
        if !self.sampled {
            return;
        }
        let end = SystemTime::now();
        self.spans(request, end, write);
    }

    /// The spans of the request and its tries, one after the other: what
    /// they say is borrowed from the request, and is neither copied nor
    /// formatted until it is written.
    fn spans(&mut self, request: &Request, end: SystemTime, mut each: impl FnMut(&Span)) {
        let method = known_method(request.method);
        // The last try's call is the one whose status the upstream said:
        // any but OK is a failure, for the client's side of a call.
        if let (Some(went @ 1..), Some(last)) = (request.grpc, self.attempts.last_mut())
            && last.status.is_some()
        {
            last.grpc_failed = Some(went);
        }
        let mut server = Span {
            trace: self.trace,
            id: self.span,
            parent: self.parent,
            remote_parent: self.parent.is_some(),
            name: (method, self.route.as_deref()),
            kind: SERVER,
            start: self.start,
            end,
            attributes: Attributes::default(),
            link: self.link,
            error: false,
        };
        let attributes = &mut server.attributes;
        attributes.push("http.request.method", Value::Text(method));
        if method == "_OTHER" {
            attributes.push(
                "http.request.method_original",
                Value::Text(cut(request.method)),
            );
        }
        attributes.push("url.scheme", Value::Text(request.scheme));
        attributes.push("url.path", Value::Text(cut(request.path)));
        attributes.push("server.address", Value::Text(cut(request.host)));
        attributes.push("network.protocol.version", Value::Text(request.protocol));
        if let Some(client) = request.client {
            attributes.push("client.address", Value::Address(client));
        }
        if let Some(route) = &self.route {
            attributes.push("http.route", Value::Text(route));
        }
        if request.status != 0 {
            attributes.push(
                "http.response.status_code",
                Value::Int(i64::from(request.status)),
            );
        }
        if let Some(went) = request.grpc {
            attributes.push("rpc.grpc.status_code", Value::Int(i64::from(went)));
        }
        // A gRPC call that failed on the server's side, as OpenTelemetry's
        // conventions for RPC have it.
        let grpc_failed = request
            .grpc
            .filter(|went| matches!(went, 2 | 4 | 12 | 13 | 14 | 15));
        if request.status >= 500 {
            server.error = true;
            attributes.push("error.type", Value::Code(u32::from(request.status)));
        } else if let Some(went) = grpc_failed {
            server.error = true;
            attributes.push("error.type", Value::Code(went));
        } else if let Some(why) = request.error {
            server.error = true;
            attributes.push("error.type", Value::Text(why));
        }
        each(&server);
        for (resent, attempt) in self.attempts.iter().enumerate() {
            let mut client = Span {
                trace: self.trace,
                id: attempt.span,
                parent: Some(self.span),
                remote_parent: false,
                name: (method, None),
                kind: CLIENT,
                start: attempt.start,
                end: attempt.end.unwrap_or(end),
                attributes: Attributes::default(),
                link: None,
                error: false,
            };
            let attributes = &mut client.attributes;
            attributes.push("http.request.method", Value::Text(method));
            if let Some((ip, port)) = attempt.address {
                attributes.push("server.address", Value::Address(ip));
                attributes.push("server.port", Value::Int(i64::from(port)));
            }
            if resent > 0 {
                attributes.push("http.request.resend_count", Value::Int(resent as i64));
            }
            if let Some(status) = attempt.status {
                attributes.push("http.response.status_code", Value::Int(i64::from(status)));
            }
            if let Some(connection) = &attempt.connection {
                attributes.push("porten.connection.reused", Value::Bool(connection.reused));
                if let Some(tls) = &connection.tls {
                    if let Some(version) = tls_version(&tls.version) {
                        attributes.push("tls.protocol.version", Value::Text(version));
                    }
                    if !tls.cipher.is_empty() {
                        attributes.push("tls.cipher", Value::Text(cipher(&tls.cipher)));
                    }
                }
                if let Some((_, took)) = connection.connect {
                    attributes.push("porten.connect.duration", Value::Seconds(took));
                }
                if let Some((_, took)) = connection.handshake {
                    attributes.push("porten.tls.handshake.duration", Value::Seconds(took));
                }
            }
            // An answer that broke off on its way failed, whatever its
            // status said; one that never came did too, if only because
            // the request ended before it.
            let failed = match (attempt.status, attempt.error) {
                (_, Some(why)) => Some(Value::Text(why)),
                (Some(status), None) if status >= 400 => Some(Value::Code(u32::from(status))),
                (Some(_), None) => attempt.grpc_failed.map(Value::Code),
                (None, None) => Some(Value::Text(request.error.unwrap_or("_OTHER"))),
            };
            if let Some(why) = failed {
                client.error = true;
                attributes.push("error.type", why);
            }
            each(&client);
            // How its connection was made, where it was made for it.
            let made = attempt
                .connection
                .as_ref()
                .map_or([None, None], |connection| {
                    [
                        connection.connect.map(|made| ("connect", made)),
                        connection.handshake.map(|made| ("TLS handshake", made)),
                    ]
                });
            for (name, (start, took)) in made.into_iter().flatten() {
                each(&Span {
                    trace: self.trace,
                    id: span_id(),
                    parent: Some(attempt.span),
                    remote_parent: false,
                    name: (name, None),
                    kind: INTERNAL,
                    start,
                    end: start + took,
                    attributes: Attributes::default(),
                    link: None,
                    error: false,
                });
            }
        }
    }
}

/// What a client sent is kept to this many bytes in a span, as
/// OpenTelemetry's SDKs limit attributes: a client's long path is not kept
/// by the thousand in the queue.
const LONGEST: usize = 1024;

fn cut(text: &str) -> &str {
    if text.len() <= LONGEST {
        return text;
    }
    let mut end = LONGEST;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// What the SERVER span says of a request.
pub struct Request<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    pub path: &'a str,
    pub host: &'a str,
    pub protocol: &'a str,
    pub client: Option<IpAddr>,
    /// What was written to the client.
    pub status: u16,
    /// How a gRPC call went.
    pub grpc: Option<u32>,
    /// Why the request failed, where it did, and not by its client.
    pub error: Option<&'static str>,
}

/// The methods that the conventions name; any other is `_OTHER`, so that a
/// client cannot make up names without end.
fn known_method(method: &str) -> &str {
    match method {
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "CONNECT" | "OPTIONS" | "TRACE" | "PATCH" => {
            method
        }
        _ => "_OTHER",
    }
}

const INTERNAL: u64 = 1;
const SERVER: u64 = 2;
const CLIENT: u64 = 3;

/// The version of TLS, as OpenTelemetry has it (`1.3`), from what rustls
/// calls it (`TLSv1_3`).
pub(crate) fn tls_version(rustls: &str) -> Option<&'static str> {
    match rustls {
        "TLSv1_3" => Some("1.3"),
        "TLSv1_2" => Some("1.2"),
        "TLSv1_1" => Some("1.1"),
        "TLSv1_0" => Some("1.0"),
        _ => None,
    }
}

/// A cipher suite by its IANA name, as OpenTelemetry has it: rustls calls
/// those of TLS 1.3 `TLS13_`, and the others as IANA does.
pub(crate) fn cipher(rustls: &str) -> &str {
    match rustls {
        "TLS13_AES_128_GCM_SHA256" => "TLS_AES_128_GCM_SHA256",
        "TLS13_AES_256_GCM_SHA384" => "TLS_AES_256_GCM_SHA384",
        "TLS13_CHACHA20_POLY1305_SHA256" => "TLS_CHACHA20_POLY1305_SHA256",
        "TLS13_AES_128_CCM_SHA256" => "TLS_AES_128_CCM_SHA256",
        "TLS13_AES_128_CCM_8_SHA256" => "TLS_AES_128_CCM_8_SHA256",
        other => other,
    }
}

/// What an attribute says. Numbers said as text, and addresses, are
/// written out only as the span is.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Value<'a> {
    Text(&'a str),
    Int(i64),
    /// A number, said as text, as `error.type` has a status.
    Code(u32),
    Address(IpAddr),
    Bool(bool),
    /// A duration, in seconds, as OpenTelemetry has durations.
    Seconds(Duration),
}

/// A span, as it is written: what it says is the request's.
#[derive(Debug)]
pub struct Span<'a> {
    trace: TraceId,
    id: SpanId,
    parent: Option<SpanId>,
    remote_parent: bool,
    /// The method, and the route after it where there is one.
    name: (&'a str, Option<&'a str>),
    kind: u64,
    start: SystemTime,
    end: SystemTime,
    attributes: Attributes<'a>,
    link: Option<Parent>,
    error: bool,
}

/// The attributes of a span, held where the span is: no span here has
/// more than this.
#[derive(Debug, Default)]
struct Attributes<'a> {
    all: [Option<(&'static str, Value<'a>)>; 12],
    count: usize,
}

impl<'a> Attributes<'a> {
    fn push(&mut self, name: &'static str, value: Value<'a>) {
        debug_assert!(self.count < self.all.len(), "{name}");
        if let Some(free) = self.all.get_mut(self.count) {
            *free = Some((name, value));
            self.count += 1;
        }
    }

    fn iter(&self) -> impl Iterator<Item = (&'static str, Value<'a>)> + '_ {
        self.all.iter().map_while(|kept| *kept)
    }
}

/// How many spans go in one export, and how many a thread writes before
/// it hands them over.
const BATCH: usize = 512;
/// How many full batches wait to be sent at most: with the batch each
/// thread is writing, all the spans that wait. A collector that is away,
/// or slow, costs spans, and never the memory of the proxy.
const WAITING: usize = 16;
/// How long a span waits for others to go with it.
const GATHER: Duration = Duration::from_secs(2);
/// The same, once the proxy is stopping.
const HURRIED: Duration = Duration::from_millis(100);
const TIMEOUT: Duration = Duration::from_secs(10);
/// How often an export is tried, at most.
const TRIES: u32 = 3;

/// The spans one thread has written, each as it goes in an export: a
/// `Span` of `ScopeSpans` (field 2), to go between the export's head and
/// nothing after it.
#[derive(Default)]
struct Batch {
    bytes: Vec<u8>,
    spans: usize,
}

/// Room for the spans of a batch, used again once a batch has been sent: a
/// full one's is more than the allocator keeps, and would be asked of the
/// system and given back to it each time. A few are kept, no more.
static SPARE: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
const SPARES: usize = 4;

impl Batch {
    fn new() -> Batch {
        let bytes = lock(&SPARE).pop();
        Batch {
            bytes: bytes.unwrap_or_else(|| Vec::with_capacity(16 * 1024)),
            spans: 0,
        }
    }

    /// Its room, for another batch.
    fn spare(mut self) {
        self.bytes.clear();
        let mut spare = lock(&SPARE);
        if spare.len() < SPARES {
            spare.push(self.bytes);
        }
    }
}

/// Once the proxy is stopping, each span is handed over as it is written:
/// what is still served in the grace period goes as soon as it can, before
/// the proxy is gone.
static HURRY: AtomicBool = AtomicBool::new(false);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The batch each thread is writing. Only that thread writes it, so its
/// lock is never waited for but when the exporter takes from it what has
/// waited long enough.
struct Here {
    batch: Arc<Mutex<Batch>>,
    /// Where a span is written before its length is known.
    scratch: RefCell<Vec<u8>>,
}

/// Every thread's batch, for the exporter to take from.
static THREADS: Mutex<Vec<Weak<Mutex<Batch>>>> = Mutex::new(Vec::new());

/// The full batches, waiting to be sent, and the exporter, told of each.
static FULL: LazyLock<(Mutex<VecDeque<Batch>>, tokio::sync::Notify)> =
    LazyLock::new(|| (Mutex::new(VecDeque::new()), tokio::sync::Notify::new()));

thread_local! {
    static HERE: Here = {
        let batch = Arc::new(Mutex::new(Batch::new()));
        lock(&THREADS).push(Arc::downgrade(&batch));
        Here { batch, scratch: RefCell::new(Vec::with_capacity(1024)) }
    };
}

impl Drop for Here {
    /// A thread that ends hands on what it wrote.
    fn drop(&mut self) {
        let batch = std::mem::take(&mut *lock(&self.batch));
        if batch.spans > 0 {
            hand(batch);
        }
    }
}

/// Spans not sent: no room was left for them, or the collector did not
/// take them.
static LOST: AtomicU64 = AtomicU64::new(0);

/// Writes a span into this thread's batch, and hands the batch over once
/// it is full: the exporter is woken once for each batch, not each span.
fn write(span: &Span) {
    let full = HERE.try_with(|here| {
        let mut scratch = here.scratch.borrow_mut();
        scratch.clear();
        encode_span(&mut scratch, span);
        let mut batch = lock(&here.batch);
        bytes(&mut batch.bytes, 2, &scratch);
        batch.spans += 1;
        let full = batch.spans >= BATCH || HURRY.load(Ordering::Relaxed);
        full.then(|| std::mem::replace(&mut *batch, Batch::new()))
    });
    match full {
        Ok(Some(batch)) => hand(batch),
        Ok(None) => {}
        // The thread is ending.
        Err(_) => {
            LOST.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// A batch goes to wait for the exporter, where there is room: as many
/// batches as `room` says.
fn hand(batch: Batch) {
    hand_with(batch, WAITING);
}

fn hand_with(batch: Batch, room: usize) {
    let (waiting, ready) = &*FULL;
    let mut waiting = lock(waiting);
    // A batch of a few, as a stopping proxy hands over each span, goes
    // with the one before it where both fit in one.
    if let Some(last) = waiting.back_mut()
        && last.spans + batch.spans <= BATCH
    {
        last.bytes.extend_from_slice(&batch.bytes);
        last.spans += batch.spans;
        drop(waiting);
        batch.spare();
        ready.notify_one();
        return;
    }
    if waiting.len() >= room {
        LOST.fetch_add(batch.spans as u64, Ordering::Relaxed);
        return;
    }
    waiting.push_back(batch);
    drop(waiting);
    ready.notify_one();
}

/// What every thread has written and not handed over, once it has waited.
/// The few spans of many threads go together, up to a batch in each
/// export; and those that were each thread's batch have room to wait
/// beside the full ones, a batch for each thread, so that a host of many
/// threads loses none of them to the others.
fn gather() {
    let mut threads = lock(&THREADS);
    threads.retain(|thread| thread.strong_count() > 0);
    let room = WAITING + threads.len();
    let taken: Vec<Batch> = (threads.iter())
        .filter_map(Weak::upgrade)
        .filter_map(|batch| {
            let mut batch = lock(&batch);
            (batch.spans > 0).then(|| std::mem::replace(&mut *batch, Batch::new()))
        })
        .collect();
    drop(threads);
    let mut together: Option<Batch> = None;
    for batch in taken {
        match &mut together {
            Some(going) if going.spans + batch.spans <= BATCH => {
                going.bytes.extend_from_slice(&batch.bytes);
                going.spans += batch.spans;
                batch.spare();
            }
            _ => {
                if let Some(going) = together.replace(batch) {
                    hand_with(going, room);
                }
            }
        }
    }
    if let Some(going) = together {
        hand_with(going, room);
    }
}

/// Sends the spans of requests to the collector that the config names: a
/// batch as soon as a thread has written one, and every two seconds what
/// all of them have written besides. Runs once, on the runtime of the
/// proxy's upkeep, for as long as it does: once the proxy is stopping, what
/// is left to answer in its grace period is still traced, and its spans go
/// as soon as they come.
pub async fn export(
    settings: impl Fn() -> Option<Tracing>,
    mut stopping: tokio::sync::watch::Receiver<bool>,
) {
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::Relaxed) {
        return;
    }
    let mut clients = Clients::default();
    let (mut reported, mut told) = (0, None::<tokio::time::Instant>);
    let mut hurry = false;
    let (waiting, ready) = &*FULL;
    // When what has waited is gathered: a full batch handed over in the
    // meantime does not put it off.
    let mut due = tokio::time::Instant::now() + GATHER;
    loop {
        tokio::select! {
            _ = ready.notified() => {}
            _ = tokio::time::sleep_until(due) => {
                gather();
                due = tokio::time::Instant::now() + if hurry { HURRIED } else { GATHER };
            }
            _ = stopping.changed(), if !hurry => {
                hurry = true;
                HURRY.store(true, Ordering::Relaxed);
                gather();
                due = tokio::time::Instant::now() + HURRIED;
            }
        }
        loop {
            // Taken alone: the lock is not held while the batch is sent.
            let next = lock(waiting).pop_front();
            let Some(batch) = next else {
                break;
            };
            let Some(settings) = settings() else {
                batch.spare();
                continue;
            };
            let count = batch.spans as u64;
            match clients.get(&settings.endpoint) {
                Some(client) => {
                    let body = bytes::Bytes::from(envelope(&settings, &batch.bytes));
                    batch.spare();
                    if let Err(e) = post(client, &settings, body, !hurry).await {
                        LOST.fetch_add(count, Ordering::Relaxed);
                        log::warn!(
                            "tracing: {count} spans not sent to {}: {e}",
                            settings.endpoint
                        );
                    }
                }
                None => {
                    LOST.fetch_add(count, Ordering::Relaxed);
                    batch.spare();
                }
            }
        }
        // What was lost is said once a minute at most.
        let lost = LOST.load(Ordering::Relaxed);
        if lost > reported && told.is_none_or(|told| told.elapsed() >= Duration::from_secs(60)) {
            log::warn!(
                "tracing: {} spans lost since last said, {lost} in all",
                lost - reported
            );
            reported = lost;
            told = Some(tokio::time::Instant::now());
        }
    }
}

/// The clients for collectors, one for `http://` and one for `https://`,
/// each made when a collector of its kind is first named. Only the one for
/// `https://` needs the machine's root certificates: where there are none,
/// that is said once, and the spans for such a collector are lost, counted
/// with the others, until a try once a minute finds them; the queue is
/// still emptied, and a collector named by `http://` after a reload is
/// still sent to.
#[derive(Default)]
struct Clients {
    plain: Option<Result<reqwest::Client, tokio::time::Instant>>,
    secure: Option<Result<reqwest::Client, tokio::time::Instant>>,
}

/// How long a client that could not be made waits to be tried again.
const AGAIN: Duration = Duration::from_secs(60);

impl Clients {
    fn get(&mut self, endpoint: &str) -> Option<&reqwest::Client> {
        let slot = match crate::web::secure(endpoint) {
            true => &mut self.secure,
            false => &mut self.plain,
        };
        let first = slot.is_none();
        if first || matches!(slot, Some(Err(at)) if at.elapsed() >= AGAIN) {
            *slot = Some(match crate::web::client(endpoint, |b| b.timeout(TIMEOUT)) {
                Ok(client) => {
                    if !first {
                        log::info!("tracing: the client for {endpoint} is set up");
                    }
                    Ok(client)
                }
                Err(e) => {
                    if first {
                        log::warn!(
                            "tracing: cannot set up the client for {endpoint}, and its spans are lost: {}",
                            crate::web::why(&e)
                        );
                    }
                    Err(tokio::time::Instant::now())
                }
            });
        }
        slot.as_ref()?.as_ref().ok()
    }
}

/// One export, tried again where the collector says it may be.
async fn post(
    client: &reqwest::Client,
    settings: &Tracing,
    body: bytes::Bytes,
    again: bool,
) -> Result<(), String> {
    let mut tries = 0;
    loop {
        tries += 1;
        let mut request = (client.post(&settings.endpoint))
            .header(http::header::CONTENT_TYPE, "application/x-protobuf")
            .body(body.clone());
        for (name, value) in &settings.headers {
            request = request.header(name, value);
        }
        let wait = match request.send().await {
            Ok(response) if response.status().is_success() => return Ok(()),
            Ok(response) => {
                let status = response.status().as_u16();
                if !matches!(status, 429 | 502 | 503 | 504) || !again || tries >= TRIES {
                    return Err(format!("the collector answered {status}"));
                }
                let said = (response.headers().get(http::header::RETRY_AFTER))
                    .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
                Duration::from_secs(said.unwrap_or(1 << tries).min(30))
            }
            Err(e) => {
                if !again || tries >= TRIES {
                    return Err(crate::web::why(&e));
                }
                Duration::from_secs(1 << tries)
            }
        };
        tokio::time::sleep(wait).await;
    }
}

// The protobuf of `ExportTraceServiceRequest`, from opentelemetry-proto's
// `trace/v1/trace.proto`, `common/v1/common.proto` and
// `resource/v1/resource.proto`. Each message is written once, where it
// goes, its length worked out before it.

fn varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn varint_len(n: u64) -> usize {
    (64 - (n | 1).leading_zeros() as usize).div_ceil(7)
}

fn key(out: &mut Vec<u8>, field: u64, wire: u64) {
    varint(out, field << 3 | wire);
}

/// The length of a field of `len` bytes, its key and length with it.
fn field_len(field: u64, len: usize) -> usize {
    varint_len(field << 3 | 2) + varint_len(len as u64) + len
}

/// The key and length of a field of `len` bytes, which come after them.
fn head(out: &mut Vec<u8>, field: u64, len: usize) {
    key(out, field, 2);
    varint(out, len as u64);
}

fn bytes(out: &mut Vec<u8>, field: u64, data: &[u8]) {
    head(out, field, data.len());
    out.extend_from_slice(data);
}

fn number(out: &mut Vec<u8>, field: u64, n: u64) {
    key(out, field, 0);
    varint(out, n);
}

fn fixed64(out: &mut Vec<u8>, field: u64, n: u64) {
    key(out, field, 1);
    out.extend_from_slice(&n.to_le_bytes());
}

fn fixed32(out: &mut Vec<u8>, field: u64, n: u32) {
    key(out, field, 5);
    out.extend_from_slice(&n.to_le_bytes());
}

/// What is said as text, into `buffer`: an address or a number.
fn said(buffer: &mut [u8; 48], what: impl Display) -> &[u8] {
    use std::io::Write;
    let mut cursor = std::io::Cursor::new(&mut buffer[..]);
    let _ = write!(cursor, "{what}");
    let end = cursor.position() as usize;
    &buffer[..end]
}

/// A `KeyValue`.
fn attribute(out: &mut Vec<u8>, field: u64, name: &str, value: Value) {
    let mut buffer = [0u8; 48];
    let text = match value {
        Value::Text(text) => Some(text.as_bytes()),
        Value::Int(_) | Value::Bool(_) | Value::Seconds(_) => None,
        Value::Code(code) => Some(said(&mut buffer, code)),
        Value::Address(ip) => Some(said(&mut buffer, ip)),
    };
    // The `AnyValue`: a string (1), a bool (2), an int (3) or a double (4).
    let any = match (text, value) {
        (Some(text), _) => field_len(1, text.len()),
        (None, Value::Int(n)) => 1 + varint_len(n as u64),
        (None, Value::Bool(_)) => 2,
        (None, Value::Seconds(_)) => 9,
        (None, _) => 0,
    };
    head(out, field, field_len(1, name.len()) + field_len(2, any));
    bytes(out, 1, name.as_bytes());
    head(out, 2, any);
    match (text, value) {
        (Some(text), _) => bytes(out, 1, text),
        (None, Value::Int(n)) => number(out, 3, n as u64),
        (None, Value::Bool(yes)) => number(out, 2, u64::from(yes)),
        (None, Value::Seconds(took)) => fixed64(out, 4, took.as_secs_f64().to_bits()),
        (None, _) => {}
    }
}

fn nanos(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos() as u64)
}

/// The span flags that say whether its parent is another process's.
const HAS_IS_REMOTE: u32 = 0x100;
const IS_REMOTE: u32 = 0x200;

/// A `Span`, without its key and length.
fn encode_span(out: &mut Vec<u8>, span: &Span) {
    bytes(out, 1, &span.trace);
    bytes(out, 2, &span.id);
    if let Some(parent) = &span.parent {
        bytes(out, 4, parent);
    }
    let (method, route) = span.name;
    head(
        out,
        5,
        method.len() + route.map_or(0, |route| 1 + route.len()),
    );
    out.extend_from_slice(method.as_bytes());
    if let Some(route) = route {
        out.push(b' ');
        out.extend_from_slice(route.as_bytes());
    }
    number(out, 6, span.kind);
    fixed64(out, 7, nanos(span.start));
    fixed64(out, 8, nanos(span.end));
    for (name, value) in span.attributes.iter() {
        attribute(out, 9, name, value);
    }
    if let Some(linked) = &span.link {
        // A `Link`: its trace (1), its span (2) and its flags (6).
        head(out, 13, field_len(1, 16) + field_len(2, 8) + 5);
        bytes(out, 1, &linked.trace);
        bytes(out, 2, &linked.span);
        let sampled = u32::from(linked.sampled);
        fixed32(out, 6, sampled | HAS_IS_REMOTE | IS_REMOTE);
    }
    if span.error {
        // A `Status` whose code (3) is an error (2).
        head(out, 15, 2);
        number(out, 3, 2);
    }
    let remote = if span.remote_parent { IS_REMOTE } else { 0 };
    fixed32(out, 16, 1 | HAS_IS_REMOTE | remote);
}

/// An export of the spans written, as they were.
fn envelope(settings: &Tracing, spans: &[u8]) -> Vec<u8> {
    let version = env!("CARGO_PKG_VERSION");
    let mut resource = Vec::with_capacity(64);
    let name = Value::Text(&settings.service_name);
    attribute(&mut resource, 1, "service.name", name);
    attribute(&mut resource, 1, "service.version", Value::Text(version));
    let mut scope = Vec::with_capacity(32);
    bytes(&mut scope, 1, b"porten");
    bytes(&mut scope, 2, version.as_bytes());
    let scope_spans = field_len(1, scope.len()) + spans.len();
    let resource_spans = field_len(1, resource.len()) + field_len(2, scope_spans);
    let mut out = Vec::with_capacity(field_len(1, resource_spans));
    head(&mut out, 1, resource_spans);
    bytes(&mut out, 1, &resource);
    head(&mut out, 2, scope_spans);
    bytes(&mut out, 1, &scope);
    out.extend_from_slice(spans);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traceparent_is_read_as_the_standard_says() {
        let good = b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let parent = parse(good).unwrap();
        assert_eq!(hex(&parent.trace), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(hex(&parent.span), "00f067aa0ba902b7");
        assert!(parent.sampled);
        // A later version, with more after it.
        assert!(parse(b"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00-more").is_some());
        for bad in [
            &b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-"[..],
            b"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            b"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            b"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            b"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
            b"00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            b"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00x",
        ] {
            assert_eq!(parse(bad), None, "{}", String::from_utf8_lossy(bad));
        }
    }

    fn with(traceparent: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(TRACEPARENT, traceparent.parse().unwrap());
        headers
    }

    #[test]
    fn a_trusted_parent_is_followed_and_any_other_linked_to() {
        let said = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";
        let none = Sample(0);
        let trusted = Trace::begin(&with(said), true, Sample::ALL, Duration::ZERO);
        assert_eq!(hex(&trusted.trace), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(
            trusted.parent.map(|p| hex(&p)).as_deref(),
            Some("00f067aa0ba902b7")
        );
        // Its parent did not keep it, whatever the share.
        assert!(!trusted.sampled);
        let not = Trace::begin(&with(said), false, Sample::ALL, Duration::ZERO);
        assert_ne!(hex(&not.trace), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(not.parent, None);
        assert_eq!(
            not.link.map(|p| (hex(&p.trace), hex(&p.span))),
            Some((
                "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
                "00f067aa0ba902b7".to_string()
            ))
        );
        assert!(not.sampled);
        assert!(!Trace::begin(&HeaderMap::new(), false, none, Duration::ZERO).sampled);
        assert_eq!(
            not.traceparent(&not.span).to_str().unwrap(),
            format!("00-{}-{}-01", hex(&not.trace), hex(&not.span))
        );
        assert!(
            trusted
                .traceparent(&trusted.span)
                .to_str()
                .unwrap()
                .ends_with("-00")
        );
    }

    #[test]
    fn a_share_keeps_about_that_share() {
        let kept = (0..100_000)
            .filter(|_| chosen(&trace_id(), Sample(100_000)))
            .count();
        assert!((9_000..11_000).contains(&kept), "{kept}");
        assert!((0..1000).all(|_| chosen(&trace_id(), Sample::ALL)));
        assert!((0..1000).all(|_| !chosen(&trace_id(), Sample(0))));
    }

    #[test]
    fn a_call_that_went_wrong_is_a_failure_of_its_try() {
        let request = |grpc| Request {
            method: "POST",
            scheme: "https",
            path: "/shop.Cart/Add",
            host: "shop.test",
            protocol: "2",
            client: None,
            status: 200,
            grpc,
            error: None,
        };
        let trace = |grpc| {
            let mut trace = Trace::begin(&HeaderMap::new(), false, Sample::ALL, Duration::ZERO);
            trace.attempt(None);
            trace.answered(200);
            // Whether each span is an error, and of what type.
            let mut spans = Vec::new();
            trace.spans(&request(grpc), SystemTime::now(), |span| {
                let kind = (span.attributes.iter()).find(|(name, _)| *name == "error.type");
                spans.push((span.error, kind.map(|(_, value)| format!("{value:?}"))));
            });
            spans
        };
        let spans = trace(Some(14));
        assert!(spans.iter().all(|span| span.0), "{spans:?}");
        assert_eq!(spans[1].1.as_deref(), Some("Code(14)"));
        // Not found is the client's, not the server's.
        let spans = trace(Some(5));
        assert!(!spans[0].0 && spans[1].0, "{spans:?}");
        let spans = trace(Some(0));
        assert!(spans.iter().all(|span| !span.0), "{spans:?}");
    }

    /// A field's key and the length it says, and what comes after them.
    fn field(bytes: &[u8]) -> (u64, usize, &[u8]) {
        let read = |bytes: &[u8]| {
            let mut n = 0u64;
            for (i, byte) in bytes.iter().enumerate() {
                n |= u64::from(byte & 0x7f) << (7 * i);
                if byte & 0x80 == 0 {
                    return (n, i + 1);
                }
            }
            panic!("a varint that does not end");
        };
        let (key, used) = read(bytes);
        let (len, more) = read(&bytes[used..]);
        (key, len as usize, &bytes[used + more..])
    }

    #[test]
    fn every_length_is_the_length_of_what_follows() {
        for long in [0, 1, 100, 127, 128, 300, 20_000] {
            let text = "x".repeat(long);
            for value in [
                Value::Text(&text),
                Value::Int(-1),
                Value::Int(5),
                Value::Code(503),
                Value::Address("2001:db8::1".parse().unwrap()),
                Value::Bool(true),
                Value::Bool(false),
                Value::Seconds(Duration::from_micros(1500)),
            ] {
                let mut out = Vec::new();
                attribute(&mut out, 9, &text, value);
                let (key, len, rest) = field(&out);
                assert_eq!((key, len), (9 << 3 | 2, rest.len()), "{long} {value:?}");
                // The key's name, and then the value, as long as it says.
                let (_, name, rest) = field(rest);
                let (_, any, after) = field(&rest[name..]);
                assert_eq!(any, after.len(), "{long} {value:?}");
            }
        }
        let tracing = Tracing {
            endpoint: "http://collector/v1/traces".to_string(),
            sample: Sample::ALL,
            service_name: "porten".to_string(),
            headers: Vec::new(),
            trust: None,
        };
        let spans = vec![7u8; 70_000];
        let out = envelope(&tracing, &spans);
        let (key, len, rest) = field(&out);
        assert_eq!((key, len), (1 << 3 | 2, rest.len()));
        assert!(out.ends_with(&spans));
    }

    #[test]
    fn a_try_says_how_its_connection_was_made() {
        use porten_base::protocols::TimingDigest;
        // A moment after the try began.
        let now = SystemTime::now() + Duration::from_secs(1);
        let ms = Duration::from_millis;
        // Connected 5 ms before, which took 2; its TLS done then, which
        // took 4.
        let layer = |ago, took| {
            Some(TimingDigest {
                established_ts: now - ms(ago),
                establishment_duration: Some(ms(took)),
            })
        };
        let tls = SslDigest::new(
            "TLS13_AES_128_GCM_SHA256",
            "TLSv1_3",
            None,
            None,
            Vec::new(),
        );
        let digest = Digest {
            ssl_digest: Some(Arc::new(tls)),
            timing_digest: vec![layer(5, 2), layer(0, 4)].into(),
            proxy_digest: None,
            socket_digest: None,
        };
        // A connection made for the try: two spans under its own, for when
        // it was made and when its TLS was.
        let made = {
            let mut trace = begin();
            let request = served(&mut trace);
            trace.connected(false, Some(&digest));
            let mut all = Vec::new();
            trace.spans(&request, SystemTime::now(), |span| {
                let attributes: Vec<String> = (span.attributes.iter())
                    .map(|(name, value)| format!("{name}={value:?}"))
                    .collect();
                all.push((
                    span.name.0.to_string(),
                    span.kind,
                    span.id,
                    span.parent,
                    (span.start, span.end),
                    attributes,
                ));
            });
            all
        };
        assert_eq!(made.len(), 4);
        let (client, connect, handshake) = (&made[1], &made[2], &made[3]);
        assert_eq!(client.1, CLIENT);
        let said =
            |name: &str| (client.5.iter()).find_map(|kv| kv.strip_prefix(&format!("{name}=")));
        assert_eq!(said("porten.connection.reused"), Some("Bool(false)"));
        assert_eq!(said("tls.protocol.version"), Some("Text(\"1.3\")"));
        assert_eq!(said("tls.cipher"), Some("Text(\"TLS_AES_128_GCM_SHA256\")"));
        assert_eq!(said("porten.connect.duration"), Some("Seconds(2ms)"));
        assert_eq!(said("porten.tls.handshake.duration"), Some("Seconds(4ms)"));
        for (span, name, began, took) in [
            (connect, "connect", 7, 2),
            (handshake, "TLS handshake", 4, 4),
        ] {
            assert_eq!((span.0.as_str(), span.1), (name, INTERNAL));
            assert_eq!(span.3, Some(client.2), "{name} is under the try");
            assert_ne!(span.2, client.2);
            assert_eq!(
                span.4,
                (now - ms(began), now - ms(began) + ms(took)),
                "{name}"
            );
            assert!(span.5.is_empty());
        }
        // One made before, for another request: it carries the times of
        // when it was made, which are not this try's.
        let mut trace = begin();
        let request = served(&mut trace);
        trace.connected(true, Some(&digest));
        let mut reused = Vec::new();
        trace.spans(&request, SystemTime::now(), |span| {
            let attributes: Vec<String> = (span.attributes.iter())
                .map(|(name, value)| format!("{name}={value:?}"))
                .collect();
            reused.push(attributes.join(" "));
        });
        assert_eq!(reused.len(), 2);
        assert!(
            reused[1].contains("porten.connection.reused=Bool(true)"),
            "{}",
            reused[1]
        );
        assert!(reused[1].contains("tls.protocol.version"), "{}", reused[1]);
        assert!(!reused[1].contains("duration"), "{}", reused[1]);
        // A connection without TLS was made, and had no handshake.
        let plain = Digest {
            ssl_digest: None,
            timing_digest: vec![layer(5, 2)].into(),
            proxy_digest: None,
            socket_digest: None,
        };
        let mut trace = begin();
        let request = served(&mut trace);
        trace.connected(false, Some(&plain));
        let mut names = Vec::new();
        trace.spans(&request, SystemTime::now(), |span| {
            names.push(span.name.0.to_string())
        });
        assert_eq!(names, ["GET", "GET", "connect"]);
        // Said to have begun before the try did, which it cannot have: it
        // begins with the try.
        let early = Digest {
            ssl_digest: None,
            timing_digest: vec![layer(2000, 2)].into(),
            proxy_digest: None,
            socket_digest: None,
        };
        let mut trace = begin();
        let request = served(&mut trace);
        trace.connected(false, Some(&early));
        let mut times = Vec::new();
        trace.spans(&request, SystemTime::now(), |span| {
            times.push((span.kind, span.start, span.end))
        });
        let (try_at, connect) = (times[1], times[2]);
        assert_eq!((try_at.0, connect.0), (CLIENT, INTERNAL));
        assert_eq!((connect.1, connect.2), (try_at.1, try_at.1 + ms(2)));
    }

    /// A request with a try at an upstream, as a thread writes it.
    fn served(trace: &mut Trace) -> Request<'static> {
        trace.attempt(Some(("10.0.0.1".parse().unwrap(), 8080)));
        trace.answered(200);
        Request {
            method: "GET",
            scheme: "https",
            path: "/",
            host: "shop.test",
            protocol: "2",
            client: Some("192.0.2.1".parse().unwrap()),
            status: 200,
            grpc: None,
            error: None,
        }
    }

    /// The tests that look at the batches that wait, one at a time.
    static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn begin() -> Trace {
        Trace::begin(&HeaderMap::new(), false, Sample::ALL, Duration::ZERO)
    }

    /// One request's spans, written by this thread.
    fn one_request() {
        let mut trace = begin();
        let request = served(&mut trace);
        trace.finish(&request);
    }

    #[test]
    fn a_thread_hands_over_its_spans_a_batch_at_a_time_and_loses_what_has_no_room() {
        let _one = ONE_AT_A_TIME.blocking_lock();
        lock(&FULL.0).clear();
        // A thread of its own, whose batch nothing else has written to.
        std::thread::spawn(|| {
            let lost = LOST.load(Ordering::Relaxed);
            // Two spans each: one short of a batch.
            for _ in 0..BATCH / 2 - 1 {
                let mut trace = begin();
                let request = served(&mut trace);
                trace.finish(&request);
            }
            assert!(lock(&FULL.0).is_empty());
            let mut trace = begin();
            let request = served(&mut trace);
            trace.finish(&request);
            {
                let waiting = lock(&FULL.0);
                assert_eq!(waiting.len(), 1);
                assert_eq!(waiting[0].spans, BATCH);
                // Each span is a field 2 as long as it says.
                let mut rest = &waiting[0].bytes[..];
                for _ in 0..BATCH {
                    let (key, len, after) = field(rest);
                    assert_eq!(key, 2 << 3 | 2);
                    rest = &after[len..];
                }
                assert!(rest.is_empty());
            }
            // As many more as there is room for, and one batch beyond.
            for _ in 0..WAITING * BATCH / 2 {
                let mut trace = begin();
                let request = served(&mut trace);
                trace.finish(&request);
            }
            assert_eq!(lock(&FULL.0).len(), WAITING);
            assert_eq!(LOST.load(Ordering::Relaxed) - lost, BATCH as u64);
            // What is still being written goes on its own, once it waited.
            let mut trace = begin();
            let request = served(&mut trace);
            trace.finish(&request);
            lock(&FULL.0).clear();
            gather();
            assert_eq!(lock(&FULL.0).len(), 1);
            assert_eq!(lock(&FULL.0)[0].spans, 2);
            lock(&FULL.0).clear();
        })
        .join()
        .unwrap();
    }

    #[test]
    fn many_threads_lose_none_of_what_they_wrote_to_each_other() {
        let _one = ONE_AT_A_TIME.blocking_lock();
        lock(&FULL.0).clear();
        let lost = LOST.load(Ordering::Relaxed);
        // More threads than full batches may wait, each with more than
        // half a batch, so that no two go together.
        let threads = WAITING + 1;
        let met = Arc::new(std::sync::Barrier::new(threads + 1));
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                let met = met.clone();
                std::thread::spawn(move || {
                    for _ in 0..150 {
                        one_request();
                    }
                    // Written, and kept until gathered.
                    met.wait();
                    met.wait();
                })
            })
            .collect();
        met.wait();
        gather();
        met.wait();
        for worker in workers {
            worker.join().unwrap();
        }
        let waiting: usize = lock(&FULL.0).iter().map(|batch| batch.spans).sum();
        assert_eq!(waiting, threads * 300);
        assert_eq!(LOST.load(Ordering::Relaxed), lost);
        lock(&FULL.0).clear();
    }

    #[test]
    fn a_stopping_proxy_hands_over_each_span_and_loses_none_of_them() {
        let _one = ONE_AT_A_TIME.blocking_lock();
        lock(&FULL.0).clear();
        let lost = LOST.load(Ordering::Relaxed);
        HURRY.store(true, Ordering::Relaxed);
        let done = std::thread::spawn(|| {
            for _ in 0..100 {
                one_request();
            }
            // Nothing is left to gather.
            let here = HERE.with(|here| lock(&here.batch).spans);
            assert_eq!(here, 0);
        })
        .join();
        // Before anything can fail: the other tests are not stopping.
        HURRY.store(false, Ordering::Relaxed);
        done.unwrap();
        let waiting = lock(&FULL.0);
        assert_eq!(waiting.iter().map(|batch| batch.spans).sum::<usize>(), 200);
        assert_eq!(waiting.len(), 1);
        assert_eq!(LOST.load(Ordering::Relaxed), lost);
        drop(waiting);
        lock(&FULL.0).clear();
    }

    #[tokio::test(start_paused = true)]
    async fn what_a_quiet_thread_wrote_goes_however_busy_the_others_are() {
        let _one = ONE_AT_A_TIME.lock().await;
        lock(&FULL.0).clear();
        let (_stop, stopping) = tokio::sync::watch::channel(false);
        tokio::spawn(export(|| None, stopping));
        // A thread that serves one request, and stays.
        let (wrote, written) = std::sync::mpsc::channel();
        let (end, ended) = std::sync::mpsc::channel::<()>();
        let quiet = std::thread::spawn(move || {
            one_request();
            wrote.send(()).unwrap();
            let _ = ended.recv();
        });
        written.recv().unwrap();
        let unsent = || -> usize {
            (lock(&THREADS).iter())
                .filter_map(Weak::upgrade)
                .map(|batch| lock(&batch).spans)
                .sum()
        };
        assert_eq!(unsent(), 2);
        // Others hand over a full batch every second.
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            hand(Batch::new());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(unsent(), 0);
        end.send(()).unwrap();
        quiet.join().unwrap();
    }

    #[test]
    fn tries_at_upstreams_are_spans_of_their_own() {
        let mut trace = Trace::begin(&HeaderMap::new(), false, Sample::ALL, Duration::ZERO);
        assert_eq!(trace.current(), &trace.span);
        trace.attempt(None);
        let first = *trace.current();
        assert_ne!(first, trace.span);
        trace.attempt(None);
        assert_ne!(*trace.current(), first);
        trace.answered(200);
        assert_eq!(trace.attempts[0].error, Some("retried"));
        assert_eq!(trace.attempts[1].status, Some(200));
    }
}
