//! HTTP/3. Pingora speaks HTTP/1 and HTTP/2 only, so every worker has a
//! QUIC listener of its own next to its TCP ones, and hands each request
//! that arrives there to the proxy as a request like any other, through
//! Pingora's interface for sessions of a kind it does not know itself.
//! Everything the config says is applied there, exactly as for a request
//! that arrived over TCP, and on the same thread.
//!
//! The workers listen on the same UDP port, and the kernel gives a client's
//! packets to one of them by the client's address. So a connection stays
//! with the worker that took it for as long as that address stays. A client
//! whose address changes arrives at another worker, which does not know the
//! connection and says so in a way the client believes, and the client
//! opens a new one.
//!
//! What a client may make this end hold is bounded here, tighter than the
//! libraries bound it as they come, where they do:
//!
//! - The HTTP/3 code keeps a frame until it has all of it, whatever length
//!   the frame says it has, and QUIC's flow control does not hold a client
//!   back from sending it: what the HTTP/3 code has read counts as taken.
//!   A frame said to be a gigabyte long was memory for as long as the client
//!   cared to send. So the frames of each stream are followed as their
//!   bytes pass (`Frames`), and a stream with one that is too large is
//!   ended. Frames that carry a body are passed on piece by piece and may
//!   be of any length; the route's `max_body` holds for them.
//! - What a client has sent and nobody has read yet is bounded for each
//!   stream and for a connection as a whole, which QUIC leaves open.
//! - The head of a request has as long to arrive as over TCP, and a body
//!   may stall as long as over TCP.
//! - Only so many connections are open at once.

use std::future::Future;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Buf, Bytes};
use futures_util::stream::{FuturesUnordered, StreamExt};
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use http::{HeaderName, HeaderValue, Request, Response};
use porten_base::apps::HttpServerApp;
use porten_base::http::{RequestHeader, ResponseHeader};
use porten_base::protocols::Digest;
use porten_base::protocols::http::body_buffer::FixedBuffer;
use porten_base::protocols::http::custom::server::Session;
use porten_base::protocols::http::{HttpTask, ServerSession};
use porten_base::protocols::l4::socket::SocketAddr as Address;
use porten_base::server::ShutdownWatch;
use porten_base::{Error, ErrorType, Result};

use crate::tls::store::CertStore;

/// Headers that describe one connection and mean nothing on the next.
const HOP_HEADERS: [&str; 5] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

type Failure = Box<dyn std::error::Error + Send + Sync>;

/// The largest frame that is kept whole until all of it is here: the
/// headers of a request, and what a client says on its control stream. As
/// large as the head of a request may be over TCP.
const LARGEST_FRAME: u64 = crate::head::LARGEST as u64;
/// What a client may have sent that nobody has read yet, on one stream and
/// on all the streams of a connection together: the same as over HTTP/2,
/// and for the same reasons.
const WINDOW: u32 = crate::server::WINDOW;
/// How long a request body may stall, as over TCP.
const STALL: Duration = Duration::from_secs(60);
/// The code for a peer that asks too much: H3_EXCESSIVE_LOAD.
const EXCESSIVE_LOAD: u64 = 0x107;

/// Follows the frames of a stream as their bytes pass, keeping none of
/// them: a frame is a type and a length, each a number of one to eight
/// bytes, and then as many bytes as the length says.
#[derive(Default)]
struct Frames {
    /// What has come of the type and length of the frame that is beginning.
    header: [u8; 16],
    have: usize,
    /// How much of the frame's contents is still to come.
    left: u64,
    /// For a stream in one direction: whether the number it begins with,
    /// which says what it is for, is still to come; and once it has come,
    /// whether the stream holds frames at all.
    purpose: Purpose,
}

#[derive(Default, PartialEq)]
enum Purpose {
    /// A request, or a control stream: frames.
    #[default]
    Framed,
    /// A stream in one direction whose first number is still to come.
    Unknown,
    /// A stream of another kind. Nothing reads these to the end, so what
    /// is sent on them stays within the stream's window.
    Other,
}

/// How many bytes a number takes, by its first byte.
fn number_length(first: u8) -> usize {
    1 << (first >> 6)
}

/// The number that begins `bytes`, and how many of them it took, if it is
/// all there.
fn number(bytes: &[u8]) -> Option<(u64, usize)> {
    let length = number_length(*bytes.first()?);
    let digits = bytes.get(..length)?;
    let first = u64::from(digits[0] & 0x3f);
    let value = digits[1..]
        .iter()
        .fold(first, |value, byte| value << 8 | u64::from(*byte));
    Some((value, length))
}

impl Frames {
    /// For a stream in one direction, which begins by saying what it is.
    fn one_way() -> Frames {
        Frames {
            purpose: Purpose::Unknown,
            ..Frames::default()
        }
    }

    /// Takes note of bytes that arrived. `Err` if they begin a frame that
    /// would be kept whole and is larger than one may be.
    fn pass(&mut self, mut bytes: &[u8]) -> Result<(), ()> {
        const DATA: u64 = 0;
        const CONTROL: u64 = 0;
        while !bytes.is_empty() {
            if self.purpose == Purpose::Other {
                return Ok(());
            }
            if self.left > 0 {
                let passed = self.left.min(bytes.len() as u64);
                self.left -= passed;
                bytes = &bytes[passed as usize..];
                continue;
            }
            self.header[self.have] = bytes[0];
            self.have += 1;
            bytes = &bytes[1..];
            let Some((first, taken)) = number(&self.header[..self.have]) else {
                continue;
            };
            if self.purpose == Purpose::Unknown {
                self.purpose = match first {
                    CONTROL => Purpose::Framed,
                    _ => Purpose::Other,
                };
                self.have = 0;
                continue;
            }
            let Some((length, _)) = number(&self.header[taken..self.have]) else {
                continue;
            };
            self.have = 0;
            if first != DATA && length > LARGEST_FRAME {
                return Err(());
            }
            self.left = length;
        }
        Ok(())
    }
}

/// The receiving side of a stream, with its frames followed.
struct Followed {
    stream: h3_quinn::RecvStream,
    frames: Frames,
}

impl quic::RecvStream for Followed {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        let data = ready!(self.stream.poll_data(cx))?;
        if let Some(bytes) = &data
            && self.frames.pass(bytes).is_err()
        {
            self.stream.stop_sending(EXCESSIVE_LOAD);
            return Poll::Ready(Err(StreamErrorIncoming::StreamTerminated {
                error_code: EXCESSIVE_LOAD,
            }));
        }
        Poll::Ready(Ok(data))
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.stream.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.stream.recv_id()
    }
}

/// What waits for a client to acknowledge the whole of one answer.
type Unacknowledged = Pin<Box<dyn Future<Output = ()> + Send>>;

/// How many answers that may not have arrived a connection keeps before it
/// looks which of them have.
const LOOK_AT: usize = 32;

/// The answers of a connection that are finished and may still be on their
/// way to the client. Its streams put each one in as it is finished, and
/// its task waits for them when the connection is to end, and not before:
/// nothing is woken when an answer arrives, which cost a few microseconds
/// for each request otherwise.
#[derive(Clone, Default)]
struct Arriving(Arc<parking_lot::Mutex<OnTheirWay>>);

#[derive(Default)]
struct OnTheirWay {
    answers: Vec<Unacknowledged>,
    /// How many there may be before those that have arrived are let go.
    look_at: usize,
    /// For each stream the client opened that has not become a request yet,
    /// what tells when the client stops it (`OneRequest::stop`).
    stops: std::collections::HashMap<StreamId, Stop>,
    /// How many there may be before those of streams that ended are let go.
    stops_look_at: usize,
}

/// Done when the client stops a stream, with the code it stopped it with,
/// or when its connection ends, with none; also once the client has all of
/// the answer, which then says nothing.
type Stop = Pin<Box<dyn Future<Output = Option<u64>> + Send + Sync>>;

impl Arriving {
    /// Keeps what tells when the client stops a stream, for the request that
    /// comes on it. Every so often those of streams that ended without
    /// becoming one are let go, as answers are.
    fn stop_of(&self, stream: StreamId, stop: Stop) {
        let mut on = self.0.lock();
        if on.stops.len() >= on.stops_look_at.max(LOOK_AT) {
            let mut asked = Context::from_waker(std::task::Waker::noop());
            on.stops
                .retain(|_, stop| stop.as_mut().poll(&mut asked).is_pending());
            on.stops_look_at = on.stops.len() * 2;
        }
        on.stops.insert(stream, stop);
    }

    /// What tells when the client stops the stream a request came on.
    fn stop_for(&self, stream: StreamId) -> Option<Stop> {
        self.0.lock().stops.remove(&stream)
    }

    /// Notes one more answer on its way. Every so often those that have
    /// arrived are let go, so that a long connection does not keep one for
    /// each request it was ever asked.
    fn add(&self, answer: Unacknowledged) {
        let mut on = self.0.lock();
        on.answers.push(answer);
        if on.answers.len() >= on.look_at.max(LOOK_AT) {
            // Asked without being woken: one that has not arrived yet is
            // asked again when it is waited for.
            let mut asked = Context::from_waker(std::task::Waker::noop());
            on.answers
                .retain_mut(|answer| answer.as_mut().poll(&mut asked).is_pending());
            on.look_at = on.answers.len() * 2;
        }
    }

    /// The answers that may not have arrived yet, which are to be waited for.
    fn take(&self) -> Vec<Unacknowledged> {
        std::mem::take(&mut self.0.lock().answers)
    }
}

/// The sending side of a stream, which says when it is finished: from then
/// on what is left of it is on its way, and has arrived once the client has
/// acknowledged it (`quinn::SendStream::stopped`).
struct Delivered {
    stream: h3_quinn::SendStream<Bytes>,
    arriving: Arriving,
}

impl quic::SendStream<Bytes> for Delivered {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.stream.poll_ready(cx)
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.stream.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        let finished = ready!(self.stream.poll_finish(cx));
        if finished.is_ok() {
            // Done when it has arrived, when the client has stopped it, or
            // when the connection has ended: there is nothing to wait for
            // then.
            let arrived = self.stream.stopped();
            self.arriving.add(Box::pin(async move {
                let _ = arrived.await;
            }));
        }
        Poll::Ready(finished)
    }

    fn reset(&mut self, reset_code: u64) {
        self.stream.reset(reset_code);
    }

    fn send_id(&self) -> StreamId {
        self.stream.send_id()
    }
}

/// A stream in both directions, with the frames of what arrives followed.
struct BothWays {
    send: Delivered,
    receive: Followed,
}

impl BothWays {
    fn new(stream: h3_quinn::BidiStream<Bytes>, arriving: &Arriving) -> BothWays {
        let (stream, receiving) = quic::BidiStream::split(stream);
        let stopped = stream.stopped();
        arriving.stop_of(
            quic::SendStream::send_id(&stream),
            Box::pin(async move { stopped.await.ok().flatten().map(|code| code.into_inner()) }),
        );
        let frames = Frames::default();
        BothWays {
            send: Delivered {
                stream,
                arriving: arriving.clone(),
            },
            receive: Followed {
                stream: receiving,
                frames,
            },
        }
    }
}

impl quic::SendStream<Bytes> for BothWays {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

impl quic::RecvStream for BothWays {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        self.receive.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.receive.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.receive.recv_id()
    }
}

impl quic::BidiStream<Bytes> for BothWays {
    type SendStream = Delivered;
    type RecvStream = Followed;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.receive)
    }
}

/// A client's connection, with the frames of every stream it opens followed,
/// and the answers on it followed until they have arrived.
struct Watched(h3_quinn::Connection, Arriving);

/// What opens streams on a `Watched` connection.
#[derive(Clone)]
struct Opener(h3_quinn::OpenStreams, Arriving);

impl quic::Connection<Bytes> for Watched {
    type RecvStream = Followed;
    type OpenStreams = Opener;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Followed, ConnectionErrorIncoming>> {
        let stream = ready!(quic::Connection::<Bytes>::poll_accept_recv(&mut self.0, cx))?;
        let frames = Frames::one_way();
        Poll::Ready(Ok(Followed { stream, frames }))
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<BothWays, ConnectionErrorIncoming>> {
        let stream = ready!(quic::Connection::<Bytes>::poll_accept_bidi(&mut self.0, cx))?;
        Poll::Ready(Ok(BothWays::new(stream, &self.1)))
    }

    fn opener(&self) -> Opener {
        Opener(quic::Connection::<Bytes>::opener(&self.0), self.1.clone())
    }
}

macro_rules! opens_streams {
    ($opener:ty) => {
        impl quic::OpenStreams<Bytes> for $opener {
            type BidiStream = BothWays;
            type SendStream = h3_quinn::SendStream<Bytes>;

            fn poll_open_bidi(
                &mut self,
                cx: &mut Context<'_>,
            ) -> Poll<Result<BothWays, StreamErrorIncoming>> {
                let stream = ready!(quic::OpenStreams::<Bytes>::poll_open_bidi(&mut self.0, cx))?;
                Poll::Ready(Ok(BothWays::new(stream, &self.1)))
            }

            fn poll_open_send(
                &mut self,
                cx: &mut Context<'_>,
            ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
                quic::OpenStreams::<Bytes>::poll_open_send(&mut self.0, cx)
            }

            fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
                quic::OpenStreams::<Bytes>::close(&mut self.0, code, reason);
            }
        }
    };
}
opens_streams!(Watched);
opens_streams!(Opener);

/// The HTTP/3 listener of one worker.
pub struct Http3 {
    /// The socket, unless the port is still another proxy's: see `serve`.
    socket: Option<UdpSocket>,
    /// Whether the socket is one that the proxy before gave, which this one
    /// reads once that one has stopped reading it.
    given: bool,
    /// Which worker this is, as the connection IDs say.
    worker: usize,
    /// Where the proxy that takes over passes on this worker's packets.
    passed: Option<std::os::unix::net::UnixDatagram>,
    /// The address clients reach it at: where its requests arrive.
    at: SocketAddr,
    certs: Arc<CertStore>,
    /// What says to a client that a connection is not known here. All the
    /// workers answer with the same key, and so do the proxies that hand
    /// over to each other (see `relay`), so that a client believes whichever
    /// of them its packets reach.
    reset: Arc<ring::hmac::Key>,
    /// How long requests have to finish when the proxy shuts down.
    grace: Duration,
    /// How long a connection may ask nothing before it is closed.
    idle: Duration,
    /// What says how long a handshake has.
    state: Arc<crate::state::State>,
}

/// A socket on the HTTP/3 port, which it shares with those of the other
/// workers: a copy of the one systemd passed for it, if it passed one.
fn shared(at: SocketAddr) -> std::io::Result<UdpSocket> {
    if let Some(passed) = crate::activation::udp(at) {
        return passed;
    }
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(at),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.set_reuse_port(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&at.into())?;
    Ok(socket.into())
}

impl Http3 {
    /// Binds right away so that a port that cannot be had stops startup.
    /// The socket shares the port with those of the other workers. It is
    /// the one the proxy before gave for this worker, if it gave one.
    pub fn bind(
        bind: IpAddr,
        port: u16,
        worker: usize,
        certs: Arc<CertStore>,
        reset: Arc<ring::hmac::Key>,
        (grace, idle): (Duration, Duration),
        state: Arc<crate::state::State>,
    ) -> std::result::Result<Http3, String> {
        let at = SocketAddr::new(bind, port);
        // Where the proxy that takes over from this one is to pass on the
        // packets of this worker's connections.
        let (passed, theirs) = std::os::unix::net::UnixDatagram::pair()
            .map_err(|e| format!("cannot make a socket for HTTP/3: {e}"))?;
        crate::relay::roomy(&passed);
        crate::relay::roomy(&theirs);
        let theirs = socket2::Socket::from(std::os::fd::OwnedFd::from(theirs));
        crate::takeover::keep(&crate::relay::forward_name(at, worker), theirs);
        if let Some(socket) = crate::takeover::given_udp(&Self::name(at, worker), at) {
            return Ok(Http3 {
                socket: Some(socket),
                given: true,
                worker,
                passed: Some(passed),
                at,
                certs,
                reset,
                grace,
                idle,
                state,
            });
        }
        // A proxy that takes over from another leaves the port to that one
        // until it has finished: a packet finds its connection by the
        // socket it arrives on, and every socket on the port gets a share.
        // So does one that was to replace another and found the port in
        // use without having taken over.
        let socket = match crate::takeover::http3_port_awaited() {
            true => None,
            false => Some(
                Self::kept(at, worker, shared(at))
                    .map_err(|e| format!("cannot listen for HTTP/3 on UDP port {port}: {e}"))?,
            ),
        };
        Ok(Http3 {
            socket,
            given: false,
            worker,
            passed: Some(passed),
            at,
            certs,
            reset,
            grace,
            idle,
            state,
        })
    }

    /// The name of a worker's UDP socket among those that are handed over.
    fn name(at: SocketAddr, worker: usize) -> String {
        format!("udp {at} {worker}")
    }

    /// Keeps a socket for the proxy that takes over from this one.
    fn kept(
        at: SocketAddr,
        worker: usize,
        socket: std::io::Result<UdpSocket>,
    ) -> std::io::Result<UdpSocket> {
        let socket = socket?;
        let copy = socket2::Socket::from(socket.try_clone()?);
        crate::takeover::keep(&Self::name(at, worker), copy);
        Ok(socket)
    }

    fn endpoint(&mut self, socket: UdpSocket) -> Result<quinn::Endpoint, Failure> {
        // The suites and key exchanges the config offers, of TLS 1.3.
        let provider = crate::tls::crypto::for_quic(&crate::tls::crypto::offered().provider);
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(self.certs.clone());
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        config.token_key(crate::relay::token_key());
        // What a client has sent and nobody has read is the client's to
        // wait for, not this end's to keep without end.
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(WINDOW.into());
        transport.receive_window(WINDOW.into());
        // Nor datagrams, which nothing here reads and no window holds back:
        // the client is not told that it may send any, and one that does
        // has broken the protocol.
        transport.datagram_receive_buffer_size(None);
        config.transport_config(Arc::new(transport));
        // Connection IDs that say whose connection a packet is for, which
        // is passed on there: see `relay`.
        let mut endpoint = quinn::EndpointConfig::new(self.reset.clone());
        let worker = self.worker;
        endpoint.cid_generator(move || Box::new(crate::relay::Ids::of(worker)));
        let passed = match self.passed.take() {
            Some(passed) => passed,
            None => std::os::unix::net::UnixDatagram::pair()?.0,
        };
        let relay = crate::relay::Relay::new(socket, worker, passed)?;
        Ok(quinn::Endpoint::new_with_abstract_socket(
            endpoint,
            Some(config),
            relay,
            Arc::new(quinn::TokioRuntime),
        )?)
    }

    /// Serves HTTP/3 until the proxy shuts down, handing every request to
    /// `requests`. It is to be run by the worker whose listener this is:
    /// the requests are then served on its thread, like its others.
    ///
    /// A shutdown is as over TCP: no new connections are taken, every
    /// connection is told to ask nothing more, and what has been asked has
    /// the grace period to be answered in.
    pub async fn serve<A>(mut self, requests: Arc<A>, mut shutdown: ShutdownWatch)
    where
        A: HttpServerApp + Send + Sync + 'static,
    {
        // Counted from before the socket is there until after it is gone:
        // a proxy that takes over waits for the count to reach nothing.
        let _at_work = crate::takeover::Http3AtWork::new();
        let socket = match self.socket.take() {
            // Given by the proxy before, which reads it until it says that
            // it no longer does: at once, where it passes on its packets.
            Some(socket) if self.given => {
                tokio::select! {
                    _ = shutdown.changed() => return,
                    () = crate::takeover::http3_free() => {}
                }
                Ok(socket)
            }
            Some(socket) => Ok(socket),
            // The port was another proxy's when this one started.
            None => {
                tokio::select! {
                    _ = shutdown.changed() => return,
                    () = crate::takeover::http3_free() => {}
                }
                let (at, worker) = (self.at, self.worker);
                Self::kept(at, worker, shared(at))
                    .inspect(|_| log::info!("listening for HTTP/3 on UDP port {} now", at.port()))
            }
        };
        let endpoint = match socket.map_err(Failure::from).and_then(|s| self.endpoint(s)) {
            Ok(endpoint) => endpoint,
            Err(e) => {
                log::error!("HTTP/3 is unavailable: {e}");
                return;
            }
        };
        let finishing = Finishing::new();
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    // An Initial can be sent from any address: where many
                    // handshakes are under way, a client shows that the
                    // address is its own first, by sending back what it is
                    // given to (a Retry), and takes no place before then.
                    if !incoming.remote_address_validated()
                        && HalfOpen::many()
                        && incoming.may_retry()
                    {
                        let _ = incoming.retry();
                        continue;
                    }
                    // A banned client that keeps coming, and that a site
                    // lets nothing in from: not a handshake either. It has
                    // not said which site it wants, so it is told to go on
                    // over TCP, where it does.
                    let from = incoming.remote_address().ip();
                    if crate::shut::any()
                        && crate::shut::shut(from, None)
                            .is_some_and(|shut| crate::security::kept_out_anywhere(from, shut))
                    {
                        crate::shut::closed();
                        incoming.refuse();
                        continue;
                    }
                    // A client whose address is shown has its share of the
                    // places before it takes one, not after its handshake:
                    // or it could hold them all with handshakes it never
                    // finishes, from a new port each time.
                    let its = match incoming.remote_address_validated() {
                        true => match Its::new(incoming.remote_address().ip()) {
                            Some(its) => Some(its),
                            None => {
                                incoming.refuse();
                                continue;
                            }
                        },
                        false => None,
                    };
                    // Without a place the client is told at once, and can
                    // fall back to TCP.
                    let Some(counted) = Counted::new() else {
                        incoming.refuse();
                        continue;
                    };
                    let half_open = (HalfOpen::new(), crate::limits::handshake_limit(&self.state));
                    let (at, requests, shutdown) = (self.at, requests.clone(), shutdown.clone());
                    let idle = self.idle;
                    tokio::spawn(async move {
                        let _counted = counted;
                        connection(incoming, its, (half_open, idle), at, requests, shutdown).await;
                    });
                }
            }
        }
        // Whoever comes from here on is told at once that it is not taken,
        // and goes on over TCP. With nobody to tell it, its first packet
        // got no answer, and it waited for one for as long as it had
        // patience: for the whole of a grace period, while one long answer
        // kept the old proxy on the port.
        let refuse = |incoming: Option<quinn::Incoming>| {
            if let Some(incoming) = incoming {
                incoming.refuse();
            }
        };
        let finished = async {
            {
                let idle = endpoint.wait_idle();
                tokio::pin!(idle);
                loop {
                    tokio::select! {
                        () = &mut idle => break,
                        incoming = endpoint.accept() => refuse(incoming),
                    }
                }
            }
            drop(finishing);
            // The socket stays until every worker is done with its own.
            // The system finds the socket for a packet by how many there
            // are on the port: one taken away, and the packets of the
            // others' connections arrive where nobody knows them.
            while FINISHING.load(Ordering::Relaxed) > 0 {
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_millis(50)) => {}
                    incoming = endpoint.accept() => refuse(incoming),
                }
            }
        };
        let _ = tokio::time::timeout(self.grace, finished).await;
        endpoint.close(0u32.into(), b"shutting down");
    }
}

/// How many workers have an HTTP/3 listener with connections that it has
/// not finished: all of them until a shutdown, and then fewer.
static FINISHING: AtomicUsize = AtomicUsize::new(0);

/// How many workers' listeners have connections that they have not
/// finished: a proxy that stops does not leave before they have (see
/// `leave`).
pub fn finishing() -> usize {
    FINISHING.load(Ordering::Relaxed)
}

/// One worker's listener in that count, for as long as this lives.
struct Finishing;

impl Finishing {
    fn new() -> Finishing {
        FINISHING.fetch_add(1, Ordering::Relaxed);
        Finishing
    }
}

impl Drop for Finishing {
    fn drop(&mut self) {
        FINISHING.fetch_sub(1, Ordering::Relaxed);
    }
}

/// How long a client that has all its answers, and does not close its
/// connection, is given to in a shutdown: its application may not have
/// read all of them yet.
const UNHEARD: Duration = Duration::from_secs(3);

/// Serves the requests of one client connection.
///
/// In a shutdown the client is told to ask nothing more, and what it has
/// asked is answered. An answer is done here when the last of it has been
/// handed to the layer below, which then still has to get it to the client:
/// megabytes, to a client slower than the upstream, or to one that has
/// stopped reading for a while. Closing the connection throws that away. So
/// the layer below is asked for each answer that is finished (`Delivered`),
/// and the connection stays until the client has acknowledged all of them,
/// and then for a moment more, `UNHEARD`, for the client to close it itself,
/// as one that has all it asked for does. Or until the client closes it, or
/// until the end of the grace period, when the listener closes them all.
async fn connection<A>(
    incoming: quinn::Incoming,
    its: Option<Its>,
    ((half_open, limit), idle): ((HalfOpen, Duration), Duration),
    at: SocketAddr,
    requests: Arc<A>,
    mut shutdown: ShutdownWatch,
) where
    A: HttpServerApp + Send + Sync + 'static,
{
    // A handshake has as long as over TCP, not until its client is quiet
    // for the idle timeout.
    let Ok(Ok(quic)) = tokio::time::timeout(limit, incoming).await else {
        return;
    };
    drop(half_open);
    let from = quic.remote_address();
    // A client, an address or an IPv6 network of 64 bits, has so many of
    // the places at the most, now that its address is shown to be its own,
    // if it was not before.
    let Some(_its) = its.or_else(|| Its::new(from.ip())) else {
        quic.close(0u32.into(), b"too many connections");
        return;
    };
    let mut builder = h3::server::builder();
    builder.max_field_section_size(LARGEST_FRAME);
    let on_their_way = Arriving::default();
    let watched = Watched(
        h3_quinn::Connection::new(quic.clone()),
        on_their_way.clone(),
    );
    // HTTP/3 begins with streams of this end's, which the client may let
    // it open or not, and send on or not: one that does not is not waited
    // for longer than for its handshake.
    let begun = tokio::time::timeout(limit, builder.build::<_, Bytes>(watched));
    let Ok(Ok(mut h3)) = begun.await else {
        quic.close(0u32.into(), b"no HTTP/3");
        return;
    };
    let client = Client::new(quic.clone());
    // The requests in progress, so that a shutdown can wait for them.
    let mut asked = tokio::task::JoinSet::new();
    // The answers that are finished and may not have arrived yet, once the
    // connection is to end.
    let mut arriving = FuturesUnordered::new();
    let mut leaving = false;
    // Whether the client may still ask for something.
    let mut accepting = true;
    // Whether anything was still to be answered, or to arrive, once the
    // client was to ask nothing more.
    let mut answering = false;
    // A connection that asks nothing has as long as one over TCP that asks
    // nothing, and is then told to ask nothing more. QUIC's own idle
    // timeout is no such limit: any packet of the client's, a PING every
    // so often, begins it anew, and the connection keeps its place.
    // No longer than a timer can be told to wait.
    let idle = idle.min(Duration::from_secs(1 << 32));
    let quiet = tokio::time::sleep(idle);
    tokio::pin!(quiet);
    loop {
        tokio::select! {
            accepted = h3.accept(), if accepting => match accepted {
                Ok(Some(resolver)) => {
                    quiet.as_mut().reset(tokio::time::Instant::now() + idle);
                    let (client, requests, shutdown) = (client.clone(), requests.clone(), shutdown.clone());
                    let arriving = on_their_way.clone();
                    let serving = Box::pin(async move {
                        // The head of a request has as long as over TCP. One
                        // that takes longer is dropped, which resets its stream.
                        let head = tokio::time::timeout(crate::head::LONGEST, resolver.resolve_request());
                        if let Ok(Ok((head, stream))) = head.await
                            // A request that fails half way just ends; the
                            // client sees its stream reset.
                            && let Ok(request) = OneRequest::new(head, stream, from, at, client, &arriving).await
                        {
                            let session = ServerSession::new_custom(Box::new(request));
                            requests.process_new_http(session, &shutdown).await;
                        }
                    });
                    if let Some(waits) = first_steps(serving).await {
                        asked.spawn(waits);
                    }
                }
                // It asks nothing more: it was told to, or it said so itself.
                // What it asked is still answered, and has to arrive.
                Ok(None) => accepting = false,
                // The client has closed the connection, or it is broken.
                Err(_) => {
                    client.note_end();
                    break;
                }
            },
            Some(_) = asked.join_next(), if !asked.is_empty() => {
                quiet.as_mut().reset(tokio::time::Instant::now() + idle);
            }
            Some(()) = arriving.next(), if !arriving.is_empty() => {}
            () = &mut quiet, if !leaving && accepting && asked.is_empty() => {
                // Told so, as at a shutdown, and given the moment that
                // takes to arrive: what the client asks before it knows is
                // then refused, which it may ask again elsewhere, and not
                // lost with the connection.
                leaving = true;
                answering = true;
                let _ = tokio::time::timeout(UNHEARD, h3.shutdown(0)).await;
            }
            _ = shutdown.changed(), if !leaving => {
                // The client is told to ask nothing more on this
                // connection. What it has asked is still answered. Told
                // while it lets itself be: it is the client that says how
                // much may be sent on the stream this goes over.
                leaving = true;
                let _ = tokio::time::timeout(UNHEARD, h3.shutdown(0)).await;
            }
        }
        if !leaving && accepting {
            continue;
        }
        arriving.extend(on_their_way.take());
        answering |= !asked.is_empty() || !arriving.is_empty();
        if asked.is_empty() && arriving.is_empty() {
            if answering {
                tokio::select! {
                    _ = quic.closed() => {}
                    () = tokio::time::sleep(UNHEARD) => {}
                }
            }
            quic.close(0u32.into(), b"shutting down");
            break;
        }
    }
    // Requests still in progress see for themselves that the connection
    // has ended, and say so in the log as they go.
    asked.detach_all();
}

/// Serves a request as far as it goes without waiting, here in the task of
/// its connection, and gives back what is left of it, if anything, for a
/// task of its own.
///
/// Its first steps, its head and the proxy's filters, are taken while what
/// the client sent is still in the cache of the processor that received
/// it, and without first waiting in the queue of tasks behind others. A
/// request the proxy answers itself, a redirect or a refusal, may end
/// here; one passed on goes as far as asking for a connection to its
/// upstream, which it waits for in a task of its own. That task is polled
/// once at the start, as every new one is, and what the request waits for
/// wakes that task from then on.
///
/// A request that panics ends there, as it would in a task of its own, and
/// takes nothing else of the connection with it.
async fn first_steps<F>(mut serving: Pin<Box<F>>) -> Option<Pin<Box<F>>>
where
    F: Future<Output = ()>,
{
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let first = std::future::poll_fn(|cx| {
        Poll::Ready(catch_unwind(AssertUnwindSafe(|| serving.as_mut().poll(cx))))
    })
    .await;
    match first {
        Ok(Poll::Pending) => Some(serving),
        Ok(Poll::Ready(())) => None,
        Err(_) => {
            // What it leaves behind may panic again as it is dropped.
            let _ = catch_unwind(AssertUnwindSafe(move || drop(serving)));
            None
        }
    }
}

/// Connections that are open, and the most there may be. A QUIC connection
/// is no open file, so the room for connections does not count it; it is
/// memory all the same, and a client can keep one open by saying it is
/// still there.
static OPEN: AtomicUsize = AtomicUsize::new(0);

/// Handshakes under way, of every worker: an Initial that is answered sets
/// a handshake going, which its client need not finish.
static HALF_OPEN: AtomicUsize = AtomicUsize::new(0);

/// How many may be under way before a client has to show that its address
/// is its own (quic-go's number).
const MANY_HALF_OPEN: usize = 128;

/// One handshake under way, for as long as this lives.
struct HalfOpen;

impl HalfOpen {
    fn new() -> HalfOpen {
        HALF_OPEN.fetch_add(1, Ordering::Relaxed);
        HalfOpen
    }

    fn many() -> bool {
        HALF_OPEN.load(Ordering::Relaxed) >= MANY_HALF_OPEN
    }
}

impl Drop for HalfOpen {
    fn drop(&mut self) {
        HALF_OPEN.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The connections of each client, an address or an IPv6 network of 64
/// bits: an eighth of the places at the most, as many as a building behind
/// one address may need.
static OF_CLIENT: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<IpAddr, usize>>> =
    std::sync::LazyLock::new(Default::default);

fn most_of_a_client(most: usize) -> usize {
    (most / 8).max(64)
}

/// One connection of a client's, for as long as this lives.
struct Its(IpAddr);

impl Its {
    fn new(address: IpAddr) -> Option<Its> {
        Its::within(address, most_of_a_client(most_open()))
    }

    fn within(address: IpAddr, most: usize) -> Option<Its> {
        let client = crate::security::subject(address);
        let mut of = OF_CLIENT.lock().unwrap_or_else(|e| e.into_inner());
        let count = of.entry(client).or_default();
        if *count >= most {
            return None;
        }
        *count += 1;
        Some(Its(client))
    }
}

impl Drop for Its {
    fn drop(&mut self) {
        let mut of = OF_CLIENT.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = of.get_mut(&self.0) {
            *count -= 1;
            if *count == 0 {
                of.remove(&self.0);
            }
        }
    }
}

/// How many connections may be open: as many as the proxy has room for
/// connections over TCP.
fn most_open() -> usize {
    (crate::limits::ROOM.most() / 2).clamp(256, 100_000)
}

/// One connection among the open ones, for as long as this lives.
struct Counted;

impl Counted {
    /// A place for one more connection, if there is one: as many as the
    /// proxy has room for connections over TCP.
    fn new() -> Option<Counted> {
        let most = most_open();
        let taken = OPEN.try_update(Ordering::Relaxed, Ordering::Relaxed, |open| {
            (open < most).then_some(open + 1)
        });
        taken.ok().map(|_| Counted)
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A request given up before its answer ended is reset: quinn would
/// otherwise finish its stream as it is dropped, and an answer cut short,
/// by an upstream that went away for one, would look whole.
impl Drop for OneRequest {
    fn drop(&mut self) {
        if !self.ended {
            self.send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
        }
    }
}

/// How much of a request's body is kept for a second try at an upstream,
/// when the first found a connection that had gone stale. Pingora's number.
const KEPT_FOR_RETRY: usize = 64 * 1024;

type Sending = h3::server::RequestStream<Delivered, Bytes>;
type Receiving = h3::server::RequestStream<Followed, Bytes>;

/// One request that arrived over HTTP/3, in the form the proxy takes
/// requests in. It is to the proxy what a stream of an HTTP/2 connection
/// is: the proxy reads the request from it and writes the answer to it, and
/// knows nothing of QUIC.
struct OneRequest {
    head: RequestHeader,
    send: Sending,
    receive: Receiving,
    /// The connection the request came on, to see when it ends.
    client: Client,
    /// Done when the client stops the request's stream, as it does when it
    /// no longer wants the answer, keeping its connection (RFC 9114, 4.1.1).
    stop: Option<Stop>,
    /// The code the client stopped it with, once it has.
    stopped: Option<u64>,
    /// The first piece of the body, which was read to find out whether
    /// there is a body.
    first: Option<Bytes>,
    /// Nothing more of the body will be read.
    read_all: bool,
    /// The answer has been ended or given up.
    ended: bool,
    /// The answer can have no body: one to HEAD, a 204 or a 304 (RFC 9110,
    /// 6.4.1). It ends with its head and a body written after it is not
    /// sent, as over HTTP/1.1: such as the page that the cache fetches for
    /// a HEAD.
    no_body: bool,
    answered: Option<Box<ResponseHeader>>,
    sent: usize,
    read: usize,
    /// How long the request says its body is: a body of any other length
    /// is malformed (RFC 9114 4.1.2), and refused as it shows.
    said: Option<usize>,
    /// The beginning of the body, kept in case it has to be sent again.
    kept: Option<FixedBuffer>,
    from: Address,
    to: Address,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    drain_timeout: Option<Duration>,
}

/// What `sending` comes to within `limit`, as the proxy wants to be told.
/// Whatever stops an answer on its way is on the client's side: its
/// stream, its connection or its pace.
async fn written<T>(
    limit: Option<Duration>,
    client: &Client,
    sending: impl Future<Output = std::result::Result<T, h3::error::StreamError>>,
) -> Result<T> {
    const WHAT: &str = "writing an answer over HTTP/3";
    let sent = match limit {
        Some(limit) => match porten_base::prelude::timeout(limit, sending).await {
            Ok(sent) => sent,
            Err(_) => return Err(Error::explain(ErrorType::WriteTimedout, WHAT).into_down()),
        },
        None => sending.await,
    };
    sent.map_err(|e| {
        let_go(client, &e)
            .unwrap_or_else(|| Error::because(ErrorType::WriteError, WHAT, e).into_down())
    })
}

/// Whether a client that stops a request, resets the body it sends, or
/// closes its connection with `code` only lets go, and does not say that
/// anything was wrong: H3_NO_ERROR, H3_REQUEST_CANCELLED, or a code that
/// HTTP/3 does not define, which is read as H3_NO_ERROR (RFC 9114, 8.1
/// and 9), such as the 0 of a connection dropped without being closed.
fn lets_go(code: u64) -> bool {
    use h3::error::Code;
    let error = |code: u64| {
        code == Code::H3_DATAGRAM_ERROR.value()
            || (Code::H3_GENERAL_PROTOCOL_ERROR.value()..=Code::H3_VERSION_FALLBACK.value())
                .contains(&code)
            || (Code::QPACK_DECOMPRESSION_FAILED.value()..=Code::QPACK_DECODER_STREAM_ERROR.value())
                .contains(&code)
    };
    code == Code::H3_REQUEST_CANCELLED.value() || !error(code)
}

/// Whether a connection that ended so was closed by its client without
/// saying that anything was wrong (`lets_go`), or reset by a client that no
/// longer knows it, as a TCP connection is reset.
fn closed_in_peace(why: &quinn::ConnectionError) -> bool {
    match why {
        quinn::ConnectionError::ApplicationClosed(close) => lets_go(close.error_code.into_inner()),
        quinn::ConnectionError::ConnectionClosed(close) => {
            close.error_code == quinn::TransportErrorCode::NO_ERROR
        }
        quinn::ConnectionError::Reset => true,
        _ => false,
    }
}

/// The error of a request that its client stopped with `code`: one that
/// the log takes for the client leaving (`proxy::left_by_client`) where the
/// code says nothing was wrong.
fn stopped_request(code: u64) -> Box<Error> {
    let kind = match lets_go(code) {
        true => ErrorType::ConnectionClosed,
        false => ErrorType::ReadError,
    };
    let code = h3::error::Code::from(code);
    Error::explain(kind, format!("the client stopped the request ({code})")).into_down()
}

/// The error of a request whose client's connection ended so: as with
/// `stopped_request`.
fn ended_connection(why: &quinn::ConnectionError) -> Box<Error> {
    let kind = match closed_in_peace(why) {
        true => ErrorType::ConnectionClosed,
        false => ErrorType::ReadError,
    };
    Error::explain(kind, format!("the client's connection ended: {why}")).into_down()
}

/// What a stream that failed with `e` comes to where its client only let
/// go of it: stopped it, or closed its connection, saying nothing was
/// wrong. Nothing where it did not.
fn let_go(client: &Client, e: &h3::error::StreamError) -> Option<Box<Error>> {
    if let h3::error::StreamError::RemoteTerminate { code, .. } = e
        && lets_go(code.value())
    {
        return Some(stopped_request(code.value()));
    }
    let why = client.why_ended()?;
    closed_in_peace(&why).then(|| ended_connection(&why))
}

/// A client's QUIC connection, with why it ended as h3 found out. quinn
/// keeps the reason of the last close, and h3 closes the connection itself
/// as it is let go of, after its client did (`connection`): the reason of
/// that close would stand in for the client's.
#[derive(Clone)]
struct Client {
    quic: quinn::Connection,
    ended: Arc<std::sync::OnceLock<quinn::ConnectionError>>,
}

impl Client {
    fn new(quic: quinn::Connection) -> Client {
        Client {
            quic,
            ended: Arc::default(),
        }
    }

    /// Notes why the connection ended, as h3 tells that it has, before
    /// anything here closes it.
    fn note_end(&self) {
        if let Some(why) = self.quic.close_reason() {
            let _ = self.ended.set(why);
        }
    }

    /// Why the connection ended, once it has.
    fn why_ended(&self) -> Option<quinn::ConnectionError> {
        (self.ended.get().cloned()).or_else(|| self.quic.close_reason())
    }

    /// Waits for the connection to end, and says why.
    async fn ended(&self) -> quinn::ConnectionError {
        let seen = self.quic.closed().await;
        self.ended.get().cloned().unwrap_or(seen)
    }
}

/// The length a request's `Content-Length` says, if it has one: every
/// value of it the same number in digits, else the request is malformed.
fn said_length(headers: &http::HeaderMap) -> std::result::Result<Option<usize>, Failure> {
    let mut said = None;
    for line in headers.get_all(http::header::CONTENT_LENGTH) {
        for value in line.to_str().unwrap_or("x").split(',') {
            let value = value.trim();
            let n = match value.bytes().all(|b| b.is_ascii_digit()) {
                true => value.parse::<usize>().ok(),
                false => None,
            };
            match (n, said) {
                (Some(n), None) => said = Some(n),
                (Some(n), Some(before)) if n == before => {}
                _ => return Err("a Content-Length that says no one length".into()),
            }
        }
    }
    Ok(said)
}

impl OneRequest {
    async fn new(
        head: Request<()>,
        stream: h3::server::RequestStream<BothWays, Bytes>,
        from: SocketAddr,
        to: SocketAddr,
        client: Client,
        arriving: &Arriving,
    ) -> std::result::Result<OneRequest, Failure> {
        let stop = arriving.stop_for(stream.id());
        let said = said_length(head.headers())?;
        let (send, mut receive) = stream.split();
        // Whether there is a body at all decides how the request is passed
        // on. A client that says neither has as long as one that stalls.
        let first = tokio::time::timeout(STALL, receive.recv_data())
            .await??
            .map(|mut piece| piece.copy_to_bytes(piece.remaining()));

        let target = head.uri().path_and_query().map_or("/", |p| p.as_str());
        // Names come in lower case over HTTP/3: a map of their case is
        // kept only where it is asked for. Room is left for the lines the
        // proxy adds.
        let room = porten_base::protocols::http::v1::ROOM_FOR_ADDED_LINES;
        let lines = Some(head.headers().len() + 1 + room);
        let build = match porten_base::protocols::http::v1::header_case_kept() {
            true => RequestHeader::build,
            false => RequestHeader::build_no_case,
        };
        let mut request = build(head.method().clone(), target.as_bytes(), lines)?;
        request.set_version(http::Version::HTTP_3);
        // Over HTTP/3 the name a request is for comes with its target. A
        // `Host` line counts only where a client left that out; a request
        // with two is refused before it gets here.
        let named = head.uri().authority();
        if let Some(authority) = named {
            request.insert_header(http::header::HOST, authority.as_str())?;
        }
        for (name, value) in head.headers() {
            let another_host = name == http::header::HOST && named.is_some();
            if !HOP_HEADERS.contains(&name.as_str()) && !another_host {
                request.append_header(name.clone(), value.clone())?;
            }
        }
        Ok(OneRequest {
            head: request,
            send,
            receive,
            client,
            stop,
            stopped: None,
            read_all: first.is_none(),
            first,
            ended: false,
            no_body: false,
            answered: None,
            sent: 0,
            read: 0,
            said,
            kept: None,
            from: Address::Inet(from),
            to: Address::Inet(to),
            read_timeout: None,
            write_timeout: None,
            drain_timeout: None,
        })
    }

    /// The next piece of the body from the client, `None` after the last.
    async fn next_piece(&mut self) -> Result<Option<Bytes>> {
        const WHAT: &str = "reading the body of a request over HTTP/3";
        while !self.read_all {
            let wait = self.read_timeout.unwrap_or(STALL);
            let piece = match porten_base::prelude::timeout(wait, self.receive.recv_data()).await {
                Ok(Ok(piece)) => piece,
                Ok(Err(e)) => {
                    return Err(let_go(&self.client, &e)
                        .unwrap_or_else(|| Error::because(ErrorType::ReadError, WHAT, e)));
                }
                Err(_) => return Error::e_explain(ErrorType::ReadTimedout, WHAT),
            };
            match piece.map(|mut piece| piece.copy_to_bytes(piece.remaining())) {
                // A piece with nothing in it says nothing, and passed on it
                // would say that the body is over. (A DATA frame of no
                // length is read past before it gets here: see h3's patch.)
                Some(piece) if piece.is_empty() => {}
                Some(piece) => return Ok(Some(piece)),
                None => self.read_all = true,
            }
        }
        Ok(None)
    }
}

#[async_trait]
impl Session for OneRequest {
    fn req_header(&self) -> &RequestHeader {
        &self.head
    }

    fn req_header_mut(&mut self) -> &mut RequestHeader {
        &mut self.head
    }

    async fn read_body_bytes(&mut self) -> Result<Option<Bytes>> {
        let piece = match self.first.take() {
            Some(first) => Some(first),
            None => self.next_piece().await?,
        };
        let length = self.read + piece.as_ref().map_or(0, Bytes::len);
        if let Some(said) = self.said
            && (length > said || piece.is_none() && length < said)
        {
            return Error::e_explain(
                ErrorType::HTTPStatus(400),
                "a body over HTTP/3 not as long as its Content-Length",
            );
        }
        if let Some(piece) = &piece {
            self.read += piece.len();
            if let Some(kept) = &mut self.kept {
                kept.write_to_buffer(piece);
            }
        }
        Ok(piece)
    }

    /// What is left of a body that nobody will read is not read here
    /// either: the client is told to stop sending it.
    async fn drain_request_body(&mut self) -> Result<()> {
        if !self.read_all {
            self.receive.stop_sending(h3::error::Code::H3_NO_ERROR);
            self.read_all = true;
        }
        self.first = None;
        Ok(())
    }

    async fn write_response_header(&mut self, resp: Box<ResponseHeader>, end: bool) -> Result<()> {
        // What an upstream says before its answer, such as early hints, is
        // not passed on over HTTP/3, and an answer has one head.
        if resp.status.is_informational() || self.answered.is_some() {
            return Ok(());
        }
        let mut answer = Response::builder().status(resp.status);
        for (name, value) in resp.headers.iter() {
            if !HOP_HEADERS.contains(&name.as_str()) {
                answer = answer.header(name, value);
            }
        }
        let answer = answer
            .body(())
            .map_err(|e| Error::because(ErrorType::InvalidHTTPHeader, "an answer's head", e))?;
        self.no_body =
            self.head.method == http::Method::HEAD || matches!(resp.status.as_u16(), 204 | 304);
        written(
            self.write_timeout,
            &self.client,
            self.send.send_response(answer),
        )
        .await?;
        self.answered = Some(resp);
        if end || self.no_body {
            self.finish().await?;
        }
        Ok(())
    }

    async fn write_response_header_ref(&mut self, resp: &ResponseHeader, end: bool) -> Result<()> {
        self.write_response_header(Box::new(resp.clone()), end)
            .await
    }

    async fn write_body(&mut self, data: Bytes, end: bool) -> Result<()> {
        if self.ended && self.no_body {
            return Ok(());
        }
        if !data.is_empty() {
            let length = data.len();
            written(self.write_timeout, &self.client, self.send.send_data(data)).await?;
            self.sent += length;
        }
        if end {
            self.finish().await?;
        }
        Ok(())
    }

    // Trailers are the last of an answer over HTTP/3: the stream ends
    // with them.
    async fn write_trailers(&mut self, trailers: http::HeaderMap) -> Result<()> {
        written(
            self.write_timeout,
            &self.client,
            self.send.send_trailers(trailers),
        )
        .await?;
        self.finish().await
    }

    async fn response_duplex_vec(&mut self, tasks: Vec<HttpTask>) -> Result<bool> {
        let mut over = false;
        for task in tasks {
            over |= match task {
                HttpTask::Header(head, end) => {
                    self.write_response_header(head, end).await?;
                    end
                }
                HttpTask::Body(data, end) | HttpTask::UpgradedBody(data, end) => {
                    self.write_body(data.unwrap_or_default(), end).await?;
                    end
                }
                HttpTask::Trailer(Some(trailers)) => {
                    self.write_trailers(*trailers).await?;
                    true
                }
                HttpTask::Trailer(None) | HttpTask::Done => true,
                HttpTask::Failed(e) => return Err(e),
            };
        }
        // An answer that can have no body has ended with its head.
        let over = over || self.ended;
        if over {
            self.finish().await?;
        }
        Ok(over)
    }

    fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        self.read_timeout = timeout;
    }

    fn get_read_timeout(&self) -> Option<Duration> {
        self.read_timeout
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) {
        self.write_timeout = timeout;
    }

    fn get_write_timeout(&self) -> Option<Duration> {
        self.write_timeout
    }

    fn set_total_drain_timeout(&mut self, timeout: Option<Duration>) {
        self.drain_timeout = timeout;
    }

    fn get_total_drain_timeout(&self) -> Option<Duration> {
        self.drain_timeout
    }

    fn request_summary(&self) -> String {
        let host = self.head.headers.get(http::header::HOST);
        format!(
            "{} {}, Host: {}",
            self.head.method,
            String::from_utf8_lossy(self.head.raw_path()),
            host.map_or("".into(), |host| String::from_utf8_lossy(host.as_bytes())),
        )
    }

    fn response_written(&self) -> Option<&ResponseHeader> {
        self.answered.as_deref()
    }

    /// Gives the answer up where it is. The client is told that it is not
    /// whole, which an answer that just stopped would not say.
    async fn shutdown(&mut self, code: u32, _ctx: &str) {
        if !self.ended {
            self.ended = true;
            // What is refused before anything was done with it, which
            // HTTP/2's word for that says here, may be asked again
            // (RFC 9114, 4.1.1).
            let refused = code == u32::from(h2::Reason::REFUSED_STREAM);
            self.send.stop_stream(match refused {
                true => h3::error::Code::H3_REQUEST_REJECTED,
                false => h3::error::Code::H3_INTERNAL_ERROR,
            });
        }
    }

    fn is_body_done(&mut self) -> bool {
        self.first.is_none() && self.read_all
    }

    async fn finish(&mut self) -> Result<()> {
        if !self.ended {
            self.ended = true;
            written(self.write_timeout, &self.client, self.send.finish()).await?;
        }
        Ok(())
    }

    fn is_body_empty(&mut self) -> bool {
        self.read == 0 && self.is_body_done()
    }

    async fn read_body_or_idle(&mut self, no_body_expected: bool) -> Result<Option<Bytes>> {
        if no_body_expected || self.is_body_done() {
            // Nothing more is expected of the client but that it stays.
            // Once it has stopped the request, or its connection has ended,
            // nobody is left to answer. What tells that the request was
            // stopped also tells that an answer arrived whole, which says
            // nothing, so it is asked before the answer ends.
            if let Some(code) = self.stopped {
                return Err(stopped_request(code));
            }
            let client = self.client.clone();
            let ended = self.ended;
            let stop = async {
                match self.stop.as_mut() {
                    Some(stop) if !ended => stop.as_mut().await,
                    _ => std::future::pending().await,
                }
            };
            let code = tokio::select! {
                why = client.ended() => return Err(ended_connection(&why)),
                code = stop => code,
            };
            self.stop = None;
            return Err(match code {
                Some(code) => {
                    self.stopped = Some(code);
                    stopped_request(code)
                }
                // Stopped by the end of its connection, which says why.
                None => ended_connection(&client.ended().await),
            });
        }
        self.read_body_bytes().await
    }

    fn body_bytes_sent(&self) -> usize {
        self.sent
    }

    fn body_bytes_read(&self) -> usize {
        self.read
    }

    // What Pingora knows of a TCP connection there is nothing of here: no
    // file, and no certificate of the client's, which cannot be shown over
    // HTTP/3.
    fn digest(&self) -> Option<&Digest> {
        None
    }

    fn digest_mut(&mut self) -> Option<&mut Digest> {
        None
    }

    fn client_addr(&self) -> Option<&Address> {
        Some(&self.from)
    }

    fn server_addr(&self) -> Option<&Address> {
        Some(&self.to)
    }

    fn pseudo_raw_h1_request_header(&self) -> Bytes {
        let mut raw = Vec::with_capacity(512);
        raw.extend_from_slice(self.head.method.as_str().as_bytes());
        raw.push(b' ');
        raw.extend_from_slice(self.head.raw_path());
        raw.extend_from_slice(b" HTTP/1.1\r\n");
        for (name, value) in self.head.headers.iter() {
            raw.extend_from_slice(name.as_str().as_bytes());
            raw.extend_from_slice(b": ");
            raw.extend_from_slice(value.as_bytes());
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"\r\n");
        raw.into()
    }

    fn enable_retry_buffering(&mut self) {
        if self.kept.is_none() {
            self.kept = Some(FixedBuffer::new(KEPT_FOR_RETRY));
        }
    }

    fn retry_buffer_truncated(&self) -> bool {
        self.kept.as_ref().is_some_and(|kept| kept.is_truncated())
    }

    fn get_retry_buffer(&self) -> Option<Bytes> {
        let kept = self.kept.as_ref()?;
        match kept.is_truncated() {
            true => None,
            false => kept.get_buffer(),
        }
    }

    fn retry_buffer_pieces(&mut self) -> Option<Vec<Bytes>> {
        self.kept.as_mut().and_then(FixedBuffer::pieces)
    }

    fn restore_retry_buffer(&mut self, data: Bytes) {
        (self
            .kept
            .get_or_insert_with(|| FixedBuffer::new(KEPT_FOR_RETRY)))
        .restore(data);
    }
}

/// The header that tells clients HTTP/3 is on offer, on `port`.
pub fn alt_svc(port: u16) -> (HeaderName, HeaderValue) {
    let value = format!("h3=\":{port}\"; ma=86400");
    (
        http::header::ALT_SVC,
        HeaderValue::from_str(&value).expect("a valid header value"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_has_only_so_many_connections() {
        let held: Vec<_> = (1..=64u16)
            .map(|n| Its::within(format!("2001:db8:7::{n:x}").parse().unwrap(), 64))
            .collect();
        assert!(held.iter().all(Option::is_some));
        // The network of 64 bits is one client, whatever its address.
        assert!(Its::within("2001:db8:7::ffff".parse().unwrap(), 64).is_none());
        assert!(Its::within("2001:db8:8::1".parse().unwrap(), 64).is_some());
        drop(held);
        assert!(Its::within("2001:db8:7::ffff".parse().unwrap(), 64).is_some());
        assert_eq!(most_of_a_client(256), 64);
        assert_eq!(most_of_a_client(100_000), 12_500);
    }

    /// A client that stops a request, or closes its connection, says that
    /// something was wrong only with a code that says so.
    #[test]
    fn only_a_code_of_an_error_says_something_was_wrong() {
        use h3::error::Code;
        // Said by name, said by nothing, and said by a code that is there
        // to be read as no error (RFC 9114, 8.1).
        for code in [Code::H3_NO_ERROR.value(), 0x10c, 0, 0x21, 0x1f * 3 + 0x21] {
            assert!(lets_go(code), "{code:#x}");
        }
        for code in [Code::H3_GENERAL_PROTOCOL_ERROR, Code::H3_INTERNAL_ERROR] {
            assert!(!lets_go(code.value()), "{code}");
        }
        for code in [0x10b, 0x10d, 0x110, 0x200, 0x202, 0x33] {
            assert!(!lets_go(code), "{code:#x}");
        }
    }

    /// A request is served in its connection's task until it has to wait,
    /// and only then handed on; one that panics there ends alone.
    #[tokio::test]
    async fn a_request_goes_as_far_as_it_can_before_it_is_handed_on() {
        let steps = Arc::new(AtomicUsize::new(0));
        let taken = steps.clone();
        let done = first_steps(Box::pin(async move {
            taken.fetch_add(1, Ordering::Relaxed);
        }));
        assert!(done.await.is_none(), "a request that did not wait is over");
        assert_eq!(steps.load(Ordering::Relaxed), 1);

        let (tell, mut told) = tokio::sync::oneshot::channel::<()>();
        let polled = Arc::new(AtomicUsize::new(0));
        let (taken, counted) = (steps.clone(), polled.clone());
        let waits = first_steps(Box::pin(async move {
            taken.fetch_add(1, Ordering::Relaxed);
            let _ = std::future::poll_fn(|cx| {
                counted.fetch_add(1, Ordering::Relaxed);
                Pin::new(&mut told).poll(cx)
            })
            .await;
            taken.fetch_add(1, Ordering::Relaxed);
        }))
        .await
        .expect("a request that waits is handed on");
        assert_eq!(
            steps.load(Ordering::Relaxed),
            2,
            "its first steps were taken"
        );
        let task = tokio::spawn(waits);
        // It waits once more in its own task before it is told, so that the
        // wake has to find that task, and not the one it began in.
        tokio::task::yield_now().await;
        assert_eq!(
            polled.load(Ordering::Relaxed),
            2,
            "it waits in its own task"
        );
        tell.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("woken in its own task")
            .unwrap();
        assert_eq!(
            steps.load(Ordering::Relaxed),
            3,
            "and the rest in a task of its own"
        );

        let panics = first_steps(Box::pin(async {
            panic!("a request's own bug");
        }));
        assert!(panics.await.is_none(), "a request that panicked is over");
    }

    /// Answers that have arrived are let go as more are added, and those
    /// that have not are kept for whoever waits.
    #[test]
    fn answers_that_have_arrived_are_not_kept() {
        let arriving = Arriving::default();
        for _ in 0..10_000 {
            arriving.add(Box::pin(std::future::ready(())));
        }
        let kept = arriving.0.lock().answers.len();
        assert!(kept < LOOK_AT, "{kept} kept");
        let (say, said) = tokio::sync::oneshot::channel::<()>();
        arriving.add(Box::pin(async move {
            let _ = said.await;
        }));
        for _ in 0..10_000 {
            arriving.add(Box::pin(std::future::ready(())));
        }
        let waiting = arriving.take();
        assert!(
            (1..LOOK_AT * 2).contains(&waiting.len()),
            "{}",
            waiting.len()
        );
        let mut asked = Context::from_waker(std::task::Waker::noop());
        let pending = waiting
            .into_iter()
            .filter_map(|mut one| one.as_mut().poll(&mut asked).is_pending().then_some(one))
            .count();
        assert_eq!(pending, 1, "the one that has not arrived is kept");
        drop(say);
    }

    /// A number as QUIC writes it, in the fewest bytes or in `bytes` of them.
    fn written(value: u64, bytes: usize) -> Vec<u8> {
        let mark = [0u8, 0x40, 0, 0x80, 0, 0, 0, 0xc0][bytes - 1];
        let mut out = value.to_be_bytes()[8 - bytes..].to_vec();
        out[0] |= mark;
        out
    }

    fn frame(kind: u64, length: u64, sent: usize) -> Vec<u8> {
        let mut out = written(kind, 1);
        out.extend(written(length, 8));
        out.extend(std::iter::repeat_n(0u8, sent));
        out
    }

    /// Whether a stream of these bytes passes, however they are cut up.
    fn passes(frames: fn() -> Frames, bytes: &[u8]) -> bool {
        let whole = frames().pass(bytes).is_ok();
        for piece in [1, 2, 3, 7, 16, 1000] {
            let mut followed = frames();
            let cut_up = bytes
                .chunks(piece)
                .all(|bytes| followed.pass(bytes).is_ok());
            assert_eq!(cut_up, whole, "in pieces of {piece}");
        }
        whole
    }

    #[test]
    fn numbers_are_read_in_all_four_lengths() {
        assert_eq!(number(&[0x25]), Some((37, 1)));
        assert_eq!(number(&[0x7b, 0xbd]), Some((15293, 2)));
        assert_eq!(number(&[0x9d, 0x7f, 0x3e, 0x7d]), Some((494_878_333, 4)));
        let eight = [0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c];
        assert_eq!(number(&eight), Some((151_288_809_941_952_652, 8)));
        assert_eq!(number(&eight[..7]), None);
        assert_eq!(number(&[]), None);
        for (value, bytes) in [(0, 1), (63, 1), (64, 2), (16_383, 2), (1 << 30, 8)] {
            assert_eq!(number(&written(value, bytes)), Some((value, bytes)));
        }
    }

    #[test]
    fn a_frame_that_is_kept_whole_may_be_only_so_large() {
        const HEADERS: u64 = 1;
        const DATA: u64 = 0;
        let request = Frames::default;
        // The headers of a request, and a body of any length after them.
        let mut stream = frame(HEADERS, 300, 300);
        stream.extend(frame(DATA, 5_000_000, 100_000));
        assert!(passes(request, &stream));
        // Headers said to be a gigabyte long: refused at the length, before
        // any of it has come.
        assert!(!passes(request, &frame(HEADERS, 1 << 30, 0)));
        assert!(!passes(request, &frame(HEADERS, LARGEST_FRAME + 1, 0)));
        assert!(passes(request, &frame(HEADERS, LARGEST_FRAME, 10)));
        // After a body as well, and for a frame of a kind nobody knows,
        // which is kept just the same until it can be skipped.
        let mut stream = frame(HEADERS, 10, 10);
        stream.extend(frame(DATA, 20, 20));
        stream.extend(frame(0x21, 1 << 40, 0));
        assert!(!passes(request, &stream));
        // A length is not taken from inside a body.
        let mut stream = frame(HEADERS, 10, 10);
        stream.extend(written(DATA, 1));
        stream.extend(written(16, 1));
        stream.extend([0xff; 16]);
        stream.extend(frame(HEADERS, 10, 10));
        assert!(passes(request, &stream));

        // A control stream says so first, and then holds frames.
        let one_way = Frames::one_way;
        let mut control = written(0, 1);
        control.extend(frame(4, 30, 30));
        assert!(passes(one_way, &control));
        control.extend(frame(4, 1 << 30, 0));
        assert!(!passes(one_way, &control));
        // Other streams hold no frames, and are not read as if they did.
        for purpose in [2, 3, 0x21] {
            let mut other = written(purpose, 1);
            other.extend([0xff; 64]);
            assert!(passes(one_way, &other), "{purpose}");
        }
    }
}
