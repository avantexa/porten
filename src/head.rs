//! A limit on the head of a request: how large it may be, and how long it
//! may take to arrive.
//!
//! Pingora takes a head of up to a megabyte, waits for it as long as bytes
//! keep coming, and parses all it has from the start whenever more arrives.
//! So a client that sends most of a megabyte and stops holds that much
//! memory, one that goes on a byte at a time has the megabyte parsed for
//! every byte, and one that sends a byte a minute keeps its connection for
//! good. A few hundred of the first take a gigabyte, and a handful of the
//! second a processor each.
//!
//! None of that is Pingora's to configure, so each connection is watched
//! where its bytes arrive. From the first byte of a head to the empty line
//! that ends it there may be `LARGEST` bytes and `LONGEST` may pass; a
//! client that needs more is told so and left.
//!
//! - nginx takes four buffers of 8 KB for a head and wants it whole within
//!   a minute, HAProxy takes 16 KB and Envoy 60 KB. Pingora itself holds an
//!   HTTP/2 request to 64 KiB of headers, which is the size taken here: a
//!   request may then be as large over one protocol as over the other.
//! - HAProxy's `timeout http-request` is commonly set to ten seconds, and
//!   like it this time runs for the whole head, not from byte to byte.
//!
//! The body of a request is not watched here. How large it may be is the
//! route's `max_body`.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use async_trait::async_trait;
use porten_base::protocols::raw_connect::ProxyDigest;
use porten_base::protocols::tls::{SslDigest, TlsRef};
use porten_base::protocols::{
    ALPN, GetProxyDigest, GetSocketDigest, GetTimingDigest, Peek, Shutdown, SocketDigest, Ssl,
    Stream, UniqueID, UniqueIDType,
};
use porten_base::server::ShutdownWatch;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

use crate::goodbye::Frames;

/// The largest head of a request, from its first byte to the empty line.
pub const LARGEST: usize = 64 * 1024;
/// The longest a head may take from its first byte to the empty line.
pub const LONGEST: Duration = Duration::from_secs(10);

/// Whether what a connection sends next is the head of a request. Shared by
/// the connection, which sees the bytes, and the task that serves it, which
/// knows when a request is over and another one may begin.
#[derive(Default)]
struct Awaited(
    AtomicBool,
    /// How many bytes the connection has passed up since the empty line
    /// that ended the head of the request being served: what Pingora
    /// holds, or has had, beyond that head.
    std::sync::atomic::AtomicUsize,
    /// Whether the answer being written is the switch to a WebSocket: what
    /// follows its head are frames.
    AtomicBool,
    /// Whether the connection is closed for the proxy's shutdown, and its
    /// client is to be told so if it is a WebSocket.
    AtomicBool,
    /// How it stands towards its close.
    Ends,
);

/// How a connection stands when it is closed: what tells whether its
/// client is to be waited on then (`linger`).
#[derive(Default)]
struct Ends {
    /// Something was written to it since its last request was awaited: an
    /// answer, or some of one.
    answered: AtomicBool,
    /// Its client is still sending the request that was answered: the rest
    /// of a body, or of a head that was too large.
    sending: AtomicBool,
    /// Its client was left for being too slow.
    slow: AtomicBool,
    /// Its client has closed its side, or the connection has failed:
    /// nobody is there to wait on.
    gone: AtomicBool,
    /// Its client was told that nothing more comes, as its stream says it.
    said: AtomicBool,
    /// The answer was an error's, and went out whole: the request ends in
    /// an error, and its session is let go of without a word, but nothing
    /// of what the client was told is missing.
    whole: AtomicBool,
    /// Its stream is closed by another task, which says goodbye first.
    elsewhere: AtomicBool,
    /// Something was written to it at some time: it is not one that came
    /// in and has had no answer yet.
    ever: AtomicBool,
}

impl Awaited {
    /// Of a connection that waits for its first request.
    fn new() -> Awaited {
        Awaited(
            AtomicBool::new(true),
            Default::default(),
            Default::default(),
            Default::default(),
            Default::default(),
        )
    }
}

tokio::task_local! {
    static AWAITED: Arc<Awaited>;
}

/// Says that the connection being served waits for a request, so what it
/// sends next is the head of one. To be called before each request is read.
pub fn awaited() {
    let _ = AWAITED.try_with(|awaited| {
        awaited.0.store(true, Relaxed);
        awaited.1.store(0, Relaxed);
        awaited.4.answered.store(false, Relaxed);
        awaited.4.sending.store(false, Relaxed);
        awaited.4.slow.store(false, Relaxed);
        awaited.4.whole.store(false, Relaxed);
    });
}

/// Whether something was answered on the connection being served before:
/// when room is needed, it is given up after those that only came in.
pub fn answered_before() -> bool {
    AWAITED
        .try_with(|awaited| awaited.4.ever.load(Relaxed))
        .unwrap_or(false)
}

/// Says that the client of the connection being served has not sent all of
/// the request that is answered now: if the connection is closed after this
/// answer, its client is waited on (`linger`).
pub fn sending() {
    let _ = AWAITED.try_with(|awaited| awaited.4.sending.store(true, Relaxed));
}

/// Says that the client of the connection being served is answered for
/// having been too slow: it has had its time, and is waited on for a
/// moment and no more.
pub fn slow() {
    let _ = AWAITED.try_with(|awaited| awaited.4.slow.store(true, Relaxed));
}

/// Says that the answer to an error, on the connection being served, was
/// written in full.
pub fn whole() {
    let _ = AWAITED.try_with(|awaited| awaited.4.whole.store(true, Relaxed));
}

/// Says that the answer about to be written to the connection being served
/// switches it to a WebSocket.
pub fn websocket() {
    let _ = AWAITED.try_with(|awaited| awaited.2.store(true, Relaxed));
}

/// Says that the connection being served is closed for the proxy's
/// shutdown: a WebSocket is given a close frame, if one can go.
pub fn goodbye() {
    let _ = AWAITED.try_with(|awaited| awaited.3.store(true, Relaxed));
}

/// How many bytes have come from the client since the head of the request
/// being served: with none, Pingora holds nothing of the client's but that
/// head.
pub fn beyond() -> Option<usize> {
    AWAITED.try_with(|awaited| awaited.1.load(Relaxed)).ok()
}

/// A stream that Pingora has on loan, where it may be taken back.
type OnLoan = Arc<parking_lot::Mutex<Option<Stream>>>;

tokio::task_local! {
    /// The stream of the connection being served, which Pingora has only
    /// on loan.
    static LENT: Option<OnLoan>;
}

fn on_loan() -> Option<OnLoan> {
    LENT.try_with(Clone::clone).ok().flatten()
}

/// Whether the connection being served is one that Pingora has on loan,
/// and so one that can be taken back from it.
pub fn lent() -> bool {
    on_loan().is_some_and(|lent| lent.lock().is_some())
}

/// Takes the stream of the connection being served away from Pingora,
/// which is left with one that has ended. For when a request has been
/// answered and the connection is somebody else's from here on.
pub fn take() -> Option<Stream> {
    on_loan()?.lock().take()
}

/// Reads what the client of the connection being served has sent and
/// nobody has read, without waiting for more: until the stream has
/// nothing. After that nothing of the client's is left in user space but
/// what this returns, and what Pingora took. Pingora is not told of these
/// bytes. More than `most` is an error.
pub fn early(most: usize) -> io::Result<Vec<u8>> {
    let gone = || io::Error::other("the connection is not on loan");
    let lent = on_loan().ok_or_else(gone)?;
    let mut lent = lent.lock();
    let stream = lent.as_mut().ok_or_else(gone)?;
    let mut early = Vec::new();
    let mut some = [0u8; 16 * 1024];
    // Whoever reads this stream next asks to be woken then.
    let mut nobody = Context::from_waker(std::task::Waker::noop());
    loop {
        let mut read = ReadBuf::new(&mut some);
        match Pin::new(&mut *stream).poll_read(&mut nobody, &mut read) {
            Poll::Pending => return Ok(early),
            Poll::Ready(Err(e)) => return Err(e),
            Poll::Ready(Ok(())) if read.filled().is_empty() => {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            Poll::Ready(Ok(())) => early.extend_from_slice(read.filled()),
        }
        if early.len() > most {
            return Err(io::Error::other("more than is taken before an answer"));
        }
    }
}

/// A stream that can be taken away from whoever was given it.
/// Until then everything goes to the stream inside; after, it has ended.
struct Lent {
    stream: OnLoan,
    /// What the connection's close is told of, where it has one of its
    /// own.
    of: Option<Arc<Awaited>>,
    id: UniqueIDType,
    tls: Option<Arc<SslDigest>>,
    socket: Option<Arc<SocketDigest>>,
    alpn: Option<ALPN>,
}

impl Lent {
    fn with<T>(&self, gone: T, there: impl FnOnce(&mut Stream) -> T) -> T {
        match self.stream.lock().as_mut() {
            Some(stream) => there(stream),
            None => gone,
        }
    }
}

impl AsyncRead for Lent {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Ended, once taken: nothing more is read.
        self.with(Poll::Ready(Ok(())), |stream| {
            Pin::new(stream).poll_read(cx, buf)
        })
    }
}

impl AsyncWrite for Lent {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let gone = Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        self.with(gone, |stream| Pin::new(stream).poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.with(Poll::Ready(Ok(())), |stream| {
            Pin::new(stream).poll_flush(cx)
        })
    }

    // How a session that ends in order tells its client so. The stream
    // stays where it was lent from: whoever lent it closes it, and may wait
    // on its client first.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let told = self.with(Poll::Ready(Ok(())), |stream| {
            Pin::new(stream).poll_shutdown(cx)
        });
        if let (Poll::Ready(Ok(())), Some(of)) = (&told, &self.of) {
            of.4.said.store(true, Relaxed);
        }
        told
    }

    // Passed on as they are: a head and a body that are written together
    // go out together, as they do without this in between.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let gone = Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        self.with(gone, |stream| {
            Pin::new(stream).poll_write_vectored(cx, bufs)
        })
    }

    fn is_write_vectored(&self) -> bool {
        self.with(false, |stream| stream.is_write_vectored())
    }
}

impl std::fmt::Debug for Lent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a stream on loan ({})", self.id)
    }
}

#[async_trait]
impl Shutdown for Lent {
    async fn shutdown(&mut self) {
        let stream = self.stream.lock().take();
        if let Some(mut stream) = stream {
            stream.shutdown().await;
        }
    }
}

impl UniqueID for Lent {
    fn id(&self) -> UniqueIDType {
        self.id
    }
}

impl Ssl for Lent {
    fn get_ssl_digest(&self) -> Option<Arc<SslDigest>> {
        self.tls.clone()
    }

    fn selected_alpn_proto(&self) -> Option<ALPN> {
        self.alpn.clone()
    }
}

impl GetTimingDigest for Lent {
    fn get_timing_digest(&self) -> porten_base::protocols::Timings {
        self.with(Default::default(), |stream| stream.get_timing_digest())
    }
}

impl GetProxyDigest for Lent {
    fn get_proxy_digest(&self) -> Option<Arc<ProxyDigest>> {
        None
    }
}

impl GetSocketDigest for Lent {
    fn get_socket_digest(&self) -> Option<Arc<SocketDigest>> {
        self.socket.clone()
    }
}

#[async_trait]
impl Peek for Lent {}

/// Says that the head of a request has been read. The connection sees that
/// for itself when the empty line passes; this is for the head whose first
/// bytes were read along with the request before it.
pub fn read() {
    let _ = AWAITED.try_with(|awaited| awaited.0.store(false, Relaxed));
}

/// Serves `stream` with `serve`, holding the heads of its requests to the
/// limits, and closes it when it has been served. A connection that speaks
/// HTTP/2 is left as it is: its requests are held to the same size by
/// Pingora, and are not found in its bytes.
pub async fn watched<F>(
    stream: Stream,
    shutdown: &ShutdownWatch,
    serve: impl FnOnce(Stream) -> F,
) -> Option<Stream>
where
    F: Future<Output = Option<Stream>>,
{
    if matches!(stream.selected_alpn_proto(), Some(ALPN::H2)) {
        return serve(stream).await;
    }
    let awaited = Arc::new(Awaited::new());
    let peer = stream.get_socket_digest();
    let client = peer
        .as_ref()
        .and_then(|digest| digest.peer_addr())
        .and_then(|address| address.as_inet())
        .map(|address| address.ip());
    // What Pingora is given is on loan: a WebSocket leaves it once its
    // upgrade is answered (`tunnel`).
    let lent = Arc::new(parking_lot::Mutex::new(None));
    let on_loan: Stream = Box::new(Lent {
        stream: lent.clone(),
        of: Some(awaited.clone()),
        id: stream.id(),
        tls: stream.get_ssl_digest(),
        socket: stream.get_socket_digest(),
        alpn: stream.selected_alpn_proto(),
    });
    *lent.lock() = Some(stream);
    let stream: Stream = Box::new(Watched {
        inner: on_loan,
        client,
        awaited: awaited.clone(),
        seen: 0,
        begun: false,
        line: Line::Within,
        by: None,
        given: LONGEST,
        told: false,
        out: Out::Answers,
        from_client: None,
    });
    let served = AWAITED
        .scope(
            awaited.clone(),
            LENT.scope(Some(lent.clone()), serve(stream)),
        )
        .await;
    // Whoever served it has let go of it, and of all that it held for it.
    // The stream is closed here, unless it is another's by now: taken for
    // a WebSocket, or handed back to be served again.
    let ends = &awaited.4;
    let stream = match served.is_none() && !ends.elsewhere.load(Relaxed) {
        true => lent.lock().take(),
        false => None,
    };
    if let Some(stream) = stream {
        part(stream, ends, shutdown);
    }
    served
}

/// Closes a connection that has been served: at once, unless its client
/// was answered and may still be sending, which `linger` sees to.
fn part(stream: Stream, ends: &Ends, shutdown: &ShutdownWatch) {
    // Nothing was said that could be lost, or nobody is there to lose it.
    if !ends.answered.load(Relaxed) || ends.gone.load(Relaxed) {
        return;
    }
    let slow = ends.slow.load(Relaxed);
    let times = match slow {
        true => crate::linger::Times::SHORT,
        false => crate::linger::Times::USUAL,
    };
    let sending = slow || ends.sending.load(Relaxed);
    let mut stream = stream;
    let mut said = ends.said.load(Relaxed);
    if !said && ends.whole.load(Relaxed) {
        // An error's answer that went out whole ends as any whole answer
        // does, if that can be said at once: nobody waits to say it.
        let told =
            Pin::new(&mut stream).poll_shutdown(&mut Context::from_waker(std::task::Waker::noop()));
        said = matches!(told, Poll::Ready(Ok(())));
    }
    crate::linger::close(stream, sending, said, times, shutdown);
}

/// Where the bytes read so far stand in a line, for finding the empty line
/// that ends a head. A line may end with a line feed alone.
#[derive(Clone, Copy, PartialEq)]
enum Line {
    /// In the middle of one.
    Within,
    /// Right after the end of one.
    Begins,
    /// After a carriage return that begins one, which a line feed would
    /// make an empty line.
    Return,
}

/// Why a client is left.
#[derive(Clone, Copy)]
enum Why {
    Large,
    Slow,
}

/// A connection whose request heads are held to the limits.
struct Watched {
    inner: Stream,
    /// Who it is, for the log: nobody when it is the proxy's own HTTP/3
    /// front end, which holds its clients to the same.
    client: Option<IpAddr>,
    awaited: Arc<Awaited>,
    /// Bytes of the head that have arrived.
    seen: usize,
    /// Whether anything but the empty lines a client may send first has.
    begun: bool,
    line: Line,
    /// When the head must be complete, once some of it is here, and how
    /// long it was given.
    by: Option<Pin<Box<Sleep>>>,
    given: Duration,
    /// Whether the client was told why it is left.
    told: bool,
    /// Of a WebSocket: where what was written stands, first in the head of
    /// the answer that switched to it, then in its frames.
    out: Out,
    /// Where what was read from its client stands in its frames, once it
    /// is a WebSocket.
    from_client: Option<Frames>,
}

/// Where the bytes written to a connection stand.
enum Out {
    /// In answers to requests.
    Answers,
    /// In the head of the answer that switches to a WebSocket, so many
    /// bytes of its empty line in.
    Head(u8),
    /// In the frames of the WebSocket.
    Frames(Frames),
}

impl Out {
    /// Takes in bytes that were written.
    fn take(&mut self, awaited: &Awaited, mut bytes: &[u8]) {
        if matches!(self, Out::Answers) {
            if !awaited.2.load(Relaxed) {
                return;
            }
            *self = Out::Head(0);
        }
        if let Out::Head(had) = self {
            // An answer's head ends with an empty line: CR LF CR LF, as
            // Pingora writes it.
            const END: &[u8] = b"\r\n\r\n";
            let mut at = 0;
            while at < bytes.len() && (*had as usize) < END.len() {
                *had = match bytes[at] == END[*had as usize] {
                    true => *had + 1,
                    false if bytes[at] == b'\r' => 1,
                    false => 0,
                };
                at += 1;
            }
            if (*had as usize) < END.len() {
                return;
            }
            bytes = &bytes[at..];
            *self = Out::Frames(Frames::new());
        }
        if let Out::Frames(frames) = self {
            frames.take(bytes);
        }
    }
}

impl Watched {
    /// Notes what a read says of the client: that it has closed its side,
    /// when a read that asked for `asked` bytes ends with none, or that
    /// the connection has failed.
    fn note_read(&self, read: &Poll<io::Result<()>>, asked: usize, got: usize) {
        match read {
            Poll::Ready(Ok(())) if asked > 0 && got == 0 => self.gone(),
            Poll::Ready(Err(_)) => self.gone(),
            _ => {}
        }
    }

    /// Notes that nobody is at the other end any more.
    fn gone(&self) {
        self.awaited.4.gone.store(true, Relaxed);
    }

    /// Notes what a write says: that something went to the client, or that
    /// the connection has failed.
    fn note_written(&self, wrote: &io::Result<usize>) {
        match wrote {
            Ok(0) => {}
            Ok(_) => {
                self.awaited.4.answered.store(true, Relaxed);
                self.awaited.4.ever.store(true, Relaxed);
            }
            Err(_) => self.gone(),
        }
    }

    fn forget(&mut self) {
        self.seen = 0;
        self.begun = false;
        self.line = Line::Within;
        self.by = None;
    }

    /// Takes in bytes of a head. Returns whether its empty line was among
    /// them, after which what follows is the body's and is not counted.
    fn take(&mut self, bytes: &[u8]) -> bool {
        let mut at = 0;
        while let Some(byte) = bytes.get(at) {
            // Within a line of a head that has begun, nothing matters
            // before the line ends: the rest of it is passed over at once,
            // which is most of a head.
            if self.begun && self.line == Line::Within && *byte != b'\n' {
                match memchr::memchr(b'\n', &bytes[at..]) {
                    Some(further) => at += further,
                    None => break,
                }
                continue;
            }
            match byte {
                // The empty lines that may come before a request are not
                // the end of one.
                b'\n' if self.begun && self.line != Line::Within => {
                    self.seen += at + 1;
                    return true;
                }
                b'\n' => self.line = Line::Begins,
                b'\r' if self.line == Line::Begins => self.line = Line::Return,
                b'\r' => self.line = Line::Within,
                _ => {
                    self.begun = true;
                    self.line = Line::Within;
                }
            }
            at += 1;
        }
        self.seen += bytes.len();
        false
    }

    /// Tells the client why, if the connection takes that at once, and ends
    /// the reading. Pingora then closes the connection. The log says who it
    /// was and why, once: not as an error, which it is not for the proxy.
    fn leave(&mut self, cx: &mut Context<'_>, why: Why) -> Poll<io::Result<()>> {
        let (answer, kind, said): (&[u8], _, _) = match why {
            Why::Large => (
                b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                io::ErrorKind::InvalidData,
                format!("the head of the request is larger than {} KiB", LARGEST / 1024),
            ),
            Why::Slow => (
                b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                io::ErrorKind::TimedOut,
                format!(
                    "the head of the request took longer than {} s",
                    (self.given.as_secs_f32() * 10.0).round() / 10.0
                ),
            ),
        };
        if !std::mem::replace(&mut self.told, true) {
            match self.client {
                Some(client) => log::info!("{client} is left: {said}"),
                None => log::info!("a client is left: {said}"),
            }
            if let Poll::Ready(Ok(_)) = Pin::new(&mut self.inner).poll_write(cx, answer) {
                let _ = Pin::new(&mut self.inner).poll_flush(cx);
                // It is given a moment to read that: one that was slow a
                // short one, one that sent too much for as long as it goes
                // on sending.
                let ends = &self.awaited.4;
                ends.answered.store(true, Relaxed);
                ends.ever.store(true, Relaxed);
                match why {
                    Why::Slow => ends.slow.store(true, Relaxed),
                    Why::Large => ends.sending.store(true, Relaxed),
                }
            }
        }
        Poll::Ready(Err(io::Error::new(kind, said)))
    }
}

impl AsyncRead for Watched {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.awaited.0.load(Relaxed) {
            this.forget();
            // Counted, as what came after the head.
            let before = buf.filled().len();
            let asked = buf.remaining();
            let read = Pin::new(&mut this.inner).poll_read(cx, buf);
            let more = buf.filled().len() - before;
            this.note_read(&read, asked, more);
            // Of a WebSocket, its client's frames are followed from the
            // switch on: from their start if nothing came before it.
            if this.from_client.is_none() && this.awaited.2.load(Relaxed) {
                this.from_client = Some(match this.awaited.1.load(Relaxed) {
                    0 => Frames::new(),
                    _ => Frames::lost(),
                });
            }
            if let Some(frames) = this.from_client.as_mut() {
                frames.take(&buf.filled()[before..]);
            }
            this.awaited.1.fetch_add(more, Relaxed);
            return read;
        }
        if let Some(by) = this.by.as_mut()
            && by.as_mut().poll(cx).is_ready()
        {
            return this.leave(cx, Why::Slow);
        }
        let before = buf.filled().len();
        let asked = buf.remaining();
        let read = ready!(Pin::new(&mut this.inner).poll_read(cx, buf));
        let more = buf.filled().len() - before;
        if read.is_err() || (asked > 0 && more == 0) {
            this.gone();
        }
        read?;
        let new = &buf.filled()[before..];
        if new.is_empty() {
            return Poll::Ready(Ok(()));
        }
        let had = this.seen;
        let whole = this.take(new);
        if this.seen > LARGEST {
            return this.leave(cx, Why::Large);
        }
        if whole {
            // What came with the head and is not of it.
            let after = new.len() - (this.seen - had);
            this.awaited.1.store(after, Relaxed);
            this.awaited.0.store(false, Relaxed);
            this.forget();
        } else if this.by.is_none() {
            // Polled once so that this task is woken when the time is up,
            // also when the client sends nothing more.
            // Less than `LONGEST` while the room for connections fills.
            this.given = crate::limits::pressed(LONGEST);
            let mut by = Box::pin(tokio::time::sleep(this.given));
            let _ = by.as_mut().poll(cx);
            this.by = Some(by);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Watched {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let wrote = ready!(Pin::new(&mut this.inner).poll_write(cx, buf));
        this.note_written(&wrote);
        let wrote = wrote?;
        this.out.take(&this.awaited, &buf[..wrote]);
        Poll::Ready(Ok(wrote))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flushed = ready!(Pin::new(&mut self.inner).poll_flush(cx));
        if flushed.is_err() {
            self.gone();
        }
        Poll::Ready(flushed)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let wrote = ready!(Pin::new(&mut this.inner).poll_write_vectored(cx, bufs));
        this.note_written(&wrote);
        let wrote = wrote?;
        let mut left = wrote;
        for buf in bufs {
            if left == 0 {
                break;
            }
            let some = left.min(buf.len());
            this.out.take(&this.awaited, &buf[..some]);
            left -= some;
        }
        Poll::Ready(Ok(wrote))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

impl Drop for Watched {
    // A WebSocket closed for the proxy's shutdown is told so, where its
    // frames allow: the stream goes to a task of its own for that, and is
    // closed there.
    fn drop(&mut self) {
        if !self.awaited.3.load(Relaxed) {
            return;
        }
        let Out::Frames(to_client) = self.out else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        // Closed there, when that is said: not where it was lent from.
        self.awaited.4.elsewhere.store(true, Relaxed);
        let ended: Stream = Box::new(Lent {
            stream: Arc::new(parking_lot::Mutex::new(None)),
            of: None,
            id: self.inner.id(),
            tls: None,
            socket: None,
            alpn: None,
        });
        let stream = std::mem::replace(&mut self.inner, ended);
        let from_client = self.from_client.unwrap_or_else(Frames::lost);
        // Counted as open until it is closed: the proxy does not leave
        // while a client is still to answer, and the room knows the file.
        let held = crate::limits::ROOM.hold(1);
        drop(runtime.spawn(async move {
            crate::goodbye::say(stream, to_client, from_client).await;
            drop(held);
        }));
    }
}

impl std::fmt::Debug for Watched {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

#[async_trait]
impl Shutdown for Watched {
    async fn shutdown(&mut self) {
        self.inner.shutdown().await;
    }
}

impl UniqueID for Watched {
    fn id(&self) -> UniqueIDType {
        self.inner.id()
    }
}

impl Ssl for Watched {
    fn get_ssl(&self) -> Option<&TlsRef> {
        self.inner.get_ssl()
    }

    fn get_ssl_digest(&self) -> Option<Arc<SslDigest>> {
        self.inner.get_ssl_digest()
    }

    fn selected_alpn_proto(&self) -> Option<ALPN> {
        self.inner.selected_alpn_proto()
    }
}

impl GetTimingDigest for Watched {
    fn get_timing_digest(&self) -> porten_base::protocols::Timings {
        self.inner.get_timing_digest()
    }

    fn get_read_pending_time(&self) -> Duration {
        self.inner.get_read_pending_time()
    }

    fn get_write_pending_time(&self) -> Duration {
        self.inner.get_write_pending_time()
    }
}

impl GetProxyDigest for Watched {
    fn get_proxy_digest(&self) -> Option<Arc<ProxyDigest>> {
        self.inner.get_proxy_digest()
    }

    fn set_proxy_digest(&mut self, digest: ProxyDigest) {
        self.inner.set_proxy_digest(digest);
    }
}

impl GetSocketDigest for Watched {
    fn get_socket_digest(&self) -> Option<Arc<SocketDigest>> {
        self.inner.get_socket_digest()
    }

    fn set_socket_digest(&mut self, digest: SocketDigest) {
        self.inner.set_socket_digest(digest);
    }
}

#[async_trait]
impl Peek for Watched {
    async fn try_peek(&mut self, buf: &mut [u8]) -> io::Result<bool> {
        self.inner.try_peek(buf).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> Watched {
        Watched {
            inner: Box::new(tokio::io::duplex(1).0),
            client: None,
            awaited: Arc::new(Awaited::new()),
            seen: 0,
            begun: false,
            line: Line::Within,
            by: None,
            given: LONGEST,
            told: false,
            out: Out::Answers,
            from_client: None,
        }
    }

    #[test]
    fn the_frames_of_a_websocket_are_followed_from_the_end_of_its_switch() {
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let switch = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
        // A frame of five bytes, then one with nothing in it.
        let frames = [&[0x82, 3, 1, 2, 3][..], &[0x89, 0][..]].concat();
        for step in [1, 2, 5, 64] {
            let awaited = Awaited::new();
            let mut out = Out::Answers;
            for piece in answer.chunks(step) {
                out.take(&awaited, piece);
            }
            assert!(matches!(out, Out::Answers), "an answer is not a switch");
            awaited.2.store(true, Relaxed);
            let all = [&switch[..], &frames[..3]].concat();
            for piece in all.chunks(step) {
                out.take(&awaited, piece);
            }
            let Out::Frames(inside) = out else {
                panic!("the switch is over");
            };
            assert!(!inside.between(), "inside the first frame");
            out.take(&awaited, &frames[3..]);
            let Out::Frames(after) = out else {
                panic!("the switch is over");
            };
            assert!(after.between(), "taken {step} at a time");
        }
    }

    /// Whether the head ends within `pieces`, taken one after the other,
    /// and how many bytes counted towards its size if it does not.
    fn ends(pieces: &[&[u8]]) -> (bool, usize) {
        let mut watched = fresh();
        let ended = pieces.iter().any(|piece| watched.take(piece));
        (ended, watched.seen)
    }

    #[tokio::test]
    async fn a_head_ends_with_its_empty_line() {
        assert_eq!(ends(&[b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"]), (true, 27));
        // With line feeds alone, which Pingora takes as well.
        assert_eq!(ends(&[b"GET / HTTP/1.1\nHost: a\n\n"]), (true, 24));
        assert_eq!(ends(&[b"GET / HTTP/1.1\r\nHost: a\n\r\n"]), (true, 26));
        // However it is cut into pieces.
        let whole = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        for cut in 1..whole.len() {
            let (first, second) = whole.split_at(cut);
            assert!(ends(&[first, second]).0, "cut at {cut}");
        }
        let bytes: Vec<&[u8]> = whole.chunks(1).collect();
        assert!(ends(&bytes).0);
        // Not before.
        assert_eq!(ends(&[b"GET / HTTP/1.1\r\nHost: a\r\n"]), (false, 25));
        assert_eq!(ends(&[b"GET / HTTP/1.1\r\nHost: a\r\n\r"]), (false, 26));
        assert!(!ends(&[b"GET / HTTP/1.1\r\nX: a\rb\n\rc\r\n"]).0);
    }

    #[tokio::test]
    async fn empty_lines_before_a_request_do_not_end_its_head() {
        // A client may send them, and one that means harm would, to have
        // the watch end before the head begins.
        assert_eq!(ends(&[b"\r\n\r\n\r\n"]), (false, 6));
        assert_eq!(ends(&[b"\n\n\n\n"]), (false, 4));
        assert!(!ends(&[b"\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n"]).0);
        assert!(ends(&[b"\r\n\r\nGET / HTTP/1.1\r\n\r\n"]).0);
        assert!(ends(&[b"\r\r\r\n\nGET / HTTP/1.1\r\n\r\n"]).0);
    }

    #[tokio::test]
    async fn what_follows_the_empty_line_does_not_count() {
        let mut watched = fresh();
        assert!(watched.take(b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello"));
        assert_eq!(watched.seen, 38);
    }

    /// A head read a byte at a time, as plainly as it can be said: where
    /// it ends, if it does, and the bytes counted.
    fn plainly(pieces: &[&[u8]]) -> (bool, usize) {
        let (mut seen, mut begun, mut line) = (0, false, Line::Within);
        for byte in pieces.iter().flat_map(|piece| piece.iter()) {
            seen += 1;
            match byte {
                b'\n' if begun && line != Line::Within => return (true, seen),
                b'\n' => line = Line::Begins,
                b'\r' if line == Line::Begins => line = Line::Return,
                b'\r' => line = Line::Within,
                _ => (begun, line) = (true, Line::Within),
            }
        }
        (false, seen)
    }

    #[tokio::test]
    async fn passing_over_a_line_at_once_reads_it_no_differently() {
        // Every head of up to eight bytes that are a letter, a carriage
        // return or a line feed, cut in two at every place.
        for length in 0..=8u32 {
            for number in 0..3usize.pow(length) {
                let digit = |at: u32| b"a\r\n"[number / 3usize.pow(at) % 3];
                let head: Vec<u8> = (0..length).map(digit).collect();
                for cut in 0..=head.len() {
                    let (first, second) = head.split_at(cut);
                    let read = {
                        let mut watched = fresh();
                        let ended = watched.take(first) || watched.take(second);
                        (ended, watched.seen)
                    };
                    assert_eq!(read, plainly(&[first, second]), "{head:?} cut at {cut}");
                }
            }
        }
    }
}
