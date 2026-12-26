//! Closes a connection whose client still sends, without the reset.
//!
//! A socket that is closed while what its end has sent lies unread, or
//! that is sent more once it is closed, is answered by the kernel with a
//! reset. The client's next write then fails, and what the proxy had said
//! may be lost with it: a client that sends all it has before it reads
//! finds an error where its answer was, and some systems throw away what
//! had arrived and was not read yet. So a connection that is answered
//! while its client still sends — an upload that is refused, one that the
//! upstream answers before it has it all, an error page — is closed in
//! stages, as RFC 9112 (9.6) has it: the proxy says that nothing more
//! comes from it, takes what the client still sends and throws it away,
//! and closes once the client has closed too.
//!
//! What others do:
//!
//! - nginx does this (`lingering_close`), for as long as the client goes
//!   on, 30 s at the most (`lingering_time`), and no longer than 5 s
//!   without a byte (`lingering_timeout`): the times taken here. Since
//!   1.19.7 the connections it waits on so are the first it closes when it
//!   runs out of them.
//! - Apache does it for 30 s, and for 2 s where the client had been too
//!   slow already or the server is stopping: taken here as well.
//! - Go and Envoy wait a moment without reading, which puts the reset off
//!   and no more. HAProxy 3.0 reads the whole body so as to keep the
//!   connection, however much it is: here that would be reading, and
//!   deciphering, what was just refused for its size.
//!
//! What is thrown away is not looked at. It is taken from the socket,
//! below TLS, so nothing is deciphered, and on Linux it is not copied out
//! of the kernel either. The connection is no longer its task's by then:
//! what served it is given back, with its TLS and every buffer, and what
//! is left is its socket, a timer, and a task of a few hundred bytes.
//!
//! A connection that is waited on is a file that is open, and counted in
//! the room as one. A client could keep it so for the half minute, as it
//! can keep a request open for longer; but no more than an eighth of the
//! room is ever waited on, beyond which a connection is closed as it used
//! to be, and those that are waited on are the first to go when a new
//! connection finds no room.

use std::cell::RefCell;
use std::future::pending;
use std::io;
use std::pin::Pin;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use parking_lot::Mutex;
use porten_base::protocols::Stream;
use porten_base::protocols::l4::stream::Stream as Socket;
use porten_base::server::ShutdownWatch;
use tokio::io::{AsyncWrite, Interest, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::sync::futures::Notified;
use tokio::time::Instant;

use crate::limits::ROOM;

/// What Pingora makes of a connection over TLS.
type OverTls = porten_base::protocols::tls::TlsStream<Socket>;

/// How long a client is waited on.
#[derive(Clone, Copy, Debug)]
pub struct Times {
    /// Since it last sent anything.
    silent: Duration,
    /// In all, however much it sends.
    all: Duration,
    /// In all once the proxy is told to stop, from then.
    stopping: Duration,
}

impl Times {
    /// For a client that was answered while it sent: nginx's times, and
    /// Apache's for a server that stops.
    pub const USUAL: Times = Times {
        silent: Duration::from_secs(5),
        all: Duration::from_secs(30),
        stopping: Duration::from_secs(2),
    };

    /// For one that was left because it was too slow, which has had its
    /// time: long enough to read why, as Apache has it.
    pub const SHORT: Times = Times {
        silent: Duration::from_secs(2),
        all: Duration::from_secs(2),
        stopping: Duration::from_secs(2),
    };
}

/// Connections that were waited on, so far.
pub static WAITED_ON: AtomicU64 = AtomicU64::new(0);
/// Connections that were closed at once because too many were waited on.
pub static TOO_MANY: AtomicU64 = AtomicU64::new(0);
/// Wakes those that are waited on, to have them closed.
static LEAVE: Notify = Notify::const_new();
/// The connections that are waited on now.
static PLACES: Places = Places::new();

/// How many connections are waited on now.
pub fn now() -> usize {
    PLACES.now()
}

/// How many may be waited on at once, of a room for `room` files: an
/// eighth of it. They are what a client that means harm would fill the
/// room with at the least cost to itself, a refused upload each, and the
/// rest of the room is for connections that are served.
fn most(room: usize) -> usize {
    (room / 8).max(1)
}

/// The connections that may be waited on at once, counted.
struct Places(Mutex<Count>);

struct Count {
    /// Waited on now.
    now: usize,
    /// Of those, the ones that were not asked to go yet.
    unasked: usize,
    /// How often they were asked to go, all at once each time.
    asks: u64,
}

/// One of the connections that may be waited on at once.
struct Place {
    of: &'static Places,
    /// How often those waited on had been asked to go when it was taken.
    asks: u64,
}

impl Places {
    const fn new() -> Places {
        Places(Mutex::new(Count {
            now: 0,
            unasked: 0,
            asks: 0,
        }))
    }

    fn now(&self) -> usize {
        self.0.lock().now
    }

    /// A place, unless `most` are taken.
    fn take(&'static self, most: usize) -> Option<Place> {
        let mut count = self.0.lock();
        if count.now >= most {
            return None;
        }
        count.now += 1;
        count.unasked += 1;
        let asks = count.asks;
        Some(Place { of: self, asks })
    }

    /// Counts all that are waited on as asked to go, and returns how many
    /// had not been asked before: the ones that will make room now, which
    /// those that were asked a moment ago and are not gone yet will not do
    /// a second time.
    fn ask(&self) -> usize {
        let mut count = self.0.lock();
        count.asks += 1;
        std::mem::take(&mut count.unasked)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut count = self.of.0.lock();
        count.now -= 1;
        if self.asks == count.asks {
            count.unasked -= 1;
        }
    }
}

/// Has every connection that is waited on closed now: room is needed for
/// one that is yet to be served. Returns how many will go for it, each of
/// which gives back a file: those that were asked before are not counted
/// again.
pub fn ask_to_leave() -> usize {
    let asked = PLACES.ask();
    if asked > 0 {
        LEAVE.notify_waiters();
    }
    asked
}

/// Closes `stream`, a connection that the proxy has answered and that it
/// will not read again.
///
/// - `sending`: its client is known to be sending still, the body of the
///   request that was answered. Without that, one look tells whether
///   something of the client's is unread; if nothing is, the connection is
///   closed here and now, which is what becomes of nearly every one.
/// - `said`: the client has been told that nothing more comes, as its
///   stream says it. If not, it is told so as TCP says it and no more: the
///   connection ends in an error of the proxy's, and an answer that was cut
///   short must not look to its client as one that ended.
///
/// The wait is no longer this task's: the stream is taken apart for its
/// socket, which goes to a task of its own, and this returns at once.
pub fn close(stream: Stream, sending: bool, said: bool, times: Times, shutdown: &ShutdownWatch) {
    let mut stream = stream;
    if !sending && !unread(&mut stream) {
        return;
    }
    // Only a socket of TCP is waited on: every client's is one.
    let Some(mut socket) = socket_of(stream).filter(|socket| socket.as_tcp().is_some()) else {
        return;
    };
    // Listening before it has its place, and not from when its task first
    // runs: whoever counts it as asked to go has asked it.
    let leave = LEAVE.notified();
    let Some(place) = PLACES.take(most(ROOM.most())) else {
        TOO_MANY.fetch_add(1, Relaxed);
        return;
    };
    if !said {
        // What the socket was still to send goes first, if it goes at
        // once, as it does when a socket is dropped.
        let _ = Pin::new(&mut *socket).poll_flush(&mut Context::from_waker(Waker::noop()));
        if let Some(tcp) = socket.as_tcp() {
            let _ = socket2::SockRef::from(tcp).shutdown(std::net::Shutdown::Write);
        }
    }
    WAITED_ON.fetch_add(1, Relaxed);
    // The file is counted until it is closed: the room knows it, and a
    // proxy that stops does not leave while it is open.
    let held = ROOM.hold(1);
    let shutdown = shutdown.clone();
    drop(tokio::spawn(async move {
        if let Some(tcp) = socket.as_tcp() {
            wait(tcp, times, &shutdown, leave).await;
        }
        drop((socket, place, held));
    }));
}

/// Whether something that the client sent is there to be read, without
/// waiting for it.
fn unread(stream: &mut Stream) -> bool {
    let mut one = [0u8; 1];
    let mut read = ReadBuf::new(&mut one);
    // Nobody is to be woken: the stream is not read again.
    let mut nobody = Context::from_waker(Waker::noop());
    match Pin::new(&mut **stream).poll_read(&mut nobody, &mut read) {
        Poll::Ready(Ok(())) => !read.filled().is_empty(),
        // Nothing, or a connection that has failed.
        Poll::Pending | Poll::Ready(Err(_)) => false,
    }
}

/// The socket of a connection, without what was made of it: its TLS is
/// dropped here, with what it had buffered.
fn socket_of(stream: Stream) -> Option<Box<Socket>> {
    let any = match stream.into_any().downcast::<OverTls>() {
        Ok(tls) => {
            return match tls.into_rustls()? {
                tokio_rustls::TlsStream::Server(tls) => Some(Box::new(tls.into_inner().0)),
                tokio_rustls::TlsStream::Client(_) => None,
            };
        }
        Err(any) => any,
    };
    any.downcast::<Socket>().ok()
}

/// Takes what the client sends until it has closed, for as long as `times`
/// allow, or until `leave` says that room is needed.
async fn wait(tcp: &TcpStream, times: Times, shutdown: &ShutdownWatch, leave: Notified<'_>) {
    tokio::pin!(leave);
    let stopping = async {
        let mut shutdown = shutdown.clone();
        if shutdown.wait_for(|stopping| *stopping).await.is_err() {
            // Nothing can announce a stop any more.
            pending::<()>().await;
        }
        tokio::time::sleep(times.stopping).await;
    };
    tokio::select! {
        () = taken(tcp, times.silent) => {}
        () = tokio::time::sleep(times.all) => {}
        () = stopping => {}
        () = leave => {}
    }
}

/// Takes what the client sends and throws it away, until the client has
/// closed, the connection has failed, or nothing has come for `silent`.
async fn taken(tcp: &TcpStream, silent: Duration) {
    let mut last = Instant::now();
    let quiet = tokio::time::sleep_until(last + silent);
    tokio::pin!(quiet);
    loop {
        tokio::select! {
            biased;
            ready = tcp.ready(Interest::READABLE) => {
                if ready.is_err() {
                    return;
                }
                match tcp.try_io(Interest::READABLE, || thrown_away(tcp)) {
                    // The client has closed.
                    Ok(0) => return,
                    Ok(_) => {
                        last = Instant::now();
                        // A socket that never runs dry would keep this
                        // from ever looking at the time, or at a stop:
                        // waiting for it to be readable takes no turn
                        // from the task.
                        tokio::task::consume_budget().await;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => return,
                }
            }
            // The timer is not set again for every piece that comes, only
            // looked at when it is up.
            () = &mut quiet => {
                if last + silent <= Instant::now() {
                    return;
                }
                quiet.as_mut().reset(last + silent);
            }
        }
    }
}

/// How much is thrown away at once.
const PIECE: usize = 64 * 1024;

thread_local! {
    /// Where what is thrown away is read to, where it has to be read to
    /// anything. On Linux nothing is written here, and so no memory is
    /// taken for it.
    static AWAY: RefCell<Box<[u8]>> = RefCell::new(vec![0; PIECE].into_boxed_slice());
}

/// Throws away what the socket has received, up to a piece of it, and
/// returns how much that was: nothing at the end of the stream.
fn thrown_away(tcp: &TcpStream) -> io::Result<usize> {
    // With this, Linux drops what it would have copied (tcp(7)).
    #[cfg(target_os = "linux")]
    let how = rustix::net::RecvFlags::TRUNC;
    #[cfg(not(target_os = "linux"))]
    let how = rustix::net::RecvFlags::empty();
    AWAY.with_borrow_mut(|away| {
        let (gone, _) = rustix::net::recv(tcp, &mut away[..], how)?;
        Ok(gone)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::watch;

    /// A connection: the proxy's end and its client's.
    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap());
        let (client, served) = tokio::join!(client, listener.accept());
        (served.unwrap().0, client.unwrap())
    }

    // Far enough apart to tell them from each other on a machine that is
    // busy with other tests.
    const TIMES: Times = Times {
        silent: Duration::from_millis(1000),
        all: Duration::from_millis(4000),
        stopping: Duration::from_millis(300),
    };

    /// How long `ours` is waited on.
    async fn waited(ours: &TcpStream, shutdown: &ShutdownWatch) -> Duration {
        let began = Instant::now();
        wait(ours, TIMES, shutdown, LEAVE.notified()).await;
        began.elapsed()
    }

    #[tokio::test]
    async fn a_client_that_closes_is_waited_on_no_longer() {
        let (_stop, shutdown) = watch::channel(false);
        let (ours, mut client) = pair().await;
        let sending = tokio::spawn(async move {
            // Three megabytes, which are all taken, and then the end.
            for _ in 0..48 {
                client.write_all(&[b'a'; PIECE]).await.unwrap();
            }
            client.shutdown().await.unwrap();
            client
        });
        let took = waited(&ours, &shutdown).await;
        assert!(took < TIMES.silent, "{took:?}");
        // Nothing was left unread: closing our end resets nothing, and the
        // client reads the end of the stream and no error.
        drop(ours);
        let mut client = sending.await.unwrap();
        assert_eq!(client.read(&mut [0u8; 16]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_client_that_says_nothing_is_left_when_it_has_been_silent() {
        let (_stop, shutdown) = watch::channel(false);
        let (ours, mut client) = pair().await;
        // It sends for a while first: the silence counts from its last
        // byte, not from the start.
        let sending = tokio::spawn(async move {
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                client.write_all(b"more").await.unwrap();
            }
            client
        });
        let took = waited(&ours, &shutdown).await;
        assert!(
            took >= Duration::from_millis(400) + TIMES.silent,
            "{took:?}"
        );
        assert!(took < TIMES.all, "{took:?}");
        drop(sending.await.unwrap());
    }

    #[tokio::test]
    async fn a_client_that_never_stops_is_left_in_the_end() {
        let (_stop, shutdown) = watch::channel(false);
        let (ours, mut client) = pair().await;
        let sending = tokio::spawn(async move {
            while client.write_all(b"more").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let took = waited(&ours, &shutdown).await;
        assert!(took >= TIMES.all, "{took:?}");
        assert!(took < TIMES.all + TIMES.silent, "{took:?}");
        sending.abort();
    }

    #[tokio::test]
    async fn a_stop_leaves_a_moment_and_no_more() {
        let (stop, shutdown) = watch::channel(false);
        let (ours, mut client) = pair().await;
        let sending = tokio::spawn(async move {
            while client.write_all(b"more").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = stop.send(true);
            // Kept, so that the stop stays announced.
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(stop);
        });
        let took = waited(&ours, &shutdown).await;
        assert!(
            took >= Duration::from_millis(200) + TIMES.stopping,
            "{took:?}"
        );
        assert!(took < Duration::from_millis(2000), "{took:?}");
        // And one that begins during a stop has that moment from the start.
        let (stop, shutdown) = watch::channel(true);
        let (again, _client) = pair().await;
        let took = waited(&again, &shutdown).await;
        assert!(took >= TIMES.stopping && took < TIMES.silent, "{took:?}");
        drop(stop);
        sending.abort();
    }

    #[test]
    fn only_so_many_are_waited_on_at_once() {
        // An eighth of the room, and one where the room is next to nothing.
        assert_eq!(most(1024), 128);
        assert_eq!(most(4), 1);
        assert_eq!(most(usize::MAX), usize::MAX / 8);
        // Places of its own: the proxy's are not this test's to take.
        let places: &'static Places = Box::leak(Box::new(Places::new()));
        let taken: Vec<Place> = std::iter::from_fn(|| places.take(64)).take(1000).collect();
        assert_eq!((taken.len(), places.now()), (64, 64));
        assert!(places.take(64).is_none());
        // One that is let go is another's to take.
        drop(taken);
        assert_eq!(places.now(), 0);
        assert!(places.take(1).is_some());
        assert_eq!(places.now(), 0);
    }

    #[test]
    fn those_asked_to_go_are_counted_once() {
        let places: &'static Places = Box::leak(Box::new(Places::new()));
        assert_eq!(places.ask(), 0);
        let (one, two) = (places.take(8).unwrap(), places.take(8).unwrap());
        // Both will make room, and neither will a second time.
        assert_eq!(places.ask(), 2);
        assert_eq!(places.ask(), 0);
        // One that came since is asked with the next.
        let three = places.take(8).unwrap();
        assert_eq!((places.ask(), places.now()), (1, 3));
        // And one that goes before it was asked is not counted on.
        let four = places.take(8).unwrap();
        drop((one, four));
        assert_eq!((places.ask(), places.now()), (0, 2));
        drop((two, three));
        assert_eq!((places.ask(), places.now()), (0, 0));
    }

    #[tokio::test]
    async fn waiting_on_a_client_takes_little() {
        // What a connection that is waited on holds besides its socket.
        let (_stop, shutdown) = watch::channel(false);
        let (ours, _client) = pair().await;
        let waiting = wait(&ours, TIMES, &shutdown, LEAVE.notified());
        let takes = std::mem::size_of_val(&waiting);
        assert!(takes < 1024, "{takes} bytes");
    }
}
