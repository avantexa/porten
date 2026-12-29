//! When a proxy that stops leaves: once it has nothing left to finish,
//! and at the end of its grace period at the latest, unless its WebSockets
//! are still going over to the proxy that took over then.
//!
//! The grace period is how long a stop may take. Pingora waits all of it
//! out, whatever is left (`Server::run` sleeps for the whole of it), so a
//! proxy that had handed everything over to the one that took over, or had
//! nothing open when it was told to stop, stayed until the end of it:
//! `docker stop` took 29 seconds of a grace period of 30 with nothing to
//! wait for, and so did each step of a rollout, and the old proxy held its
//! memory all that time.
//!
//! What others do:
//!
//! - nginx: a worker that shuts down gracefully exits once its last
//!   connection has closed; `worker_shutdown_timeout` ends what is left
//!   when it runs out.
//! - HAProxy: the old process leaves once its last connection has ended;
//!   `hard-stop-after` ends the rest.
//! - Go's `http.Server.Shutdown`, which Caddy and Traefik stop with,
//!   returns once every connection is closed or idle, or at its deadline.
//!
//! So here: once a stop has begun, the process looks ten times a second
//! whether anything is left, and leaves when nothing was, twice in a row.
//! What is left is anything that would be cut if it left now:
//!
//! - connections of clients, over TCP: those that are served, and those
//!   whose TLS handshake is not done yet, which nothing else counts;
//! - connections over HTTP/3, until each worker's listener has finished
//!   them;
//! - WebSockets on their way to the proxy that took over;
//! - a lock on the storage, which the next to want it would otherwise find
//!   only once it is stale.
//!
//! At the end of the grace period it leaves, whatever is left, except while
//! its WebSockets go over to the proxy that took over: those are not cut, and
//! it stays until all have gone and that proxy has been told so. On a slow
//! machine a thousand took a whole second of a Raspberry Pi 3. It leaves
//! anyway once the hand-over has not moved for `STALL`: the other proxy no
//! longer takes them. Pingora's servers ask at the end of their grace
//! period whether to wait (`porten_base::server::STAY`, an addition of
//! Porten's in crates/porten-core), and end their runtimes as ever once this process
//! says that it leaves: what a task holds, such as a lock on the storage,
//! is let go as it was.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed, Ordering::SeqCst};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use porten_base::protocols::l4::stream::Stream;
use porten_base::upstreams::peer::{Tracer, Tracing};

use crate::stop::How;

/// How often a proxy that stops looks whether anything is left.
const LOOK: Duration = Duration::from_millis(100);

/// The longest a server waits past its grace period for this process to
/// say that it leaves, whatever happens: `when_done` says so long before.
const HOLD_MOST: Duration = Duration::from_secs(3600);

/// Whether this process has said that it leaves: its grace period is over
/// and nothing goes over any more.
static LEAVES: AtomicBool = AtomicBool::new(false);

/// When a server first asked whether to stay.
static ASKED: OnceLock<Instant> = OnceLock::new();

/// What Pingora's servers ask at the end of their grace period, until the
/// answer is no: whether to wait before they end their runtimes. Yes until
/// `when_done` says that this process leaves, which it does within two
/// looks of the end of the grace period unless WebSockets are going over.
fn stays() -> bool {
    !LEAVES.load(SeqCst) && ASKED.get_or_init(Instant::now).elapsed() < HOLD_MOST
}

/// Has Pingora's servers ask `stays`. Before any of them runs.
pub fn ask_here() {
    let _ = porten_base::server::STAY.set(stays);
}

/// How long a hand-over of WebSockets may go without moving, past the grace
/// period, before the proxy leaves anyway.
const STALL: Duration = Duration::from_secs(10);

/// Whether a proxy whose grace period is over stays for its WebSockets.
#[derive(Debug, PartialEq)]
enum Stay {
    /// Nothing goes over: it leaves.
    No,
    /// They go over: it stays.
    Yes,
    /// They have not moved for `STALL`: it leaves.
    Stalled,
}

/// What a hand-over was seen at last, and since when.
#[derive(Default)]
struct Hold {
    seen: Option<((usize, usize, bool), Instant)>,
    /// Whether nothing was seen to go at the look before.
    done: bool,
}

impl Hold {
    /// Whether to stay, now that the hand-over is at `going`. Where
    /// something was seen to go, its end is believed when seen twice in a
    /// row, as `when_done` believes that nothing is left; where nothing ever
    /// was, there is nothing to stay for.
    fn stays(&mut self, going: Option<(usize, usize, bool)>, now: Instant) -> Stay {
        let Some(going) = going else {
            if self.seen.is_none() || std::mem::replace(&mut self.done, true) {
                return Stay::No;
            }
            return Stay::Yes;
        };
        self.done = false;
        match self.seen {
            Some((seen, since)) if seen == going => match now.duration_since(since) >= STALL {
                true => Stay::Stalled,
                false => Stay::Yes,
            },
            _ => {
                self.seen = Some((going, now));
                Stay::Yes
            }
        }
    }
}

/// TLS connections that are open, from the moment they are first seen,
/// before their handshake. A connection is handed to what serves it, and
/// counted in the room for connections, only once its handshake is done.
static TLS_OPEN: AtomicUsize = AtomicUsize::new(0);

/// Counts the TLS connection `stream` until it is closed: Pingora tells
/// whatever traces a connection when the connection is dropped.
pub fn tls_begins(stream: &mut Stream) {
    if stream.tracer.is_some() {
        return;
    }
    TLS_OPEN.fetch_add(1, Relaxed);
    stream.tracer = Some(Tracer(Box::new(Open { counted: true })));
}

/// What is told when a TLS connection is closed.
#[derive(Debug)]
struct Open {
    /// Whether this is what counted the connection, and not a copy.
    counted: bool,
}

impl Tracing for Open {
    fn on_connected(&self) {}

    fn on_disconnected(&self) {
        if self.counted {
            TLS_OPEN.fetch_sub(1, Relaxed);
        }
    }

    /// A copy counts nothing: the connection is counted once.
    fn boxed_clone(&self) -> Box<dyn Tracing> {
        Box::new(Open { counted: false })
    }
}

/// What is left that leaving now would cut, if anything.
fn left() -> Option<&'static str> {
    if crate::limits::ROOM.files() > 0 {
        return Some("connections");
    }
    if TLS_OPEN.load(Relaxed) > 0 {
        return Some("TLS connections");
    }
    if crate::http3::finishing() > 0 {
        return Some("HTTP/3 connections");
    }
    if crate::takeover::handing_over() {
        return Some("WebSockets handed over");
    }
    if crate::tls::storage::locks_held() > 0 {
        return Some("a lock on the storage");
    }
    None
}

/// Waits for the servers that run in `threads` to end, or for a stop to
/// leave nothing to finish, whichever comes first. The servers end once the
/// grace period is over and this has said that the process leaves, which
/// it says at the end of the grace period, or after it once the WebSockets
/// have gone over. Servers that are still there when this returns end with
/// the process.
pub fn when_done(threads: Vec<JoinHandle<()>>, grace: Duration) {
    // Told to stop at once, Pingora does not wait either.
    if crate::stop::wait_until_told() != How::AtOnce {
        let began = Instant::now();
        let mut empty = 0;
        let mut hold = Hold::default();
        let mut stayed = false;
        while !threads.iter().all(JoinHandle::is_finished) {
            std::thread::sleep(LOOK);
            let open = left();
            empty = match open {
                Some(_) => 0,
                None => empty + 1,
            };
            let into = began.elapsed().as_secs_f64();
            if empty == 2 {
                // Unless it has said already that it leaves, at the end of
                // the grace period, and the servers were slow to end:
                // whoever set this said a line of their own.
                if !LEAVES.load(SeqCst) {
                    log::info!(
                        "nothing is left to finish, {into:.1} s into a grace period of {} s: this proxy leaves",
                        grace.as_secs()
                    );
                }
                // Where the process stays after this, as a container's
                // first one, Pingora's servers end their runtimes at the
                // end of the grace period rather than wait.
                LEAVES.store(true, SeqCst);
                return;
            }
            if began.elapsed() < grace || LEAVES.load(SeqCst) {
                continue;
            }
            let going = crate::takeover::still_going();
            match hold.stays(going, Instant::now()) {
                Stay::Yes => {
                    if going.is_some() && !stayed {
                        stayed = true;
                        log::info!(
                            "the grace period of {} s is over, and WebSockets still go over to the proxy that took over: this proxy stays until they have",
                            grace.as_secs()
                        );
                    }
                    continue;
                }
                Stay::Stalled => log::warn!(
                    "the WebSockets going over to the proxy that took over have not moved for {} s, {into:.1} s into a grace period of {} s: it takes no more, and this proxy leaves, closing the rest",
                    STALL.as_secs(),
                    grace.as_secs()
                ),
                // Nothing else says that the grace period ran out:
                // Pingora's servers said that it ends, each of them, and
                // say nothing now (FORK.md). What is named may be a
                // request that is cut here or a connection that was only
                // idle, which goes with the process as it always did: no
                // count the proxy keeps tells the two apart at this
                // moment, so this is no warning. With nothing open the
                // last of it ended just now: the next look, a moment
                // on, says that nothing is left, and leaves.
                Stay::No => {
                    let Some(open) = open else { continue };
                    log::info!(
                        "the grace period of {} s is over, and this proxy leaves; what kept it until now: {open}",
                        grace.as_secs()
                    );
                }
            }
            LEAVES.store(true, SeqCst);
        }
    }
    for thread in threads {
        let _ = thread.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Past its grace period a proxy stays while its WebSockets go over and
    /// move, and leaves once none is left, or once they have not moved for
    /// `STALL`.
    #[test]
    fn a_proxy_stays_while_its_websockets_go_over() {
        let mut hold = Hold::default();
        let start = Instant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        // Nothing ever went: there is nothing to stay for.
        assert_eq!(hold.stays(None, at(0)), Stay::No);
        assert_eq!(hold.stays(Some((1000, 4, true)), at(0)), Stay::Yes);
        // Moving, however slowly.
        assert_eq!(hold.stays(Some((990, 2, true)), at(9)), Stay::Yes);
        assert_eq!(hold.stays(Some((980, 2, true)), at(18)), Stay::Yes);
        // Still, but not for long yet.
        assert_eq!(hold.stays(Some((980, 2, true)), at(27)), Stay::Yes);
        // Still for as long as `STALL`.
        assert_eq!(hold.stays(Some((980, 2, true)), at(28)), Stay::Stalled);
        // Done, once seen twice: a look between two counts is not believed.
        let mut hold = Hold::default();
        assert_eq!(hold.stays(Some((0, 0, true)), at(0)), Stay::Yes);
        assert_eq!(hold.stays(None, at(1)), Stay::Yes);
        assert_eq!(hold.stays(Some((1, 0, false)), at(1)), Stay::Yes);
        assert_eq!(hold.stays(None, at(2)), Stay::Yes);
        assert_eq!(hold.stays(None, at(2)), Stay::No);
    }

    /// A TLS connection is counted once, however often what counts it is
    /// copied, and no more once it is closed.
    #[test]
    fn a_tls_connection_is_counted_until_it_is_closed() {
        let open = Open { counted: true };
        let copy = open.boxed_clone();
        let before = TLS_OPEN.fetch_add(1, Relaxed) + 1;
        copy.on_disconnected();
        assert_eq!(TLS_OPEN.load(Relaxed), before);
        open.on_disconnected();
        assert_eq!(TLS_OPEN.load(Relaxed), before - 1);
    }
}
