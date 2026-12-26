//! Holds a request that is over its limit for a while before it is told so.
//!
//! A program that asks again as soon as it is answered asks as often as it
//! is answered: told `429` at once, each of its connections is back within
//! the millisecond, and every refusal costs a request's work. Held for two
//! seconds first, the same program asks once in two seconds on each
//! connection. It is the one cheap thing a proxy can do to what waits for
//! its answer, and it does nothing to what does not.
//!
//! What others do:
//!
//! - HAProxy has `tarpit`, and warns that the connections so held are the
//!   proxy's too, and may be what it runs out of.
//! - nginx's `limit_req` delays what is within the burst and refuses the
//!   rest at once; Postfix and OpenSSH delay what fails, up to a number of
//!   them, and stop doing so under load (`postscreen`, `MaxStartups`).
//! - OpenBSD's `spamd` holds what it has on its list, 800 at the most.
//!
//! So what is held is bounded here, in every way that it could be turned
//! against the proxy:
//!
//! - as many as a sixteenth of the connections there is room for at the
//!   most, and never more than a thousand and twenty-four: beyond that the
//!   answer comes at once;
//! - none while more than half of the room is taken, and those that are
//!   held are answered when a connection finds no room, with whatever
//!   else is asked to go then (`limits::Room`);
//! - one of a client at a time: its second request is answered at once;
//! - none while the proxy stops, and those held are answered when it is
//!   told to.
//!
//! A request that is held holds its connection, or over HTTP/2 and HTTP/3
//! its stream, and a timer: no upstream, no place in a queue, and of its
//! body what the kernel or the stream's window took, since nothing is
//! read of it and one that brings more than a form's worth is not held.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::Notify;

/// Requests that were held.
pub static HELD: AtomicU64 = AtomicU64::new(0);
/// Requests that a rule would have held and that were answered at once:
/// because as many were held as may be, because the room for connections
/// was more than half taken, and because one of the client was held.
pub static AT_ONCE: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
/// What `AT_ONCE` counts, in its order, as `/metrics` names them.
pub const WHY: [&str; 3] = ["full", "room", "client"];

/// The requests that are held now.
static PLACES: Places = Places::new();

/// The most that are ever held at once, whatever the room.
const MOST: usize = 1024;

/// How many may be held at once, of a room for `room` files: a
/// connection has two of them, one for itself and one for its upstream,
/// so this is a sixteenth of the connections there is room for. Not a
/// share of what lingering closes may have (`linger`), which keep an
/// upload that was refused from an error: a flood of these must not be
/// what closes those.
fn most(room: usize) -> usize {
    (room / 32).clamp(1, MOST)
}

/// The requests that may be held at once, counted, and what wakes them to
/// have them answered.
struct Places(Mutex<Option<HashSet<IpAddr>>>, Notify);

/// One of the requests that may be held at once.
struct Place {
    of: &'static Places,
    client: IpAddr,
}

/// Why a request is not held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum No {
    Full = 0,
    Room = 1,
    Client = 2,
}

impl Places {
    const fn new() -> Places {
        Places(Mutex::new(None), Notify::const_new())
    }

    fn now(&self) -> usize {
        self.0.lock().as_ref().map_or(0, |clients| clients.len())
    }

    /// A place for a request of `client`, unless `most` are taken or the
    /// client has one.
    fn take(&'static self, client: IpAddr, most: usize) -> Result<Place, No> {
        let mut clients = self.0.lock();
        let clients = clients.get_or_insert_with(HashSet::new);
        if clients.contains(&client) {
            return Err(No::Client);
        }
        if clients.len() >= most {
            return Err(No::Full);
        }
        clients.insert(client);
        Ok(Place { of: self, client })
    }

    /// Has all that are held answered.
    fn ask(&self) {
        if self.now() > 0 {
            self.1.notify_waiters();
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if let Some(clients) = &mut *self.of.0.lock() {
            clients.remove(&self.client);
        }
    }
}

/// How many requests are held now.
pub fn now() -> usize {
    PLACES.now()
}

/// Has every request that is held answered now: room is needed for a
/// connection that is yet to be served. Those that have a connection to
/// themselves give it back after the answer, which takes longer than the
/// moment that room is waited for: whoever asks counts on none of them,
/// and asks what else can go as well.
pub fn ask_to_leave() {
    PLACES.ask();
}

/// How a request was held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// It was not: it is answered at once.
    Not,
    /// For its time.
    InTime,
    /// For less, since room was needed or the proxy stops: its connection
    /// is to go with its answer.
    Asked,
}

/// Holds a request of `client` for `time` before it is answered, or for
/// less, or not at all: see the top of this file.
///
/// Whoever calls this watches for the client that leaves meanwhile, and
/// drops this then, which frees the place.
pub async fn hold(client: IpAddr, time: Duration) -> Ended {
    held(&PLACES, &crate::limits::ROOM, client, time).await
}

async fn held(
    places: &'static Places,
    room: &crate::limits::Room,
    client: IpAddr,
    time: Duration,
) -> Ended {
    if crate::stop::stopping() {
        return Ended::Not;
    }
    if room.used() > 0.5 {
        AT_ONCE[No::Room as usize].fetch_add(1, Relaxed);
        return Ended::Not;
    }
    // Listening before it has its place: none that has one can miss being
    // asked to go.
    let leave = places.1.notified();
    let _place = match places.take(client, most(room.most())) {
        Ok(place) => place,
        Err(why) => {
            AT_ONCE[why as usize].fetch_add(1, Relaxed);
            return Ended::Not;
        }
    };
    HELD.fetch_add(1, Relaxed);
    tokio::select! {
        biased;
        () = leave => Ended::Asked,
        () = crate::stop::told_to_stop() => Ended::Asked,
        () = tokio::time::sleep(time) => Ended::InTime,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::Instant;

    fn client(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))
    }

    #[test]
    fn a_sixteenth_of_the_connections_is_held_and_never_more_than_a_thousand() {
        assert_eq!(most(0), 1);
        assert_eq!(most(31), 1);
        assert_eq!(most(64), 2);
        assert_eq!(most(4096), 128);
        assert_eq!(most(32 * 1024), 1024);
        assert_eq!(most(1_000_000), 1024);
        // A room without a limit.
        assert_eq!(most(usize::MAX), 1024);
    }

    #[test]
    fn as_many_are_held_as_may_be_and_one_of_a_client() {
        static PLACES: Places = Places::new();
        let first = PLACES.take(client(1), 2).ok().unwrap();
        // The client has one: whether there is room for another or not.
        assert_eq!(PLACES.take(client(1), 2).err(), Some(No::Client));
        let second = PLACES.take(client(2), 2).ok().unwrap();
        assert_eq!(PLACES.take(client(1), 2).err(), Some(No::Client));
        assert_eq!(PLACES.take(client(3), 2).err(), Some(No::Full));
        assert_eq!(PLACES.now(), 2);
        // A place that is given back is there for the next, the client's
        // own too.
        drop(first);
        assert_eq!(PLACES.now(), 1);
        let third = PLACES.take(client(1), 2).ok().unwrap();
        assert_eq!(PLACES.take(client(3), 2).err(), Some(No::Full));
        drop((second, third));
        assert_eq!(PLACES.now(), 0);
    }

    #[tokio::test]
    async fn a_request_is_held_for_its_time_or_until_room_is_needed() {
        static PLACES: Places = Places::new();
        static ROOM: crate::limits::Room = crate::limits::Room::new(128);
        let time = Duration::from_millis(300);
        let began = Instant::now();
        let ended = held(&PLACES, &ROOM, client(1), time).await;
        assert_eq!(ended, Ended::InTime);
        assert!(began.elapsed() >= time, "{:?}", began.elapsed());
        assert_eq!(PLACES.now(), 0);

        // Four at the most of a room for sixty-four connections, and one
        // of a client.
        let long = Duration::from_secs(30);
        let holding: Vec<_> = (1..=4)
            .map(|n| tokio::spawn(held(&PLACES, &ROOM, client(n), long)))
            .collect();
        while PLACES.now() < 4 {
            tokio::task::yield_now().await;
        }
        let began = Instant::now();
        assert_eq!(held(&PLACES, &ROOM, client(5), long).await, Ended::Not);
        assert_eq!(held(&PLACES, &ROOM, client(1), long).await, Ended::Not);
        assert!(began.elapsed() < Duration::from_secs(1));
        // A client that left drops what holds its request.
        holding[0].abort();
        while PLACES.now() > 3 {
            tokio::task::yield_now().await;
        }
        // Room is needed: all are answered.
        PLACES.ask();
        for (n, holding) in holding.into_iter().enumerate().skip(1) {
            assert_eq!(holding.await.unwrap(), Ended::Asked, "{n}");
        }
        assert!(began.elapsed() < Duration::from_secs(5));
        assert_eq!(PLACES.now(), 0);
    }

    #[tokio::test]
    async fn nothing_is_held_while_more_than_half_of_the_room_is_taken() {
        static PLACES: Places = Places::new();
        static ROOM: crate::limits::Room = crate::limits::Room::new(64);
        let files = ROOM.hold(33);
        let began = Instant::now();
        let long = Duration::from_secs(30);
        assert_eq!(held(&PLACES, &ROOM, client(1), long).await, Ended::Not);
        assert!(began.elapsed() < Duration::from_secs(1));
        drop(files);
        let half = ROOM.hold(32);
        let short = Duration::from_millis(50);
        let ended = held(&PLACES, &ROOM, client(1), short).await;
        assert_eq!(ended, Ended::InTime);
        drop(half);
    }
}
