//! The door, shut to banned clients that keep coming.
//!
//! A banned client is told so with a `403`, or with the page that lets a
//! browser show it is not the one that was banned. Each such answer is a
//! TLS handshake first if the client makes a connection for it, which
//! costs the proxy several times what closing the connection does, and a
//! line in the log. A person who is told stops, or reads the page. What
//! goes on asking is a program, and it is no longer answered: its
//! connections to that site are closed before their handshake, counted and
//! not logged, for ten seconds, and for twice as long each time it goes on
//! when the door opens again.
//!
//! - **By address and site.** A ban is a site's, and so is this: the name a
//!   client asks for in its handshake says which site it wants, and only
//!   connections for the site that told it are closed. One that names no
//!   site of the proxy is closed if any site keeps it out. QUIC has no name
//!   to read before its handshake, so there an address that any site keeps
//!   out is refused, and falls back to TCP.
//! - **A person's pace.** `AT_ONCE` answers at once and one more every
//!   `EVERY` are what a person, a page and its parts come to. A program
//!   that retries a few times a minute stays under it for good.
//! - **One that showed itself comes in.** Where somebody behind the address
//!   did the challenge, the door stays open to the address: its handshake
//!   is where the cookie comes in (`Security::keeps_out`). The task is
//!   cheap for a program too, so that is no way around the door: what
//!   comes from such an address without the cookie is told `MANY` times at
//!   once and one more every `OFTEN`, which is more than an office behind
//!   one address comes to and far less than a flood. Beyond that the door
//!   is shut to the address, cookie or not. A browser goes on over the
//!   connection it has.
//! - **What is asked meanwhile.** A request that is told while the door is
//!   shut came over a connection made earlier, or for another site's name:
//!   that connection is closed after the answer, so the next has to come to
//!   the door.

use crate::security::subject;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How many times a client is told at once before the door is shut.
const AT_ONCE: u32 = 8;
/// How often it is told one more time.
const EVERY: Duration = Duration::from_secs(10);
/// How many times it is told when the door opens again: a page, what the
/// browser asks beside it, and the page again once the work is done.
const AFTER: u32 = 3;
/// The same for an address where somebody showed itself: how many times
/// what comes without the cookie is told at once, how often one more time,
/// and how many times when the door opens again.
const MANY: u32 = 100;
const OFTEN: Duration = Duration::from_millis(100);
const AFTER_MANY: u32 = 10;
/// How long the door is shut the first time, and twice as long each time
/// after, up to the longest.
const FIRST: Duration = Duration::from_secs(10);
const LONGEST: Duration = Duration::from_secs(120);
/// How many addresses are kept at the most. One more is not kept, and is
/// answered as before.
const MOST: usize = 65_536;
/// How many sites are kept for an address.
const SITES: usize = 4;
const SHARDS: usize = 16;
/// How often the addresses of a part are gone through for those that have
/// nothing left to remember.
const SWEEP: Duration = Duration::from_secs(60);

/// What a site told a client, and whether the door is shut to it.
struct Told {
    site: Arc<str>,
    /// When it may be told `AT_ONCE` times at once again.
    whole: Instant,
    /// The same at the pace of an address where somebody showed itself:
    /// when it may be told `MANY` times at once again.
    plenty: Instant,
    /// Until when the door is shut.
    shut: Option<Instant>,
    /// It is shut to those behind the address that showed themselves too.
    to_all: bool,
    /// For how long it is shut the next time.
    next: Duration,
}

impl Told {
    fn shut_at(&self, now: Instant) -> bool {
        self.shut.is_some_and(|until| now < until)
    }

    /// Nothing is left to remember: the door is open and the client may be
    /// told as often as one that was never told.
    fn over(&self, now: Instant) -> bool {
        !self.shut_at(now) && self.whole <= now && self.plenty <= now
    }

    /// The client is told once more: whether that is once too often, or the
    /// door is shut already. `shown` says that somebody behind its address
    /// showed itself, and is let in: the door is shut to such an address
    /// at another pace, and then to all behind it.
    fn told(&mut self, now: Instant, shown: bool) -> bool {
        if self.whole <= now && self.plenty <= now {
            self.next = FIRST;
        }
        if shown {
            if self.shut_at(now) && self.to_all {
                return true;
            }
            let plenty = self.plenty.max(now) + OFTEN;
            if plenty.saturating_duration_since(now) <= OFTEN * MANY {
                self.plenty = plenty;
                // A door that was shut before somebody showed itself lets
                // the address in now: a connection closed after its answer
                // would only be made again.
                return false;
            }
            self.shut(now, true);
            return true;
        }
        if self.shut_at(now) {
            return true;
        }
        let whole = self.whole.max(now) + EVERY;
        if whole.saturating_duration_since(now) <= EVERY * AT_ONCE {
            self.whole = whole;
            return false;
        }
        self.shut(now, false);
        true
    }

    fn shut(&mut self, now: Instant, to_all: bool) {
        let until = now + self.next;
        self.shut = Some(until);
        self.to_all = to_all;
        self.whole = until + EVERY * (AT_ONCE - AFTER);
        // What an address may be told where somebody showed itself is
        // only used up by what came while somebody had.
        if to_all {
            self.plenty = until + OFTEN * (MANY - AFTER_MANY);
        }
        self.next = (self.next * 2).min(LONGEST);
    }
}

struct Part {
    clients: HashMap<IpAddr, Vec<Told>>,
    swept: Instant,
}

struct Doors {
    parts: [Mutex<Part>; SHARDS],
    began: Instant,
    /// When the door that is shut the longest opens, in milliseconds since
    /// `began`: before that an address has to be looked up, after it not.
    latest: AtomicU64,
    refused: AtomicU64,
    /// When it was last said that connections are closed, in seconds since
    /// `began`, and one more.
    said: AtomicU64,
}

static DOORS: LazyLock<Doors> = LazyLock::new(|| {
    let now = Instant::now();
    Doors {
        parts: std::array::from_fn(|_| {
            Mutex::new(Part {
                clients: HashMap::new(),
                swept: now,
            })
        }),
        began: now,
        latest: AtomicU64::new(0),
        refused: AtomicU64::new(0),
        said: AtomicU64::new(0),
    }
});

impl Doors {
    fn part(&self, client: IpAddr) -> MutexGuard<'_, Part> {
        let hash = match client {
            IpAddr::V4(v4) => u32::from(v4) as u128,
            IpAddr::V6(v6) => u128::from(v6) >> 64,
        };
        // The low bits of an address are not spread evenly over a part of
        // the net, the product's high ones are.
        let at = (hash as u64 ^ (hash >> 64) as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 60;
        (self.parts[at as usize % SHARDS].lock()).unwrap_or_else(|e| e.into_inner())
    }

    fn since(&self, at: Instant) -> u64 {
        at.saturating_duration_since(self.began).as_millis() as u64
    }

    /// Whether any door can be shut at all now.
    fn any_shut(&self, now: Instant) -> bool {
        self.since(now) < self.latest.load(Relaxed)
    }

    fn told(&self, site: &Arc<str>, client: IpAddr, shown: bool, now: Instant) -> bool {
        let mut part = self.part(client);
        if now.saturating_duration_since(part.swept) >= SWEEP {
            part.swept = now;
            part.clients.retain(|_, sites| {
                sites.retain(|told| !told.over(now));
                !sites.is_empty()
            });
        }
        if part.clients.len() >= MOST / SHARDS && !part.clients.contains_key(&client) {
            return false;
        }
        let sites = part.clients.entry(client).or_default();
        let at = match sites.iter().position(|told| told.site == *site) {
            Some(at) => at,
            None => {
                sites.retain(|told| !told.over(now));
                if sites.len() >= SITES {
                    return false;
                }
                sites.push(Told {
                    site: site.clone(),
                    whole: now,
                    plenty: now,
                    shut: None,
                    to_all: false,
                    next: FIRST,
                });
                sites.len() - 1
            }
        };
        let once_too_often = sites[at].told(now, shown);
        if let Some(until) = sites[at].shut.filter(|_| once_too_often) {
            self.latest.fetch_max(self.since(until) + 1, Relaxed);
        }
        once_too_often
    }

    fn shut(&self, client: IpAddr, site: Option<&str>, now: Instant) -> Option<Shut> {
        if !self.any_shut(now) {
            return None;
        }
        let part = self.part(client);
        let sites = part.clients.get(&client)?;
        (sites.iter())
            .filter(|told| told.shut_at(now) && site.is_none_or(|site| &*told.site == site))
            .map(|told| match told.to_all {
                true => Shut::ToAll,
                false => Shut::ToTheBanned,
            })
            .max()
    }
}

/// To whom a door is shut.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Shut {
    /// To what the ban keeps out: not where somebody behind the address
    /// showed itself, and is let in with its cookie.
    ToTheBanned,
    /// To every connection from the banned address, as too much came from
    /// it for an address where somebody showed itself.
    ToAll,
}

impl Shut {
    pub fn to_all(self) -> bool {
        self == Shut::ToAll
    }
}

/// A banned client was told that it is, by a site: whether that was once
/// too often, and the connection it asked over is to be closed after the
/// answer. `shown` says that somebody behind its address is let in by the
/// site, having shown itself.
pub fn told(site: &Arc<str>, client: IpAddr, shown: bool) -> bool {
    DOORS.told(site, subject(client), shown, Instant::now())
}

/// Whether the door of a site is shut to a client, or of any site where
/// none is named, and to whom. Costs one look at the clock while no door
/// is shut.
pub fn shut(client: IpAddr, site: Option<&str>) -> Option<Shut> {
    DOORS.shut(subject(client), site, Instant::now())
}

/// Whether any door is shut to anybody: what every connection is asked
/// first.
pub fn any() -> bool {
    DOORS.any_shut(Instant::now())
}

/// Counts a connection that was closed at the door, and says so once every
/// ten seconds at most, however many there are.
pub fn closed() {
    let doors = &*DOORS;
    let closed = doors.refused.fetch_add(1, Relaxed) + 1;
    let now = doors.began.elapsed().as_secs() + 1;
    let said = doors.said.load(Relaxed);
    if (said == 0 || now >= said + 10)
        && (doors.said)
            .compare_exchange(said, now, Relaxed, Relaxed)
            .is_ok()
    {
        log::info!(
            "connections of banned clients that keep coming are closed before their handshake, {closed} so far"
        );
    }
}

/// How many connections were closed at the door.
pub fn closed_so_far() -> u64 {
    DOORS.refused.load(Relaxed)
}

/// What a handshake that was not begun is called, for the log to leave it
/// out: see `logger`.
pub const NOT_BEGUN: &str = "the client is banned and keeps coming";

#[cfg(test)]
mod tests {
    use super::*;

    fn doors() -> Doors {
        let now = Instant::now();
        Doors {
            parts: std::array::from_fn(|_| {
                Mutex::new(Part {
                    clients: HashMap::new(),
                    swept: now,
                })
            }),
            began: now,
            latest: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            said: AtomicU64::new(0),
        }
    }

    fn addr(n: u32) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + n))
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn a_client_is_told_at_a_persons_pace_before_the_door_is_shut() {
        let (doors, site) = (doors(), Arc::<str>::from("a.test"));
        let t = Instant::now();
        // Eight times at once, and the ninth is once too often.
        for _ in 0..AT_ONCE {
            assert!(!doors.told(&site, addr(1), false, t));
            assert!(doors.shut(addr(1), Some("a.test"), t).is_none());
        }
        assert!(doors.told(&site, addr(1), false, t));
        assert!(doors.shut(addr(1), Some("a.test"), t).is_some());
        assert!(doors.shut(addr(1), None, t).is_some());
        // Not to another site, and not to another client.
        assert!(doors.shut(addr(1), Some("b.test"), t).is_none());
        assert!(doors.shut(addr(2), Some("a.test"), t).is_none());
        assert!(doors.shut(addr(2), None, t).is_none());
        // One that asks every ten seconds is told for good.
        for n in 0..100 {
            assert!(!doors.told(&site, addr(3), false, t + secs(10 * n)));
        }
    }

    #[test]
    fn the_door_opens_again_and_is_shut_for_twice_as_long_each_time() {
        let (doors, site) = (doors(), Arc::<str>::from("a.test"));
        let mut t = Instant::now();
        for _ in 0..AT_ONCE {
            assert!(!doors.told(&site, addr(1), false, t));
        }
        let mut long = FIRST;
        for _ in 0..8 {
            assert!(doors.told(&site, addr(1), false, t));
            // Shut for that long, and whatever is told meanwhile changes
            // nothing.
            let last = t + long - Duration::from_millis(1);
            assert!(doors.told(&site, addr(1), false, last));
            assert!(doors.shut(addr(1), Some("a.test"), last).is_some());
            t += long;
            assert!(doors.shut(addr(1), Some("a.test"), t).is_none());
            // Open again: a page, what comes with it, and the page again.
            for _ in 0..AFTER {
                assert!(!doors.told(&site, addr(1), false, t));
            }
            long = (long * 2).min(LONGEST);
        }
        assert_eq!(long, LONGEST);
        // One that kept away until it may be told as before starts anew.
        assert!(doors.told(&site, addr(1), false, t));
        t += LONGEST + EVERY * AT_ONCE;
        for _ in 0..AT_ONCE {
            assert!(!doors.told(&site, addr(1), false, t));
        }
        assert!(doors.told(&site, addr(1), false, t));
        assert!(
            doors
                .shut(addr(1), None, t + FIRST - Duration::from_millis(1))
                .is_some()
        );
        assert!(doors.shut(addr(1), None, t + FIRST).is_none());
    }

    /// Where somebody behind the address showed itself, what comes without
    /// the cookie is told far more often before the door is shut, and then
    /// it is shut to all of them.
    #[test]
    fn an_address_where_somebody_showed_itself_has_another_pace() {
        let (doors, site) = (doors(), Arc::<str>::from("a.test"));
        let mut t = Instant::now();
        // The door was shut to it before anybody showed itself: it is told
        // to go while that is so, and not once somebody did.
        for _ in 0..AT_ONCE {
            assert!(!doors.told(&site, addr(1), false, t));
        }
        assert!(doors.told(&site, addr(1), false, t));
        assert_eq!(
            doors.shut(addr(1), Some("a.test"), t),
            Some(Shut::ToTheBanned)
        );
        // A hundred at once, and ten more every second.
        for _ in 0..MANY {
            assert!(!doors.told(&site, addr(1), true, t));
        }
        assert_eq!(
            doors.shut(addr(1), Some("a.test"), t),
            Some(Shut::ToTheBanned)
        );
        t += secs(1);
        for _ in 0..10 {
            assert!(!doors.told(&site, addr(1), true, t));
        }
        // One more is too many for anybody: shut to all, for twice as long
        // as the first time.
        assert!(doors.told(&site, addr(1), true, t));
        assert_eq!(doors.shut(addr(1), Some("a.test"), t), Some(Shut::ToAll));
        assert_eq!(doors.shut(addr(1), None, t), Some(Shut::ToAll));
        assert!(doors.told(&site, addr(1), true, t + secs(19)));
        t += 2 * FIRST;
        assert!(doors.shut(addr(1), None, t).is_none());
        // Open again: a few are told, and it is shut again.
        for _ in 0..AFTER_MANY {
            assert!(!doors.told(&site, addr(1), true, t));
        }
        assert!(doors.told(&site, addr(1), true, t));
        assert_eq!(doors.shut(addr(1), None, t), Some(Shut::ToAll));

        // An office behind one address, a few a second for an hour: never.
        for n in 0..36_000 {
            let at = t + Duration::from_millis(125 * n);
            assert!(!doors.told(&site, addr(2), true, at), "{n}");
        }
        assert!(doors.shut(addr(2), None, t + secs(4500)).is_none());
    }

    #[test]
    fn no_door_is_looked_for_while_none_is_shut() {
        let (doors, site) = (doors(), Arc::<str>::from("a.test"));
        let t = Instant::now();
        assert!(!doors.any_shut(t));
        for _ in 0..AT_ONCE {
            doors.told(&site, addr(1), false, t);
        }
        assert!(!doors.any_shut(t));
        doors.told(&site, addr(1), false, t);
        assert!(doors.any_shut(t) && doors.any_shut(t + FIRST - Duration::from_millis(1)));
        // To the millisecond, which is what is kept: one more look-up
        // costs nothing.
        assert!(!doors.any_shut(t + FIRST + Duration::from_millis(2)));
    }

    #[test]
    fn what_is_kept_has_an_end() {
        let doors = doors();
        let t = Instant::now();
        // A few sites for an address, and no more.
        for n in 0..SITES + 2 {
            let site = Arc::<str>::from(format!("{n}.test"));
            for _ in 0..=AT_ONCE {
                doors.told(&site, addr(1), false, t);
            }
            assert_eq!(doors.shut(addr(1), Some(&site), t).is_some(), n < SITES);
        }
        // So many addresses to a part, and no more: one more is told and
        // never kept out.
        let site = Arc::<str>::from("a.test");
        for n in 2..2 * MOST as u32 {
            doors.told(&site, addr(n), false, t);
        }
        let kept: usize = (doors.parts.iter())
            .map(|part| part.lock().unwrap().clients.len())
            .sum();
        assert!(kept <= MOST && kept > MOST / 2, "{kept}");
        // What has nothing left to remember goes when the part is next
        // gone through.
        let later = t + LONGEST + EVERY * AT_ONCE + SWEEP;
        for n in 0..64 {
            doors.told(&site, addr(3 * MOST as u32 + n), false, later);
        }
        let kept: usize = (doors.parts.iter())
            .map(|part| part.lock().unwrap().clients.len())
            .sum();
        assert_eq!(kept, 64);
    }
}
