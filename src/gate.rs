//! A limit on how many requests an upstream answers at once, and a queue for
//! the requests beyond it.
//!
//! Without one, a wave of requests reaches the upstreams as it arrives: after
//! a network failure, say, every WebSocket client reconnects in the same
//! second, and an upstream that takes its time over each handshake falls
//! over. With one, each upstream is given only as many requests as it was
//! said to manage, and the rest wait their turn here, where waiting costs a
//! connection and a little memory.
//!
//! The rules, most of them HAProxy's:
//!
//! - A request takes a free place on an upstream if there is one and nobody
//!   is waiting. Otherwise it waits.
//! - A place that comes free goes to someone waiting. Clients take turns, so
//!   one address with many requests waiting delays itself and not the rest.
//! - One client may have as many requests waiting as there are places left
//!   in the queue, which always leaves room for the next client: a single
//!   address can fill half of the queue at most, two of them a third each.
//! - One client holds half of the places at most, of all the route's
//!   upstreams together. A request that is slow to send its body, or to take
//!   its answer, keeps its place for as long: a client that kept every place
//!   it was given would end up with all of them. Beyond its half, its
//!   requests wait for one of its own to end.
//! - A client is its address, and an IPv6 client its /64, which it has all
//!   of to pick addresses from, as the rate limits count it.
//! - Nobody waits longer than the queue's time, and a request whose client
//!   left is no longer waiting.
//! - Those the site knows go first. A flood from addresses that each ask
//!   once or twice fills any queue, and the clients who take turns in it
//!   are then nearly all the flood's. So a place that comes free goes to a
//!   client the site exempts from its limits, then to a regular, and only
//!   then to the rest; and when the queue is full, the newest of the rest
//!   makes way for one of those. A regular is a client that was given a
//!   place twice, some seconds apart, while nobody had to wait for others,
//!   or one that logged in at the proxy, or one whose browser did the task
//!   of a site under attack (`attack`): an address that asks once never is
//!   one, and none becomes one by asking while the queue is in use. Tor's onion
//!   services order their queue the same way, by the work a client has
//!   shown.
//! - Standing is earned by coming back, which whoever means harm can do
//!   as well. So it is worth what a person needs: a regular has a few
//!   requests ahead of the rest at once, and one more each second, and
//!   what it asks beyond that waits with the rest; and the rest keep one
//!   place in four that come free, and that part of the queue. An address
//!   that came back and asks without end finds the queue of old, where
//!   clients take turns, and many of them find most of the upstream theirs
//!   and not all of it.
//!
//! The counts live outside the config, by route, so that a reload does not
//! forget what is in progress.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use porten_base::protocols::l4::socket::SocketAddr as PeerAddr;
use tokio::sync::oneshot;

use crate::config::Limit;

/// The kinds of standing a request waits with, those served first first:
/// what the site vouches for, its regulars, and the rest.
const RANKS: usize = 3;
const VOUCHED: usize = 0;
const REGULAR: usize = 1;
const REST: usize = 2;

/// How long after it was first given a place a client has to be given one
/// again to be a regular. Longer than the requests of one visit to one page
/// take, and than a tool that asks a few times and goes.
const AGAIN: Duration = Duration::from_secs(10);
/// For how long after somebody waited the clients given a place are not
/// noted: while the queue is in use, and a little after, nobody becomes a
/// regular.
const CALM: Duration = Duration::from_secs(10);
/// How many clients seen once are remembered, in each of two rounds.
const SEEN_ONCE: usize = 8192;
/// How many regulars are remembered, and for how long without coming.
const REGULARS: usize = 65_536;
const FORGOTTEN: Duration = Duration::from_secs(24 * 3600);
/// Without coming for this long, a regular makes room in a full table.
const STAYED_AWAY: Duration = Duration::from_secs(3600);
/// One place in so many that come free is the rest's, when they wait, and
/// so is that part of the queue. Standing is earned by coming back, which
/// whoever means harm can do as well, given patience and addresses: what
/// it gets them is most of the upstream, not all of it.
const ONE_IN: usize = 4;
/// A regular's requests go ahead of the rest at the pace of a person: so
/// many at once, and one more after each such while. What it asks beyond
/// that waits with the rest, where clients take turns: an address that
/// came back, and then asks without end, is not to have the upstream for
/// it.
const AHEAD_AT_ONCE: u32 = 8;
const AHEAD_EVERY: Duration = Duration::from_secs(1);

/// Whose request it is.
#[derive(Clone, Copy)]
pub struct Who {
    pub client: Option<IpAddr>,
    /// The site exempts its client from its limits: its own services, its
    /// monitoring. It goes first.
    pub exempt: bool,
    /// It logged in at the proxy, with a password or a certificate: the
    /// route knows it from then on, as it knows one that came back.
    pub known: bool,
    /// Its browser did the task of a site under attack
    /// (`crate::attack`): the route knows it from then on, if it has room
    /// to know one more.
    pub passed: bool,
}

impl From<Option<IpAddr>> for Who {
    fn from(client: Option<IpAddr>) -> Self {
        Who {
            client,
            exempt: false,
            known: false,
            passed: false,
        }
    }
}

/// The clients a route knows: those that came back.
///
/// Whoever is given a place while nobody waits is noted. The first time it
/// goes among those seen once, which a flood of addresses can fill and
/// empty as it likes: there are two rounds of them, and when the newer is
/// full the older is forgotten. One that is given a place again, `AGAIN`
/// later or more, is a regular from then on, and is among the regulars
/// for as long as it keeps coming, which no address that asks once can
/// push it out of.
#[derive(Default)]
struct Regulars {
    once: [HashMap<IpAddr, Instant>; 2],
    known: HashMap<IpAddr, Regular>,
    swept: Option<Instant>,
    /// When a full table was last gone through for room.
    shrunk: Option<Instant>,
}

struct Regular {
    /// When it was last given a place.
    seen: Instant,
    /// From when a request of its goes ahead of the rest without counting
    /// against what it may have ahead at once.
    ahead: Instant,
}

impl Regular {
    fn new(now: Instant) -> Regular {
        Regular {
            seen: now,
            ahead: now,
        }
    }
}

impl Regulars {
    /// A regular came: it is one for another day. Whether it is one.
    fn came(&mut self, client: IpAddr, now: Instant) -> bool {
        match self.known.get_mut(&client) {
            Some(regular) => {
                regular.seen = now;
                true
            }
            None => false,
        }
    }

    /// One that logged in is known without having to come back, and also
    /// when the table is full: whoever keeps it full is not to keep those
    /// out that the site gave a password. One of the others goes for it,
    /// whichever comes to hand.
    fn vouch(&mut self, client: IpAddr, now: Instant) {
        if self.came(client, now) {
            return;
        }
        self.admit(client, now);
        if !self.known.contains_key(&client) {
            if let Some(other) = self.known.keys().next().copied() {
                self.known.remove(&other);
            }
            self.known.insert(client, Regular::new(now));
        }
    }

    /// One whose browser did the task is known without having to come
    /// back, where there is room: the work is little for a program that
    /// means to do it, so none that came back goes for it, as one does for
    /// a login.
    fn pass(&mut self, client: IpAddr, now: Instant) {
        if !self.came(client, now) {
            self.admit(client, now);
        }
    }

    /// Whether a request of this client may go ahead of the rest: it is a
    /// regular, and has not as many ahead as it may.
    fn ahead(&self, client: IpAddr, now: Instant) -> bool {
        self.known.get(&client).is_some_and(|regular| {
            now.saturating_duration_since(regular.seen) < FORGOTTEN
                && regular.ahead.saturating_duration_since(now) <= AHEAD_EVERY * (AHEAD_AT_ONCE - 1)
        })
    }

    /// A request of a regular's went ahead of the rest.
    fn went_ahead(&mut self, client: IpAddr, now: Instant) {
        if let Some(regular) = self.known.get_mut(&client) {
            regular.ahead = regular.ahead.max(now) + AHEAD_EVERY;
        }
    }

    fn note(&mut self, client: IpAddr, now: Instant) {
        if self.came(client, now) {
            return;
        }
        let first = self.once.iter().find_map(|round| round.get(&client));
        match first.copied() {
            Some(first) if now.saturating_duration_since(first) >= AGAIN => {
                for round in &mut self.once {
                    round.remove(&client);
                }
                self.admit(client, now);
            }
            Some(_) => {}
            None => {
                if self.once[0].len() >= SEEN_ONCE {
                    self.once.swap(0, 1);
                    self.once[0].clear();
                }
                self.once[0].insert(client, now);
            }
        }
    }

    /// Makes a client a regular, if there is room: those that have not
    /// come for a day are forgotten every so often, and when the table is
    /// full, those that have not come for an hour. A table full of the
    /// regulars of the last hour takes no more. Going through a full table
    /// takes its time, with every request of the route waiting for it, so
    /// that is done once a minute at most.
    fn admit(&mut self, client: IpAddr, now: Instant) {
        let idle = |regular: &Regular| now.saturating_duration_since(regular.seen);
        let since = |then: Option<Instant>| then.map(|then| now.saturating_duration_since(then));
        if since(self.swept).is_none_or(|since| since >= Duration::from_secs(600)) {
            self.swept = Some(now);
            self.known.retain(|_, regular| idle(regular) < FORGOTTEN);
        }
        if self.known.len() >= REGULARS
            && since(self.shrunk).is_none_or(|since| since >= Duration::from_secs(60))
        {
            self.shrunk = Some(now);
            self.known.retain(|_, regular| idle(regular) < STAYED_AWAY);
        }
        if self.known.len() < REGULARS {
            self.known.insert(client, Regular::new(now));
        }
    }
}

/// The gates by route. They outlive the config they were made for.
static GATES: Mutex<BTreeMap<String, Arc<Gate>>> = Mutex::new(BTreeMap::new());

/// The gate of a route, made on first use and given the limit of the config
/// being loaded. Gates that no config uses any more are forgotten. `key` is
/// what the gate is kept by over a reload, `site` and `route` are what it
/// is called in the log and the metrics: they are not read out of the key,
/// which has a route's pattern in it, with whatever a pattern may hold.
pub fn of(key: &str, site: &str, route: &str, limit: Limit) -> Arc<Gate> {
    let mut gates = GATES.lock().unwrap_or_else(|e| e.into_inner());
    gates.retain(|name, gate| name == key || Arc::strong_count(gate) > 1);
    let gate = gates.entry(key.to_string()).or_default();
    gate.with(|inner| inner.busy.retain(|_, busy| *busy > 0));
    gate.each.store(limit.each, Relaxed);
    gate.most_waiting.store(limit.waiting, Relaxed);
    gate.wait_ms.store(limit.wait * 1000, Relaxed);
    gate.slow_ms.store(limit.slow_start * 1000, Relaxed);
    let _ = gate.named.set((site.to_string(), route.to_string()));
    gate.clone()
}

/// Every gate, for the metrics.
pub fn all() -> Vec<Arc<Gate>> {
    let gates = GATES.lock().unwrap_or_else(|e| e.into_inner());
    gates.values().cloned().collect()
}

/// The gates' part of `/metrics`.
pub fn render(out: &mut String) {
    use crate::metrics::label;
    use std::fmt::Write;
    let gates = all();
    if gates.is_empty() {
        return;
    }
    // Writing to a String cannot fail.
    macro_rules! line { ($($arg:tt)*) => { let _ = writeln!(out, $($arg)*); } }
    line!(
        "# HELP porten_queue_waiting Requests waiting for a place on an upstream of a route with max_requests."
    );
    line!("# TYPE porten_queue_waiting gauge");
    line!(
        "# HELP porten_queue_waited_total Requests that waited for a place and went on to an upstream."
    );
    line!("# TYPE porten_queue_waited_total counter");
    line!("# HELP porten_queue_wait_seconds_total Time those requests spent waiting, added up.");
    line!("# TYPE porten_queue_wait_seconds_total counter");
    line!(
        "# HELP porten_queue_refused_total Requests answered 503 because the queue was full, their turn did not come in time, or they made way for another request."
    );
    line!("# TYPE porten_queue_refused_total counter");
    line!(
        "# HELP porten_queue_regulars Clients the route knows as regulars, whose requests wait ahead of the rest."
    );
    line!("# TYPE porten_queue_regulars gauge");
    for gate in &gates {
        let (site, route) = gate.names();
        let labels = format!("site=\"{}\",route=\"{}\"", label(site), label(route));
        line!(
            "porten_queue_waiting{{{labels}}} {}",
            gate.waiting.load(Relaxed)
        );
        line!(
            "porten_queue_waited_total{{{labels}}} {}",
            gate.waited.load(Relaxed)
        );
        line!(
            "porten_queue_wait_seconds_total{{{labels}}} {}",
            gate.waited_micros.load(Relaxed) as f64 / 1e6
        );
        line!(
            "porten_queue_refused_total{{{labels},reason=\"full\"}} {}",
            gate.full.load(Relaxed)
        );
        line!(
            "porten_queue_refused_total{{{labels},reason=\"timeout\"}} {}",
            gate.timed_out.load(Relaxed)
        );
        line!(
            "porten_queue_refused_total{{{labels},reason=\"made_way\"}} {}",
            gate.made_way.load(Relaxed)
        );
        line!(
            "porten_queue_regulars{{{labels}}} {}",
            gate.regulars.load(Relaxed)
        );
    }
}

#[derive(Default)]
pub struct Gate {
    /// Requests one upstream is given at once.
    each: AtomicUsize,
    /// Requests that may wait, and for how long.
    most_waiting: AtomicUsize,
    wait_ms: AtomicU64,
    /// How long an upstream that is new, or back, takes to get its full
    /// share of requests.
    slow_ms: AtomicU64,
    /// The site and the route, for the log and the metrics.
    named: OnceLock<(String, String)>,
    inner: Mutex<Inner>,
    /// Requests waiting now, kept beside the lock for the metrics.
    pub waiting: AtomicUsize,
    /// Requests that waited and went on, and how long they waited in all.
    pub waited: AtomicU64,
    pub waited_micros: AtomicU64,
    /// Requests turned away because the queue was full, and because their
    /// time was up.
    pub full: AtomicU64,
    pub timed_out: AtomicU64,
    /// Requests put out of a full queue for one with more standing.
    pub made_way: AtomicU64,
    /// The regulars it knows, kept beside the lock for the metrics.
    pub regulars: AtomicUsize,
}

#[derive(Default)]
struct Inner {
    /// Requests in progress by upstream.
    busy: HashMap<PeerAddr, usize>,
    /// Requests in progress by client.
    held: HashMap<Option<IpAddr>, usize>,
    /// Requests one upstream is given at once, as `Gate::each` says.
    each: usize,
    /// Who waits, by standing and by client, oldest first. A client has a
    /// line exactly as long as it is in `turns`, even when the line has
    /// emptied.
    lines: [HashMap<Option<IpAddr>, VecDeque<Waiter>>; RANKS],
    /// The clients of each standing in the order their next request is let
    /// through.
    turns: [VecDeque<Option<IpAddr>>; RANKS],
    waiting: usize,
    /// How many of them wait with each standing.
    waiting_as: [usize; RANKS],
    /// The clients the route knows.
    regulars: Regulars,
    /// Until when the clients given a place are not noted, because
    /// somebody waited.
    unquiet: Option<Instant>,
    /// Places that came free and went to those the route knows while the
    /// rest waited, since one last went to the rest.
    passed_over: usize,
    /// How many of those waiting wait for others.
    crowd: usize,
    /// Requests put out of the queue that have not heard of it yet.
    put_out: HashSet<u64>,
    /// Requests told to go ahead that have not looked for a place yet.
    /// Until they have, nobody else may take one.
    woken: usize,
    /// Those of them that were told to look, not that a place is free:
    /// they are of the queue until they have looked, as most of them come
    /// back to it.
    looking: HashSet<u64>,
    ids: u64,
    /// The upstreams that can be given requests, as last told by `seen`,
    /// and since when for those that appeared while the proxy was running:
    /// they are started gently.
    known: HashMap<PeerAddr, Option<Instant>>,
    /// Whether `seen` has been called at all.
    told: bool,
}

struct Waiter {
    id: u64,
    /// Its place among all that ever waited here, by when it first did.
    came: u64,
    /// Whether it waits for others, and not for a place of its own
    /// client's to come free.
    crowded: bool,
    wake: oneshot::Sender<Wake>,
}

#[derive(Clone, Copy)]
enum Wake {
    /// A request ended, so one place is free.
    Freed,
    /// There may be places: an upstream came back, or the config changed.
    Look,
    /// The queue was full and its place in it went to another request.
    Out,
    /// The one told before found no place it may take. There may be one
    /// for a request of another standing than these, by their bits.
    Passed(u8),
}

impl Wake {
    /// With which standing requests looked already and found nothing.
    fn looked(self) -> u8 {
        match self {
            Wake::Passed(looked) => looked,
            _ => 0,
        }
    }
}

/// What looking for an upstream with a free place came to.
pub enum Pick {
    Use(PeerAddr),
    /// Every upstream that could take the request has as many as it may.
    Busy,
    /// There is no upstream to give the request to at all.
    Nothing,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// No upstream can take the request, with or without waiting.
    Nothing,
    /// Too many are waiting already.
    Full,
    /// Its turn did not come in time.
    TimedOut,
    /// The queue was full, and it made way for another request: one of a
    /// client the route knows better, or one of the rest's for their part
    /// of the queue.
    MadeWay,
}

/// A request in progress on an upstream, for as long as this lives.
pub struct Place {
    gate: Arc<Gate>,
    addr: PeerAddr,
    client: Option<IpAddr>,
}

impl Drop for Place {
    fn drop(&mut self) {
        self.gate.with(|inner| {
            // The count stays when it reaches nothing: the next request for
            // this upstream is usually close behind. A reload clears out
            // the upstreams that are gone.
            if let Some(busy) = inner.busy.get_mut(&self.addr) {
                *busy = busy.saturating_sub(1);
            }
            if let Some(held) = inner.held.get_mut(&self.client) {
                *held -= 1;
                if *held == 0 {
                    inner.held.remove(&self.client);
                }
            }
            inner.wake_next(Wake::Freed);
        });
    }
}

/// A request in the queue, which leaves it when this is dropped: because its
/// time is up, or because whoever was waiting went away.
struct Turn<'a> {
    gate: &'a Gate,
    client: Option<IpAddr>,
    rank: usize,
    id: Option<u64>,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let Some(id) = self.id else { return };
        self.gate.with(|inner| {
            // It was put out of the queue in the meantime: it is counted
            // nowhere any more.
            if inner.put_out.remove(&id) {
                return;
            }
            let gone = inner.lines[self.rank]
                .get_mut(&self.client)
                .and_then(|line| line.remove(line.iter().position(|w| w.id == id)?));
            match gone {
                Some(waiter) => {
                    inner.left(self.rank, &waiter);
                    inner.tidy();
                }
                // It was told to go ahead in the meantime, and will not, so
                // the next one is.
                None => {
                    inner.woken -= 1;
                    inner.looking.remove(&id);
                    inner.wake_next(Wake::Look);
                }
            }
        });
    }
}

/// How many requests an upstream may have at once `after` it appeared, on
/// its way from one to `each` over `slow`. HAProxy's `slowstart`.
fn share(each: usize, after: Duration, slow: Duration) -> usize {
    if after >= slow {
        return each;
    }
    let part = each as u128 * after.as_millis() / slow.as_millis().max(1);
    (part as usize).max(1)
}

impl Inner {
    /// Whether a client holds as many places as it may: half of them, of
    /// every upstream there is. Until the gate has been told of the
    /// upstreams, about a second after it was made, it cannot say.
    fn full_handed(&self, client: Option<IpAddr>) -> bool {
        if !self.told {
            return false;
        }
        let places = self.each.saturating_mul(self.known.len().max(1));
        self.held.get(&client).copied().unwrap_or(0) >= (places / 2).max(1)
    }

    /// Gives a request of `client` a place on `addr`.
    fn take(&mut self, addr: &PeerAddr, client: Option<IpAddr>) {
        *self.busy.entry(addr.clone()).or_default() += 1;
        *self.held.entry(client).or_default() += 1;
    }

    /// Whether an upstream can take one more request.
    fn has_place(&self, addr: &PeerAddr, each: usize, slow: Duration) -> bool {
        let most = match self.known.get(addr) {
            // It was there when the proxy started, or slow starts are off.
            Some(None) => each,
            Some(Some(since)) => share(each, since.elapsed(), slow),
            // Not heard of yet: before the first round every upstream is,
            // and later it is one that has only just appeared.
            None if self.told => share(each, Duration::ZERO, slow),
            None => each,
        };
        self.busy.get(addr).copied().unwrap_or(0) < most
    }

    /// Tells the next request in line to look for a place: of those with
    /// the most standing that wait, the one whose client's turn it is. A
    /// client that holds as many places as it may is passed over, and
    /// keeps its turn for when one of its own has ended.
    fn wake_next(&mut self, how: Wake) {
        // Of the places that come free, one in so many is the rest's.
        let freed = matches!(how, Wake::Freed);
        if freed && self.passed_over >= ONE_IN - 1 && self.wake_in(REST, how) {
            self.passed_over = 0;
            return;
        }
        for rank in 0..RANKS {
            if self.wake_in(rank, how) {
                if freed && rank < REST && self.waiting_as[REST] > 0 {
                    self.passed_over = (self.passed_over + 1).min(ONE_IN);
                } else if freed {
                    self.passed_over = 0;
                }
                return;
            }
        }
    }

    /// One that was told to look found no place it may take: an upstream
    /// that has one failed its request a moment ago, say. The next of
    /// another standing is told, once for each, so that what is free is
    /// not kept from all behind the one that goes first.
    fn wake_others(&mut self, looked: u8) {
        for rank in 0..RANKS {
            if looked & (1u8 << rank) == 0 && self.wake_in(rank, Wake::Passed(looked)) {
                return;
            }
        }
    }

    /// Tells the next of those waiting with one standing, if there is one
    /// that may take a place.
    fn wake_in(&mut self, rank: usize, how: Wake) -> bool {
        for _ in 0..self.turns[rank].len() {
            let Some(client) = self.turns[rank].pop_front() else {
                break;
            };
            if self.full_handed(client) && self.lines[rank].contains_key(&client) {
                self.turns[rank].push_back(client);
                continue;
            }
            let Some(line) = self.lines[rank].get_mut(&client) else {
                continue;
            };
            let Some(waiter) = line.pop_front() else {
                self.lines[rank].remove(&client);
                continue;
            };
            if line.is_empty() {
                self.lines[rank].remove(&client);
            } else {
                self.turns[rank].push_back(client);
            }
            self.left(rank, &waiter);
            self.woken += 1;
            if !matches!(how, Wake::Freed) {
                self.looking.insert(waiter.id);
            }
            // If it has stopped listening, it passes the turn on as it
            // goes.
            let _ = waiter.wake.send(how);
            return true;
        }
        false
    }

    /// A request is out of the queue.
    fn left(&mut self, rank: usize, waiter: &Waiter) {
        self.waiting -= 1;
        self.waiting_as[rank] -= 1;
        if waiter.crowded {
            self.crowd -= 1;
        }
    }

    /// Drops the lines that emptied because their requests gave up, once
    /// there are more of them than of requests waiting.
    fn tidy(&mut self) {
        for rank in 0..RANKS {
            if self.turns[rank].len() > 2 * self.waiting_as[rank] + 64 {
                self.lines[rank].retain(|_, line| !line.is_empty());
                let lines = &self.lines[rank];
                self.turns[rank].retain(|client| lines.contains_key(client));
            }
        }
    }

    /// The standing a request waits with.
    fn rank(&mut self, who: Who, client: Option<IpAddr>, now: Instant) -> usize {
        if who.exempt {
            return VOUCHED;
        }
        let Some(client) = client else { return REST };
        if who.known {
            self.regulars.vouch(client, now);
        } else if who.passed {
            self.regulars.pass(client, now);
        }
        match self.regulars.ahead(client, now) {
            true => REGULAR,
            false => REST,
        }
    }

    /// Notes a client that was given a place without waiting. If somebody
    /// had to wait a moment ago, only a regular is: it came, and nobody
    /// new is made of that.
    fn note(&mut self, client: Option<IpAddr>, now: Instant) {
        let Some(client) = client else { return };
        if self.unquiet.is_some_and(|until| now < until) {
            self.regulars.came(client, now);
        } else {
            self.regulars.note(client, now);
        }
    }

    /// How many of those waiting would make way for requests of this
    /// standing: those with less, but for the part of the queue that the
    /// rest keep; and for the rest, those in that part.
    fn would_make_way(&self, rank: usize, kept: usize) -> usize {
        let rest = self.waiting_as[REST];
        if rank == REST {
            let known: usize = self.waiting_as[..REST].iter().sum();
            kept.saturating_sub(rest).min(known)
        } else {
            let between: usize = self.waiting_as[rank + 1..REST].iter().sum();
            between + rest.saturating_sub(kept)
        }
    }

    /// Puts one request out of a full queue, to make room for one of this
    /// standing: of those that make way for it, one with the least
    /// standing, and of those the one that came last. Whether there was
    /// one.
    fn make_way(&mut self, rank: usize, kept: usize) -> bool {
        let rest = self.waiting_as[REST];
        let from = match rank {
            REST if rest < kept => [Some(REGULAR), Some(VOUCHED)],
            REST => [None, None],
            _ => [
                (rest > kept).then_some(REST),
                (rank < REGULAR).then_some(REGULAR),
            ],
        };
        for low in from.into_iter().flatten() {
            // The last of a line is its newest: one that is back after a
            // turn that found no place goes to the front.
            let newest = (self.lines[low].iter())
                .filter_map(|(client, line)| Some((line.back()?.came, *client)))
                .max();
            let Some((_, client)) = newest else { continue };
            let Some(waiter) = self.lines[low]
                .get_mut(&client)
                .and_then(VecDeque::pop_back)
            else {
                continue;
            };
            self.left(low, &waiter);
            self.put_out.insert(waiter.id);
            // If it has stopped listening, it finds itself put out as it
            // goes.
            let _ = waiter.wake.send(Wake::Out);
            self.tidy();
            return true;
        }
        false
    }

    /// Whether an upstream has a place right now, for whoever may use it.
    fn any_place(&self, each: usize, slow: Duration) -> bool {
        (self.known.keys()).any(|addr| self.has_place(addr, each, slow))
    }
}

impl Gate {
    /// The site and the route that the gate is of.
    fn names(&self) -> (&str, &str) {
        match self.named.get() {
            Some((site, route)) => (site, route),
            None => ("-", ""),
        }
    }

    fn with<R>(&self, change: impl FnOnce(&mut Inner) -> R) -> R {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.each = self.each.load(Relaxed);
        let result = change(&mut inner);
        self.waiting.store(inner.waiting, Relaxed);
        self.regulars.store(inner.regulars.known.len(), Relaxed);
        result
    }

    /// Tells the gate which upstreams can be given requests right now.
    /// Called about once a second. One that was not among them the last
    /// time is new, or back from being down: either way it has just
    /// started, with empty caches and nothing warmed up, and what brings a
    /// fresh process down is a full share of requests in its first second.
    /// So it starts with one at a time and gets its full share over the
    /// time of the slow start. The upstreams there from the beginning are
    /// not held back: the proxy starting is not the upstreams starting.
    pub fn seen(&self, up: &[PeerAddr]) {
        let slow = self.slow_ms.load(Relaxed);
        let mut new = Vec::new();
        self.with(|inner| {
            let first = !std::mem::replace(&mut inner.told, true);
            inner.known.retain(|addr, _| up.contains(addr));
            for addr in up {
                if !inner.known.contains_key(addr) {
                    let since = (!first && slow > 0).then(Instant::now);
                    if since.is_some() {
                        new.push(addr.clone());
                    }
                    inner.known.insert(addr.clone(), since);
                }
            }
        });
        for addr in new {
            let (site, route) = self.names();
            log::info!(
                "upstream {addr} of {site}{route} is new or back: it gets its share of requests over {}s",
                slow / 1000
            );
        }
        self.look();
    }

    /// Lets someone waiting look for a place, in case there is one that no
    /// ending request announced. Called about once a second.
    pub fn look(&self) {
        if self.waiting.load(Relaxed) > 0 {
            self.with(|inner| {
                if inner.woken == 0 {
                    inner.wake_next(Wake::Look);
                }
            });
        }
    }

    /// Takes a place on an upstream if one is free and nobody is waiting
    /// for one, which is the usual case and takes one look. `None` means
    /// the request has to wait, which `enter` does.
    pub fn enter_now(
        self: &Arc<Self>,
        who: impl Into<Who>,
        mut pick: impl FnMut(&dyn Fn(&PeerAddr) -> bool) -> Pick,
    ) -> Option<Result<Place, Refused>> {
        let client = who.into().client.map(crate::security::subject);
        let each = self.each.load(Relaxed);
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.each = each;
        if inner.waiting > 0 || inner.woken > 0 || inner.full_handed(client) {
            return None;
        }
        let slow = Duration::from_millis(self.slow_ms.load(Relaxed));
        let picked = {
            let inner = &*inner;
            pick(&|addr| inner.has_place(addr, each, slow))
        };
        match picked {
            Pick::Use(addr) => {
                inner.take(&addr, client);
                inner.note(client, now);
                self.regulars.store(inner.regulars.known.len(), Relaxed);
                Some(Ok(Place {
                    gate: self.clone(),
                    addr,
                    client,
                }))
            }
            Pick::Nothing => Some(Err(Refused::Nothing)),
            Pick::Busy => None,
        }
    }

    /// Whether a request would find no place right now, whoever asks
    /// for it: others wait for one, or none of the upstreams has one.
    /// `any` says whether an upstream that is there fits what it is
    /// given. Nothing is taken. A client that holds as many as one client
    /// may is not what this says, nor one that waits for a place of its
    /// own to come free: others are given the places it waits beside.
    pub fn crowded(&self, any: impl FnOnce(&dyn Fn(&PeerAddr) -> bool) -> bool) -> bool {
        let each = self.each.load(Relaxed);
        let slow = Duration::from_millis(self.slow_ms.load(Relaxed));
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.crowd > 0 || !any(&|addr| inner.has_place(addr, each, slow))
    }

    /// Requests in progress on an upstream.
    #[cfg(test)]
    fn busy(&self, addr: &PeerAddr) -> usize {
        self.with(|inner| inner.busy.get(addr).copied().unwrap_or(0))
    }

    /// Takes a place on an upstream for a request of `client`, waiting for
    /// one if need be. `pick` chooses among the upstreams that the function
    /// it is given says have a free place.
    pub async fn enter(
        self: &Arc<Self>,
        who: impl Into<Who>,
        mut pick: impl FnMut(&dyn Fn(&PeerAddr) -> bool) -> Pick,
    ) -> Result<Place, Refused> {
        let who = who.into();
        let client = who.client.map(crate::security::subject);
        let began = Instant::now();
        let deadline = began + Duration::from_millis(self.wait_ms.load(Relaxed));
        let mut turn = Turn {
            gate: self,
            client,
            rank: REST,
            id: None,
        };
        // The standing it waits with is the one it has when it first has
        // to.
        let mut standing = None;
        let mut came = None;
        // Whether it waits for others: not for a place of its own client's
        // to come free, and not the moment it takes to be told of a free
        // one behind such a client.
        let mut crowded = false;
        let mut woken: Option<Wake> = None;
        let mut woken_as: Option<u64> = None;
        loop {
            let now = Instant::now();
            let entered = self.with(|inner| {
                if woken.is_some() {
                    inner.woken -= 1;
                }
                if let Some(id) = woken_as.take() {
                    inner.looking.remove(&id);
                }
                let each = self.each.load(Relaxed);
                let slow = Duration::from_millis(self.slow_ms.load(Relaxed));
                // A client that holds as many places as it may waits for one
                // of them to end. What it was woken for goes to the next.
                let full_handed = inner.full_handed(client);
                if let Some(how) = woken.filter(|_| full_handed) {
                    inner.wake_next(how);
                }
                // Whether it looked for a place and there was none for it.
                let mut none = false;
                // Whoever arrives while others wait, waits behind them.
                if !full_handed && (woken.is_some() || (inner.waiting == 0 && inner.woken == 0)) {
                    let picked = {
                        let inner = &*inner;
                        pick(&|addr| inner.has_place(addr, each, slow))
                    };
                    match picked {
                        Pick::Use(addr) => {
                            inner.take(&addr, client);
                            // One that had to wait for others is not
                            // noted, and nobody is for a while after. A
                            // regular came all the same.
                            if crowded {
                                inner.unquiet = Some(now + CALM);
                                if let Some(client) = client {
                                    inner.regulars.came(client, now);
                                }
                            } else {
                                inner.note(client, now);
                            }
                            // Where there was a place nobody announced,
                            // there may be another.
                            if matches!(woken, Some(Wake::Look | Wake::Passed(_))) {
                                inner.wake_next(Wake::Look);
                            }
                            return Ok(Ok(addr));
                        }
                        Pick::Nothing => {
                            // The others waiting are no better off.
                            if woken.is_some() {
                                inner.wake_next(Wake::Look);
                            }
                            return Ok(Err(Refused::Nothing));
                        }
                        Pick::Busy => {
                            none = true;
                            // It was told to look. If what there is is not
                            // for it, it may be for one of another
                            // standing, which would never hear of it
                            // behind one that goes first.
                            if let (Some(how), Some(rank)) = (woken, standing) {
                                inner.wake_others(how.looked() | 1u8 << rank);
                            }
                        }
                    }
                }
                let rank = *standing.get_or_insert_with(|| inner.rank(who, client, now));
                // It waits for others if there was no place for it, or if
                // those ahead of it do, or if there is no place at all.
                // Nobody is noted for a while.
                if !full_handed && (none || inner.crowd > 0 || !inner.any_place(each, slow)) {
                    crowded = true;
                }
                if crowded {
                    inner.unquiet = Some(now + CALM);
                }
                // The room there is for it is what is left of the queue, and
                // the places of those that make way for it.
                let most = self.most_waiting.load(Relaxed);
                let kept = most / ONE_IN;
                // One that was told to look is of the queue until it has.
                let left = most.saturating_sub(inner.waiting + inner.looking.len());
                if woken.is_none() {
                    let line = inner.lines[rank].get(&client).map_or(0, VecDeque::len);
                    if line >= left + inner.would_make_way(rank, kept) {
                        return Ok(Err(Refused::Full));
                    }
                }
                // Out of time before it could wait at all: nobody makes way
                // for that.
                if now >= deadline {
                    return Ok(Err(Refused::TimedOut));
                }
                if woken.is_none() {
                    if left == 0 && !inner.make_way(rank, kept) {
                        return Ok(Err(Refused::Full));
                    }
                    // It does wait, and ahead of the rest.
                    if let Some(client) = client.filter(|_| rank == REGULAR) {
                        inner.regulars.went_ahead(client, now);
                    }
                }
                let (wake, woke) = oneshot::channel();
                let id = inner.ids;
                inner.ids += 1;
                let came = *came.get_or_insert(id);
                if !inner.lines[rank].contains_key(&client) {
                    inner.turns[rank].push_back(client);
                }
                let line = inner.lines[rank].entry(client).or_default();
                let waiter = Waiter {
                    id,
                    came,
                    crowded,
                    wake,
                };
                // At the end, or back at the front after a turn that found
                // no place.
                match woken {
                    None => line.push_back(waiter),
                    Some(_) => line.push_front(waiter),
                }
                inner.waiting += 1;
                inner.waiting_as[rank] += 1;
                inner.crowd += usize::from(crowded);
                // Those ahead may all hold their half, and wait for one of
                // their own places when there is one free for others: the
                // next who may take it is told to. Only by one that joins,
                // though. One that had its turn and found no place, with
                // one free that is not for it, would tell itself to look
                // again, and again.
                if woken.is_none() && inner.woken == 0 && inner.told && inner.any_place(each, slow)
                {
                    inner.wake_next(Wake::Look);
                }
                Err((id, woke))
            });
            let (id, woke) = match entered {
                Ok(Ok(addr)) => {
                    if woken.is_some() {
                        self.waited.fetch_add(1, Relaxed);
                        self.waited_micros
                            .fetch_add(began.elapsed().as_micros() as u64, Relaxed);
                    }
                    return Ok(Place {
                        gate: self.clone(),
                        addr,
                        client,
                    });
                }
                Ok(Err(refused)) => {
                    match refused {
                        Refused::Full => self.full.fetch_add(1, Relaxed),
                        Refused::TimedOut => self.timed_out.fetch_add(1, Relaxed),
                        Refused::Nothing | Refused::MadeWay => 0,
                    };
                    return Err(refused);
                }
                Err(waiting) => waiting,
            };
            turn.rank = standing.unwrap_or(REST);
            turn.id = Some(id);
            match tokio::time::timeout_at(deadline.into(), woke).await {
                Ok(Ok(Wake::Out)) => {
                    turn.id = None;
                    self.with(|inner| inner.put_out.remove(&id));
                    self.made_way.fetch_add(1, Relaxed);
                    return Err(Refused::MadeWay);
                }
                Ok(Ok(how)) => {
                    turn.id = None;
                    woken = Some(how);
                    woken_as = Some(id);
                }
                // Out of time. Dropping the turn takes it out of the queue.
                _ => {
                    self.timed_out.fetch_add(1, Relaxed);
                    return Err(Refused::TimedOut);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn upstream(n: u8) -> PeerAddr {
        PeerAddr::Inet(std::net::SocketAddr::from(([10, 0, 0, n], 80)))
    }

    fn client(n: u8) -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, n)))
    }

    fn gate(each: usize, wait: u64, waiting: usize) -> Arc<Gate> {
        let gate = Arc::new(Gate::default());
        gate.each.store(each, Relaxed);
        gate.wait_ms.store(wait, Relaxed);
        gate.most_waiting.store(waiting, Relaxed);
        gate
    }

    /// Picks the first of `upstreams` with a free place.
    fn first(upstreams: &[PeerAddr]) -> impl FnMut(&dyn Fn(&PeerAddr) -> bool) -> Pick + '_ {
        move |free| match upstreams.iter().find(|u| free(u)) {
            Some(u) => Pick::Use(u.clone()),
            None if upstreams.is_empty() => Pick::Nothing,
            None => Pick::Busy,
        }
    }

    /// A request that has its turn and may take none of the places that
    /// are free looks once, and waits to be told again: an upstream with
    /// weight 0, or one that the request has failed on already.
    #[tokio::test]
    async fn one_that_may_not_take_the_free_place_waits_quietly() {
        let gate = gate(1, 300, 10);
        let (full, free) = (upstream(1), upstream(2));
        gate.seen(&[full.clone(), free.clone()]);
        let only = [full];
        let _place = gate.enter(client(1), first(&only)).await.unwrap();
        let mut looked = 0;
        let refused = gate
            .enter(client(2), |is_free: &dyn Fn(&PeerAddr) -> bool| {
                looked += 1;
                first(&only)(is_free)
            })
            .await;
        assert_eq!(refused.err(), Some(Refused::TimedOut));
        assert!(looked <= 3, "looked {looked} times");
        assert_eq!(gate.waiting.load(Relaxed), 0);
    }

    /// Lets everything that can run, run.
    async fn settle() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn each_upstream_is_given_no_more_than_its_limit() {
        let gate = gate(2, 1000, 10);
        let upstreams = [upstream(1), upstream(2)];
        let mut places = Vec::new();
        for _ in 0..4 {
            places.push(gate.enter(client(1), first(&upstreams)).await.unwrap());
        }
        assert_eq!(gate.busy(&upstream(1)), 2);
        assert_eq!(gate.busy(&upstream(2)), 2);

        // The fifth waits, and goes on when one of the four ends.
        let fifth = {
            let (gate, upstreams) = (gate.clone(), upstreams.clone());
            tokio::spawn(async move { gate.enter(client(1), first(&upstreams)).await })
        };
        settle().await;
        assert!(!fifth.is_finished());
        assert_eq!(gate.waiting.load(Relaxed), 1);
        places.remove(2);
        let place = fifth.await.unwrap().unwrap();
        assert_eq!(place.addr, upstream(2));
        assert_eq!(gate.waiting.load(Relaxed), 0);
        assert_eq!(gate.waited.load(Relaxed), 1);

        drop(places);
        drop(place);
        assert_eq!(gate.busy(&upstream(1)) + gate.busy(&upstream(2)), 0);
    }

    /// A place that came free is not one for anybody while others wait
    /// for it: it is owed to the first of them.
    #[tokio::test]
    async fn a_place_that_is_owed_is_no_place_for_anybody() {
        let gate = gate(1, 60_000, 10);
        let upstreams = [upstream(1)];
        let any = |free: &dyn Fn(&PeerAddr) -> bool| upstreams.iter().any(free);
        assert!(!gate.crowded(any));
        let place = gate.enter(client(1), first(&upstreams)).await.unwrap();
        let waiting: Vec<_> = (2..4)
            .map(|n| {
                let (gate, upstreams) = (gate.clone(), upstreams.clone());
                tokio::spawn(async move { gate.enter(client(n), first(&upstreams)).await })
            })
            .collect();
        settle().await;
        // The place is free again, and the first of those waiting has not
        // taken it yet: the other waits on, and so would anybody.
        drop(place);
        assert_eq!(gate.busy(&upstream(1)), 0);
        assert!(gate.crowded(any));
        for one in waiting {
            drop(one.await.unwrap().unwrap());
        }
        assert!(!gate.crowded(any));
    }

    #[tokio::test]
    async fn a_free_place_is_taken_at_once_unless_someone_waits() {
        let gate = gate(1, 60_000, 10);
        let upstreams = [upstream(1)];
        let place = gate
            .enter_now(client(1), first(&upstreams))
            .unwrap()
            .unwrap();
        assert_eq!(gate.busy(&upstream(1)), 1);
        // No place, for anybody: this one has to wait.
        let any = |free: &dyn Fn(&PeerAddr) -> bool| upstreams.iter().any(free);
        assert!(gate.crowded(any));
        assert!(gate.crowded(|_| false));
        assert!(gate.enter_now(client(2), first(&upstreams)).is_none());
        let waiting = {
            let (gate, upstreams) = (gate.clone(), upstreams.clone());
            tokio::spawn(async move { gate.enter(client(2), first(&upstreams)).await })
        };
        settle().await;
        // The place that comes free is the waiting request's, not that of
        // whoever happens to ask next.
        drop(place);
        assert!(gate.enter_now(client(3), first(&upstreams)).is_none());
        let place = waiting.await.unwrap().unwrap();
        drop(place);
        assert!(
            gate.enter_now(client(3), first(&upstreams))
                .unwrap()
                .is_ok()
        );
        // With no upstream at all there is nothing to wait for.
        let nothing = gate.enter_now(client(3), first(&[])).unwrap();
        assert_eq!(nothing.err(), Some(Refused::Nothing));
    }

    #[tokio::test]
    async fn nobody_waits_longer_than_the_queue_allows() {
        let gate = gate(1, 80, 10);
        let upstreams = [upstream(1)];
        let _place = gate.enter(client(1), first(&upstreams)).await.unwrap();
        let began = Instant::now();
        let refused = gate.enter(client(2), first(&upstreams)).await;
        assert_eq!(refused.err(), Some(Refused::TimedOut));
        assert!(began.elapsed() >= Duration::from_millis(80));
        assert_eq!(gate.waiting.load(Relaxed), 0);
        assert_eq!(gate.timed_out.load(Relaxed), 1);
    }

    #[tokio::test]
    async fn with_no_upstream_at_all_nobody_waits() {
        let gate = gate(1, 60_000, 10);
        let refused = gate.enter(client(1), first(&[])).await;
        assert_eq!(refused.err(), Some(Refused::Nothing));
    }

    #[tokio::test]
    async fn a_request_whose_client_left_gives_its_turn_to_the_next() {
        let gate = gate(1, 60_000, 10);
        let upstreams = [upstream(1)];
        let place = gate.enter(client(1), first(&upstreams)).await.unwrap();
        let wait = |n: u8| {
            let (gate, upstreams) = (gate.clone(), upstreams.clone());
            tokio::spawn(async move { gate.enter(client(n), first(&upstreams)).await })
        };
        let (second, third) = (wait(2), wait(3));
        settle().await;
        assert_eq!(gate.waiting.load(Relaxed), 2);

        // The second goes away while waiting, as a dropped request does.
        second.abort();
        settle().await;
        assert_eq!(gate.waiting.load(Relaxed), 1);
        drop(place);
        assert!(third.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn a_request_that_leaves_just_as_its_turn_comes_passes_it_on() {
        let gate = gate(1, 60_000, 10);
        let upstreams = [upstream(1)];
        let place = gate.enter(client(1), first(&upstreams)).await.unwrap();
        let wait = |n: u8| {
            let (gate, upstreams) = (gate.clone(), upstreams.clone());
            tokio::spawn(async move { gate.enter(client(n), first(&upstreams)).await })
        };
        let (second, third) = (wait(2), wait(3));
        settle().await;
        // The place is freed and the second told so, but it is gone before
        // it runs again.
        drop(place);
        second.abort();
        let entered = tokio::time::timeout(Duration::from_secs(5), third).await;
        assert!(entered.expect("the turn was passed on").unwrap().is_ok());
    }

    #[tokio::test]
    async fn clients_take_turns() {
        let gate = gate(1, 60_000, 100);
        let upstreams = [upstream(1)];
        let place = gate.enter(client(9), first(&upstreams)).await.unwrap();
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut waiting = Vec::new();
        // Client 1 asks six times before clients 2 and 3 ask once each.
        for n in [1, 1, 1, 1, 1, 1, 2, 3] {
            let (gate, upstreams, order) = (gate.clone(), upstreams.clone(), order.clone());
            waiting.push(tokio::spawn(async move {
                let place = gate.enter(client(n), first(&upstreams)).await.unwrap();
                order.lock().unwrap().push(n);
                settle().await;
                drop(place);
            }));
            settle().await;
        }
        drop(place);
        for request in waiting {
            request.await.unwrap();
        }
        // In their turn, clients 2 and 3 pass five requests of client 1 that
        // came before them.
        assert_eq!(*order.lock().unwrap(), [1, 2, 3, 1, 1, 1, 1, 1]);
    }

    #[tokio::test]
    async fn one_client_cannot_fill_the_queue() {
        let gate = gate(1, 60_000, 10);
        let upstreams = [upstream(1)];
        let _place = gate.enter(client(9), first(&upstreams)).await.unwrap();
        let wait = |n: u8| {
            let (gate, upstreams) = (gate.clone(), upstreams.clone());
            tokio::spawn(async move { gate.enter(client(n), first(&upstreams)).await })
        };
        // Client 1 gets as many in as there are places left: five of ten.
        let mut all = Vec::new();
        for _ in 0..8 {
            all.push(wait(1));
            settle().await;
        }
        assert_eq!(gate.waiting.load(Relaxed), 5);
        assert_eq!(gate.full.load(Relaxed), 3);
        // Which leaves room for others, though less for each.
        all.push(wait(2));
        all.push(wait(3));
        settle().await;
        assert_eq!(gate.waiting.load(Relaxed), 7);
        for request in &all {
            request.abort();
        }
        settle().await;
        assert_eq!(gate.waiting.load(Relaxed), 0);
    }

    #[tokio::test]
    async fn a_place_nobody_announced_is_found() {
        // The limit rises while requests wait, as it does on a reload.
        let gate = gate(1, 60_000, 10);
        let upstreams = [upstream(1)];
        let _place = gate.enter(client(1), first(&upstreams)).await.unwrap();
        let wait = |n: u8| {
            let (gate, upstreams) = (gate.clone(), upstreams.clone());
            tokio::spawn(async move { gate.enter(client(n), first(&upstreams)).await })
        };
        let (second, third, fourth) = (wait(2), wait(3), wait(4));
        settle().await;
        gate.each.store(3, Relaxed);
        gate.look();
        // One look lets through everyone there is room for, and no more.
        let (second, third) = (second.await.unwrap(), third.await.unwrap());
        assert!(second.is_ok() && third.is_ok());
        settle().await;
        assert!(!fourth.is_finished());
        assert_eq!(gate.waiting.load(Relaxed), 1);
        fourth.abort();
    }

    #[tokio::test]
    async fn the_limit_is_kept_under_a_crowd() {
        let gate = gate(3, 60_000, 1000);
        let upstreams = [upstream(1), upstream(2)];
        let most = Arc::new(AtomicUsize::new(0));
        let mut all = Vec::new();
        for n in 0..200u8 {
            let (gate, upstreams, most) = (gate.clone(), upstreams.clone(), most.clone());
            all.push(tokio::spawn(async move {
                let place = gate.enter(client(n % 50), first(&upstreams)).await.unwrap();
                most.fetch_max(gate.busy(&place.addr), Relaxed);
                tokio::time::sleep(Duration::from_millis(2)).await;
            }));
        }
        for request in all {
            request.await.unwrap();
        }
        assert_eq!(most.load(Relaxed), 3);
        assert_eq!(gate.waiting.load(Relaxed), 0);
        assert_eq!(gate.busy(&upstream(1)) + gate.busy(&upstream(2)), 0);
    }

    /// How many places `upstream` gives out right now.
    fn places(gate: &Arc<Gate>, upstream: &PeerAddr) -> usize {
        let only = [upstream.clone()];
        let mut taken = Vec::new();
        // Each for a client of its own, which holds no more than its half.
        while let Some(Ok(place)) = gate.enter_now(client(taken.len() as u8), first(&only)) {
            taken.push(place);
        }
        taken.len()
    }

    #[tokio::test]
    async fn an_upstream_that_is_new_or_back_starts_gently() {
        let gate = gate(10, 1000, 100);
        gate.slow_ms.store(400, Relaxed);
        // Before the gate has heard of any upstream, and for those there
        // when it first does, there is nothing to hold back: the proxy
        // starting is not the upstreams starting.
        assert_eq!(places(&gate, &upstream(1)), 10);
        gate.seen(&[upstream(1)]);
        assert_eq!(places(&gate, &upstream(1)), 10);

        // One that shows up between two rounds gets one request at a time,
        // and from the round that notices it, more by the moment.
        assert_eq!(places(&gate, &upstream(2)), 1);
        gate.seen(&[upstream(1), upstream(2)]);
        assert_eq!(places(&gate, &upstream(2)), 1);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let halfway = places(&gate, &upstream(2));
        assert!((4..=8).contains(&halfway), "{halfway}");
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(places(&gate, &upstream(2)), 10);
        // The first was never held back.
        assert_eq!(places(&gate, &upstream(1)), 10);

        // One that went down and came back starts over.
        gate.seen(&[upstream(2)]);
        gate.seen(&[upstream(1), upstream(2)]);
        assert_eq!(places(&gate, &upstream(1)), 1);
        assert_eq!(places(&gate, &upstream(2)), 10);

        // With slow starts off, a new upstream gets its share at once.
        gate.slow_ms.store(0, Relaxed);
        assert_eq!(places(&gate, &upstream(3)), 10);
        gate.seen(&[upstream(1), upstream(2), upstream(3)]);
        assert_eq!(places(&gate, &upstream(3)), 10);
    }

    #[tokio::test]
    async fn a_growing_share_is_taken_up_by_those_waiting() {
        let gate = gate(4, 60_000, 100);
        // A minute while they come in, so that the share is one for as long
        // as that takes: with the 300 ms it grows over below, the second
        // of them got a place of its own where a loaded machine took a
        // tenth of a second to get to it (once in CI, 2026-12-14; with
        // that wait put in, every time).
        gate.slow_ms.store(60_000, Relaxed);
        gate.seen(&[]);
        gate.seen(&[upstream(1)]);
        let upstreams = [upstream(1)];
        let mut entering = Vec::new();
        for n in 0..4 {
            let (gate, upstreams) = (gate.clone(), upstreams.clone());
            entering.push(tokio::spawn(async move {
                let place = gate.enter(client(n), first(&upstreams)).await.unwrap();
                tokio::time::sleep(Duration::from_secs(2)).await;
                drop(place);
            }));
            settle().await;
        }
        // One got in at once, the others wait though the upstream will take
        // four when it has warmed up.
        assert_eq!(gate.busy(&upstream(1)), 1);
        assert_eq!(gate.waiting.load(Relaxed), 3);
        // Nobody leaves, and still they get in: the rounds, which come
        // once a second, find the places that have appeared.
        gate.slow_ms.store(300, Relaxed);
        tokio::time::sleep(Duration::from_millis(350)).await;
        gate.seen(&[upstream(1)]);
        settle().await;
        assert_eq!(gate.busy(&upstream(1)), 4);
        assert_eq!(gate.waiting.load(Relaxed), 0);
        for request in entering {
            request.abort();
        }
    }

    fn v6(n: u16) -> Option<IpAddr> {
        Some(IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0xdb8, 0, 0, 0, 0, 0, n,
        )))
    }

    #[tokio::test]
    async fn a_client_holds_half_of_the_places_at_most() {
        let gate = gate(2, 60_000, 100);
        let upstreams = [upstream(1), upstream(2)];
        gate.seen(&upstreams);
        // Two of the four, from two addresses of one /64.
        let mine = [
            gate.enter(v6(1), first(&upstreams)).await.unwrap(),
            gate.enter_now(v6(2), first(&upstreams)).unwrap().unwrap(),
        ];
        // A third waits, though there are places.
        assert!(gate.enter_now(v6(3), first(&upstreams)).is_none());
        // Which is this client's affair: there are places for anybody
        // else, and that is what is asked of the gate.
        let any = |free: &dyn Fn(&PeerAddr) -> bool| upstreams.iter().any(free);
        assert!(!gate.crowded(any));
        let third = {
            let (gate, upstreams) = (gate.clone(), upstreams.clone());
            tokio::spawn(async move { gate.enter(v6(3), first(&upstreams)).await })
        };
        settle().await;
        assert!(!third.is_finished());
        // Nor is its waiting: it waits for a place of its own.
        assert!(!gate.crowded(any));
        // Others get the places it waits beside, though it waits ahead of them.
        let others = [
            gate.enter(client(1), first(&upstreams)).await.unwrap(),
            gate.enter(client(2), first(&upstreams)).await.unwrap(),
        ];
        assert!(!third.is_finished());
        // Now there is none for anybody.
        assert!(gate.crowded(any));
        // When one of the others' ends, the place is not the waiting client's
        // either; when one of its own ends, it is.
        drop(others);
        settle().await;
        assert!(!third.is_finished());
        let [first_of_mine, _second] = mine;
        drop(first_of_mine);
        let third = third.await.unwrap().unwrap();
        assert_eq!(third.client, v6(0).map(crate::security::subject));
        assert_eq!(gate.waiting.load(Relaxed), 0);
    }

    #[tokio::test]
    async fn the_lines_are_by_network() {
        let gate = gate(1, 60_000, 4);
        let upstreams = [upstream(1)];
        let _place = gate.enter(client(9), first(&upstreams)).await.unwrap();
        // Half of the queue is the most one client may fill, whatever
        // addresses of its /64 it sends from.
        let mut waiting = Vec::new();
        for n in 1..=2 {
            let (gate, upstreams) = (gate.clone(), upstreams.clone());
            waiting.push(tokio::spawn(async move {
                gate.enter(v6(n), first(&upstreams)).await
            }));
            settle().await;
        }
        assert_eq!(gate.waiting.load(Relaxed), 2);
        let refused = gate.enter(v6(3), first(&upstreams)).await;
        assert_eq!(refused.err(), Some(Refused::Full));
        for request in waiting {
            request.abort();
        }
    }

    #[tokio::test]
    async fn a_reload_keeps_the_gate_of_a_route() {
        let limit = |each| Limit {
            each,
            wait: 30,
            waiting: 100,
            slow_start: 10,
        };
        let before = of("gate.test|/ws/*|", "gate.test", "/ws/*", limit(1));
        let place = before.enter(client(1), first(&[upstream(1)])).await;
        let after = of("gate.test|/ws/*|", "gate.test", "/ws/*", limit(2));
        assert!(Arc::ptr_eq(&before, &after));
        assert_eq!(after.busy(&upstream(1)), 1);
        assert_eq!(after.each.load(Relaxed), 2);
        drop(place);
    }

    /// A route by a pattern is named by it, and a pattern may hold a bar,
    /// a quote or a backslash: the metrics have it whole, and escaped.
    #[test]
    fn a_route_by_a_pattern_is_named_whole_in_the_metrics() {
        let limit = Limit {
            each: 1,
            wait: 30,
            waiting: 100,
            slow_start: 0,
        };
        let name = |pattern: &str| format!("~{pattern}");
        let php = name(r"\.(php|phtml)$");
        let quoted = name(r#"^/say/"hi"$"#);
        let _kept = [
            of(&format!("named.test|{php}|-"), "named.test", &php, limit),
            of(
                &format!("named.test|{quoted}|-"),
                "named.test",
                &quoted,
                limit,
            ),
        ];
        let mut out = String::new();
        render(&mut out);
        for line in [
            r#"porten_queue_waiting{site="named.test",route="~\\.(php|phtml)$"} 0"#,
            r#"porten_queue_waiting{site="named.test",route="~^/say/\"hi\"$"} 0"#,
            r#"porten_queue_refused_total{site="named.test",route="~\\.(php|phtml)$",reason="full"} 0"#,
        ] {
            assert!(out.lines().any(|has| has == line), "{line}\n{out}");
        }
    }

    fn addr(n: u8) -> IpAddr {
        client(n).unwrap()
    }

    /// Makes a client a regular of the gate's.
    fn regular(gate: &Gate, n: u8) {
        gate.with(|inner| {
            inner
                .regulars
                .known
                .insert(addr(n), Regular::new(Instant::now()));
        });
    }

    /// A request of a client's, waiting for a place or given one.
    fn wait(
        gate: &Arc<Gate>,
        upstreams: &[PeerAddr],
        n: u8,
    ) -> tokio::task::JoinHandle<Result<Place, Refused>> {
        wait_as(gate, upstreams, client(n).into())
    }

    fn wait_as(
        gate: &Arc<Gate>,
        upstreams: &[PeerAddr],
        who: Who,
    ) -> tokio::task::JoinHandle<Result<Place, Refused>> {
        let (gate, upstreams) = (gate.clone(), upstreams.to_vec());
        tokio::spawn(async move { gate.enter(who, first(&upstreams)).await })
    }

    fn exempt(n: u8) -> Who {
        Who {
            passed: false,
            client: client(n),
            exempt: true,
            known: false,
        }
    }

    /// One whose browser did the task of a site under attack.
    fn passed(n: u8) -> Who {
        Who {
            passed: true,
            ..client(n).into()
        }
    }

    /// Nothing waits, and nothing is counted as if it did.
    fn empty(gate: &Gate) {
        gate.with(|inner| {
            assert_eq!((inner.waiting, inner.woken, inner.crowd), (0, 0, 0));
            assert_eq!(inner.waiting_as, [0; RANKS]);
            assert!(inner.put_out.is_empty() && inner.looking.is_empty());
        });
    }

    #[test]
    fn a_client_that_comes_back_is_a_regular() {
        let mut regulars = Regulars::default();
        let t = Instant::now();
        let (once, twice, hasty) = (addr(1), addr(2), addr(3));
        regulars.note(once, t);
        regulars.note(twice, t);
        regulars.note(hasty, t);
        regulars.note(hasty, t + AGAIN / 2);
        regulars.note(twice, t + AGAIN);
        let then = t + AGAIN;
        assert!(regulars.known.contains_key(&twice));
        assert!(!regulars.known.contains_key(&once));
        assert!(!regulars.known.contains_key(&hasty));
        // The time is counted from when it was first seen.
        regulars.note(hasty, then);
        assert!(regulars.known.contains_key(&hasty));
        assert!(regulars.ahead(twice, then));
        assert!(!regulars.ahead(once, then));
        // It is one for a day after it last came, and that is counted also
        // when it comes while others wait.
        assert!(!regulars.ahead(twice, then + FORGOTTEN));
        assert!(regulars.came(twice, then + FORGOTTEN / 2));
        assert!(regulars.ahead(twice, then + FORGOTTEN));
        assert!(!regulars.came(once, then));
        // One that logged in is one at once.
        regulars.vouch(once, then);
        assert!(regulars.ahead(once, then));
    }

    /// A regular has so many requests ahead of the rest at once, and one
    /// more with each second.
    #[test]
    fn a_regular_goes_ahead_at_the_pace_of_a_person() {
        let mut regulars = Regulars::default();
        let t = Instant::now();
        regulars.vouch(addr(1), t);
        let mut ahead = |at: Instant| {
            let ahead = regulars.ahead(addr(1), at);
            if ahead {
                regulars.went_ahead(addr(1), at);
            }
            ahead
        };
        assert!((0..AHEAD_AT_ONCE).all(|_| ahead(t)));
        assert!(!ahead(t));
        assert!(!ahead(t + AHEAD_EVERY / 2));
        assert!(ahead(t + AHEAD_EVERY));
        assert!(!ahead(t + AHEAD_EVERY));
        // What it did not use is not saved up beyond that.
        let later = t + AHEAD_EVERY * 1000;
        assert!((0..AHEAD_AT_ONCE).all(|_| ahead(later)));
        assert!(!ahead(later));
    }

    /// Addresses that each ask once, or a few times in a row, are no
    /// regulars, however many they are, and the regulars there are stay.
    #[test]
    fn a_flood_of_addresses_makes_no_regular_and_pushes_none_out() {
        let mut regulars = Regulars::default();
        let t = Instant::now();
        regulars.note(addr(1), t);
        regulars.note(addr(1), t + AGAIN);
        for n in 0..4 * SEEN_ONCE as u32 {
            let flood = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n));
            regulars.note(flood, t + AGAIN);
            regulars.note(flood, t + AGAIN + Duration::from_secs(1));
        }
        assert_eq!(regulars.known.len(), 1);
        assert!(regulars.known.contains_key(&addr(1)));
        assert!(regulars.once.iter().all(|round| round.len() <= SEEN_ONCE));
    }

    #[test]
    fn a_full_table_of_regulars_lets_go_of_those_that_stayed_away() {
        let mut regulars = Regulars::default();
        let t = Instant::now();
        for n in 0..REGULARS as u32 {
            let one = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n));
            regulars.known.insert(one, Regular::new(t));
        }
        // They were all here a minute ago: there is no room for another.
        let soon = t + Duration::from_secs(60);
        regulars.admit(addr(1), soon);
        assert!(!regulars.known.contains_key(&addr(1)));
        assert_eq!(regulars.known.len(), REGULARS);
        // The next that asks within the minute does not have the table
        // gone through again.
        regulars.admit(addr(2), soon + Duration::from_secs(30));
        assert_eq!(regulars.shrunk, Some(soon));
        // Nor is one whose browser did a task: none goes for it.
        regulars.pass(addr(4), soon);
        assert!(!regulars.ahead(addr(4), soon));
        assert_eq!(regulars.known.len(), REGULARS);
        // One that logged in is let in all the same, for one of the others.
        regulars.vouch(addr(3), soon);
        assert!(regulars.ahead(addr(3), soon));
        assert_eq!(regulars.known.len(), REGULARS);
        // An hour later there is room.
        let later = t + Duration::from_secs(3700);
        regulars.admit(addr(1), later);
        assert!(regulars.known.contains_key(&addr(1)));
        assert!(regulars.known.len() <= 2);
    }

    /// Whoever is given a place while the queue is in use, or just after,
    /// is not noted: a flood that fills the queue makes no regulars.
    #[tokio::test]
    async fn nobody_is_noted_while_requests_wait() {
        let gate = gate(1, 60_000, 10);
        let upstreams = [upstream(1)];
        drop(gate.enter(client(1), first(&upstreams)).await.unwrap());
        let place = gate.enter(client(2), first(&upstreams)).await.unwrap();
        // One that finds no place, and one that waits behind it.
        let (third, fourth) = (wait(&gate, &upstreams, 3), wait(&gate, &upstreams, 4));
        settle().await;
        gate.with(|inner| assert_eq!(inner.crowd, 2));
        drop(place);
        drop(third.await.unwrap().unwrap());
        drop(fourth.await.unwrap().unwrap());
        drop(gate.enter(client(5), first(&upstreams)).await.unwrap());
        gate.with(|inner| {
            let seen = |n| inner.regulars.once.iter().any(|r| r.contains_key(&addr(n)));
            assert!(seen(1) && seen(2));
            assert!(!seen(3) && !seen(4) && !seen(5));
        });
        empty(&gate);
    }

    /// A client that holds its half of the places and waits for one of its
    /// own to end is no sign of a crowd: others are noted meanwhile, as is
    /// the request that waited.
    #[tokio::test]
    async fn one_that_waits_for_a_place_of_its_own_disturbs_nobody() {
        let gate = gate(2, 60_000, 10);
        let upstreams = [upstream(1)];
        gate.seen(&upstreams);
        let place = gate.enter(client(1), first(&upstreams)).await.unwrap();
        let own = wait(&gate, &upstreams, 1);
        settle().await;
        assert_eq!(gate.waiting.load(Relaxed), 1);
        // Behind it in the queue for a moment, with a place free.
        drop(gate.enter(client(2), first(&upstreams)).await.unwrap());
        drop(place);
        drop(own.await.unwrap().unwrap());
        gate.with(|inner| {
            assert!(inner.unquiet.is_none());
            let seen = |n| inner.regulars.once.iter().any(|r| r.contains_key(&addr(n)));
            assert!(seen(1) && seen(2));
        });
        empty(&gate);
    }

    /// An upstream that is given no requests (`weight 0`) has places that
    /// are nobody's. A request that waits beside it waits for others, with
    /// the standing it has, however often it looks.
    #[tokio::test]
    async fn a_place_that_is_nobodys_is_no_place() {
        let gate = gate(1, 60_000, 10);
        let (used, unused) = (upstream(1), upstream(2));
        gate.seen(&[used.clone(), unused]);
        let only = [used];
        regular(&gate, 7);
        let place = gate.enter(client(9), first(&only)).await.unwrap();
        let (known, rest) = (wait(&gate, &only, 7), wait(&gate, &only, 1));
        settle().await;
        for _ in 0..3 {
            gate.look();
            settle().await;
        }
        gate.with(|inner| {
            assert_eq!(inner.waiting_as, [0, 1, 1]);
            assert_eq!(inner.crowd, 2);
            assert!(inner.unquiet.is_some());
        });
        drop(place);
        drop(known.await.unwrap().unwrap());
        drop(rest.await.unwrap().unwrap());
        gate.with(|inner| {
            let seen = |n| inner.regulars.once.iter().any(|r| r.contains_key(&addr(n)));
            assert!(!seen(1));
        });
        empty(&gate);
    }

    /// A place that comes free goes to a client the site exempts, then to
    /// a regular, then to the rest, whoever came first.
    #[tokio::test]
    async fn those_the_route_knows_go_first() {
        let gate = gate(1, 60_000, 100);
        let upstreams = [upstream(1)];
        regular(&gate, 7);
        let place = gate.enter(client(9), first(&upstreams)).await.unwrap();
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut waiting = Vec::new();
        for who in [
            client(1).into(),
            client(2).into(),
            client(3).into(),
            client(7).into(),
            // The queue is in use, and still this one is known: by the
            // task its browser did, not by having been given a place.
            passed(5),
            exempt(8),
        ] {
            let (gate, upstreams, order) = (gate.clone(), upstreams.clone(), order.clone());
            waiting.push(tokio::spawn(async move {
                let place = gate.enter(who, first(&upstreams)).await.unwrap();
                order.lock().unwrap().push(who.client);
                settle().await;
                drop(place);
            }));
            settle().await;
        }
        drop(place);
        for request in waiting {
            request.await.unwrap();
        }
        assert_eq!(*order.lock().unwrap(), [8, 7, 5, 1, 2, 3].map(client));
        empty(&gate);
    }

    /// Of the places that come free, one in four is the rest's when they
    /// wait, however many of those the route knows wait as well.
    #[tokio::test]
    async fn the_rest_have_one_place_in_four() {
        let gate = gate(1, 60_000, 100);
        let upstreams = [upstream(1)];
        let place = gate.enter(client(9), first(&upstreams)).await.unwrap();
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut waiting = Vec::new();
        for n in [1, 2, 11, 12, 13, 14, 15, 16, 17, 18] {
            if n > 10 {
                regular(&gate, n);
            }
            let (gate, upstreams, order) = (gate.clone(), upstreams.clone(), order.clone());
            waiting.push(tokio::spawn(async move {
                let place = gate.enter(client(n), first(&upstreams)).await.unwrap();
                order.lock().unwrap().push(n);
                settle().await;
                drop(place);
            }));
            settle().await;
        }
        drop(place);
        for request in waiting {
            request.await.unwrap();
        }
        assert_eq!(
            *order.lock().unwrap(),
            [11, 12, 13, 1, 14, 15, 16, 2, 17, 18]
        );
        empty(&gate);
    }

    /// What a regular asks beyond a person's pace waits with the rest, and
    /// takes turns with them.
    #[tokio::test]
    async fn a_regular_that_asks_without_end_waits_with_the_rest() {
        let gate = gate(1, 60_000, 100);
        let upstreams = [upstream(1)];
        regular(&gate, 7);
        let _place = gate.enter(client(9), first(&upstreams)).await.unwrap();
        let mut waiting = Vec::new();
        for _ in 0..AHEAD_AT_ONCE + 5 {
            waiting.push(wait(&gate, &upstreams, 7));
            settle().await;
        }
        gate.with(|inner| assert_eq!(inner.waiting_as, [0, 8, 5]));
        for request in waiting {
            request.abort();
            let _ = request.await;
        }
        empty(&gate);
    }

    /// A queue that is full of the rest is not full for a regular: the
    /// newest of the rest makes way. One that is full of regulars is.
    #[tokio::test]
    async fn a_full_queue_makes_room_for_those_the_route_knows() {
        let gate = gate(1, 60_000, 2);
        let upstreams = [upstream(1)];
        for n in [5, 6, 7] {
            regular(&gate, n);
        }
        let place = gate.enter(client(9), first(&upstreams)).await.unwrap();
        let older = wait(&gate, &upstreams, 1);
        settle().await;
        let newer = wait(&gate, &upstreams, 2);
        settle().await;
        assert_eq!(
            wait(&gate, &upstreams, 3).await.unwrap().err(),
            Some(Refused::Full)
        );
        // A look that finds no place moves the older one's turn behind the
        // newer one's. It is the older one still.
        gate.look();
        settle().await;
        gate.with(|inner| assert_eq!(inner.turns[REST], [client(2), client(1)]));
        let known = wait(&gate, &upstreams, 7);
        settle().await;
        assert_eq!(newer.await.unwrap().err(), Some(Refused::MadeWay));
        assert_eq!(gate.waiting.load(Relaxed), 2);
        let other = wait(&gate, &upstreams, 6);
        settle().await;
        assert_eq!(older.await.unwrap().err(), Some(Refused::MadeWay));
        assert_eq!(gate.made_way.load(Relaxed), 2);
        assert_eq!(
            wait(&gate, &upstreams, 5).await.unwrap().err(),
            Some(Refused::Full)
        );
        assert_eq!(gate.waiting.load(Relaxed), 2);
        drop(place);
        drop(known.await.unwrap().unwrap());
        drop(other.await.unwrap().unwrap());
        empty(&gate);
    }

    /// A quarter of the queue is the rest's: those the route knows put the
    /// rest out of the other three, and no further.
    #[tokio::test]
    async fn the_rest_keep_a_part_of_a_full_queue() {
        let gate = gate(1, 60_000, 8);
        let upstreams = [upstream(1)];
        let _place = gate.enter(client(9), first(&upstreams)).await.unwrap();
        let mut rest = Vec::new();
        for n in 1..=8 {
            rest.push(wait(&gate, &upstreams, n));
            settle().await;
        }
        let full = |n: u8| {
            let request = wait(&gate, &upstreams, n);
            async move { assert_eq!(request.await.unwrap().err(), Some(Refused::Full)) }
        };
        full(20).await;
        let mut known = Vec::new();
        for n in 31..=36 {
            regular(&gate, n);
            known.push(wait(&gate, &upstreams, n));
            settle().await;
        }
        // The six that came last made way.
        for gone in rest.drain(2..) {
            assert_eq!(gone.await.unwrap().err(), Some(Refused::MadeWay));
        }
        gate.with(|inner| assert_eq!(inner.waiting_as, [0, 6, 2]));
        regular(&gate, 37);
        full(37).await;
        // For one the site exempts, a regular makes way, not the rest.
        let own = wait_as(&gate, &upstreams, exempt(40));
        settle().await;
        let newest = known.pop().unwrap();
        assert_eq!(newest.await.unwrap().err(), Some(Refused::MadeWay));
        gate.with(|inner| {
            assert_eq!(inner.waiting_as, [1, 5, 2]);
            assert_eq!(inner.waiting, 8);
        });
        assert_eq!(gate.made_way.load(Relaxed), 7);
        assert_eq!(gate.full.load(Relaxed), 2);
        for waiting in rest.into_iter().chain(known).chain([own]) {
            waiting.abort();
            let _ = waiting.await;
        }
        empty(&gate);
    }

    /// With none of the rest waiting, those the route knows have all of
    /// the queue: a site where everybody logs in has no smaller one. The
    /// rest that come then have their part of it from them.
    #[tokio::test]
    async fn the_rest_have_their_part_of_a_queue_that_others_fill() {
        let gate = gate(1, 60_000, 8);
        let upstreams = [upstream(1)];
        let _place = gate.enter(client(9), first(&upstreams)).await.unwrap();
        let mut known = Vec::new();
        for n in 31..=38 {
            regular(&gate, n);
            known.push(wait(&gate, &upstreams, n));
            settle().await;
        }
        gate.with(|inner| assert_eq!(inner.waiting_as, [0, 8, 0]));
        // One more is refused, however often it tries, and has none of its
        // requests ahead counted for that.
        regular(&gate, 39);
        for _ in 0..2 * AHEAD_AT_ONCE {
            let more = wait(&gate, &upstreams, 39);
            assert_eq!(more.await.unwrap().err(), Some(Refused::Full));
        }
        gate.with(|inner| assert!(inner.regulars.ahead(addr(39), Instant::now())));
        let mut rest = vec![wait(&gate, &upstreams, 1)];
        settle().await;
        rest.push(wait(&gate, &upstreams, 2));
        settle().await;
        for gone in known.drain(6..).rev() {
            assert_eq!(gone.await.unwrap().err(), Some(Refused::MadeWay));
        }
        let third = wait(&gate, &upstreams, 3);
        assert_eq!(third.await.unwrap().err(), Some(Refused::Full));
        gate.with(|inner| assert_eq!(inner.waiting_as, [0, 6, 2]));
        for waiting in rest.into_iter().chain(known) {
            waiting.abort();
            let _ = waiting.await;
        }
        empty(&gate);
    }

    /// Also from those the site exempts, where they fill the queue.
    #[tokio::test]
    async fn the_rest_have_their_part_from_whoever_fills_the_queue() {
        let gate = gate(1, 60_000, 4);
        let upstreams = [upstream(1)];
        let _place = gate.enter(client(9), first(&upstreams)).await.unwrap();
        let mut own = Vec::new();
        for n in 41..=44 {
            own.push(wait_as(&gate, &upstreams, exempt(n)));
            settle().await;
        }
        let rest = wait(&gate, &upstreams, 1);
        settle().await;
        let newest = own.pop().unwrap();
        assert_eq!(newest.await.unwrap().err(), Some(Refused::MadeWay));
        let second = wait(&gate, &upstreams, 2);
        assert_eq!(second.await.unwrap().err(), Some(Refused::Full));
        gate.with(|inner| assert_eq!(inner.waiting_as, [3, 0, 1]));
        for waiting in own.into_iter().chain([rest]) {
            waiting.abort();
            let _ = waiting.await;
        }
        empty(&gate);
    }

    /// One with standing that gives up, or whose client leaves, is taken
    /// out of the line it waited in.
    #[tokio::test]
    async fn one_with_standing_that_leaves_is_counted_no_more() {
        let gate = gate(1, 2000, 10);
        let upstreams = [upstream(1)];
        regular(&gate, 7);
        let place = gate.enter(client(9), first(&upstreams)).await.unwrap();
        let known = wait(&gate, &upstreams, 7);
        let own = wait_as(&gate, &upstreams, exempt(8));
        let rest = wait(&gate, &upstreams, 1);
        settle().await;
        gate.with(|inner| assert_eq!(inner.waiting_as, [1, 1, 1]));
        own.abort();
        assert!(own.await.is_err_and(|gone| gone.is_cancelled()));
        gate.with(|inner| assert_eq!(inner.waiting_as, [0, 1, 1]));
        assert_eq!(known.await.unwrap().err(), Some(Refused::TimedOut));
        assert_eq!(rest.await.unwrap().err(), Some(Refused::TimedOut));
        empty(&gate);
        drop(place);
        drop(gate.enter(client(7), first(&upstreams)).await.unwrap());
    }

    /// A regular that is told of a place and may not take it, because the
    /// upstream that has it failed the request a moment ago, does not keep
    /// the place from the rest, and keeps its standing.
    #[tokio::test]
    async fn one_with_standing_that_may_not_take_the_place_lets_the_rest_have_it() {
        let gate = gate(1, 60_000, 10);
        let (good, failed) = (upstream(1), upstream(2));
        let both = [good.clone(), failed.clone()];
        gate.seen(&both);
        regular(&gate, 7);
        let held = gate.enter(client(8), first(&both)).await.unwrap();
        let place = gate.enter(client(9), first(&both)).await.unwrap();
        assert_eq!((&held.addr, &place.addr), (&good, &failed));
        let known = wait(&gate, std::slice::from_ref(&good), 7);
        settle().await;
        let rest = wait(&gate, &both, 1);
        settle().await;
        // The place is announced to the regular, which goes first, and
        // from it to the other.
        drop(place);
        let other = rest.await.unwrap().unwrap();
        assert_eq!(other.addr, failed);
        settle().await;
        gate.with(|inner| assert_eq!(inner.waiting_as, [0, 1, 0]));
        drop(held);
        assert_eq!(known.await.unwrap().unwrap().addr, good);
        empty(&gate);
    }

    /// One that was told to look is of the queue until it has looked: a
    /// request that comes in that moment finds no room that is not there.
    #[tokio::test]
    async fn one_that_looks_keeps_its_place_in_the_queue() {
        let gate = gate(1, 60_000, 1);
        let upstreams = [upstream(1)];
        let place = gate.enter(client(9), first(&upstreams)).await.unwrap();
        let waits = wait(&gate, &upstreams, 1);
        settle().await;
        // The look that comes once a second, and another request before
        // the one that was told has looked.
        gate.look();
        gate.with(|inner| assert_eq!((inner.waiting, inner.woken), (0, 1)));
        let late = gate.enter(client(2), first(&upstreams));
        tokio::pin!(late);
        let refused = std::future::poll_fn(|cx| {
            let full = matches!(
                late.as_mut().poll(cx),
                std::task::Poll::Ready(Err(Refused::Full))
            );
            std::task::Poll::Ready(full)
        });
        assert!(refused.await);
        settle().await;
        gate.with(|inner| assert_eq!((inner.waiting, inner.woken), (1, 0)));
        // One that was told that a place is free takes it, and what it
        // had of the queue is there for the next at once.
        drop(place);
        gate.with(|inner| assert_eq!((inner.waiting, inner.woken), (0, 1)));
        let next = gate.enter(client(3), first(&upstreams));
        tokio::pin!(next);
        let joined =
            std::future::poll_fn(|cx| std::task::Poll::Ready(next.as_mut().poll(cx).is_pending()));
        assert!(joined.await);
        let place = waits.await.unwrap().unwrap();
        gate.with(|inner| assert_eq!((inner.waiting, inner.woken), (1, 0)));
        drop(place);
        drop(next.await.unwrap());
        empty(&gate);
    }

    /// A request that is put out of the queue in the moment its client
    /// leaves is taken out of the counts once, not twice.
    #[tokio::test]
    async fn one_put_out_as_its_client_left_is_counted_once() {
        let gate = gate(1, 60_000, 1);
        let upstreams = [upstream(1)];
        regular(&gate, 7);
        let place = gate.enter(client(9), first(&upstreams)).await.unwrap();
        let rest = wait(&gate, &upstreams, 1);
        settle().await;
        // The regular joins, which puts the other out; and the other is
        // gone before it has heard of it.
        let known = gate.enter(client(7), first(&upstreams));
        tokio::pin!(known);
        let joined =
            std::future::poll_fn(|cx| std::task::Poll::Ready(known.as_mut().poll(cx).is_pending()));
        assert!(joined.await);
        rest.abort();
        assert!(rest.await.is_err_and(|gone| gone.is_cancelled()));
        gate.with(|inner| {
            assert_eq!((inner.waiting, inner.woken, inner.crowd), (1, 0, 1));
            assert!(inner.put_out.is_empty());
        });
        drop(place);
        drop(known.await.unwrap());
        empty(&gate);
    }
}
