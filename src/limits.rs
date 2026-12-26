//! Limits the system puts on the proxy, and staying inside them.
//!
//! To the system every connection is an open file, and a process may have
//! only so many. One that has used them all can accept nothing: not a
//! request, and not the health check that would say it is alive. So the
//! proxy works out from the limit how many connections it has room for,
//! keeping some files back for everything else it opens, and stops there
//! instead:
//!
//! - HAProxy derives its connection limit from the open files limit in the
//!   same way, Redis keeps 32 files back, and PostgreSQL keeps connections
//!   back for its administrator.
//! - When there is no room, connections that have had nothing asked on them
//!   for a couple of seconds are closed to make some, the longest idle
//!   first, as nginx does.
//! - Only then is a new connection turned away, by closing it.
//!
//! A connection is a file from the moment it is accepted, which over TLS is
//! before its handshake, and a client can stop there: connect, and say
//! nothing. So a handshake is counted from the accept, may take only so
//! long, and only so many are under way at once. When that many are, or
//! there is no room, the one that has been under way longest is given up
//! for the new one, if it has been for a second or more: a client that
//! means it is done in a few round trips. nginx closes connections that
//! have sent nothing yet in the same way.

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering::{Relaxed, SeqCst};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, Weak};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use nix::sys::resource::{Resource, getrlimit, setrlimit};
use porten_base::apps::ServerApp;
use porten_base::protocols::{ALPN, Stream};
use porten_base::server::ShutdownWatch;
use porten_base::services::listening::{Admission, Admitted, GiveUp};
use tokio::sync::Notify;
use tokio::time::Instant;

/// The most macOS lets a process have, whatever the limit it reports.
const MOST_ON_MACOS: libc::rlim_t = 10_240;

/// Lets the proxy have as many files open as it is allowed, and returns that
/// number, or 0 if it cannot be told. Every connection is one, and a proxied
/// request holds two, so the 1,024 a process is usually started with is used
/// up by some 500 WebSockets.
pub fn open_files() -> u64 {
    let files = raise();
    OPEN_FILES.store(files, Relaxed);
    files
}

fn raise() -> u64 {
    let Ok((before, most)) = getrlimit(Resource::RLIMIT_NOFILE) else {
        return 0;
    };
    for wanted in [most, most.min(MOST_ON_MACOS)] {
        if wanted > before && setrlimit(Resource::RLIMIT_NOFILE, wanted, most).is_ok() {
            log::info!("open files limit raised from {before} to {wanted}");
            return wide(wanted);
        }
    }
    wide(before)
}

/// The open files limit as `open_files` left it, for `/metrics`: 0 until
/// then, or where it cannot be told.
pub static OPEN_FILES: AtomicU64 = AtomicU64::new(0);

/// Whether an open files limit of `files` is few for a proxy, and worth a
/// warning: below 65,536, room for some 30,000 connections. 4,096 is where
/// the kernel starts every process, and what a container is left with when
/// the service that runs its runtime does not raise it, as on a node where
/// k3s or containerd is started by OpenRC. On macOS no more than 10,240 can
/// be had, so there is nothing to tell.
pub fn few(files: u64) -> bool {
    !cfg!(target_os = "macos") && files != 0 && files < 65_536
}

/// A limit as the C library has it, which is 32 bits wide on 32-bit ARM.
#[allow(clippy::useless_conversion)]
fn wide(limit: libc::rlim_t) -> u64 {
    limit.into()
}

/// Files kept back from connections for whatever else the proxy opens: its
/// log, the admin port and those asking it for health and metrics, health
/// checks, name lookups, certificates.
const KEPT_BACK: u64 = 64;

/// Files a worker has open for itself, whatever it serves: the event queues
/// and wake-ups of its runtimes and its end of the signals. Counted on a
/// running proxy, not reasoned out: an idle one holds eight more for every
/// worker, besides what the worker listens on.
const OWN: u64 = 8;

/// How the files the proxy may have open are shared out.
#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    /// Connections to upstreams that each worker keeps open between
    /// requests.
    pub pool: usize,
    /// Files that connections may take up. A proxied connection takes two.
    pub room: usize,
}

/// Shares out `files` among `workers` that each listen on `listeners`
/// ports, with `others` of them kept back for what else is turned on. With
/// no limit known, there is none to stay inside.
pub fn plan(files: u64, workers: usize, listeners: usize, others: u64) -> Plan {
    if files == 0 || files > 1 << 40 {
        return Plan {
            pool: 128,
            room: usize::MAX,
        };
    }
    let workers = workers.max(1) as u64;
    // Idle connections to upstreams are files too. 128 for each worker is
    // Pingora's number, and too many of a small allowance.
    let pool = (files / (8 * workers)).clamp(4, 128);
    // What the proxy has open whatever happens, and what it keeps open to
    // upstreams if it can.
    let own = KEPT_BACK + others + workers * (OWN + listeners as u64);
    let kept = own + workers * pool;
    // With very few files what is kept back would be most of them. Then a
    // quarter of the files is for connections, at the cost of those kept
    // to upstreams, but never more than the proxy's own files leave.
    let least = (files / 4).min(files.saturating_sub(own)).max(1);
    let room = files.saturating_sub(kept).max(least);
    Plan {
        pool: pool as usize,
        room: room as usize,
    }
}

/// Whom files are asked for. Where the room is nearly used up, what is
/// left of it is for what was begun: nginx stops taking connections when
/// an eighth of a worker's are left, Varnish keeps threads back for each
/// kind of work in the order it was begun in, HAProxy its last buffers for
/// what is on its way out. None of them goes by who the client is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum For {
    /// A connection that comes in, or what it takes once its handshake is
    /// over: nothing was asked on it yet.
    Connection,
    /// A request on a connection that is open, for its upstream.
    Request,
}

/// The files connections may take up, and how many they do.
pub struct Room {
    most: AtomicUsize,
    used: AtomicUsize,
    /// Connections turned away for want of room.
    pub refused: AtomicU64,
    /// Requests on open connections refused for want of room.
    pub requests_refused: AtomicU64,
    /// Idle connections closed to make room.
    pub made_room: AtomicU64,
    /// When the log last said that connections are turned away.
    said: AtomicU64,
    /// When the log last said that requests are refused.
    said_of_requests: AtomicU64,
    /// Requests that wait for a file, and what tells the one that has
    /// waited longest that a file was given back.
    waiting: AtomicUsize,
    freed: Notify,
}

/// How much of the room only requests on open connections may take: a
/// sixteenth. A connection that came in and got its place is of use only
/// if what is asked on it can be passed on, and a client that keeps
/// connections open without asking anything takes none of this.
fn kept_for_requests(most: usize) -> usize {
    match most {
        usize::MAX => 0,
        most => most / 16,
    }
}

/// How long a request waits for a file, in its turn, before it is refused.
/// Its client is told to ask again, which browsers do at once and without
/// a word: the wait is for the moment in which other requests end.
const IN_TURN: Duration = Duration::from_millis(250);

/// The room of this process.
pub static ROOM: Room = Room::new(usize::MAX);

/// Files taken out of the room, given back when this is dropped.
pub struct Held<'a> {
    room: &'a Room,
    files: usize,
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        // Given back, and then a look at who waits; who waits says so, and
        // then looks at what there is. In that order, and each step seen
        // by the other side (SeqCst), one of the two sees the other.
        self.room.used.fetch_sub(self.files, SeqCst);
        // One request is told for each file: each takes one.
        for _ in 0..self.files.min(self.room.waiting.load(SeqCst)) {
            self.room.freed.notify_one();
        }
    }
}

impl Room {
    pub const fn new(most: usize) -> Room {
        Room {
            most: AtomicUsize::new(most),
            used: AtomicUsize::new(0),
            refused: AtomicU64::new(0),
            requests_refused: AtomicU64::new(0),
            made_room: AtomicU64::new(0),
            said: AtomicU64::new(0),
            said_of_requests: AtomicU64::new(0),
            waiting: AtomicUsize::new(0),
            freed: Notify::const_new(),
        }
    }

    pub fn set(&self, most: usize) {
        self.most.store(most, Relaxed);
    }

    /// How many files connections may take up at the most.
    pub fn most(&self) -> usize {
        self.most.load(Relaxed)
    }

    /// How much of the room is taken, from 0 to 1.
    pub fn used(&self) -> f64 {
        match self.most.load(Relaxed) {
            usize::MAX | 0 => 0.0,
            most => self.used.load(Relaxed) as f64 / most as f64,
        }
    }

    /// How many files connections hold now.
    pub fn files(&self) -> usize {
        self.used.load(Relaxed)
    }

    fn take(&self, files: usize, whom: For) -> Option<Held<'_>> {
        let most = self.most.load(Relaxed);
        let most = match whom {
            For::Connection => most - kept_for_requests(most),
            For::Request => most,
        };
        // Counted only if they are there: counted first and taken back,
        // the room would look full for a moment to a request that was
        // just told of a file.
        let mut used = self.used.load(SeqCst);
        loop {
            let with = used.checked_add(files).filter(|with| *with <= most)?;
            match (self.used).compare_exchange_weak(used, with, SeqCst, SeqCst) {
                Ok(_) => return Some(Held { room: self, files }),
                Err(now) => used = now,
            }
        }
    }

    /// Takes one file out of the room if there is one left, and waits for
    /// nothing: for what has nobody to keep waiting, such as a datagram.
    pub fn take_one(&'static self) -> Option<Held<'static>> {
        self.take(1, For::Connection)
    }

    /// Takes the file for a request's upstream if there is one left and
    /// no request waits for one, and waits for nothing.
    pub fn take_for_request(&self) -> Option<Held<'_>> {
        if self.waiting.load(SeqCst) > 0 {
            return None;
        }
        self.take(1, For::Request)
    }

    /// Counts `files` that are open already, whatever room there is: a
    /// connection that left Pingora's hands and goes on, or one that came
    /// from the proxy before this one.
    pub fn hold(&'static self, files: usize) -> Held<'static> {
        self.used.fetch_add(files, SeqCst);
        Held { room: self, files }
    }

    /// Counts a connection that was turned away, and says so once every
    /// ten seconds at most, however many there are.
    fn refuse(&self, why: &str) {
        let refused = self.refused.fetch_add(1, Relaxed) + 1;
        if !Self::say(&self.said) {
            return;
        }
        match why == NO_PLACE {
            // More files would not have made a place for this one.
            true => log::warn!("{refused} connections turned away so far: {why}"),
            false => log::warn!(
                "no room for more connections, {refused} turned away so far: {why}; {} files are for connections, and a proxied one takes two",
                self.most.load(Relaxed)
            ),
        }
    }

    /// Counts a request that was refused on a connection that stays open,
    /// and says so as often.
    fn refuse_request(&self) {
        let refused = self.requests_refused.fetch_add(1, Relaxed) + 1;
        if Self::say(&self.said_of_requests) {
            log::warn!(
                "no room for the upstream of a request, {refused} refused so far on connections that stay open: {NO_FILES}; {} files are for connections, and a request that is passed on takes one more",
                self.most.load(Relaxed)
            );
        }
    }

    /// Whether ten seconds have passed since the log last said this, as
    /// `said` has it: whoever is told so says it.
    fn say(said: &AtomicU64) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let last = said.load(Relaxed);
        now >= last + 10 && said.compare_exchange(last, now, Relaxed, Relaxed).is_ok()
    }

    /// Asks connections to go, to make room for `files`, and returns how
    /// many were: those that are only waited on after their answer, since
    /// nothing more is served on them, each of which gives back a file;
    /// and where they are not enough, some that are idle, and handshakes
    /// long under way.
    fn ask(&self, files: usize) -> usize {
        // What is held before a refusal is answered now, and is given
        // nothing by being held. Its files come back when it was answered,
        // which is later than they are waited for here: none is counted.
        crate::delay::ask_to_leave();
        // First what is waited on after an answer.
        let waited_on = crate::linger::ask_to_leave();
        if waited_on >= files {
            return waited_on;
        }
        let asked = ask_idle_to_leave() + ask_begun_to_leave();
        self.made_room.fetch_add(asked as u64, Relaxed);
        waited_on + asked
    }

    /// Takes `files` out of the room after others were asked to go, who
    /// get a moment to do so.
    async fn wait(&self, files: usize) -> Option<Held<'_>> {
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(1)).await;
            if let Some(held) = self.take(files, For::Connection) {
                return Some(held);
            }
        }
        self.refuse(NO_FILES);
        None
    }

    /// How many requests may wait for a file at once: each has its head in
    /// memory.
    fn most_waiting(&self) -> usize {
        (self.most.load(Relaxed) / 16).clamp(16, 1024)
    }

    /// Takes `files` out of the room for a request as soon as they are
    /// given back, after the requests that have waited longer: one that
    /// finds others waiting does not look for itself, it is told, and they
    /// are told in the order they came (`Notify` keeps it). Only so many
    /// wait, and only so long.
    async fn in_turn(&self, files: usize) -> Option<Held<'_>> {
        struct Waiting<'a>(&'a AtomicUsize);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, SeqCst);
            }
        }
        let ahead = self.waiting.fetch_add(1, SeqCst);
        let waiting = Waiting(&self.waiting);
        let mut held = None;
        if ahead < self.most_waiting() {
            let until = tokio::time::Instant::now() + IN_TURN;
            let mut look = ahead == 0;
            loop {
                // In the line before the look, so that a file given back
                // between the two is not missed.
                let freed = self.freed.notified();
                tokio::pin!(freed);
                freed.as_mut().enable();
                if look {
                    held = self.take(files, For::Request);
                }
                look = true;
                if held.is_some() {
                    break;
                }
                if tokio::time::timeout_at(until, freed).await.is_err() {
                    // A last look, for what was given back and nobody
                    // told: those ahead may all have gone.
                    held = self.take(files, For::Request);
                    break;
                }
            }
        }
        drop(waiting);
        match held {
            // What is left besides is the next one's, who did not look.
            Some(_) if self.waiting.load(SeqCst) > 0 && self.files() < self.most() => {
                self.freed.notify_one();
            }
            Some(_) => {}
            None => self.refuse_request(),
        }
        held
    }

    /// Takes `files` out of the room. If there are not that many left, idle
    /// connections are asked to go first, and get a moment to do so. A
    /// request then waits its turn for what others give back, which
    /// requests do all the time; a connection is turned away if nobody
    /// could be asked.
    pub async fn make(&self, files: usize, whom: For) -> Option<Held<'_>> {
        let waiting = self.waiting.load(SeqCst);
        // A request that finds others waiting goes behind them.
        if (whom == For::Connection || waiting == 0)
            && let Some(held) = self.take(files, whom)
        {
            return Some(held);
        }
        match whom {
            // Nobody is sent away for a request that will not wait.
            For::Request if waiting >= self.most_waiting() => {
                self.refuse_request();
                None
            }
            For::Request => {
                self.ask(files);
                self.in_turn(files).await
            }
            For::Connection if self.ask(files) == 0 => {
                self.refuse(NO_FILES);
                None
            }
            For::Connection => self.wait(files).await,
        }
    }
}

/// Why a connection is turned away when the room is used up.
const NO_FILES: &str = "the open files limit leaves no more";

/// How many files a new connection will take up.
fn files_for(stream: &Stream) -> usize {
    // An HTTP/2 connection is one file; each request on it takes another
    // for its upstream, and is counted when it arrives.
    if matches!(stream.selected_alpn_proto(), Some(ALPN::H2)) {
        return 1;
    }
    // The client's connection and the upstream's.
    2
}

/// An application that takes no more connections than there is room for.
pub struct Capped<A> {
    app: Arc<A>,
}

impl<A> Capped<A> {
    pub fn new(app: Arc<A>) -> Capped<A> {
        Capped { app }
    }
}

#[async_trait]
impl<A> ServerApp for Capped<A>
where
    A: ServerApp + Send + Sync + 'static,
{
    async fn process_new(
        self: &Arc<Self>,
        stream: Stream,
        shutdown: &ShutdownWatch,
    ) -> Option<Stream> {
        // Without room the connection is closed with nothing said.
        let _held = ROOM.make(files_for(&stream), For::Connection).await?;
        // One without TLS may begin as HTTP/2 does, and is then that.
        let stream = crate::prior::begun(stream).await?;
        // The head of each request on it may be only so large and so slow.
        // When it has been served it is closed there, which may mean
        // waiting on its client: not here, and not with what this holds.
        crate::head::watched(stream, shutdown, |stream| {
            self.app.process_new(stream, shutdown)
        })
        .await
    }

    async fn cleanup(&self) {
        self.app.cleanup().await;
    }
}

/// An application for the ports that pass on what connects to them, with
/// the one that speaks HTTP behind it for every other port.
pub struct Ports<A> {
    http: Arc<A>,
    state: Arc<crate::state::State>,
}

impl<A> Ports<A> {
    pub fn new(http: A, state: Arc<crate::state::State>) -> Ports<A> {
        let http = Arc::new(http);
        Ports { http, state }
    }
}

#[async_trait]
impl<A> ServerApp for Ports<A>
where
    A: ServerApp + Send + Sync + 'static,
{
    async fn process_new(
        self: &Arc<Self>,
        stream: Stream,
        shutdown: &ShutdownWatch,
    ) -> Option<Stream> {
        let mut stream = stream;
        let runtime = self.state.runtime.load();
        // Most proxies have no such port, and ask nothing of a connection.
        let port = match runtime.ports.is_empty() {
            true => None,
            false => (stream.get_socket_digest())
                .and_then(|digest| digest.local_addr().and_then(|at| at.as_inet().copied()))
                .and_then(|at| runtime.ports.get(&at.port()).cloned()),
        };
        // Where it comes from one that is to say whose connection it passes
        // on, that is read first. One over TLS has said so before its
        // handshake (see `tls::on_demand`), and is no plain socket here.
        let senders = match &port {
            Some(port) => port.proxy_from.clone(),
            None => runtime.config.global.proxy_protocol.clone(),
        };
        let kept = port.is_none()
            && !runtime.config.global.gateway_ports.is_empty()
            && (stream.get_socket_digest())
                .and_then(|digest| digest.local_addr().and_then(|at| at.as_inet().copied()))
                .is_some_and(|at| {
                    runtime
                        .config
                        .global
                        .gateway_ports
                        .contains(&(false, at.port()))
                });
        drop(runtime);
        let mut meant_for = None;
        let plain = (stream.as_any())
            .downcast_ref::<porten_base::protocols::l4::stream::Stream>()
            .map(std::os::fd::AsRawFd::as_raw_fd);
        if let (false, Some(fd)) = (senders.is_empty(), plain) {
            match crate::proxy_protocol::begun(&mut *stream, fd, &senders).await {
                Ok(to) => meant_for = to,
                Err(why) => {
                    log::info!("{why}");
                    return None;
                }
            }
        }
        match port {
            // A port that is kept for the cluster's Gateways, and that
            // none of them passes on for now: nothing listens behind it.
            None if kept => None,
            None => self.http.process_new(stream, shutdown).await,
            Some(port) => {
                // Without room the connection is closed with nothing said.
                let room = ROOM.make(2, For::Connection).await?;
                let announced = !senders.is_empty();
                let certs = self.state.certs.clone();
                crate::tunnel::through(stream, port, room, announced, meant_for, certs).await;
                None
            }
        }
    }

    async fn cleanup(&self) {
        self.http.cleanup().await;
    }
}

/// Connections that are open with no request on them, the longest idle
/// first: a list threaded through a vector, so that one that gets a request
/// is taken out without a search.
#[derive(Default)]
struct Idle {
    nodes: Vec<Node>,
    unused: Vec<usize>,
    oldest: Option<usize>,
    newest: Option<usize>,
    waiting: usize,
}

/// Seconds since the proxy started, as `second_passed` last read them.
/// Coarse on purpose: reading it costs nothing, and a connection is noted
/// here for every request it waits for.
static SECONDS: AtomicU64 = AtomicU64::new(0);

/// To be called about once a second: reads the clock. Counting the calls
/// would not do. Whoever calls may be held up, and then its calls come
/// late and one right after the other: a connection that had been idle
/// for a moment would look idle for as many seconds, and be closed for it.
pub fn second_passed() {
    static STARTED: OnceLock<std::time::Instant> = OnceLock::new();
    let passed = STARTED.get_or_init(std::time::Instant::now).elapsed();
    SECONDS.fetch_max(passed.as_secs(), Relaxed);
}

/// Has time pass without waiting for it.
#[cfg(test)]
fn seconds_pass(seconds: u64) {
    SECONDS.fetch_add(seconds, Relaxed);
}

/// And for those that count it in milliseconds.
#[cfg(test)]
fn millis_pass(millis: u64) {
    MILLIS.fetch_add(millis, Relaxed);
}

/// How long a connection must have had nothing asked on it before it may be
/// closed to make room, in seconds. One that has only just connected, or
/// just been answered, is about to be used: closing it for the sake of a
/// newer one would turn away the same number of clients, only other ones.
const IDLE_FOR: u64 = 2;

struct Node {
    older: Option<usize>,
    newer: Option<usize>,
    /// When the connection was noted as idle.
    since: u64,
    waker: Option<Waker>,
    /// Whether the connection was asked to go.
    asked: bool,
    listed: bool,
    /// Whose it is, for a handshake that is counted for a client.
    client: Option<IpAddr>,
    /// For a handshake: whether its client has said its opening message
    /// whole, and until then when the handshake began, as `millis` has it.
    said: bool,
    began: u64,
    /// What that message looks like, if it was read: see `said`. Zero if
    /// not.
    print: u64,
}

impl Node {
    /// Whether a handshake has been under way for long enough to be given
    /// up for another, at `now` as `millis` has it.
    fn long_under_way(&self, now: u64) -> bool {
        match self.said {
            true => SECONDS.load(Relaxed) >= self.since + BEGUN_FOR,
            false => now >= self.began + QUIET_FOR,
        }
    }
}

impl Idle {
    fn add(&mut self, waker: Waker) -> usize {
        let node = Node {
            older: self.newest,
            newer: None,
            since: SECONDS.load(Relaxed),
            waker: Some(waker),
            asked: false,
            listed: true,
            client: None,
            said: true,
            began: 0,
            print: 0,
        };
        let at = match self.unused.pop() {
            Some(at) => {
                self.nodes[at] = node;
                at
            }
            None => {
                self.nodes.push(node);
                self.nodes.len() - 1
            }
        };
        match self.newest {
            Some(newest) => self.nodes[newest].newer = Some(at),
            None => self.oldest = Some(at),
        }
        self.newest = Some(at);
        self.waiting += 1;
        at
    }

    fn unlist(&mut self, at: usize) {
        if !std::mem::take(&mut self.nodes[at].listed) {
            return;
        }
        let (older, newer) = (self.nodes[at].older, self.nodes[at].newer);
        match older {
            Some(older) => self.nodes[older].newer = newer,
            None => self.oldest = newer,
        }
        match newer {
            Some(newer) => self.nodes[newer].older = older,
            None => self.newest = older,
        }
        self.waiting -= 1;
    }

    /// Lists again one that was taken off the list, as the newest.
    fn relist(&mut self, at: usize) {
        if self.nodes[at].listed {
            return;
        }
        let node = &mut self.nodes[at];
        (node.older, node.newer) = (self.newest, None);
        (node.since, node.listed) = (SECONDS.load(Relaxed), true);
        match self.newest {
            Some(newest) => self.nodes[newest].newer = Some(at),
            None => self.oldest = Some(at),
        }
        self.newest = Some(at);
        self.waiting += 1;
    }

    /// Gives up the place of a connection that is no longer idle, or gone.
    fn remove(&mut self, at: usize) {
        self.unlist(at);
        self.nodes[at].waker = None;
        self.unused.push(at);
    }

    /// Asks the oldest handshake that is one of `those` to be given up.
    /// Only so many are looked at, under the lock that every new connection
    /// takes: a client that has an eighth of them has one among the oldest
    /// soon enough, and one whose are all new waits. What stalls is what
    /// grows old, so those that are sought are the oldest there are; where
    /// as many others are older still, none is found, and the new
    /// connection is closed as it was before there was anything to seek.
    fn ask_begun(&mut self, those: impl Fn(&Node) -> bool) -> Option<Waker> {
        let mut next = self.oldest;
        for _ in 0..LOOKED_AT {
            let Some(at) = next else { break };
            if those(&self.nodes[at]) {
                self.unlist(at);
                self.nodes[at].asked = true;
                return self.nodes[at].waker.take();
            }
            next = self.nodes[at].newer;
        }
        None
    }

    /// Asks the connection that has been idle longest to go, if it was
    /// noted as idle `seconds` ago or more.
    fn ask_oldest(&mut self, seconds: u64) -> Option<Waker> {
        let at = self.oldest?;
        if SECONDS.load(Relaxed) < self.nodes[at].since + seconds {
            return None;
        }
        self.unlist(at);
        self.nodes[at].asked = true;
        self.nodes[at].waker.take()
    }
}

/// The idle connections, a list for each worker so that the workers do not
/// wait on each other to note a connection in theirs. Those that were
/// `kept` open after an answer are apart from those on which nothing was
/// answered yet: the second are given up first when room is needed. One
/// that has been served is somebody's who may come back to it; one that
/// came in and asked nothing in two seconds is as likely somebody who
/// holds a place and no more (conntrack gives up what it has not seen
/// both ways, never what it has).
fn idle(kept: bool) -> &'static [Own] {
    static LISTS: OnceLock<[Box<[Own]>; 2]> = OnceLock::new();
    let lists = LISTS.get_or_init(|| {
        let workers = std::thread::available_parallelism().map_or(2, |n| n.get());
        [false, true].map(|_| (0..workers).map(|_| Own::default()).collect())
    });
    &lists[usize::from(kept)]
}

/// A worker's list, on memory of its own. Side by side, two workers' lists
/// would share a line of the cache, and each worker's lock, taken twice for
/// every request, would take that line from the other worker's core. 128
/// bytes and not 64, since x86 processors fetch lines in pairs.
#[derive(Default)]
#[repr(align(128))]
struct Own(Mutex<Idle>);

impl std::ops::Deref for Own {
    type Target = Mutex<Idle>;

    fn deref(&self) -> &Mutex<Idle> {
        &self.0
    }
}

/// The list of the thread asking.
fn mine() -> usize {
    static THREADS: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static MINE: usize = THREADS.fetch_add(1, Relaxed);
    }
    MINE.with(|mine| *mine) % idle(false).len()
}

/// Asks every connection to go that has had no request on it for `seconds`:
/// how long a client may keep a connection it does not use. To be called
/// once a second, after `second_passed`.
///
/// Pingora can do this itself, with a timer for each connection each time
/// it falls idle, which is once for every request: set, and taken back when
/// the next request comes. The idle connections are listed here anyway, in
/// the order they fell idle, so the ones whose time is up are the first few
/// of each list, and looking for them once a second costs a request
/// nothing. A connection goes up to a second later than its time for it.
pub fn close_idle(seconds: u64) -> usize {
    let mut wakers = Vec::new();
    for list in idle(false).iter().chain(idle(true)) {
        let mut list = list.lock().unwrap_or_else(|e| e.into_inner());
        // A second more, since the one it fell idle in may have been all
        // but over.
        while let Some(waker) = list.ask_oldest(seconds + 1) {
            wakers.push(waker);
        }
    }
    let asked = wakers.len();
    wakers.into_iter().for_each(Waker::wake);
    asked
}

/// Asks some idle connections to go, the longest idle of each worker first
/// and those of this worker before the others': an eighth of them, at least
/// one and at most 32, which are nginx's numbers. Those on which nothing
/// was answered yet go before any that was kept open after an answer.
/// Returns how many.
fn ask_idle_to_leave() -> usize {
    ask_to_leave([idle(false), idle(true)], mine())
}

/// What says that an HTTP/2 connection with nothing in flight is to go
/// (`h2_asked_to_go`): it is idle as an HTTP/1.1 connection between two
/// requests is, and asked to go as one. `kept` says whether it was asked
/// anything yet.
///
/// Without this, such a connection was on no list, and held its place for
/// as long as it liked up to `idle_timeout`, whoever was turned away
/// meanwhile: nginx gives up an HTTP/2 connection with no stream in
/// processing as it does any idle one.
pub fn asked_to_go(kept: bool) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(Leave::new(|| false, kept))
}

/// What a deadline is cut to at the least while the room is full: time for
/// a packet that is lost twice to arrive after all (one second, then two).
const PRESSED: Duration = Duration::from_secs(4);

/// How long a client that is yet to say something whole has for it, its
/// handshake or the head of its request, of `limit`: all of it while half
/// of the room or less is taken, and evenly less from there, down to
/// `PRESSED` when the room is full. One that has less than that has what
/// it has.
///
/// What such a client holds, it holds until its time is over, and a flood
/// of them holds the more the longer that is. Envoy cuts its timeouts so
/// between two marks of its load (`reduce_timeouts`).
pub fn pressed(limit: Duration) -> Duration {
    pressed_at(limit, ROOM.used())
}

fn pressed_at(limit: Duration, used: f64) -> Duration {
    if limit <= PRESSED || used.is_nan() || used <= 0.5 {
        return limit;
    }
    let over = ((used - 0.5) * 2.0).min(1.0);
    limit - (limit - PRESSED).mul_f64(over)
}

/// How long a handshake has of `limit` while `used` of the room is taken:
/// less of it the fuller the room, but not where a site asks for client
/// certificates, which `choice` says. Whoever is picking one, or typing
/// the PIN of a card, is no client that says nothing.
fn handshake_time(limit: Duration, used: f64, choice: bool) -> Duration {
    match choice {
        true => limit,
        false => pressed_at(limit, used),
    }
}

/// Asks some of the connections on these lists to go: `classes` in their
/// order, and of each the list at `first` before the others.
fn ask_to_leave(classes: [&[Own]; 2], first: usize) -> usize {
    fn lock(list: &Mutex<Idle>) -> std::sync::MutexGuard<'_, Idle> {
        list.lock().unwrap_or_else(|e| e.into_inner())
    }
    let waiting: usize = (classes.iter().copied().flatten())
        .map(|list| lock(list).waiting)
        .sum();
    if waiting == 0 {
        return 0;
    }
    let wanted = (waiting / 8).clamp(1, 32);
    let mut wakers = Vec::with_capacity(wanted);
    for lists in classes {
        for n in 0..lists.len() {
            let mut list = lock(&lists[(first + n) % lists.len()]);
            while wakers.len() < wanted {
                match list.ask_oldest(IDLE_FOR) {
                    Some(waker) => wakers.push(waker),
                    None => break,
                }
            }
        }
    }
    let asked = wakers.len();
    wakers.into_iter().for_each(Waker::wake);
    asked
}

/// How long a handshake must have been under way before it may be given up
/// to make room, in seconds as `second_passed` reads them: one that began
/// at the end of a second is a second old at the least.
const BEGUN_FOR: u64 = 2;

/// And how long a connection whose client has not said its opening message
/// whole must have been open, in milliseconds. A client that means it says
/// that message as soon as it is connected, and one that connects and says
/// nothing holds a place for no more than this once places are sought:
/// with two seconds, a few hundred connections a second that say nothing
/// took every place there was. nginx gives such a connection up at once,
/// and Linux, asked to hand over only connections that have said
/// something, waits a second. What this costs is a client whose message
/// was lost on the way and sent again, or one that connects through a
/// relay and says it a round trip later, while places are sought: it
/// comes again.
const QUIET_FOR: u64 = 200;

/// Milliseconds since the proxy began to count them: for connections that
/// say nothing, which the seconds above are too coarse for. Read once for
/// every connection over TLS, and for each that is looked at when places
/// are sought.
#[cfg(not(test))]
fn millis() -> u64 {
    static STARTED: OnceLock<std::time::Instant> = OnceLock::new();
    STARTED
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

/// For the tests, which say what time it is: `tests::millis_pass`.
#[cfg(test)]
fn millis() -> u64 {
    MILLIS.load(Relaxed)
}

#[cfg(test)]
static MILLIS: AtomicU64 = AtomicU64::new(0);

/// Handshakes under way at once at the most, however much room there is:
/// each is a task and what it has read, besides its file.
const MOST_BEGUN: usize = 10_000;

/// How long a handshake has for a certificate that is obtained on demand,
/// which is no doing of its client's.
const FOR_A_CERTIFICATE: Duration = Duration::from_secs(60);

/// How long a handshake has if the configuration does not say.
const HANDSHAKE: u64 = 10;
/// And where clients are asked for a certificate: a browser may keep the
/// handshake open while its user picks one, or types the PIN of a card.
const HANDSHAKE_WITH_A_CHOICE: u64 = 60;

/// Handshakes given up because their time was over.
pub static LATE: AtomicU64 = AtomicU64::new(0);

/// The handshakes under way, the oldest first, and where each is by the
/// file of its connection.
#[derive(Default)]
struct Begun {
    list: Idle,
    by_file: HashMap<i32, Weak<Hand>>,
    /// Those that wait for a certificate on demand.
    awaited: usize,
    /// How many each client has under way, an address or an IPv6 network
    /// of 64 bits: see `share`.
    of_client: HashMap<IpAddr, usize>,
    /// How many are under way whose client has not said its opening
    /// message whole.
    quiet: usize,
    /// How many each kind of client has under way, by what its opening
    /// message looks like: see `said`.
    of_print: HashMap<u64, usize>,
}

impl Begun {
    /// Asks a handshake to be given up for another: the oldest whose
    /// client has said nothing yet, or else the oldest of all, each if it
    /// has been under way for long enough.
    fn ask_one(&mut self) -> Option<Waker> {
        let now = millis();
        let quiet = match self.quiet {
            0 => None,
            _ => (self.list).ask_begun(|node| !node.said && node.long_under_way(now)),
        };
        quiet.or_else(|| self.list.ask_oldest(BEGUN_FOR))
    }
}

/// How many of the oldest handshakes are looked at for one of a client's.
const LOOKED_AT: usize = 256;

/// How many handshakes one client may have under way once half of the
/// places are taken: an eighth of them. Below that, it may have as many as
/// there are: a building behind one address connects all at once, and is
/// held to nothing while there is room. One kind of client that has as
/// many has no part in the last eighth of the places: see `said`.
fn share(most: usize) -> usize {
    (most / 8).max(1)
}

static BEGUN: LazyLock<Mutex<Begun>> = LazyLock::new(Mutex::default);

fn begun() -> std::sync::MutexGuard<'static, Begun> {
    BEGUN.lock().unwrap_or_else(|e| e.into_inner())
}

/// How many handshakes may be under way at once: half of the room, which
/// is as many as there is room for once each is a proxied connection, of
/// two files. So no connection is turned away for this that could have
/// been served, and clients that say nothing leave half of the room to
/// those that are being served.
fn most_begun(room: usize) -> usize {
    (room / 2).clamp(4, MOST_BEGUN)
}

/// How many handshakes may wait for a certificate on demand at once. They
/// are not given up for others, so they are few.
fn most_awaited(room: usize) -> usize {
    (room / 16).clamp(4, 256)
}

/// A handshake under way.
struct Hand {
    /// Its place in the list.
    at: usize,
    file: i32,
    /// When it is given up.
    until: Mutex<Instant>,
    /// Whether it is counted among those that wait for a certificate now.
    awaited: AtomicBool,
    /// Whom it is counted for, if anyone.
    client: Option<IpAddr>,
    /// Whether it is counted for its kind of client: not where the
    /// connection is that of a proxy in front, whose kind is the proxy's.
    of_a_kind: bool,
    /// The file of its connection.
    _room: Held<'static>,
}

impl Hand {
    fn until(&self) -> Instant {
        *self.until.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Gives the handshake until `until`, and has whoever watches the time
    /// look at it again.
    fn give(&self, until: Instant) {
        *self.until.lock().unwrap_or_else(|e| e.into_inner()) = until;
        let waker = begun().list.nodes[self.at].waker.clone();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl Drop for Hand {
    fn drop(&mut self) {
        let mut begun = begun();
        let (said, print) = (
            begun.list.nodes[self.at].said,
            begun.list.nodes[self.at].print,
        );
        begun.list.remove(self.at);
        if !said {
            begun.quiet -= 1;
        }
        if let Some(count) = begun.of_print.get_mut(&print) {
            *count -= 1;
            if *count == 0 {
                begun.of_print.remove(&print);
            }
        }
        // The file may be another connection's by now, if this one's was
        // closed first.
        let own = (begun.by_file.get(&self.file)).is_some_and(|w| std::ptr::eq(w.as_ptr(), self));
        if own {
            begun.by_file.remove(&self.file);
        }
        if self.awaited.load(Relaxed) {
            begun.awaited -= 1;
        }
        if let Some(client) = self.client
            && let Some(count) = begun.of_client.get_mut(&client)
        {
            *count -= 1;
            if *count == 0 {
                begun.of_client.remove(&client);
            }
        }
    }
}

/// Done when the handshake is to be given up: its time is over, or room is
/// needed for another.
struct GivenUp {
    hand: Arc<Hand>,
    sleep: Pin<Box<tokio::time::Sleep>>,
}

impl Future for GivenUp {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        {
            let mut begun = begun();
            let node = &mut begun.list.nodes[self.hand.at];
            if node.asked {
                return Poll::Ready(());
            }
            // Listed or not, it is woken here when its time is changed.
            if !node.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                node.waker = Some(cx.waker().clone());
            }
        }
        loop {
            let until = self.hand.until();
            if self.sleep.deadline() != until {
                self.sleep.as_mut().reset(until);
            }
            std::task::ready!(self.sleep.as_mut().poll(cx));
            if self.hand.until() == until {
                LATE.fetch_add(1, Relaxed);
                return Poll::Ready(());
            }
        }
    }
}

/// Notes the handshake of the connection that is the file `file`, which
/// `room` was made for and which has `limit` from now. `None` if as many
/// are under way as may be, and none of them for long.
/// `client` is whom it is for, unless it comes from what carries the
/// connections of many, which has no share; `of_a_kind`, whether it is
/// counted for its kind of client once that is known.
fn begin(
    file: i32,
    room: Held<'static>,
    limit: Duration,
    most: usize,
    client: Option<IpAddr>,
    of_a_kind: bool,
) -> Option<GiveUp> {
    let until = Instant::now() + limit;
    let mut given_up = None;
    let client = client.map(crate::security::subject);
    let hand = {
        let mut begun = begun();
        // Many under way: a client that has its share already has its own
        // oldest given up for this one, if that one has been under way for
        // long enough, and never another client's.
        if let Some(client) = client
            && begun.list.waiting >= most / 2
            && begun.of_client.get(&client).copied().unwrap_or(0) >= share(most)
        {
            let now = millis();
            let own = |node: &Node| node.client == Some(client) && node.long_under_way(now);
            given_up = Some(begun.list.ask_begun(own)?);
        } else if begun.list.waiting >= most {
            given_up = Some(begun.ask_one()?);
        }
        let at = begun.list.add(Waker::noop().clone());
        let node = &mut begun.list.nodes[at];
        (node.client, node.said, node.began) = (client, false, millis());
        begun.quiet += 1;
        let hand = Arc::new(Hand {
            at,
            file,
            until: Mutex::new(until),
            awaited: AtomicBool::new(false),
            client,
            of_a_kind,
            _room: room,
        });
        begun.by_file.insert(file, Arc::downgrade(&hand));
        if let Some(client) = client {
            *begun.of_client.entry(client).or_default() += 1;
        }
        hand
    };
    if let Some(waker) = given_up {
        ROOM.made_room.fetch_add(1, Relaxed);
        waker.wake();
    }
    let sleep = Box::pin(tokio::time::sleep_until(until));
    Some(Box::pin(GivenUp { hand, sleep }))
}

/// Asks the handshakes that have been under way longest to be given up, if
/// they have been for long enough: an eighth of them, at least one and at
/// most 32, as for idle connections. Returns how many.
fn ask_begun_to_leave() -> usize {
    let wakers: Vec<Waker> = {
        let mut begun = begun();
        let wanted = match begun.list.waiting {
            0 => return 0,
            waiting => (waiting / 8).clamp(1, 32),
        };
        std::iter::from_fn(|| begun.ask_one())
            .take(wanted)
            .collect()
    };
    let asked = wakers.len();
    wakers.into_iter().for_each(Waker::wake);
    asked
}

/// Whether so many handshakes are under way that what a client says
/// first is read before its handshake, for `said`: an eighth of as many
/// as may be. Below that it is not, and costs nothing: no more than that
/// eighth can then have come in unread when places are sought.
pub fn watched() -> bool {
    let most = most_begun(ROOM.most());
    begun().list.waiting >= share(most)
}

/// Why a handshake was not begun: `said` has turned it away.
pub const NO_PLACE: &str =
    "the last places for handshakes are not for its kind of client, which has an eighth of them";

/// Says that the client of the connection that is the file `file` has said
/// its opening message whole, or that nobody waits to read it here: from
/// now its handshake is one that is under way, where until now the
/// connection was one that says nothing, and is given up for another much
/// sooner.
///
/// One that was asked to go a moment ago for saying nothing, and had said
/// it by then, stays, and another goes in its place: a proxy that is late
/// to read is no reason. Where no other can go it goes after all, so that
/// no place is given twice; and so does one whose client has its share.
///
/// `print` is what the message looks like, if it was read: `hello::print`.
/// Clients of one program say it alike, whatever addresses they come
/// from, and a flood made with one tool is one kind with every place there
/// is: each of its handshakes younger than the second or two after which
/// one is given up, and no address with more than its share. So the last
/// eighth of the places is not for a kind that has an eighth of them
/// already. A handshake of such a kind that would take one of them has one
/// that says nothing or one long under way given up for it, whosever that
/// is: what is stale goes before anything that is counted by kind. `false`
/// if there is none: this handshake is not to begin then, which is before
/// anything was computed for it.
///
/// Until the last eighth, a kind has as many as there are: a crowd of one
/// browser after a restart is most of what comes, and is turned away by
/// nothing here while seven places in eight will do.
pub fn said(file: i32, print: Option<u64>) -> bool {
    said_of(file, print, most_begun(ROOM.most()))
}

/// `said`, where `most` handshakes may be under way at once.
fn said_of(file: i32, print: Option<u64>, most: usize) -> bool {
    // Who goes in this one's place, where it was asked to go and stays:
    // counted when this one was asked. And who makes way for it.
    let (mut instead, mut given_up) = (None, None);
    let mut begins = true;
    // Dropped after the lock is, which its drop takes.
    let hand;
    {
        let mut begun = begun();
        hand = begun.by_file.get(&file).and_then(Weak::upgrade);
        let Some(hand) = &hand else {
            // Not one that was noted here: nothing bounds it.
            return true;
        };
        let at = hand.at;
        if !std::mem::replace(&mut begun.list.nodes[at].said, true) {
            begun.quiet -= 1;
            let node = &begun.list.nodes[at];
            let young = node.asked && SECONDS.load(Relaxed) < node.since + BEGUN_FOR;
            let within = (hand.client).is_none_or(|client| {
                begun.of_client.get(&client).copied().unwrap_or(0) <= share(most)
            });
            if young
                && within
                && let Some(other) = begun.ask_one()
            {
                instead = Some(other);
                begun.list.nodes[at].asked = false;
                begun.list.relist(at);
            }
        }
        let print = print.filter(|_| hand.of_a_kind && begun.list.nodes[at].print == 0);
        // Zero is for one whose message was not read.
        if let Some(print) = print.map(|print| print.max(1)) {
            let has = begun.of_print.get(&print).copied().unwrap_or(0);
            let last = begun.list.waiting + share(most) > most;
            if last && has >= share(most) && begun.list.nodes[at].listed {
                // The one that has had its time may be this very one, slow
                // to say what it had to: it is asked to go then, as any.
                given_up = begun.ask_one();
                begins = given_up.is_some();
            }
            if !begins {
                // It has no place from now, not from when it is closed:
                // another that says its message meanwhile is not counted
                // against as if this one were under way.
                begun.list.unlist(at);
            }
            if begins {
                begun.list.nodes[at].print = print;
                *begun.of_print.entry(print).or_default() += 1;
            }
        }
    }
    ROOM.made_room
        .fetch_add(given_up.iter().len() as u64, Relaxed);
    [instead, given_up]
        .into_iter()
        .flatten()
        .for_each(Waker::wake);
    if !begins {
        ROOM.refuse(NO_PLACE);
    }
    begins
}

/// How many handshakes are under way, those that wait for a certificate
/// among them.
pub fn handshakes() -> usize {
    let begun = begun();
    begun.list.waiting + begun.awaited
}

/// Says that the handshake of the connection that is the file `file` waits
/// for a certificate that is obtained on demand. Until what is returned is
/// dropped the wait is not counted against the handshake, nor is it given
/// up for another; then it has the time it had left, and is a handshake as
/// others are. `None` if as many wait as may: this one is not to.
pub fn awaits_certificate(file: i32) -> Option<Awaited> {
    let most = most_awaited(ROOM.most());
    let hand = {
        let mut begun = begun();
        let Some(hand) = begun.by_file.get(&file).and_then(Weak::upgrade) else {
            // Not one that was noted here: nothing bounds it, as before.
            return Some(Awaited(None));
        };
        if begun.awaited >= most {
            return None;
        }
        if !hand.awaited.swap(true, Relaxed) {
            begun.awaited += 1;
        }
        begun.list.unlist(hand.at);
        hand
    };
    let had = hand.until().saturating_duration_since(Instant::now());
    hand.give(Instant::now() + FOR_A_CERTIFICATE);
    Some(Awaited(Some((hand, had))))
}

/// A handshake that waits for a certificate, and what time it had left.
pub struct Awaited(Option<(Arc<Hand>, Duration)>);

impl Drop for Awaited {
    fn drop(&mut self) {
        let Some((hand, had)) = self.0.take() else {
            return;
        };
        // Its place among those that wait is given back now, not when the
        // handshake is over, which its client may hold up: or a few hundred
        // stalled ones would leave no place to wait in.
        {
            let mut begun = begun();
            if hand.awaited.swap(false, Relaxed) {
                begun.awaited -= 1;
            }
            begun.list.relist(hand.at);
        }
        hand.give(Instant::now() + had);
    }
}

/// How long a client has for its handshake, over TLS or QUIC.
pub fn handshake_limit(state: &crate::state::State) -> Duration {
    let seconds = (state.runtime.load().config.global)
        .handshake_timeout
        .unwrap_or_else(|| match crate::client_cert::asked_anywhere() {
            true => HANDSHAKE_WITH_A_CHOICE,
            false => HANDSHAKE,
        });
    Duration::from_secs(seconds)
}

/// Takes connections as they are accepted, while there is room for them:
/// in the loop that accepts, since a burst is accepted before any task of
/// its connections has run, and each is a file from then.
pub struct Door {
    state: Arc<crate::state::State>,
}

impl Door {
    pub fn new(state: Arc<crate::state::State>) -> Door {
        Door { state }
    }
}

/// How many connections may wait a moment for room at once. Each is an open
/// file that is not counted yet, which is what `KEPT_BACK` has to cover,
/// with one for each worker that is between accepting and asking.
const MOST_SOON: usize = 16;

/// A connection that waits a moment for room.
struct Soon;

static SOON: AtomicUsize = AtomicUsize::new(0);

impl Soon {
    /// `None` if as many wait as may.
    fn new() -> Option<Soon> {
        if SOON.fetch_add(1, Relaxed) >= MOST_SOON {
            SOON.fetch_sub(1, Relaxed);
            return None;
        }
        Some(Soon)
    }
}

impl Drop for Soon {
    fn drop(&mut self) {
        SOON.fetch_sub(1, Relaxed);
    }
}

/// What a connection that `room` was made for is kept by until it is
/// counted as what it turns out to be: a handshake under way if it has one
/// to do, and the room alone if not. `None` if too many handshakes are.
fn taken(
    tls: bool,
    file: i32,
    room: Held<'static>,
    limit: Duration,
    (client, of_a_kind): (Option<IpAddr>, bool),
) -> Option<GiveUp> {
    if !tls {
        return Some(Box::pin(async move {
            let _room = room;
            std::future::pending().await
        }));
    }
    let most = most_begun(ROOM.most());
    let given = begin(file, room, limit, most, client, of_a_kind);
    if given.is_none() {
        ROOM.refuse("as many TLS handshakes are under way as may be at once");
    }
    given
}

impl Door {
    /// Whom a connection is for, by the address it comes from: nobody's
    /// where that passes on the connections of many, a load balancer that
    /// says whose they are (`proxy_protocol`) or a proxy in front
    /// (`trusted_proxies`).
    ///
    /// And whether its handshake is counted for its kind of client: not
    /// that of a proxy in front, which is of the proxy's kind whoever it is
    /// for. A load balancer passes on what the client itself says.
    fn client(&self, file: i32) -> (Option<IpAddr>, bool) {
        let digest = porten_base::protocols::SocketDigest::from_raw_fd(file);
        let peer = digest
            .peer_addr()
            .and_then(|peer| Some(peer.as_inet()?.ip()));
        let Some(peer) = peer else {
            return (None, true);
        };
        let global = &self.state.runtime.load().config.global;
        let carries = |nets: &[crate::client::Net]| nets.iter().any(|net| net.contains(peer));
        let in_front = carries(&global.trusted_proxies);
        let own = !carries(&global.proxy_protocol) && !in_front;
        (own.then_some(peer), !in_front)
    }
}

impl Admission for Door {
    fn admit(&self, tls: bool, file: i32) -> Option<Admitted> {
        // The connection is one file until its handshake is over, if it
        // has one to do, and is counted anew then, by what it turns out to
        // be.
        let limit = match tls {
            true => handshake_time(
                handshake_limit(&self.state),
                ROOM.used(),
                crate::client_cert::asked_anywhere(),
            ),
            false => Duration::ZERO,
        };
        let client = match tls {
            true => self.client(file),
            false => (None, false),
        };
        if let Some(room) = ROOM.take(1, For::Connection) {
            return taken(tls, file, room, limit, client).map(Admitted::Now);
        }
        // Without room, some is made as for any connection, and those that
        // were asked to go get a moment to. Few wait for that at once, and
        // nobody is asked to go for one that is turned away.
        let waiting = Soon::new().filter(|_| ROOM.ask(1) > 0);
        let Some(waiting) = waiting else {
            ROOM.refuse(NO_FILES);
            return None;
        };
        Some(Admitted::Soon(Box::pin(async move {
            let _waiting = waiting;
            let room = ROOM.wait(1).await?;
            taken(tls, file, room, limit, client)
        })))
    }
}

/// Returns if, while no request has come on the connection being served,
/// room is needed for another one. `busy` says whether a request has come.
///
/// It must be polled after the serving of the connection, in the same turn,
/// so that it sees a request that has just arrived.
pub struct Leave<B> {
    busy: B,
    /// Whether the connection was kept open after an answer.
    kept: bool,
    /// Where the connection is noted as idle: the list, and the place in it.
    at: Option<(usize, usize)>,
    over: bool,
}

impl<B> Leave<B> {
    /// `kept` says whether something was answered on the connection
    /// before: such a one is asked to go after those that are not.
    pub fn new(busy: B, kept: bool) -> Leave<B> {
        Leave {
            busy,
            kept,
            at: None,
            over: false,
        }
    }

    fn forget(&mut self) {
        if let Some((list, at)) = self.at.take() {
            let mut list = (idle(self.kept)[list].lock()).unwrap_or_else(|e| e.into_inner());
            list.remove(at);
        }
    }
}

impl<B: Fn() -> bool + Unpin> Future for Leave<B> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.over {
            return Poll::Pending;
        }
        // From its first request on, the connection is somebody's.
        if (self.busy)() {
            self.forget();
            self.over = true;
            return Poll::Pending;
        }
        match self.at {
            None => {
                let list = mine();
                let mut idle = (idle(self.kept)[list].lock()).unwrap_or_else(|e| e.into_inner());
                self.at = Some((list, idle.add(cx.waker().clone())));
                Poll::Pending
            }
            Some((list, at)) => {
                let mut idle = (idle(self.kept)[list].lock()).unwrap_or_else(|e| e.into_inner());
                let node = &mut idle.nodes[at];
                if node.asked {
                    return Poll::Ready(());
                }
                if !node.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                    node.waker = Some(cx.waker().clone());
                }
                Poll::Pending
            }
        }
    }
}

impl<B> Drop for Leave<B> {
    fn drop(&mut self) {
        self.forget();
    }
}

/// Held by the tests that move the clock or ask connections to go, here
/// and elsewhere, so that one does not age or send away the connections of
/// another: what is asked is every such connection of the process.
#[cfg(test)]
pub(crate) static CLOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    /// While the room fills past its half, one that has yet to say
    /// something whole has less time for it, down to four seconds, and
    /// never more than it had.
    #[test]
    fn deadlines_are_cut_as_the_room_fills() {
        let secs = Duration::from_secs;
        for used in [0.0, 0.25, 0.5] {
            assert_eq!(pressed_at(secs(10), used), secs(10), "{used}");
        }
        assert_eq!(pressed_at(secs(10), 0.75), secs(7));
        assert_eq!(pressed_at(secs(10), 1.0), secs(4));
        assert_eq!(pressed_at(secs(10), 1.5), secs(4));
        assert_eq!(pressed_at(secs(60), 0.75), secs(32));
        assert_eq!(pressed_at(secs(60), 1.0), secs(4));
        // One that was given less than that has it all.
        assert_eq!(pressed_at(secs(3), 1.0), secs(3));
        assert_eq!(pressed_at(secs(4), 1.0), secs(4));
        // A room without an end is never full.
        assert_eq!(pressed_at(secs(10), f64::NAN), secs(10));
        // A handshake is cut so, unless somebody may be picking a
        // certificate.
        assert_eq!(handshake_time(secs(10), 1.0, false), secs(4));
        assert_eq!(handshake_time(secs(60), 1.0, true), secs(60));
        assert_eq!(handshake_time(secs(10), 0.75, true), secs(10));
    }

    #[test]
    fn the_limit_is_raised_as_far_as_allowed() {
        let (before, most) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
        let now = open_files();
        assert_eq!(wide(getrlimit(Resource::RLIMIT_NOFILE).unwrap().0), now);
        assert!(now >= wide(before));
        let allowed = [most, most.min(MOST_ON_MACOS), before].map(wide);
        assert!(allowed.contains(&now), "{now} is not one of {allowed:?}");
        // Asking again changes nothing.
        assert_eq!(open_files(), now);
        assert_eq!(OPEN_FILES.load(Relaxed), now);
    }

    #[test]
    fn few_files_are_told_apart() {
        assert!(!few(0));
        assert!(!few(65_536));
        assert!(!few(1 << 20));
        assert_eq!(few(4096), !cfg!(target_os = "macos"));
        assert_eq!(few(65_535), !cfg!(target_os = "macos"));
    }

    #[test]
    fn files_are_shared_out() {
        let of = |pool, room| Plan { pool, room };
        // What a container gets on the lab cluster, for four workers on two
        // ports: 616 files kept back, and room for 1,740 connections.
        assert_eq!(plan(4096, 4, 2, 0), of(128, 3480));
        // What else is turned on, such as talking to the other replicas,
        // has its files taken out of that room.
        assert_eq!(plan(4096, 4, 2, 64), of(128, 3416));
        // A small allowance keeps fewer idle upstream connections.
        assert_eq!(plan(1024, 4, 2, 0), of(32, 792));
        // Many workers keep much to themselves: sixteen have 224 files of
        // their own, where eight leave room for 104 connections' worth.
        assert_eq!(plan(256, 8, 1, 0), of(4, 88));
        // With very few files, a quarter of them at least is for connections,
        assert_eq!(plan(256, 12, 1, 0), of(4, 64));
        // unless the proxy's own files leave less than that, or nothing.
        assert_eq!(plan(256, 16, 1, 0), of(4, 48));
        assert_eq!(plan(64, 16, 2, 0), of(4, 1));
        // A generous one is used as it is.
        assert_eq!(plan(1_048_576, 8, 2, 0), of(128, 1_047_408));
        // No limit known, or none at all: nothing to stay inside.
        assert_eq!(plan(0, 4, 2, 0), of(128, usize::MAX));
        assert_eq!(plan(u64::MAX, 4, 2, 0), of(128, usize::MAX));
    }

    #[tokio::test]
    async fn room_is_taken_and_given_back() {
        let room = Room::new(5);
        let two = room.take(2, For::Connection).unwrap();
        let more = room.take(2, For::Connection).unwrap();
        assert_eq!(room.used(), 0.8);
        // One more would fit, two do not.
        assert!(room.take(2, For::Connection).is_none());
        assert_eq!(room.used(), 0.8);
        drop(two);
        assert!(room.take(2, For::Connection).is_some());
        drop(more);
        assert_eq!(room.used(), 0.0);
        // With no limit there is always room.
        assert!(
            Room::new(usize::MAX)
                .make(1_000_000, For::Connection)
                .await
                .is_some()
        );
    }

    #[tokio::test]
    async fn an_idle_connection_goes_when_room_is_needed() {
        let _clock = CLOCK.lock().await;
        let room = Arc::new(Room::new(2));
        let held = room.take(2, For::Connection).unwrap();
        let busy = Arc::new(AtomicBool::new(false));

        // A connection with no request on it yet has the room.
        let idle = {
            let busy = busy.clone();
            tokio::spawn(Leave::new(move || busy.load(Relaxed), false))
        };
        tokio::task::yield_now().await;
        // While it has only just come, room is not made at its cost.
        assert!(room.make(2, For::Connection).await.is_none());
        assert_eq!(room.refused.load(Relaxed), 1);
        assert!(!idle.is_finished());
        // A couple of seconds later it is.
        seconds_pass(IDLE_FOR);
        let making = {
            let room = room.clone();
            tokio::spawn(async move { room.make(2, For::Connection).await.is_some() })
        };
        // It is asked to go, and goes: here by giving the room back.
        idle.await.unwrap();
        drop(held);
        assert!(making.await.unwrap());
        assert!(room.made_room.load(Relaxed) >= 1);
        assert_eq!(room.refused.load(Relaxed), 1);
    }

    /// An HTTP/2 connection with nothing in flight is idle as any other:
    /// one that was asked nothing yet goes before one that was answered.
    #[tokio::test]
    async fn an_idle_http2_connection_is_asked_to_go_as_any_idle_one() {
        let _clock = CLOCK.lock().await;
        let answered = tokio::spawn(asked_to_go(true));
        let only_came = tokio::spawn(asked_to_go(false));
        tokio::task::yield_now().await;
        // Neither has been idle for long enough yet.
        assert_eq!(ask_idle_to_leave(), 0);
        seconds_pass(IDLE_FOR);
        assert_eq!(ask_idle_to_leave(), 1);
        let gone = tokio::time::timeout(Duration::from_secs(5), only_came).await;
        assert!(gone.is_ok(), "the one that only came in was not asked");
        assert!(!answered.is_finished());
        assert_eq!(ask_idle_to_leave(), 1);
        let gone = tokio::time::timeout(Duration::from_secs(5), answered).await;
        assert!(gone.is_ok(), "the one that was answered was not asked");
    }

    /// The last sixteenth of the room is for requests on connections that
    /// are open. When that is used up too, they wait in the order they
    /// came for what is given back, each only so long. With a clock that
    /// the test moves: what is slow here would be a wait that is over.
    #[tokio::test(start_paused = true)]
    async fn the_last_of_the_room_is_for_requests_on_open_connections() {
        use tokio::time::{Instant, sleep};
        let _clock = CLOCK.lock().await;
        let room = Arc::new(Room::new(32));
        let _connections = room.take(30, For::Connection).unwrap();
        assert!(room.take(1, For::Connection).is_none());
        // Nor has a connection that waits for others to go what is kept
        // for requests: here one is asked, and gives nothing back.
        let idle = tokio::spawn(Leave::new(|| false, false));
        tokio::task::yield_now().await;
        seconds_pass(IDLE_FOR);
        assert!(room.make(1, For::Connection).await.is_none());
        assert_eq!((room.files(), room.refused.load(Relaxed)), (30, 1));
        idle.abort();
        let first = room.take(1, For::Request).unwrap();
        let second = room.make(1, For::Request).await.unwrap();
        assert_eq!(room.files(), 32);

        // A request that waits, and how long it did; what it is given it
        // keeps for good, as far as the test goes.
        let waits = |room: &Arc<Room>| {
            let room = room.clone();
            tokio::spawn(async move {
                let began = Instant::now();
                let made = room.make(1, For::Request).await;
                (made.map(std::mem::forget).is_some(), began.elapsed())
            })
        };
        let short = Duration::from_millis(20);
        let earlier = waits(&room);
        sleep(short).await;
        let later = waits(&room);
        sleep(short).await;
        drop(first);
        assert_eq!(earlier.await.unwrap(), (true, short * 2));
        assert_eq!(later.await.unwrap(), (false, IN_TURN));
        assert_eq!(room.requests_refused.load(Relaxed), 1);
        assert_eq!(room.refused.load(Relaxed), 1);

        // What a request gives back is no place for a connection.
        drop(second);
        assert_eq!(room.files(), 31);
        assert!(room.take(1, For::Connection).is_none());
        let last = room.take(1, For::Request).unwrap();

        // One that comes while others wait goes behind them, though there
        // is a file when it comes: here one that nobody was told of, which
        // the earlier one finds with its last look.
        let earlier = waits(&room);
        sleep(short).await;
        room.used.fetch_sub(1, SeqCst);
        assert!(room.take_for_request().is_none());
        let later = waits(&room);
        assert_eq!(earlier.await.unwrap(), (true, IN_TURN));
        assert_eq!(later.await.unwrap(), (false, IN_TURN));

        // Two files given back at once are two requests', and of three
        // that one was told of, the next is told by the one before.
        let two = Held {
            room: &room,
            files: 2,
        };
        let waiting: Vec<_> = (0..5).map(|_| waits(&room)).collect();
        sleep(short).await;
        drop(two);
        sleep(short).await;
        room.used.fetch_sub(3, SeqCst);
        room.freed.notify_one();
        let mut waited = Vec::new();
        for waiting in waiting {
            waited.push(waiting.await.unwrap());
        }
        let (told, told_on) = (short, short * 2);
        assert_eq!(
            waited,
            [
                (true, told),
                (true, told),
                (true, told_on),
                (true, told_on),
                (true, told_on)
            ]
        );
        assert_eq!(room.files(), 32);

        // Only so many wait: one more is refused there and then.
        let before = room.requests_refused.load(Relaxed);
        let waiting: Vec<_> = (0..16).map(|_| waits(&room)).collect();
        sleep(short).await;
        assert_eq!(waits(&room).await.unwrap(), (false, Duration::ZERO));
        for waited in waiting {
            assert_eq!(waited.await.unwrap(), (false, IN_TURN));
        }
        assert_eq!(room.requests_refused.load(Relaxed), before + 17);
        assert_eq!(room.waiting.load(Relaxed), 0);
        drop(last);
        // A room with no limit keeps nothing back, and one of a few files
        // nothing either.
        assert!(
            Room::new(usize::MAX)
                .take(1 << 40, For::Connection)
                .is_some()
        );
        assert!(Room::new(15).take(15, For::Connection).is_some());
    }

    /// A connection on which nothing was answered yet is given up before
    /// one that was kept open after an answer, however long that has been
    /// idle, and on whichever worker's list either is. On lists of the
    /// test's own: those of the process hold the connections of other
    /// tests, which would be asked in their place.
    #[test]
    fn one_that_only_came_in_goes_before_one_that_was_answered() {
        let _clock = CLOCK.blocking_lock();
        let lists = || -> Box<[Own]> { (0..2).map(|_| Own::default()).collect() };
        let (came, kept) = (lists(), lists());
        let add = |list: &Own| list.lock().unwrap().add(Waker::noop().clone());
        let asked = |list: &Own, at: usize| list.lock().unwrap().nodes[at].asked;
        let ask = || ask_to_leave([&came, &kept], 0);
        // The one that was answered is on the list that is looked at
        // first, and the longer idle.
        let answered = add(&kept[0]);
        seconds_pass(1);
        let only_came = add(&came[1]);
        // Neither is given up while it has only just fallen idle.
        seconds_pass(IDLE_FOR - 1);
        assert_eq!(ask(), 1);
        assert!(asked(&kept[0], answered) && !asked(&came[1], only_came));
        // Both idle for long enough: the one that only came in goes.
        let answered = add(&kept[0]);
        seconds_pass(IDLE_FOR);
        assert_eq!(ask(), 1);
        assert!(asked(&came[1], only_came) && !asked(&kept[0], answered));
        assert_eq!(ask(), 1);
        assert!(asked(&kept[0], answered));
        assert_eq!(ask(), 0);
    }

    #[test]
    fn only_so_many_wait_a_moment_for_room() {
        let waiting: Vec<Soon> = (0..MOST_SOON).map(|_| Soon::new().unwrap()).collect();
        assert!(Soon::new().is_none());
        // One that is done, or was turned away, makes way for the next.
        drop(waiting);
        assert!(Soon::new().is_some());
        assert_eq!(SOON.load(Relaxed), 0);
    }

    /// A handshake noted as under way on `file`, with `limit` to go and
    /// `most` of them allowed at once, whose client has said its opening
    /// message.
    fn hand(file: i32, limit: Duration, most: usize) -> Option<GiveUp> {
        let hand = quiet(file, limit, most)?;
        assert!(said_of(file, None, most));
        Some(hand)
    }

    /// And one whose client has said nothing yet.
    fn quiet(file: i32, limit: Duration, most: usize) -> Option<GiveUp> {
        begin(file, ROOM.hold(1), limit, most, None, true)
    }

    /// A client that connects and says nothing has its place for a moment
    /// only once places are sought, and goes before any that has said what
    /// a client says first; having said it, it is a handshake as others.
    #[tokio::test]
    async fn one_that_says_nothing_is_given_up_before_the_others() {
        let _clock = CLOCK.lock().await;
        let before = handshakes();
        let long = Duration::from_secs(60);
        let mut first = hand(9301, long, 4).unwrap();
        let mut second = quiet(9302, long, 4).unwrap();
        let mut third = quiet(9303, long, 4).unwrap();
        let mut fourth = quiet(9304, long, 4).unwrap();
        assert_eq!(begun().quiet, 3);
        // Every place is taken, and nobody has had one for long enough.
        millis_pass(QUIET_FOR - 1);
        assert!(quiet(9305, long, 4).is_none());
        millis_pass(1);
        // The third has said its message by now.
        assert!(said_of(9303, None, 4));
        assert_eq!(begun().quiet, 2);
        // The oldest of those that said nothing makes way, not the oldest.
        let mut fifth = quiet(9305, long, 4).unwrap();
        assert_eq!(once(&mut second), Some(()));
        assert!(once(&mut first).is_none() && once(&mut third).is_none());
        drop(second);
        // And the next of them for the next, which leaves the one that
        // came only now, and two that have said something.
        let mut sixth = hand(9306, long, 4).unwrap();
        assert_eq!(once(&mut fourth), Some(()));
        drop(fourth);
        assert!(hand(9307, long, 4).is_none());
        assert!(
            [&mut first, &mut third, &mut fifth, &mut sixth]
                .into_iter()
                .all(|hand| once(hand).is_none())
        );
        // Those have their second or two, as before.
        millis_pass(QUIET_FOR);
        seconds_pass(BEGUN_FOR);
        let seventh = hand(9307, long, 4).unwrap();
        assert_eq!(once(&mut fifth), Some(()));
        drop(fifth);
        let eighth = hand(9308, long, 4).unwrap();
        assert_eq!(once(&mut first), Some(()));
        drop((first, third, sixth, seventh, eighth));
        assert_eq!((handshakes(), begun().quiet), (before, 0));
    }

    /// The proxy may be late to read what a client has said. One that is
    /// asked to go for having said nothing, and is found to have said it
    /// when it is looked at, stays, and another that says nothing goes in
    /// its place; where there is no other it goes after all, and no place
    /// is given twice.
    #[tokio::test]
    async fn one_that_had_said_it_when_it_was_asked_to_go_stays() {
        let _clock = CLOCK.lock().await;
        let before = handshakes();
        let long = Duration::from_secs(60);
        let mut first = quiet(9311, long, 3).unwrap();
        let mut second = quiet(9312, long, 3).unwrap();
        let mut third = quiet(9313, long, 3).unwrap();
        millis_pass(QUIET_FOR);
        seconds_pass(1);
        let mut fourth = quiet(9314, long, 3).unwrap();
        // The first was asked, and is read before it is looked at again:
        // the second goes for it, and one is counted as given up, not two.
        let given_up = ROOM.made_room.load(Relaxed);
        assert!(said_of(9311, None, 3));
        assert_eq!(ROOM.made_room.load(Relaxed), given_up);
        assert!(once(&mut first).is_none());
        assert_eq!(once(&mut second), Some(()));
        assert_eq!(handshakes(), before + 3);
        drop(second);
        assert_eq!(begun().quiet, 2);
        // So with the third, asked for a fifth; but then nobody else has
        // said nothing for long enough, and it goes though it has said it.
        let mut fifth = quiet(9315, long, 3).unwrap();
        assert!(said_of(9313, None, 3));
        assert_eq!(once(&mut third), Some(()));
        assert!(once(&mut fourth).is_none() && once(&mut fifth).is_none());
        assert_eq!(handshakes(), before + 3);
        drop(third);
        // The first is one of those under way again, and has its two
        // seconds from then, not from when it came.
        assert!(said_of(9314, None, 3) && said_of(9315, None, 3));
        drop((fourth, fifth));
        let others = [quiet(9316, long, 3).unwrap(), quiet(9317, long, 3).unwrap()];
        seconds_pass(BEGUN_FOR - 1);
        assert!(quiet(9318, long, 3).is_none());
        seconds_pass(1);
        let sixth = quiet(9318, long, 3).unwrap();
        assert_eq!(once(&mut first), Some(()));
        drop((first, others, sixth));
        // One whose client has more than its share goes when it is asked
        // to, whatever it has said by then: its client's others stay.
        let of = |file: i32| {
            let client = Some("203.0.113.5".parse().unwrap());
            begin(file, ROOM.hold(1), long, 4, client, true).unwrap()
        };
        let mut its_first = of(9331);
        let mut its_second = of(9332);
        let mut others = [quiet(9333, long, 4).unwrap(), quiet(9334, long, 4).unwrap()];
        millis_pass(QUIET_FOR);
        let newer = quiet(9335, long, 4).unwrap();
        let given_up = ROOM.made_room.load(Relaxed);
        assert!(said_of(9331, None, 4));
        assert_eq!(once(&mut its_first), Some(()));
        assert!(once(&mut its_second).is_none());
        assert!(others.iter_mut().all(|hand| once(hand).is_none()));
        assert_eq!(ROOM.made_room.load(Relaxed), given_up);
        drop((its_first, its_second, others, newer));
        // One that was asked to go when its time was over goes, whatever
        // it has said by then, and nobody else for it.
        let mut old = quiet(9321, long, 2).unwrap();
        let mut other = quiet(9322, long, 2).unwrap();
        seconds_pass(BEGUN_FOR);
        millis_pass(QUIET_FOR);
        let newer = quiet(9323, long, 2).unwrap();
        assert!(said_of(9321, None, 2));
        assert_eq!(once(&mut old), Some(()));
        assert!(once(&mut other).is_none());
        drop((old, other, newer));
        assert_eq!((handshakes(), begun().quiet), (before, 0));
    }

    /// Clients of one program look alike in what they say first, whatever
    /// addresses they come from. A kind that has an eighth of the places
    /// has no part in the last eighth of them, unless one that says
    /// nothing or one long under way makes way.
    #[tokio::test]
    async fn a_kind_of_client_has_no_part_in_the_last_of_the_places() {
        let _clock = CLOCK.lock().await;
        let before = handshakes();
        let long = Duration::from_secs(60);
        // A handshake whose client is of the kind `print`, and whether it
        // may begin.
        let of = |file: i32, print: u64| {
            let hand = quiet(file, long, 16).unwrap();
            (hand, said_of(file, Some(print), 16))
        };
        // While places are many, a kind may have as many as it likes:
        // five of sixteen, with nine of other kinds, and its fifth is the
        // fourteenth of all.
        let mut held: Vec<_> = (0..4).map(|n| of(9330 + n, 7)).collect();
        held.extend((0..9).map(|n| of(9340 + n, 100 + n as u64)));
        held.push(of(9334, 7));
        assert!(held.iter().all(|(_, begins)| *begins));
        // The last two are not for it: one more is not begun,
        let refused = ROOM.refused.load(Relaxed);
        let (turned_away, begins) = of(9350, 7);
        assert!(!begins && ROOM.refused.load(Relaxed) == refused + 1);
        // It has no place from then on, before its connection is closed.
        assert_eq!(handshakes(), before + 14);
        drop(turned_away);
        assert_eq!(handshakes(), before + 14);
        assert_eq!(begun().of_print.get(&7), Some(&5));
        // while another kind's is, and one of a kind that has less than an
        // eighth, to the last place.
        held.extend([of(9351, 100), of(9352, 200)]);
        assert!(held.iter().all(|(_, begins)| *begins));
        assert!(quiet(9353, long, 16).is_none());
        drop(held.split_off(14));
        // One that has said nothing for a moment makes way for one more of
        // the kind,
        let mut silent = quiet(9354, long, 16).unwrap();
        millis_pass(QUIET_FOR);
        held.push(of(9355, 7));
        assert!(held.last().unwrap().1);
        assert_eq!(once(&mut silent), Some(()));
        drop(silent);
        assert_eq!(begun().of_print.get(&7), Some(&6));
        assert!(!of(9356, 7).1);
        // and so does the oldest of all once it has had its time, which
        // here is one of the kind's own.
        seconds_pass(BEGUN_FOR);
        let (mut oldest, _) = held.remove(0);
        held.push(of(9357, 7));
        assert!(held.last().unwrap().1);
        assert_eq!(once(&mut oldest), Some(()));
        assert!(held.iter_mut().all(|(hand, _)| once(hand).is_none()));
        drop(oldest);
        // What comes through a proxy in front is of the proxy's kind, and
        // is counted for none; nor is one whose message was not read. Zero
        // is a kind as any.
        let in_front = begin(9358, ROOM.hold(1), long, 16, None, false).unwrap();
        assert!(said_of(9358, Some(7), 16));
        drop(in_front);
        let unread = quiet(9359, long, 16).unwrap();
        assert!(said_of(9359, None, 16));
        drop(unread);
        assert_eq!(begun().of_print.get(&7), Some(&6));
        held.push(of(9360, 0));
        assert!(held.last().unwrap().1 && begun().of_print.contains_key(&1));
        // One that was not noted here is nobody's to turn away.
        assert!(said_of(9399, Some(7), 16));
        drop(held);
        assert_eq!((handshakes(), begun().quiet), (before, 0));
        assert!(begun().of_print.is_empty());
    }

    #[tokio::test]
    async fn a_client_has_a_share_of_the_handshakes_when_many_are_under_way() {
        let _clock = CLOCK.lock().await;
        let before = handshakes();
        let long = Duration::from_secs(60);
        let of = |file: i32, client: &str| {
            let client = Some(client.parse().unwrap());
            let hand = begin(file, ROOM.hold(1), long, 16, client, true)?;
            assert!(said_of(file, None, 16));
            Some(hand)
        };
        // While few are under way, a client may have as many as it likes.
        let mut held: Vec<_> = (0..3)
            .map(|n| of(9200 + n, "203.0.113.5").unwrap())
            .collect();
        // Others fill half of the places,
        held.extend((0..6).map(|n| of(9210 + n, &format!("198.51.100.{n}")).unwrap()));
        // and then the client has an eighth of them, as one of its IPv6
        // network of 64 bits has with the others: one more is turned away,
        assert!(of(9220, "203.0.113.5").is_none());
        // or has the client's own oldest given up for it, once that has
        // been under way for long enough; not the others'.
        seconds_pass(BEGUN_FOR);
        let mut oldest = held.remove(0);
        held.push(of(9226, "203.0.113.5").unwrap());
        assert_eq!(once(&mut oldest), Some(()));
        drop(oldest);
        held.push(of(9221, "2001:db8:5::1").unwrap());
        held.push(of(9222, "2001:db8:5::2").unwrap());
        assert!(of(9223, "2001:db8:5::3").is_none());
        // while another client, or what carries many (`None`), has its own.
        held.push(of(9224, "203.0.113.6").unwrap());
        held.push(hand(9225, long, 16).unwrap());
        drop(held);
        assert_eq!(handshakes(), before);
        assert!(begun().of_client.is_empty());
    }

    #[tokio::test]
    async fn a_handshake_has_only_so_long() {
        let _clock = CLOCK.lock().await;
        let (before, files) = (handshakes(), ROOM.files());
        let began = std::time::Instant::now();
        let mut given_up = hand(9001, Duration::from_millis(200), 8).unwrap();
        assert_eq!(handshakes(), before + 1);
        assert_eq!(ROOM.files(), files + 1);
        assert!(once(&mut given_up).is_none());
        (&mut given_up).await;
        assert!(began.elapsed() >= Duration::from_millis(200));
        assert!(began.elapsed() < Duration::from_secs(5));
        // Over, it is counted no longer, and its file is given back.
        drop(given_up);
        assert_eq!(handshakes(), before);
        assert_eq!(ROOM.files(), files);
    }

    #[tokio::test]
    async fn the_handshake_longest_under_way_is_given_up_for_a_new_one() {
        let _clock = CLOCK.lock().await;
        let before = handshakes();
        let long = Duration::from_secs(60);
        let mut first = hand(9011, long, before + 2).unwrap();
        let mut second = hand(9012, long, before + 2).unwrap();
        // While both have only just begun, a third is turned away.
        assert!(hand(9013, long, before + 2).is_none());
        assert!(once(&mut first).is_none() && once(&mut second).is_none());
        // A client that means it is done by now: the first is given up.
        seconds_pass(BEGUN_FOR);
        let mut third = hand(9013, long, before + 2).unwrap();
        assert_eq!(once(&mut first), Some(()));
        assert!(once(&mut second).is_none() && once(&mut third).is_none());
        drop(first);
        assert_eq!(handshakes(), before + 2);
        // And so is the second, when room is needed for anything.
        assert_eq!(ask_begun_to_leave(), 1);
        assert_eq!(once(&mut second), Some(()));
        // The third has only just begun.
        assert_eq!(ask_begun_to_leave(), 0);
        assert!(once(&mut third).is_none());
        drop((second, third));
        assert_eq!(handshakes(), before);
    }

    #[tokio::test]
    async fn a_handshake_that_waits_for_a_certificate_is_not_given_up() {
        let _clock = CLOCK.lock().await;
        let before = handshakes();
        let mut waiting = hand(9021, Duration::from_millis(300), 8).unwrap();
        let awaited = awaits_certificate(9021).unwrap();
        assert_eq!(handshakes(), before + 1);
        // Not for another, however long it has been under way,
        seconds_pass(BEGUN_FOR);
        assert_eq!(ask_begun_to_leave(), 0);
        // and not for the time the certificate takes.
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(once(&mut waiting).is_none());
        // With the certificate there, it has what time it had left.
        let got = std::time::Instant::now();
        drop(awaited);
        tokio::time::timeout(Duration::from_secs(5), &mut waiting)
            .await
            .expect("given up when its time is over");
        assert!(got.elapsed() >= Duration::from_millis(200));
        drop(waiting);
        assert_eq!(handshakes(), before);

        // Only so many wait at once: one more is told not to.
        let most = most_awaited(ROOM.most());
        let hands: Vec<_> = (0..most as i32 + 1)
            .map(|n| hand(9100 + n, Duration::from_secs(60), usize::MAX).unwrap())
            .collect();
        let waits: Vec<_> = (0..most as i32)
            .map(|n| awaits_certificate(9100 + n).unwrap())
            .collect();
        assert!(awaits_certificate(9100 + most as i32).is_none());
        // Until one of them is over: the wait, not the handshake, which may
        // be held up by its client for as long as it has left.
        drop(waits);
        let last = awaits_certificate(9100 + most as i32);
        assert!(last.is_some());
        // Those whose wait is over are handshakes as the others are again,
        // which may be given up for another.
        assert_eq!(handshakes(), before + most + 1);
        seconds_pass(BEGUN_FOR);
        assert!(ask_begun_to_leave() > 0);
        drop((last, hands));
        assert_eq!(handshakes(), before);
    }

    #[tokio::test]
    async fn a_file_that_is_used_again_is_the_newer_connection() {
        let _clock = CLOCK.lock().await;
        let before = handshakes();
        // The first connection was closed and its file given to the second
        // before the first was taken off the list.
        let first = hand(9031, Duration::from_secs(60), 8).unwrap();
        let mut second = hand(9031, Duration::from_secs(60), 8).unwrap();
        drop(first);
        let awaited = awaits_certificate(9031).unwrap();
        seconds_pass(BEGUN_FOR);
        assert_eq!(ask_begun_to_leave(), 0);
        assert!(once(&mut second).is_none());
        drop((awaited, second));
        assert_eq!(handshakes(), before);
        // A file that nothing was noted for waits unbounded, as before.
        assert!(awaits_certificate(9032).is_some());
        assert_eq!(handshakes(), before);
    }

    /// Polls once.
    fn once<F: Future + Unpin>(future: &mut F) -> Option<F::Output> {
        let mut cx = Context::from_waker(Waker::noop());
        match Pin::new(future).poll(&mut cx) {
            Poll::Ready(output) => Some(output),
            Poll::Pending => None,
        }
    }

    #[test]
    fn a_connection_with_a_request_is_left_alone() {
        let busy = Arc::new(AtomicBool::new(false));
        let mut leave = {
            let busy = busy.clone();
            Leave::new(move || busy.load(Relaxed), false)
        };
        // Idle at first, and noted as such.
        assert!(once(&mut leave).is_none());
        assert!(leave.at.is_some());
        // Then its request comes: it is taken off the list for good.
        busy.store(true, Relaxed);
        assert!(once(&mut leave).is_none());
        assert!(leave.at.is_none());
        busy.store(false, Relaxed);
        assert!(once(&mut leave).is_none());
        assert!(leave.at.is_none());
    }

    #[test]
    fn calls_that_come_late_do_not_make_time_run_ahead() {
        let _clock = CLOCK.blocking_lock();
        second_passed();
        let before = SECONDS.load(Relaxed);
        // Sixty calls at once, as after a minute of being held up, are no
        // minute: at most the second that may just have turned.
        (0..60).for_each(|_| second_passed());
        assert!(SECONDS.load(Relaxed) <= before + 1);
    }

    #[test]
    fn the_longest_idle_is_asked_first() {
        let _clock = CLOCK.blocking_lock();
        let mut idle = Idle::default();
        let places: Vec<usize> = (0..5).map(|_| idle.add(Waker::noop().clone())).collect();
        // The second got a request and the fourth went away.
        idle.remove(places[1]);
        idle.remove(places[3]);
        assert_eq!(idle.waiting, 3);
        // None of them is asked before it has been idle for a while.
        assert!(idle.ask_oldest(IDLE_FOR).is_none());
        seconds_pass(IDLE_FOR);
        let asked =
            |idle: &Idle| -> Vec<bool> { places.iter().map(|p| idle.nodes[*p].asked).collect() };
        assert!(idle.ask_oldest(IDLE_FOR).is_some());
        assert_eq!(asked(&idle), [true, false, false, false, false]);
        assert!(idle.ask_oldest(IDLE_FOR).is_some());
        assert_eq!(asked(&idle), [true, false, true, false, false]);
        assert!(idle.ask_oldest(IDLE_FOR).is_some());
        assert_eq!(asked(&idle), [true, false, true, false, true]);
        assert!(idle.ask_oldest(IDLE_FOR).is_none());
        assert_eq!(idle.waiting, 0);
        // Places are used again.
        let again = idle.add(Waker::noop().clone());
        assert!(again == places[1] || again == places[3]);
        assert!(!idle.nodes[again].asked);
    }
}
