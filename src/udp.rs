//! Ports that pass on datagrams: `udp://:53`.
//!
//! UDP has no connections, so the proxy makes sessions of what it sees: a
//! client is an address and a port, and its first datagram is given an
//! upstream and a socket of its own towards it. What the client sends goes
//! out of that socket, and what comes back on it goes to the client, from
//! the port the client sent to. A session ends when neither has sent for
//! the site's `timeout`, or when the upstream has sent as many datagrams
//! as `responses` says.
//!
//! Each worker has a socket of its own on the port, and the kernel gives a
//! client's datagrams to the same one every time, so a session lives in
//! one worker and nothing of it is shared.
//!
//! What cannot be passed on is dropped, as a network would: there is
//! nobody to tell. How many sessions there may be is bounded twice: by the
//! room for open files, of which each takes one, and for each client
//! address, so that one address cannot take all of it by sending from
//! many ports, or by having others write its address on what they send.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant, SystemTime};

use porten_base::server::ShutdownWatch;
use tokio::net::UdpSocket;

use crate::limits::ROOM;
use crate::state::{Port, State};
use crate::upstream::InFlight;

/// The largest datagram there is.
const LARGEST: usize = 65_535;
/// How many sessions one client may have at once on a port, in one worker:
/// an address, or an IPv6 network of 64 bits, whoever has one having all of
/// its addresses. A resolver behind an address asks from a new port every
/// time, and each is a session for as long as it lasts.
const FOR_AN_ADDRESS: usize = 1024;

/// The sessions of every port and worker, each of which holds a file: they
/// take half of the room at the most, so that datagrams, which anyone can
/// send from any address, leave the other half to connections.
static SESSIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Whether one more session is within datagrams' share of the room, with
/// `sessions` under way and room for `most` files.
fn within_share(sessions: usize, most: usize) -> bool {
    sessions < most / 2
}

/// How long a session that was never carried on is kept, at the least,
/// before it gives way to another where there is no room. A client sends
/// again once it has its answer, within a round trip; without this a flood
/// of datagrams from addresses that are not the sender's would end each
/// session as soon as it began, and the honest ones with them.
const GIVES_WAY_AFTER: Duration = Duration::from_secs(1);
/// How long a session that was never carried on is kept when nobody sends,
/// at the most: as long as Linux keeps one that was never answered.
const QUIET_UNCARRIED: Duration = Duration::from_secs(30);

/// What a session has seen of its two ends. One that was answered and that
/// the client then sent to again is carried on: whoever sent from an
/// address that is not theirs never sees the answer, and only a guess
/// carries it on. As Linux's connection tracking has it, where such a
/// session is `ASSURED`.
const NEW: u8 = 0;
const ANSWERED: u8 = 1;
const CARRIED_ON: u8 = 2;

/// Sessions that were never carried on, of every port and worker, oldest
/// first: where datagrams' share of the room is taken, the oldest of them
/// gives way to a new one. Those carried on or over since are passed over.
static UNCARRIED: parking_lot::Mutex<VecDeque<Weak<Session>>> =
    parking_lot::Mutex::new(VecDeque::new());

/// Notes a new session among those that may give way.
fn note_uncarried(session: &Arc<Session>) {
    let mut uncarried = UNCARRIED.lock();
    uncarried.push_back(Arc::downgrade(session));
    // What is over is dropped from the front, and from anywhere once there
    // is much of it, so that it is not kept for long.
    while (uncarried.front()).is_some_and(|first| !may_give_way(first)) {
        uncarried.pop_front();
    }
    if uncarried.len()
        > SESSIONS
            .load(Relaxed)
            .saturating_mul(2)
            .saturating_add(1024)
    {
        uncarried.retain(may_give_way);
    }
}

/// Whether a session noted may still give way.
fn may_give_way(session: &Weak<Session>) -> bool {
    session.upgrade().is_some_and(|session| session.uncarried())
}

/// The first of `noted` that may give way now, if any: what is over or
/// carried on is dropped from the front meanwhile. The oldest is first, so
/// one that is too young means that all are.
fn first_to_give_way(noted: &mut VecDeque<Weak<Session>>) -> Option<Arc<Session>> {
    loop {
        match noted
            .front()?
            .upgrade()
            .filter(|session| session.uncarried())
        {
            Some(session) if session.since.elapsed() < GIVES_WAY_AFTER => return None,
            Some(session) => return Some(session),
            None => {
                noted.pop_front();
            }
        }
    }
}

/// Whether a session of any port and worker would give way now.
fn may_give_way_anywhere() -> bool {
    first_to_give_way(&mut UNCARRIED.lock()).is_some()
}

/// Ends the oldest session that was never carried on, of any port and
/// worker, if it is old enough, and gives its place in datagrams' share.
/// One that has left its table already, and is ending, is passed over.
fn give_way_anywhere() -> Option<Share> {
    loop {
        let victim = {
            let mut uncarried = UNCARRIED.lock();
            let victim = first_to_give_way(&mut uncarried)?;
            uncarried.pop_front();
            victim
        };
        let table = victim.table.upgrade();
        if table.is_some_and(|table| table.lock().remove(victim.client, &victim)) {
            return victim.give_way();
        }
    }
}

/// A session's place in datagrams' share of the room.
struct Share;

impl Share {
    fn take() -> Option<Share> {
        let sessions = SESSIONS.fetch_add(1, Relaxed);
        if !within_share(sessions, ROOM.most()) {
            SESSIONS.fetch_sub(1, Relaxed);
            return None;
        }
        Some(Share)
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        SESSIONS.fetch_sub(1, Relaxed);
    }
}
/// How many datagrams are taken from a socket before others get a turn.
const AT_ONCE: usize = 64;
/// How often it is said, at the most, that datagrams were dropped.
const SAID_EVERY: Duration = Duration::from_secs(10);

thread_local! {
    /// What a datagram is read into, and what one is put together in that
    /// goes out with a PROXY header before it: one of each for a thread,
    /// and none for a session.
    static PIECE: RefCell<Box<[u8]>> = RefCell::new(vec![0; LARGEST].into_boxed_slice());
    static WITH_HEADER: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Milliseconds since the proxy first asked: enough to tell how long a
/// session has been quiet, and small enough to keep in an atomic.
fn now() -> u64 {
    static BEGAN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    BEGAN.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// A worker's socket on a UDP port that is passed on.
pub struct Listener {
    socket: std::net::UdpSocket,
    at: SocketAddr,
    state: Arc<State>,
}

impl Listener {
    /// Binds right away, so that a port that cannot be had stops startup.
    /// The socket shares the port with those of the other workers. Where
    /// systemd passed one for the port, that one is read by the first
    /// worker alone: the kernel gives a socket's datagrams to whoever
    /// reads it, and a client's are to stay with one worker.
    pub fn bind(
        at: SocketAddr,
        worker: usize,
        state: Arc<State>,
    ) -> Result<Option<Listener>, String> {
        let failed = |e: io::Error| format!("cannot listen on UDP port {}: {e}", at.port());
        // Linux gives a client's datagrams to the same socket of those that
        // share a port every time. Other systems do not, and there one
        // worker has the port alone.
        if cfg!(not(target_os = "linux")) && worker > 0 {
            return Ok(None);
        }
        let socket = match crate::activation::passed_udp(at) {
            true if worker > 0 => return Ok(None),
            true => match crate::activation::udp(at) {
                Some(passed) => passed.map_err(failed)?,
                None => return Ok(None),
            },
            false => {
                let socket = socket2::Socket::new(
                    socket2::Domain::for_address(at),
                    socket2::Type::DGRAM,
                    Some(socket2::Protocol::UDP),
                )
                .map_err(failed)?;
                socket.set_reuse_port(true).map_err(failed)?;
                socket.bind(&at.into()).map_err(failed)?;
                socket.into()
            }
        };
        socket.set_nonblocking(true).map_err(failed)?;
        Ok(Some(Listener { socket, at, state }))
    }

    /// Passes datagrams on until the proxy is told to stop. Then the socket
    /// is closed at once and the sessions end with it: while it is open
    /// the kernel gives it a share of what arrives, which a proxy that has
    /// taken over is there to serve.
    pub async fn serve(self, mut shutdown: ShutdownWatch) {
        let socket = match UdpSocket::from_std(self.socket) {
            Ok(socket) => Arc::new(socket),
            Err(e) => {
                log::error!("cannot read UDP port {}: {e}", self.at.port());
                return;
            }
        };
        let here = Here {
            socket,
            at: self.at,
            state: self.state,
            sessions: Arc::new(parking_lot::Mutex::new(Sessions::default())),
            dropped: RefCell::new(Dropped::default()),
            over: tokio::sync::watch::channel(false).0,
        };
        loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                ready = here.socket.readable() => {
                    if ready.is_err() {
                        break;
                    }
                    for _ in 0..AT_ONCE {
                        let more = PIECE.with(|piece| {
                            let mut piece = piece.borrow_mut();
                            match here.socket.try_recv_from(&mut piece[..]) {
                                Ok((n, from)) => {
                                    here.datagram(from, &piece[..n]);
                                    true
                                }
                                Err(_) => false,
                            }
                        });
                        if !more {
                            break;
                        }
                    }
                    // Others get a turn before more is taken.
                    tokio::task::yield_now().await;
                }
            }
        }
        let _ = here.over.send(true);
    }
}

/// Why a datagram was dropped.
#[derive(Clone, Copy)]
enum Why {
    NotAllowed,
    Banned,
    NoUpstream,
    NoRoom,
    TooMany,
    NoSocket,
    GaveWay,
}

/// How many datagrams were dropped, by why, since it was last said.
#[derive(Default)]
struct Dropped {
    counts: [u64; 7],
    said: Option<Instant>,
}

impl Dropped {
    /// Counts one, and says what was dropped if that has not been said
    /// for a while: a line for every datagram would be as many lines as
    /// anybody cares to send datagrams.
    fn one(&mut self, why: Why, port: &Port) {
        self.counts[why as usize] += 1;
        if self.said.is_some_and(|said| said.elapsed() < SAID_EVERY) {
            return;
        }
        self.said = Some(Instant::now());
        let reasons = [
            "from addresses that are not allowed here",
            "from addresses that a site has banned",
            "with no upstream up",
            "with no room for another session",
            "from an address that has as many sessions as one may",
            "with no socket to be had for a session",
            "with no room, and a session that was never carried on ended to make some (not dropped)",
        ];
        let mut said = Vec::new();
        for (count, reason) in self.counts.iter_mut().zip(reasons) {
            if *count > 0 {
                said.push(format!("{count} {reason}"));
                *count = 0;
            }
        }
        log::warn!(
            "datagrams to {} were dropped: {}",
            port.name,
            said.join(", ")
        );
    }
}

/// The sessions of one worker on one port, by client.
#[derive(Default)]
struct Sessions {
    by_client: HashMap<SocketAddr, Arc<Session>>,
    /// How many each client has, whatever port it sends from: by address,
    /// or by IPv6 network of 64 bits; and those of them that may give way
    /// to another of its own, oldest first.
    of_address: HashMap<IpAddr, (usize, VecDeque<Weak<Session>>)>,
}

impl Sessions {
    /// Whether `address` may have another.
    fn room_for(&self, address: IpAddr) -> bool {
        let client = crate::security::subject(address);
        self.of_address.get(&client).map_or(0, |(count, _)| *count) < FOR_AN_ADDRESS
    }

    /// Whether one of `address`'s sessions would give way now.
    fn may_give_way_for(&mut self, address: IpAddr) -> bool {
        let client = crate::security::subject(address);
        (self.of_address.get_mut(&client))
            .is_some_and(|(_, uncarried)| first_to_give_way(uncarried).is_some())
    }

    /// Ends the oldest session of `address`'s that was never carried on, if
    /// it is old enough: whether one was. One that has left the table
    /// already, and is ending, is passed over.
    fn give_way_for(&mut self, address: IpAddr) -> bool {
        let client = crate::security::subject(address);
        loop {
            let Some((_, uncarried)) = self.of_address.get_mut(&client) else {
                return false;
            };
            let Some(victim) = first_to_give_way(uncarried) else {
                return false;
            };
            uncarried.pop_front();
            if self.remove(victim.client, &victim) {
                // Its place in the share goes back with it: the new one
                // takes it anew.
                drop(victim.give_way());
                return true;
            }
        }
    }

    fn add(&mut self, client: SocketAddr, session: Arc<Session>) {
        let (count, uncarried) = (self.of_address)
            .entry(crate::security::subject(client.ip()))
            .or_default();
        *count += 1;
        uncarried.push_back(Arc::downgrade(&session));
        while (uncarried.front()).is_some_and(|first| !may_give_way(first)) {
            uncarried.pop_front();
        }
        if uncarried.len() > *count * 2 + 16 {
            uncarried.retain(may_give_way);
        }
        self.by_client.insert(client, session);
    }

    /// Takes `session` out, if it is still the client's: another may have
    /// begun for the same client since. Whether it was.
    fn remove(&mut self, client: SocketAddr, session: &Arc<Session>) -> bool {
        if !(self.by_client.get(&client)).is_some_and(|there| Arc::ptr_eq(there, session)) {
            return false;
        }
        self.by_client.remove(&client);
        let subject = crate::security::subject(client.ip());
        if let Some((count, _)) = self.of_address.get_mut(&subject) {
            *count -= 1;
            if *count == 0 {
                self.of_address.remove(&subject);
            }
        }
        true
    }
}

/// One client's datagrams on their way to one upstream, and back.
struct Session {
    client: SocketAddr,
    port: Arc<Port>,
    /// The socket of its own towards the upstream.
    upstream: UdpSocket,
    to: SocketAddr,
    /// What each datagram to the upstream begins with, if anything.
    header: Vec<u8>,
    began: SystemTime,
    /// When either end last sent, as `now` has it.
    last: AtomicU64,
    /// Bytes and datagrams to the upstream, and to the client.
    sent: AtomicU64,
    sent_datagrams: AtomicU64,
    received: AtomicU64,
    received_datagrams: AtomicU64,
    /// Told when a datagram could not be sent because the upstream's
    /// machine has said that nothing listens there.
    gone: tokio::sync::Notify,
    /// What it has seen of its two ends: `NEW`, `ANSWERED`, `CARRIED_ON`.
    state: AtomicU8,
    /// When it began, to tell whether it may give way yet.
    since: Instant,
    /// Told when it is to give way to another.
    gave_way: tokio::sync::Notify,
    /// The table it is in, which it is taken out of when it gives way.
    table: Weak<parking_lot::Mutex<Sessions>>,
    _room: crate::limits::Held<'static>,
    /// Its place in datagrams' share, until it gives way.
    share: parking_lot::Mutex<Option<Share>>,
    _in_flight: Option<InFlight>,
}

impl Session {
    /// Whether it was never carried on, and has not given way yet.
    fn uncarried(&self) -> bool {
        self.state.load(Relaxed) != CARRIED_ON && self.share.lock().is_some()
    }

    /// Ends it to make room for another: its place in datagrams' share is
    /// given up at once, and its task is told.
    fn give_way(&self) -> Option<Share> {
        let share = self.share.lock().take();
        self.gave_way.notify_one();
        share
    }
}

/// A worker's socket on a port while it is read.
struct Here {
    socket: Arc<UdpSocket>,
    at: SocketAddr,
    state: Arc<State>,
    sessions: Arc<parking_lot::Mutex<Sessions>>,
    dropped: RefCell<Dropped>,
    /// Tells the sessions that the socket is no longer read.
    over: tokio::sync::watch::Sender<bool>,
}

impl Here {
    /// Passes one datagram on: to the upstream of its client's session,
    /// which begins with it if the client has none.
    fn datagram(&self, from: SocketAddr, data: &[u8]) {
        let known = self.sessions.lock().by_client.get(&from).cloned();
        let session = match known {
            // A client that sends again once it was answered carries the
            // session on.
            Some(session) => {
                if session.state.load(Relaxed) == ANSWERED {
                    session.state.store(CARRIED_ON, Relaxed);
                }
                session
            }
            None => match self.begin(from) {
                Ok(session) => session,
                Err((why, port)) => {
                    if let Some(port) = port {
                        self.dropped.borrow_mut().one(why, &port);
                    }
                    return;
                }
            },
        };
        let wrote = match session.header.is_empty() {
            true => sent_now(&session.upstream, data, None),
            false => WITH_HEADER.with(|whole| {
                let mut whole = whole.borrow_mut();
                whole.clear();
                whole.extend_from_slice(&session.header);
                whole.extend_from_slice(data);
                sent_now(&session.upstream, &whole, None)
            }),
        };
        match wrote {
            Ok(_) => {
                session.last.store(now(), Relaxed);
                session.sent.fetch_add(data.len() as u64, Relaxed);
                session.sent_datagrams.fetch_add(1, Relaxed);
            }
            // The upstream's machine has answered an earlier one with
            // "nothing listens here", and this is where that is heard:
            // the session is over.
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => session.gone.notify_one(),
            // One that the socket does not take is dropped, as anywhere
            // on its way.
            Err(_) => {}
        }
    }

    /// Begins a session for a client that has none: picks its upstream,
    /// opens a socket towards it, and has what comes back passed on.
    fn begin(&self, from: SocketAddr) -> Result<Arc<Session>, (Why, Option<Arc<Port>>)> {
        let port = self.state.runtime.load().udp.get(&self.at.port()).cloned();
        let Some(port) = port else {
            return Err((Why::NoUpstream, None));
        };
        let refused = |why: Why| (why, Some(port.clone()));
        if !port.site.admits(Some(from.ip())) {
            return Err(refused(Why::NotAllowed));
        }
        if port.site.deny_banned && crate::security::banned_anywhere(from.ip()).is_some() {
            return Err(refused(Why::Banned));
        }
        // Turned away before anything is spent on it, where nothing would
        // give way to it; a session gives way only once the rest is had.
        {
            let mut sessions = self.sessions.lock();
            if !sessions.room_for(from.ip()) && !sessions.may_give_way_for(from.ip()) {
                return Err(refused(Why::TooMany));
            }
        }
        let mut share = Share::take();
        if share.is_none() && !may_give_way_anywhere() {
            return Err(refused(Why::NoRoom));
        }
        let up =
            (port.pool.select(Some(from.ip()), &[])).ok_or_else(|| refused(Why::NoUpstream))?;
        let to = (up.addr.as_inet().copied()).ok_or_else(|| refused(Why::NoUpstream))?;
        let room = taken_from(&ROOM).ok_or_else(|| refused(Why::NoRoom))?;
        let upstream = towards(to).map_err(|_| refused(Why::NoSocket))?;
        {
            let mut sessions = self.sessions.lock();
            if !sessions.room_for(from.ip()) {
                if !sessions.give_way_for(from.ip()) {
                    return Err(refused(Why::TooMany));
                }
                drop(sessions);
                self.dropped.borrow_mut().one(Why::GaveWay, &port);
                // The place it gave back is this one's, if it had none.
                share = share.or_else(Share::take);
            }
        }
        let share = match share {
            Some(share) => share,
            None => {
                let share = give_way_anywhere().ok_or_else(|| refused(Why::NoRoom))?;
                self.dropped.borrow_mut().one(Why::GaveWay, &port);
                share
            }
        };
        // An upstream that is to be told whose datagrams these are is told
        // in each of them: the client, and the port it sent to.
        let header = match port.site.proxy.proxy_protocol {
            Some(_) => crate::proxy_protocol::written_for_a_datagram(from, self.at),
            None => Vec::new(),
        };
        let session = Arc::new(Session {
            client: from,
            upstream,
            to,
            header,
            began: SystemTime::now(),
            last: AtomicU64::new(now()),
            sent: AtomicU64::new(0),
            sent_datagrams: AtomicU64::new(0),
            received: AtomicU64::new(0),
            received_datagrams: AtomicU64::new(0),
            gone: tokio::sync::Notify::new(),
            state: AtomicU8::new(NEW),
            since: Instant::now(),
            gave_way: tokio::sync::Notify::new(),
            table: Arc::downgrade(&self.sessions),
            _room: room,
            share: parking_lot::Mutex::new(Some(share)),
            _in_flight: port.pool.begin(&up.addr),
            port,
        });
        self.sessions.lock().add(from, session.clone());
        note_uncarried(&session);
        tokio::spawn(answers(
            session.clone(),
            self.socket.clone(),
            self.sessions.clone(),
            self.over.subscribe(),
        ));
        Ok(session)
    }
}

/// Room for one more open file, if there is any.
fn taken_from(room: &'static crate::limits::Room) -> Option<crate::limits::Held<'static>> {
    room.take_one()
}

/// Sends a datagram at once or not at all, to where the socket is
/// connected or to `to`. The socket itself is asked, and not what tokio
/// last heard of it: a socket that has just been opened would be taken for
/// one that cannot send, and the datagram that began a session be lost.
fn sent_now(socket: &UdpSocket, data: &[u8], to: Option<SocketAddr>) -> io::Result<usize> {
    let socket = socket2::SockRef::from(socket);
    match to {
        Some(to) => socket.send_to(data, &to.into()),
        None => socket.send(data),
    }
}

/// A socket of its own towards an upstream: what the upstream sends to it
/// is this session's, and nothing else arrives on it.
fn towards(to: SocketAddr) -> io::Result<UdpSocket> {
    let any: SocketAddr = match to {
        SocketAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = std::net::UdpSocket::bind(any)?;
    socket.connect(to)?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket)
}

/// What a session's socket towards its upstream is watched for: what has
/// come, and on Linux an error besides. The answer of an upstream's
/// machine that nothing listens there is an error of the socket, which
/// Linux does not count as something to read.
fn watched() -> tokio::io::Interest {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        tokio::io::Interest::READABLE | tokio::io::Interest::ERROR
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        tokio::io::Interest::READABLE
    }
}

/// Whether what a socket is ready with is an error.
fn failed(ready: tokio::io::Ready) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        ready.is_error()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = ready;
        false
    }
}

/// How a session ended.
enum End {
    /// Neither end sent for the site's `timeout`.
    Quiet,
    /// The upstream sent as many datagrams as `responses` says.
    Answered,
    /// The upstream is not there, or its socket failed.
    Unreachable(io::Error),
    /// The proxy no longer reads the port.
    Over,
    /// It was never carried on, and gave way to another where there was
    /// no room.
    GaveWay,
}

/// Passes on to the client what a session's upstream sends, from the port
/// the client sent to, until the session ends. Then it is taken out of the
/// worker's sessions and has its line in the log.
async fn answers(
    session: Arc<Session>,
    here: Arc<UdpSocket>,
    sessions: Arc<parking_lot::Mutex<Sessions>>,
    mut over: tokio::sync::watch::Receiver<bool>,
) {
    let carried_quiet = Duration::from_secs(session.port.site.udp_quiet.max(1));
    let mut left = session.port.site.responses;
    let end = 'session: loop {
        let quiet = match session.state.load(Relaxed) {
            CARRIED_ON => carried_quiet,
            _ => carried_quiet.min(QUIET_UNCARRIED),
        };
        let quiet_for = Duration::from_millis(now().saturating_sub(session.last.load(Relaxed)));
        if quiet_for >= quiet {
            break End::Quiet;
        }
        tokio::select! {
            biased;
            _ = over.changed() => break End::Over,
            () = session.gave_way.notified() => break End::GaveWay,
            () = session.gone.notified() => {
                break End::Unreachable(io::ErrorKind::ConnectionRefused.into());
            }
            ready = session.upstream.ready(watched()) => {
                match ready {
                    Ok(ready) if failed(ready) => {
                        let said = session.upstream.take_error().ok().flatten();
                        let refused = || io::ErrorKind::ConnectionRefused.into();
                        break End::Unreachable(said.unwrap_or_else(refused));
                    }
                    Ok(_) => {}
                    Err(e) => break End::Unreachable(e),
                }
                for _ in 0..AT_ONCE {
                    let came = PIECE.with(|piece| {
                        let mut piece = piece.borrow_mut();
                        let n = session.upstream.try_recv(&mut piece[..])?;
                        // One that the socket does not take is dropped.
                        let _ = sent_now(&here, &piece[..n], Some(session.client));
                        Ok::<usize, io::Error>(n)
                    });
                    match came {
                        Ok(n) => {
                            let _ = (session.state).compare_exchange(NEW, ANSWERED, Relaxed, Relaxed);
                            session.last.store(now(), Relaxed);
                            session.received.fetch_add(n as u64, Relaxed);
                            session.received_datagrams.fetch_add(1, Relaxed);
                            if let Some(left) = left.as_mut() {
                                *left -= 1;
                                if *left == 0 {
                                    break 'session End::Answered;
                                }
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => break 'session End::Unreachable(e),
                    }
                }
            }
            // Looked at again when the time is up: whoever sent since has
            // moved it.
            () = tokio::time::sleep(quiet - quiet_for) => {}
        }
    };
    sessions.lock().remove(session.client, &session);
    ended(&session, end);
}

/// Writes the line of a session, and counts it with its site.
fn ended(session: &Session, end: End) {
    let lasted = session.began.elapsed().unwrap_or_default();
    session.port.stats.record(0, lasted);
    let error = match end {
        End::Quiet | End::Answered | End::Over | End::GaveWay => None,
        End::Unreachable(e) => {
            // The next sessions go elsewhere for a while, if they can.
            (session.port.pool).failed_to_connect(
                &porten_base::protocols::l4::socket::SocketAddr::Inet(session.to),
            );
            Some(format!("its upstream could not be reached: {e}"))
        }
    };
    if log::Level::Info > log::max_level() {
        return;
    }
    let mut line = crate::logger::Line::session(log::Level::Info);
    line.address("client", session.client.ip(), None);
    line.text("site", &session.port.name);
    line.address("upstream", session.to.ip(), Some(session.to.port()));
    line.number("ms", lasted.as_millis() as u64);
    line.number("sent", session.sent.load(Relaxed));
    line.number("received", session.received.load(Relaxed));
    line.number("datagrams_sent", session.sent_datagrams.load(Relaxed));
    line.number(
        "datagrams_received",
        session.received_datagrams.load(Relaxed),
    );
    if let Some(error) = error {
        line.text("error", &error);
    }
    line.write();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_address_has_only_so_many_sessions() {
        let port = Arc::new(Port {
            site: crate::config::Config::parse("udp://:53 {\n reverse_proxy 127.0.0.1:5353\n}\n")
                .unwrap()
                .ports
                .remove(0),
            name: "udp://:53".to_string(),
            pool: Arc::new(
                crate::upstream::Pool::new(
                    &crate::config::Config::parse(
                        "udp://:53 {\n reverse_proxy 127.0.0.1:5353\n}\n",
                    )
                    .unwrap()
                    .ports[0]
                        .proxy,
                    &[],
                    None,
                )
                .await,
            ),
            stats: crate::metrics::site("udp://:53 in a test"),
            acceptor: std::sync::OnceLock::new(),
        });
        let session = |client: SocketAddr| {
            Arc::new(Session {
                client,
                port: port.clone(),
                upstream: towards("127.0.0.1:5353".parse().unwrap()).unwrap(),
                to: "127.0.0.1:5353".parse().unwrap(),
                header: Vec::new(),
                began: SystemTime::now(),
                last: AtomicU64::new(0),
                sent: AtomicU64::new(0),
                sent_datagrams: AtomicU64::new(0),
                received: AtomicU64::new(0),
                received_datagrams: AtomicU64::new(0),
                gone: tokio::sync::Notify::new(),
                state: AtomicU8::new(NEW),
                since: Instant::now(),
                gave_way: tokio::sync::Notify::new(),
                table: Weak::new(),
                _room: ROOM.hold(0),
                share: parking_lot::Mutex::new(Share::take()),
                _in_flight: None,
            })
        };
        let at = |ip: &str, port: u16| SocketAddr::new(ip.parse().unwrap(), port);
        let mut sessions = Sessions::default();
        // One socket stands for all: what is counted is the table.
        let one = session(at("203.0.113.9", 1));
        for from in 0..FOR_AN_ADDRESS as u16 {
            assert!(sessions.room_for(one.client.ip()));
            sessions.add(at("203.0.113.9", 1000 + from), one.clone());
        }
        assert!(!sessions.room_for(one.client.ip()));
        // Another address is not held to what this one took.
        assert!(sessions.room_for("203.0.113.10".parse().unwrap()));
        // One that ends makes room for the next.
        sessions.remove(at("203.0.113.9", 1000), &one);
        assert!(sessions.room_for(one.client.ip()));
        // A session that is no longer its client's takes nothing out.
        let other = session(at("203.0.113.9", 1001));
        sessions.remove(at("203.0.113.9", 1001), &other);
        assert_eq!(sessions.by_client.len(), FOR_AN_ADDRESS - 1);
        for from in 1..FOR_AN_ADDRESS as u16 {
            sessions.remove(at("203.0.113.9", 1000 + from), &one);
        }
        assert!(sessions.by_client.is_empty() && sessions.of_address.is_empty());

        // An IPv6 network of 64 bits is one client, as for rate limits and
        // bans: whoever has one has all of its addresses.
        for n in 0..FOR_AN_ADDRESS as u16 {
            let client = at(&format!("2001:db8::{:x}", n + 1), 5000);
            assert!(sessions.room_for(client.ip()));
            sessions.add(client, one.clone());
        }
        assert!(!sessions.room_for("2001:db8::ffff:1".parse().unwrap()));
        assert!(sessions.room_for("2001:db8:0:1::1".parse().unwrap()));
    }

    /// A client that has as many sessions as one may has the oldest of
    /// them that was never carried on, if it is a second old, give way to
    /// a new one: one that sends from addresses that are not its own sends
    /// once, and never again. A session that was answered and sent to
    /// again stays, and so does one that is new.
    #[tokio::test]
    async fn a_session_never_carried_on_gives_way() {
        let config = "udp://:53 {\n reverse_proxy 127.0.0.1:5353\n}\n";
        let site = crate::config::Config::parse(config)
            .unwrap()
            .ports
            .remove(0);
        let pool = crate::upstream::Pool::new(&site.proxy, &[], None).await;
        let port = Arc::new(Port {
            site,
            name: "udp://:53".to_string(),
            pool: Arc::new(pool),
            stats: crate::metrics::site("udp://:53 in another test"),
            acceptor: std::sync::OnceLock::new(),
        });
        let upstream = towards("127.0.0.1:5353".parse().unwrap()).unwrap();
        let session = |client: SocketAddr, age: Duration, state: u8| {
            Arc::new(Session {
                client,
                port: port.clone(),
                upstream: UdpSocket::from_std(std::net::UdpSocket::from(
                    socket2::SockRef::from(&upstream).try_clone().unwrap(),
                ))
                .unwrap(),
                to: "127.0.0.1:5353".parse().unwrap(),
                header: Vec::new(),
                began: SystemTime::now(),
                last: AtomicU64::new(0),
                sent: AtomicU64::new(0),
                sent_datagrams: AtomicU64::new(0),
                received: AtomicU64::new(0),
                received_datagrams: AtomicU64::new(0),
                gone: tokio::sync::Notify::new(),
                state: AtomicU8::new(state),
                since: Instant::now() - age,
                gave_way: tokio::sync::Notify::new(),
                table: Weak::new(),
                _room: ROOM.hold(0),
                share: parking_lot::Mutex::new(Share::take()),
                _in_flight: None,
            })
        };
        let at = |port: u16| SocketAddr::new("203.0.113.7".parse().unwrap(), port);
        let old = Duration::from_secs(2);
        let mut sessions = Sessions::default();
        let mut kept = Vec::new();
        // The first was carried on, the second answered and no more, and
        // the rest were only sent to, a while ago.
        for n in 0..FOR_AN_ADDRESS as u16 {
            let state = [CARRIED_ON, ANSWERED]
                .get(n as usize)
                .copied()
                .unwrap_or(NEW);
            let one = session(at(1000 + n), old, state);
            sessions.add(one.client, one.clone());
            kept.push(one);
        }
        assert!(!sessions.room_for(at(1).ip()));
        // The oldest that was never carried on gives way, and is told.
        assert!(sessions.give_way_for(at(1).ip()));
        assert!(sessions.room_for(at(1).ip()));
        assert!(!sessions.by_client.contains_key(&at(1001)));
        assert!(sessions.by_client.contains_key(&at(1000)));
        assert!(kept[1].share.lock().is_none());
        assert!(
            tokio::time::timeout(Duration::from_secs(1), kept[1].gave_way.notified())
                .await
                .is_ok()
        );
        // One that has left the table already, and is ending, is passed
        // over: what it would give back is given already.
        assert!(sessions.remove(at(1002), &kept[2]));
        let new = session(at(1), Duration::ZERO, NEW);
        sessions.add(new.client, new.clone());
        assert!(sessions.give_way_for(at(1).ip()));
        assert!(!sessions.by_client.contains_key(&at(1003)));
        assert!(kept[2].share.lock().is_some());
        // Then the next.
        let new = session(at(4), Duration::ZERO, NEW);
        sessions.add(new.client, new.clone());
        assert!(sessions.give_way_for(at(1).ip()));
        assert!(!sessions.by_client.contains_key(&at(1004)));
        // One carried on since it was noted is passed over.
        kept[5].state.store(CARRIED_ON, Relaxed);
        sessions.add(at(2), session(at(2), Duration::ZERO, NEW));
        assert!(sessions.give_way_for(at(1).ip()));
        assert!(sessions.by_client.contains_key(&at(1005)));
        assert!(!sessions.by_client.contains_key(&at(1006)));
        // Once those left that were never carried on are new, nothing
        // gives way: another is turned away.
        for one in kept.iter().skip(7) {
            one.state.store(CARRIED_ON, Relaxed);
        }
        sessions.add(at(3), session(at(3), Duration::ZERO, NEW));
        sessions.add(at(5), session(at(5), Duration::ZERO, NEW));
        assert!(!sessions.room_for(at(1).ip()));
        assert!(!sessions.may_give_way_for(at(1).ip()));
        assert!(!sessions.give_way_for(at(1).ip()));
        assert!(sessions.by_client.contains_key(&at(1)));
        // Nor does a session of another client give way to this one.
        let other = SocketAddr::new("203.0.113.8".parse().unwrap(), 1);
        sessions.add(other, session(other, old, NEW));
        assert!(!sessions.give_way_for(at(1).ip()));

        // Where sessions have their half of the room, the oldest of every
        // port and worker that was never carried on gives way, and its
        // place is the new one's: it is taken out of its table there.
        let table = Arc::new(parking_lot::Mutex::new(Sessions::default()));
        let elsewhere = |port: u16, age: Duration, state: u8| {
            let one = session(
                SocketAddr::new("198.51.100.1".parse().unwrap(), port),
                age,
                state,
            );
            let one = Arc::new(Session {
                table: Arc::downgrade(&table),
                ..Arc::into_inner(one).unwrap()
            });
            table.lock().add(one.client, one.clone());
            note_uncarried(&one);
            one
        };
        let carried = elsewhere(1, old, CARRIED_ON);
        let oldest = elsewhere(2, old, NEW);
        let young = elsewhere(3, Duration::ZERO, ANSWERED);
        assert!(give_way_anywhere().is_some());
        assert!(oldest.share.lock().is_none());
        assert!(!table.lock().by_client.contains_key(&oldest.client));
        assert!(table.lock().by_client.contains_key(&carried.client));
        // The young one is left its round trip.
        assert!(give_way_anywhere().is_none());
        assert!(young.share.lock().is_some());
    }

    #[test]
    fn datagrams_leave_half_of_the_room_to_connections() {
        assert!(within_share(0, 10) && within_share(4, 10));
        assert!(!within_share(5, 10));
        assert!(within_share(1 << 40, usize::MAX));
    }
}
