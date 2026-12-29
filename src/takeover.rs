//! A proxy that takes over from the one that runs, with no moment in which
//! nobody listens.
//!
//! A restart used to be stop and start: the old process stopped listening,
//! waited out its grace period for the connections it had, and only then
//! was a new one started. For that long the port answered nobody, and the
//! longer the grace period, which is what is kind to WebSockets, the longer
//! the outage.
//!
//! What others do:
//!
//! - nginx, HAProxy and Envoy all give the new process the very sockets the
//!   old one listens on: inherited across `exec` (nginx), or sent over a
//!   Unix socket (HAProxy's `-x`, Envoy's hot restart). None opens new ones
//!   beside the old. When a listening socket is closed, the kernel throws
//!   away the connections that wait on it to be accepted, and a socket of
//!   one's own beside the old one has a queue of its own. HAProxy did it
//!   that way until 1.8 and lost about one connection in ten thousand a
//!   second on each reload.
//! - In HAProxy the new process says when it is ready, and only then are
//!   the old ones told to stop; if it never does, they are kept.
//! - HAProxy sends its sockets to whoever can open the socket it does that
//!   over, and Envoy's is one that file permissions do not protect.
//!
//! So here: a proxy started with `--replace` asks the running one, over the
//! socket its commands arrive on, for the sockets it listens on, and
//! listens on those. The two then serve side by side. When the new one is
//! ready it says so, and the old one stops accepting and leaves as it does
//! when told to stop: requests are finished, and WebSockets are closed a few
//! at a time over the grace period. A new one that goes away before it was
//! ready has changed nothing.
//!
//! The asking process must be this proxy's own user, which the kernel says
//! and not the asker; the socket is in a directory that is that user's
//! alone besides.
//!
//! HTTP/3 does not travel this way yet. A packet finds its connection by
//! the socket it arrives on, and two processes reading one socket would
//! each get some of the other's. The new one therefore waits for the old
//! one to finish its HTTP/3 connections before it opens the port; a client
//! that tries in between is refused, and goes on over TCP.

use std::io::{self, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::Ordering::{Relaxed, SeqCst};
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::time::Duration;

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Interest};
use tokio::sync::watch;

use crate::sockets;

/// The exchange as it is spoken here. One that asks in another is refused,
/// and can still be started the old way.
const VERSION: &str = "1";
/// Sockets in one message. The kernel takes 253.
const AT_ONCE: usize = 200;
/// How long the running proxy waits for the new one to be ready. One that
/// is there and says nothing would otherwise keep it from its commands.
const PATIENCE: Duration = Duration::from_secs(300);
/// How long the new proxy waits for the running one to give its sockets:
/// one that is starting itself answers when it has started.
const STARTING: Duration = Duration::from_secs(60);
/// The most that is read of what the running proxy says, and the most
/// sockets taken from it: far beyond what a proxy has.
const MOST_SAID: usize = 256 * 1024;
const MOST_SOCKETS: usize = 4096;
/// The most workers a proxy says it has: more is no proxy's word.
pub const MOST_WORKERS: usize = 1024;
/// How long the new proxy waits for the running one to answer that it
/// leaves, which it does at once.
const ANSWER: Duration = Duration::from_secs(10);
/// What a worker's listener waits on, as Pingora asks for it.
const BACKLOG: i32 = 65535;

/// A socket this process listens on, by what it is for.
struct Held {
    name: String,
    socket: socket2::Socket,
}

/// The sockets this process listens on, for the proxy that replaces it.
static HELD: Mutex<Vec<Held>> = Mutex::new(Vec::new());
/// The sockets the proxy before this one gave, until they are listened on.
static GIVEN: Mutex<Vec<(String, OwnedFd)>> = Mutex::new(Vec::new());
/// The connection to the proxy before this one, until it is told to stop.
static BEFORE: Mutex<Option<UnixStream>> = Mutex::new(None);
/// Whether this process takes over from another.
static REPLACING: AtomicBool = AtomicBool::new(false);
/// The process this one takes over from, where the system says which.
static BEFORE_PROCESS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
/// Whether the proxy this one takes over from passes on what it knows of
/// its clients.
static STATE_COMES: AtomicBool = AtomicBool::new(false);
/// Whether this process has handed its work to another, and is leaving.
static HANDED_OVER: AtomicBool = AtomicBool::new(false);

/// Whether this proxy was started to replace another and did not take
/// over: nobody was found, or one that does not hand over to it. What that
/// one still listens on by itself is then waited for, not failed on.
static WAITS: AtomicBool = AtomicBool::new(false);

/// Whether this proxy started beside one in another container that did not
/// hand over to it.
static BESIDE: AtomicBool = AtomicBool::new(false);

/// Whether this proxy waits for the HTTP/3 port because it found it in use
/// when it started, without having taken over from anyone.
static UDP_AWAITED: AtomicBool = AtomicBool::new(false);

/// How often a port that is in use is tried again.
const AGAIN: Duration = Duration::from_millis(500);

/// The pod of the proxy that this one took over from, where that one said.
static BEFORE_POD: Mutex<Option<String>> = Mutex::new(None);

/// Whether this proxy asked to take over as a pod, and said that it keeps
/// the connection (see `takeback`).
static AS_POD: AtomicBool = AtomicBool::new(false);

/// The version of the exchange in which a proxy says which pod it is, and
/// is told which pod it asks. One that has no such name asks in the first
/// version, word for word as before.
const NAMED: &str = "2";

/// The longest line a proxy sends to ask: the words, and a pod's name; and
/// the proof of the key, or the line before a command that has it.
pub const LONGEST: u64 = 64 + 5 + 253 + 128;

/// What a proxy answers one that it took over from itself. That one must
/// not serve beside this one, and waits to be stopped: so the words are to
/// stay as they are, for a proxy of an earlier version to know them by.
const NOT_BACK: &str = "it took over from that pod and does not hand back";
/// What a proxy answers the pod it took the work back from, whose proxy
/// ended after taking over: see `takeback`. That one is not to serve, and
/// waits; the words stay as they are, for later versions to know them by.
const NOT_AGAIN: &str = "it took the work back from that pod, whose proxy ended after taking over, and does not hand over to it again";
/// Whether a proxy is taking over from this one right now.
static TAKING: AtomicBool = AtomicBool::new(false);
/// How many workers this process has, which the next one will have too.
static WORKERS: AtomicUsize = AtomicUsize::new(0);
/// How many of this process's HTTP/3 listeners are still at work.
static HTTP3_AT_WORK: AtomicUsize = AtomicUsize::new(0);
/// Whether the HTTP/3 port is this process's to open.
static HTTP3_FREE: Mutex<Option<watch::Sender<bool>>> = Mutex::new(None);

/// Whether this process still waits for the HTTP/3 port, which is the
/// proxy's that it takes over from.
static HTTP3_AWAITED: AtomicBool = AtomicBool::new(false);

/// Whether HTTP/3 is not yet to be had from this process: it has taken
/// over from a proxy that is still finishing on the port. What is said to
/// clients about HTTP/3 waits for that too.
pub fn http3_awaited() -> bool {
    HTTP3_AWAITED.load(Relaxed)
}

/// A WebSocket that goes from one proxy to the next: its two sockets, what
/// is known of it, and what was read from either end and not yet written
/// to the other.
pub struct Passed {
    pub client: OwnedFd,
    pub upstream: OwnedFd,
    pub about: Vec<u8>,
    pub to_upstream: Vec<u8>,
    pub to_client: Vec<u8>,
    /// Its turn in a shutdown of the proxy that it comes from, which it
    /// keeps if it is not taken and stays there. In another proxy it has
    /// none yet.
    pub turn: Option<crate::drain::Turn>,
}

/// Where WebSockets that are handed over go: to the task that speaks with
/// the proxy which has taken over, if that one takes them.
static TUNNELS: Mutex<Option<tokio::sync::mpsc::UnboundedSender<Passed>>> = Mutex::new(None);
/// Whether the proxy that has taken over takes those whose upstream is
/// reached over TLS as well.
static TUNNELS_OVER_TLS: AtomicBool = AtomicBool::new(false);
/// Whether the proxy this one takes over from hands them over.
static TUNNELS_COME: AtomicBool = AtomicBool::new(false);
/// What runs the connections that were handed to this proxy.
static TUNNELLING: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
/// The most that is said about one of them, and the most that goes with
/// it of what was read: a client may have sent a quarter of a megabyte
/// before it was answered, and an upstream a megabyte with its answer.
pub const MOST_ABOUT: usize = 64 * 1024;
pub const MOST_HELD: usize = 2 * 1024 * 1024;
/// How many WebSockets are on their way to the proxy that took over at
/// once (see `tunnel::turns`). They go at about 70,000 a second: a turn
/// takes a few milliseconds.
const TURN: usize = 128;

/// A socket of this process's own for what `socket` is the number of.
/// Pingora gives the sockets of a connection as numbers only, and a process
/// started again to take the work back inherits its sockets as numbers (see
/// `takeback`); nothing safe turns a number into a socket: this is the one
/// place that takes its word for it. Whoever calls holds the socket open.
#[allow(unsafe_code)]
pub fn duplicate(socket: std::os::fd::RawFd) -> io::Result<OwnedFd> {
    // SAFETY: the number is that of a stream which the caller keeps open
    // until this has returned, so it names an open file for as long as it
    // is borrowed here.
    let borrowed = unsafe { BorrowedFd::borrow_raw(socket) };
    borrowed.try_clone_to_owned()
}

/// Whether a WebSocket that is handed over has somewhere to go: a proxy
/// has taken over that asked for them.
pub fn tunnels_go() -> bool {
    locked(&TUNNELS).is_some()
}

/// Whether one whose upstream is reached over TLS goes too: the proxy that
/// has taken over said that it takes those.
pub fn takes_upstream_tls() -> bool {
    TUNNELS_OVER_TLS.load(Relaxed)
}

/// What a proxy that asks to take over says of itself after its process
/// number: whether it takes WebSockets, and those whose upstream is
/// reached over TLS. A word that is not known is passed over.
fn takes(who: &str) -> (bool, bool) {
    let words = who.split(" pod ").next().unwrap_or("");
    let tunnels =
        who.split(' ').nth(1) == Some("state") && who.split(' ').nth(2) == Some("tunnels");
    let over_tls = tunnels
        && words
            .split(' ')
            .any(|word| word == crate::tunnel::UPSTREAM_TLS_WORD);
    (tunnels, over_tls)
}

/// WebSockets given to be handed over that have not gone yet: out of the
/// hands of what served them, and counted nowhere else until they are sent,
/// or kept here where they cannot be.
static ON_THEIR_WAY: AtomicUsize = AtomicUsize::new(0);

/// Whether WebSockets have gone to the proxy that has taken over that it has
/// not been told the end of yet: it is told once a moment has passed with
/// none, and says then how many it took.
static UNTOLD: AtomicBool = AtomicBool::new(false);

/// Whether WebSockets are on their way to the proxy that has taken over, or
/// it has not been told yet that they have all come.
pub fn handing_over() -> bool {
    ON_THEIR_WAY.load(Relaxed) > 0 || UNTOLD.load(Relaxed)
}

/// Where a hand-over of WebSockets is, while one goes on: how many
/// connections may still go (those that hold a place, see `tunnel`), how
/// many are on their way, and whether the proxy that took over is still to
/// be told the end. `None` once nothing is left to go, or where no proxy
/// takes them. Read in the order in which a connection goes from one count
/// to the next, each counted in the next before it leaves the one before:
/// one on its way is not missed between two of them.
pub fn still_going() -> Option<(usize, usize, bool)> {
    if !tunnels_go() {
        return None;
    }
    let places = crate::tunnel::places();
    let on_their_way = ON_THEIR_WAY.load(SeqCst);
    let untold = UNTOLD.load(SeqCst);
    (places > 0 || on_their_way > 0 || untold).then_some((places, on_their_way, untold))
}

/// Gives a WebSocket to the proxy that has taken over. If there is none
/// that takes it, it comes back.
pub fn pass_tunnel(passed: Passed) -> Result<(), Passed> {
    let tunnels = locked(&TUNNELS);
    let Some(tunnels) = tunnels.as_ref() else {
        return Err(passed);
    };
    ON_THEIR_WAY.fetch_add(1, SeqCst);
    tunnels.send(passed).map_err(|back| {
        ON_THEIR_WAY.fetch_sub(1, SeqCst);
        back.0
    })
}

/// Asks the proxy before this one for its WebSockets and takes them, until
/// that proxy has ended. `free` is called when it says that it is done
/// with HTTP/3.
///
/// Each comes as a line, `tunnel <a> <b> <c>`, with its two sockets, and
/// behind the line `a` bytes of what is known of it, `b` bytes that its
/// client sent and its upstream has not been given, and `c` bytes the
/// other way.
fn tunnels(mut before: UnixStream, free: impl Fn()) {
    if before.write_all(b"tunnels\n").is_err() {
        return;
    }
    let runtime = TUNNELLING.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(WORKERS.load(Relaxed).max(1))
            .thread_name("websockets")
            .enable_all()
            .build()
            .expect("a runtime")
    });
    // The sockets are not to be inherited: a proxy that this one starts
    // to replace it is given them in its turn, and would have them twice,
    // one of each never to be closed.
    #[cfg(target_os = "linux")]
    let received = RecvFlags::CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let received = RecvFlags::empty();
    let mut taken = 0usize;
    // What has come and is not yet a whole line, or a whole WebSocket.
    let mut said: Vec<u8> = Vec::new();
    let mut sockets = std::collections::VecDeque::new();
    let mut bytes = vec![0u8; 64 * 1024];
    'taking: loop {
        while let Some(end) = said.iter().position(|byte| *byte == b'\n') {
            let line = String::from_utf8_lossy(&said[..end]).into_owned();
            let mut words = line.split(' ');
            let whole = match words.next() {
                Some("tunnel") => {
                    let sizes: Vec<usize> = words.filter_map(|size| size.parse().ok()).collect();
                    let [about, up, down] = sizes[..] else {
                        break 'taking;
                    };
                    if about > MOST_ABOUT || up > MOST_HELD || down > MOST_HELD {
                        break 'taking;
                    }
                    let whole = end + 1 + about + up + down;
                    if said.len() < whole {
                        // The rest of it is still to come.
                        break;
                    }
                    let (Some(client), Some(upstream)) = (sockets.pop_front(), sockets.pop_front())
                    else {
                        break 'taking;
                    };
                    let rest = &said[end + 1..whole];
                    let passed = Passed {
                        client,
                        upstream,
                        about: rest[..about].to_vec(),
                        to_upstream: rest[about..about + up].to_vec(),
                        to_client: rest[about + up..].to_vec(),
                        turn: None,
                    };
                    runtime.spawn(crate::tunnel::adopted(passed));
                    taken += 1;
                    whole
                }
                Some("http3") => {
                    free();
                    end + 1
                }
                Some("tunnels") => {
                    log::info!(
                        "took {} from the proxy before this one",
                        crate::tunnel::called(taken, false)
                    );
                    end + 1
                }
                _ => end + 1,
            };
            said.drain(..whole);
        }
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let got = rustix::net::recvmsg(
            &before,
            &mut [IoSliceMut::new(&mut bytes)],
            &mut control,
            received,
        );
        let Ok(got) = got else { break };
        for message in control.drain() {
            if let RecvAncillaryMessage::ScmRights(given) = message {
                sockets.extend(given.inspect(not_inherited));
            }
        }
        if got.bytes == 0 {
            break;
        }
        said.extend_from_slice(&bytes[..got.bytes]);
    }
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Opens a listening socket at `addr`, with every setting a worker's
/// listener has. `shared` lets other sockets listen at the same address.
fn bind(addr: SocketAddr, shared: bool) -> io::Result<socket2::Socket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if shared {
        socket.set_reuse_port(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(BACKLOG)?;
    Ok(socket)
}

/// The socket to listen on for `name` at `addr`: the one that the proxy
/// before this one listened on, if it gave one, and a new one if not. It is
/// kept for the proxy that comes after.
pub fn listener(name: &str, addr: SocketAddr, shared: bool) -> io::Result<socket2::Socket> {
    let given = {
        let mut given = locked(&GIVEN);
        let at = given.iter().position(|(its, _)| its == name);
        at.map(|at| given.swap_remove(at).1)
    };
    let socket = match given {
        Some(given) => {
            let socket = socket2::Socket::from(given);
            // What it was named is the other proxy's word. That it is a
            // socket of this kind, at this address, is asked of the socket.
            let at = socket.local_addr().ok().and_then(|at| at.as_socket());
            let there = at.is_some_and(|at| crate::activation::serves(at, addr));
            if !there || socket.r#type().ok() != Some(socket2::Type::STREAM) {
                return Err(io::Error::other(format!(
                    "the running proxy gave a socket for it that is not one at {addr}"
                )));
            }
            // Not for a program this one may start, and never one to wait
            // on: whoever gave it is not taken at its word for either.
            socket.set_cloexec(true)?;
            socket.set_nonblocking(true)?;
            socket
        }
        // One that systemd passed, if it passed one for this address.
        None => match crate::activation::tcp(addr) {
            Some(passed) => passed?,
            None => bind(addr, shared)?,
        },
    };
    let own = socket.try_clone()?;
    locked(&HELD).push(Held {
        name: name.to_string(),
        socket,
    });
    Ok(own)
}

/// The UDP socket that the proxy before this one gave for `name`, if it
/// gave one at `at`. Kept for the proxy that comes after, as a listener is.
pub fn given_udp(name: &str, at: SocketAddr) -> Option<std::net::UdpSocket> {
    let socket = socket2::Socket::from(given_named(name)?);
    // What it was named is the other proxy's word. That it is a socket of
    // this kind, at this address, is asked of the socket.
    let its = socket.local_addr().ok().and_then(|its| its.as_socket());
    let there = its.is_some_and(|its| crate::activation::serves(its, at));
    if !there || socket.r#type().ok() != Some(socket2::Type::DGRAM) {
        log::warn!("the running proxy gave a socket for {name} that is not one at {at}");
        return None;
    }
    socket.set_cloexec(true).ok()?;
    socket.set_nonblocking(true).ok()?;
    keep(name, socket.try_clone().ok()?);
    Some(socket.into())
}

/// What the proxy before this one gave by `name`, taken out of what it gave.
pub fn given_named(name: &str) -> Option<OwnedFd> {
    let mut given = locked(&GIVEN);
    let at = given.iter().position(|(its, _)| its == name)?;
    Some(given.swap_remove(at).1)
}

/// Everything the proxy before this one gave by a name that begins with
/// `prefix`, taken out of what it gave.
pub fn given_starting(prefix: &str) -> Vec<(String, OwnedFd)> {
    let mut given = locked(&GIVEN);
    let (found, rest) = std::mem::take(&mut *given)
        .into_iter()
        .partition(|(name, _)| name.starts_with(prefix));
    *given = rest;
    found
}

/// Keeps a socket of this process for the proxy that comes after.
pub fn keep(name: &str, socket: socket2::Socket) {
    locked(&HELD).push(Held {
        name: name.to_string(),
        socket,
    });
}

/// Whether a proxy that was started to replace another and found `found`
/// waits for an address that is in use, where it would otherwise fail.
/// Failing is what tells whoever started it, except in a container, which
/// is then started again and fails again while the old one is only stopped
/// when the new one serves. So: one beside a proxy in another container,
/// and the first process of a container that found nobody, as when the old
/// one keeps its sockets elsewhere. And one that took the work back from a
/// proxy that is being stopped, which may still have the admin port.
fn waits(found: &Found, process: u32) -> bool {
    match found {
        Found::Beside | Found::TookBack(_) => true,
        Found::Nobody => process == 1,
        Found::Gave(_) | Found::HandedOver | Found::Refused => false,
    }
}

/// Whether this proxy started beside one in another container that did not
/// hand over to it, or took the work back from one. The commands are then
/// for this one: it is the one that stays.
pub fn beside() -> bool {
    BESIDE.load(Relaxed)
}

/// A socket to listen on that is this proxy's alone, as the admin port is:
/// there now, or there when whoever has the address lets go of it.
///
/// A proxy that was started to replace another and could not take over
/// from it finds such an address in use, by that very proxy. It is not to
/// fail on it: in a container it would be started again and fail again,
/// and the old one is only stopped when the new one serves. It serves
/// without, and listens there when the address is free.
pub struct Listener {
    name: String,
    addr: SocketAddr,
    now: Option<std::net::TcpListener>,
}

impl Listener {
    /// The socket for `name` at `addr`: the one the proxy before this one
    /// gave, a new one, or one for later if the address is in use and this
    /// proxy is one that waits for it.
    pub fn at(name: &str, addr: SocketAddr) -> io::Result<Listener> {
        let now = match listener(name, addr, false) {
            Ok(socket) => Some(socket.into()),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && WAITS.load(Relaxed) => {
                log::warn!(
                    "{addr} is in use, by the proxy that this one was started to replace as it seems: this one listens there when it is free"
                );
                None
            }
            Err(e) => return Err(e),
        };
        Ok(Listener {
            name: name.to_string(),
            addr,
            now,
        })
    }

    /// The socket, when it is there.
    pub async fn get(&self) -> io::Result<tokio::net::TcpListener> {
        if let Some(now) = &self.now {
            return now.try_clone().and_then(tokio::net::TcpListener::from_std);
        }
        loop {
            tokio::time::sleep(AGAIN).await;
            match listener(&self.name, self.addr, false) {
                Ok(socket) => {
                    log::info!("{} is free now: listening there", self.addr);
                    return tokio::net::TcpListener::from_std(socket.into());
                }
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => {}
                Err(e) => return Err(e),
            }
        }
    }
}

impl From<std::net::TcpListener> for Listener {
    fn from(listener: std::net::TcpListener) -> Listener {
        Listener {
            name: String::new(),
            addr: listener
                .local_addr()
                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0))),
            now: Some(listener),
        }
    }
}

/// Whether anyone has the UDP port at `at`: a socket that does not share
/// cannot be opened there then.
fn udp_in_use(at: SocketAddr) -> bool {
    use socket2::{Domain, Protocol, Socket, Type};
    let tried = Socket::new(Domain::for_address(at), Type::DGRAM, Some(Protocol::UDP))
        .and_then(|socket| socket.bind(&at.into()));
    tried.is_err_and(|e| e.kind() == io::ErrorKind::AddrInUse)
}

/// For a proxy that was started to replace another and did not take over:
/// if the HTTP/3 port at `at` is someone's, it is left to them until they
/// are gone, as it is to a proxy that hands over. Two processes on one UDP
/// port each get some of the other's packets, and a connection that loses
/// packets that way is a broken one.
pub fn wait_for_udp(at: SocketAddr) {
    // In use by the socket that systemd passed for it, if it did.
    if !WAITS.load(Relaxed) || !udp_in_use(at) || crate::activation::passed_udp(at) {
        return;
    }
    // The port is in use by sockets that were given to this one: by the
    // proxy itself before it started again to take the work back.
    let ours = format!("udp {at} ");
    if locked(&GIVEN)
        .iter()
        .any(|(name, _)| name.starts_with(&ours))
    {
        return;
    }
    log::warn!(
        "UDP port {} is in use, by the proxy that this one was started to replace as it seems: HTTP/3 is served when it is free",
        at.port()
    );
    *locked(&HTTP3_FREE) = Some(watch::channel(false).0);
    HTTP3_AWAITED.store(true, Relaxed);
    UDP_AWAITED.store(true, Relaxed);
    let wait = move || {
        while udp_in_use(at) {
            std::thread::sleep(AGAIN);
        }
        http3_port_free();
    };
    if let Err(e) = std::thread::Builder::new()
        .name("udp-port".into())
        .spawn(wait)
    {
        log::warn!("cannot wait for the HTTP/3 port: {e}");
    }
}

/// Whether the HTTP/3 port is not this proxy's to open yet: it takes over
/// from a proxy that still has connections there, or found the port in use
/// when it was started to replace one.
pub fn http3_port_awaited() -> bool {
    replacing() || UDP_AWAITED.load(Relaxed)
}

/// Closes this process's own hold on the sockets it listens on: for when
/// it stops accepting. A socket that another proxy has taken stays open
/// there; one that nobody else has is closed by this, and whoever connects
/// after is refused.
pub fn let_go() {
    locked(&HELD).clear();
}

/// Copies of the sockets this process listens on, by name.
fn held_copies() -> io::Result<Vec<(String, socket2::Socket)>> {
    locked(&HELD)
        .iter()
        .map(|held| Ok((held.name.clone(), held.socket.try_clone()?)))
        .collect()
}

/// Closes the sockets this process was given and has not listened on: for
/// one that took the work back and no longer has a port it had. Connections
/// would wait on such a socket for nobody.
pub fn forget_given() {
    let mut given = locked(&GIVEN);
    if !given.is_empty() {
        let names: Vec<&str> = given.iter().map(|(name, _)| name.as_str()).collect();
        log::info!("no longer listened on: {}", names.join(", "));
    }
    given.clear();
}

/// The name of a worker's listener.
pub fn worker(addr: &str, worker: usize) -> String {
    format!("tcp {addr} {worker}")
}

/// Where a socket cannot be received so, has it closed in a program that
/// this one starts, as one received with `CMSG_CLOEXEC` is.
fn not_inherited(socket: &OwnedFd) {
    #[cfg(not(target_os = "linux"))]
    let _ = rustix::io::fcntl_setfd(socket, rustix::io::FdFlags::CLOEXEC);
    #[cfg(target_os = "linux")]
    let _ = socket;
}

/// Says how many workers this process has.
pub fn set_workers(workers: usize) {
    WORKERS.store(workers, Relaxed);
}

/// Whether this process takes over from another.
pub fn replacing() -> bool {
    REPLACING.load(Relaxed)
}

/// Whether the proxy this one takes over from is the one that started it,
/// as an upgrade does. That one speaks for the two of them to a service
/// manager, which listens to one process of a service.
pub fn started_by_the_one_before() -> bool {
    let before = BEFORE_PROCESS.load(Relaxed);
    before != 0 && u32::try_from(nix::unistd::getppid().as_raw()) == Ok(before)
}

/// Whether this process has handed its work to another.
pub fn handed_over() -> bool {
    HANDED_OVER.load(Relaxed)
}

/// Whether whoever is at the other end of `stream` is in another container:
/// a process there has no number here, and the kernel says so.
#[cfg(target_os = "linux")]
fn apart(stream: impl AsFd) -> bool {
    peer(stream).is_some_and(|(_, process)| process.is_none())
}

#[cfg(not(target_os = "linux"))]
fn apart(_: impl AsFd) -> bool {
    false
}

/// Whether this proxy took over from the proxy of `pod`: it serves that
/// one's address, and that pod is ready as long as this proxy is.
pub fn took_over_from(pod: &str) -> bool {
    locked(&BEFORE_POD).as_deref() == Some(pod)
}

/// Whether whoever is at the other end of `stream` is in this container, or
/// on this machine where there are none. Where the system does not say,
/// it is taken to be.
pub fn in_this_container(stream: impl AsFd) -> bool {
    !apart(stream)
}

/// What a pod without a hand-over key answers a pod that asks to take
/// over.
const NO_KEY_BETWEEN_PODS: &str =
    "it has no hand-over key (handover_key), without which pods do not hand over to each other";

/// What it answers another pod's command.
pub const NO_KEY_FOR_COMMANDS: &str = "this proxy has no hand-over key (handover_key), without which it takes commands from its own container only";

/// Whether this proxy is in a pod of a cluster with no key to tell a proxy
/// by. A node's directory is there for every pod that may mount it, to
/// read is enough, and a pod says for itself which user it runs as:
/// without a key, any of them that asks as a proxy does was handed every
/// client, and answered every command. So pods hand over to each other,
/// and take each other's commands, with a key or not at all (the review of
/// 2026-12-13, M1, and the second look at it). Containers outside a
/// cluster share a volume that only they are given, and are let be.
///
/// Another pod is known by having no number here (`apart`): a pod that
/// sees the node's processes (`hostPID`) cannot tell one, and has to have
/// the key.
fn keyless() -> bool {
    crate::container::in_cluster() && !crate::handover_key::set()
}

/// Whether `command` from whoever is at the other end of `stream` is
/// refused for coming from another container to a pod that has no key:
/// all are, but whether this one is ready. One that asks to take over is
/// answered where that is done. Another container of the same pod is
/// another container: nothing tells it from another pod's.
pub fn refuses_command_from(stream: impl AsFd, command: &str) -> bool {
    refuses_command(command, apart(stream), keyless())
}

fn refuses_command(command: &str, apart: bool, keyless: bool) -> bool {
    apart && keyless && !crate::handover_key::needs_no_key(command)
}

/// Whether a proxy hands over to the one that asks, and if not, why.
///
/// `apart`: the two are in different containers. `own` and `theirs`: the
/// pods the two say they are, or the containers (see `container`; a pod
/// below is either). `before`: the pod this proxy took over from. `again`:
/// theirs is a pod this proxy took the work back from. `keyless`: this is
/// a pod of a cluster with no hand-over key (see `keyless`).
///
/// Between containers both have to say which pod they are. Whatever runs
/// containers starts a proxy again when it ends, and one that was started
/// again after handing over would ask for everything back: it is known by
/// its pod, and refused. Two that cannot be told apart are not safe from
/// that, so they do not hand over at all. Nor is the work given again to a
/// pod whose proxy ended after it had taken over: see `takeback`.
///
/// On one machine, or in one container, nothing of this is asked: a proxy
/// that has handed over leaves there, and nothing starts it again.
fn hands_over(
    apart: bool,
    own: Option<&str>,
    theirs: Option<&str>,
    before: Option<&str>,
    again: bool,
    keyless: bool,
) -> Result<(), &'static str> {
    // Before anything is said of what this proxy took over or took back.
    if apart && keyless {
        return Err(NO_KEY_BETWEEN_PODS);
    }
    if again {
        return Err(NOT_AGAIN);
    }
    // One that says it is this very pod is no other pod coming back: two
    // proxies in one container replace each other as on any machine.
    if theirs.is_some() && theirs == before && theirs != own {
        return Err(NOT_BACK);
    }
    if !apart {
        return Ok(());
    }
    match (own, theirs) {
        (_, None) => Err(
            "it hands over to a proxy in another container only if that one says which pod or container it is (POD_NAME, or the ID of its container)",
        ),
        (None, _) => Err(
            "it does not know which pod or container it is (POD_NAME is not set, and the ID of its container cannot be seen), and so does not hand over to a proxy in another container",
        ),
        (Some(own), Some(theirs)) if own == theirs => {
            Err("the proxy that asks is in another container and goes by this one's name")
        }
        _ => Ok(()),
    }
}

/// What a proxy that asked to take over found.
pub enum Found {
    /// No proxy runs with this storage.
    Nobody,
    /// One runs and gave its listening sockets: it has so many workers,
    /// which this one is then to have too.
    Gave(usize),
    /// One runs in another container and does not hand over to this one,
    /// which was said in the log: this one starts as if nobody ran. The
    /// two share the ports until that one is stopped.
    Beside,
    /// The one that runs took over from this very pod: this is a proxy
    /// that handed over, ended, and was started again. It is not to serve.
    HandedOver,
    /// This proxy was started again in place to take the work back from
    /// one that had taken it over and ended (see `takeback`): it listens on
    /// the sockets it kept, and has as many workers as before.
    TookBack(usize),
    /// The one that runs took the work back from this very pod, whose
    /// proxy ended after taking over: this is that proxy, started again. It
    /// is not to serve.
    Refused,
}

/// Whether a proxy that has handed its work over stays until it is told to
/// stop: when it is the first process of a container. Whatever runs the
/// container starts that process again when it ends, and it would ask for
/// the work back from the one that has just taken it. On a machine of its
/// own a proxy that has handed over leaves, and nothing starts it again.
fn stays(handed_over: bool, process: u32) -> bool {
    handed_over && process == 1
}

/// What a proxy does when its work is done, before it leaves: one that has
/// handed over and is the first process of its container holds nothing any
/// more and waits to be told to stop, as Kubernetes tells the old pod once
/// the new one is ready. If it was told while it finished what it had, it
/// leaves at once.
pub fn stay_until_stopped() {
    if !stays(handed_over(), std::process::id()) || crate::stop::signal_came() {
        return;
    }
    log::info!(
        "this proxy has handed over and holds nothing any more: it is the first process of its container, where leaving would have it started again, so it waits to be told to stop"
    );
    log::logger().flush();
    // The signal says so in the log as it comes (`stop`).
    crate::stop::wait_for_signal();
}

/// Asks the proxy that runs with this storage for its listening sockets.
/// Returns how many workers it has, which this one is then to have too, or
/// `None` if no proxy runs. What it gave is listened on through
/// [`listener`], and [`ready`] tells it to stop.
pub fn take_over(storage: &Path) -> Result<Found, String> {
    // One that was started again to take the work back asks nobody: it has
    // its sockets.
    let found = match crate::takeback::received() {
        Some(back) => {
            *locked(&GIVEN) = back.sockets;
            Found::TookBack(back.workers)
        }
        None => ask(storage)?,
    };
    WAITS.store(waits(&found, std::process::id()), Relaxed);
    BESIDE.store(matches!(found, Found::Beside | Found::TookBack(_)), Relaxed);
    Ok(found)
}

/// Whether a proxy answers at the control socket for this storage. The
/// connection is closed at once, which it takes for no command at all.
pub fn someone_runs(storage: &Path) -> bool {
    sockets::places(storage)
        .into_iter()
        .any(|place| UnixStream::connect(place.join(sockets::CONTROL)).is_ok())
}

fn ask(storage: &Path) -> Result<Found, String> {
    let running = sockets::places(storage)
        .into_iter()
        .find_map(|place| UnixStream::connect(place.join(sockets::CONTROL)).ok());
    let Some(running) = running else {
        return Ok(Found::Nobody);
    };
    let apart = apart(&running);
    ask_of(running, apart, keyless())
}

/// Asks the proxy at the other end of `running` for its work. `apart`: it
/// is in another container. `keyless`: this is a pod of a cluster with no
/// hand-over key, which asks another pod for nothing (see `keyless`).
fn ask_of(mut running: UnixStream, apart: bool, keyless: bool) -> Result<Found, String> {
    let cannot = |e: io::Error| format!("cannot take over from the running proxy: {e}");
    // Whatever answers there is listened to, and listened on: it has to be
    // this user's own proxy. The directory says so already, except where
    // the sockets are kept in a storage that others can write to.
    if !same_user(&running) {
        return Err(
            "what answers at the control socket runs as another user: it is not replaced from here"
                .to_string(),
        );
    }
    if apart && keyless {
        log::warn!(
            "the proxy that runs is in another pod, and this one has no hand-over key (handover_key), without which pods do not hand over to each other: nothing is taken over from it, and this one starts beside it. See \"Kubernetes\" in the README for the key"
        );
        return Ok(Found::Beside);
    }
    // A proxy that is still starting answers when it has started.
    running.set_read_timeout(Some(STARTING)).map_err(cannot)?;
    BEFORE_PROCESS.store(process_of(&running).unwrap_or(0), Relaxed);
    // The last word asks for what the running proxy knows of its clients,
    // which one from before there was such a thing takes no notice of.
    // And one more word, for its WebSockets, where this proxy takes them,
    // and another for those of them whose upstream is reached over TLS.
    let tunnels = match crate::tunnel::on() {
        true => format!(" tunnels {}", crate::tunnel::UPSTREAM_TLS_WORD),
        false => String::new(),
    };
    // And one for HTTP/3, where this proxy serves it: it reads the UDP
    // sockets it is given, and passes on what is the running proxy's.
    let tunnels = match crate::relay::on() {
        true => format!("{tunnels} {}", crate::relay::WORD),
        false => tunnels,
    };
    // And which pod this is, where it has been told, or toward another
    // container which container: see `hands_over` and `container`. A pod
    // keeps the connection for as long as it lives, for the one before it
    // to take the work back if it ends: see `takeback`.
    let own = crate::container::name(apart);
    let asked = match &own {
        Some(pod) => format!(
            "takeover {NAMED} {} state{tunnels} {} pod {pod}\n",
            std::process::id(),
            crate::takeback::WORD,
        ),
        None => format!("takeover {VERSION} {} state{tunnels}\n", std::process::id()),
    };
    // Where a key is set, the line proves this proxy has it, and the
    // answer has to prove the running one has it too.
    let (asked, token) = crate::handover_key::proven(&asked);
    running.write_all(asked.as_bytes()).map_err(cannot)?;

    let mut said = Vec::new();
    let mut sockets = Vec::new();
    loop {
        let mut bytes = [0u8; 4096];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(AT_ONCE))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        // Not for a program this one starts: the proxy that replaces it
        // is given what it has in its turn, and those it starts beside it
        // nothing.
        #[cfg(target_os = "linux")]
        let received = RecvFlags::CMSG_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let received = RecvFlags::empty();
        let got = rustix::net::recvmsg(
            &running,
            &mut [IoSliceMut::new(&mut bytes)],
            &mut control,
            received,
        )
        .map_err(|e| cannot(e.into()))?;
        for message in control.drain() {
            if let RecvAncillaryMessage::ScmRights(given) = message {
                sockets.extend(given.inspect(not_inherited));
            }
        }
        said.extend_from_slice(&bytes[..got.bytes]);
        if said.len() > MOST_SAID || sockets.len() > MOST_SOCKETS {
            return Err("the running proxy says more than a proxy has to say".to_string());
        }
        // A refusal is one line; what is given ends with a line that says so.
        let refused = said.contains(&b'\n') && !said.starts_with(b"ok ");
        if got.bytes == 0 || refused || said.ends_with(b"\nend\n") {
            break;
        }
    }
    let said = String::from_utf8_lossy(&said);
    let mut lines = said.lines();
    let first = lines.next().unwrap_or("");
    // What is given by one that does not show it has the key is let go:
    // whoever could put a socket where the proxy's is would hand this one
    // sockets that it listens on too, and bans of its own. A proxy from
    // before there was a key does not show it either: one in another
    // container is let be, as one that does not hand over.
    let first = match crate::handover_key::answer_proven(first, token.as_deref()) {
        Ok(first) => first,
        Err(no) if first.starts_with("ok ") => {
            drop(sockets);
            if apart {
                log::warn!("{no}: nothing is taken over from it, and this one starts beside it");
                return Ok(Found::Beside);
            }
            return Err(format!("cannot take over: {no}"));
        }
        Err(_) => first.to_string(),
    };
    let first = first.as_str();
    // One that was asked by a pod says which pod it is itself.
    let (first, theirs) = match first.rsplit_once(" pod ") {
        Some((first, pod)) if first.starts_with("ok ") && crate::kube::is_name(pod) => {
            (first, Some(pod.to_string()))
        }
        _ => (first, None),
    };
    // It says whether it will pass on what it knows of its clients.
    let (first, come) = match first.strip_suffix(" tunnels") {
        Some(first) => (first, true),
        None => (first, false),
    };
    TUNNELS_COME.store(come, Relaxed);
    let (first, state) = match first.strip_suffix(" state") {
        Some(first) => (first, true),
        None => (first, false),
    };
    STATE_COMES.store(state, Relaxed);
    let Some(workers) = first
        .strip_prefix("ok ")
        .and_then(|n| n.parse::<usize>().ok())
        .filter(|n| *n <= MOST_WORKERS)
    else {
        if first == NOT_BACK {
            return Ok(Found::HandedOver);
        }
        if first == NOT_AGAIN {
            return Ok(Found::Refused);
        }
        // From a pod without a key, which sees this one as another pod
        // though this one, seeing the node's processes (`hostPID`), did
        // not see it so: as between any two pods that do not hand over.
        if first == NO_KEY_BETWEEN_PODS {
            log::warn!(
                "the proxy that runs does not hand over ({first}): this one starts beside it"
            );
            return Ok(Found::Beside);
        }
        // Whatever runs these containers stops that one when this one
        // serves: the WebSockets it has are then closed a few at a time,
        // as they were before there was a hand-over.
        if apart {
            let said = match first {
                "" => "it closed the connection",
                said => said,
            };
            log::warn!(
                "the proxy that runs in another container does not hand over ({said}): this one starts beside it"
            );
            return Ok(Found::Beside);
        }
        return Err(match first {
            "" => "the running proxy closed the connection without handing over".to_string(),
            // A proxy from before there was such a thing.
            said if said.starts_with("unknown command") => {
                "the running proxy is too old to be replaced while it runs: stop it and start this one"
                    .to_string()
            }
            said => format!("the running proxy does not hand over: {said}"),
        });
    };
    let names: Vec<&str> = lines.take_while(|line| *line != "end").collect();
    if names.len() != sockets.len() || !said.ends_with("\nend\n") {
        return Err(format!(
            "the running proxy named {} listening sockets and sent {}",
            names.len(),
            sockets.len()
        ));
    }
    // A proxy from before the two said which pod they are hands over to
    // whoever its user is, and leaves when it has: in a container it would
    // be started again and ask for everything back. It is left alone,
    // which it takes for this one having gone away.
    if apart && (own.is_none() || theirs.is_none()) {
        log::warn!(
            "the proxy that runs in another container {}: nothing is taken over from it, and this one starts beside it",
            match own {
                None =>
                    "cannot be told which pod or container this is (POD_NAME is not set, and the ID of this container cannot be seen)",
                Some(_) =>
                    "does not say which pod or container it is (it is from before proxies in two containers handed over)",
            }
        );
        return Ok(Found::Beside);
    }
    *locked(&BEFORE_POD) = theirs;
    let given = names.into_iter().map(str::to_string).zip(sockets);
    *locked(&GIVEN) = given.collect();
    AS_POD.store(own.is_some(), Relaxed);
    *locked(&BEFORE) = Some(running);
    *locked(&HTTP3_FREE) = Some(watch::channel(false).0);
    HTTP3_AWAITED.store(true, Relaxed);
    REPLACING.store(true, Relaxed);
    // Taken over for certain: the bans come after this proxy serves.
    if state {
        awaiting_bans();
    }
    Ok(Found::Gave(workers.max(1)))
}

/// How a proxy that asked to take over came to serve.
pub enum Took {
    /// The proxy before it has stopped accepting and is leaving.
    Over,
    /// The proxy before it went away in the meantime: this one has its
    /// sockets, and serves alone.
    Alone,
}

/// Tells the proxy before this one that this one is ready, which is its
/// word to stop accepting and leave. Sockets it gave that this one has no
/// use for, a port that is no longer served, are closed here.
///
/// An error is that proxy saying it no longer waits: it serves on, and
/// this process must not serve beside it. A proxy that has died says
/// nothing, and this one then serves in its place.
pub fn ready() -> Result<Took, String> {
    let Some(mut before) = locked(&BEFORE).take() else {
        return Ok(Took::Alone);
    };
    locked(&GIVEN).clear();
    let free = http3_port_free;
    let mut answer = Vec::new();
    let mut byte = [0u8; 1];
    let _ = before.set_read_timeout(Some(ANSWER));
    if before.write_all(b"ready\n").is_ok() {
        while answer.len() < 16 && !answer.ends_with(b"\n") {
            match before.read(&mut byte) {
                Ok(1) => answer.push(byte[0]),
                _ => break,
            }
        }
    }
    match answer.as_slice() {
        // Taken over. A pod keeps the connection for as long as it lives,
        // as it said it would: see `takeback`.
        b"ok\n" if AS_POD.load(Relaxed) => {
            bans_in_after(BANS_WAIT);
            crate::takeback::hold(&before)
        }
        b"ok\n" => bans_in_after(BANS_WAIT),
        // Not a word: its end of the connection is closed, as that of a
        // process that is no longer there.
        b"" => {
            free();
            bans_in();
            return Ok(Took::Alone);
        }
        _ => {
            bans_in();
            return Err(
                "the running proxy waited for this one, gave up, and serves on: start this one again"
                    .to_string(),
            );
        }
    }
    let _ = before.set_read_timeout(None);
    // It says when it has finished with HTTP/3, and its end says so too.
    let waits = std::thread::Builder::new().name("takeover".to_string());
    let waiting = waits.spawn(move || {
        let mut before = std::io::BufReader::new(before);
        if STATE_COMES.load(Relaxed) {
            passed_on(&mut before);
            bans_in();
        }
        // Its WebSockets, if it hands them over.
        if TUNNELS_COME.load(Relaxed) {
            tunnels(before.into_inner(), free);
            free();
            return;
        }
        // Then a line when it is done with HTTP/3, or its end.
        let mut line = std::io::Read::take(&mut before, 128);
        let _ = std::io::BufRead::read_line(&mut line, &mut String::new());
        free();
    });
    match waiting {
        Ok(_) => Ok(Took::Over),
        Err(e) => Err(format!("cannot start a thread: {e}")),
    }
}

/// The HTTP/3 port is this process's from here on. Kept for workers that
/// ask only later: the proxy before may say so before any of them has
/// started, and a channel's `send` keeps nothing that nobody waits for yet.
fn http3_port_free() {
    if let Some(free) = locked(&HTTP3_FREE).as_ref() {
        free.send_replace(true);
    }
    HTTP3_AWAITED.store(false, Relaxed);
}

/// Takes in what the proxy before this one knows of its clients, which it
/// says once it has stopped accepting: the bans in force, those that have
/// ended and are remembered, and what it has counted towards limits and
/// bans. Until its last word, or its end.
///
/// Each piece is a line that says what it is and how long, and then that
/// many bytes: the messages that replicas tell each other the same things
/// with.
pub(crate) fn passed_on(before: &mut impl std::io::BufRead) {
    let mut heard = crate::security::Heard::default();
    let (mut bans, mut rules) = (0, 0);
    let mut all = false;
    loop {
        // A line is a few words: no more of one is read than that.
        let mut line = String::new();
        let mut some = std::io::Read::take(&mut *before, 128);
        if std::io::BufRead::read_line(&mut some, &mut line).unwrap_or(0) == 0 {
            break;
        }
        // One that reads the UDP sockets now may say so first.
        if line.trim_end() == "http3" {
            http3_port_free();
            continue;
        }
        let mut words = line.split_whitespace();
        let (Some("state"), Some(what)) = (words.next(), words.next()) else {
            break;
        };
        if what == "end" {
            all = true;
            break;
        }
        let length = words.next().and_then(|n| n.parse::<usize>().ok());
        let Some(length) = length.filter(|n| *n <= MOST_SAID) else {
            break;
        };
        let mut message = vec![0u8; length];
        if before.read_exact(&mut message).is_err() {
            break;
        }
        match what {
            "bans" => bans += crate::replicas::bans_passed_on(&message),
            "counts" => rules += crate::replicas::counts_passed_on(&message, &mut heard),
            // Something that a later version tells.
            _ => {}
        }
    }
    if !all {
        log::warn!(
            "the proxy before this one did not get to say all it knows of its clients: what it said is kept, the rest starts over"
        );
    }
    if bans + rules > 0 {
        log::info!(
            "from the proxy before this one: {bans} bans in force, and what it had counted under {rules} rules"
        );
    }
}

/// Whether the bans of the proxy before this one are on their way.
static BANS_AWAITED: AtomicBool = AtomicBool::new(false);
static BANS_IN: tokio::sync::Notify = tokio::sync::Notify::const_new();
/// The longest that a request waits for them.
const BANS_WAIT: Duration = Duration::from_secs(3);

/// The proxy before this one will pass on its bans: from now on, until
/// they are in, a client's request waits for them. The proxy before stops
/// accepting before it passes them on, so this one would let a banned
/// client in meanwhile, as one that it knows nothing of. For a few seconds
/// at most, whatever becomes of them.
fn awaiting_bans() {
    BANS_AWAITED.store(true, SeqCst);
    // Whatever becomes of this proxy's start.
    bans_in_after(Duration::from_secs(60));
}

/// Has the bans taken to be in after `wait`, come what may.
fn bans_in_after(wait: Duration) {
    let _ = std::thread::Builder::new()
        .name("bans".to_string())
        .spawn(move || {
            std::thread::sleep(wait);
            bans_in();
        });
}

/// The bans of the proxy before are in, or will not come.
fn bans_in() {
    BANS_AWAITED.store(false, SeqCst);
    BANS_IN.notify_waiters();
}

/// Returns once this proxy knows the bans of the proxy before it, if any
/// are on their way: at once, but in the moment of a hand-over.
pub async fn bans_known() {
    if !BANS_AWAITED.load(Relaxed) {
        return;
    }
    let notified = BANS_IN.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if !BANS_AWAITED.load(SeqCst) {
        return;
    }
    let _ = tokio::time::timeout(BANS_WAIT, notified).await;
}

/// What this proxy knows of its clients, as `pass_on` says it, written to
/// `to` all at once: for the program this process becomes when it takes
/// the work back.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn write_state(to: &mut impl Write) -> io::Result<()> {
    let mut piece = |what: &str, message: &[u8]| -> io::Result<()> {
        to.write_all(format!("state {what} {}\n", message.len()).as_bytes())?;
        to.write_all(message)
    };
    for part in 0..crate::security::PARTS {
        for message in crate::replicas::bans_to_pass_on(part) {
            piece("bans", &message)?;
        }
    }
    for message in crate::replicas::counts_to_pass_on() {
        piece("counts", &message)?;
    }
    to.write_all(b"state end\n")
}

/// Returns when the HTTP/3 port is this process's to open: at once, unless
/// it takes over from a proxy that still has HTTP/3 connections.
pub async fn http3_free() {
    let Some(mut free) = locked(&HTTP3_FREE).as_ref().map(|free| free.subscribe()) else {
        return;
    };
    let _ = free.wait_for(|free| *free).await;
}

/// One HTTP/3 listener of this process at work, for as long as this lives.
pub struct Http3AtWork;

impl Http3AtWork {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        HTTP3_AT_WORK.fetch_add(1, Relaxed);
        Http3AtWork
    }
}

impl Drop for Http3AtWork {
    fn drop(&mut self) {
        HTTP3_AT_WORK.fetch_sub(1, Relaxed);
    }
}

/// Who is at the other end of `stream`, by the kernel's word: the user, and
/// the process where it has a number here.
///
/// Asked through nix, which gives the numbers as the kernel does. A process
/// in another container has no number in this one, and the kernel says 0
/// for it. rustix (1.1) keeps the process in a type that is never 0, so
/// that an answer with 0 in it reads as no answer at all, and with it a
/// peer in another container as nobody.
#[cfg(target_os = "linux")]
fn peer(stream: impl AsFd) -> Option<(u32, Option<u32>)> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    let is = getsockopt(&stream, PeerCredentials).ok()?;
    Some((is.uid(), numbered(is.pid())))
}

#[cfg(not(target_os = "linux"))]
fn peer(stream: impl AsFd) -> Option<(u32, Option<u32>)> {
    let (uid, _) = nix::unistd::getpeereid(stream).ok()?;
    Some((uid.as_raw(), None))
}

/// The process number the kernel gave, if it is one.
#[cfg_attr(
    not(any(target_os = "linux", target_vendor = "apple")),
    allow(dead_code)
)]
fn numbered(process: i32) -> Option<u32> {
    u32::try_from(process).ok().filter(|process| *process != 0)
}

/// The process at the other end of `stream`, where the system says.
fn process_of(stream: impl AsFd) -> Option<u32> {
    peer(stream).and_then(|(_, process)| process)
}

/// The process at the other end of `stream`, for whether it is the one
/// an upgrade started: macOS says that too, though not which container a
/// process is in. None where the system does not say.
fn process_asking(stream: impl AsFd) -> Option<u32> {
    #[cfg(target_os = "linux")]
    return process_of(stream);
    #[cfg(target_vendor = "apple")]
    return (nix::sys::socket::getsockopt(&stream, nix::sys::socket::sockopt::LocalPeerPid))
        .ok()
        .and_then(numbered);
    #[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
    {
        let _ = stream;
        None
    }
}

/// One proxy at a time takes over: this is held for as long as one does.
struct Taking;

impl Taking {
    fn begin() -> Option<Taking> {
        (TAKING.compare_exchange(false, true, Relaxed, Relaxed))
            .ok()
            .map(|_| Taking)
    }
}

impl Drop for Taking {
    fn drop(&mut self) {
        TAKING.store(false, Relaxed);
    }
}

/// Whether whoever is at the other end of `stream` runs as this process's
/// user. The kernel says so, not the other end.
fn same_user(stream: impl AsFd) -> bool {
    let own = nix::unistd::geteuid().as_raw();
    peer(stream).is_some_and(|(theirs, _)| theirs == own)
}

/// Sends `text` with `sockets` attached, all of it.
async fn send(
    stream: &mut tokio::net::UnixStream,
    text: &[u8],
    sockets: &[BorrowedFd<'_>],
) -> io::Result<()> {
    let sent = loop {
        stream.writable().await?;
        let tried = stream.try_io(Interest::WRITABLE, || {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(AT_ONCE))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            if !control.push(SendAncillaryMessage::ScmRights(sockets)) {
                return Err(io::Error::other("too many sockets for one message"));
            }
            let text = [IoSlice::new(text)];
            Ok(rustix::net::sendmsg(
                &*stream,
                &text,
                &mut control,
                SendFlags::empty(),
            )?)
        });
        match tried {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            tried => break tried?,
        }
    };
    // The sockets went with the first byte.
    stream.write_all(&text[sent..]).await
}

/// Tells the proxy that has taken over what this one knows of its clients:
/// see `passed_on`.
async fn pass_on(to: &mut tokio::net::UnixStream) -> io::Result<()> {
    async fn piece(to: &mut tokio::net::UnixStream, what: &str, message: &[u8]) -> io::Result<()> {
        to.write_all(format!("state {what} {}\n", message.len()).as_bytes())
            .await?;
        to.write_all(message).await
    }
    // A part at a time, and something else in between: all the bans of a
    // rule that is full are tens of megabytes.
    for part in 0..crate::security::PARTS {
        for message in crate::replicas::bans_to_pass_on(part) {
            piece(to, "bans", &message).await?;
        }
        tokio::task::yield_now().await;
    }
    for message in crate::replicas::counts_to_pass_on() {
        piece(to, "counts", &message).await?;
    }
    to.write_all(b"state end\n").await
}

/// Answers a proxy that asks to take over: `asked` is what came after the
/// command. Hands it the listening sockets, waits for it to be ready, and
/// then has this process stop as for SIGTERM. If the other one goes away
/// first, nothing has changed.
pub async fn hand_over(mut stream: tokio::net::UnixStream, asked: &str, sockets: &Path) {
    let (version, who) = asked.split_once(' ').unwrap_or((asked, ""));
    // A proxy that can take in what this one knows of its clients says so.
    let wants_state = who.split(' ').nth(1) == Some("state");
    // And one that takes this proxy's WebSockets, and those whose upstream
    // is reached over TLS.
    let (wants_tunnels, tunnels_over_tls) = takes(who);
    // And one that reads the UDP sockets, passing on what is this one's.
    let mut reads_quic = crate::relay::on()
        && (who.split(" pod ").next().unwrap_or(""))
            .split(' ')
            .any(|word| word == crate::relay::WORD);
    // Which pod it is, where it says: only what a pod may be called.
    let theirs = match (version == NAMED, who.split_once(" pod ")) {
        (true, Some((_, pod))) if crate::kube::is_name(pod) => Some(pod),
        _ => None,
    };
    // And one that keeps the connection for as long as it lives, so that
    // this proxy can take the work back if it ends: see `takeback`.
    let words = who.split(" pod ").next().unwrap_or("");
    let back = words.split(' ').any(|word| word == crate::takeback::WORD);
    // Only what a process number looks like is used of what it says, and
    // that only for the name of the socket it made, which it chose by the
    // number it knows itself by. Who it is, the system says where it does.
    let named = who.split(' ').next().unwrap_or("");
    let named: String = named
        .chars()
        .filter(char::is_ascii_digit)
        .take(10)
        .collect();
    let who = process_of(&stream).map_or_else(|| named.clone(), |process| process.to_string());
    // A process in another container is known by its pod or container:
    // its number is its own word, and there it is 1 for every proxy.
    let process = who.clone();
    let who = match theirs {
        Some(pod) => format!("{who} of {} {pod}", crate::container::word()),
        None => who,
    };
    let taking = Taking::begin();
    let proof = crate::handover_key::check(asked);
    let elsewhere = apart(&stream);
    let own = crate::container::name(elsewhere);
    // Who asks comes first: nothing else is said to anyone else.
    let refusal = if !same_user(&stream) {
        Some("it hands over to its own user only".to_string())
    } else if let Err(why) = &proof {
        Some(why.to_string())
    } else if let Some(why) = crate::upgrade::not_successor(process_asking(&stream)) {
        Some(why.to_string())
    } else if version != VERSION && version != NAMED {
        let version: String = version
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(8)
            .collect();
        Some(format!(
            "it hands over in versions {VERSION} and {NAMED} of the exchange, not {version}"
        ))
    } else if handed_over() || taking.is_none() {
        Some("it is being replaced already".to_string())
    } else {
        let before = locked(&BEFORE_POD).clone();
        let again = theirs.is_some_and(crate::takeback::refuses);
        let own = own.as_deref();
        hands_over(elsewhere, own, theirs, before.as_deref(), again, keyless())
            .err()
            .map(str::to_string)
    };
    if let Some(refusal) = refusal {
        // What is said to it is the same in every version, which an older
        // one knows it by; the log says what the other is.
        let logged = refusal.replace("that pod", &format!("that {}", crate::container::word()));
        let why = match refusal.as_str() {
            NOT_AGAIN => crate::takeback::Refusal::TakenBack,
            NOT_BACK => crate::takeback::Refusal::CameBack,
            _ => crate::takeback::Refusal::Other,
        };
        // Whoever can reach the control socket decides how often this is
        // said: each kind sparingly, on its own count, so that one who asks
        // without the key does not keep the others out of the log.
        static SAID: [crate::logger::Sparing; 3] = [const { crate::logger::Sparing::new() }; 3];
        if let Some(more) = SAID[why as usize].now() {
            log::warn!(
                "a proxy (process {who}) asked to take over and was refused: {logged}{}",
                crate::logger::and_more(more)
            );
        }
        crate::takeback::refused(why);
        let _ = stream.write_all(format!("{refusal}\n").as_bytes()).await;
        return;
    }
    // What a proxy that fails leaves behind: the socket it answered on
    // until it would have taken over.
    let left = sockets.join(format!("porten-{named}.sock"));
    let left = (!named.is_empty()).then_some(left);
    // Copies, so that nothing is locked while the other end is waited for.
    let mut held = match held_copies() {
        Ok(held) => held,
        Err(e) => {
            log::warn!("cannot hand over to process {who}: {e}");
            let _ = stream
                .write_all(format!("it cannot hand over: {e}\n").as_bytes())
                .await;
            return;
        }
    };
    // One that reads the UDP sockets is given what tells this proxy's
    // HTTP/3 connections from its own, and how they are reset.
    if reads_quic {
        match crate::relay::keys_for_successor() {
            Ok(keys) => held.push((crate::relay::KEYS_NAME.to_string(), keys)),
            // Then it waits for the port, as one from before does.
            Err(e) => {
                log::warn!("cannot pass on what HTTP/3 connections are told by: {e}");
                reads_quic = false;
            }
        }
    }
    log::info!(
        "process {who} asks to take over: it is given the {} listening sockets, and this proxy serves on until it is ready",
        held.len()
    );
    let mut text = match (wants_state, wants_tunnels) {
        (true, true) => format!("ok {} state tunnels", WORKERS.load(Relaxed)),
        (true, false) => format!("ok {} state", WORKERS.load(Relaxed)),
        _ => format!("ok {}", WORKERS.load(Relaxed)),
    };
    // One that said which pod it is, is told which pod this is.
    if let (Some(_), Some(own)) = (theirs, &own) {
        text.push_str(&format!(" pod {own}"));
    }
    // And one that proved it has the key is shown this one has it too.
    let mut text = crate::handover_key::answered(&text, proof.ok().flatten().as_deref());
    text.push('\n');
    let mut parts = held.chunks(AT_ONCE).peekable();
    if parts.peek().is_none() {
        text.push_str("end\n");
        let _ = stream.write_all(text.as_bytes()).await;
    }
    while let Some(part) = parts.next() {
        for (name, _) in part {
            text.push_str(name);
            text.push('\n');
        }
        if parts.peek().is_none() {
            text.push_str("end\n");
        }
        let sockets: Vec<BorrowedFd<'_>> = part.iter().map(|(_, s)| s.as_fd()).collect();
        // One that asks and then does not listen is not waited on.
        let sent = tokio::time::timeout(ANSWER, send(&mut stream, text.as_bytes(), &sockets)).await;
        if let Err(e) = sent.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())) {
            log::warn!(
                "process {who} went away while it was handed the sockets ({e}); this proxy carries on"
            );
            return;
        }
        text.clear();
    }
    drop(held);
    // Whether this proxy takes the work back if the one it hands over to
    // ends: where it stays after handing over, as the first process of a
    // container, and hands over to another pod that keeps the connection.
    let armed =
        back && elsewhere && own.is_some() && theirs.is_some() && stays(true, std::process::id());
    let pod = theirs.unwrap_or_default().to_string();
    let workers = WORKERS.load(Relaxed);

    // The wait is not for the commands to wait on: a reload is answered
    // while a proxy that is to take over starts.
    tokio::spawn(async move {
        let _taking = taking;
        let mut reader = BufReader::new(stream);
        let mut said = String::new();
        // A word: no more of it is read than that.
        let mut word = (&mut reader).take(128);
        let heard = tokio::time::timeout(PATIENCE, word.read_line(&mut said)).await;
        match heard {
            Ok(Ok(_)) if said.trim() == "ready" => {}
            Ok(_) => {
                log::warn!(
                    "process {who}, which was to take over, went away before it was ready; this proxy carries on"
                );
                if let Some(left) = left {
                    let _ = std::fs::remove_file(left);
                }
                return;
            }
            Err(_) => {
                log::warn!(
                    "process {who}, which was to take over, was not ready within {} s; this proxy carries on, and that one is told so if it asks",
                    PATIENCE.as_secs()
                );
                // Another may ask now. This one is answered when it speaks,
                // so that it does not take silence for this proxy's end.
                drop(_taking);
                let _ = (&mut reader).take(128).read_line(&mut said).await;
                let _ = reader.get_mut().write_all(b"late\n").await;
                // It does not serve, so what it answered on leads nowhere.
                if let Some(left) = left {
                    let _ = std::fs::remove_file(left);
                }
                return;
            }
        }
        // Where the WebSockets carried here go from the moment this
        // process is told to stop, which is below.
        let mut passed = None;
        if wants_tunnels {
            let (to, from) = tokio::sync::mpsc::unbounded_channel();
            TUNNELS_OVER_TLS.store(tunnels_over_tls, Relaxed);
            *locked(&TUNNELS) = Some(to);
            passed = Some(from);
        }
        // What it takes the work back on, if it comes to that: copies of
        // every socket it listens on, made before it lets go of its own.
        let kept = match armed {
            true => held_copies().unwrap_or_else(|e| {
                log::warn!("cannot keep the sockets to take the work back on: {e}");
                Vec::new()
            }),
            false => Vec::new(),
        };
        HANDED_OVER.store(true, Relaxed);
        // The proxy this one took over from, if it waits to take the work
        // back, lets go: the work is a step further on.
        crate::takeback::moved_on();
        // Nobody accepts on these here from now on. The new proxy has the
        // ones it wants; one that it does not want is closed with this.
        let_go();
        // From here on it reads the UDP sockets, and this one only sends on
        // them what it still has to.
        if reads_quic {
            crate::relay::give_up();
        }
        log::info!(
            "process {who} has taken over: this proxy accepts nothing more and finishes what it has"
        );
        let mut stream = reader.into_inner();
        let _ = stream.write_all(b"ok\n").await;
        // It may read them at once: it is told before anything else.
        if crate::relay::given_up() {
            let _ = stream.write_all(b"http3\n").await;
        }
        // If this process started that one, the service is that one now.
        crate::upgrade::handed_to(&process);
        // Its own word to its workers, and no signal: a signal is what
        // comes from outside.
        crate::stop::tell(crate::stop::How::Finish);
        // What this proxy knows of its clients goes with the work: who is
        // banned, and what was counted towards limits and bans. Now that
        // nothing more is accepted here, it is nearly all there will be.
        if wants_state {
            let _ = pass_on(&mut stream).await;
        }
        // What the new proxy asks for next, if it takes the WebSockets:
        // read before anyone else listens to the connection.
        let mut asked = Vec::new();
        if passed.is_some() {
            // A word: no more of it is taken than that.
            while let Ok(byte) = stream.read_u8().await {
                if byte == b'\n' || asked.len() >= 128 {
                    break;
                }
                asked.push(byte);
            }
        }
        // From here on the connection is listened to for the new proxy's
        // end, to take the work back if it comes: see `takeback`.
        if armed {
            crate::takeback::watch(&stream, pod, kept, workers);
        }
        // The WebSockets, when the new proxy has asked for them: a socket
        // that comes with words is lost on a reader that does not look
        // for one, as the one of the words above does not.
        if let Some(mut passed) = passed {
            // One that cannot be given stays here, and so does every one
            // after it: they are closed over this proxy's grace period.
            // One that stays here is counted as the connection it is once
            // its task runs, which is as soon as it is no longer on its way.
            let keep = |passed: Passed| {
                tokio::spawn(async move {
                    let kept = crate::tunnel::kept(passed);
                    ON_THEIR_WAY.fetch_sub(1, SeqCst);
                    kept.await;
                });
            };
            let taking = asked == b"tunnels";
            let (mut gone, mut told) = (0usize, false);
            let (mut http3, mut free) = (false, 0);
            // Those that were given their turn and have not come yet. The
            // next few are given theirs before the last have come, so that
            // the new proxy always has some to take.
            let mut owed = match taking {
                true => crate::tunnel::turns(TURN),
                false => 0,
            };
            let mut handed_back = false;
            loop {
                if !taking {
                    break;
                }
                tokio::select! {
                    one = passed.recv() => {
                        let Some(one) = one else { break };
                        let mut said = format!(
                            "tunnel {} {} {}\n",
                            one.about.len(),
                            one.to_upstream.len(),
                            one.to_client.len()
                        )
                        .into_bytes();
                        for part in [&one.about, &one.to_upstream, &one.to_client] {
                            said.extend_from_slice(part);
                        }
                        let pair = [one.client.as_fd(), one.upstream.as_fd()];
                        if let Err(e) = send(&mut stream, &said, &pair).await {
                            log::warn!("process {who} takes no more WebSockets ({e}): the rest stay with this proxy and are closed over its grace period");
                            keep(one);
                            break;
                        }
                        UNTOLD.store(true, SeqCst);
                        ON_THEIR_WAY.fetch_sub(1, SeqCst);
                        gone += 1;
                        told = false;
                        owed = owed.saturating_sub(1);
                        if owed <= TURN / 2 {
                            owed += crate::tunnel::turns(TURN - owed);
                        }
                    }
                    () = tokio::time::sleep(Duration::from_millis(300)) => {
                        // Those that were owed ended meanwhile, if any are.
                        owed = crate::tunnel::turns(TURN);
                        if gone > 0 && !told {
                            told = true;
                            log::info!(
                                "{} handed to process {who}",
                                crate::tunnel::called(gone, true)
                            );
                            let _ = stream.write_all(b"tunnels end\n").await;
                            UNTOLD.store(false, SeqCst);
                        }
                        // What they held here goes back to the system once
                        // all have gone: this proxy leaves only once nothing
                        // else is left either (see `leave`), and holds it
                        // until then otherwise.
                        if told && owed == 0 && !handed_back {
                            handed_back = true;
                            crate::memory::hand_back(&format!("the WebSockets went to process {who}"));
                        }
                        // Seen free twice, a moment apart, as below.
                        if HTTP3_AT_WORK.load(Relaxed) == 0 {
                            free += 1;
                        }
                        if !http3 && free == 2 {
                            http3 = true;
                            let _ = stream.write_all(b"http3\n").await;
                        }
                    }
                }
            }
            // Nobody takes them from here on, and there is nothing more to
            // tell.
            *locked(&TUNNELS) = None;
            UNTOLD.store(false, SeqCst);
            while let Ok(one) = passed.try_recv() {
                keep(one);
            }
        }
        // The new proxy opens the HTTP/3 port when this one is done with it.
        while HTTP3_AT_WORK.load(Relaxed) > 0 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let _ = stream.write_all(b"http3\n").await;
        // Held until this process ends, so that its end is seen too.
        std::future::pending::<()>().await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// While the bans of the proxy before are on their way, a request waits
    /// for them, and goes on once they are in.
    #[tokio::test]
    async fn requests_wait_for_the_bans_that_are_on_their_way() {
        awaiting_bans();
        let waiting = tokio::spawn(bans_known());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!waiting.is_finished());
        bans_in();
        tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .unwrap()
            .unwrap();
        // And from then on, at once.
        tokio::time::timeout(Duration::from_millis(10), bans_known())
            .await
            .unwrap();
    }
    use tokio::io::AsyncReadExt;

    /// The proxy before may say that it no longer reads the UDP sockets
    /// before any worker of this one has started to wait for that: those
    /// that come later serve at once all the same. They waited for ever
    /// once, on a machine with few processors, where the workers start late.
    #[tokio::test]
    async fn workers_that_wait_only_after_the_port_was_said_free_serve_at_once() {
        *locked(&HTTP3_FREE) = Some(watch::channel(false).0);
        HTTP3_AWAITED.store(true, Relaxed);
        http3_port_free();
        assert!(!http3_port_awaited());
        let late = tokio::time::timeout(Duration::from_secs(5), http3_free()).await;
        assert!(late.is_ok(), "a worker that came late waits for ever");
        *locked(&HTTP3_FREE) = None;
    }

    /// What a proxy that asks to take over says it takes, by the words it
    /// says after its process number, as each version has said them.
    #[test]
    fn what_a_proxy_that_takes_over_takes_is_read_from_its_words() {
        assert_eq!(takes("41"), (false, false));
        assert_eq!(takes("41 state"), (false, false));
        assert_eq!(takes("41 state tunnels"), (true, false));
        assert_eq!(takes("41 state tunnels back pod web-1"), (true, false));
        assert_eq!(takes("41 state tunnels upstream-tls"), (true, true));
        assert_eq!(
            takes("41 state tunnels upstream-tls back pod web-1"),
            (true, true)
        );
        // Only among its words, not in the name of a pod, and not without
        // the WebSockets themselves.
        assert_eq!(
            takes("41 state tunnels back pod upstream-tls"),
            (true, false)
        );
        assert_eq!(takes("41 state upstream-tls"), (false, false));
    }

    /// A pod of a cluster that has no hand-over key neither gives its
    /// work to another pod nor asks one for it: any pod that runs as the
    /// proxy's user and sees the node's directory could ask, or answer.
    /// In its own container it is as it always was.
    #[test]
    fn between_pods_only_with_a_key() {
        use std::io::Read;
        let (a, b) = (Some("porten-a"), Some("porten-b"));
        assert_eq!(
            hands_over(true, a, b, None, false, true),
            Err(NO_KEY_BETWEEN_PODS)
        );
        // Whatever else there is to say to that pod.
        assert_eq!(
            hands_over(true, a, b, b, true, true),
            Err(NO_KEY_BETWEEN_PODS)
        );
        assert_eq!(hands_over(true, a, b, None, false, false), Ok(()));
        assert_eq!(hands_over(false, a, b, None, false, true), Ok(()));
        assert_eq!(hands_over(false, None, None, None, false, true), Ok(()));

        // Commands from another container: only whether it is ready, and
        // the asking to take over, which is refused where it is answered.
        for command in [
            "config",
            "reload",
            "unban 192.0.2.1",
            "purge",
            "security",
            "",
        ] {
            assert!(refuses_command(command, true, true), "{command}");
            assert!(!refuses_command(command, false, true), "{command}");
            assert!(!refuses_command(command, true, false), "{command}");
        }
        assert!(!refuses_command("ready porten-b", true, true));
        assert!(!refuses_command("takeover 2 1 state", true, true));
        // One that is told so by a pod it did not see as another starts
        // beside it too.
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let answers = std::thread::spawn(move || {
            use std::io::Write;
            let mut asked = [0u8; 9];
            theirs.read_exact(&mut asked).unwrap();
            let _ = theirs.write_all(format!("{NO_KEY_BETWEEN_PODS}\n").as_bytes());
        });
        assert!(matches!(ask_of(ours, false, false), Ok(Found::Beside)));
        answers.join().unwrap();

        // Asking: nothing is said to the other pod, which sees a
        // connection with no command, and this one starts beside it.
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        assert!(matches!(ask_of(ours, true, true), Ok(Found::Beside)));
        let mut said = Vec::new();
        theirs.read_to_end(&mut said).unwrap();
        assert!(said.is_empty(), "{}", String::from_utf8_lossy(&said));
        // With a key, or in its own container, it asks.
        for (apart, keyless) in [(true, false), (false, true)] {
            let (ours, mut theirs) = UnixStream::pair().unwrap();
            let answers = std::thread::spawn(move || {
                let mut asked = [0u8; 9];
                theirs.read_exact(&mut asked).unwrap();
                asked
            });
            // The other end says nothing and leaves: no proxy.
            let _ = ask_of(ours, apart, keyless);
            assert_eq!(&answers.join().unwrap(), b"takeover ");
        }
    }

    /// Who a proxy hands over to. Between containers the two have to say
    /// which pods they are, and be two; the pod a proxy took over from is
    /// not given anything back. In one container, or on one machine, it is
    /// as it always was, whatever the names.
    #[test]
    fn between_containers_only_to_another_pod_and_never_back() {
        let (a, b, c) = (Some("porten-a"), Some("porten-b"), Some("porten-c"));
        // Between containers: b took over from a.
        assert_eq!(hands_over(true, b, c, a, false, false), Ok(()));
        assert_eq!(hands_over(true, b, c, None, false, false), Ok(()));
        assert_eq!(hands_over(true, b, a, a, false, false), Err(NOT_BACK));
        assert!(hands_over(true, b, None, a, false, false).is_err());
        assert!(hands_over(true, None, c, None, false, false).is_err());
        assert!(hands_over(true, None, None, None, false, false).is_err());
        assert!(hands_over(true, b, b, None, false, false).is_err());
        // The pod before is known by its name wherever it asks from.
        assert_eq!(hands_over(false, b, a, a, false, false), Err(NOT_BACK));
        // In one container: nothing is asked, and a name that all share
        // (three proxies in a row in one pod) keeps nobody out.
        assert_eq!(hands_over(false, None, None, None, false, false), Ok(()));
        assert_eq!(hands_over(false, a, a, a, false, false), Ok(()));
        assert_eq!(hands_over(false, a, None, a, false, false), Ok(()));
        assert_eq!(hands_over(false, None, c, None, false, false), Ok(()));
        // A pod it took the work back from, wherever it asks from, and
        // whatever else holds.
        assert_eq!(hands_over(true, b, c, a, true, false), Err(NOT_AGAIN));
        assert_eq!(
            hands_over(false, None, None, None, true, false),
            Err(NOT_AGAIN)
        );
    }

    /// Only where failing would be started again does a proxy wait for an
    /// address that is in use.
    #[test]
    fn only_where_failing_comes_back_is_a_port_in_use_waited_for() {
        assert!(waits(&Found::Beside, 1));
        assert!(waits(&Found::Beside, 4711));
        assert!(waits(&Found::Nobody, 1));
        assert!(!waits(&Found::Nobody, 4711));
        assert!(!waits(&Found::Gave(4), 1));
        assert!(!waits(&Found::HandedOver, 1));
        // One that took the work back from a proxy that is being stopped:
        // that one may have the admin port still.
        assert!(waits(&Found::TookBack(4), 1));
        assert!(!waits(&Found::Refused, 1));
    }

    /// A proxy that has handed over stays only where it would be started
    /// again: as the first process of a container.
    #[test]
    fn only_the_first_process_of_a_container_stays_after_handing_over() {
        assert!(stays(true, 1));
        assert!(!stays(true, 4711));
        assert!(!stays(false, 1));
    }

    /// The kernel says who is at the other end of a socket: here it is
    /// this process and its user. A process that has no number here, as
    /// one in another container has none, comes as 0 and is still someone:
    /// its user counts, and it has no number.
    #[test]
    fn the_peer_is_known_by_user_and_where_it_has_one_by_number() {
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(same_user(&a) && same_user(&b));
        #[cfg(target_os = "linux")]
        {
            assert_eq!(process_of(&a), Some(std::process::id()));
            let own = nix::unistd::geteuid().as_raw();
            assert_eq!(peer(&b), Some((own, Some(std::process::id()))));
        }
        assert_eq!(numbered(0), None);
        assert_eq!(numbered(-1), None);
        assert_eq!(numbered(1), Some(1));
    }

    /// What comes over `stream` up to the line that ends it.
    async fn heard(stream: &mut tokio::net::UnixStream, last: &str) -> String {
        let mut all = Vec::new();
        let mut some = [0u8; 4096];
        while !all.ends_with(last.as_bytes()) {
            match stream.read(&mut some).await {
                Ok(n) if n > 0 => all.extend_from_slice(&some[..n]),
                _ => break,
            }
        }
        String::from_utf8_lossy(&all).to_string()
    }

    /// A proxy that asked for the sockets and is not ready in time is no
    /// longer waited for: until then nobody else is handed them, after it
    /// the next one is, and the late one is told that it is late when it
    /// speaks, so that it does not serve beside this one. The clock of the
    /// test runs ahead, so the wait is the real one without taking it.
    #[tokio::test(start_paused = true)]
    async fn one_that_is_not_ready_in_time_is_given_up_on() {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().join("control");
        let listener = tokio::net::UnixListener::bind(&at).unwrap();
        let asks = async || {
            let asking = tokio::net::UnixStream::connect(&at).await.unwrap();
            let (asked, _) = listener.accept().await.unwrap();
            hand_over(asked, &format!("{VERSION} 4242"), dir.path()).await;
            asking
        };
        let left = dir.path().join("porten-4242.sock");
        std::fs::write(&left, "").unwrap();

        let mut slow = asks().await;
        let given = heard(&mut slow, "end\n").await;
        assert!(
            given.starts_with("ok ") && given.ends_with("\nend\n"),
            "{given}"
        );

        tokio::time::sleep(PATIENCE - Duration::from_secs(1)).await;
        let mut second = asks().await;
        assert_eq!(
            heard(&mut second, "\n").await,
            "it is being replaced already\n"
        );
        assert!(left.exists());

        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(!TAKING.load(Relaxed));
        let mut next = asks().await;
        let given = heard(&mut next, "end\n").await;
        assert!(given.starts_with("ok "), "{given}");

        slow.write_all(b"ready\n").await.unwrap();
        assert_eq!(heard(&mut slow, "\n").await, "late\n");
        assert!(!handed_over());
        // The one that asked after it is still the one being waited for.
        assert!(TAKING.load(Relaxed));
        drop(next);
        while left.exists() || TAKING.load(Relaxed) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}
