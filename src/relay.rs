//! HTTP/3 connections that go on when the proxy is replaced.
//!
//! A QUIC connection cannot leave the process that has it: its keys, its
//! streams and what it has in flight are state in quinn. So at a hand-over
//! the old proxy finishes its connections, and the new one serves every new
//! connection from the moment it takes over, on the same UDP sockets, which
//! are handed over like the TCP ones. From then on only the new proxy reads
//! them, and the old one only sends on them. A packet that the new proxy
//! reads for a connection of the old one goes to the old one over a Unix
//! socket of the old one's worker, with the address it came from. That is
//! what Facebook's mvfst does. Envoy has the old proxy read on and pass the
//! new one's packets over instead, which sends all of the new one's traffic
//! through the old one for the whole grace period.
//!
//! Which proxy, and which of its workers, a packet is for is told by its
//! connection ID, which the proxy that answered the connection chose:
//!
//! - a byte for the generation: each proxy that takes over counts one up;
//! - a byte for the worker;
//! - six at random;
//! - four that are a keyed hash of the others, so that an ID that a client
//!   chose, as it does for its first packets, is not taken for one of ours.
//!
//! The key is passed from proxy to proxy, and so is the key that stateless
//! resets are made with: a proxy that finds the one before it gone answers
//! that one's clients with a reset they believe, and they connect again at
//! once instead of waiting out their idle timeout.
//!
//! The same routing gives a packet that came in on another worker's socket
//! to the worker whose connection it is. A client whose address changes, as
//! behind a NAT or on a phone, lands on whichever socket its new address
//! hashes to, and before this its packets were dropped there and its
//! connection died.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram as StdUnixDatagram;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock, Weak};
use std::task::{Context, Poll, Waker, ready};

use quinn::udp::{EcnCodepoint, RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, ConnectionId, ConnectionIdGenerator, UdpPoller};
use tokio::io::Interest;

/// How long the connection IDs that a proxy chooses are. Every version that
/// hands HTTP/3 over has to choose them as long: a packet's ID is read by
/// its length, which the packet does not say.
pub const ID_LENGTH: usize = 12;

/// The word by which a proxy that takes over says that it reads the UDP
/// sockets it is given and passes on what is the running proxy's.
pub const WORD: &str = "quic";

/// What the keys are passed in from one proxy to the next, by this name.
pub const KEYS_NAME: &str = "quic-keys";

/// What this version says the keys in.
const KEYS_VERSION: u8 = 1;

/// Whether this proxy serves HTTP/3, and so takes the UDP sockets of the
/// proxy it takes over from.
static ON: AtomicBool = AtomicBool::new(false);

pub fn begin(http3: bool) {
    ON.store(http3, Relaxed);
}

pub fn on() -> bool {
    ON.load(Relaxed)
}

/// The keys of the proxies that hand over to each other.
struct Keys {
    /// What connection IDs are signed with.
    ids: ring::hmac::Key,
    ids_seed: [u8; 32],
    /// What stateless resets are made with.
    reset_seed: [u8; 64],
}

impl Keys {
    fn of(ids_seed: [u8; 32], reset_seed: [u8; 64]) -> Keys {
        Keys {
            ids: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &ids_seed),
            ids_seed,
            reset_seed,
        }
    }

    fn fresh() -> Keys {
        use ring::rand::SecureRandom;
        let rng = ring::rand::SystemRandom::new();
        let (mut ids, mut reset) = ([0u8; 32], [0u8; 64]);
        // Without random bytes nothing of TLS works either.
        rng.fill(&mut ids).expect("random bytes");
        rng.fill(&mut reset).expect("random bytes");
        Keys::of(ids, reset)
    }
}

static KEYS: OnceLock<Keys> = OnceLock::new();
/// This proxy's generation.
static ME: OnceLock<u8> = OnceLock::new();

fn keys() -> &'static Keys {
    KEYS.get_or_init(Keys::fresh)
}

fn me() -> u8 {
    *ME.get_or_init(|| {
        use ring::rand::SecureRandom;
        let mut generation = [0u8; 1];
        let _ = ring::rand::SystemRandom::new().fill(&mut generation);
        generation[0]
    })
}

/// The key that stateless resets are made with: the same in every proxy
/// that hands over to the next.
pub fn reset_key() -> Arc<ring::hmac::Key> {
    Arc::new(ring::hmac::Key::new(
        ring::hmac::HMAC_SHA256,
        &keys().reset_seed,
    ))
}

/// The key that the tokens of a Retry are made with: the same in every
/// worker, and in every proxy that hands over to the next, so that a token
/// one gave is taken by another. Made from the key of resets, for another
/// use.
pub fn token_key() -> Arc<ring::hkdf::Prk> {
    let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, b"porten: QUIC tokens");
    Arc::new(salt.extract(&keys().reset_seed))
}

/// The keys, and this proxy's generation, said for the proxy that takes
/// over: one end of a pair of sockets, the other of which has said them.
pub fn keys_for_successor() -> io::Result<socket2::Socket> {
    let (said, theirs) = StdUnixDatagram::pair()?;
    let keys = keys();
    let mut message = Vec::with_capacity(2 + 32 + 64);
    message.extend_from_slice(&[KEYS_VERSION, me()]);
    message.extend_from_slice(&keys.ids_seed);
    message.extend_from_slice(&keys.reset_seed);
    said.send(&message)?;
    Ok(socket2::Socket::from(OwnedFd::from(theirs)))
}

/// What a proxy said of its keys: its generation, and the keys.
fn keys_said(message: &[u8]) -> Option<(u8, [u8; 32], [u8; 64])> {
    match message {
        [KEYS_VERSION, generation, rest @ ..] if rest.len() == 32 + 64 => {
            let ids = rest[..32].try_into().ok()?;
            let reset = rest[32..].try_into().ok()?;
            Some((*generation, ids, reset))
        }
        _ => None,
    }
}

/// A proxy before this one that still finishes its connections, and where
/// their packets go: a socket for each of its workers.
struct Before {
    generation: u8,
    workers: Vec<StdUnixDatagram>,
    /// Set when its sockets no longer take anything: it has left.
    gone: AtomicBool,
}

static BEFORE: parking_lot::RwLock<Vec<Arc<Before>>> = parking_lot::const_rwlock(Vec::new());

/// Whether a proxy of `generation` still finishes connections of its own.
fn finishing(generation: u8) -> bool {
    (BEFORE.read().iter())
        .any(|before| before.generation == generation && !before.gone.load(Relaxed))
}

/// What the proxy before this one gave as a socket of datagrams between the
/// two, if it is one: what it was named is its word, and what it is is
/// asked of the socket.
fn datagrams(socket: OwnedFd) -> Option<StdUnixDatagram> {
    let asked = socket2::Socket::from(socket);
    let local = asked.local_addr().ok()?;
    if !local.is_unix() || asked.r#type().ok()? != socket2::Type::DGRAM {
        log::warn!("the running proxy gave a socket for HTTP/3 that is not one");
        return None;
    }
    Some(StdUnixDatagram::from(OwnedFd::from(asked)))
}

/// Takes what the proxy before this one passed on for HTTP/3 at `at`: the
/// keys and its generation, and the sockets of its workers and of those of
/// the proxies before it that still finish theirs. Those go on to the proxy
/// after this one, until they have left. Without the keys there is nothing
/// to tell their packets by, and nothing is passed on: this one starts
/// afresh, and the proxy before keeps the port to itself, as before.
pub fn inherit(at: SocketAddr) {
    let prefix = format!("udp-forward {at} ");
    let forwards = crate::takeover::given_starting(&prefix);
    let said = crate::takeover::given_named(KEYS_NAME).and_then(|keys| {
        let socket = datagrams(keys)?;
        let _ = socket.set_nonblocking(true);
        let mut message = [0u8; 128];
        let n = socket.recv(&mut message).ok()?;
        keys_said(&message[..n])
    });
    let Some((generation, ids, reset)) = said else {
        return;
    };
    let _ = KEYS.set(Keys::of(ids, reset));
    let mut workers: Vec<(u8, usize, String, OwnedFd)> = Vec::new();
    for (name, socket) in forwards {
        let mut words = name[prefix.len()..].split(' ');
        let (Some(Ok(generation)), Some(Ok(worker)), None) = (
            words.next().map(str::parse::<u8>),
            words.next().map(str::parse::<usize>),
            words.next(),
        ) else {
            continue;
        };
        workers.push((generation, worker, name, socket));
    }
    workers.sort_by_key(|(generation, worker, ..)| (*generation, *worker));
    let mut before: Vec<Arc<Before>> = Vec::new();
    for (generation, worker, name, socket) in workers {
        let Some(socket) = datagrams(socket) else {
            continue;
        };
        // A copy goes on to the proxy after this one.
        if let Ok(copy) = socket.try_clone() {
            crate::takeover::keep(&name, socket2::Socket::from(OwnedFd::from(copy)));
        }
        if socket.set_nonblocking(true).is_err() {
            continue;
        }
        roomy(&socket);
        match before.last_mut().and_then(Arc::get_mut) {
            Some(last) if last.generation == generation && last.workers.len() == worker => {
                last.workers.push(socket);
            }
            _ if worker == 0 => before.push(Arc::new(Before {
                generation,
                workers: vec![socket],
                gone: AtomicBool::new(false),
            })),
            _ => {}
        }
    }
    // One up from the proxy before, and none that is still finishing.
    let mut mine = generation.wrapping_add(1);
    while before.iter().any(|before| before.generation == mine) {
        mine = mine.wrapping_add(1);
    }
    let _ = ME.set(mine);
    let workers: usize = before.iter().map(|before| before.workers.len()).sum();
    log::info!(
        "HTTP/3: the connections of the proxy before this one go on with it, {} proxies with {workers} workers in all: their packets are passed on to them",
        before.len()
    );
    *BEFORE.write() = before;
}

/// The name of a worker's socket that the proxy after this one passes the
/// packets of its connections to.
pub fn forward_name(at: SocketAddr, worker: usize) -> String {
    format!("udp-forward {at} {} {worker}", me())
}

/// Room for packets on their way between proxies: a burst of a client's
/// acknowledgements is many.
pub fn roomy(socket: &StdUnixDatagram) {
    let socket = socket2::SockRef::from(socket);
    let _ = socket.set_send_buffer_size(4 << 20);
    let _ = socket.set_recv_buffer_size(4 << 20);
}

/// Whether this process has given its UDP sockets to the proxy that took
/// over, and reads only what that one passes on.
static GIVEN_UP: AtomicBool = AtomicBool::new(false);

/// Stops reading the UDP sockets: the proxy that took over reads them from
/// here on, and passes on what is this one's.
pub fn give_up() {
    if !on() {
        return;
    }
    GIVEN_UP.store(true, std::sync::atomic::Ordering::Release);
    for relay in HERE.read().iter().filter_map(Weak::upgrade) {
        relay.wake();
    }
    log::info!(
        "HTTP/3: the proxy that took over reads the UDP sockets, and passes on the packets of the connections this one finishes"
    );
}

pub fn given_up() -> bool {
    GIVEN_UP.load(std::sync::atomic::Ordering::Acquire)
}

/// Packets that arrived here for another, by where they went.
static TO_BEFORE: AtomicU64 = AtomicU64::new(0);
static TO_WORKER: AtomicU64 = AtomicU64::new(0);
static LOST: AtomicU64 = AtomicU64::new(0);

/// The metrics of this, where HTTP/3 is served.
pub fn render(out: &mut String) {
    use std::fmt::Write;
    if !on() {
        return;
    }
    let _ = writeln!(
        out,
        "# HELP porten_http3_packets_passed_total Packets of HTTP/3 connections that arrived at this proxy for another: for a proxy that it took over from, which finishes them (proxy_before), for another worker of this one, whose client's address changed (worker); and those that could not be passed on (lost)."
    );
    let _ = writeln!(out, "# TYPE porten_http3_packets_passed_total counter");
    for (to, count) in [
        ("proxy_before", &TO_BEFORE),
        ("worker", &TO_WORKER),
        ("lost", &LOST),
    ] {
        let _ = writeln!(
            out,
            "porten_http3_packets_passed_total{{to=\"{to}\"}} {}",
            count.load(Relaxed)
        );
    }
}

/// The hash at the end of an ID that begins with `start`.
fn tag(start: &[u8]) -> [u8; 4] {
    let signed = ring::hmac::sign(&keys().ids, start);
    let mut tag = [0u8; 4];
    tag.copy_from_slice(&signed.as_ref()[..4]);
    tag
}

/// Whether `id` was chosen by one of the proxies that hand over to each
/// other, and not by a client.
fn signed(id: &[u8]) -> bool {
    id.len() == ID_LENGTH && tag(&id[..ID_LENGTH - 4]) == id[ID_LENGTH - 4..]
}

/// The connection IDs of one worker.
#[derive(Debug)]
pub struct Ids {
    worker: u8,
}

impl Ids {
    pub fn of(worker: usize) -> Ids {
        Ids {
            worker: worker as u8,
        }
    }
}

impl ConnectionIdGenerator for Ids {
    fn generate_cid(&mut self) -> ConnectionId {
        use ring::rand::SecureRandom;
        let mut id = [0u8; ID_LENGTH];
        id[0] = me();
        id[1] = self.worker;
        let _ = ring::rand::SystemRandom::new().fill(&mut id[2..ID_LENGTH - 4]);
        let tag = tag(&id[..ID_LENGTH - 4]);
        id[ID_LENGTH - 4..].copy_from_slice(&tag);
        ConnectionId::new(&id)
    }

    /// An ID that nobody here knows is answered with a reset only where it
    /// is this worker's, or that of a proxy before that has left. Not one of
    /// another worker, or of a proxy that still finishes its connections:
    /// those are passed on before they get here, and a reset would end
    /// them. Nor one that nobody here chose.
    fn validate(&self, id: &ConnectionId) -> Result<(), quinn_proto::InvalidCid> {
        let ours = signed(id)
            && match id[0] == me() {
                true => id[1] == self.worker,
                false => !finishing(id[0]),
            };
        match ours {
            true => Ok(()),
            false => Err(quinn_proto::InvalidCid),
        }
    }

    fn cid_len(&self) -> usize {
        ID_LENGTH
    }

    fn cid_lifetime(&self) -> Option<std::time::Duration> {
        None
    }
}

/// The ID that a packet is sent to.
fn destination(packet: &[u8]) -> Option<&[u8]> {
    let first = *packet.first()?;
    if first & 0x80 == 0 {
        // A short header: the ID follows, as long as the proxy chose it.
        return packet.get(1..1 + ID_LENGTH);
    }
    let length = usize::from(*packet.get(5)?);
    packet.get(6..6 + length)
}

/// Where a packet goes.
enum Way {
    /// To this worker.
    Here,
    /// To another worker of this proxy.
    Worker(usize),
    /// To a worker of a proxy before.
    Before(Arc<Before>, usize),
}

/// Where a packet that `worker` read goes, by its ID.
fn way(packet: &[u8], worker: usize) -> Way {
    let Some(id) = destination(packet).filter(|id| id.len() == ID_LENGTH) else {
        return Way::Here;
    };
    let (generation, its) = (id[0], usize::from(id[1]));
    // Nearly every packet: a connection of this worker's.
    if generation == me() && its == worker {
        return Way::Here;
    }
    // A client's own, or nobody's: quinn knows what to do with it.
    if !signed(id) {
        return Way::Here;
    }
    if generation == me() {
        return Way::Worker(its);
    }
    let before = BEFORE.read();
    let found = before.iter().find(|before| before.generation == generation);
    match found {
        Some(before) if !before.gone.load(Relaxed) && its < before.workers.len() => {
            Way::Before(before.clone(), its)
        }
        // One that has left: answered here, with a reset.
        _ => Way::Here,
    }
}

/// What goes ahead of a packet that is passed on: the client's address and
/// port, the address it was sent to, its ECN bits, and the size of each
/// datagram where several came as one.
const HEAD: usize = 1 + 16 + 2 + 1 + 16 + 1 + 2;

fn put_ip(into: &mut [u8], ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(ip) => {
            into[..4].copy_from_slice(&ip.octets());
            4
        }
        IpAddr::V6(ip) => {
            into.copy_from_slice(&ip.octets());
            6
        }
    }
}

fn get_ip(kind: u8, from: &[u8]) -> Option<IpAddr> {
    match kind {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(&from[..4]).ok()?)),
        6 => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(from).ok()?))),
        _ => None,
    }
}

fn head(meta: &RecvMeta) -> [u8; HEAD] {
    let mut head = [0u8; HEAD];
    head[0] = put_ip(&mut head[1..17], meta.addr.ip());
    head[17..19].copy_from_slice(&meta.addr.port().to_be_bytes());
    head[19] = match meta.dst_ip {
        Some(ip) => put_ip(&mut head[20..36], ip),
        None => 0,
    };
    head[36] = meta.ecn.map_or(0, |ecn| ecn as u8);
    let stride = meta.stride.min(usize::from(u16::MAX)) as u16;
    head[37..39].copy_from_slice(&stride.to_be_bytes());
    head
}

fn meta_of(head: &[u8], len: usize) -> Option<RecvMeta> {
    let ip = get_ip(head[0], &head[1..17])?;
    let port = u16::from_be_bytes([head[17], head[18]]);
    let stride = usize::from(u16::from_be_bytes([head[37], head[38]]));
    Some(RecvMeta {
        addr: SocketAddr::new(ip, port),
        len,
        stride: match stride {
            0 => len,
            stride => stride.min(len),
        },
        ecn: EcnCodepoint::from_bits(head[36]),
        dst_ip: get_ip(head[19], &head[20..36]),
    })
}

thread_local! {
    /// Where a packet that is passed on is put together with its head.
    static MESSAGE: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// The workers of this proxy, by number.
static HERE: parking_lot::RwLock<Vec<Weak<Relay>>> = parking_lot::const_rwlock(Vec::new());

/// The most packets that wait for a worker from the others.
const MOST_MOVED: usize = 4096;

/// A worker's UDP socket as quinn is given it.
#[derive(Debug)]
pub struct Relay {
    io: tokio::net::UdpSocket,
    inner: UdpSocketState,
    worker: usize,
    /// What the proxy that took over passes on to this worker.
    passed: tokio::net::UnixDatagram,
    /// What other workers of this proxy read for this one.
    moved: parking_lot::Mutex<VecDeque<(RecvMeta, Vec<u8>)>>,
    /// Where a packet that is passed on is read into first.
    landing: parking_lot::Mutex<Vec<u8>>,
    waker: parking_lot::Mutex<Option<Waker>>,
    /// Whether this turn of quinn's endpoint task has read the socket.
    ///
    /// quinn reads all there is, and decrypts and sorts each datagram to
    /// its connection, before the connections it woke take their turn: in
    /// a burst, a request's datagram waits behind the work on all that came
    /// with it, and its answer behind theirs. So a turn is one read of what
    /// the kernel has (up to quinn's batch, one system call), after which
    /// the endpoint's task goes to the back of the worker's queue: as
    /// HAProxy reads a bounded batch before it turns to streams
    /// (`tune.maxpollevents`), and h2o, Envoy and msquic too. Measured on
    /// a bench VM, against reading all there is: at 2,000 requests a second
    /// a median of 475 µs for 525 and a p99 of 1.18 ms for 1.47; at 64
    /// connections 0.65 and 1.40 ms for 1.08 and 2.66; CPU the same, and
    /// 6% less flat out at 256 connections. Turns of a fixed count of
    /// datagrams (2, or growing while more waits) gained a little more but
    /// cost 7 to 15% more CPU: small reads take more system calls. When
    /// quinn's own bound on a turn ends it right after a read, the next
    /// turn gives way once more before it reads: the numbers count that.
    read: AtomicBool,
}

impl Relay {
    pub fn new(
        socket: std::net::UdpSocket,
        worker: usize,
        passed: StdUnixDatagram,
    ) -> io::Result<Arc<Relay>> {
        passed.set_nonblocking(true)?;
        let relay = Arc::new(Relay {
            inner: UdpSocketState::new((&socket).into())?,
            io: tokio::net::UdpSocket::from_std(socket)?,
            worker,
            passed: tokio::net::UnixDatagram::from_std(passed)?,
            moved: parking_lot::Mutex::new(VecDeque::new()),
            landing: parking_lot::Mutex::new(vec![0u8; HEAD + (1 << 16)]),
            waker: parking_lot::Mutex::new(None),
            read: AtomicBool::new(false),
        });
        let mut here = HERE.write();
        if here.len() <= worker {
            here.resize_with(worker + 1, Weak::new);
        }
        here[worker] = Arc::downgrade(&relay);
        Ok(relay)
    }

    fn wake(&self) {
        if let Some(waker) = self.waker.lock().take() {
            waker.wake();
        }
    }

    /// A packet that another worker read for this one.
    fn moved_in(&self, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Option<usize> {
        let (mut got, packet) = self.moved.lock().pop_front()?;
        let len = packet.len().min(bufs[0].len());
        bufs[0][..len].copy_from_slice(&packet[..len]);
        got.len = len;
        got.stride = got.stride.min(len);
        meta[0] = got;
        Some(1)
    }

    /// A packet that the proxy that took over passed on, if one is there.
    fn passed_in(&self, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Option<usize> {
        let mut landing = self.landing.lock();
        loop {
            let n = self.passed.try_recv(&mut landing).ok()?;
            if n <= HEAD {
                continue;
            }
            let len = (n - HEAD).min(bufs[0].len());
            let Some(got) = meta_of(&landing[..HEAD], len) else {
                continue;
            };
            bufs[0][..len].copy_from_slice(&landing[HEAD..HEAD + len]);
            meta[0] = got;
            return Some(1);
        }
    }

    /// Passes on what of the `n` buffers read is another's, and returns how
    /// many are left, moved to the front.
    fn sorted(&self, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta], n: usize) -> usize {
        let mut kept = 0;
        for at in 0..n {
            let len = meta[at].len;
            let packet = &bufs[at][..len];
            let here = match way(packet, self.worker) {
                Way::Here => true,
                Way::Worker(worker) => {
                    self.to_worker(worker, meta[at], packet);
                    false
                }
                // One that the proxy before no longer takes, because it has
                // left, is answered here: with a reset, the first a client
                // of that proxy gets, which may never send another.
                Way::Before(before, worker) => !pass_on(&before, worker, &meta[at], packet),
            };
            if here {
                if kept != at {
                    let (front, back) = bufs.split_at_mut(at);
                    front[kept][..len].copy_from_slice(&back[0][..len]);
                    meta[kept] = meta[at];
                }
                kept += 1;
            }
        }
        kept
    }

    fn to_worker(&self, worker: usize, meta: RecvMeta, packet: &[u8]) {
        let there = HERE.read().get(worker).and_then(Weak::upgrade);
        let Some(there) = there else {
            LOST.fetch_add(1, Relaxed);
            return;
        };
        {
            let mut moved = there.moved.lock();
            if moved.len() >= MOST_MOVED {
                LOST.fetch_add(1, Relaxed);
                return;
            }
            moved.push_back((meta, packet.to_vec()));
        }
        TO_WORKER.fetch_add(1, Relaxed);
        there.wake();
    }
}

/// Passes a packet on to a worker of a proxy before this one, and says
/// whether it went. One whose socket takes nothing any more has left.
fn pass_on(before: &Before, worker: usize, meta: &RecvMeta, packet: &[u8]) -> bool {
    let sent = MESSAGE.with_borrow_mut(|message| {
        message.clear();
        message.extend_from_slice(&head(meta));
        message.extend_from_slice(packet);
        before.workers[worker].send(message)
    });
    match sent {
        Ok(_) => {
            TO_BEFORE.fetch_add(1, Relaxed);
            true
        }
        // No room: lost, as on the way.
        Err(e)
            if matches!(e.kind(), io::ErrorKind::WouldBlock)
                || e.raw_os_error() == Some(libc::ENOBUFS) =>
        {
            LOST.fetch_add(1, Relaxed);
            true
        }
        Err(_) => {
            if !before.gone.swap(true, Relaxed) {
                log::info!(
                    "HTTP/3: the proxy before this one has left; what comes for its connections is answered with a reset, for their clients to connect again"
                );
            }
            false
        }
    }
}

#[derive(Debug)]
struct Writable(Arc<Relay>);

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.io.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for Relay {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable(self))
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.io.try_io(Interest::WRITABLE, || {
            self.inner.send((&self.io).into(), transmit)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        {
            let mut waker = self.waker.lock();
            if !waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                *waker = Some(cx.waker().clone());
            }
        }
        // The endpoint's turn ends after a read of the socket: what it woke
        // goes first, and the endpoint's task comes back after it.
        if self.read.swap(false, Relaxed) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.received(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.gro_segments()
    }
}

impl Relay {
    /// What is there to read: a packet from another worker, one passed on
    /// by the proxy that took over, or what the socket has.
    fn received(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            if let Some(n) = self.moved_in(bufs, meta) {
                return Poll::Ready(Ok(n));
            }
            if self.passed.poll_recv_ready(cx).is_ready() {
                if let Some(n) = self.passed_in(bufs, meta) {
                    return Poll::Ready(Ok(n));
                }
                continue;
            }
            if given_up() {
                return Poll::Pending;
            }
            ready!(self.io.poll_recv_ready(cx))?;
            if given_up() {
                continue;
            }
            let read = self.io.try_io(Interest::READABLE, || {
                self.inner.recv((&self.io).into(), bufs, meta)
            });
            let n = match read {
                Ok(n) => n,
                // Nothing more to read: the socket is waited on again.
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                // An error of one read is not the end of the socket: quinn
                // ends its endpoint on one. But tokio still says the socket
                // can be read, and trying again at once could go on for
                // ever: the next try is in the endpoint's next turn.
                Err(_) => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
            };
            let n = self.sorted(bufs, meta, n);
            if n > 0 {
                self.read.store(true, Relaxed);
                return Poll::Ready(Ok(n));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is given for HTTP/3 is taken only where it is a socket of
    /// datagrams between processes.
    #[test]
    fn only_a_socket_of_datagrams_is_taken() {
        let (one, _other) = StdUnixDatagram::pair().unwrap();
        assert!(datagrams(OwnedFd::from(one)).is_some());
        let (stream, _other) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(datagrams(OwnedFd::from(stream)).is_none());
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(datagrams(OwnedFd::from(udp)).is_none());
        let file = tempfile::tempfile().unwrap();
        assert!(datagrams(OwnedFd::from(file)).is_none());
    }

    #[test]
    fn an_id_says_its_generation_and_worker_and_is_known_for_ours() {
        let id = Ids::of(3).generate_cid();
        assert_eq!((id.len(), id[0], id[1]), (ID_LENGTH, me(), 3));
        assert!(signed(&id));
        assert!(Ids::of(3).validate(&id).is_ok());
        // Another worker's is not answered with a reset by this one.
        assert!(Ids::of(2).validate(&id).is_err());
        // Nor one that a client chose.
        let mut other = id.to_vec();
        other[5] ^= 1;
        assert!(!signed(&other));
        assert!(Ids::of(3).validate(&ConnectionId::new(&other)).is_err());
    }

    #[test]
    fn packets_go_where_their_id_says() {
        let short = |id: &[u8]| [&[0x43][..], id, &[0u8; 20][..]].concat();
        let id = Ids::of(1).generate_cid();
        assert!(matches!(way(&short(&id), 1), Way::Here));
        assert!(matches!(way(&short(&id), 0), Way::Worker(1)));
        // A client's first packet, to an ID that it chose.
        let initial = [&[0xc3, 0, 0, 0, 1, 8][..], &[7u8; 8], &[0u8; 30]].concat();
        assert!(matches!(way(&initial, 0), Way::Here));
        // A generation that is not known here: one that has left.
        let mut start = [0u8; ID_LENGTH];
        start[0] = me().wrapping_add(7);
        let tag = tag(&start[..ID_LENGTH - 4]);
        start[ID_LENGTH - 4..].copy_from_slice(&tag);
        assert!(matches!(way(&short(&start), 0), Way::Here));
        assert!(Ids::of(0).validate(&ConnectionId::new(&start)).is_ok());
    }

    /// Counts its wakes.
    struct Woken(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Relaxed);
        }
    }

    #[tokio::test]
    async fn a_turn_of_quinns_endpoint_is_one_read_of_the_socket() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let to = socket.local_addr().unwrap();
        let (passed, _keep) = StdUnixDatagram::pair().unwrap();
        let relay = Relay::new(socket, 900, passed).unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        // A client's first packets, to an ID that it chose: read here. Each
        // of another length, so that the kernel joins none of them.
        let packet =
            |at: usize| [&[0xc3, 0, 0, 0, 1, 8][..], &[7u8; 8], &vec![0u8; 30 + at]].concat();
        let send = |count: usize| {
            for at in 0..count {
                sender.send_to(&packet(at), to).unwrap();
            }
        };
        let woken = Arc::new(Woken(std::sync::atomic::AtomicUsize::new(0)));
        let waker = Waker::from(woken.clone());
        // What a poll with room for `room` gives: how many datagrams, the
        // end of a turn (which wakes the endpoint's task at once), or
        // nothing left to read.
        let poll = |room: usize| {
            let mut bufs = vec![vec![0u8; 2048]; room];
            let mut bufs: Vec<_> = bufs.iter_mut().map(|b| IoSliceMut::new(b)).collect();
            let mut meta = vec![RecvMeta::default(); room];
            let before = woken.0.load(Relaxed);
            match relay.poll_recv(&mut Context::from_waker(&waker), &mut bufs, &mut meta) {
                Poll::Ready(Ok(n)) => format!("{n}"),
                Poll::Ready(Err(e)) => panic!("{e}"),
                Poll::Pending if woken.0.load(Relaxed) > before => "turn".to_string(),
                Poll::Pending => "none".to_string(),
            }
        };
        let settle = || tokio::time::sleep(std::time::Duration::from_millis(50));

        send(3);
        settle().await;
        let turns: Vec<_> = (0..7).map(|_| poll(1)).collect();
        assert_eq!(turns.join(" "), "1 turn 1 turn 1 turn none");
        // What other workers read for this one ends no turn.
        for at in 0..2 {
            let meta = RecvMeta {
                addr: sender.local_addr().unwrap(),
                len: packet(at).len(),
                stride: packet(at).len(),
                ..RecvMeta::default()
            };
            relay.moved.lock().push_back((meta, packet(at)));
        }
        send(1);
        settle().await;
        let turns: Vec<_> = (0..5).map(|_| poll(1)).collect();
        assert_eq!(turns.join(" "), "1 1 1 turn none");
        // Linux reads many at once: all of them in one turn.
        if cfg!(target_os = "linux") {
            send(5);
            settle().await;
            let turns: Vec<_> = (0..3).map(|_| poll(8)).collect();
            assert_eq!(turns.join(" "), "5 turn none");
        }
    }

    #[test]
    fn what_goes_ahead_of_a_packet_is_read_back() {
        let meta = RecvMeta {
            addr: "[2001:db8::7]:4433".parse().unwrap(),
            len: 1200,
            stride: 1200,
            ecn: Some(EcnCodepoint::Ect0),
            dst_ip: Some("192.0.2.1".parse().unwrap()),
        };
        let back = meta_of(&head(&meta), 1200).unwrap();
        assert_eq!((back.addr, back.len, back.stride), (meta.addr, 1200, 1200));
        assert_eq!((back.ecn, back.dst_ip), (meta.ecn, meta.dst_ip));
        let v4 = RecvMeta {
            addr: "192.0.2.9:443".parse().unwrap(),
            dst_ip: None,
            ecn: None,
            ..meta
        };
        let back = meta_of(&head(&v4), 1000).unwrap();
        assert_eq!(
            (back.addr, back.dst_ip, back.ecn, back.stride),
            (v4.addr, None, None, 1000)
        );
    }

    #[test]
    fn the_keys_are_read_back_as_they_were_said() {
        let socket = keys_for_successor().unwrap();
        let socket = StdUnixDatagram::from(OwnedFd::from(socket));
        let mut message = [0u8; 128];
        let n = socket.recv(&mut message).unwrap();
        let (generation, ids, reset) = keys_said(&message[..n]).unwrap();
        assert_eq!(
            (generation, ids, reset),
            (me(), keys().ids_seed, keys().reset_seed)
        );
        assert!(keys_said(&message[..n - 1]).is_none());
        assert!(keys_said(&[9; 98]).is_none());
    }
}
