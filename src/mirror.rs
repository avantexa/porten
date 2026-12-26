//! Copies of requests, sent to another upstream whose answers nobody reads:
//! to try a new version of an application with the traffic of the old one,
//! as nginx's `mirror`, Envoy's request mirror policies and Traefik's
//! mirroring do.
//!
//! A copy is made of a request as it goes to its upstream, after
//! everything that may answer it before: access rules, limits, the cache.
//! Its body is passed on as it comes, and the client is never held up for
//! it: a copy whose upstream takes its body more slowly than the client
//! sends it is cut off once it is `BEHIND`, as Traefik's are. One more copy
//! than `max_requests` is not made at all, and counted.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use porten_base::connectors::http::Connector;
use porten_base::http::RequestHeader;
use porten_base::prelude::*;
use porten_base::protocols::http::client::HttpSession;
use tokio::sync::{Notify, Semaphore, mpsc};

use crate::config::{self, Matcher, When};
use crate::headers::Edits;

/// How far a copy's upstream may be behind the client in taking the body,
/// before the copy is cut off.
pub const BEHIND: usize = 1024 * 1024;
/// How long a mirror gets to connect.
const CONNECT: Duration = Duration::from_secs(3);
/// How long a mirror gets for each read and write.
const TIMEOUT: Duration = Duration::from_secs(10);
/// How long a mirror's address is used before it is looked up again.
const DNS_INTERVAL: Duration = Duration::from_secs(10);
/// How long an unused connection to a mirror is kept.
const IDLE: Duration = Duration::from_secs(60);
/// The most of an answer that is read to keep its connection; past it, the
/// connection is closed.
const DRAIN: usize = 64 * 1024;

/// Headers that belong to one connection, and those that say how long the
/// body is, which the copy says in its own way.
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "content-length",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

thread_local! {
    /// One connection pool per worker thread, since a connection is tied to
    /// the runtime of the thread that opened it.
    static CONNECTOR: Arc<Connector> = Arc::new(Connector::new(None));
    /// For the draw of which requests are copied, and to which upstream.
    static DRAW: std::cell::Cell<u64> = std::cell::Cell::new(seed());
}

/// What became of copies: answered (whatever the answer), failed (no
/// answer: the mirror could not be reached, broke off, or took too long),
/// dropped (not made, as `max_requests` were under way), cut (cut off in
/// the middle of the body: it was too far behind, or the client's body did
/// not come whole).
const OUTCOMES: [&str; 4] = ["answered", "failed", "dropped", "cut"];
static COUNTED: [AtomicU64; OUTCOMES.len()] = [const { AtomicU64::new(0) }; OUTCOMES.len()];
/// Whether any site has had a mirror, for `/metrics`.
static ANY: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy)]
enum Outcome {
    Answered = 0,
    Failed = 1,
    Dropped = 2,
    Cut = 3,
}

fn count(outcome: Outcome) {
    COUNTED[outcome as usize].fetch_add(1, Ordering::Relaxed);
}

/// A seed for a thread's draws that differs between threads and processes.
fn seed() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(Instant::now().elapsed().as_nanos() as u64);
    hasher.finish() | 1
}

/// A number from 0 to `below` - 1 (xorshift64*): not for secrets, only to
/// choose.
fn draw(below: u64) -> u64 {
    DRAW.with(|state| {
        let mut x = state.get();
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        state.set(x);
        x.wrapping_mul(0x2545_F491_4F6C_DD1D) % below
    })
}

/// The addresses of an upstream's name, and when they were looked up.
type Looked = (Instant, Vec<SocketAddr>);

pub struct Mirror {
    pub matcher: Matcher,
    pub when: When,
    upstreams: Vec<config::Upstream>,
    per_million: u32,
    header_up: Edits,
    /// A place for each copy that may be under way.
    room: Arc<Semaphore>,
    /// The addresses of each upstream, and when they were looked up.
    addresses: Mutex<Vec<Option<Looked>>>,
}

/// The way to the copy of a request, for its body.
pub struct Feed {
    pieces: mpsc::UnboundedSender<Piece>,
    /// What has been given and not yet sent on.
    behind: Arc<AtomicUsize>,
    /// Told when the feed is dropped before the end: the copy is then cut
    /// off at once, also in the middle of a write that its mirror is slow
    /// to take.
    cut: Arc<Notify>,
    ended: bool,
}

impl Drop for Feed {
    fn drop(&mut self) {
        if !self.ended {
            self.cut.notify_one();
        }
    }
}

/// The copy's end of its feed.
struct Fed {
    pieces: mpsc::UnboundedReceiver<Piece>,
    behind: Arc<AtomicUsize>,
    cut: Arc<Notify>,
}

enum Piece {
    Body(Bytes),
    End,
}

impl Feed {
    /// Passes on a piece of the body, and its end with the last. Returns
    /// whether the feed is still wanted: not once the body has ended, nor
    /// once the copy is cut off or has ended for its own reasons. A feed
    /// that is dropped before the end cuts its copy off.
    pub fn give(&mut self, piece: Option<&Bytes>, end: bool) -> bool {
        if let Some(piece) = piece.filter(|piece| !piece.is_empty()) {
            let behind = self.behind.fetch_add(piece.len(), Ordering::Relaxed) + piece.len();
            if behind > BEHIND || self.pieces.send(Piece::Body(piece.clone())).is_err() {
                return false;
            }
        }
        if end {
            self.ended = self.pieces.send(Piece::End).is_ok();
            return false;
        }
        true
    }

    fn new() -> (Feed, Fed) {
        let (sender, receiver) = mpsc::unbounded_channel();
        let (behind, cut) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
        let feed = Feed {
            pieces: sender,
            behind: behind.clone(),
            cut: cut.clone(),
            ended: false,
        };
        let fed = Fed {
            pieces: receiver,
            behind,
            cut,
        };
        (feed, fed)
    }
}

impl Mirror {
    pub fn new(rule: &config::Mirror) -> Mirror {
        ANY.store(true, Ordering::Relaxed);
        Mirror {
            matcher: rule.matcher.clone(),
            when: rule.when.clone(),
            upstreams: rule.upstreams.clone(),
            per_million: rule.per_million,
            header_up: Edits::new(&[&rule.header_up]),
            room: Arc::new(Semaphore::new(rule.max_requests)),
            addresses: Mutex::new(vec![None; rule.upstreams.len()]),
        }
    }

    /// Sends a copy of a request, `sent` as its upstream is sent it, where
    /// the draw falls on it and there is room. Returns the feed for its
    /// body, if it has one (`body`).
    pub fn start(
        self: &Arc<Self>,
        sent: &RequestHeader,
        facts: &crate::placeholders::Facts,
        body: bool,
    ) -> Option<Feed> {
        if self.per_million < 1_000_000 && draw(1_000_000) >= u64::from(self.per_million) {
            return None;
        }
        let Ok(place) = self.room.clone().try_acquire_owned() else {
            count(Outcome::Dropped);
            return None;
        };
        let header = match self.header(sent, facts, body) {
            Ok(header) => header,
            Err(e) => {
                log::debug!("no copy of the request for a mirror: {e}");
                count(Outcome::Failed);
                return None;
            }
        };
        let (feed, fed) = match body {
            true => {
                let (feed, fed) = Feed::new();
                (Some(feed), Some(fed))
            }
            false => (None, None),
        };
        let mirror = self.clone();
        tokio::spawn(async move {
            let outcome = mirror.send(header, fed).await;
            count(outcome);
            drop(place);
        });
        feed
    }

    /// The head of the copy: what its upstream is sent, with the length of
    /// the body said again, and the mirror's own changes.
    fn header(
        &self,
        sent: &RequestHeader,
        facts: &crate::placeholders::Facts,
        body: bool,
    ) -> Result<RequestHeader> {
        let host = facts.host;
        let target = sent.uri.path_and_query().map_or("/", |p| p.as_str());
        let mut header = RequestHeader::build(sent.method.clone(), target.as_bytes(), None)?;
        for (name, value) in sent.headers.iter() {
            if !HOP_BY_HOP.contains(&name.as_str()) {
                header.append_header(name.clone(), value.clone())?;
            }
        }
        // A request of HTTP/2 or 3 has its host in its target, which
        // Pingora makes a header of only after this.
        if !header.headers.contains_key(http::header::HOST) {
            match sent.uri.authority() {
                Some(authority) => header.insert_header(http::header::HOST, authority.as_str())?,
                None if !host.is_empty() => header.insert_header(http::header::HOST, host)?,
                None => {}
            }
        }
        // The length as the upstream is told it (made one number by then),
        // or the body in chunks where none is said.
        match sent.headers.get(http::header::CONTENT_LENGTH) {
            Some(length) => header.insert_header(http::header::CONTENT_LENGTH, length.clone())?,
            None if body => header.insert_header(http::header::TRANSFER_ENCODING, "chunked")?,
            None => {}
        }
        self.header_up.request(&mut header, facts)?;
        Ok(header)
    }

    /// The address of upstream `which`, looked up again now and then.
    /// The addresses of upstream `which`, the one that answered last first.
    async fn addresses(&self, which: usize) -> Result<Vec<SocketAddr>> {
        let known = self.addresses.lock().unwrap_or_else(|e| e.into_inner())[which].clone();
        if let Some((at, addresses)) = known
            && at.elapsed() < DNS_INTERVAL
        {
            return Ok(addresses);
        }
        let up = &self.upstreams[which];
        // A socket is reached by its path (see `connect`).
        if up.unix.is_some() {
            return Ok(Vec::new());
        }
        let found = tokio::net::lookup_host((up.host.as_str(), up.port)).await;
        let addresses: Vec<SocketAddr> = found.into_iter().flatten().collect();
        if addresses.is_empty() {
            return Error::e_explain(ConnectNoRoute, format!("cannot resolve the mirror {up}"));
        }
        self.addresses.lock().unwrap_or_else(|e| e.into_inner())[which] =
            Some((Instant::now(), addresses.clone()));
        Ok(addresses)
    }

    /// Notes that `address` of upstream `which` answered, so that it is
    /// tried first.
    fn answered(&self, which: usize, address: SocketAddr) {
        let mut known = self.addresses.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, addresses)) = &mut known[which]
            && let Some(at) = addresses.iter().position(|a| *a == address)
        {
            addresses[..=at].rotate_right(1);
        }
    }

    /// A connection to upstream `which` at the first of `addresses` that
    /// takes one: each in turn, as `localhost` may be ::1 first to a
    /// mirror that listens on 127.0.0.1 alone.
    async fn connect(
        &self,
        connector: &Connector,
        which: usize,
        addresses: Vec<SocketAddr>,
    ) -> Option<(HttpSession, HttpPeer)> {
        let up = &self.upstreams[which];
        if let Some(path) = &up.unix {
            let at = crate::upstream::unix_addr(path);
            let mut peer = crate::upstream::http_peer(&at, false, String::new());
            peer.options.connection_timeout = Some(CONNECT);
            peer.options.total_connection_timeout = Some(CONNECT);
            return match connector.get_http_session(&peer).await {
                Ok((session, _reused)) => Some((session, peer)),
                Err(e) => {
                    log::debug!("a copy of a request was not sent to {up}: {e}");
                    None
                }
            };
        }
        for address in addresses {
            let mut peer = HttpPeer::new(address, up.tls, up.host.clone());
            peer.options.connection_timeout = Some(CONNECT);
            peer.options.total_connection_timeout = Some(CONNECT);
            match connector.get_http_session(&peer).await {
                Ok((session, _reused)) => {
                    self.answered(which, address);
                    return Some((session, peer));
                }
                Err(e) => log::debug!("a copy of a request was not sent to {up} at {address}: {e}"),
            }
        }
        None
    }

    /// Sends the copy, its body as it comes, and reads past the answer.
    async fn send(&self, header: RequestHeader, fed: Option<Fed>) -> Outcome {
        let which = match self.upstreams.len() {
            1 => 0,
            n => draw(n as u64) as usize,
        };
        let up = &self.upstreams[which];
        let addresses = match self.addresses(which).await {
            Ok(addresses) => addresses,
            Err(e) => {
                log::debug!("a copy of a request was not sent: {e}");
                return Outcome::Failed;
            }
        };
        let connector = CONNECTOR.with(Arc::clone);
        let Some((mut session, peer)) = self.connect(&connector, which, addresses).await else {
            return Outcome::Failed;
        };
        session.set_read_timeout(Some(TIMEOUT));
        session.set_write_timeout(Some(TIMEOUT));
        let exchange = async {
            // Pingora flushes the head, and the end of the body, without
            // the write timeout that it holds a piece of the body to.
            within(session.write_request_header(Box::new(header))).await?;
            if let Some(mut fed) = fed {
                loop {
                    let piece = tokio::select! {
                        biased;
                        () = fed.cut.notified() => return Ok(None),
                        piece = fed.pieces.recv() => piece,
                    };
                    match piece {
                        Some(Piece::Body(piece)) => {
                            let length = piece.len();
                            tokio::select! {
                                biased;
                                () = fed.cut.notified() => return Ok(None),
                                written = session.write_request_body(piece, false) => written?,
                            };
                            fed.behind.fetch_sub(length, Ordering::Relaxed);
                        }
                        Some(Piece::End) => break,
                        // The feed is gone before the end.
                        None => return Ok(None),
                    }
                }
            }
            // The end of the body and the answer, which a mirror that
            // takes its time over could otherwise draw out without end, a
            // piece at a time.
            within(async {
                session.finish_request_body().await?;
                session.read_response_header().await?;
                // "Go on" and early hints are not the answer.
                for _ in 0..8 {
                    match session.response_header() {
                        Some(interim) if interim.status.is_informational() => {
                            session.read_response_header().await?;
                        }
                        _ => break,
                    }
                }
                // The answer is read past, to keep the connection, if it
                // is small.
                let mut read = 0;
                while let Some(piece) = session.read_response_body().await? {
                    read += piece.len();
                    if read > DRAIN {
                        return Ok(Some(false));
                    }
                }
                Ok(Some(true))
            })
            .await
        };
        match exchange.await {
            Ok(Some(true)) => {
                connector
                    .release_http_session(session, &peer, Some(IDLE))
                    .await;
                Outcome::Answered
            }
            Ok(Some(false)) => Outcome::Answered,
            Ok(None) => Outcome::Cut,
            Err(e) => {
                log::debug!("a copy of a request to {up} failed: {e}");
                Outcome::Failed
            }
        }
    }
}

/// What `work` comes to, if it is done within `TIMEOUT`.
async fn within<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    match tokio::time::timeout(TIMEOUT, work).await {
        Ok(done) => done,
        Err(_) => Error::e_explain(WriteTimedout, "the mirror took too long"),
    }
}

/// The mirrors' part of `/metrics`: nothing where no site has had one.
pub fn render(out: &mut String) {
    use std::fmt::Write;
    if !ANY.load(Ordering::Relaxed) {
        return;
    }
    let _ = writeln!(
        out,
        "# HELP porten_mirror_requests_total Copies of requests for mirrors, by what became of them: answered (whatever the answer), failed (no answer), dropped (not made, as max_requests were under way), cut (cut off in the middle of the body: the mirror was more than 1 MiB behind the client, or the client's body did not come whole)."
    );
    let _ = writeln!(out, "# TYPE porten_mirror_requests_total counter");
    for (outcome, counted) in OUTCOMES.iter().zip(&COUNTED) {
        let counted = counted.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "porten_mirror_requests_total{{result=\"{outcome}\"}} {counted}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use porten_base::upstreams::peer::Peer;

    /// Where a name has several addresses, the mirror is reached at the
    /// one that takes a connection, and that one is tried first after.
    #[tokio::test]
    async fn a_mirror_is_reached_at_whichever_address_takes_it() {
        let open = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = open.local_addr().map(|a| (a, open)).unwrap();
        // Below the ports any program is given, where nobody listens.
        let closed: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let site = ":80 {\n mirror localhost:1\n reverse_proxy :1\n}";
        let config = crate::config::Config::parse(site).unwrap();
        let mirror = Mirror::new(&config.sites[0].mirrors[0]);
        *mirror.addresses.lock().unwrap() = vec![Some((Instant::now(), vec![closed, open.0]))];
        let connector = Connector::new(None);
        let (_, peer) = mirror
            .connect(&connector, 0, vec![closed, open.0])
            .await
            .unwrap();
        assert_eq!(peer.address().to_string(), open.0.to_string());
        let known = mirror.addresses.lock().unwrap()[0].clone().unwrap().1;
        assert_eq!(known, [open.0, closed]);
        assert!(mirror.connect(&connector, 0, vec![closed]).await.is_none());
    }

    #[test]
    fn a_draw_is_below_its_bound_and_spread() {
        let mut seen = [0u32; 10];
        for _ in 0..10_000 {
            seen[draw(10) as usize] += 1;
        }
        // Each a tenth, give or take.
        assert!(seen.iter().all(|n| (800..1200).contains(n)), "{seen:?}");
    }

    #[test]
    fn a_feed_is_given_up_once_too_far_behind_or_at_its_end() {
        let (mut feed, mut fed) = Feed::new();
        let piece = Bytes::from(vec![0u8; BEHIND / 2]);
        assert!(feed.give(Some(&piece), false));
        assert!(feed.give(Some(&piece), false));
        // One more byte than may be behind.
        assert!(!feed.give(Some(&Bytes::from_static(b"x")), false));
        assert!(matches!(fed.pieces.try_recv(), Ok(Piece::Body(_))));
        // Dropped before the end, it tells its copy so.
        drop(feed);
        let told = fed.cut.notified();
        assert!(futures_util::FutureExt::now_or_never(told).is_some());

        let (mut feed, mut fed) = Feed::new();
        assert!(!feed.give(Some(&Bytes::from_static(b"last")), true));
        drop(feed);
        assert!(matches!(fed.pieces.try_recv(), Ok(Piece::Body(b)) if b == "last"));
        assert!(matches!(fed.pieces.try_recv(), Ok(Piece::End)));
        // At its end, it does not.
        let told = fed.cut.notified();
        assert!(futures_util::FutureExt::now_or_never(told).is_none());
    }
}
