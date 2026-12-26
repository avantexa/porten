//! The response cache.
//!
//! Pingora decides what a cache does with a request: it reads
//! `Cache-Control`, keeps the clock of each response, lets one request
//! fetch what many ask for at once, and asks the upstream whether a
//! response that has expired is still good. What it leaves open is where
//! responses are kept, and the store it comes with is for its own tests:
//! one lock around everything, and a copy of the body for each hit.
//!
//! This is the store. Responses are kept in memory, each as one piece
//! that every hit shares, in a table split so that the threads of the
//! proxy seldom wait for one another. How much is kept is Pingora's to
//! count (`Manager`), which says what has to go when there is more than
//! `cache_size`.

use std::any::Any;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use http::StatusCode;
use http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_LENGTH, SET_COOKIE,
    TRANSFER_ENCODING, VARY,
};
use parking_lot::Mutex;
use porten_base::cache::cache_control::CacheControl;
use porten_base::cache::eviction::lru::Manager;
use porten_base::cache::eviction::{CacheEntryKeyRef, EvictionManager};
use porten_base::cache::filters::{calculate_fresh_until, calculate_serve_stale_durations};
use porten_base::cache::key::{CacheHashKey, CompactCacheKey, HashBinary};
use porten_base::cache::lock::CacheLock;
use porten_base::cache::predictor::{CacheablePredictor, Predictor};
use porten_base::cache::storage::{
    HandleHit, HandleMiss, HitHandler, MissFinishType, MissHandler, PurgeOutcome, PurgeTarget,
    PurgeType,
};
use porten_base::cache::trace::SpanHandle;
use porten_base::cache::{
    CacheKey, CacheMeta, CacheMetaDefaults, CacheOptionOverrides, HttpCache, NoCacheReason,
    RespCacheable, Storage, VarianceBuilder,
};
use porten_base::http::{RequestHeader, ResponseHeader};
use porten_base::{Error, ErrorType, Result};
use tokio::sync::watch;

/// Into how many lists Pingora splits what it knows of the responses
/// kept, of the keys being fetched, and of those not worth keeping.
const LISTS: usize = 16;

/// How long a request waits for another that is fetching the response it
/// asks for, before it asks the upstream itself. nginx waits as long
/// (`proxy_cache_lock_timeout`).
const WAIT: Duration = Duration::from_secs(5);

/// How long the one request that fetches a response may take before the
/// others stop counting on it.
const FETCH: Duration = Duration::from_secs(30);

/// How many keys are remembered as not worth waiting for: those whose
/// response turned out to be one that is not kept.
const REMEMBERED: usize = 4096;

/// The cache of the proxy: the store, and what Pingora keeps beside it.
pub struct Cache {
    store: Store,
    /// What is kept, by how long ago it was asked for, and how much it
    /// weighs: says what goes when there is more than the cache may hold.
    kept: Manager<LISTS>,
    /// The keys being fetched, so that one request fetches a response and
    /// the others that ask for it meanwhile wait for that one.
    fetching: CacheLock,
    /// Keys whose response was not one to keep. A request for one of them
    /// does not wait for another.
    unlikely: Predictor<LISTS>,
}

static CACHE: OnceLock<Cache> = OnceLock::new();

/// What the heads of responses are mostly made of. Pingora keeps a head
/// compressed, and takes what it is told heads look like to do that well;
/// told nothing, it warns in the log. So much of a head is in here that
/// one takes a few dozen bytes to keep.
const HEADS: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\n\
content-type: application/json\r\ncontent-type: text/css\r\ncontent-type: image/png\r\n\
content-type: application/javascript\r\ncontent-length: 1\r\ncontent-encoding: gzip\r\n\
cache-control: public, max-age=31536000, immutable\r\ncache-control: no-cache\r\n\
cache-control: s-maxage=600, stale-while-revalidate=60, stale-if-error=86400\r\n\
expires: Thu, 01 Jan 2026 00:00:00 GMT\r\nlast-modified: Mon, 01 Jun 2026 00:00:00 GMT\r\n\
date: Tue, 01 Dec 2026 00:00:00 GMT\r\netag: W/\"\"\r\nvary: Accept-Encoding\r\n\
accept-ranges: bytes\r\nserver: nginx\r\nx-content-type-options: nosniff\r\n\
strict-transport-security: max-age=31536000; includeSubDomains\r\n\
access-control-allow-origin: *\r\nlocation: https://\r\nconnection: keep-alive\r\n\r\n";

/// The cache, made when it is first wanted. `size` is how many bytes it
/// may hold from now on: what a reload says replaces what was said before.
pub fn sized(size: u64) -> &'static Cache {
    let size = usize::try_from(size).unwrap_or(usize::MAX);
    let cache = CACHE.get_or_init(|| {
        porten_base::cache::set_compression_dict_content(HEADS.into());
        Cache {
            store: Store::new(),
            kept: Manager::with_capacity(size, 1024),
            fetching: CacheLock::new(FETCH),
            unlikely: Predictor::new(REMEMBERED / LISTS, None),
        }
    });
    if cache.kept.weight_limit() != size {
        cache.kept.set_weight_limit(size);
    }
    cache
}

/// The cache, if any site has asked for one.
pub fn get() -> Option<&'static Cache> {
    CACHE.get()
}

impl Cache {
    /// Whether a new response is coming for `key`, to be kept.
    pub fn renewing(&self, key: &CacheKey) -> bool {
        let key = key.combined_bin();
        let shelf = self.store.shelf(&key).lock();
        let coming = shelf.coming.get(&key).into_iter().flatten();
        coming.into_iter().any(|fill| fill.given())
    }

    /// Has Pingora look in the cache for the request this is the `cache`
    /// of, and keep its response if that is one to keep.
    pub fn serves(&'static self, cache: &mut HttpCache) {
        let mut waits = CacheOptionOverrides::default();
        waits.wait_timeout = Some(WAIT);
        cache.enable(
            &self.store,
            Some(&self.kept),
            Some(&self.unlikely),
            Some(&self.fetching),
            Some(waits),
        );
        // Pingora's own limit on the size of what is kept is not set: it
        // fails the request when a body passes it, where its client is
        // given it from the store. The store keeps to the route's (`fits`).
    }

    /// How many responses are kept, how many bytes they take, and how
    /// many bytes may be taken.
    pub fn size(&self) -> (usize, u64, u64) {
        let (responses, bytes) = self.store.size();
        (responses, bytes, self.kept.weight_limit() as u64)
    }

    /// How many responses had to go to make room for others.
    pub fn made_room(&self) -> u64 {
        self.kept.evicted_items() as u64
    }

    /// Drops everything that is kept. Returns how many responses that
    /// were.
    pub fn purge(&self) -> usize {
        let keys = self.store.clear();
        for key in &keys {
            self.kept.remove(CacheEntryKeyRef::from_entry_id(key, None));
        }
        keys.len()
    }

    /// Drops what is kept for a key: a request has changed what the
    /// upstream would answer (RFC 9111, 4.4). The response is dropped
    /// that was kept first for the key; the others, for clients that take
    /// other codings, are older than whatever is kept next, and Pingora
    /// takes none that is.
    pub fn forget(&self, key: &CacheKey) {
        let key = key.to_compact();
        if self.store.forget(&key.combined_bin()) {
            self.kept
                .remove(CacheEntryKeyRef::from_entry_id(&key, None));
        }
    }
}

/// What the cache did with a request, as its line in the log and the
/// metrics say it.
const OUTCOMES: [&str; 6] = ["hit", "miss", "stale", "expired", "revalidated", "pass"];

/// How many requests had each outcome.
static COUNTED: [AtomicU64; OUTCOMES.len()] = [const { AtomicU64::new(0) }; OUTCOMES.len()];

/// What the cache did with a request, which is counted here.
pub fn outcome(phase: porten_base::cache::CachePhase) -> &'static str {
    use porten_base::cache::CachePhase::*;
    let outcome = match phase {
        Hit => 0,
        Miss => 1,
        // Served though no longer good, as its upstream allows.
        Stale | StaleUpdating => 2,
        // No longer good, and fetched again.
        Expired => 3,
        // No longer good, but the upstream said that nothing has changed.
        Revalidated | RevalidatedNoCache(_) => 4,
        // Its answer was not one to keep, or was not waited for.
        Disabled(_) | Bypass | Uninit | CacheKey => 5,
    };
    COUNTED[outcome].fetch_add(1, Ordering::Relaxed);
    OUTCOMES[outcome]
}

/// The cache's part of `/metrics`: nothing where no site has a cache.
pub fn render(out: &mut String) {
    use std::fmt::Write;
    let Some(cache) = get() else {
        return;
    };
    // Writing to a String cannot fail.
    macro_rules! line { ($($arg:tt)*) => { let _ = writeln!(out, $($arg)*); } }
    let (responses, bytes, room) = cache.size();
    line!(
        "# HELP porten_cache_requests_total Requests on paths with \"cache\", by what the cache did: hit (answered from the cache), miss (fetched and kept), expired (fetched again), revalidated (the upstream said it had not changed), stale (answered from the cache past its time, as the upstream allows), pass (not an answer to keep)."
    );
    line!("# TYPE porten_cache_requests_total counter");
    for (outcome, counted) in OUTCOMES.iter().zip(&COUNTED) {
        let counted = counted.load(Ordering::Relaxed);
        line!("porten_cache_requests_total{{result=\"{outcome}\"}} {counted}");
    }
    line!("# HELP porten_cache_responses Responses in the cache right now.");
    line!("# TYPE porten_cache_responses gauge");
    line!("porten_cache_responses {responses}");
    line!("# HELP porten_cache_bytes Bytes that the responses in the cache take.");
    line!("# TYPE porten_cache_bytes gauge");
    line!("porten_cache_bytes {bytes}");
    line!("# HELP porten_cache_size_bytes Bytes the cache may take (cache_size).");
    line!("# TYPE porten_cache_size_bytes gauge");
    line!("porten_cache_size_bytes {room}");
    line!(
        "# HELP porten_cache_evicted_total Responses dropped from the cache to make room for others."
    );
    line!("# TYPE porten_cache_evicted_total counter");
    line!("porten_cache_evicted_total {}", cache.made_room());
}

/// The key a response is kept under, from everything that decides what
/// the upstream is asked and how it may answer. Two requests with the same
/// parts are the same request to it, and no other two are.
///
/// Each part ends where its length says, so that no two sets of parts
/// read the same. What the parts are is the proxy's to say, see
/// `Ctx::cache_key`.
pub fn key<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> CacheKey {
    let mut key = Vec::with_capacity(256);
    for part in parts {
        key.extend_from_slice(&(part.len() as u32).to_be_bytes());
        key.extend_from_slice(part);
    }
    CacheKey::new(key, "")
}

/// The codings a page is kept in where the site does not compress, in the
/// order a client's are looked through: gzip first, which every upstream
/// that compresses speaks, as caches have it (Varnish asks for gzip alone).
/// Where the site compresses, the order is the proxy's own, as it would
/// compress the page itself (`proxy::COMPRESSION`).
const UPSTREAMS: [&str; 3] = ["gzip", "br", "zstd"];

/// The one coding a request's answer is asked for and kept in: the first,
/// in the order above, that its client takes; `None` for one that takes
/// none of them. As Fastly and Varnish have it, a client is told apart by
/// that alone, not by everything it said, so that a page is kept in a few
/// codings at most, not in one for every way of writing `Accept-Encoding`.
///
/// A request for a part of a page is for the page as it is: some bytes of
/// a compressed one are of no use to anybody, and nginx compresses no
/// part either.
pub fn coding(request: &RequestHeader, compresses: bool) -> Option<&'static str> {
    if request.headers.contains_key(http::header::RANGE) {
        return None;
    }
    let said = request.headers.get_all(ACCEPT_ENCODING).iter();
    let said: Vec<&str> = said.filter_map(|value| value.to_str().ok()).collect();
    let ours = crate::proxy::COMPRESSION.map(|(_, name, _)| name);
    let order = if compresses { &ours } else { &UPSTREAMS };
    order
        .iter()
        .find(|coding| crate::proxy::accepts(&said, coding))
        .copied()
}

/// What the store is told of a response that is to be kept, or nothing if
/// it says it is larger than the route keeps (`max_size`). One that does
/// not say how large it is and turns out larger is passed on whole to its
/// client, and not kept (`Miss`).
pub fn fits(response: &ResponseHeader, largest: u64) -> Option<Fits> {
    let largest = usize::try_from(largest).unwrap_or(usize::MAX);
    let said = response.headers.get(CONTENT_LENGTH);
    let said = said.and_then(|said| said.to_str().ok()?.trim().parse::<usize>().ok());
    match said {
        Some(length) if length > largest => None,
        said => Some(Fits {
            largest,
            sized: said.is_some(),
        }),
    }
}

/// Whether an upstream's response ends its body by closing the connection,
/// which cannot be told from a body that was cut short: over HTTP/1, one
/// that neither says how long it is nor comes in chunks.
pub fn ends_by_closing(response: &ResponseHeader) -> bool {
    response.version < http::Version::HTTP_2
        && !response.headers.contains_key(CONTENT_LENGTH)
        && !response.headers.contains_key(TRANSFER_ENCODING)
}

/// Whether a response says that it would have been another for a request
/// with other headers, and whether the only header it names for that is
/// `Accept-Encoding`: (varies, by more than that).
fn varies(response: &http::HeaderMap) -> (bool, bool) {
    let mut names = (response.get_all(VARY).iter())
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .map(|name| name.trim_ascii())
        .filter(|name| !name.is_empty())
        .peekable();
    let varies = names.peek().is_some();
    let more = names.any(|name| !name.eq_ignore_ascii_case(ACCEPT_ENCODING.as_str().as_bytes()));
    (varies, more)
}

/// Which of the kept responses for a key is for a request, where the
/// upstream answers one request with a compressed body and another
/// without: by the one coding its answer is kept in (`coding`).
pub fn variant(response: &http::HeaderMap, coding: Option<&str>) -> Option<HashBinary> {
    if !varies(response).0 {
        return None;
    }
    let mut variance = VarianceBuilder::new();
    variance.add_value(ACCEPT_ENCODING.as_str(), coding.unwrap_or("identity"));
    variance.finalize()
}

/// The answers that are kept when they say that they may be: a page, a
/// redirect for good, and that there is no such page. An error is not:
/// kept, one bad moment of an upstream would be every client's answer.
fn kept_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 200 | 301 | 308 | 404 | 410)
}

fn none(_: StatusCode) -> Option<Duration> {
    None
}

fn a_moment(status: StatusCode) -> Option<Duration> {
    kept_status(status).then_some(Duration::from_secs(1))
}

/// A response is good for as long as it says, and stale responses are
/// served only where it allows that.
static AS_SAID: CacheMetaDefaults = CacheMetaDefaults::new(none, 0, 0);

/// To ask whether a response that names no time may be kept at all.
static IF_ANY: CacheMetaDefaults = CacheMetaDefaults::new(a_moment, 0, 0);

/// Whether a response is kept, and until when it is good.
///
/// It is kept if it says for how long it is good (`max-age`, `s-maxage`,
/// `Expires`) and nothing says that it is for one client: no
/// `Cache-Control: private` or `no-store`, no `Set-Cookie`, and no
/// `Authorization` in the request unless the response allows that
/// (RFC 9111, 3.5). `ttl` is for how long one is kept that says nothing
/// of a time, where the site gives one.
///
/// `asked_after` is for a response that was kept before, of which the
/// upstream has just said that it has not changed: it comes without a
/// body, and is not asked how its body ends. `coding` is the one it was
/// asked for (`coding`). `closes` says that the head the upstream sent,
/// before it was compressed, ended its body by closing (`ends_by_closing`):
/// compressed, the body comes in chunks, which says nothing of how it came.
pub fn keeps(
    request: &RequestHeader,
    response: &ResponseHeader,
    ttl: Option<u64>,
    stale: Option<u32>,
    asked_after: bool,
    coding: Option<&str>,
    closes: bool,
) -> RespCacheable {
    use RespCacheable::{Cacheable, Uncacheable};
    if !kept_status(response.status) {
        return Uncacheable(NoCacheReason::Custom("status"));
    }
    // Kept, a cookie would be set for everybody who asks. The RFC leaves
    // this to the cache (7.3), and every cache refuses.
    if response.headers.contains_key(SET_COOKIE) {
        return Uncacheable(NoCacheReason::Custom("set-cookie"));
    }
    // A response that depends on more of the request than the codings
    // its client takes is not kept: there is no telling how many of it
    // there are.
    let (varies, by_more) = varies(&response.headers);
    if by_more {
        return Uncacheable(NoCacheReason::Custom("vary"));
    }
    // A compressed body that does not say that it is for those who asked
    // for one would be kept for everybody, whatever they take; and one in
    // another coding than was asked for, for clients that may not take it.
    let coded = (response.headers.get(CONTENT_ENCODING))
        .filter(|coded| !coded.as_bytes().eq_ignore_ascii_case(b"identity"));
    let asked = |coded: &http::HeaderValue| {
        coding.is_some_and(|coding| coded.as_bytes().eq_ignore_ascii_case(coding.as_bytes()))
    };
    if coded.is_some_and(|coded| !varies || !asked(coded)) {
        return Uncacheable(NoCacheReason::Custom("coding"));
    }
    if !asked_after && (closes || ends_by_closing(response)) {
        return Uncacheable(NoCacheReason::Custom("length"));
    }
    let said = CacheControl::from_resp_headers(response);
    let said = said.as_ref();
    let authorized = request.headers.contains_key(AUTHORIZATION);
    let now = SystemTime::now();
    let until = calculate_fresh_until(now, said, response, authorized, &AS_SAID).or_else(|| {
        // Nothing forbids it, and nothing says for how long.
        calculate_fresh_until(now, said, response, authorized, &IF_ANY)?;
        now.checked_add(Duration::from_secs(ttl?))
    });
    // One that is never good without asking the upstream again
    // (`no-cache`, `max-age=0`, an `Expires` in the past) is not kept:
    // every request for it has to ask anyway, and kept, they would ask
    // one at a time, each waiting for the one before it.
    let Some(until) = until.filter(|until| *until > now) else {
        return Uncacheable(NoCacheReason::OriginNotCache);
    };
    // Past its time it is served where it says so, and for as long. One
    // that says nothing of it is, for as long as the `cache` it is kept by
    // says (`stale`), when the upstream cannot answer: not one that rules
    // it out, with `must-revalidate`, `proxy-revalidate`, `s-maxage` or
    // `stale-if-error=0`.
    let unsaid = CacheMetaDefaults::new(none, 0, stale.unwrap_or(0));
    let (while_revalidating, if_error) = calculate_serve_stale_durations(said, &unsaid);
    let mut head = response.clone();
    if let Some(said) = said {
        use porten_base::cache::cache_control::InterpretCacheControl;
        said.strip_private_headers(&mut head);
    }
    Cacheable(CacheMeta::new(
        until,
        now,
        while_revalidating,
        if_error,
        head,
    ))
}

/// Into how many tables the store is split. A request locks one of them
/// for as long as it takes to look a response up or to put one in.
const TABLES: usize = 64;

/// What a response costs to keep besides its body and its head: the entry
/// in the table, what Pingora keeps of it to know its age, and the two
/// allocations.
const OVERHEAD: usize = 512;

/// A response as it is kept: its head and Pingora's notes on it, as
/// Pingora writes them down, and its body in one piece.
struct Kept {
    /// Its key as Pingora's count of what is kept knows it.
    key: CompactCacheKey,
    notes: Vec<u8>,
    head: Vec<u8>,
    body: Bytes,
}

impl Kept {
    fn weight(&self) -> usize {
        self.notes.len() + self.head.len() + self.body.len() + OVERHEAD
    }
}

/// The keys of the table are hashes already: one half of them is as good
/// as any hash of the whole.
#[derive(Default)]
struct Half(u64);

impl Hasher for Half {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        // An array is hashed as its length and then its bytes; the last
        // eight of what is written are from the key.
        if let Some(last) = bytes.last_chunk::<8>() {
            self.0 = u64::from_ne_bytes(*last);
        }
    }

    fn write_usize(&mut self, _: usize) {}
}

type Table = HashMap<HashBinary, Kept, BuildHasherDefault<Half>>;

/// One of the tables of the store: the responses kept in it, and those on
/// their way in, which one lock covers so that a response is never in
/// neither or in both.
#[derive(Default)]
struct Shelf {
    kept: Table,
    /// Responses coming from their upstreams, by key: more than one where
    /// a request stopped waiting for another and fetched the page itself.
    /// The last is the one given to whoever asks.
    coming: HashMap<HashBinary, Vec<Arc<Fill>>, BuildHasherDefault<Half>>,
}

/// What `cache_miss` says of a response that is to be kept, for the store
/// to know while it comes: the largest body its route keeps, and whether
/// its head says how long it is.
#[derive(Clone, Copy)]
pub struct Fits {
    pub largest: usize,
    pub sized: bool,
}

/// Where responses are kept.
pub struct Store {
    shelves: [Mutex<Shelf>; TABLES],
    /// The bytes kept, as `Kept::weight` counts them.
    bytes: AtomicU64,
    /// The number of the last response that started coming.
    fills: AtomicU64,
}

impl Store {
    pub fn new() -> Store {
        Store {
            shelves: std::array::from_fn(|_| Mutex::new(Shelf::default())),
            bytes: AtomicU64::new(0),
            fills: AtomicU64::new(0),
        }
    }

    /// The table a key is in: by its first byte, where the table itself
    /// goes by its last eight.
    fn shelf(&self, key: &HashBinary) -> &Mutex<Shelf> {
        &self.shelves[usize::from(key[0]) % TABLES]
    }

    /// How many responses are kept, and how many bytes they take.
    pub fn size(&self) -> (usize, u64) {
        let responses = self
            .shelves
            .iter()
            .map(|shelf| shelf.lock().kept.len())
            .sum();
        (responses, self.bytes.load(Ordering::Relaxed))
    }

    fn keep(&self, shelf: &mut Shelf, key: HashBinary, kept: Kept) {
        // Counted before it is there, so that whoever removes it at once
        // takes off what has been put on.
        self.bytes
            .fetch_add(kept.weight() as u64, Ordering::Relaxed);
        let was = shelf.kept.insert(key, kept);
        self.gone(was);
    }

    fn gone(&self, kept: Option<Kept>) -> bool {
        match kept {
            Some(kept) => {
                self.bytes
                    .fetch_sub(kept.weight() as u64, Ordering::Relaxed);
                true
            }
            None => false,
        }
    }

    /// Drops what is kept for a key, as Pingora does to make room. What is
    /// coming for it is newer, and stays.
    fn remove(&self, key: &HashBinary) -> bool {
        let was = self.shelf(key).lock().kept.remove(key);
        self.gone(was)
    }

    /// Drops what is kept for a key, and what is coming for it is not
    /// kept either: the upstream's answer has changed meanwhile.
    fn forget(&self, key: &HashBinary) -> bool {
        let mut shelf = self.shelf(key).lock();
        for fill in shelf.coming.get(key).into_iter().flatten() {
            fill.keep.store(false, Ordering::Relaxed);
            fill.tell();
        }
        let was = shelf.kept.remove(key);
        drop(shelf);
        self.gone(was)
    }

    /// Forgets everything, and what is coming is not kept. Returns the
    /// keys of what was kept.
    fn clear(&self) -> Vec<CompactCacheKey> {
        let mut cleared = Vec::new();
        for shelf in &self.shelves {
            let mut shelf = shelf.lock();
            for fill in shelf.coming.values().flatten() {
                fill.keep.store(false, Ordering::Relaxed);
                fill.tell();
            }
            let was = std::mem::take(&mut shelf.kept);
            drop(shelf);
            for kept in was.into_values() {
                self.bytes
                    .fetch_sub(kept.weight() as u64, Ordering::Relaxed);
                cleared.push(kept.key);
            }
        }
        cleared
    }

    /// The response coming for a key that is given to whoever asks for it,
    /// or what is kept for it: what is kept, where what is coming may turn
    /// out larger than is kept (`Store::lookup`).
    fn find(&self, key: &HashBinary, coming: bool) -> Found {
        let shelf = self.shelf(key).lock();
        let fill = shelf.coming.get(key).filter(|_| coming);
        let fill = fill.and_then(|fills| fills.iter().rev().find(|fill| fill.given()));
        match fill {
            Some(fill) if fill.fits.sized => return Found::Coming(fill.clone()),
            Some(fill) if !shelf.kept.contains_key(key) => return Found::Unsized(fill.clone()),
            _ => {}
        }
        // The lock is held for two copies of a few hundred bytes; the head
        // is read from them once it is let go.
        match shelf.kept.get(key) {
            Some(kept) => Found::Kept(
                kept.notes.clone(),
                kept.head.clone(),
                Hit::of(kept.body.clone(), kept.weight()),
            ),
            None => Found::Nothing,
        }
    }

    /// A response has all come: it is kept, if it is still to be, in the
    /// place of whatever was kept for its key before. Returns its weight.
    fn arrived(&self, key: &HashBinary, fill: &Arc<Fill>, kept: Option<Kept>) -> Option<usize> {
        let mut shelf = self.shelf(key).lock();
        Self::leave(&mut shelf, key, fill);
        let kept = kept.filter(|_| fill.keep.load(Ordering::Relaxed))?;
        let weight = kept.weight();
        self.keep(&mut shelf, *key, kept);
        Some(weight)
    }

    /// Takes a response that is coming out of the shelf.
    fn leave(shelf: &mut Shelf, key: &HashBinary, fill: &Arc<Fill>) {
        if let Some(fills) = shelf.coming.get_mut(key) {
            fills.retain(|other| !Arc::ptr_eq(other, fill));
            if fills.is_empty() {
                shelf.coming.remove(key);
            }
        }
    }
}

impl Default for Store {
    fn default() -> Store {
        Store::new()
    }
}

/// What the store has for a key.
enum Found {
    Coming(Arc<Fill>),
    /// Coming, and it does not say how long it is.
    Unsized(Arc<Fill>),
    Kept(Vec<u8>, Vec<u8>, Hit),
    Nothing,
}

#[async_trait]
impl Storage for Store {
    /// What is coming for a key, which is newer, or else what is kept for
    /// it. Pingora lets others ask for a page once its fetch has begun.
    ///
    /// A response that says how long it is is given as it comes, as
    /// Pingora's own store gives it, about as fast as the client of the
    /// request that fetches it takes it. One that does not may turn out
    /// larger than is kept, and is waited for, as long as for the request
    /// that fetches it (`WAIT`): as nginx waits for a page it does not have
    /// yet (`proxy_cache_lock`). Not where something is kept for the key:
    /// that is given, and Pingora serves it while the new one comes where
    /// the upstream allows it (`stale-while-revalidate`), or has it fetched
    /// again, as nginx does with a page past its time.
    async fn lookup(
        &'static self,
        key: &CacheKey,
        _trace: &SpanHandle,
    ) -> Result<Option<(CacheMeta, HitHandler)>> {
        let key = key.combined_bin();
        let mut coming = true;
        loop {
            let (notes, head, hit): (_, _, HitHandler) = match self.find(&key, coming) {
                Found::Coming(fill) => {
                    let meta = CacheMeta::deserialize(&fill.notes, &fill.head)?;
                    return Ok(Some((meta, Box::new(Reading::of(fill, false)))));
                }
                Found::Unsized(fill) => {
                    let _ = tokio::time::timeout(WAIT, fill.ended()).await;
                    coming = false;
                    continue;
                }
                Found::Kept(notes, head, hit) => (notes, head, Box::new(hit)),
                Found::Nothing => return Ok(None),
            };
            let meta = CacheMeta::deserialize(&notes, &head)?;
            return Ok(Some((meta, hit)));
        }
    }

    /// The response coming for the request that fetches it, to be given to
    /// its client from here.
    async fn lookup_streaming_write(
        &'static self,
        key: &CacheKey,
        tag: Option<&[u8]>,
        _trace: &SpanHandle,
    ) -> Result<Option<(CacheMeta, HitHandler)>> {
        let key = key.combined_bin();
        let fill = {
            let shelf = self.shelf(&key).lock();
            let fills = shelf.coming.get(&key).into_iter().flatten();
            fills
                .into_iter()
                .find(|fill| Some(&fill.id[..]) == tag)
                .cloned()
        };
        let Some(fill) = fill else {
            return Ok(None);
        };
        let meta = CacheMeta::deserialize(&fill.notes, &fill.head)?;
        Ok(Some((meta, Box::new(Reading::of(fill, true)))))
    }

    async fn get_miss_handler(
        &'static self,
        key: &CacheKey,
        meta: &CacheMeta,
        _trace: &SpanHandle,
    ) -> Result<MissHandler> {
        let (notes, head) = meta.serialize()?;
        let fits = meta.extensions().get::<Fits>().copied().unwrap_or(Fits {
            largest: LARGEST,
            sized: false,
        });
        let id = self.fills.fetch_add(1, Ordering::Relaxed).to_ne_bytes();
        let (more, _) = watch::channel(());
        let fill = Arc::new(Fill {
            id,
            notes,
            head,
            fits,
            keep: AtomicBool::new(true),
            body: Mutex::new(Coming::default()),
            more,
        });
        let at = key.combined_bin();
        let mut shelf = self.shelf(&at).lock();
        shelf.coming.entry(at).or_default().push(fill.clone());
        drop(shelf);
        Ok(Box::new(Miss {
            store: self,
            key: key.clone(),
            at,
            fill,
            finished: false,
        }))
    }

    async fn purge(
        &'static self,
        target: PurgeTarget<'_>,
        _why: PurgeType,
        _trace: &SpanHandle,
    ) -> Result<PurgeOutcome> {
        match self.remove(&target.key().combined_bin()) {
            true => Ok(PurgeOutcome::Purged(None)),
            false => Ok(PurgeOutcome::NotFound),
        }
    }

    async fn update_meta(
        &'static self,
        key: &CacheKey,
        meta: &CacheMeta,
        _trace: &SpanHandle,
    ) -> Result<bool> {
        let (notes, head) = meta.serialize()?;
        let key = key.combined_bin();
        let mut shelf = self.shelf(&key).lock();
        let Some(kept) = shelf.kept.get_mut(&key) else {
            return Ok(false);
        };
        let before = kept.weight() as u64;
        kept.notes = notes;
        kept.head = head;
        let after = kept.weight() as u64;
        drop(shelf);
        self.bytes.fetch_add(after, Ordering::Relaxed);
        self.bytes.fetch_sub(before, Ordering::Relaxed);
        Ok(true)
    }

    fn support_streaming_partial_write(&self) -> bool {
        true
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync + 'static) {
        self
    }
}

/// How much of a kept body is handed on at a time. A client is given so
/// long to take each piece that is written to it; given the whole body as
/// one piece, a slow client would have that long for all of it, and lose
/// a large response from the cache that it gets whole from an upstream.
/// A piece is also what is compressed in one go for a client that takes
/// that. The client of the request that fetches a response is given more
/// at a time while it comes (`Reading::take`), a few hundred KB at most as
/// a rule: one that takes less than some 20 KB a second may lose it.
const PIECE: usize = 64 * 1024;

/// A response found in the store, on its way to a client: the body it
/// shares with the store and with every other hit, and the part of it
/// that was asked for and is still to be read.
struct Hit {
    body: Bytes,
    from: usize,
    to: usize,
    /// What the response weighs in the store.
    weight: usize,
}

impl Hit {
    fn of(body: Bytes, weight: usize) -> Hit {
        Hit {
            to: body.len(),
            body,
            from: 0,
            weight,
        }
    }
}

#[async_trait]
impl HandleHit for Hit {
    async fn read_body(&mut self) -> Result<Option<Bytes>> {
        if self.from >= self.to {
            return Ok(None);
        }
        let until = self.to.min(self.from + PIECE);
        let piece = self.body.slice(self.from..until);
        self.from = until;
        Ok(Some(piece))
    }

    async fn finish(
        self: Box<Self>,
        _storage: &'static (dyn Storage + Sync),
        _key: &CacheKey,
        _trace: &SpanHandle,
    ) -> Result<()> {
        Ok(())
    }

    fn can_seek(&self) -> bool {
        true
    }

    fn seek(&mut self, start: usize, end: Option<usize>) -> Result<()> {
        if start >= self.body.len() {
            let beyond = format!("a part from {start} of {} bytes", self.body.len());
            return Error::e_explain(ErrorType::InternalError, beyond);
        }
        self.from = start;
        self.to = end.map_or(self.body.len(), |end| end.clamp(start, self.body.len()));
        Ok(())
    }

    fn get_eviction_weight(&self) -> usize {
        self.weight
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + Send + Sync) {
        self
    }
}

/// The largest body kept where the route's own is not known, as for a
/// site that does not say (`max_size`).
const LARGEST: usize = 4 * 1024 * 1024;

/// How far the client of a response that is larger than is kept may fall
/// behind its upstream, or the route's largest body if that is more. One
/// that takes it does not, or little: while a write to it waits, Pingora
/// reads no more than its few tasks' worth from the upstream, and that
/// client is given all that has come at each turn it has, up to this. One
/// that has gone or asked for the head alone does, and the response is not
/// fetched for nobody.
const BEHIND: usize = 1024 * 1024;

/// A response on its way into the store: what has come of it, for its own
/// client and for any other that asks for it meanwhile.
struct Fill {
    /// Which of the store's it is, for the request that fetches it to find
    /// it again (`streaming_write_tag`).
    id: [u8; 8],
    notes: Vec<u8>,
    head: Vec<u8>,
    fits: Fits,
    /// Whether it is to be kept once all of it has come: not if the
    /// upstream's answer has changed meanwhile (`Store::forget`), nor if
    /// it is larger than is kept.
    keep: AtomicBool,
    body: Mutex<Coming>,
    /// Told whenever more of it has come, and when it ends.
    more: watch::Sender<()>,
}

/// What has come of a response.
#[derive(Default)]
struct Coming {
    parts: VecDeque<Bytes>,
    /// How many parts went from the front: those the client of the request
    /// that fetches it has had, once it is not to be kept.
    dropped: usize,
    /// How many parts that client has had.
    taken: usize,
    /// The bytes that have come, and of them the bytes still held.
    length: usize,
    held: usize,
    /// Larger than is kept: not given to others, and its parts go once its
    /// own client has had them.
    spilled: bool,
    end: End,
}

#[derive(Clone, Copy, Default, PartialEq)]
enum End {
    #[default]
    Not,
    /// All of it has come.
    Whole,
    /// It broke off.
    Broken,
}

impl Fill {
    /// Whether it is given to whoever asks for it: not once it is known
    /// not to be kept.
    fn given(&self) -> bool {
        self.keep.load(Ordering::Relaxed)
    }

    /// Once all of it has come, it broke off, or it is not to be kept.
    async fn ended(&self) {
        let mut more = self.more.subscribe();
        loop {
            more.borrow_and_update();
            let over = {
                let body = self.body.lock();
                body.end != End::Not || body.spilled || !self.keep.load(Ordering::Relaxed)
            };
            if over || more.changed().await.is_err() {
                return;
            }
        }
    }

    fn tell(&self) {
        self.more.send_replace(());
    }
}

/// A response that is still coming, on its way to a client.
struct Reading {
    fill: Arc<Fill>,
    more: watch::Receiver<()>,
    /// The next part to give.
    next: usize,
    /// Whether this is the client of the request that fetches it.
    own: bool,
}

impl Reading {
    fn of(fill: Arc<Fill>, own: bool) -> Reading {
        Reading {
            more: fill.more.subscribe(),
            fill,
            next: 0,
            own,
        }
    }

    /// The next part, or the end, if either is there yet.
    fn take(&mut self) -> Option<Result<Option<Bytes>>> {
        let mut body = self.fill.body.lock();
        // Parts go only once its own client has had them, and only where
        // nobody else is given it.
        let Some(at) = self.next.checked_sub(body.dropped) else {
            return Some(Error::e_explain(
                ErrorType::InternalError,
                "a part that has gone",
            ));
        };
        // All that has come, up to a piece: Pingora takes turns between
        // the upstream and the client at random, and a client given a part
        // a turn would fall behind as often as not. The client of the
        // request that fetches it is given more, as much as it may fall
        // behind: while a write to it waits, Pingora reads up to its few
        // tasks' worth from the upstream, of up to 64 KB each, which would
        // pile up given a piece a turn. It is given them all at its next.
        let most = if self.own { BEHIND } else { PIECE };
        let parts = body.parts.range(at..);
        let (mut count, mut size) = (0, 0);
        for part in parts {
            if count > 0 && size + part.len() > most {
                break;
            }
            count += 1;
            size += part.len();
        }
        if count > 0 {
            let piece = match count {
                1 => body.parts[at].clone(),
                _ => {
                    let mut piece = BytesMut::with_capacity(size);
                    for part in body.parts.range(at..at + count) {
                        piece.extend_from_slice(part);
                    }
                    piece.freeze()
                }
            };
            self.next += count;
            if self.own {
                body.taken = self.next;
            }
            return Some(Ok(Some(piece)));
        }
        match body.end {
            End::Whole => Some(Ok(None)),
            End::Broken => Some(Error::e_explain(
                ErrorType::ReadError,
                "the response broke off",
            )),
            End::Not => None,
        }
    }
}

#[async_trait]
impl HandleHit for Reading {
    async fn read_body(&mut self) -> Result<Option<Bytes>> {
        loop {
            self.more.borrow_and_update();
            if let Some(read) = self.take() {
                return read;
            }
            if self.more.changed().await.is_err() {
                return Error::e_explain(ErrorType::ReadError, "the response broke off");
            }
        }
    }

    async fn finish(
        self: Box<Self>,
        _storage: &'static (dyn Storage + Sync),
        _key: &CacheKey,
        _trace: &SpanHandle,
    ) -> Result<()> {
        Ok(())
    }

    fn should_count_access(&self) -> bool {
        false
    }

    fn get_eviction_weight(&self) -> usize {
        0
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + Send + Sync) {
        self
    }
}

/// A response on its way into the store, as the request that fetches it
/// writes it. Kept once all of it has come; given to clients meanwhile as
/// it comes (`Reading`); and dropped with this if it ends early.
struct Miss {
    store: &'static Store,
    key: CacheKey,
    at: HashBinary,
    fill: Arc<Fill>,
    finished: bool,
}

impl Miss {
    /// The response is larger than is kept, which only one that does not
    /// say how long it is turns out to be: it goes on to its own client,
    /// as the parts it has had go, and is not kept, nor is what was kept
    /// for its key before. Those that wait for it are let go (`Fill::ended`),
    /// and Pingora is told not to fetch it for the cache next time.
    fn spill(&self) {
        let mut shelf = self.store.shelf(&self.at).lock();
        self.fill.keep.store(false, Ordering::Relaxed);
        let was = shelf.kept.remove(&self.at);
        drop(shelf);
        if self.store.gone(was)
            && let Some(cache) = get()
        {
            let key = self.key.to_compact();
            cache
                .kept
                .remove(CacheEntryKeyRef::from_entry_id(&key, None));
        }
        if let Some(cache) = get() {
            cache
                .unlikely
                .mark_uncacheable(&self.key, NoCacheReason::ResponseTooLarge);
        }
    }
}

#[async_trait]
impl HandleMiss for Miss {
    async fn write_body(&mut self, data: Bytes, _eof: bool) -> Result<()> {
        let mut body = self.fill.body.lock();
        body.length += data.len();
        body.held += data.len();
        if !data.is_empty() {
            body.parts.push_back(data);
        }
        let largest = self.fill.fits.largest;
        let spills = !self.fill.fits.sized && !body.spilled && body.length > largest;
        if spills {
            body.spilled = true;
        }
        if body.spilled {
            while body.dropped < body.taken
                && let Some(part) = body.parts.pop_front()
            {
                body.dropped += 1;
                body.held -= part.len();
            }
            // Its client is not taking it, if it has gone or asked only
            // for the head: it is not fetched any further for nobody.
            if body.held > largest.max(BEHIND) {
                return Error::e_explain(
                    ErrorType::InternalError,
                    "a response larger than is kept that its client does not take",
                );
            }
        }
        drop(body);
        if spills {
            self.spill();
        }
        self.fill.tell();
        Ok(())
    }

    async fn finish(mut self: Box<Self>) -> Result<MissFinishType> {
        self.finished = true;
        let (parts, length, spilled) = {
            let body = self.fill.body.lock();
            (body.parts.clone(), body.length, body.spilled)
        };
        // One piece of exactly the body's size. The parts are what was
        // read from the upstream, and each may hold on to more than it
        // shows: kept as they are, a response could take several times
        // its size.
        let kept = (!spilled).then(|| {
            let mut body = BytesMut::with_capacity(length);
            for part in &parts {
                body.extend_from_slice(part);
            }
            Kept {
                key: self.key.to_compact(),
                notes: self.fill.notes.clone(),
                head: self.fill.head.clone(),
                body: body.freeze(),
            }
        });
        let weight = self.store.arrived(&self.at, &self.fill, kept);
        self.fill.body.lock().end = End::Whole;
        self.fill.tell();
        // Nothing that was not kept is counted as kept, and what is kept
        // for the key meanwhile keeps its weight.
        Ok(match weight {
            Some(weight) => MissFinishType::Created(weight),
            None => MissFinishType::Appended(0, None),
        })
    }

    fn streaming_write_tag(&self) -> Option<&[u8]> {
        Some(&self.fill.id)
    }
}

impl Drop for Miss {
    /// Ended early: what came of it is not kept, and its clients are told
    /// that it broke off.
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let mut shelf = self.store.shelf(&self.at).lock();
        Store::leave(&mut shelf, &self.at, &self.fill);
        drop(shelf);
        self.fill.body.lock().end = End::Broken;
        self.fill.tell();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use porten_base::cache::trace::Span;
    use porten_base::http::ResponseHeader;

    fn store() -> &'static Store {
        Box::leak(Box::new(Store::new()))
    }

    fn noted(etag: &str) -> CacheMeta {
        let mut head = ResponseHeader::build(200, None).unwrap();
        head.insert_header("etag", etag).unwrap();
        let now = SystemTime::now();
        CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, head)
    }

    async fn put(store: &'static Store, key: &CacheKey, etag: &str, parts: &[&'static [u8]]) {
        let trace = Span::inactive().handle();
        let mut miss = store
            .get_miss_handler(key, &noted(etag), &trace)
            .await
            .unwrap();
        for (n, part) in parts.iter().enumerate() {
            let last = n + 1 == parts.len();
            miss.write_body(Bytes::from_static(part), last)
                .await
                .unwrap();
        }
        miss.finish().await.unwrap();
    }

    async fn body(hit: &mut HitHandler) -> Vec<u8> {
        let mut all = Vec::new();
        while let Some(part) = hit.read_body().await.unwrap() {
            all.extend_from_slice(&part);
        }
        all
    }

    #[test]
    fn a_client_is_told_apart_by_the_one_coding_its_answer_is_kept_in() {
        let asks = |said: &[&str]| {
            let mut request = RequestHeader::build("GET", b"/", None).unwrap();
            for said in said {
                request.append_header(ACCEPT_ENCODING, *said).unwrap();
            }
            request
        };
        // As the proxy compresses where the site does; gzip first where
        // the upstream does.
        let chrome = asks(&["gzip, deflate, br, zstd"]);
        assert_eq!(coding(&chrome, true), Some("zstd"));
        assert_eq!(coding(&chrome, false), Some("gzip"));
        let safari = asks(&["gzip, deflate, br"]);
        assert_eq!(coding(&safari, true), Some("gzip"));
        assert_eq!(coding(&asks(&["br"]), false), Some("br"));
        assert_eq!(coding(&asks(&["gzip;q=0, br"]), true), Some("br"));
        assert_eq!(coding(&asks(&["zstd", "GZIP"]), false), Some("gzip"));
        // None that it is kept in.
        assert_eq!(coding(&asks(&["deflate"]), true), None);
        assert_eq!(coding(&asks(&["x-gzip, *"]), false), None);
        assert_eq!(coding(&asks(&[]), true), None);
        // A part of a page is of the page as it is.
        let mut part = asks(&["gzip"]);
        part.insert_header(http::header::RANGE, "bytes=0-9")
            .unwrap();
        assert_eq!(coding(&part, true), None);
    }

    #[test]
    fn a_compressed_answer_is_kept_only_in_the_coding_it_was_asked_for() {
        let request = RequestHeader::build("GET", b"/", None).unwrap();
        let answer = |vary: bool| {
            let mut head = ResponseHeader::build(200, None).unwrap();
            head.insert_header("cache-control", "max-age=60").unwrap();
            head.insert_header("content-length", "10").unwrap();
            head.insert_header("content-encoding", "gzip").unwrap();
            if vary {
                head.insert_header("vary", "Accept-Encoding").unwrap();
            }
            head
        };
        let kept = |answer: &ResponseHeader, coding: Option<&str>, closes: bool| {
            matches!(
                keeps(&request, answer, None, None, false, coding, closes),
                RespCacheable::Cacheable(_)
            )
        };
        assert!(kept(&answer(true), Some("gzip"), false));
        assert!(!kept(&answer(true), Some("zstd"), false));
        assert!(!kept(&answer(true), None, false));
        assert!(!kept(&answer(false), Some("gzip"), false));
        // Whatever its head says now, the upstream's ended where it closed.
        assert!(!kept(&answer(true), Some("gzip"), true));
    }

    #[tokio::test]
    async fn what_is_put_in_is_found_whole_and_in_part() {
        let store = store();
        let trace = Span::inactive().handle();
        let key = CacheKey::new("a.test/page", "");
        assert!(store.lookup(&key, &trace).await.unwrap().is_none());

        put(store, &key, "\"1\"", &[b"one ", b"two ", b"three"]).await;
        let (meta, mut hit) = store.lookup(&key, &trace).await.unwrap().unwrap();
        assert_eq!(meta.headers().get("etag").unwrap(), "\"1\"");
        assert_eq!(body(&mut hit).await, b"one two three");

        // A part of it, as a request for a range reads it; and to the end.
        hit.seek(4, Some(7)).unwrap();
        assert_eq!(body(&mut hit).await, b"two");
        hit.seek(8, None).unwrap();
        assert_eq!(body(&mut hit).await, b"three");
        hit.seek(8, Some(100)).unwrap();
        assert_eq!(body(&mut hit).await, b"three");
        assert!(hit.seek(13, None).is_err());

        // Another key finds nothing.
        let other = CacheKey::new("a.test/other", "");
        assert!(store.lookup(&other, &trace).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_large_body_is_handed_on_a_piece_at_a_time() {
        let store = store();
        let trace = Span::inactive().handle();
        let key = CacheKey::new("a.test/large", "");
        let large: &'static [u8] = Vec::leak((0..200_000u32).map(|n| n as u8).collect());
        put(store, &key, "\"1\"", &[large]).await;
        let (_, mut hit) = store.lookup(&key, &trace).await.unwrap().unwrap();
        let mut pieces = Vec::new();
        let mut all = Vec::new();
        while let Some(piece) = hit.read_body().await.unwrap() {
            pieces.push(piece.len());
            all.extend_from_slice(&piece);
        }
        assert_eq!(pieces, [PIECE, PIECE, PIECE, 200_000 - 3 * PIECE]);
        assert!(all == large);
        // A part of it, across where the pieces end.
        hit.seek(PIECE - 10, Some(2 * PIECE + 10)).unwrap();
        let part = body(&mut hit).await;
        assert!(part == large[PIECE - 10..2 * PIECE + 10]);
        // What a hit says the response weighs is what it weighs.
        assert_eq!(hit.get_eviction_weight() as u64, store.size().1);
    }

    fn fitted(etag: &str, largest: usize, sized: bool) -> CacheMeta {
        let mut meta = noted(etag);
        meta.extensions_mut().insert(Fits { largest, sized });
        meta
    }

    /// The handler that writes a response coming for `key`, and the reader
    /// that gives it to the client of the request that fetches it.
    async fn coming(
        store: &'static Store,
        key: &CacheKey,
        meta: &CacheMeta,
    ) -> (MissHandler, HitHandler) {
        let trace = Span::inactive().handle();
        let miss = store.get_miss_handler(key, meta, &trace).await.unwrap();
        let tag = miss.streaming_write_tag();
        let own = store.lookup_streaming_write(key, tag, &trace).await;
        (miss, own.unwrap().unwrap().1)
    }

    async fn write(miss: &mut MissHandler, part: &'static [u8]) -> Result<()> {
        miss.write_body(Bytes::from_static(part), false).await
    }

    #[tokio::test]
    async fn a_response_that_says_how_long_it_is_is_given_as_it_comes() {
        let store = store();
        let trace = Span::inactive().handle();
        let key = CacheKey::new("a.test/page", "");
        let (mut miss, mut own) = coming(store, &key, &fitted("\"1\"", 100, true)).await;
        write(&mut miss, b"one ").await.unwrap();
        // Another who asks meanwhile is given what has come, and then
        // what comes.
        let (meta, mut other) = store.lookup(&key, &trace).await.unwrap().unwrap();
        assert_eq!(meta.headers().get("etag").unwrap(), "\"1\"");
        assert_eq!(other.read_body().await.unwrap().unwrap(), "one ");
        assert_eq!(own.read_body().await.unwrap().unwrap(), "one ");
        let rest = tokio::spawn(async move { body(&mut other).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!rest.is_finished());
        write(&mut miss, b"two").await.unwrap();
        // Kept once all of it has come, and not before.
        assert_eq!(store.size().0, 0);
        miss.finish().await.unwrap();
        assert_eq!(rest.await.unwrap(), b"two");
        assert_eq!(body(&mut own).await, b"two");
        let (_, mut hit) = store.lookup(&key, &trace).await.unwrap().unwrap();
        assert_eq!(body(&mut hit).await, b"one two");
    }

    #[tokio::test]
    async fn what_has_come_is_given_together_a_piece_at_a_time() {
        let store = store();
        let trace = Span::inactive().handle();
        let key = CacheKey::new("a.test/page", "");
        let (mut miss, mut own) = coming(store, &key, &fitted("\"1\"", 4 << 20, true)).await;
        let (_, mut other) = store.lookup(&key, &trace).await.unwrap().unwrap();
        let part: &'static [u8] = Vec::leak(vec![b'.'; 100_000]);
        for _ in 0..12 {
            write(&mut miss, part).await.unwrap();
        }
        miss.finish().await.unwrap();
        let mut read = [Vec::new(), Vec::new()];
        for (hit, read) in [&mut other, &mut own].into_iter().zip(&mut read) {
            while let Some(piece) = hit.read_body().await.unwrap() {
                read.push(piece.len());
            }
        }
        // Another client a piece at a time; the client of the request that
        // fetches it as much as it may fall behind.
        assert_eq!(read[0][..2], [100_000, 100_000]);
        assert_eq!(read[1], [1_000_000, 200_000]);
    }

    #[tokio::test]
    async fn a_response_that_does_not_say_how_long_it_is_is_waited_for() {
        let store = store();
        let key = CacheKey::new("a.test/page", "");
        let (mut miss, _own) = coming(store, &key, &fitted("\"1\"", 100, false)).await;
        write(&mut miss, b"half").await.unwrap();
        let asked = key.clone();
        let looked = tokio::spawn(async move {
            let trace = Span::inactive().handle();
            let found = store.lookup(&asked, &trace).await.unwrap();
            let mut hit = found.unwrap().1;
            body(&mut hit).await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!looked.is_finished());
        write(&mut miss, b"way").await.unwrap();
        miss.finish().await.unwrap();
        assert_eq!(looked.await.unwrap(), b"halfway");

        // Not where something is kept for the key: that is given at once,
        // for Pingora to decide whether it may be served meanwhile.
        let (mut miss, _own) = coming(store, &key, &fitted("\"2\"", 100, false)).await;
        write(&mut miss, b"new").await.unwrap();
        let trace = Span::inactive().handle();
        let quick = tokio::time::timeout(Duration::from_millis(100), store.lookup(&key, &trace));
        let mut hit = quick.await.unwrap().unwrap().unwrap().1;
        assert_eq!(body(&mut hit).await, b"halfway");
        drop(miss);

        // Those that wait are let go when the page is dropped meanwhile.
        let other = CacheKey::new("a.test/other", "");
        let (mut miss, _own) = coming(store, &other, &fitted("\"1\"", 100, false)).await;
        write(&mut miss, b"half").await.unwrap();
        let asked = other.clone();
        let looked = tokio::spawn(async move {
            let trace = Span::inactive().handle();
            store.lookup(&asked, &trace).await.unwrap().is_none()
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!looked.is_finished());
        store.forget(&other.combined_bin());
        let let_go = tokio::time::timeout(Duration::from_millis(500), looked);
        assert!(let_go.await.unwrap().unwrap());
    }

    #[tokio::test]
    async fn a_response_that_breaks_off_is_not_kept_and_its_clients_are_told() {
        let store = store();
        let trace = Span::inactive().handle();
        let key = CacheKey::new("a.test/page", "");
        let (mut miss, mut own) = coming(store, &key, &fitted("\"1\"", 100, true)).await;
        write(&mut miss, b"half").await.unwrap();
        let (_, mut other) = store.lookup(&key, &trace).await.unwrap().unwrap();
        drop(miss);
        for hit in [&mut own, &mut other] {
            assert_eq!(hit.read_body().await.unwrap().unwrap(), "half");
            // Not an end, which would have a client take half for all.
            assert!(hit.read_body().await.is_err());
        }
        assert!(store.lookup(&key, &trace).await.unwrap().is_none());
        assert_eq!(store.size(), (0, 0));
    }

    #[tokio::test]
    async fn a_response_larger_than_is_kept_goes_on_to_its_client_and_is_not_kept() {
        let store = store();
        let trace = Span::inactive().handle();
        let key = CacheKey::new("a.test/page", "");
        put(store, &key, "\"0\"", &[b"what was kept before"]).await;
        let (mut miss, mut own) = coming(store, &key, &fitted("\"1\"", 10, false)).await;
        write(&mut miss, b"0123456789").await.unwrap();
        assert_eq!(own.read_body().await.unwrap().unwrap(), "0123456789");
        write(&mut miss, b"abcdef").await.unwrap();
        // Neither it nor what was kept before is there for others.
        assert!(store.lookup(&key, &trace).await.unwrap().is_none());
        assert_eq!(store.size(), (0, 0));
        assert_eq!(own.read_body().await.unwrap().unwrap(), "abcdef");
        // What its client has had goes: what it has not is held, up to
        // as far as it may fall behind.
        write(&mut miss, b"ghij").await.unwrap();
        let behind: &'static [u8] = Vec::leak(vec![b'.'; BEHIND - 4]);
        write(&mut miss, behind).await.unwrap();
        write(&mut miss, b"k").await.unwrap_err();
        drop(miss);
        let mut read = Vec::new();
        let end = loop {
            match own.read_body().await {
                Ok(Some(piece)) => read.push(piece.len()),
                end => break end,
            }
        };
        // Its own client is given all that has come, as much as it may
        // fall behind, at each turn.
        assert_eq!(read, [BEHIND, 1]);
        assert!(end.is_err());

        // One that ends while its client takes it is not kept either.
        let (mut miss, mut own) = coming(store, &key, &fitted("\"1\"", 10, false)).await;
        write(&mut miss, b"0123456789").await.unwrap();
        assert_eq!(own.read_body().await.unwrap().unwrap(), "0123456789");
        write(&mut miss, b"a").await.unwrap();
        let done = miss.finish().await.unwrap();
        // What may be kept for the key meanwhile keeps its weight.
        assert!(matches!(done, MissFinishType::Appended(0, None)));
        assert_eq!(body(&mut own).await, b"a");
        assert!(store.lookup(&key, &trace).await.unwrap().is_none());
        assert_eq!(store.size(), (0, 0));
    }

    #[tokio::test]
    async fn what_is_coming_for_a_page_that_is_dropped_meanwhile_is_not_kept() {
        let store = store();
        let trace = Span::inactive().handle();
        let key = CacheKey::new("a.test/page", "");
        let (mut miss, mut own) = coming(store, &key, &fitted("\"1\"", 100, true)).await;
        write(&mut miss, b"old").await.unwrap();
        // Nothing was kept for it yet.
        assert!(!store.forget(&key.combined_bin()));
        assert!(store.lookup(&key, &trace).await.unwrap().is_none());
        miss.finish().await.unwrap();
        // Its client has it whole all the same.
        assert_eq!(body(&mut own).await, b"old");
        assert!(store.lookup(&key, &trace).await.unwrap().is_none());
        // And what comes after it is kept.
        put(store, &key, "\"2\"", &[b"new"]).await;
        let (_, mut hit) = store.lookup(&key, &trace).await.unwrap().unwrap();
        assert_eq!(body(&mut hit).await, b"new");
    }

    #[tokio::test]
    async fn the_bytes_kept_are_counted_as_they_come_and_go() {
        let store = store();
        let trace = Span::inactive().handle();
        let key = CacheKey::new("a.test/page", "");
        put(store, &key, "\"1\"", &[b"0123456789"]).await;
        let (responses, first) = store.size();
        assert_eq!(responses, 1);
        assert!(first > 10 + OVERHEAD as u64, "{first}");

        // The same key again takes the place of what was there.
        put(store, &key, "\"2\"", &[b"0123456789", b"0123456789"]).await;
        assert_eq!(store.size(), (1, first + 10));
        let (meta, _) = store.lookup(&key, &trace).await.unwrap().unwrap();
        assert_eq!(meta.headers().get("etag").unwrap(), "\"2\"");

        // New notes for it, as when the upstream says it is still good.
        let longer = "\"a longer one\"";
        assert!(
            store
                .update_meta(&key, &noted(longer), &trace)
                .await
                .unwrap()
        );
        let (_, with_longer) = store.size();
        assert_eq!(with_longer, first + 10 + (longer.len() - 3) as u64);
        let (meta, mut hit) = store.lookup(&key, &trace).await.unwrap().unwrap();
        assert_eq!(meta.headers().get("etag").unwrap(), longer);
        assert_eq!(body(&mut hit).await.len(), 20);
        let other = CacheKey::new("a.test/other", "");
        assert!(
            !store
                .update_meta(&other, &noted("\"1\""), &trace)
                .await
                .unwrap()
        );

        // Gone, and then not there to go.
        let compact = key.to_compact();
        let target = PurgeTarget::Active(&compact);
        let gone = store.purge(target, PurgeType::Invalidation, &trace).await;
        assert_eq!(gone.unwrap(), PurgeOutcome::Purged(None));
        assert_eq!(store.size(), (0, 0));
        let gone = store.purge(target, PurgeType::Invalidation, &trace).await;
        assert_eq!(gone.unwrap(), PurgeOutcome::NotFound);

        put(store, &key, "\"1\"", &[b"0123456789"]).await;
        put(store, &other, "\"1\"", &[b"0123456789"]).await;
        assert_eq!(store.clear().len(), 2);
        assert_eq!(store.size(), (0, 0));
    }
}
