//! What the requests of the moment have in common: `porten top`.
//!
//! A flood comes from many addresses, each under every limit, and what
//! tells it from the visitors is something else its requests share: a
//! network, a fingerprint, a `User-Agent`, a path. The log has it all and
//! is the wrong place to look while it grows by thousands of lines a
//! second. So the proxy counts as it goes, by each of those, and shows the
//! values that most requests had: over the last seconds, the last minute
//! and the last ten, and which of them were not there before.
//!
//! What is counted by is the attacker's to choose, so nothing here grows
//! with it. Each list keeps a few hundred values. When it is full, the
//! count of the middle one is taken from all and those left with nothing
//! go (the summary of Misra and Gries, as DataSketches and ClickHouse ship
//! it): a value that many requests have stays whatever else is sent, a
//! count shown is never above the true one, and it is below it by no more
//! than what was taken, which is shown too. A text is cut at a length.
//!
//! Every worker counts for itself, under a lock that only it takes but for
//! one moment a second, when what it counted is taken from it; a request
//! waits for no other. What is gathered is kept by ten seconds and by the
//! minute, and a view adds up as many of those as it is asked for.
//!
//! This is done for every request there is, so a request is counted by as
//! little as it can be: its network follows from its client and its folder
//! from its path. Those are counted from the rows of the clients and the
//! paths, when a row leaves its list or the list is gathered. It comes to
//! the same as if each request had been counted by them while their own
//! lists have room, and else holds as every count does: it is too low by no
//! more than is said.
//!
//! It is one proxy's view: a replica is not asked for its own. And it is
//! told over the control socket only, to who may reload the proxy: it says
//! who asks for what.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Instant;

/// How many values a list holds before the ones with few requests go.
const FULL: usize = 512;
/// How many bytes of a path or a `User-Agent` are counted by.
const CUT: usize = 96;
/// What a text that was cut ends with.
const CUT_MARK: char = '…';
/// How long the short pieces of time are, in milliseconds, and how many
/// that are over are kept: a minute of them.
const SHORT: u64 = 10_000;
const SHORTS: u64 = 6;
/// And the long ones: ten minutes.
const LONG: u64 = 60_000;
const LONGS: u64 = 10;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What is counted of the requests that share a value.
#[derive(Clone, Copy, Default, Debug, PartialEq)]
struct Counts {
    /// How many there were, less what was taken when the list was full.
    hits: u64,
    /// How many there were since the value was last put on the list: what
    /// the three below are shares of.
    seen: u64,
    /// Answered with a status from 500, an upstream having been asked or
    /// not found.
    errors: u64,
    /// Answered by the proxy itself with 401, 403, 429 or 503: not what
    /// an upstream, a script or an auth service said.
    refused: u64,
    /// Bytes of the answers' bodies.
    bytes: u64,
}

impl Counts {
    /// With what was taken from the count: all since it is on the list.
    fn whole(&self) -> Counts {
        Counts {
            hits: self.seen,
            ..*self
        }
    }

    fn add(&mut self, other: &Counts) {
        self.hits += other.hits;
        self.seen += other.seen;
        self.errors += other.errors;
        self.refused += other.refused;
        self.bytes += other.bytes;
    }
}

/// The values that most requests had, of one kind of value.
struct Summary<K> {
    /// Hashed with a key of the proxy's own, as every `HashMap` is: what
    /// is counted by is the clients' to choose.
    rows: HashMap<K, Counts>,
    /// What was taken from every count so far: a count is too low by no
    /// more than this.
    floor: u64,
    /// How many requests were counted here, on the list still or not.
    counted: u64,
}

impl<K> Default for Summary<K> {
    fn default() -> Self {
        Summary {
            rows: HashMap::default(),
            floor: 0,
            counted: 0,
        }
    }
}

impl<K: Hash + Eq> Summary<K> {
    /// Counts a value, and says which left the list for it.
    fn count(&mut self, key: K, one: &Counts) -> Vec<(K, Counts)> {
        self.counted += one.hits;
        self.rows.entry(key).or_default().add(one);
        self.make_room()
    }

    /// Where the list is full, takes the count of the middle value from
    /// all, and drops those left with nothing, which it returns: half of
    /// them or more.
    fn make_room(&mut self) -> Vec<(K, Counts)> {
        let mut gone = Vec::new();
        while self.rows.len() >= FULL {
            let mut hits: Vec<u64> = self.rows.values().map(|counts| counts.hits).collect();
            let middle = hits.len() / 2;
            let taken = *hits.select_nth_unstable(middle).1;
            self.floor += taken;
            gone.extend(self.rows.extract_if(|_, counts| {
                counts.hits = counts.hits.saturating_sub(taken);
                counts.hits == 0
            }));
        }
        gone
    }

    /// Moves all that was counted here into `into`.
    fn pour(self, into: &mut Summary<K>) {
        into.floor += self.floor;
        into.counted += self.counted;
        for (key, counts) in self.rows {
            into.rows.entry(key).or_default().add(&counts);
        }
        into.make_room();
    }
}

impl<K: Hash + Eq + Clone> Summary<K> {
    /// Adds what `other` counted to this.
    fn add(&mut self, other: &Summary<K>) {
        self.floor += other.floor;
        self.counted += other.counted;
        for (key, counts) in &other.rows {
            self.rows.entry(key.clone()).or_default().add(counts);
        }
        self.make_room();
    }
}

impl Summary<Box<str>> {
    /// As `count`, for a text: one that is on the list is copied nowhere.
    fn count_text(&mut self, key: &str, one: &Counts) -> Vec<(Box<str>, Counts)> {
        self.counted += one.hits;
        match self.rows.get_mut(key) {
            Some(counts) => {
                counts.add(one);
                Vec::new()
            }
            None => {
                self.rows.insert(key.into(), *one);
                self.make_room()
            }
        }
    }
}

/// What requests are counted by.
#[derive(Clone, Copy, PartialEq, Debug)]
enum By {
    Client,
    Subnet,
    Fingerprint,
    Asn,
    Country,
    Host,
    Folder,
    Path,
    Agent,
}

impl By {
    const ALL: [By; 9] = [
        By::Client,
        By::Subnet,
        By::Fingerprint,
        By::Asn,
        By::Country,
        By::Host,
        By::Folder,
        By::Path,
        By::Agent,
    ];

    fn name(self) -> &'static str {
        match self {
            By::Client => "client",
            By::Subnet => "subnet",
            By::Fingerprint => "fingerprint",
            By::Asn => "asn",
            By::Country => "country",
            By::Host => "host",
            By::Folder => "folder",
            By::Path => "path",
            By::Agent => "agent",
        }
    }
}

/// All that is counted, of the requests of a piece of time.
#[derive(Default)]
struct Tables {
    /// Every request, whatever is known of it.
    all: Counts,
    /// By client as limits and bans count them: an address, or a network
    /// of 64 bits of IPv6.
    client: Summary<IpAddr>,
    /// By network as `per subnet` counts them: /24, or /48 of IPv6.
    subnet: Summary<IpAddr>,
    /// By what the client's opening message of TLS looked like, where the
    /// config asks for that.
    fingerprint: Summary<u64>,
    /// By the network's operator and by country, where the config names
    /// databases to find them in.
    asn: Summary<u32>,
    country: Summary<[u8; 2]>,
    host: Summary<Box<str>>,
    /// By the first part of the path: a flood that asks for a new path
    /// each time has that in common.
    folder: Summary<Box<str>>,
    path: Summary<Box<str>>,
    agent: Summary<Box<str>>,
}

impl Tables {
    /// Counts what follows from a client: the network it is in and, of
    /// IPv4, the operator and the country. `counts` are those of its row.
    fn follow_client(&mut self, client: IpAddr, counts: &Counts) {
        let counts = counts.whole();
        self.subnet.count(crate::security::subnet(client), &counts);
        if client.is_ipv4() {
            self.count_place(client, &counts);
        }
    }

    /// Counts what follows from a path as it was counted by: its folder,
    /// where that is not hidden.
    fn follow_path(&mut self, path: &str, counts: &Counts) {
        if !hides_folder(path) {
            self.folder.count_text(folder(path), &counts.whole());
        }
    }

    fn count_place(&mut self, address: IpAddr, counts: &Counts) {
        let found = crate::geo::find(address);
        if let Some(asn) = found.asn {
            self.asn.count(asn, counts);
        }
        if let Some(country) = found.country {
            self.country.count(country, counts);
        }
    }

    fn pour(self, into: &mut Tables) {
        into.all.add(&self.all);
        self.client.pour(&mut into.client);
        self.subnet.pour(&mut into.subnet);
        self.fingerprint.pour(&mut into.fingerprint);
        self.asn.pour(&mut into.asn);
        self.country.pour(&mut into.country);
        self.host.pour(&mut into.host);
        self.folder.pour(&mut into.folder);
        self.path.pour(&mut into.path);
        self.agent.pour(&mut into.agent);
    }

    fn add(&mut self, other: &Tables) {
        self.all.add(&other.all);
        self.client.add(&other.client);
        self.subnet.add(&other.subnet);
        self.fingerprint.add(&other.fingerprint);
        self.asn.add(&other.asn);
        self.country.add(&other.country);
        self.host.add(&other.host);
        self.folder.add(&other.folder);
        self.path.add(&other.path);
        self.agent.add(&other.agent);
    }

    /// The values counted by `by` as they are shown, which is as a rule of
    /// the config takes them; what was taken from their counts, and how
    /// many requests were counted by it.
    fn shown(&self, by: By) -> (Vec<(String, Counts)>, u64, u64) {
        type Shown = (Vec<(String, Counts)>, u64, u64);
        fn rows<K>(of: &Summary<K>, shown: impl Fn(&K) -> String) -> Shown {
            let rows = of.rows.iter().map(|(key, counts)| (shown(key), *counts));
            (rows.collect(), of.floor, of.counted)
        }
        match by {
            By::Client => rows(&self.client, |client| network(*client, 32, 64)),
            By::Subnet => rows(&self.subnet, |subnet| network(*subnet, 24, 48)),
            By::Fingerprint => rows(&self.fingerprint, |print| crate::hello::written(*print)),
            By::Asn => rows(&self.asn, u32::to_string),
            By::Country => rows(&self.country, |country| crate::geo::written(*country)),
            By::Host => rows(&self.host, |text| text.to_string()),
            By::Folder => rows(&self.folder, |text| text.to_string()),
            By::Path => rows(&self.path, |text| text.to_string()),
            By::Agent => rows(&self.agent, |text| text.to_string()),
        }
    }
}

/// An address that stands for a network, as it is written: alone where the
/// network is the one address.
fn network(address: IpAddr, v4: u8, v6: u8) -> String {
    match address {
        IpAddr::V4(_) if v4 == 32 => address.to_string(),
        IpAddr::V4(_) => format!("{address}/{v4}"),
        IpAddr::V6(_) => format!("{address}/{v6}"),
    }
}

/// What is known of a request when it is over.
pub struct Seen<'a> {
    pub client: Option<IpAddr>,
    pub fingerprint: Option<u64>,
    pub host: &'a str,
    /// Without its query.
    pub path: &'a str,
    pub agent: Option<&'a str>,
    pub status: u16,
    /// Whether the answer is another program's: an upstream's, a script's
    /// or an auth service's.
    pub theirs: bool,
    /// Of the answer's body.
    pub bytes: u64,
}

/// What a thread counted since it was last gathered. What follows from a
/// client or a path that is on its list still is not in the tables yet, but
/// for what the row does not say: see `count`.
#[derive(Default)]
struct Fresh {
    tables: Tables,
    /// Where a text that is cut is written. It stays with the thread, so
    /// that only the first asks for memory.
    scratch: String,
}

/// Every thread's counts, for `gather` to take.
static THREADS: Mutex<Vec<Weak<Mutex<Fresh>>>> = Mutex::new(Vec::new());

thread_local! {
    /// What this thread counted since it was last gathered.
    static HERE: Arc<Mutex<Fresh>> = {
        let fresh = Arc::new(Mutex::new(Fresh::default()));
        lock(&THREADS).push(Arc::downgrade(&fresh));
        fresh
    };
}

/// Counts a request that is over.
pub fn record(seen: &Seen) {
    // Gone with its thread: nothing is asked for on it any more.
    let _ = HERE.try_with(|here| lock(here).count(seen));
}

impl Fresh {
    fn count(&mut self, seen: &Seen) {
        let Fresh { tables, scratch } = self;
        let refused = !seen.theirs && matches!(seen.status, 401 | 403 | 429 | 503);
        let one = Counts {
            hits: 1,
            seen: 1,
            errors: u64::from(seen.status >= 500 && !refused),
            refused: u64::from(refused),
            bytes: seen.bytes,
        };
        tables.all.add(&one);
        if let Some(address) = seen.client {
            let client = crate::security::subject(address);
            for (gone, counts) in tables.client.count(client, &one) {
                tables.follow_client(gone, &counts);
            }
            // A client of IPv6 is a network, and a database may know a
            // part of it: each address is looked up itself.
            if client.is_ipv6() {
                tables.count_place(address, &one);
            }
        }
        if let Some(print) = seen.fingerprint {
            tables.fingerprint.count(print, &one);
        }
        tables.host.count_text(cut_to(seen.host, scratch), &one);
        let path = cut_to(seen.path, scratch);
        let hidden = hides_folder(path);
        for (gone, counts) in tables.path.count_text(path, &one) {
            tables.follow_path(&gone, &counts);
        }
        if hidden {
            let folder = cut_to(folder(seen.path), scratch);
            tables.folder.count_text(folder, &one);
        }
        let agent = seen.agent.unwrap_or("-");
        tables.agent.count_text(cut_to(agent, scratch), &one);
    }

    /// What was counted, which begins anew.
    fn take(&mut self) -> Fresh {
        Fresh {
            tables: std::mem::take(&mut self.tables),
            scratch: String::new(),
        }
    }

    /// Moves all that was counted here into `into`, with what follows from
    /// the clients and the paths that are on their lists still.
    fn pour(self, into: &mut Tables) {
        for (client, counts) in &self.tables.client.rows {
            into.follow_client(*client, counts);
        }
        for (path, counts) in &self.tables.path.rows {
            into.follow_path(path, counts);
        }
        self.tables.pour(into);
    }
}

/// The first part of a path, with the slash that ends it: `/` for what is
/// asked for at the top.
fn folder(path: &str) -> &str {
    let rest = path.strip_prefix('/').unwrap_or(path);
    match rest.find('/') {
        Some(end) => &path[..path.len() - rest.len() + end + 1],
        None => "/",
    }
}

/// Whether a path as it is counted by may have been cut before its first
/// part ended: what its folder is, only the whole path says.
fn hides_folder(path: &str) -> bool {
    was_cut(path) && folder(path) == "/"
}

/// `text` as it is counted by: its beginning and a mark, written to
/// `scratch`, where it is longer than what is kept of one.
fn cut_to<'a>(text: &'a str, scratch: &'a mut String) -> &'a str {
    if text.len() <= CUT {
        return text;
    }
    let mut end = CUT;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    scratch.clear();
    scratch.push_str(&text[..end]);
    scratch.push(CUT_MARK);
    scratch
}

/// Whether a text that is shown is the beginning of a longer one.
fn was_cut(shown: &str) -> bool {
    shown.len() > CUT.saturating_sub(4) && shown.ends_with(CUT_MARK)
}

/// What was counted in one piece of time: the `number`th of its length
/// since the proxy started.
struct Piece {
    number: u64,
    tables: Tables,
}

/// What was gathered, by pieces of time: the one that is not over yet last.
#[derive(Default)]
struct Kept {
    short: VecDeque<Piece>,
    long: VecDeque<Piece>,
}

static KEPT: LazyLock<Mutex<Kept>> = LazyLock::new(Mutex::default);
static START: LazyLock<Instant> = LazyLock::new(Instant::now);

/// The piece of time that is `number`, at the end of `pieces`, of which
/// `over` are kept beside it.
fn piece(pieces: &mut VecDeque<Piece>, number: u64, over: u64) -> &mut Tables {
    if pieces.back().is_none_or(|last| last.number != number) {
        pieces.push_back(Piece {
            number,
            tables: Tables::default(),
        });
    }
    while pieces
        .front()
        .is_some_and(|first| first.number + over < number)
    {
        pieces.pop_front();
    }
    &mut pieces.back_mut().unwrap().tables
}

impl Kept {
    /// Keeps what was counted until `at`, in milliseconds since the start.
    fn keep(&mut self, at: u64, counted: &Tables) {
        piece(&mut self.short, at / SHORT, SHORTS).add(counted);
        piece(&mut self.long, at / LONG, LONGS).add(counted);
    }

    /// What was counted in the last `window`, and how many seconds that
    /// was: more than the window by the piece of time that is not over,
    /// and less where the proxy has not run for so long.
    fn view(&self, window: Window, at: u64) -> (Tables, f64) {
        let (pieces, length, over) = match window {
            Window::Seconds => (&self.short, SHORT, 1),
            Window::Minute => (&self.short, SHORT, SHORTS),
            Window::Minutes => (&self.long, LONG, LONGS),
        };
        let first = (at / length).saturating_sub(over);
        let mut tables = Tables::default();
        for piece in pieces.iter().filter(|piece| piece.number >= first) {
            tables.add(&piece.tables);
        }
        let span = at.saturating_sub(first * length).max(1000);
        (tables, span as f64 / 1000.0)
    }
}

/// Gathers what every thread has counted since this was last done. Once a
/// second, and when a view is asked for.
pub fn gather() {
    // One at a time, the second's and a view's, each at the time it reads
    // once it is its turn: what is gathered later is kept later.
    static ONE: Mutex<()> = Mutex::new(());
    let _one = lock(&ONE);
    gather_at(START.elapsed().as_millis() as u64);
}

fn gather_at(at: u64) {
    let mut counted = Tables::default();
    lock(&THREADS).retain(|fresh| match fresh.upgrade() {
        Some(fresh) => {
            // Taken whole and added up after: its thread waits no longer
            // than the taking lasts, however long the lists are.
            let taken = lock(&fresh).take();
            taken.pour(&mut counted);
            true
        }
        None => false,
    });
    lock(&KEPT).keep(at, &counted);
}

/// How much time a view is of.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Window {
    Seconds,
    Minute,
    Minutes,
}

/// A view as `porten top` asks for it: `<what> <window> <rows> <form>`,
/// with `all` for every kind of value, `10s`, `1m` or `10m`, how many
/// values of each kind, and `text` or `json`.
pub fn report(asked: &str) -> Result<String, String> {
    gather();
    report_at(asked, START.elapsed().as_millis() as u64, &lock(&KEPT))
}

fn report_at(asked: &str, at: u64, kept: &Kept) -> Result<String, String> {
    let mut words = asked.split(' ');
    let mut word = || words.next().unwrap_or_default();
    let (what, window, rows, form) = (word(), word(), word(), word());
    let by: Vec<By> = match what {
        "all" => By::ALL.to_vec(),
        what => match By::ALL.iter().find(|by| by.name() == what) {
            Some(by) => vec![*by],
            None => {
                let names: Vec<&str> = By::ALL.iter().map(|by| by.name()).collect();
                return Err(format!(
                    "\"{what}\" is not something requests are counted by: {}",
                    names.join(", ")
                ));
            }
        },
    };
    let window = match window {
        "10s" => Window::Seconds,
        "1m" => Window::Minute,
        "10m" => Window::Minutes,
        other => return Err(format!("\"{other}\" is not 10s, 1m or 10m")),
    };
    let rows: usize = match rows.parse() {
        Ok(rows @ 1..=FULL) => rows,
        _ => {
            return Err(format!(
                "\"{rows}\" is not a number of rows from 1 to {FULL}"
            ));
        }
    };
    let (tables, span) = kept.view(window, at);
    // What it is compared with, for what is new: the longest view.
    let before = match window {
        Window::Minutes => None,
        _ => Some(kept.view(Window::Minutes, at)),
    };
    let lists: Vec<List> = by
        .iter()
        .map(|by| List::of(*by, &tables, span, before.as_ref(), rows))
        .filter(|list| what != "all" || !list.rows.is_empty())
        .collect();
    match form {
        "text" => Ok(text(&tables.all, span, &lists)),
        "json" => Ok(json(&tables.all, span, &lists)),
        other => Err(format!("\"{other}\" is not text or json")),
    }
}

/// How often a value is asked for in a view, against the rest of the ten
/// minutes that the view is the end of.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Change {
    /// Nearly all of its requests of the ten minutes are in the view.
    New,
    /// So many times as many a second as before the view.
    Times(f64),
}

struct Row {
    value: String,
    counts: Counts,
    change: Option<Change>,
}

/// The values of one kind that most requests had.
struct List {
    by: By,
    rows: Vec<Row>,
    /// How many requests had other values than those shown, and how many
    /// had none.
    others: u64,
    unknown: u64,
    /// How many values the list has, and what was taken from each count.
    values: usize,
    floor: u64,
}

impl List {
    fn of(by: By, tables: &Tables, span: f64, before: Option<&(Tables, f64)>, rows: usize) -> List {
        let (mut found, floor, counted) = tables.shown(by);
        let values = found.len();
        found.sort_by(|a, b| b.1.hits.cmp(&a.1.hits).then_with(|| a.0.cmp(&b.0)));
        found.truncate(rows);
        let before = before.map(|(tables, span)| (tables.shown(by).0, *span));
        let before = before.map(|(found, span)| {
            let found: HashMap<String, Counts> = found.into_iter().collect();
            (found, span)
        });
        let rows: Vec<Row> = found
            .into_iter()
            .map(|(value, counts)| {
                let change = before.as_ref().and_then(|(found, long)| {
                    // Counted in the view, it is counted in the longer one
                    // that the view is part of, unless it was dropped there
                    // for the many others.
                    let longer = found.get(&value)?.seen.max(counts.seen);
                    if *long < span * 2.0 {
                        return None;
                    }
                    if counts.seen * 10 >= longer * 9 {
                        return Some(Change::New);
                    }
                    // Against the time before the view, not the time that
                    // the view is part of. More than a tenth of its
                    // requests are from then.
                    let now = counts.seen as f64 / span;
                    let then = (longer - counts.seen) as f64 / (long - span);
                    (now >= then * 1.5).then_some(Change::Times(now / then))
                });
                Row {
                    value,
                    counts,
                    change,
                }
            })
            .collect();
        let shown: u64 = rows.iter().map(|row| row.counts.hits).sum();
        List {
            by,
            rows,
            others: counted.saturating_sub(shown),
            unknown: tables.all.hits.saturating_sub(counted),
            values,
            floor,
        }
    }
}

/// A share of `of`, in percent with a decimal.
fn share(part: u64, of: u64) -> f64 {
    match of {
        0 => 0.0,
        of => (part as f64 * 1000.0 / of as f64).round() / 10.0,
    }
}

/// A count as it is read: with its thousands apart.
fn spaced(number: u64) -> String {
    let digits = number.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at) % 3 == 0 {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let (mut amount, mut unit) = (bytes as f64, 0);
    while amount >= 1024.0 && unit + 1 < UNITS.len() {
        amount /= 1024.0;
        unit += 1;
    }
    match unit {
        0 => format!("{bytes} B"),
        _ => format!("{amount:.1} {}", UNITS[unit]),
    }
}

/// A value on a line of its own, whatever a client put into it.
fn one_line(value: &str) -> String {
    // Nor what turns the direction of the text around it.
    let turns = |c: char| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    let shown = |c: char| match c.is_control() || turns(c) {
        true => c.escape_default().collect::<String>(),
        false => c.to_string(),
    };
    value.chars().map(shown).collect()
}

fn text(all: &Counts, span: f64, lists: &[List]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "The last {:.0} s: {} requests, {:.1} a second; {}% errors, {}% refused by the proxy itself.",
        span,
        spaced(all.hits),
        all.hits as f64 / span,
        share(all.errors, all.hits),
        share(all.refused, all.hits),
    );
    if all.hits == 0 {
        return out;
    }
    for list in lists {
        let values: Vec<String> = list.rows.iter().map(|row| one_line(&row.value)).collect();
        let width = values.iter().map(|value| value.chars().count()).max();
        let width = width.unwrap_or(0).max(list.by.name().len()).max(9);
        let _ = writeln!(
            out,
            "\n{:<width$}  {:>10}  {:>6}  {:>6}  {:>7}  {:>10}  change",
            list.by.name(),
            "requests",
            "share",
            "errors",
            "refused",
            "bytes",
        );
        for (row, value) in list.rows.iter().zip(&values) {
            let counts = &row.counts;
            let change = match row.change {
                Some(Change::New) => "new".to_string(),
                Some(Change::Times(times)) => format!("x{times:.1}"),
                None => String::new(),
            };
            let line = format!(
                "{:<width$}  {:>10}  {:>5}%  {:>5}%  {:>6}%  {:>10}  {}",
                value,
                spaced(counts.hits),
                share(counts.hits, all.hits),
                share(counts.errors, counts.seen),
                share(counts.refused, counts.seen),
                size(counts.bytes),
                change,
            );
            let _ = writeln!(out, "{}", line.trim_end());
        }
        if list.others > 0 {
            let _ = writeln!(
                out,
                "{:<width$}  {:>10}  {:>5}%",
                "(others)",
                spaced(list.others),
                share(list.others, all.hits),
            );
        }
        if list.unknown > 0 {
            let _ = writeln!(
                out,
                "{:<width$}  {:>10}  {:>5}%",
                "(unknown)",
                spaced(list.unknown),
                share(list.unknown, all.hits),
            );
        }
        if list.floor > 0 {
            let _ = writeln!(
                out,
                "  More values than are kept: each count may be up to {} too low.",
                spaced(list.floor)
            );
        }
    }
    if lists.is_empty() {
        let _ = writeln!(out, "\nNothing is known of them to count by.");
    }
    out
}

fn json(all: &Counts, span: f64, lists: &[List]) -> String {
    use serde_json::{Map, Value, json};
    let mut by = Map::new();
    for list in lists {
        let rows: Vec<Value> = list
            .rows
            .iter()
            .map(|row| {
                let counts = &row.counts;
                let mut said = json!({
                    "value": row.value,
                    "requests": counts.hits,
                    "share": share(counts.hits, all.hits),
                    "errors": share(counts.errors, counts.seen),
                    "refused": share(counts.refused, counts.seen),
                    "bytes": counts.bytes,
                });
                if was_cut(&row.value)
                    && matches!(list.by, By::Host | By::Folder | By::Path | By::Agent)
                {
                    said["cut"] = Value::Bool(true);
                }
                match row.change {
                    Some(Change::New) => said["change"] = json!("new"),
                    Some(Change::Times(times)) => {
                        said["change"] = json!((times * 10.0).round() / 10.0)
                    }
                    None => {}
                }
                said
            })
            .collect();
        by.insert(
            list.by.name().to_string(),
            json!({
                "rows": rows,
                "others": list.others,
                "unknown": list.unknown,
                "values": list.values,
                "too_low_by_up_to": list.floor,
            }),
        );
    }
    let report = json!({
        "seconds": (span * 10.0).round() / 10.0,
        "requests": all.hits,
        "per_second": (all.hits as f64 / span * 10.0).round() / 10.0,
        "errors": share(all.errors, all.hits),
        "refused": share(all.refused, all.hits),
        "bytes": all.bytes,
        "by": by,
    });
    let mut out = serde_json::to_string_pretty(&report).unwrap_or_default();
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one() -> Counts {
        Counts {
            hits: 1,
            seen: 1,
            ..Counts::default()
        }
    }

    fn seen<'a>(client: &str, path: &'a str, agent: &'a str, status: u16) -> Seen<'a> {
        Seen {
            client: Some(client.parse().unwrap()),
            fingerprint: Some(0xabc),
            host: "shop.test",
            path,
            agent: Some(agent),
            status,
            theirs: status != 429,
            bytes: 100,
        }
    }

    /// What one thread counted, gathered.
    fn gathered(count: impl FnOnce(&mut Fresh)) -> Tables {
        let (mut fresh, mut tables) = (Fresh::default(), Tables::default());
        count(&mut fresh);
        fresh.pour(&mut tables);
        tables
    }

    /// A value that many requests have stays on its list whatever else is
    /// sent, the list stays short, and its count is the true one or below
    /// it by no more than is said.
    #[test]
    fn a_value_that_many_requests_have_stays_whatever_else_is_sent() {
        let mut summary = Summary::<u64>::default();
        let (many, others) = (10_000u64, 100_000u64);
        for n in 0..others {
            // Each of the others once, and the one every tenth time.
            summary.count(1_000_000 + n, &one());
            if n % 10 == 0 {
                summary.count(7, &one());
            }
            assert!(summary.rows.len() < FULL);
        }
        let kept = summary.rows[&7];
        assert!(kept.hits <= many && kept.hits + summary.floor >= many);
        assert_eq!(kept.seen, many);
        // What is taken is a small part of all there was: one in half the
        // length of the list at most.
        assert!(summary.floor > 0 && summary.floor <= (many + others) / (FULL as u64 / 2));
        // It is the first of its list.
        let most = summary.rows.values().map(|counts| counts.hits).max();
        assert_eq!(most, Some(kept.hits));
    }

    /// What two workers counted is one count, as if one had counted it all,
    /// what follows from its clients and paths included.
    #[test]
    fn what_the_workers_counted_is_added_up() {
        let (mut first, mut second, mut all) =
            (Fresh::default(), Fresh::default(), Tables::default());
        first.count(&seen("203.0.113.7", "/a", "tool", 200));
        first.count(&seen("203.0.113.9", "/a", "tool", 502));
        second.count(&seen("203.0.113.7", "/b", "browser", 429));
        first.pour(&mut all);
        second.pour(&mut all);
        let expected = Counts {
            hits: 3,
            seen: 3,
            errors: 1,
            refused: 1,
            bytes: 300,
        };
        assert_eq!(all.all, expected);
        assert_eq!(all.subnet.rows.len(), 1);
        assert_eq!(all.subnet.rows.values().next(), Some(&expected));
        assert_eq!(all.folder.rows["/"], expected);
        let client: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(all.client.rows[&client].hits, 2);
        assert_eq!(all.client.rows[&client].refused, 1);
        assert_eq!(all.agent.rows["tool"].errors, 1);
        assert_eq!(all.fingerprint.rows[&0xabc].hits, 3);
        // Added to another, it stays as it is.
        let mut twice = Tables::default();
        twice.add(&all);
        twice.add(&all);
        assert_eq!((twice.all.hits, all.all.hits), (6, 3));
        assert_eq!(twice.path.rows["/a"].hits, 4);
    }

    /// What the proxy answered itself is refused, not an error; what an
    /// upstream failed at is an error, and what one refused is its own
    /// business.
    #[test]
    fn refused_is_what_the_proxy_said_itself() {
        let counted = |status: u16, theirs: bool| {
            let seen = Seen {
                theirs,
                ..seen("203.0.113.7", "/", "x", status)
            };
            let tables = gathered(|fresh| fresh.count(&seen));
            (tables.all.errors, tables.all.refused)
        };
        assert_eq!(counted(200, true), (0, 0));
        assert_eq!(counted(503, false), (0, 1));
        assert_eq!(counted(429, false), (0, 1));
        assert_eq!(counted(403, false), (0, 1));
        assert_eq!(counted(401, false), (0, 1));
        assert_eq!(counted(503, true), (1, 0));
        assert_eq!(counted(502, false), (1, 0));
        assert_eq!(counted(404, false), (0, 0));
        assert_eq!(counted(403, true), (0, 0));
        assert_eq!(counted(429, true), (0, 0));
    }

    /// Lists that are added up are one list that is no longer than any,
    /// and what it says of a count holds: not above the true one, and
    /// below it by no more than is said.
    #[test]
    fn full_lists_added_up_are_a_list_that_says_what_it_left_out() {
        let list = |from: u32, often: u32| {
            let mut list = Summary::<u32>::default();
            for key in (from..from + 400).chain((0..often).map(|_| 9999)) {
                list.count(key, &one());
            }
            list
        };
        let check = |sum: &Summary<u32>| {
            assert!(sum.rows.len() < FULL && sum.floor >= 1);
            let often = sum.rows[&9999].hits;
            assert!(often <= 1500 && 1500 <= often + sum.floor, "{often}");
            assert_eq!(sum.counted, 2300);
        };
        let (mut sum, other) = (list(0, 1000), list(1000, 500));
        assert_eq!((sum.floor, other.floor), (0, 0));
        sum.add(&other);
        check(&sum);
        let (mut sum, other) = (list(0, 1000), list(1000, 500));
        other.pour(&mut sum);
        check(&sum);
    }

    /// A value that is asked for more often than before says how many
    /// times as often: against the time before the view, which the view
    /// is not a part of.
    #[test]
    fn what_is_asked_for_more_often_says_how_much() {
        let mut kept = Kept::default();
        // Five minutes: a visitor every second, a crawler every ten.
        for second in 0..300u64 {
            let tables = gathered(|fresh| {
                fresh.count(&seen("198.51.100.4", "/", "browser", 200));
                if second % 10 == 0 {
                    fresh.count(&seen("192.0.2.1", "/feed", "crawler", 200));
                }
            });
            kept.keep(second * 1000, &tables);
        }
        // Then the crawler asks forty times in a second.
        let tables = gathered(|fresh| {
            (0..40).for_each(|_| fresh.count(&seen("192.0.2.1", "/feed", "crawler", 200)));
        });
        kept.keep(301_000, &tables);
        // The view is of 12 s, with 41 of its requests: 3.42 a second. The
        // 290 s before had 29: one in ten seconds.
        let report = report_at("agent 10s 5 json", 302_000, &kept).unwrap();
        let report: serde_json::Value = serde_json::from_str(&report).unwrap();
        let rows = report["by"]["agent"]["rows"].as_array().unwrap();
        assert_eq!(
            (&rows[0]["value"], &rows[0]["requests"]),
            (&"crawler".into(), &41.into())
        );
        assert_eq!(rows[0]["change"], 34.2);
        assert_eq!(rows[1]["value"], "browser");
        assert!(rows[1].get("change").is_none(), "{report}");
        let report = report_at("agent 10s 5 text", 302_000, &kept).unwrap();
        let line = report.lines().find(|line| line.starts_with("crawler"));
        assert!(line.unwrap().ends_with("  x34.2"), "{report}");
        // Every request has a `User-Agent` here, and each is on the list.
        assert!(!report.contains("(unknown)") && !report.contains("(others)"));
        // By what only some requests have, the rest are said to have none.
        let without = Seen {
            fingerprint: None,
            ..seen("192.0.2.1", "/", "x", 200)
        };
        let tables = gathered(|fresh| {
            fresh.count(&without);
            fresh.count(&seen("192.0.2.1", "/", "x", 200));
        });
        let mut kept = Kept::default();
        kept.keep(1000, &tables);
        let report = report_at("fingerprint 1m 5 json", 2000, &kept).unwrap();
        let report: serde_json::Value = serde_json::from_str(&report).unwrap();
        let list = &report["by"]["fingerprint"];
        assert_eq!((&list["others"], &list["unknown"]), (&0.into(), &1.into()));
        let report = report_at("fingerprint 1m 5 text", 2000, &kept).unwrap();
        let unknown = report.lines().find(|line| line.starts_with("(unknown)"));
        let unknown: Vec<&str> = unknown.expect(&report).split_whitespace().collect();
        assert_eq!(unknown[1..], ["1", "50%"]);
        // What turns text around stays where it is written.
        assert_eq!(one_line("a\u{202e}b\u{1b}[2J"), "a\\u{202e}b\\u{1b}[2J");
    }

    #[test]
    fn a_path_is_counted_by_its_first_part_too() {
        assert_eq!(folder("/"), "/");
        assert_eq!(folder("/index.html"), "/");
        assert_eq!(folder("/search/"), "/search/");
        assert_eq!(folder("/search/a/b"), "/search/");
        assert_eq!(folder("//a"), "//");
        assert_eq!(folder(""), "/");
        assert_eq!(folder("*"), "/");
    }

    /// A text is counted by its beginning, so that a client cannot make
    /// the lists large with it, and says that it was cut.
    #[test]
    fn a_long_text_is_cut() {
        let mut scratch = String::new();
        assert_eq!(cut_to("/short", &mut scratch), "/short");
        let exactly = "a".repeat(CUT);
        assert_eq!(cut_to(&exactly, &mut scratch), exactly);
        assert!(!was_cut(&exactly));
        let long = "a".repeat(CUT + 1);
        let cut = cut_to(&long, &mut scratch).to_string();
        assert_eq!(cut, format!("{exactly}{CUT_MARK}"));
        assert!(was_cut(&cut));
        // Never in the middle of a character.
        let wide = format!("{}é{}", "a".repeat(CUT - 1), "b".repeat(10));
        let cut = cut_to(&wide, &mut scratch).to_string();
        assert_eq!(cut, format!("{}{CUT_MARK}", "a".repeat(CUT - 1)));
        // Two that differ only beyond the cut are one.
        let tables = gathered(|fresh| {
            for n in 0..5 {
                let path = format!("/{}{n}", "p".repeat(CUT));
                fresh.count(&seen("203.0.113.7", &path, "x", 200));
            }
        });
        assert_eq!(tables.path.rows.len(), 1);
    }

    /// What follows from clients and paths comes to what it is when every
    /// request is counted by it, to the last byte: with many more of them
    /// than their lists hold, so that rows go and come back, with paths
    /// that are cut within their first part, and with networks of IPv6 that
    /// a database knows a part of.
    #[test]
    fn what_follows_from_clients_and_paths_is_as_if_counted_itself() {
        crate::geo::tests::in_use();
        let long = "p".repeat(CUT);
        let mut fresh = Fresh::default();
        let (mut subnets, mut folders) = (HashMap::new(), HashMap::new());
        let (mut asns, mut countries) = (HashMap::new(), HashMap::new());
        let mut most = (0, 0);
        for n in 0..20_000u32 {
            // Two that ask often, among thousands that do once or a few times.
            let [a, b] = [(n * 7 % 11) as u8, (n * 13 % 251) as u8];
            let client: IpAddr = match n % 10 {
                0 => [192, 0, 2, b].into(),
                1 => [198, 51, 100 + a % 3, b].into(),
                // One client, written in two ways.
                2 if n % 20 == 2 => [203, 0, 113, 7].into(),
                2 => "::ffff:203.0.113.7".parse().unwrap(),
                // Of one client, the half that is known and the other.
                3 => format!("2001:db8:2:0:{:x}::{b:x}", n % 4 * 0x4000)
                    .parse()
                    .unwrap(),
                4 => format!("2001:db8:1:{b:x}::{a:x}").parse().unwrap(),
                _ => [10, a, (n * 17 % 23) as u8, b].into(),
            };
            let path = match n % 8 {
                0 => "/".to_string(),
                // The same as they are counted by, and of two folders.
                1 => format!("/{long}{}/x", n % 3),
                2 => format!("/{long}{}", n % 3),
                3 => format!("/{}é/{n}", "w".repeat(CUT - 3 + n as usize % 3)),
                // Whole, and with an end as one that was cut has it.
                4 => format!("/{}{CUT_MARK}", "e".repeat(CUT - 7 + n as usize / 8 % 4)),
                5 => format!("/deep/{n}/{long}"),
                _ => format!("/f{}/{n}", n % 40),
            };
            let request = Seen {
                client: Some(client),
                theirs: n % 3 == 0,
                bytes: u64::from(n),
                ..seen("192.0.2.1", &path, "x", [200, 429, 502][n as usize % 3])
            };
            fresh.count(&request);
            most.0 = most.0.max(fresh.tables.client.rows.len());
            most.1 = most.1.max(fresh.tables.path.rows.len());
            let mut alone = Fresh::default();
            alone.count(&request);
            let one = alone.tables.all;
            let add = |to: &mut HashMap<String, Counts>, key: String| {
                to.entry(key).or_default().add(&one);
            };
            let client = crate::client::canonical(client);
            let subnet = crate::security::subnet(client);
            add(&mut subnets, network(subnet, 24, 48));
            add(
                &mut folders,
                cut_to(folder(&path), &mut String::new()).into(),
            );
            let found = crate::geo::find(client);
            (found.asn.iter()).for_each(|asn| add(&mut asns, asn.to_string()));
            (found.country.iter())
                .for_each(|country| add(&mut countries, crate::geo::written(*country)));
        }
        assert!(fresh.tables.client.floor > 0 && fresh.tables.path.floor > 0);
        assert!(most.0 < FULL && most.1 < FULL, "{most:?}");
        let mut tables = Tables::default();
        fresh.pour(&mut tables);
        for (by, expected) in [
            (By::Subnet, subnets),
            (By::Folder, folders),
            (By::Asn, asns),
            (By::Country, countries),
        ] {
            let (rows, floor, counted) = tables.shown(by);
            assert_eq!(floor, 0, "{by:?}");
            assert!(expected.len() > 1, "{by:?}");
            let requests: u64 = expected.values().map(|counts| counts.hits).sum();
            assert_eq!(counted, requests, "{by:?}");
            assert_eq!(rows.into_iter().collect::<HashMap<_, _>>(), expected);
        }
    }

    /// A view is of the pieces of time it is asked for, and says how long
    /// that was.
    #[test]
    fn a_view_is_of_the_time_it_is_asked_for() {
        let mut kept = Kept::default();
        let at = |at: u64, requests: usize, kept: &mut Kept| {
            let tables = gathered(|fresh| {
                for _ in 0..requests {
                    fresh.count(&seen("203.0.113.7", "/", "x", 200));
                }
            });
            kept.keep(at, &tables);
        };
        at(5_000, 10, &mut kept);
        at(15_000, 20, &mut kept);
        let view = |window, at: u64, kept: &Kept| {
            let (tables, span) = kept.view(window, at);
            (tables.all.hits, span)
        };
        // The piece that is not over and the one before it.
        assert_eq!(view(Window::Seconds, 16_000, &kept), (30, 16.0));
        assert_eq!(view(Window::Minute, 16_000, &kept), (30, 16.0));
        at(25_000, 1, &mut kept);
        assert_eq!(view(Window::Seconds, 26_000, &kept), (21, 16.0));
        at(65_000, 5, &mut kept);
        assert_eq!(view(Window::Minute, 65_000, &kept), (36, 65.0));
        assert_eq!(view(Window::Seconds, 65_000, &kept), (5, 15.0));
        // The first piece is more than a minute ago.
        at(75_000, 0, &mut kept);
        assert_eq!(view(Window::Minute, 75_000, &kept), (26, 65.0));
        assert_eq!(view(Window::Minutes, 75_000, &kept), (36, 75.0));
        // No more pieces are kept than a view can be of.
        for second in 76..1400 {
            at(second * 1000, 1, &mut kept);
        }
        assert_eq!(kept.short.len() as u64, SHORTS + 1);
        assert_eq!(kept.long.len() as u64, LONGS + 1);
        let (hits, span) = view(Window::Minutes, 1_399_000, &kept);
        assert_eq!((hits, span), (620, 619.0));
        // Nothing came for a long time: nothing is shown of before.
        assert_eq!(view(Window::Minutes, 9_000_000, &kept).0, 0);
    }

    /// The report says who asked for most, what was new, and how much of
    /// it the proxy refused itself: as text and as JSON.
    #[test]
    fn the_report_says_what_the_requests_have_in_common() {
        let mut kept = Kept::default();
        // Five minutes of visitors, a request every second.
        for second in 0..300u64 {
            let tables = gathered(|fresh| {
                fresh.count(&seen("198.51.100.4", "/", "browser", 200));
            });
            kept.keep(second * 1000, &tables);
        }
        // Then a flood: from many addresses of one network, at one part of
        // the site, each path asked for once, most of it refused.
        let tables = gathered(|fresh| {
            for n in 0..200u32 {
                let client = format!("203.0.113.{}", n % 250);
                let path = format!("/search/{n}\u{7}");
                let status = if n % 4 == 0 { 200 } else { 429 };
                fresh.count(&seen(&client, &path, "tool/1.0", status));
            }
            fresh.count(&seen("198.51.100.4", "/", "browser", 200));
        });
        kept.keep(301_000, &tables);

        let report = report_at("all 10s 3 text", 302_000, &kept).unwrap();
        let line = |starts: &str| {
            let found = report.lines().find(|line| line.starts_with(starts));
            let found = found.unwrap_or_else(|| panic!("no line for {starts} in:\n{report}"));
            found
                .split_whitespace()
                .map(String::from)
                .collect::<Vec<_>>()
        };
        assert!(
            report.starts_with(
                "The last 12 s: 211 requests, 17.6 a second; 0% errors, 71.1% refused"
            )
        );
        // The network of the flood, which no one address shows.
        assert_eq!(line("203.0.113.0/24")[1..5], ["200", "94.8%", "0%", "75%"]);
        assert_eq!(line("203.0.113.0/24").last().unwrap(), "new");
        assert_eq!(line("/search/")[1..3], ["200", "94.8%"]);
        assert_eq!(line("tool/1.0")[1..3], ["200", "94.8%"]);
        // The visitor is no news, and three rows of clients were asked for.
        assert_eq!(line("198.51.100.4").len(), 7, "{report}");
        assert!(report.contains("(others)"));
        // What a client wrote stays on its line.
        assert!(report.contains("/search/0\\u{7}") && !report.contains('\u{7}'));
        // A fingerprint is written as the log writes it.
        assert_eq!(line("0000000000000abc")[1], "211");

        let report = report_at("subnet 1m 20 json", 302_000, &kept).unwrap();
        let report: serde_json::Value = serde_json::from_str(&report).unwrap();
        assert_eq!(report["requests"], 261);
        assert_eq!(report["seconds"], 62.0);
        let rows = report["by"]["subnet"]["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["value"], "203.0.113.0/24");
        assert_eq!(rows[0]["requests"], 200);
        assert_eq!(rows[0]["refused"], 75.0);
        assert_eq!(rows[0]["change"], "new");
        assert_eq!(rows[1]["value"], "198.51.100.0/24");
        assert!(rows[1].get("change").is_none());
        assert_eq!(report["by"]["subnet"]["others"], 0);
        assert!(report["by"].get("client").is_none());
        // The longest view is compared with nothing.
        let report = report_at("agent 10m 20 json", 302_000, &kept).unwrap();
        let report: serde_json::Value = serde_json::from_str(&report).unwrap();
        assert_eq!(report["by"]["agent"]["rows"][0]["value"], "browser");
        assert!(report["by"]["agent"]["rows"][1].get("change").is_none());

        for (asked, said) in [
            (
                "nonsense 1m 5 text",
                "is not something requests are counted by",
            ),
            ("client 2m 5 text", "is not 10s, 1m or 10m"),
            ("client 1m 0 text", "is not a number of rows"),
            ("client 1m 5 yaml", "is not text or json"),
            ("", "is not something requests are counted by"),
        ] {
            let refused = report_at(asked, 302_000, &kept).unwrap_err();
            assert!(refused.contains(said), "{asked}: {refused}");
        }
        // Nothing yet: it says so, and no more.
        let empty = report_at("all 1m 5 text", 1000, &Kept::default()).unwrap();
        assert_eq!(empty.lines().count(), 1, "{empty}");
    }

    /// What every thread counted is gathered, and a thread that is gone
    /// leaves what it counted.
    #[test]
    fn what_a_thread_counted_is_gathered() {
        let counted = std::thread::spawn(|| {
            record(&seen("192.0.2.77", "/gathered-in-a-test", "x", 200));
        });
        counted.join().unwrap();
        record(&seen("192.0.2.77", "/gathered-in-a-test", "x", 200));
        gather();
        let (tables, _) = lock(&KEPT).view(Window::Seconds, START.elapsed().as_millis() as u64);
        // The thread's own went with it, as a worker's does at its end:
        // workers are there for as long as the proxy is.
        assert_eq!(tables.path.rows["/gathered-in-a-test"].hits, 1);
        assert!(
            lock(&THREADS)
                .iter()
                .all(|tables| tables.strong_count() > 0)
        );
    }

    /// What counting a request takes: run by hand, with `--release
    /// --ignored --nocapture`, when this file changes.
    #[test]
    #[ignore]
    fn what_a_request_costs() {
        let mut fresh = Fresh::default();
        let agents = [
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "curl/8.7.1",
        ];
        let paths: Vec<String> = (0..64)
            .map(|n| format!("/shop/items/{n}/details"))
            .collect();
        let clients: Vec<IpAddr> = (0..4096u32)
            .map(|n| IpAddr::from([203, 0, (n >> 8) as u8, n as u8]))
            .collect();
        let rounds = 2_000_000u32;
        let began = Instant::now();
        for n in 0..rounds {
            let seen = Seen {
                client: Some(clients[n as usize % clients.len()]),
                fingerprint: Some(u64::from(n % 7)),
                host: "shop.example.com",
                path: &paths[n as usize % paths.len()],
                agent: Some(agents[n as usize % 2]),
                status: 200,
                theirs: true,
                bytes: 5000,
            };
            fresh.count(&seen);
        }
        let each = began.elapsed().as_nanos() / u128::from(rounds);
        println!(
            "counting a request: {each} ns ({} clients kept)",
            fresh.tables.client.rows.len()
        );
        // With a new path and a new address each time, as a flood has it.
        let began = Instant::now();
        for n in 0..rounds {
            let path = format!("/search/{n}");
            let seen = Seen {
                client: Some(IpAddr::from(n.to_be_bytes())),
                fingerprint: Some(1),
                host: "shop.example.com",
                path: &path,
                agent: Some(agents[1]),
                status: 503,
                theirs: false,
                bytes: 0,
            };
            fresh.count(&seen);
        }
        let each = began.elapsed().as_nanos() / u128::from(rounds);
        println!(
            "counting a request of a flood: {each} ns ({} paths kept)",
            fresh.tables.path.rows.len()
        );
    }

    #[test]
    fn numbers_are_written_to_be_read() {
        assert_eq!(spaced(0), "0");
        assert_eq!(spaced(999), "999");
        assert_eq!(spaced(1000), "1,000");
        assert_eq!(spaced(1234567), "1,234,567");
        assert_eq!(size(1023), "1023 B");
        assert_eq!(size(1536), "1.5 KiB");
        assert_eq!(size(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(share(1, 3), 33.3);
        assert_eq!(share(1, 0), 0.0);
    }
}
