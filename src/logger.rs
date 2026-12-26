//! Logs as plain text or JSON lines, to stdout or to a file that is set
//! aside when it grows too large. Structured fields passed through the
//! `log` crate's key-value API become JSON fields.
//!
//! Lines are formatted on the calling thread and appended to a shared buffer.
//! A dedicated thread writes the buffer out a moment later, so a burst of
//! requests costs one write and one thread wake-up instead of one per line.
//!
//! Nobody who logs ever waits for the log to be taken. The thread that
//! writes is the only one that does, and what it cannot get rid of fills
//! the buffer up to a limit; past that, lines are dropped and counted, and
//! the log says so when it is taken again. A proxy whose log goes to a
//! journal that pauses, a pipe nobody reads or a disk that is full goes on
//! serving, and tells less about it.

use std::fs::File;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::Thread;
use std::time::{Duration, Instant, SystemTime};

use log::kv::{Key, Value, VisitSource};
use log::{Level, LevelFilter, Log, Metadata, Record};

use arc_swap::ArcSwap;

use crate::config::{LogColor, LogField, LogFields, LogFile, LogFormat, Var};

/// Target of per-request log lines, the ones that wait a moment for the
/// others of their time, and the first to be dropped.
pub const ACCESS: &str = "access";

/// How long request lines may sit in the buffer before they are written.
const DELAY: Duration = Duration::from_millis(50);
/// The most request lines that wait to be written, in bytes. At ten
/// thousand requests a second that is two or three seconds' worth. More
/// are dropped.
const MOST: usize = 4 * 1024 * 1024;
/// The most that waits of everything else: warnings, errors, what is said
/// at the start and at the end. These are few, are written first, and are
/// dropped only when even they pile up.
const MOST_OTHER: usize = 1024 * 1024;
/// How long the proxy waits, as it stops, for the log to take what is
/// still to be written.
const LAST: Duration = Duration::from_secs(2);
/// A write that took this long was the log not being taken.
const STALL: Duration = Duration::from_secs(1);

static JSON: AtomicBool = AtomicBool::new(false);
/// How often the format of the lines has changed: a line of a request
/// knows which format it was written in (see `queue`).
static FORMATTED: AtomicU32 = AtomicU32::new(0);
/// Whether the lines of requests have a place of their own.
static APART: AtomicBool = AtomicBool::new(false);
/// How the lines of requests are written: `FIELDS_SHAPE`, `COMMON` or
/// `COMBINED`.
static SHAPE: AtomicU8 = AtomicU8::new(FIELDS_SHAPE);
const FIELDS_SHAPE: u8 = 0;
const COMMON: u8 = 1;
const COMBINED: u8 = 2;

/// The fields of the proxy's own that the line of a request may have, by
/// the names they have there.
pub const FIELDS: [&str; 24] = [
    "client",
    "method",
    "host",
    "path",
    "status",
    "grpc_status",
    "ms",
    "upstream",
    "queued_ms",
    "cache",
    "arm",
    "error",
    "security",
    "rule",
    "cleared",
    "param",
    "where",
    "client_cert",
    "trace_id",
    "request_id",
    "refused",
    "handed_over",
    "bytes",
    "user",
];

/// Which of `FIELDS` the line of a request has, a bit for each, or
/// `ALL_OF_THEM` for the fields it has unless the config picks them: all
/// but `bytes` and `user`, which came later, and whose writers ask `has`
/// before they write them. A line with those is written as it always was,
/// without a look at the names of its fields.
static OWN: AtomicU64 = AtomicU64::new(ALL_OF_THEM);
const ALL_OF_THEM: u64 = u64::MAX;

/// What the line of a request has besides the proxy's own fields, as the
/// config picks it.
#[derive(Default)]
pub struct Picked {
    /// Whether the config names the fields: a request ID is then made for
    /// a line that asks for one.
    pub named: bool,
    /// Placeholders, under their names.
    pub vars: Vec<(&'static str, Var)>,
    /// Headers of the request and of the response, under the names nginx
    /// has for them: `http_user_agent`, `sent_http_content_type`.
    pub request_headers: Vec<(String, http::HeaderName)>,
    pub response_headers: Vec<(String, http::HeaderName)>,
}

static PICKED: std::sync::LazyLock<ArcSwap<Picked>> =
    std::sync::LazyLock::new(|| ArcSwap::from_pointee(Picked::default()));

/// What the line of a request has besides the proxy's own fields.
pub fn picked() -> arc_swap::Guard<Arc<Picked>> {
    PICKED.load()
}

/// Whether the line of a request has the proxy's own field `name`.
pub fn has(name: &str) -> bool {
    match OWN.load(Ordering::Relaxed) {
        ALL_OF_THEM => !matches!(name, "bytes" | "user"),
        own => {
            (FIELDS.iter().position(|field| *field == name)).is_some_and(|at| own & 1 << at != 0)
        }
    }
}

/// Whether the line of a request says who logged in with a password.
pub fn wants_user() -> bool {
    has("user") || SHAPE.load(Ordering::Relaxed) != FIELDS_SHAPE
}

/// Which fields the lines of requests have from now on.
pub fn set_fields(fields: Option<&LogFields>) {
    let mut picked = Picked::default();
    let mut own = ALL_OF_THEM;
    if let Some(fields) = fields {
        if let Some(named) = &fields.fields {
            picked.named = true;
            own = 0;
            for field in named {
                match field {
                    LogField::Own(name) => {
                        if let Some(at) = FIELDS.iter().position(|field| field == name) {
                            own |= 1 << at;
                        }
                    }
                    LogField::Var(name, var) => picked.vars.push((name, var.clone())),
                }
            }
        }
        let key = |before: &str, name: &http::HeaderName| {
            format!("{before}{}", name.as_str().replace('-', "_"))
        };
        picked.request_headers = (fields.request_headers.iter())
            .map(|name| (key("http_", name), name.clone()))
            .collect();
        picked.response_headers = (fields.response_headers.iter())
            .map(|name| (key("sent_http_", name), name.clone()))
            .collect();
    }
    OWN.store(own, Ordering::Relaxed);
    PICKED.store(Arc::new(picked));
}

/// How long a header's value may be in a line. Beyond, it is cut.
const HEADER_MOST: usize = 1024;

/// Headers whose values are never written: they are what lets someone in.
const SECRET: [http::HeaderName; 4] = [
    http::header::AUTHORIZATION,
    http::header::PROXY_AUTHORIZATION,
    http::header::COOKIE,
    http::header::SET_COOKIE,
];

/// The value a line has for a header: its values joined, `REDACTED` for one
/// that lets someone in, and no more than `HEADER_MOST` bytes. `None` where
/// there is no such header.
pub fn header_value(headers: &http::HeaderMap, name: &http::HeaderName) -> Option<String> {
    let mut values = headers.get_all(name).iter().peekable();
    values.peek()?;
    if SECRET.contains(name) {
        return Some("REDACTED".to_string());
    }
    let mut out = Vec::new();
    for (n, value) in values.enumerate() {
        if n > 0 {
            out.extend_from_slice(b", ");
        }
        out.extend_from_slice(value.as_bytes());
        if out.len() >= HEADER_MOST {
            break;
        }
    }
    out.truncate(HEADER_MOST);
    let mut text = String::from_utf8_lossy(&out).into_owned();
    // Cut in the middle of a character, which is then no character.
    if out.len() == HEADER_MOST && text.ends_with('\u{fffd}') {
        text.pop();
    }
    Some(text)
}

/// A value for a line, cut where it is longer than a header's may be:
/// at a character's edge.
pub fn cut(mut value: String) -> String {
    if value.len() > HEADER_MOST {
        let mut at = HEADER_MOST;
        while !value.is_char_boundary(at) {
            at -= 1;
        }
        value.truncate(at);
    }
    value
}

/// How the lines of requests are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// As the other lines, text or JSON, with fields.
    Fields,
    /// Apache's Common Log Format, or Combined, which has the referer and
    /// the user agent besides.
    Common { combined: bool },
}

pub fn shape() -> Shape {
    match SHAPE.load(Ordering::Relaxed) {
        COMMON => Shape::Common { combined: false },
        COMBINED => Shape::Common { combined: true },
        _ => Shape::Fields,
    }
}

/// The shape of the lines of requests, and which format that is, for a
/// line about to be written: the format is read first, so that a line
/// whose shape is of a format before has a format before too.
pub fn shape_now() -> (Shape, u32) {
    let formatted = FORMATTED.load(Ordering::Acquire);
    (shape(), formatted)
}
/// Whether the level of a text line is in colour.
static COLOR: AtomicBool = AtomicBool::new(false);

/// What waits to be written.
struct Waiting {
    /// Lines that are not about a request.
    other: Vec<u8>,
    /// Lines about requests.
    requests: Vec<u8>,
    /// Lines dropped since the writer last took note: about requests, and
    /// others.
    dropped: [u64; 2],
    /// Where lines go from now on, and before that, to the old place,
    /// the lines that were waiting when that was said: others, and those
    /// about requests.
    moved: Option<Moved>,
    /// How much of `other` is lines about requests that go with the other
    /// lines: they take the room of requests, and leave the warnings and
    /// errors theirs.
    aside: usize,
}

/// Lines that wait for the old place, and the new places: of all lines, and
/// of the lines of requests where they have one of their own.
type Moved = (Vec<u8>, Vec<u8>, Output, Option<Output>);

static WAITING: Mutex<Waiting> = Mutex::new(Waiting {
    other: Vec::new(),
    requests: Vec::new(),
    dropped: [0; 2],
    moved: None,
    aside: 0,
});
/// Lines dropped since the proxy started: about requests, and others.
static DROPPED: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
/// Whether lines have been taken out of the buffer and not yet written.
static WRITING: AtomicBool = AtomicBool::new(false);
/// Whether what waits is to be written now, without the moment's pause.
static NOW: AtomicBool = AtomicBool::new(false);

/// How often a line is written that someone else decides how often it
/// comes, as one about a command or a hand-over that was refused: whoever
/// can reach the control socket can ask as fast as it likes, with or
/// without the key, and a line for each would bury every other and have
/// whatever keeps the log throw the rest away. The first twenty in a minute
/// are written, the others counted, and the next line says how many.
pub struct Sparing(Mutex<(Option<Instant>, u32, u64)>);

/// How many such lines a minute are written.
const SPARING_MOST: u32 = 20;

impl Sparing {
    pub const fn new() -> Self {
        Self(Mutex::new((None, 0, 0)))
    }

    /// Whether to write the line now, and how many were not written since
    /// the last that was.
    pub fn now(&self) -> Option<u64> {
        self.at(Instant::now())
    }

    fn at(&self, now: Instant) -> Option<u64> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let (since, written, kept) = &mut *state;
        if since.is_none_or(|since| now.duration_since(since) >= Duration::from_secs(60)) {
            (*since, *written) = (Some(now), 0);
        }
        if *written >= SPARING_MOST {
            *kept += 1;
            return None;
        }
        *written += 1;
        Some(std::mem::take(kept))
    }
}

impl Default for Sparing {
    fn default() -> Self {
        Self::new()
    }
}

/// What a line written sparingly ends with: how many like it were not
/// written, if any.
pub fn and_more(kept: u64) -> String {
    match kept {
        0 => String::new(),
        kept => format!(" ({kept} more like it since were not written here)"),
    }
}

/// How many lines of the log were dropped because the log did not take
/// them: about requests, and others.
pub fn dropped() -> (u64, u64) {
    (
        DROPPED[0].load(Ordering::Relaxed),
        DROPPED[1].load(Ordering::Relaxed),
    )
}

/// Where lines go, and what the log has yet to be told about itself. One
/// thread at a time has this, for as long as a write takes: the writer.
struct Writer {
    output: Output,
    /// Where the lines of requests go, where not with the others.
    requests: Option<Output>,
    /// Lines dropped that the log has not said yet, and why.
    owed: [u64; 2],
    /// How long the write before this one took, or the one before that
    /// if it took longer: lines are dropped while a write waits, and are
    /// found to be missing at the next.
    longest: Duration,
    /// What the last write that failed said.
    failed: Option<String>,
}

static WRITER_STATE: Mutex<Writer> = Mutex::new(Writer {
    output: Output::Stdout,
    requests: None,
    owed: [0; 2],
    longest: Duration::ZERO,
    failed: None,
});

pub enum Output {
    Stdout,
    File(Rotating),
}

/// A log file that is renamed to `<name>.1` when the next lines would take
/// it past its size limit, after `<name>.1` became `<name>.2` and so on.
/// The oldest file beyond `keep` is deleted.
pub struct Rotating {
    path: PathBuf,
    file: File,
    written: u64,
    max_size: u64,
    keep: u32,
}

fn numbered(path: &Path, n: u32) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{n}"));
    PathBuf::from(name)
}

impl Rotating {
    fn open(log: &LogFile) -> Result<Rotating, String> {
        let failed =
            |e: std::io::Error| format!("cannot open log file {}: {e}", log.path.display());
        if let Some(dir) = log.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(failed)?;
        }
        let file = File::options()
            .append(true)
            .create(true)
            .open(&log.path)
            .map_err(failed)?;
        let written = file.metadata().map_err(failed)?.len();
        Ok(Rotating {
            path: log.path.clone(),
            file,
            written,
            max_size: log.max_size,
            keep: log.keep,
        })
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        for n in (1..self.keep).rev() {
            let from = numbered(&self.path, n);
            if from.exists() {
                std::fs::rename(from, numbered(&self.path, n + 1))?;
            }
        }
        std::fs::rename(&self.path, numbered(&self.path, 1))?;
        self.file = File::options().append(true).create(true).open(&self.path)?;
        Ok(())
    }

    /// Appends whole lines, starting a new file first if these would take
    /// the current one past its limit.
    fn write(&mut self, lines: &[u8]) -> std::io::Result<()> {
        if self.written > 0 && self.written + lines.len() as u64 > self.max_size {
            if let Err(e) = self.rotate() {
                // The log itself is what is broken, so this is all there is.
                eprintln!(
                    "cannot start a new log file at {}: {e}; still writing to the old one",
                    self.path.display()
                );
            }
            // Also after a failure, so that it is not retried on every line.
            self.written = 0;
        }
        self.file.write_all(lines)?;
        self.written += lines.len() as u64;
        Ok(())
    }
}

/// Prepares the place the config wants its log in, without using it yet,
/// so that a file that cannot be written is found out before anything
/// else changes.
pub fn open(log: Option<&LogFile>) -> Result<Output, String> {
    match log {
        Some(log) => Rotating::open(log).map(Output::File),
        None => Ok(Output::Stdout),
    }
}

/// The same for the file of the lines of requests, where they have one of
/// their own.
pub fn open_requests(
    log: Option<&LogFile>,
    all: Option<&LogFile>,
) -> Result<Option<Output>, String> {
    // Two names for one file, which the config cannot tell: two writers
    // would each rotate the other's.
    let file = |log: &LogFile| {
        let dir = log.path.parent().filter(|dir| !dir.as_os_str().is_empty());
        let dir = std::fs::canonicalize(dir.unwrap_or(std::path::Path::new("."))).ok()?;
        Some(dir.join(log.path.file_name()?))
    };
    if let (Some(log), Some(all)) = (log, all)
        && file(log).is_some_and(|one| file(all) == Some(one))
    {
        return Err(format!(
            "access_log {} and log_file {} are the same file: leave out access_log to have every line there",
            log.path.display(),
            all.path.display()
        ));
    }
    log.map(|log| Rotating::open(log).map(Output::File))
        .transpose()
}

/// Starts writing to `output`, and the lines of requests to `requests`
/// where they have a place of their own. What was logged before goes to the
/// old place and what is logged from now on to the new one; the writer sees
/// to both when it gets to it, and whoever calls this does not wait for a
/// log that is not taken.
pub fn set_output(output: Output, requests_output: Option<Output>) {
    {
        let mut waiting = waiting();
        let mut other = std::mem::take(&mut waiting.other);
        let mut requests = std::mem::take(&mut waiting.requests);
        waiting.aside = 0;
        // Told twice before the writer came by: what waited for the
        // first place goes there still, the place in between gets nothing.
        if let Some((before, before_requests, _, _)) = waiting.moved.take() {
            other.splice(0..0, before);
            requests.splice(0..0, before_requests);
        }
        APART.store(requests_output.is_some(), Ordering::Relaxed);
        waiting.moved = Some((other, requests, output, requests_output));
    }
    match WRITER.get() {
        Some(writer) => {
            NOW.store(true, Ordering::Relaxed);
            writer.unpark();
        }
        None => write_out(),
    }
}
static WRITER: OnceLock<Thread> = OnceLock::new();

struct Logger;

pub fn init(format: LogFormat, color: LogColor, to_stdout: bool) {
    set_format(format);
    set_color(color, to_stdout);
    let spawned = std::thread::Builder::new()
        .name("log-writer".into())
        .spawn(|| {
            loop {
                // Woken by the first line to land in an empty buffer; the
                // pause lets the lines that follow it share the write.
                // What is not about a request is rare and goes at once.
                std::thread::park();
                if !NOW.load(Ordering::Relaxed) {
                    // Cut short by a line that is not about a request.
                    std::thread::park_timeout(DELAY);
                }
                NOW.store(false, Ordering::Relaxed);
                write_out();
            }
        });
    // Without the thread, every line is written as it is logged, by
    // whoever logs it: the one case in which a log that is not taken is
    // waited for.
    if let Ok(handle) = spawned {
        let _ = WRITER.set(handle.thread().clone());
    }
    // Fails only if a logger is already installed, which is fine.
    let _ = log::set_logger(&Logger);
    log::set_max_level(LevelFilter::Info);
}

/// How lines are written from now on: as text or JSON, and whether the
/// level of a text line is in colour. `to_stdout` says that the log goes
/// to standard output, and not to a file.
pub fn set_format(format: LogFormat) {
    let json = format == LogFormat::Json;
    let shape = match format {
        LogFormat::Text | LogFormat::Json => FIELDS_SHAPE,
        LogFormat::Common => COMMON,
        LogFormat::Combined => COMBINED,
    };
    let was_json = JSON.swap(json, Ordering::Relaxed);
    let was = SHAPE.swap(shape, Ordering::Relaxed);
    // After the format: a line that has read this count reads the format
    // it counts.
    if was_json != json || was != shape {
        FORMATTED.fetch_add(1, Ordering::Release);
    }
}

/// Whether text lines have colour from now on, by `color` and whether
/// they go to stdout.
pub fn set_color(color: LogColor, to_stdout: bool) {
    let terminal = to_stdout && std::io::stdout().is_terminal();
    let no_color = std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty());
    COLOR.store(colored(color, terminal, no_color), Ordering::Relaxed);
}

/// Lines without colour until `set_format` says otherwise: for those that
/// are on their way to a new place, whose colour is not known yet.
pub fn without_color() {
    COLOR.store(false, Ordering::Relaxed);
}

/// Whether the level of a text line is in colour. Unless the config says,
/// only where a person reads the log as it is written, as Caddy and the
/// tools of the command line have it: on a terminal, and not where
/// `NO_COLOR` is set to anything. Anywhere else the codes would be kept, in
/// a file, the journal, `docker logs` or a pod's log, and get in the way of
/// what reads them. What the config says goes before `NO_COLOR`, as
/// no-color.org asks.
fn colored(color: LogColor, terminal: bool, no_color: bool) -> bool {
    match color {
        LogColor::Always => true,
        LogColor::Never => false,
        LogColor::Auto => terminal && !no_color,
    }
}

/// The level of a text line, five wide, in its colour where `color` says:
/// the word alone, so that nothing a client chose is ever in colour, and
/// the line has the same words for `grep` as without.
fn level_word(out: &mut Vec<u8>, level: Level, color: bool) {
    let name = level.as_str();
    if color {
        let code: &[u8] = match level {
            Level::Error => b"\x1b[1;31m",
            Level::Warn => b"\x1b[33m",
            Level::Info => b"\x1b[32m",
            Level::Debug => b"\x1b[34m",
            Level::Trace => b"\x1b[35m",
        };
        out.extend_from_slice(code);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b"\x1b[0m");
    } else {
        out.extend_from_slice(name.as_bytes());
    }
    // Outside the colour, so that the columns line up as they do without.
    out.extend(std::iter::repeat_n(b' ', 5 - name.len()));
}

fn waiting() -> std::sync::MutexGuard<'static, Waiting> {
    WAITING.lock().unwrap_or_else(|e| e.into_inner())
}

/// Has what waits written, and waits for that for a short while and no
/// longer: for when the proxy stops. A log that is not taken does not keep
/// the proxy from ending.
pub fn finish() {
    let Some(writer) = WRITER.get() else {
        return;
    };
    let until = Instant::now() + LAST;
    loop {
        let idle = {
            let waiting = waiting();
            waiting.other.is_empty() && waiting.requests.is_empty() && waiting.moved.is_none()
        } && !WRITING.load(Ordering::Relaxed);
        if idle || Instant::now() >= until {
            return;
        }
        NOW.store(true, Ordering::Relaxed);
        writer.unpark();
        std::thread::sleep(Duration::from_millis(2));
    }
}

impl Output {
    /// Writes whole lines. A closed stdout or a full disk must not take the
    /// proxy down: an error is the caller's to count, and nothing else
    /// comes of it.
    fn write(&mut self, lines: &[u8]) -> std::io::Result<()> {
        if lines.is_empty() {
            return Ok(());
        }
        match self {
            Output::Stdout => {
                let mut out = std::io::stdout().lock();
                out.write_all(lines)?;
                out.flush()
            }
            Output::File(rotating) => rotating.write(lines),
        }
    }

    /// The file may be the one already in use, and have grown since it was
    /// opened.
    fn caught_up(&mut self) {
        if let Output::File(rotating) = self
            && let Ok(meta) = rotating.file.metadata()
        {
            rotating.written = meta.len();
        }
    }
}

impl Writer {
    /// Writes whole lines to where the log goes.
    fn write(&mut self, lines: &[u8]) -> std::io::Result<()> {
        self.output.write(lines)
    }

    /// The line in which the log says what it lost.
    fn owes(&self) -> Option<Vec<u8>> {
        let [requests, other] = self.owed;
        if requests + other == 0 {
            return None;
        }
        let some = |n: u64, what: &str| match n {
            1 => format!("1 {what} line"),
            n => format!("{n} {what} lines"),
        };
        let lost = match (requests, other) {
            (requests, 0) => some(requests, "request"),
            (0, other) => some(other, "other"),
            (requests, other) => {
                format!("{} and {}", some(requests, "request"), some(other, "other"))
            }
        };
        let were = match requests + other {
            1 => "was",
            _ => "were",
        };
        let why = match (&self.failed, self.longest >= STALL) {
            (Some(error), _) => format!("the log could not be written ({error})"),
            (None, true) => {
                let seconds = self.longest.as_secs_f64().round();
                format!("the log was not taken for {seconds} s")
            }
            (None, false) => "the log is not taken as fast as it is written".to_string(),
        };
        let json = JSON.load(Ordering::Relaxed);
        let message = format!("{why}: {lost} {were} dropped");
        Some(Line::begin(Vec::new(), json, SystemTime::now(), Level::Warn, &message).end())
    }
}

/// Writes everything that waits, in the thread that calls: the writer.
fn write_out() {
    let mut writer = WRITER_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let (moved, other, requests, dropped) = {
        let mut waiting = waiting();
        let taken = (
            waiting.moved.take(),
            std::mem::take(&mut waiting.other),
            std::mem::take(&mut waiting.requests),
            std::mem::take(&mut waiting.dropped),
        );
        waiting.aside = 0;
        WRITING.store(true, Ordering::Relaxed);
        taken
    };
    writer.owed[0] += dropped[0];
    writer.owed[1] += dropped[1];
    // First what was waiting when the log was told to go elsewhere, to
    // where it went until then; from there on to the new place.
    if let Some((other, requests, mut next, mut next_requests)) = moved {
        writer.put(&other, &requests);
        next.caught_up();
        if let Some(next_requests) = &mut next_requests {
            next_requests.caught_up();
        }
        writer.output = next;
        writer.requests = next_requests;
    }
    let (written, took) = writer.put(&other, &requests);
    // What was lost is said once, when the log takes lines again.
    if written
        && let Some(line) = writer.owes()
        && writer.write(&line).is_ok()
    {
        writer.owed = [0; 2];
        writer.failed = None;
    }
    // What this write took is what the next one is told of; with nothing
    // owed any more, what the one before took is of no interest.
    if writer.owed == [0; 2] {
        writer.longest = took;
    }
    WRITING.store(false, Ordering::Relaxed);
}

impl Writer {
    /// Writes these lines, the others first. What cannot be written is
    /// lost, and counted like what found no room: a line is a line feed.
    /// Says whether they were written, and how long that took.
    fn put(&mut self, other: &[u8], requests: &[u8]) -> (bool, Duration) {
        let began = Instant::now();
        let lines = |bytes: &[u8]| bytes.iter().filter(|byte| **byte == b'\n').count() as u64;
        // What could not be written: requests, others.
        let mut lost = [0, 0];
        let mut failed = None;
        match &mut self.requests {
            None => {
                let written = match self.output.write(other) {
                    Ok(()) => self.output.write(requests),
                    failed => failed,
                };
                if let Err(e) = written {
                    lost = [lines(requests), lines(other)];
                    failed = Some(e.to_string());
                }
            }
            Some(own) => {
                if let Err(e) = own.write(requests) {
                    lost[0] = lines(requests);
                    failed = Some(e.to_string());
                }
                if let Err(e) = self.output.write(other) {
                    lost[1] = lines(other);
                    failed = Some(e.to_string());
                }
            }
        }
        let took = began.elapsed();
        self.longest = self.longest.max(took);
        for (kind, lost) in lost.into_iter().enumerate() {
            DROPPED[kind].fetch_add(lost, Ordering::Relaxed);
            self.owed[kind] += lost;
        }
        let written = failed.is_none();
        if failed.is_some() {
            self.failed = failed;
        }
        (written, took)
    }
}

/// Whether a byte may stand in a value of a text log line unquoted.
fn is_word(byte: u8) -> bool {
    byte.is_ascii_graphic() && !matches!(byte, b'"' | b'=' | b'\\')
}

/// A message as it stands in a text log line: on one line, with nothing
/// that a terminal would act on.
fn one_line(message: &str) -> std::borrow::Cow<'_, str> {
    match message.chars().any(char::is_control) {
        false => std::borrow::Cow::Borrowed(message),
        true => {
            let shown = |c: char| match c.is_control() {
                true => c.escape_default().collect::<String>(),
                false => c.to_string(),
            };
            std::borrow::Cow::Owned(message.chars().map(shown).collect())
        }
    }
}

/// Whether a byte of a string may have to be escaped: what JSON asks for,
/// and what a terminal acts on besides, DEL and the controls U+0080 to
/// U+009F, among them a CSI of its own, as nginx and tracing escape them.
/// Those begin with 0xC2 in UTF-8, as do other characters, which then go
/// the slow way and come out as they are.
fn escaped_byte(byte: u8) -> bool {
    byte < 0x20 || matches!(byte, b'"' | b'\\' | 0x7f | 0xc2)
}

/// Whether no byte of `bytes` may have to be escaped: [`escaped_byte`] for
/// eight bytes at a time, which is what a request's log line spends most of
/// its making on. A byte of a word is found by arithmetic on the whole word:
/// subtracting one from every byte borrows through a byte that was zero, and
/// a byte is zero after an exclusive or with the one looked for.
fn unescaped(bytes: &[u8]) -> bool {
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGH: u64 = 0x8080_8080_8080_8080;
    let has = |word: u64, byte: u8| {
        let zero_where_found = word ^ (ONES * u64::from(byte));
        zero_where_found.wrapping_sub(ONES) & !zero_where_found & HIGH
    };
    let any = |word: u64| {
        let below_space = word.wrapping_sub(ONES * 0x20) & !word & HIGH;
        below_space | has(word, b'"') | has(word, b'\\') | has(word, 0x7f) | has(word, 0xc2)
    };
    let (words, rest) = bytes.as_chunks::<8>();
    for word in words {
        if any(u64::from_le_bytes(*word)) != 0 {
            return false;
        }
    }
    // What is left, filled up with bytes that need no escaping.
    let mut last = [b' '; 8];
    last[..rest.len()].copy_from_slice(rest);
    any(u64::from_le_bytes(last)) == 0
}

/// Appends `s` as a quoted, escaped JSON string.
fn json_str(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    // Most of what is logged needs no escaping, and is copied as it is.
    if unescaped(s.as_bytes()) {
        out.extend_from_slice(s.as_bytes());
    } else {
        // What lies between the characters to escape is copied whole.
        let mut from = 0;
        for (at, c) in s.char_indices() {
            let short: &[u8] = match c {
                '"' => b"\\\"",
                '\\' => b"\\\\",
                '\n' => b"\\n",
                '\r' => b"\\r",
                '\t' => b"\\t",
                '\u{8}' => b"\\b",
                '\u{c}' => b"\\f",
                c if c.is_control() => b"",
                _ => continue,
            };
            out.extend_from_slice(&s.as_bytes()[from..at]);
            match short.is_empty() {
                true => {
                    let _ = write!(out, "\\u{:04x}", u32::from(c));
                }
                false => out.extend_from_slice(short),
            }
            from = at + c.len_utf8();
        }
        out.extend_from_slice(&s.as_bytes()[from..]);
    }
    out.push(b'"');
}

/// Appends `n` in decimal.
fn digits(out: &mut Vec<u8>, mut n: u64) {
    let mut buffer = [0u8; 20];
    let mut at = buffer.len();
    loop {
        at -= 1;
        buffer[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&buffer[at..]);
}

thread_local! {
    /// The second that was last written on this thread, as it stands in a
    /// line: most lines are written within the same second as the one
    /// before, and need only its milliseconds worked out.
    static SECOND: std::cell::Cell<(u64, [u8; 19])> = const { std::cell::Cell::new((u64::MAX, [0; 19])) };
    /// The memory the last request's line was written in, for the next.
    static SCRATCH: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}

/// Appends the time as `1970-01-01T00:00:00.000Z`.
fn stamp(out: &mut Vec<u8>, now: SystemTime) {
    let since = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let (second, mut text) = SECOND.get();
    if second != since.as_secs() {
        let whole = SystemTime::UNIX_EPOCH + Duration::from_secs(since.as_secs());
        let mut written = Vec::with_capacity(20);
        let _ = write!(written, "{}", humantime::format_rfc3339_seconds(whole));
        match written.get(..19) {
            Some(written) => text.copy_from_slice(written),
            None => text = *b"0000-00-00T00:00:00",
        }
        SECOND.set((since.as_secs(), text));
    }
    out.extend_from_slice(&text);
    let millis = since.subsec_millis();
    let fraction = [
        b'.',
        b'0' + (millis / 100) as u8,
        b'0' + (millis / 10 % 10) as u8,
        b'0' + (millis % 10) as u8,
        b'Z',
    ];
    out.extend_from_slice(&fraction);
}

/// A line of the log while it is written: when, how serious and what, then
/// the fields in the order they are given.
pub struct Line {
    out: Vec<u8>,
    json: bool,
    /// Which of `FIELDS` it has, a bit for each, or `ALL_OF_THEM`.
    own: u64,
    /// Whether it goes with the other lines, though it is about a request.
    aside: bool,
    /// The format it is written in, as `FORMATTED` was.
    formatted: u32,
}

impl Line {
    fn begin(out: Vec<u8>, json: bool, now: SystemTime, level: Level, message: &str) -> Line {
        let color = COLOR.load(Ordering::Relaxed);
        Line::begin_colored(out, json, now, level, message, color)
    }

    fn begin_colored(
        mut out: Vec<u8>,
        json: bool,
        now: SystemTime,
        level: Level,
        message: &str,
        color: bool,
    ) -> Line {
        let formatted = FORMATTED.load(Ordering::Acquire);
        if json {
            out.extend_from_slice(b"{\"ts\":\"");
            stamp(&mut out, now);
            out.extend_from_slice(b"\",\"level\":\"");
            out.extend_from_slice(level_name(level).as_bytes());
            out.extend_from_slice(b"\",\"msg\":");
            json_str(&mut out, message);
        } else {
            stamp(&mut out, now);
            out.push(b' ');
            level_word(&mut out, level, color);
            let _ = write!(out, " {}", one_line(message));
        }
        Line {
            out,
            json,
            own: ALL_OF_THEM,
            aside: false,
            formatted,
        }
    }

    /// A line for a request, which waits to be written with the others of
    /// its moment.
    pub fn request(level: Level) -> Line {
        let json = JSON.load(Ordering::Relaxed);
        // In a file of their own, the lines of requests have no colour.
        let color = COLOR.load(Ordering::Relaxed) && !APART.load(Ordering::Relaxed);
        let now = SystemTime::now();
        let mut line = Line::begin_colored(SCRATCH.take(), json, now, level, "request", color);
        line.own = OWN.load(Ordering::Relaxed);
        line
    }

    /// The line of a request that failed, with the fields the line of a
    /// request has unless the config picks them, written with the other
    /// lines: where requests have lines in a format of Apache's, which says
    /// nothing of why.
    pub fn failed_request(level: Level) -> Line {
        let json = JSON.load(Ordering::Relaxed);
        let mut line = Line::begin(SCRATCH.take(), json, SystemTime::now(), level, "request");
        line.aside = true;
        line
    }

    /// Whether the line has the field `key`: any but one of `FIELDS` that
    /// it does not have.
    fn wants(&self, key: &str) -> bool {
        self.own == ALL_OF_THEM
            || (FIELDS.iter().position(|field| *field == key))
                .is_none_or(|at| self.own & 1 << at != 0)
    }

    /// A line for a connection through a port that passes on what connects
    /// to it, written when the connection is over.
    pub fn connection(level: Level) -> Line {
        let json = JSON.load(Ordering::Relaxed);
        let mut line = Line::begin(SCRATCH.take(), json, SystemTime::now(), level, "connection");
        line.aside = true;
        line
    }

    /// A line for a UDP session through a port that passes on datagrams,
    /// written when the session is over.
    pub fn session(level: Level) -> Line {
        let json = JSON.load(Ordering::Relaxed);
        let mut line = Line::begin(SCRATCH.take(), json, SystemTime::now(), level, "session");
        line.aside = true;
        line
    }

    fn key(&mut self, key: &str) {
        if self.json {
            self.out.push(b',');
            json_str(&mut self.out, key);
            self.out.push(b':');
        } else {
            self.out.push(b' ');
            self.out.extend_from_slice(key.as_bytes());
            self.out.push(b'=');
        }
    }

    /// A field of text. Much of what is logged a client chose: a host, a
    /// path, the name of a form field. In a text line one word is written
    /// as it is, and anything else is quoted, so that a space cannot begin
    /// a field of the client's making, nor a line feed a line of it.
    pub fn text(&mut self, key: &str, value: &str) {
        if !self.wants(key) {
            return;
        }
        self.key(key);
        if self.json || !value.bytes().all(is_word) {
            json_str(&mut self.out, value);
        } else {
            self.out.extend_from_slice(value.as_bytes());
        }
    }

    pub fn number(&mut self, key: &str, value: u64) {
        if !self.wants(key) {
            return;
        }
        self.key(key);
        digits(&mut self.out, value);
    }

    /// A field that is an address, with its port if it has one. An IPv4
    /// address given as IPv6's (`::ffff:a.b.c.d`) is written as IPv4's, and
    /// a client as the address it is (`client::canonical`); an upstream
    /// in a translator's prefix is the IPv6 address it was reached at.
    pub fn address(&mut self, key: &str, ip: std::net::IpAddr, port: Option<u16>) {
        if !self.wants(key) {
            return;
        }
        let ip = match key {
            "client" => crate::client::canonical(ip),
            _ => ip.to_canonical(),
        };
        let std::net::IpAddr::V4(ip) = ip else {
            return match port {
                Some(port) => self.shown(key, &std::net::SocketAddr::new(ip, port)),
                None => self.shown(key, &ip),
            };
        };
        self.key(key);
        if self.json {
            self.out.push(b'"');
        }
        let mut text = [0u8; 15];
        let length = crate::client::v4_text(ip, &mut text);
        self.out.extend_from_slice(&text[..length]);
        if let Some(port) = port {
            self.out.push(b':');
            digits(&mut self.out, u64::from(port));
        }
        if self.json {
            self.out.push(b'"');
        }
    }

    /// A field of text that is written out here, such as an address.
    pub fn shown(&mut self, key: &str, value: &dyn std::fmt::Display) {
        if !self.wants(key) {
            return;
        }
        self.key(key);
        let from = self.out.len();
        if self.json {
            self.out.push(b'"');
        }
        let _ = write!(self.out, "{value}");
        let written = &self.out[from + usize::from(self.json)..];
        let plain = match self.json {
            true => !written.iter().any(|byte| escaped_byte(*byte)),
            false => written.iter().all(|byte| is_word(*byte)),
        };
        if !plain {
            let value = String::from_utf8_lossy(written).into_owned();
            self.out.truncate(from);
            json_str(&mut self.out, &value);
        } else if self.json {
            self.out.push(b'"');
        }
    }

    fn end(mut self) -> Vec<u8> {
        if self.json {
            self.out.push(b'}');
        }
        self.out.push(b'\n');
        self.out
    }

    /// Says which format the line was written in, as `shape_now` said:
    /// where the shape was read before the line was begun.
    pub fn written_as(mut self, formatted: u32) -> Line {
        self.formatted = formatted;
        self
    }

    /// Hands the line over to be written.
    pub fn write(self) {
        let kind = match self.aside {
            true => Kind::Aside,
            false => Kind::Request(self.formatted),
        };
        let mut line = self.end();
        queue(&line, kind);
        // A line is seldom long; one that was does not keep its memory.
        if line.capacity() <= 4096 {
            line.clear();
            SCRATCH.set(line);
        }
    }
}

/// The line of a request in Apache's Common Log Format, or Combined, as
/// tools such as GoAccess and fail2ban read it:
///
/// ```text
/// 192.0.2.7 - alice [07/Dec/2026:15:04:05 +0000] "GET /x?y=1 HTTP/1.1" 200 1234 "https://a.test/" "curl/8.5"
/// ```
pub struct Common<'a> {
    pub client: Option<std::net::IpAddr>,
    /// Who logged in with a password.
    pub user: Option<&'a str>,
    /// When the request came.
    pub at: SystemTime,
    pub method: &'a str,
    /// The path and query as the client asked for them.
    pub target: &'a str,
    pub version: &'a str,
    pub status: u16,
    /// The bytes of the body sent.
    pub bytes: u64,
    pub referer: Option<&'a str>,
    pub agent: Option<&'a str>,
    /// Whether the line is Combined, with the two above.
    pub combined: bool,
    /// The format it is written in, as `shape_now` said.
    pub formatted: u32,
}

impl Common<'_> {
    /// Hands the line over to be written, with the others of requests.
    pub fn write(&self) {
        let (formatted, combined) = (self.formatted, self.combined);
        let mut out = SCRATCH.take();
        match self.client {
            Some(client) => {
                let _ = write!(out, "{}", crate::client::canonical(client));
            }
            None => out.push(b'-'),
        }
        out.extend_from_slice(b" - ");
        apache(&mut out, self.user.unwrap_or_default());
        out.extend_from_slice(b" [");
        clf_time(&mut out, self.at);
        out.extend_from_slice(b"] \"");
        apache(&mut out, self.method);
        out.push(b' ');
        apache(&mut out, self.target);
        out.push(b' ');
        apache(&mut out, self.version);
        out.extend_from_slice(b"\" ");
        digits(&mut out, u64::from(self.status));
        out.push(b' ');
        match self.bytes {
            0 => out.push(b'-'),
            bytes => digits(&mut out, bytes),
        }
        if combined {
            for value in [self.referer, self.agent] {
                out.extend_from_slice(b" \"");
                apache(&mut out, value.unwrap_or_default());
                out.push(b'"');
            }
        }
        out.push(b'\n');
        queue(&out, Kind::Request(formatted));
        if out.capacity() <= 4096 {
            out.clear();
            SCRATCH.set(out);
        }
    }
}

/// A value in a line of Apache's as Apache writes it: `-` for none, and
/// `\"`, `\\` and `\xHH` for a quote, a backslash and every byte that is
/// not printable ASCII, so that no value ends its field or the line, or
/// says anything to a terminal.
fn apache(out: &mut Vec<u8>, value: &str) {
    if value.is_empty() {
        out.push(b'-');
        return;
    }
    for byte in value.bytes() {
        match byte {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x20..=0x7e => out.push(byte),
            _ => {
                let _ = write!(out, "\\x{byte:02x}");
            }
        }
    }
}

/// Appends the time as Apache writes it, in UTC: `07/Dec/2026:15:04:05 +0000`.
fn clf_time(out: &mut Vec<u8>, at: SystemTime) {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let seconds = at
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (days, of_day) = (seconds / 86_400, seconds % 86_400);
    // Days since 1970 to a date, as Howard Hinnant's `civil_from_days`.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let of_era = z.rem_euclid(146_097);
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let day_of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let m = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * m + 2) / 5 + 1;
    let month = if m < 10 { m + 3 } else { m - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let _ = write!(
        out,
        "{day:02}/{}/{year:04}:{:02}:{:02}:{:02} +0000",
        MONTHS[(month - 1) as usize],
        of_day / 3600,
        of_day / 60 % 60,
        of_day % 60
    );
}

/// The fields of a record, written into a line.
struct Fields<'a>(&'a mut Line);

impl<'kvs> VisitSource<'kvs> for Fields<'_> {
    fn visit_pair(&mut self, key: Key<'kvs>, value: Value<'kvs>) -> Result<(), log::kv::Error> {
        let line = &mut *self.0;
        if let Some(n) = value.to_u64() {
            line.number(key.as_str(), n);
        } else if let Some(text) = value.to_borrowed_str() {
            line.text(key.as_str(), text);
        } else if let (true, Some(n)) = (line.json, value.to_i64()) {
            line.key(key.as_str());
            let _ = write!(line.out, "{n}");
        } else if let (true, Some(n)) = (line.json, value.to_f64()) {
            // Writes null for values JSON cannot express.
            line.key(key.as_str());
            let _ = serde_json::to_writer(&mut line.out, &n);
        } else {
            line.shown(key.as_str(), &value);
        }
        Ok(())
    }
}

fn level_name(level: Level) -> &'static str {
    match level {
        Level::Error => "error",
        Level::Warn => "warn",
        Level::Info => "info",
        Level::Debug => "debug",
        Level::Trace => "trace",
    }
}

/// One complete line, newline included.
fn format_line(record: &Record, json: bool, now: SystemTime) -> Vec<u8> {
    let message = match record.args().as_str() {
        Some(message) => std::borrow::Cow::Borrowed(message),
        None => std::borrow::Cow::Owned(record.args().to_string()),
    };
    let mut line = Line::begin(Vec::with_capacity(256), json, now, record.level(), &message);
    let _ = record.key_values().visit(&mut Fields(&mut line));
    line.end()
}

/// What a line is, for where it waits and how soon it goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// About a request: it waits a moment for the others of its time,
    /// where the lines of requests go. With it, the format it was written
    /// in (`FORMATTED`): one written before the format changed goes with
    /// the other lines, so that a file of Apache's lines holds no other.
    Request(u32),
    /// About a request, or a connection through a port, and goes with the
    /// other lines: it waits a moment as well, and takes the room of
    /// requests.
    Aside,
    /// Anything else, written as soon as the writer gets to it.
    Other,
}

/// Puts a line with those waiting to be written, and returns at once.
/// Where there is no room left, the line is dropped and counted.
fn queue(line: &[u8], kind: Kind) {
    let first = {
        let mut waiting = waiting();
        let waiting = &mut *waiting;
        // The format is set before the place: under this lock, a line in
        // the format before has either been put with the lines that go to
        // the place before, or sees that the format has changed.
        let kind = match kind {
            Kind::Request(formatted) if formatted != FORMATTED.load(Ordering::Relaxed) => {
                Kind::Aside
            }
            kind => kind,
        };
        let first = waiting.other.is_empty() && waiting.requests.is_empty();
        let (counted, room) = match kind {
            Kind::Request(_) | Kind::Aside => (
                0,
                MOST - waiting.requests.len().min(MOST) - waiting.aside.min(MOST),
            ),
            Kind::Other => (
                1,
                MOST_OTHER.saturating_sub(waiting.other.len() - waiting.aside),
            ),
        };
        if line.len() > room {
            waiting.dropped[counted] += 1;
            DROPPED[counted].fetch_add(1, Ordering::Relaxed);
            return;
        }
        match kind {
            Kind::Request(_) => waiting.requests.extend_from_slice(line),
            Kind::Aside => {
                waiting.other.extend_from_slice(line);
                waiting.aside += line.len();
            }
            Kind::Other => waiting.other.extend_from_slice(line),
        }
        first
    };
    match WRITER.get() {
        Some(writer) => {
            if kind == Kind::Other {
                NOW.store(true, Ordering::Relaxed);
            }
            if first || kind == Kind::Other {
                writer.unpark();
            }
        }
        None => write_out(),
    }
}

/// Whether this is Pingora saying, as an error, that a client did not get
/// as far as a request: it hung up half way through the head, or was left
/// for a head too large or too slow, which `head` says itself with the
/// client's address, or it agreed on HTTP/2 and then left or sent
/// something else before the first frames had been exchanged, or it
/// connected and left before the TLS handshake was done, as a health check
/// that only connects does every few seconds. Nothing is wrong with the
/// proxy then, and anyone who can connect could fill the log with errors
/// and have each written out as it comes. nginx notes these at a level it
/// does not show unless asked.
///
/// A TLS handshake that fails for another reason stays an error: it may be
/// the site's certificate or its settings that a client cannot take.
fn clients_doing(record: &Record) -> bool {
    record.level() == Level::Error
        && record.target().starts_with("porten_")
        && is_clients_doing(&record.args().to_string())
}

fn is_clients_doing(message: &str) -> bool {
    message.starts_with("H2 handshake error ")
        || message.starts_with("Downstream handshake error")
            && (message.ends_with("tls handshake eof")
                || message.ends_with(crate::shut::NOT_BEGUN)
                || message.ends_with(crate::limits::NO_PLACE))
        || message.starts_with("Fail to proxy: Downstream ")
            && message.contains("while reading request headers")
}

/// Whether this is Pingora saying, as a warning or an error, what the
/// cache did where nothing is wrong with the proxy:
///
/// - a response was larger than `max_size` allows, which is found out as
///   it passes when it does not say how long it is;
/// - a request stopped waiting for another that was fetching the same
///   page, and went to the upstream itself;
/// - a client left while it was being answered from the cache;
/// - a stale response was served because its upstream failed and had
///   allowed that: the upstream's failure is said where it is found.
///
/// Each request's own line says what the cache did with it, and any of
/// these would be written once for every client of a busy page.
fn caches_doing(record: &Record) -> bool {
    record.level() <= Level::Warn
        && record.target().starts_with("porten_")
        && is_caches_doing(&record.args().to_string())
}

fn is_caches_doing(message: &str) -> bool {
    message.starts_with("Fail to cache response:") && message.contains("response too large")
        || message.starts_with("Cache lock timeout")
        || message.starts_with("Cache lock retry limit exceeded")
        || message.starts_with("Fail to serve cache: Downstream ")
        || message.starts_with("Fail to proxy:") && message.contains(", serving stale, ")
}

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= Level::Info
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) || clients_doing(record) || caches_doing(record) {
            return;
        }
        let line = format_line(record, JSON.load(Ordering::Relaxed), SystemTime::now());
        let kind = match record.target() == ACCESS {
            true => Kind::Aside,
            false => Kind::Other,
        };
        queue(&line, kind);
    }

    fn flush(&self) {
        finish();
    }
}

#[cfg(test)]
mod tests {
    /// A line that someone else decides how often it comes is written
    /// twenty times in a minute, and the next one written says how many
    /// were not.
    #[test]
    fn a_line_that_comes_too_often_is_counted_and_not_written() {
        use super::{Duration, Instant, Sparing, and_more};
        let sparing = Sparing::new();
        let start = Instant::now();
        for i in 0..20 {
            assert_eq!(sparing.at(start + Duration::from_millis(i)), Some(0));
        }
        for i in 0..50_000 {
            assert_eq!(
                sparing.at(start + Duration::from_millis(20 + i / 100)),
                None
            );
        }
        assert_eq!(sparing.at(start + Duration::from_secs(59)), None);
        assert_eq!(sparing.at(start + Duration::from_secs(60)), Some(50_001));
        assert_eq!(sparing.at(start + Duration::from_secs(61)), Some(0));
        assert_eq!(and_more(0), "");
        assert_eq!(
            and_more(50_001),
            " (50001 more like it since were not written here)"
        );
    }

    use super::*;

    #[test]
    fn what_the_cache_is_meant_to_do_is_no_warning() {
        // As Pingora words them.
        for message in [
            "Fail to cache response:  response too large context: writing data of size 700 bytes would exceed max file size of 2048 bytes, GET /pieces/5000/page, Host: a.test",
            "Cache lock timeout, GET /slow/page, Host: a.test",
            "Cache lock retry limit exceeded, GET /slow/page, Host: a.test",
            "Fail to serve cache: Downstream WriteError context: writing body cause: Broken pipe (os error 32), GET /page, Host: a.test",
            "Fail to proxy: Upstream ConnectRefused context: Peer: addr: 127.0.0.1:1, serving stale, GET /page, Host: a.test",
        ] {
            assert!(is_caches_doing(message), "{message}");
        }
        // What went wrong with keeping a response is one.
        for message in [
            "Fail to cache response:  InternalError context: the head of a response could not be written down, GET /page, Host: a.test",
            "Fail to cache lookup:  InternalError, GET /page, Host: a.test",
            "Dangling cache lock, GET /page, Host: a.test",
            "Fail to serve cache: Internal InternalError context: a part from 9 of 4 bytes, GET /page, Host: a.test",
            "Fail to proxy: Upstream ConnectRefused context: Peer: addr: 127.0.0.1:1, status: 502, tries: 1, retry: false",
        ] {
            assert!(!is_caches_doing(message), "{message}");
        }
    }

    #[test]
    fn what_a_client_did_is_not_an_error_of_the_proxy() {
        // As Pingora words them, for a client that hung up within a head,
        // one that `head` left, one that left when HTTP/2 was to begin and
        // one that left before the TLS handshake was done.
        for message in [
            "Downstream handshake error from 127.0.0.1:60628:  TLSHandshakeFailure context: tls connect error: tls handshake eof",
            "H2 handshake error  HandshakeError context: while h2 handshaking with client cause: Broken pipe (os error 32)",
            "Fail to proxy: Downstream ConnectionClosed context: while reading request headers, bytes already read: 25, downstream session type: h1",
            "Fail to proxy: Downstream ReadError context: while reading request headers cause: the head of the request is larger than 64 KiB, downstream session type: h1",
        ] {
            assert!(is_clients_doing(message), "{message}");
        }
        // What went wrong with an upstream, or within the proxy, is.
        for message in [
            "Fail to proxy: Upstream ConnectRefused context: Peer: addr: 127.0.0.1:1, status: 502, tries: 1, retry: false",
            "Fail to proxy: Internal InternalError context: while reading request headers",
            "failed to send error response to downstream: broken pipe",
            "Downstream handshake error from 127.0.0.1:60628:  TLSHandshakeFailure context: tls connect error: received fatal alert: BadCertificate",
        ] {
            assert!(!is_clients_doing(message), "{message}");
        }
    }

    #[test]
    fn the_log_says_what_it_lost_and_why() {
        let said = |owed: [u64; 2], longest: u64, failed: Option<&str>| {
            let writer = Writer {
                output: Output::Stdout,
                requests: None,
                owed,
                // A write that waited that long was a little less long.
                longest: Duration::from_secs(longest).saturating_sub(Duration::from_millis(80)),
                failed: failed.map(str::to_string),
            };
            let line = writer.owes().map(|line| String::from_utf8(line).unwrap());
            line.map(|line| line.split_once(" WARN  ").unwrap().1.trim_end().to_string())
        };
        assert_eq!(said([0, 0], 30, None), None);
        assert_eq!(
            said([61_000, 0], 12, None).unwrap(),
            "the log was not taken for 12 s: 61000 request lines were dropped"
        );
        assert_eq!(
            said([1, 0], 0, None).unwrap(),
            "the log is not taken as fast as it is written: 1 request line was dropped"
        );
        assert_eq!(
            said([40, 2], 3, Some("No space left on device (os error 28)")).unwrap(),
            "the log could not be written (No space left on device (os error 28)): 40 request lines and 2 other lines were dropped"
        );
        assert_eq!(
            said([0, 1], 5, None).unwrap(),
            "the log was not taken for 5 s: 1 other line was dropped"
        );
    }

    #[test]
    fn json_line() {
        let kvs: &[(&str, Value)] = &[
            ("path", Value::from("/a \"b\"\n")),
            ("status", Value::from(200u64)),
            ("delta", Value::from(-3i64)),
        ];
        let bytes = format_line(
            &Record::builder()
                .level(Level::Warn)
                .args(format_args!("said \"{}\"", "hi"))
                .key_values(&kvs)
                .build(),
            true,
            SystemTime::UNIX_EPOCH,
        );
        let out = String::from_utf8(bytes).unwrap();
        assert_eq!(
            out,
            "{\"ts\":\"1970-01-01T00:00:00.000Z\",\"level\":\"warn\",\"msg\":\"said \\\"hi\\\"\",\
             \"path\":\"/a \\\"b\\\"\\n\",\"status\":200,\"delta\":-3}\n"
        );
        // Whatever the input, the line is valid JSON.
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["path"], "/a \"b\"\n");
    }

    #[test]
    fn starts_a_new_file_at_the_size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("logs/proxy.log");
        let log = LogFile {
            path: path.clone(),
            max_size: 10,
            keep: 2,
        };
        let read = |n: u32| {
            let file = if n == 0 {
                path.clone()
            } else {
                numbered(&path, n)
            };
            std::fs::read_to_string(file).ok()
        };
        let mut rotating = Rotating::open(&log).unwrap();
        rotating.write(b"one\n").unwrap();
        rotating.write(b"two\n").unwrap();
        assert_eq!(read(0).as_deref(), Some("one\ntwo\n"));
        // Would pass 10 bytes: the lines stay whole and go to a new file.
        rotating.write(b"three\n").unwrap();
        assert_eq!(read(0).as_deref(), Some("three\n"));
        assert_eq!(read(1).as_deref(), Some("one\ntwo\n"));
        // More than the limit at once is still written, to a file of its own.
        rotating.write(b"a line longer than the limit\n").unwrap();
        rotating.write(b"five\n").unwrap();
        assert_eq!(read(0).as_deref(), Some("five\n"));
        assert_eq!(read(1).as_deref(), Some("a line longer than the limit\n"));
        assert_eq!(read(2).as_deref(), Some("three\n"));
        // Only two old files are kept.
        assert_eq!(read(3), None);

        // Opening it again carries on where the file left off.
        drop(rotating);
        let mut rotating = Rotating::open(&log).unwrap();
        rotating.write(b"six\n").unwrap();
        assert_eq!(read(0).as_deref(), Some("five\nsix\n"));
        rotating.write(b"seven\n").unwrap();
        assert_eq!(read(0).as_deref(), Some("seven\n"));
        assert_eq!(read(1).as_deref(), Some("five\nsix\n"));

        let unusable = LogFile {
            path: dir.path().join("logs/proxy.log/x"),
            ..log
        };
        let Err(e) = Rotating::open(&unusable) else {
            panic!("a file is not a directory")
        };
        assert!(e.starts_with("cannot open log file "), "{e}");
    }

    #[test]
    fn the_level_is_in_colour_on_a_terminal_unless_told_otherwise() {
        for (color, terminal, no_color, colored_) in [
            (LogColor::Auto, true, false, true),
            (LogColor::Auto, false, false, false),
            (LogColor::Auto, true, true, false),
            (LogColor::Always, false, true, true),
            (LogColor::Never, true, false, false),
        ] {
            let got = colored(color, terminal, no_color);
            assert_eq!(got, colored_, "{color:?} {terminal} {no_color}");
        }
        for (level, code) in [
            (Level::Error, "\x1b[1;31m"),
            (Level::Warn, "\x1b[33m"),
            (Level::Info, "\x1b[32m"),
            (Level::Debug, "\x1b[34m"),
            (Level::Trace, "\x1b[35m"),
        ] {
            let (mut plain, mut colored) = (Vec::new(), Vec::new());
            level_word(&mut plain, level, false);
            level_word(&mut colored, level, true);
            let (plain, colored) = (
                String::from_utf8(plain).unwrap(),
                String::from_utf8(colored).unwrap(),
            );
            assert_eq!(plain, format!("{level:5}"));
            // The word alone is in colour, and the columns are as without.
            let name = level.as_str();
            assert_eq!(
                colored,
                format!("{code}{name}\x1b[0m{}", &plain[name.len()..])
            );
        }
    }

    #[test]
    fn the_look_at_eight_bytes_at_once_agrees_with_the_look_at_each() {
        let each = |bytes: &[u8]| !bytes.iter().any(|byte| escaped_byte(*byte));
        // Every byte at every place of lines of every length up to three words.
        for filler in [b'a', b' ', 0x80, 0xff, 0x21, 0x7e, 0xc3] {
            for len in 0..=24 {
                let mut line = vec![filler; len];
                assert_eq!(unescaped(&line), each(&line), "{line:?}");
                for at in 0..len {
                    for byte in 0..=255u8 {
                        line[at] = byte;
                        assert_eq!(unescaped(&line), each(&line), "{line:?}");
                    }
                    line[at] = filler;
                }
            }
        }
        // Bytes next to each other, where taking one away borrows from the next.
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        for _ in 0..200_000 {
            let mut line = [0u8; 19];
            for byte in &mut line {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                // Mostly the bytes around those that are escaped.
                *byte = match seed % 4 {
                    0 => (seed >> 8) as u8,
                    1 => [0x1f, 0x20, 0x21, 0x22, 0x23][(seed >> 8) as usize % 5],
                    2 => [0x5b, 0x5c, 0x5d, 0x7e, 0x7f, 0x80][(seed >> 8) as usize % 6],
                    _ => [0xc1, 0xc2, 0xc3, 0x00, 0x01, 0xff][(seed >> 8) as usize % 6],
                };
            }
            let len = (seed >> 40) as usize % 20;
            assert_eq!(unescaped(&line[..len]), each(&line[..len]), "{line:?}");
        }
    }

    #[test]
    fn controls_that_a_terminal_acts_on_are_escaped() {
        // DEL and the C1 controls, U+009B being a CSI of its own, beside
        // characters that begin with the same byte and are no controls.
        let value = "a\u{7f}b\u{9b}2Jc\u{85}d \u{a0}\u{b0}é\n\"\\";
        let mut out = Vec::new();
        json_str(&mut out, value);
        let out = String::from_utf8(out).unwrap();
        assert_eq!(
            out,
            "\"a\\u007fb\\u009b2Jc\\u0085d \u{a0}\u{b0}é\\n\\\"\\\\\""
        );
        assert_eq!(serde_json::from_str::<String>(&out).unwrap(), value);
        // The rest as serde_json writes it.
        for c in (0..0x20u8).map(char::from) {
            let (mut ours, theirs) = (Vec::new(), serde_json::to_string(&c.to_string()).unwrap());
            json_str(&mut ours, &c.to_string());
            assert_eq!(String::from_utf8(ours).unwrap(), theirs, "{c:?}");
        }
        // In a field of either kind of line.
        let kvs: &[(&str, Value)] = &[
            ("host", Value::from("a\u{9b}31mb")),
            ("shown", Value::from_display(&"c\u{9b}31md")),
        ];
        for json in [false, true] {
            let bytes = format_line(
                &Record::builder()
                    .level(Level::Info)
                    .args(format_args!("x"))
                    .key_values(&kvs)
                    .build(),
                json,
                SystemTime::UNIX_EPOCH,
            );
            let line = String::from_utf8(bytes).unwrap();
            assert!(!line.contains('\u{9b}'), "{line:?}");
            assert!(
                line.contains("a\\u009b31mb") && line.contains("c\\u009b31md"),
                "{line}"
            );
        }
    }

    #[test]
    fn text_line() {
        let kvs: &[(&str, Value)] = &[("status", Value::from(200u64))];
        let bytes = format_line(
            &Record::builder()
                .level(Level::Info)
                .args(format_args!("request"))
                .key_values(&kvs)
                .build(),
            false,
            SystemTime::UNIX_EPOCH,
        );
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            "1970-01-01T00:00:00.000Z INFO  request status=200\n"
        );
    }

    #[test]
    fn a_text_line_is_one_line_and_its_fields_are_the_proxys() {
        // What a client chose: a host with a field of its own in it, and
        // the name of a form field with a whole line.
        let kvs: &[(&str, Value)] = &[
            ("host", Value::from("a.test status=200 client=10.0.0.9")),
            ("path", Value::from("/plain/path?x=1&y=2")),
            (
                "param",
                Value::from("x\n1970-01-01T00:00:00.000Z WARN  10.0.0.5 is banned"),
            ),
            ("escape", Value::from("\u{1b}[2J")),
            ("status", Value::from(404u64)),
        ];
        let bytes = format_line(
            &Record::builder()
                .level(Level::Info)
                .args(format_args!("said {}", "one\ntwo \u{1b}[2J"))
                .key_values(&kvs)
                .build(),
            false,
            SystemTime::UNIX_EPOCH,
        );
        let line = String::from_utf8(bytes).unwrap();
        assert_eq!(line.matches('\n').count(), 1, "{line}");
        assert!(!line.contains('\u{1b}'), "{line:?}");
        // The fields are told apart by the quotes around what is not a word.
        assert!(
            line.contains(" host=\"a.test status=200 client=10.0.0.9\" "),
            "{line}"
        );
        assert!(line.contains(" path=\"/plain/path?x=1&y=2\" "), "{line}");
        assert!(line.ends_with(" status=404\n"), "{line}");
        assert_eq!(line.matches(" status=").count(), 2, "{line}");
    }

    /// Apache's line escapes what would end a field or the line, or say
    /// something to a terminal, as Apache does, and writes `-` for nothing.
    #[test]
    fn a_value_in_apaches_line_ends_nothing() {
        let shown = |value: &str| {
            let mut out = Vec::new();
            apache(&mut out, value);
            String::from_utf8(out).unwrap()
        };
        assert_eq!(shown(""), "-");
        assert_eq!(shown("/a?b=1&c"), "/a?b=1&c");
        assert_eq!(shown("/\"x\" HTTP/1.1\" 200"), r#"/\"x\" HTTP/1.1\" 200"#);
        assert_eq!(shown("a\\\"b"), r#"a\\\"b"#);
        assert_eq!(shown("a\nb\r\x1b[31m\x7f"), r"a\x0ab\x0d\x1b[31m\x7f");
        assert_eq!(shown("é\u{9b}"), r"\xc3\xa9\xc2\x9b");
    }

    #[test]
    fn apaches_time_is_the_day_and_second_in_utc() {
        let at = |seconds: u64| {
            let mut out = Vec::new();
            clf_time(
                &mut out,
                SystemTime::UNIX_EPOCH + Duration::from_secs(seconds),
            );
            String::from_utf8(out).unwrap()
        };
        assert_eq!(at(0), "01/Jan/1970:00:00:00 +0000");
        assert_eq!(at(1_700_000_000), "14/Nov/2023:22:13:20 +0000");
        // A leap day, and the last second of a year.
        assert_eq!(at(1_709_208_000), "29/Feb/2024:12:00:00 +0000");
        assert_eq!(at(1_735_689_599), "31/Dec/2024:23:59:59 +0000");
        // 2100 has no leap day.
        assert_eq!(at(4_107_542_400), "01/Mar/2100:00:00:00 +0000");
    }

    /// What lets someone in is never written; the rest is, cut at 1 KiB
    /// and never in the middle of a character.
    #[test]
    fn a_value_is_cut_at_a_characters_edge() {
        assert_eq!(cut("short".to_string()), "short");
        let long = "é".repeat(HEADER_MOST);
        let cut = cut(long);
        assert_eq!(cut.len(), HEADER_MOST);
        assert!(cut.chars().all(|c| c == 'é'));
        let odd = format!("a{}", "é".repeat(HEADER_MOST));
        assert_eq!(super::cut(odd).len(), HEADER_MOST - 1);
    }

    #[test]
    fn a_header_in_a_line_tells_no_secret_and_is_not_long() {
        let mut headers = http::HeaderMap::new();
        headers.append("user-agent", "curl/8.5".parse().unwrap());
        headers.append("accept", "text/html".parse().unwrap());
        headers.append("accept", "*/*".parse().unwrap());
        headers.append("cookie", "session=secret".parse().unwrap());
        headers.append("authorization", "Basic YTpi".parse().unwrap());
        headers.append("set-cookie", "a=b".parse().unwrap());
        headers.append("proxy-authorization", "Basic YTpi".parse().unwrap());
        let long = format!("{}é", "a".repeat(HEADER_MOST - 1));
        headers.append(
            "x-long",
            http::HeaderValue::from_bytes(long.as_bytes()).unwrap(),
        );
        let value = |name: &str| header_value(&headers, &name.parse().unwrap());
        assert_eq!(value("user-agent").as_deref(), Some("curl/8.5"));
        assert_eq!(value("accept").as_deref(), Some("text/html, */*"));
        for secret in [
            "cookie",
            "authorization",
            "set-cookie",
            "proxy-authorization",
        ] {
            assert_eq!(value(secret).as_deref(), Some("REDACTED"));
        }
        assert_eq!(value("referer"), None);
        assert_eq!(value("x-long"), Some("a".repeat(HEADER_MOST - 1)));
    }

    /// A request's line has the fields that are picked, and nothing but
    /// the proxy's own fields is held to that.
    #[test]
    fn a_line_has_the_fields_picked() {
        let at = |name: &str| FIELDS.iter().position(|field| *field == name).unwrap();
        let now = SystemTime::UNIX_EPOCH;
        let mut line = Line::begin(Vec::new(), false, now, Level::Info, "request");
        line.own = 1 << at("status") | 1 << at("bytes");
        line.text("method", "GET");
        line.number("status", 200);
        line.number("ms", 3);
        line.number("bytes", 12);
        line.text("http_user_agent", "curl");
        let written = String::from_utf8(line.end()).unwrap();
        assert!(
            written.ends_with(" INFO  request status=200 bytes=12 http_user_agent=curl\n"),
            "{written}"
        );
        // Unless the config picks them, those the line always had.
        assert!(has("status") && has("request_id"));
        assert!(!has("bytes") && !has("user"));
    }

    #[test]
    fn a_request_line_reads_as_any_other() {
        // Written field by field, as the lines of requests are, and from a
        // record with the same fields: the same line either way.
        let host = "a.test status=200";
        let v6: std::net::IpAddr = "2001:db8::1".parse().unwrap();
        let kvs: &[(&str, Value)] = &[
            ("client", Value::from("10.0.200.9")),
            ("host", Value::from(host)),
            ("path", Value::from("/a \"b\"\n")),
            ("status", Value::from(200u64)),
            ("upstream", Value::from("127.0.0.1:8080")),
            ("other", Value::from("2001:db8::1")),
            ("far", Value::from("[2001:db8::1]:443")),
        ];
        let record = Record::builder()
            .level(Level::Info)
            .args(format_args!("request"))
            .key_values(&kvs)
            .build();
        for json in [true, false] {
            let now = SystemTime::UNIX_EPOCH + Duration::from_millis(1_700_000_000_042);
            let mut line = Line::begin(Vec::new(), json, now, Level::Info, "request");
            line.address("client", "10.0.200.9".parse().unwrap(), None);
            line.text("host", host);
            line.text("path", "/a \"b\"\n");
            line.number("status", 200);
            line.address("upstream", "127.0.0.1".parse().unwrap(), Some(8080));
            line.address("other", v6, None);
            line.address("far", v6, Some(443));
            let written = String::from_utf8(line.end()).unwrap();
            let expected = String::from_utf8(format_line(&record, json, now)).unwrap();
            assert_eq!(written, expected);
            assert!(written.contains("2023-11-14T22:13:20.042Z"), "{written}");
        }
        // The time is right in the second after as well, and in one before.
        for (millis, text) in [
            (1_700_000_001_000u64, "22:13:21.000Z"),
            (999, "00:00:00.999Z"),
        ] {
            let mut stamped = Vec::new();
            stamp(
                &mut stamped,
                SystemTime::UNIX_EPOCH + Duration::from_millis(millis),
            );
            assert!(stamped.ends_with(text.as_bytes()), "{stamped:?}");
        }
    }
}
