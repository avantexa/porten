//! Applies a new configuration to the running proxy. A reload is all or
//! nothing: if anything about the new config is unusable, the old one keeps
//! running untouched.

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use porten_base::server::ShutdownWatch;
use porten_base::services::background::BackgroundService;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::signal::unix::{SignalKind, signal};

use crate::config::Config;
use crate::logger;
use crate::provider::ConfigProvider;
use crate::sockets;
use crate::state::{Runtime, State};

/// How long a client of the control socket has to say what it wants.
const PATIENCE: Duration = Duration::from_secs(2);

/// How many connections to the control socket may be on their way to
/// saying what they want at once. The one that has waited longest is let
/// go for one more: a command is there when its connection is, and each
/// has looked for its own before another is let in, so one that still
/// waits is one that said nothing. One that was heard is never let go.
const ASKING: usize = 32;

/// What a connection to the control socket asked.
struct Asked {
    stream: UnixStream,
    command: String,
    /// The line that proves whoever asks has the hand-over key, if one came.
    proof: Option<String>,
}

/// Reads what a connection to the control socket asks: a command is a
/// word, and is there when the connection is, so one that says nothing, or
/// never stops, is let go. One that only looked whether somebody answers,
/// and closed, asked nothing.
async fn heard(mut stream: UnixStream) -> Option<Asked> {
    let mut line = String::new();
    // The longest is a proxy that asks to take over and says which pod
    // it is.
    let mut read = BufReader::new((&mut stream).take(crate::takeover::LONGEST));
    // One wait for all of it, the line that proves the key too.
    let until = tokio::time::Instant::now() + PATIENCE;
    let first = tokio::time::timeout_at(until, read.read_line(&mut line));
    match first.await {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return None,
        Ok(Ok(_)) => {}
    }
    // Where a hand-over key is set, a command comes after a line that
    // proves whoever sends it has the key.
    let mut proof = None;
    if line.starts_with(crate::handover_key::WORD) {
        proof = Some(line.trim().to_string());
        line.clear();
        let next = tokio::time::timeout_at(until, read.read_line(&mut line));
        if !matches!(next.await, Ok(Ok(_))) {
            return None;
        }
    }
    let command = line.trim().to_string();
    Some(Asked {
        stream,
        command,
        proof,
    })
}

/// The lines about commands that were refused: whoever can reach the
/// control socket decides how many there are.
static REFUSED: logger::Sparing = logger::Sparing::new();

/// How often the proxy looks whether its control socket is still there.
const LOOK_AT_THE_SOCKET: Duration = Duration::from_secs(2);

/// The socket that the commands for a running proxy talk to: `reload`,
/// `show-config`, `security` and `unban`. Only the proxy's own user can
/// open it, which is all the login there is: who may ask is who the system
/// lets at the file, not where a request seems to come from. It is kept
/// with the proxy's other sockets, see `crate::sockets`.
fn control_socket(config: &Config) -> PathBuf {
    sockets::place(&config.global.storage).join(sockets::CONTROL)
}

/// Settings that are fixed when the process starts.
fn needs_restart(old: &Config, new: &Config) -> Option<&'static str> {
    let (a, b) = (&old.global, &new.global);
    if old.listeners() != new.listeners()
        || old.tcp_ports() != new.tcp_ports()
        || old.udp_ports() != new.udp_ports()
        || a.bind != b.bind
    {
        Some("the listening addresses changed")
    } else if a.admin != b.admin {
        Some("the admin address changed")
    } else if a.storage != b.storage || a.storage_kind != b.storage_kind {
        Some("the storage changed")
    } else if a.grace_period != b.grace_period {
        Some("the grace period changed")
    } else if a.idle_timeout != b.idle_timeout {
        Some("the idle timeout changed")
    } else if a.http3 != b.http3 {
        Some("HTTP/3 was turned on or off")
    } else if a.replicas != b.replicas {
        Some("replicas changed")
    } else if a.handover_key != b.handover_key {
        Some("the hand-over key changed")
    } else if (a.tls12, a.tls13, &a.tls_ciphers, &a.tls_curves)
        != (b.tls12, b.tls13, &b.tls_ciphers, &b.tls_curves)
    {
        Some("the TLS versions, cipher suites or key exchanges offered changed")
    } else {
        None
    }
}

pub struct Reloader {
    pub state: Arc<State>,
    pub provider: Arc<dyn ConfigProvider>,
    /// One reload at a time.
    lock: tokio::sync::Mutex<()>,
    /// The control socket, until the service takes it to answer on.
    control: std::sync::Mutex<Option<std::os::unix::net::UnixListener>>,
    /// How many reloads have been begun, by whatever: the wait for a change
    /// that began before one waits on what was loaded before.
    reloads: std::sync::atomic::AtomicU64,
    /// What takes SIGHUP until the reloader listens for it.
    early: std::sync::Mutex<Option<(signal_hook::SigId, Arc<std::sync::atomic::AtomicBool>)>>,
}

impl Reloader {
    /// Opens the control socket right away, as the ports are bound when the
    /// proxy starts and not when it gets round to them: make this before
    /// any port is bound, and whoever finds the proxy listening finds its
    /// commands answered too.
    pub fn new(state: Arc<State>, provider: Arc<dyn ConfigProvider>) -> Self {
        // Before the control socket is there to be found.
        let early = std::sync::Mutex::new(hangup_noted());
        let control = listen(&state.runtime.load().config);
        Self {
            state,
            provider,
            lock: tokio::sync::Mutex::new(()),
            control: std::sync::Mutex::new(control),
            reloads: std::sync::atomic::AtomicU64::new(0),
            early,
        }
    }

    pub async fn reload(&self) -> Result<(), String> {
        let _guard = self.lock.lock().await;
        let config = self.provider.load().await?;
        let current = self.state.runtime.load_full();
        let remember = || *self.state.source.lock().unwrap() = self.provider.source();
        // The files of the upstreams' tls blocks: where they say something
        // new, the routes are built again, as for a config that changed.
        let upstream_tls = crate::upstream_tls::load(&config)?;
        // The databases of addresses, whose files may have changed too.
        let geo = crate::geo::load(&config)?;
        if config == current.config && !upstream_tls.changed() {
            // The same in effect, though the text may differ.
            remember();
            // Still re-read manual certificates, and what clients'
            // certificates are held to: their files may have changed.
            let authorities = crate::client_cert::load(&config)?;
            if let Some(reason) = authorities.needs_restart() {
                return Err(format!("{reason}; restart to apply the new files"));
            }
            // And the pages, whose files may have changed too.
            current.pages.store(Arc::new(crate::pages::load(&config)?));
            self.state
                .certs
                .apply(&config, self.state.storage.as_ref())
                .await?;
            authorities.publish();
            geo.publish();
            return Ok(());
        }
        if let Some(reason) = needs_restart(&current.config, &config) {
            return Err(format!("{reason}; restart to apply this config"));
        }
        let authorities = crate::client_cert::load(&config)?;
        if let Some(reason) = authorities.needs_restart() {
            return Err(format!("{reason}; restart to apply this config"));
        }
        let pages = crate::pages::load(&config)?;
        let output = logger::open(config.global.log_file.as_ref())?;
        let requests_output = logger::open_requests(
            config.global.access_log.as_ref(),
            config.global.log_file.as_ref(),
        )?;
        // Before anything of the new config is put to use: if the key of
        // the cookies cannot be had, nothing of it is.
        crate::sticky::ready(self.state.storage.as_ref(), &config).await?;
        self.state
            .certs
            .apply(&config, self.state.storage.as_ref())
            .await?;
        authorities.publish();
        upstream_tls.publish();
        geo.publish();
        // The format before the place: a line of a request in the format
        // before that comes once the place has changed goes with the other
        // lines (see `logger::queue`), not to the new place of requests'.
        // One in the new format may still go to the place before.
        // Lines on their way to a new place have no colour until it is
        // known whether that is a terminal.
        logger::without_color();
        let global = &config.global;
        crate::client::set_nat64(&global.nat64);
        porten_base::protocols::http::v1::keep_header_case(global.keep_header_case);
        logger::set_fields(global.log_fields.as_ref());
        logger::set_format(global.log);
        logger::set_output(output, requests_output);
        logger::set_color(global.log_color, global.log_file.is_none());
        self.state
            .runtime
            .store(Arc::new(Runtime::build(config, pages).await));
        remember();
        self.state.acme_wake.notify_one();
        Ok(())
    }

    /// `maintenance`: which sites can be taken down and which are;
    /// `maintenance on <site>` and `off <site>`: takes one down or brings
    /// it back, here and, through the storage, at the other replicas.
    async fn maintenance(&self, asked: &str) -> String {
        let runtime = self.state.runtime.load_full();
        let can: Vec<String> = (runtime.config.sites.iter())
            .filter(|site| site.maintenance.is_some())
            .map(crate::router::site_name)
            .collect();
        let (on, name) = match asked.split_once(' ') {
            None if asked.is_empty() => {
                let down = crate::pages::down_of(can.iter().map(String::as_str));
                let mut out = String::from("ok\n");
                for name in &can {
                    let state = if down.contains(name) {
                        "down for maintenance"
                    } else {
                        "up"
                    };
                    out.push_str(&format!("{name}: {state}\n"));
                }
                if can.is_empty() {
                    out.push_str("no site of the running config has maintenance\n");
                }
                return out;
            }
            Some(("on", name)) => (true, name),
            Some(("off", name)) => (false, name),
            _ => return "usage: maintenance [on | off <site>]".to_string(),
        };
        if !can.iter().any(|site| site == name) {
            return format!("no site called \"{name}\" has maintenance in the running config");
        }
        match crate::pages::set(self.state.storage.as_ref(), name, on).await {
            Ok(()) => {
                let now = if on {
                    "is down for maintenance"
                } else {
                    "is up again"
                };
                log::info!("{name} {now} (maintenance command)");
                format!("ok\n{name} {now}")
            }
            Err(e) => format!("cannot keep that {name} is down for maintenance: {e}"),
        }
    }

    /// Every reload goes through here.
    async fn reload_and_log(&self, trigger: &str) -> Result<(), String> {
        self.reloads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let result = self.reload().await;
        crate::metrics::reloaded(result.is_ok());
        match &result {
            Ok(()) => log::info!("config reloaded ({trigger})"),
            Err(e) => {
                log::error!("config not reloaded ({trigger}), still running the previous one: {e}")
            }
        }
        result
    }

    /// Answers one command: with `ok` and what was asked for after it, or
    /// with the reason it was refused.
    ///
    /// This runs where signals and file changes are waited for too. What
    /// was asked was read apart from there (`heard`), so that a connection
    /// that says nothing keeps no command waiting: five of them kept a
    /// probe of readiness waiting ten seconds, of the three it has (the
    /// second look at the review of 2026-12-13).
    async fn serve_control(&self, asked: Asked) {
        let Asked {
            mut stream,
            command,
            proof,
        } = asked;
        let command = command.as_str();
        if let Some(why) = crate::handover_key::command_refused(command, proof.as_deref()) {
            let word = command.split(' ').next().unwrap_or("");
            let word: String = word
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .take(16)
                .collect();
            if let Some(more) = REFUSED.now() {
                log::warn!(
                    "a command ({word}) came without the hand-over key, and was refused{}",
                    logger::and_more(more)
                );
            }
            say(stream, format!("{why}\n"));
            return;
        }
        // Without a key, a pod takes commands from its own container, and
        // from another pod only the question whether it is ready: the
        // config is not shown to any pod that sees the node's directory
        // and runs as this user, nor a ban lifted for it. One that asks
        // to take over is answered where that is done.
        if crate::takeover::refuses_command_from(&stream, command) {
            let word: String = (command.split(' ').next().unwrap_or(""))
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .take(16)
                .collect();
            if let Some(more) = REFUSED.now() {
                log::warn!(
                    "a command ({word}) came from another container, and was refused: this proxy has no hand-over key (handover_key){}",
                    logger::and_more(more)
                );
            }
            say(
                stream,
                format!("{}\n", crate::takeover::NO_KEY_FOR_COMMANDS),
            );
            return;
        }
        // A proxy that is to replace this one: it is given the listening
        // sockets, and the connection stays for what the two have to say.
        // The proxy that replaces this one is started here, and asks for
        // the sockets on this very socket: so this is not waited for where
        // the commands are answered.
        if command == "upgrade" {
            tokio::spawn(async move {
                let reply = match crate::upgrade::upgrade().await {
                    Ok(said) => format!("ok\n{said}"),
                    Err(e) => format!("{e}\n"),
                };
                write_slowly(&mut stream, &reply).await;
            });
            return;
        }
        if let Some(asked) = command.strip_prefix("takeover ") {
            let control = control_socket(&self.state.runtime.load().config);
            let sockets = control.parent().unwrap_or(std::path::Path::new("."));
            return crate::takeover::hand_over(stream, asked, sockets).await;
        }
        let reply = match command.split_once(' ').unwrap_or((command, "")) {
            ("reload", "") => match self.reload_and_log("reload command").await {
                Ok(()) => "ok".to_string(),
                Err(e) => e,
            },
            // Whether this proxy is to be sent clients: as `/readyz`, and
            // not once it has handed its work to another.
            ("ready", "") => match crate::admin::not_ready(&self.state) {
                _ if crate::takeover::handed_over() => "it has handed over to another proxy".into(),
                Some(why) => why.to_string(),
                None => "ok\nready".to_string(),
            },
            // Asked from the pod this proxy took over from: that one has the
            // same address as this one, which serves it, and is ready while
            // this one is. Said only to the pod that it was.
            ("ready", pod) => match crate::admin::not_ready(&self.state) {
                // Held, and told why: the probe's words are what `kubectl
                // describe pod` shows of a pod that is not ready.
                _ if crate::takeback::refuses(pod) => crate::takeback::held(),
                _ if !crate::takeover::took_over_from(pod) => format!(
                    "the proxy that answers is in another container, and did not take over from this {}",
                    crate::container::word()
                ),
                _ if crate::takeover::handed_over() => "it has handed over to another proxy".into(),
                Some(why) => why.to_string(),
                None => format!(
                    "ok\nready: the proxy that took over from this {} serves its address",
                    crate::container::word()
                ),
            },
            ("config", "") => format!("ok\n{}", self.state.source.lock().unwrap()),
            ("security", "") => format!("ok\n{}", crate::security::report()),
            ("top", asked) => match crate::top::report(asked) {
                Ok(report) => format!("ok\n{report}"),
                Err(why) => why,
            },
            ("purge", "") => match crate::cache::get() {
                Some(cache) => {
                    let dropped = cache.purge();
                    log::info!("the cache was emptied of {dropped} responses (purge command)");
                    format!("ok\n{dropped} responses were dropped from the cache")
                }
                None => "no site of the running config has a cache".to_string(),
            },
            ("maintenance", asked) => self.maintenance(asked).await,
            ("unban", client) => match client.parse() {
                Ok(client) => match crate::security::unban(client) {
                    0 => "that client is not banned".to_string(),
                    _ => {
                        log::info!("the bans of {client} were lifted (unban command)");
                        "ok".to_string()
                    }
                },
                Err(_) => format!("\"{client}\" is not an address"),
            },
            _ => format!("unknown command \"{command}\""),
        };
        let end = if reply.ends_with('\n') { "" } else { "\n" };
        say(stream, format!("{reply}{end}"));
    }
}

/// Writes a command's answer, for as long as a command is waited for: this
/// runs where signals and file changes are waited for too, and one that
/// asks and never reads is not waited on either.
/// Writes a command's answer apart from where signals and file changes are
/// waited for, so that a client that reads slowly holds up nothing. The
/// wait is for each part: one that reads slowly, as one starved of time
/// can, is given all of a long answer, and one that stops reading is let go.
fn say(mut stream: UnixStream, said: String) {
    tokio::spawn(async move { write_slowly(&mut stream, &said).await });
}

async fn write_slowly(stream: &mut UnixStream, said: &str) {
    for part in said.as_bytes().chunks(64 * 1024) {
        let written = tokio::time::timeout(PATIENCE, stream.write_all(part)).await;
        if !matches!(written, Ok(Ok(()))) {
            return;
        }
    }
}

/// Where a proxy that takes over from another answers until that one has
/// stopped: beside the control socket, under a name of its own.
fn own_socket(config: &Config) -> PathBuf {
    let name = format!("porten-{}.sock", std::process::id());
    control_socket(config).with_file_name(name)
}

/// What a socket's file is, as the system knows it: for telling whether
/// the file at a path is still the one this proxy made.
fn identity(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path)
        .ok()
        .map(|is| (is.dev(), is.ino()))
}

/// Where this proxy's control socket is looked for, once it has one.
static CONTROL_AT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Whether this proxy's control socket was in its place when it started:
/// put there by the program this process was, see [`in_place`].
static IN_PLACE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Where this proxy answers until it serves: beside the control socket
/// when it takes over from another or starts beside one, in its place
/// otherwise, and when that is where it was put for it.
fn answers_at(config: &Config) -> PathBuf {
    let beside = crate::takeover::replacing() || crate::takeover::beside();
    match beside && !IN_PLACE.load(std::sync::atomic::Ordering::Relaxed) {
        true => own_socket(config),
        false => control_socket(config),
    }
}

/// A control socket of this process's where the proxy's is looked for,
/// from this moment, to be listened on by the program it is about to
/// become: for a proxy that takes the work back.
///
/// The file there is that of the proxy that took over and has ended, where
/// nobody answers. The program this one becomes put its own there only
/// once it served. Until then a proxy that looked for one found none: the
/// very one that had ended, started again in its container, which then
/// served beside this one, with what had just failed, where it is to serve
/// nothing (found by the review of 2026-12-15). Whoever asks now is kept
/// waiting, and answered once the program listens.
pub fn in_place() -> Option<std::os::unix::net::UnixListener> {
    let path = CONTROL_AT.get()?;
    let beside = path.with_file_name(format!("porten-{}-back.sock", std::process::id()));
    let _ = std::fs::remove_file(&beside);
    let made = privately(&beside).and_then(|listener| {
        std::fs::rename(&beside, path)?;
        Ok(listener)
    });
    match made {
        Ok(listener) => Some(listener),
        Err(e) => {
            let _ = std::fs::remove_file(&beside);
            log::warn!(
                "cannot put a control socket at {} before taking the work back ({e}): until this proxy serves, one that looks for a proxy here finds none",
                path.display()
            );
            None
        }
    }
}

/// Opens the control socket, replacing one left behind by a dead process.
/// A proxy that takes over from the running one opens its own beside it,
/// and puts it in the other's place when it has taken over.
fn listen(config: &Config) -> Option<std::os::unix::net::UnixListener> {
    use std::os::unix::net::UnixStream;
    let _ = CONTROL_AT.set(control_socket(config));
    // One that took the work back has it already, in its place: the
    // program it was made it there.
    if let Some(kept) = crate::takeback::control() {
        let listener = std::os::unix::net::UnixListener::from(kept);
        match listener.set_nonblocking(true) {
            Ok(()) => {
                IN_PLACE.store(true, std::sync::atomic::Ordering::Relaxed);
                return Some(listener);
            }
            Err(e) => log::warn!("the control socket that was kept cannot be used: {e}"),
        }
    }
    let replacing = crate::takeover::replacing();
    // One that starts beside a proxy in another container, which did not
    // hand over to it, is the one that stays: it takes the commands too.
    let beside = crate::takeover::beside();
    let path = match replacing || beside {
        true => own_socket(config),
        false => control_socket(config),
    };
    if !replacing && !beside && UnixStream::connect(&path).is_ok() {
        log::warn!(
            "{} is in use by another running instance; the reload command will reach that one",
            path.display()
        );
        return None;
    }
    let _ = std::fs::remove_file(&path);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    listen_at(&path)
}

/// Opens a control socket at `path`, which is to be free, for the proxy's
/// own user alone.
fn listen_at(path: &std::path::Path) -> Option<std::os::unix::net::UnixListener> {
    let bound = privately(path).and_then(|l| l.set_nonblocking(true).map(|()| l));
    match bound {
        Ok(listener) => Some(listener),
        Err(e) => {
            log::info!(
                "the reload, show-config, security and unban commands are unavailable (cannot create {}: {e}); SIGHUP and --watch still work",
                path.display()
            );
            None
        }
    }
}

/// A socket listening at `path` that only the proxy's user may connect to,
/// from the moment it is there: made in a directory of that user's alone,
/// made private and then linked at `path`, which fails as binding there
/// does if something is there already. Made at `path` and made private
/// after, it would be there for a moment as the umask says, which in a
/// directory that others may look into lets them connect. Where no such
/// directory can be made beside it, or its name would be too long for a
/// socket's, it is made at `path` all the same.
fn privately(path: &std::path::Path) -> std::io::Result<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::net::UnixListener;
    let owner = || std::fs::Permissions::from_mode(0o600);
    // A name that no other process has, not even one of the same number in
    // another container: nothing of another is ever taken away here.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.subsec_nanos());
    let name = format!(".porten-{}-{nanos:x}", std::process::id());
    let apart = path.with_file_name(name);
    let inside = apart.join("c");
    let made = std::fs::DirBuilder::new().mode(0o700).create(&apart);
    if made.is_ok() {
        let moved = UnixListener::bind(&inside).and_then(|listener| {
            std::fs::set_permissions(&inside, owner())?;
            std::fs::hard_link(&inside, path)?;
            Ok(listener)
        });
        let _ = std::fs::remove_file(&inside);
        let _ = std::fs::remove_dir(&apart);
        if moved.is_ok() {
            return moved;
        }
    }
    let listener = UnixListener::bind(path)?;
    if let Err(e) = std::fs::set_permissions(path, owner()) {
        log::warn!("cannot make {} private: {e}", path.display());
    }
    Ok(listener)
}

/// Notes a SIGHUP from now on, until the reloader listens for it itself: it
/// is made before any port is bound, and it starts beside them, so that a
/// reload asked for as soon as the proxy answers (`systemctl reload`) does
/// not end it, as a SIGHUP not taken does, nor go unheard.
fn hangup_noted() -> Option<(signal_hook::SigId, Arc<std::sync::atomic::AtomicBool>)> {
    let noted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    match signal_hook::flag::register(signal_hook::consts::SIGHUP, noted.clone()) {
        Ok(id) => Some((id, noted)),
        Err(e) => {
            log::warn!("cannot take SIGHUP before the proxy is up: {e}");
            None
        }
    }
}

#[async_trait]
impl BackgroundService for Reloader {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut hangup = match signal(SignalKind::hangup()) {
            Ok(hangup) => Some(hangup),
            Err(e) => {
                log::warn!("SIGHUP does not reload the config: {e}");
                None
            }
        };
        // Heard here from now on. What came before is reloaded once the
        // proxy has said it is up, below; where SIGHUP cannot be heard
        // here, it is still taken, and not to end the proxy.
        let early = self.early.lock().unwrap_or_else(|e| e.into_inner()).take();
        let hung_up = early.map(|(id, noted)| {
            if hangup.is_some() {
                signal_hook::low_level::unregister(id);
            }
            noted
        });
        let taken = self
            .control
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let mut control = taken.and_then(|bound| tokio::net::UnixListener::from_std(bound).ok());
        // The file of this proxy's control socket, wherever it is put: it
        // is removed at the end only if it is still this one, and made
        // again if someone removes it meanwhile.
        let mut mine = identity(&answers_at(&self.state.runtime.load().config));
        // A service manager that waits to hear that the proxy serves. Not
        // from a proxy that the one before it started: the manager listens
        // to that one, which names this one when it hands over.
        if !crate::takeover::started_by_the_one_before() {
            crate::upgrade::notify("READY=1");
        }
        // By now every worker has its sockets and the commands are answered
        // here: the proxy this one takes over from is told to stop, and the
        // commands are for this one from now on. If that proxy no longer
        // waits, it serves on, and this one must not serve beside it.
        // One that took the work back has been there since before it
        // started again.
        if crate::takeover::beside() && !IN_PLACE.load(std::sync::atomic::Ordering::Relaxed) {
            let config = &self.state.runtime.load().config;
            match std::fs::rename(own_socket(config), control_socket(config)) {
                Ok(()) if control.is_some() => log::info!(
                    "the commands reach this proxy from now on, and whoever takes over next asks this one"
                ),
                Ok(()) => {}
                Err(e) => {
                    log::warn!("the commands still reach the proxy in the other container: {e}")
                }
            }
        }
        if crate::takeover::replacing() {
            let took = match crate::takeover::ready() {
                Ok(took) => took,
                Err(e) => {
                    log::error!("{e}");
                    logger::finish();
                    std::process::exit(1);
                }
            };
            let config = &self.state.runtime.load().config;
            if control.is_some()
                && let Err(e) = std::fs::rename(own_socket(config), control_socket(config))
            {
                log::warn!("the commands still reach the proxy that is leaving: {e}");
            }
            match took {
                crate::takeover::Took::Over => log::info!(
                    "took over: the proxy that ran before finishes what it has and leaves"
                ),
                crate::takeover::Took::Alone => log::warn!(
                    "the proxy that ran before went away while this one took over: this one serves on its sockets alone"
                ),
            }
        }
        // A proxy beside which this one started, from before there was such
        // a thing, removes the file of the control socket as it stops,
        // though it has become this one's. Without it nobody reaches this
        // proxy, its probe of readiness neither: so it is looked for, and
        // made again when it is gone. One that another proxy has put there
        // is that one's. Looked for by a task of its own, which says so
        // only when it has made it again: this loop's wait for a change of
        // the config is not to be broken off every time it looks.
        let path = control_socket(&self.state.runtime.load().config);
        let (made, mut again) = tokio::sync::mpsc::channel(1);
        let looking = control.is_some().then(|| {
            let path = path.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(LOOK_AT_THE_SOCKET).await;
                    if crate::takeover::handed_over() || identity(&path).is_some() {
                        continue;
                    }
                    let Some(listener) = listen_at(&path) else {
                        return;
                    };
                    log::info!(
                        "{} was removed, by the proxy that ran before as it seems: made again",
                        path.display()
                    );
                    if made.send(listener).await.is_err() {
                        return;
                    }
                }
            })
        });
        // The wait for a change of the config is kept while anything else is
        // done here. A probe of readiness asks on the control socket every
        // two seconds, and a wait begun again with each would never get to
        // look at the file, or at a cluster's Services and Secrets, and would
        // lose a cluster's change that it has seen and lets settle. A reload
        // begins a new wait: the one before waited on what was loaded then.
        if hung_up.is_some_and(|noted| noted.load(std::sync::atomic::Ordering::SeqCst)) {
            let _ = self.reload_and_log("SIGHUP").await;
        }
        let mut reloads = self.reloads.load(std::sync::atomic::Ordering::Relaxed);
        let mut changed = self.provider.changed();
        // Whether the socket is looked for. Without a control socket nobody
        // looks, and the task that does may end: then the channel is closed,
        // and would be ready every time it is asked, keeping a core busy.
        let mut looked_for = looking.is_some();
        let mut readers = tokio::task::JoinSet::new();
        let mut asking = std::collections::VecDeque::new();
        loop {
            let now = self.reloads.load(std::sync::atomic::Ordering::Relaxed);
            if now != reloads {
                (reloads, changed) = (now, self.provider.changed());
            }
            let hangup_received = async {
                match hangup.as_mut() {
                    Some(h) => h.recv().await,
                    None => std::future::pending().await,
                }
            };
            let control_request = async {
                match control.as_ref() {
                    Some(c) => c.accept().await.ok(),
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = shutdown.changed() => break,
                again = again.recv(), if looked_for => match again {
                    Some(again) => {
                        mine = identity(&path);
                        control = tokio::net::UnixListener::from_std(again).ok();
                    }
                    None => looked_for = false,
                },
                _ = hangup_received => {
                    let _ = self.reload_and_log("SIGHUP").await;
                }
                // Ended, it is begun again above: the reload is counted.
                _ = &mut changed => {
                    let _ = self.reload_and_log("config change").await;
                }
                // What it asks is read apart from here, and done here. No
                // more are let in than are heard and wait to be done:
                // the others wait where they waited before, at the socket.
                request = control_request, if readers.len() < 2 * ASKING => {
                    if let Some((stream, _)) = request {
                        asking.retain(|reader: &tokio::task::AbortHandle| !reader.is_finished());
                        if asking.len() >= ASKING
                            && let Some(longest) = asking.pop_front()
                        {
                            longest.abort();
                        }
                        asking.push_back(readers.spawn(heard(stream)));
                        // It looks for its command before another is let
                        // in: many may be waiting at the socket, each
                        // with its command there, after this was busy with
                        // a reload or a hand-over, and none of them is to
                        // be let go unread for the ones behind it.
                        tokio::task::yield_now().await;
                    }
                }
                Some(heard) = readers.join_next() => {
                    if let Ok(Some(asked)) = heard {
                        self.serve_control(asked).await;
                    }
                }
            }
        }
        if let Some(looking) = looking {
            looking.abort();
        }
        // Unless another proxy has put its own there: one that took over, or
        // one that started beside this one.
        if control.is_some()
            && !crate::takeover::handed_over()
            && mine.is_some()
            && identity(&path) == mine
        {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Asks the running proxy for something through its control socket.
/// Returns what it answered with after `ok`, or the reason it refused.
pub fn ask(config: &Config, command: &str) -> Result<String, String> {
    asked(config, command, false)
}

/// Like `ask`, of the proxy in this very container alone, and never waiting
/// long: for a probe of whatever runs containers. On the host's network a
/// probe of a port is answered by whichever proxy has the port, and the
/// control socket of two proxies that share a directory is that of the one
/// that took over last: so a proxy in another container may answer, and is
/// not the one asked about. The kernel says so: a process in another
/// container has no number in this one.
pub fn ask_own(config: &Config, command: &str) -> Result<String, String> {
    asked(config, command, true)
}

fn asked(config: &Config, command: &str, own: bool) -> Result<String, String> {
    // Where a key is set, the command is sent with the proof that this has
    // it. A proxy from before there was a key takes the proof for a command
    // it does not know: it is asked again without.
    let proves = match &config.global.handover_key {
        // `ready` needs no key: a probe asks it from a pod whose key may not
        // be there yet, as in a rollout that brings the key in.
        _ if crate::handover_key::needs_no_key(command) => false,
        Some(file) => {
            crate::handover_key::load_existing(file)?;
            true
        }
        None => false,
    };
    match asked_once(config, command, own, proves) {
        Err(said) if proves && said.starts_with("unknown command \"proof") => {
            asked_once(config, command, own, false)
        }
        other => other,
    }
}

fn asked_once(config: &Config, command: &str, own: bool, proves: bool) -> Result<String, String> {
    use std::io::{ErrorKind, Read, Write};
    use std::os::unix::net::UnixStream;

    // Where the proxy keeps its sockets depends on what it found when it
    // started. The first place that one answers at is the one.
    let mut failed = Vec::new();
    let mut reached = None;
    for place in sockets::places(&config.global.storage) {
        let path = place.join(sockets::CONTROL);
        match UnixStream::connect(&path) {
            Ok(stream) => {
                reached = Some(stream);
                break;
            }
            Err(e) => {
                let whose = match e.kind() {
                    ErrorKind::PermissionDenied => " (it is for the user that the proxy runs as)",
                    _ => "",
                };
                failed.push(format!("{}: {e}{whose}", path.display()));
            }
        }
    }
    let Some(mut stream) = reached else {
        return Err(format!(
            "cannot reach a running proxy at {}",
            failed.join(", nor at ")
        ));
    };
    let mut command = command.to_string();
    if own {
        let patience = Some(std::time::Duration::from_secs(2));
        let _ = stream.set_read_timeout(patience);
        let _ = stream.set_write_timeout(patience);
        if !crate::takeover::in_this_container(&stream) {
            // The proxy in another container may be the one that took over
            // from this pod, which it is asked: see the `ready` command.
            match crate::container::name(true) {
                Some(pod) => command = format!("{command} {pod}"),
                None => {
                    return Err(
                        "the proxy that answers is in another container: the one in this container does not serve"
                            .into(),
                    );
                }
            }
        }
    }
    let proof = match proves {
        true => crate::handover_key::command_proof(&command).map(|proof| format!("{proof}\n")),
        false => None,
    };
    stream
        .write_all(format!("{}{command}\n", proof.unwrap_or_default()).as_bytes())
        .map_err(|e| format!("cannot send the request: {e}"))?;
    let mut reply = String::new();
    stream
        .read_to_string(&mut reply)
        .map_err(|e| format!("no answer from the proxy: {e}"))?;
    match reply.split_once('\n') {
        Some(("ok", answer)) => Ok(answer.to_string()),
        _ if reply.trim().is_empty() => {
            Err("the proxy closed the connection without answering".into())
        }
        _ => Err(reply.trim_end().to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// The control socket is the proxy's user's alone from the moment it
    /// is there, and leaves nothing beside it.
    #[test]
    fn the_control_socket_is_made_private() {
        let dir = tempfile::tempdir().unwrap();
        // A directory that others may look into, as the storage may be.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.path().join("porten.sock");
        let listener = privately(&path).unwrap();
        // Made where nobody else could see it, and not at the path.
        let made = listener.local_addr().unwrap();
        let made = made.as_pathname().unwrap().to_path_buf();
        let apart = made
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy();
        let mine = format!(".porten-{}-", std::process::id());
        assert!(made.ends_with("c") && apart.starts_with(&mine), "{made:?}");
        let mode = std::fs::symlink_metadata(&path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().collect();
        assert_eq!(names.len(), 1, "{names:?}");
        // And it is the one listening there.
        let _asks = std::os::unix::net::UnixStream::connect(&path).unwrap();
        assert!(listener.accept().is_ok());
    }
}
