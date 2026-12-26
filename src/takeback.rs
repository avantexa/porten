//! Taking the work back from a proxy that ended after it took over.
//!
//! In a container the proxy that has handed over stays, to be stopped from
//! outside (see `stop`): Kubernetes stops the old pod once the new one has
//! been ready for a while, the DaemonSet's `minReadySeconds`. If the new
//! one dies in that time, all it was given goes with it, and nobody is left
//! listening on the node. Worse, Kubernetes deletes an old pod that is no
//! longer ready while a new one is there, and the old pod is ready only
//! while the one it handed over to serves: so it goes too, and the rollout
//! goes on to the next node with the version that has just died. Measured
//! on the lab cluster: six seconds after the first crash.
//!
//! What others do: in an upgrade, nginx's old master process "does not
//! close its listen sockets, and it can be managed to start its worker
//! processes again if needed ... When the new master process exits, the old
//! master process will start new worker processes automatically" (nginx's
//! documentation, "Upgrading Executable on the Fly").
//!
//! So here: the old proxy keeps copies of the sockets it handed over, and
//! listens to the connection that the new one took them over by, which the
//! new one keeps open for as long as it lives. If that ends without the new
//! one having said that it handed over in its turn, or the new one says
//! that it is being stopped, the old one takes the work back: it starts
//! itself again in place, on the sockets it kept. The same process, so that
//! whatever runs the container sees nothing end, and the pod stays ready.
//! Connections that came in meanwhile wait in the kernel's queue of those
//! sockets, and nobody is refused. And it never hands over to that pod
//! again, whose proxy then serves nothing and is not ready: Kubernetes
//! keeps the old pod, and the rollout stops at that node.
//!
//! Only where a proxy stays after handing over, as the first process of a
//! container, and hands over to another pod that says it keeps the
//! connection. What the new one was given it cannot save: the connections
//! that one carried end with it.

use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

/// The word a proxy adds when it asks to take over: it keeps the connection
/// open for as long as it lives, and says what follows.
pub const WORD: &str = "back";
/// What it says when it has handed over in its turn: the one before lets go.
const MOVED_ON: &str = "moved on";
/// What it says when it is told to stop, which is not handing over.
const STOPPING: &str = "stopping";
/// What a proxy that takes the work back is told by the one before it, its
/// own self: its process number, how many workers, the pods it does not hand
/// over to, and the sockets it inherits, by number and name. A process with
/// another number, one it starts, takes no notice.
const TAKEN_BACK: &str = "PORTEN_TAKEN_BACK";

/// The connection to the proxy this one took over from, for as long as this
/// process is there: its end is that one's word that this one is gone.
static TAKEN_FROM: Mutex<Option<UnixStream>> = Mutex::new(None);
/// The pods this proxy took the work back from: never handed over to again.
static REFUSED: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// Whether this proxy was started again to take the work back.
static AGAIN: AtomicBool = AtomicBool::new(false);

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Keeps the connection to the proxy this one takes over from, which asked
/// with [`WORD`]: until this process ends, or hands over in its turn.
pub fn hold(before: &UnixStream) {
    let Ok(held) = before.try_clone() else {
        return;
    };
    // A word to it is a dozen bytes, and it reads them, or is gone.
    let _ = held.set_write_timeout(Some(Duration::from_secs(1)));
    *locked(&TAKEN_FROM) = Some(held);
}

fn say(word: &str) {
    if let Some(before) = locked(&TAKEN_FROM).as_mut() {
        let _ = before.write_all(format!("{word}\n").as_bytes());
    }
}

/// This proxy has handed over in its turn: the one before it lets go.
pub fn moved_on() {
    say(MOVED_ON);
    *locked(&TAKEN_FROM) = None;
}

/// This proxy is told to stop from outside. Unless it has handed over, the
/// one before it takes the work back, if it can.
pub fn stopping() {
    if !crate::takeover::handed_over() {
        say(STOPPING);
    }
}

/// Whether this proxy took the work back from `pod`, and so does not hand
/// over to it.
pub fn refuses(pod: &str) -> bool {
    locked(&REFUSED).iter().any(|refused| refused == pod)
}

/// Whether this proxy was started again to take the work back.
pub fn taken_back() -> bool {
    AGAIN.load(Relaxed)
}

/// Why a proxy that asked to take over from this one was refused, as the
/// metrics count it.
#[derive(Clone, Copy)]
pub enum Refusal {
    /// A pod this proxy took the work back from.
    TakenBack,
    /// The pod this proxy took over from, its proxy started again.
    CameBack,
    /// Anything else, which the log says.
    Other,
}

static REFUSALS: [std::sync::atomic::AtomicU64; 3] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 3];

/// Counts a refusal.
pub fn refused(why: Refusal) {
    REFUSALS[why as usize].fetch_add(1, Relaxed);
}

/// The metrics of taking the work back, and of refusing to hand over.
/// They are the proxy's that serves: one that has handed over has given
/// its admin port away too.
pub fn render(out: &mut String) {
    use std::fmt::Write;
    let _ = writeln!(
        out,
        "# HELP porten_handover_taken_back_total Times this proxy took the work back from a proxy that had taken it over and ended, or was stopped, while this one stayed: once for each pod it no longer hands over to."
    );
    let _ = writeln!(out, "# TYPE porten_handover_taken_back_total counter");
    let _ = writeln!(
        out,
        "porten_handover_taken_back_total {}",
        locked(&REFUSED).len()
    );
    let _ = writeln!(
        out,
        "# HELP porten_handover_refused_total Proxies that asked to take over from this one and were refused: one of a pod this proxy took the work back from (taken_back), the proxy of the pod it took over from, started again (came_back), or another, as the log says (other)."
    );
    let _ = writeln!(out, "# TYPE porten_handover_refused_total counter");
    for (reason, why) in [
        ("taken_back", Refusal::TakenBack),
        ("came_back", Refusal::CameBack),
        ("other", Refusal::Other),
    ] {
        let _ = writeln!(
            out,
            "porten_handover_refused_total{{reason=\"{reason}\"}} {}",
            REFUSALS[why as usize].load(Relaxed)
        );
    }
}

/// What the readiness probe of `pod` is told when this proxy took the work
/// back from it: the pod is held, and why, for `kubectl describe pod`. In
/// Docker the same is the container's health, which says the last of it.
pub fn held() -> String {
    match crate::container::word() {
        "container" => "this container's proxy ended after it had taken over, and the proxy that took the work back does not hand over to it again: the container before this one serves on, and this one is to be removed".into(),
        _ => "this pod's proxy ended after it had taken over, and the proxy that took the work back does not hand over to it again: the rollout waits here until it is rolled back or forward (kubectl rollout undo, or a new version)".into(),
    }
}

/// What the new proxy said, or that it is no longer there.
#[derive(Debug, PartialEq)]
enum Heard {
    /// It handed over in its turn.
    MovedOn,
    /// It is gone, or going: why.
    Ended(&'static str),
}

/// Listens to the new proxy until it says one of its words or is gone.
async fn listen_to(from: impl tokio::io::AsyncRead + Unpin) -> Heard {
    let mut from = BufReader::new(from);
    loop {
        // A word is a dozen bytes: no more of a line is kept than that.
        let mut line = Vec::new();
        match (&mut from).take(64).read_until(b'\n', &mut line).await {
            Ok(0) => return Heard::Ended("has ended"),
            Ok(_) => match line.trim_ascii() {
                word if word == MOVED_ON.as_bytes() => return Heard::MovedOn,
                word if word == STOPPING.as_bytes() => return Heard::Ended("is being stopped"),
                _ => {}
            },
            Err(_) => return Heard::Ended("can no longer be heard"),
        }
    }
}

/// Listens to the proxy of `pod`, which has taken over from this one by
/// `stream`, for as long as this process stays: if it ends, or is being
/// stopped, this one takes the work back on `kept`, the sockets it listened
/// on, with as many `workers` as before.
pub fn watch(
    stream: &tokio::net::UnixStream,
    pod: String,
    kept: Vec<(String, socket2::Socket)>,
    workers: usize,
) {
    let cannot = |e: io::Error| {
        log::warn!(
            "cannot listen to the proxy of {} {pod} ({e}): if it ends, this one does not take the work back",
            crate::container::word()
        );
    };
    // A copy, as the connection is in a runtime that ends with the servers,
    // and this is to go on after them.
    let copy = match stream.as_fd().try_clone_to_owned() {
        Ok(copy) => UnixStream::from(copy),
        Err(e) => return cannot(e),
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => return cannot(e),
    };
    let pod_now = pod.clone();
    // The bans and counts that a take-back takes along, held for as long as
    // it may come: the config that has them is let go of once this proxy's
    // servers end, at the end of its grace period.
    let held = crate::security::held();
    let listening = move || {
        let _held = &held;
        let heard = runtime.block_on(async {
            match tokio::net::UnixStream::from_std(copy) {
                Ok(stream) => listen_to(stream).await,
                Err(_) => Heard::Ended("can no longer be heard"),
            }
        });
        match heard {
            Heard::MovedOn => log::info!(
                "the proxy of {} {pod} has handed over in its turn: this one lets go of the sockets it kept to take the work back",
                crate::container::word()
            ),
            // Being stopped itself, this one has nothing to take back.
            Heard::Ended(_) if crate::stop::signal_came() => {}
            Heard::Ended(why) => {
                log::warn!(
                    "the proxy of {word} {pod}, which took over from this one, {why}: this one takes the work back on the sockets it kept, and hands over to that {word} no more",
                    word = crate::container::word()
                );
                let e = take_back(&pod, &kept, workers);
                // Being stopped by now, it has nothing to take back either.
                if !crate::stop::signal_came() {
                    log::error!("cannot take the work back: {e}");
                }
            }
        }
    };
    if let Err(e) = std::thread::Builder::new()
        .name("take-back".into())
        .spawn(listening)
    {
        log::warn!(
            "cannot listen to the proxy of {} {pod_now} ({e}): if it ends, this one does not take the work back",
            crate::container::word()
        );
    }
}

/// How long a signal to stop that has come to another thread takes to be
/// known of here, at the most: it is heard by a thread of its own.
const A_SIGNAL_IS_KNOWN: Duration = Duration::from_millis(20);

/// Before this process becomes its program again: a signal to stop is kept
/// for the program it becomes, from here on, and none has come so far. If
/// one has, this process is being stopped and is to stay what it is: false.
///
/// Both pods of a node are stopped together when the DaemonSet is deleted
/// or the node shut down during a rollout. The new one says that it is
/// stopping, the old one starts again to take the work back, and its own
/// signal comes a moment later, to a program that is not listening yet: as
/// the first process of a container it never heard it, and served until it
/// was killed. See `stop::keep_signals_out`.
fn none_came() -> bool {
    crate::stop::keep_signals_out();
    if crate::stop::wait_for_signal_within(A_SIGNAL_IS_KNOWN) {
        crate::stop::let_signals_in();
        return false;
    }
    true
}

/// What is said where it could not start again because it is being stopped.
fn stopped_meanwhile() -> io::Error {
    io::Error::other("told to stop meanwhile")
}

/// Starts this proxy again in place, on `kept`, refusing `pod` from then
/// on. Returns only if that failed, or if this proxy is being stopped by
/// then: `stop::signal_came` says which.
fn take_back(pod: &str, kept: &[(String, socket2::Socket)], workers: usize) -> io::Error {
    let mut refused = locked(&REFUSED).clone();
    refused.push(pod.to_string());
    let mut named = Vec::new();
    for (name, socket) in kept {
        // Inherited by the program this process becomes, and only by it.
        if let Err(e) = socket.set_cloexec(false) {
            return e;
        }
        named.push((socket.as_raw_fd(), name.as_str()));
    }
    // And what it knows of its clients: the bans in force, and what it has
    // counted, which would start over otherwise.
    #[cfg(target_os = "linux")]
    let state = state_kept();
    #[cfg(not(target_os = "linux"))]
    let state: Option<RawFd> = None;
    match state {
        Some(state) => named.push((state, STATE)),
        None => log::warn!("what this proxy knows of its clients cannot be kept: it starts over"),
    }
    // And the control socket, in its place from this moment, where the
    // file of the proxy that is gone was: see `reload::in_place`.
    let control = crate::reload::in_place();
    if let Some(control) = &control {
        match socket2::SockRef::from(control).set_cloexec(false) {
            Ok(()) => named.push((control.as_raw_fd(), CONTROL)),
            Err(e) => log::warn!("the control socket cannot be kept: {e}"),
        }
    }
    let said = spec(std::process::id(), workers, &refused, &named);
    let e = again(Some(&said));
    if let Some(state) = state {
        let _ = nix::unistd::close(state);
    }
    e
}

/// Starts this proxy again, fresh, in place: for one that waited for the
/// proxy that served to be gone. Returns only if that failed, or if this
/// proxy is being stopped: `stop::signal_came` says which.
pub fn start_again() -> io::Error {
    again(None)
}

/// Becomes this very program once more, with the same arguments: the same
/// process, which whatever runs the container does not see end.
fn again(taken_back: Option<&str>) -> io::Error {
    use std::os::unix::process::CommandExt;
    let mut said = std::env::args_os();
    let name = said.next().unwrap_or_else(|| "porten".into());
    // The program this process runs, wherever its file is by now.
    #[cfg(target_os = "linux")]
    let program = std::path::PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let program = match std::env::current_exe() {
        Ok(program) => program,
        Err(e) => return e,
    };
    let mut command = std::process::Command::new(program);
    command.arg0(name).args(said);
    // The program it becomes keeps this process's number, which is what
    // `LISTEN_PID` names: it would take the sockets it is given back, at
    // their numbers, for sockets from systemd.
    for variable in crate::activation::VARIABLES {
        command.env_remove(variable);
    }
    match taken_back {
        Some(said) => command.env(TAKEN_BACK, said),
        None => command.env_remove(TAKEN_BACK),
    };
    log::logger().flush();
    // The last thing before it: whatever else was to be done took its
    // time, in which a signal went to the program as it was.
    if !none_came() {
        return stopped_meanwhile();
    }
    let e = command.exec();
    // Still this program: its signals are its own again.
    crate::stop::let_signals_in();
    e
}

/// What a proxy that takes the work back is told: see [`TAKEN_BACK`].
fn spec(process: u32, workers: usize, refused: &[String], sockets: &[(RawFd, &str)]) -> String {
    let mut said = format!("{process};{workers};{}", refused.join(","));
    for (fd, name) in sockets {
        said.push_str(&format!(";{fd}={name}"));
    }
    said
}

/// Reads [`spec`]: nothing, unless it is for process `own`.
#[allow(clippy::type_complexity)]
fn parsed(said: &str, own: u32) -> Option<(usize, Vec<String>, Vec<(RawFd, String)>)> {
    let mut parts = said.split(';');
    if parts.next()?.parse::<u32>().ok()? != own {
        return None;
    }
    let workers = parts.next()?.parse::<usize>().ok();
    let workers = workers.filter(|n| (1..=crate::takeover::MOST_WORKERS).contains(n))?;
    let refused = (parts.next()?.split(','))
        .filter(|pod| crate::kube::is_name(pod))
        .map(str::to_string)
        .collect();
    let sockets = parts
        .map(|part| {
            let (fd, name) = part.split_once('=')?;
            // Never one of the three every process has.
            let fd = fd.parse::<RawFd>().ok().filter(|fd| *fd > 2)?;
            Some((fd, name.to_string()))
        })
        .collect::<Option<Vec<_>>>()?;
    Some((workers, refused, sockets))
}

/// Whether this process was started again to take the work back.
pub fn came() -> bool {
    std::env::var(TAKEN_BACK).is_ok_and(|said| {
        said.split(';').next().and_then(|n| n.parse::<u32>().ok()) == Some(std::process::id())
    })
}

/// The sockets this process inherited to take the work back, by name, and
/// how many workers it is to have: once, when it starts.
pub struct Received {
    pub workers: usize,
    pub sockets: Vec<(String, OwnedFd)>,
}

/// The name of what this process knew of its clients, among what the
/// program it becomes is given.
const STATE: &str = "state";

/// The name of the control socket among them: see `reload::in_place`.
const CONTROL: &str = "control";

/// The control socket that the program this process was put in place for
/// it, until the proxy's commands are listened for: see [`control`].
static CONTROL_BACK: Mutex<Option<OwnedFd>> = Mutex::new(None);

/// The control socket this process inherited, in its place already: once.
pub fn control() -> Option<OwnedFd> {
    locked(&CONTROL_BACK).take()
}

/// What it knew, in a file of memory alone: written as it is passed on to a
/// proxy that takes over, and left open for the program it becomes. None
/// if it could not be.
#[cfg(target_os = "linux")]
fn state_kept() -> Option<RawFd> {
    use std::io::{Seek, SeekFrom};
    use std::os::fd::IntoRawFd;
    // Without CLOEXEC: inherited.
    let made = rustix::fs::memfd_create("porten-state", rustix::fs::MemfdFlags::empty());
    let mut file = std::fs::File::from(made.ok()?);
    let mut writing = std::io::BufWriter::new(&mut file);
    crate::takeover::write_state(&mut writing).ok()?;
    writing.flush().ok()?;
    drop(writing);
    file.seek(SeekFrom::Start(0)).ok()?;
    Some(file.into_raw_fd())
}

/// What the program this process was knew of its clients, kept for when
/// the rules it is known by are there: see [`state_back`].
static STATE_BACK: Mutex<Option<std::fs::File>> = Mutex::new(None);

/// Takes up what the program this process was knew of its clients, if it
/// passed it on: once, when the rules are there and before any client is
/// served.
pub fn state_back() {
    let Some(file) = locked(&STATE_BACK).take() else {
        return;
    };
    crate::takeover::passed_on(&mut std::io::BufReader::new(file));
}

/// The file of what it knew, inherited as number `fd`: only one of memory
/// alone by that name.
#[cfg(target_os = "linux")]
fn inherited_state(fd: RawFd) -> Option<std::fs::File> {
    let open = std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()?;
    if !open.to_string_lossy().starts_with("/memfd:porten-state") {
        return None;
    }
    let file = std::fs::File::from(crate::takeover::duplicate(fd).ok()?);
    let _ = nix::unistd::close(fd);
    Some(file)
}

#[cfg(not(target_os = "linux"))]
fn inherited_state(_: RawFd) -> Option<std::fs::File> {
    None
}

/// What this process was given to take the work back, if it was started
/// again for that.
pub fn received() -> Option<Received> {
    let said = std::env::var(TAKEN_BACK).ok()?;
    let (workers, refused, named) = parsed(&said, std::process::id())?;
    let mut sockets = Vec::new();
    for (fd, name) in named {
        if name == STATE {
            *locked(&STATE_BACK) = inherited_state(fd);
            continue;
        }
        if name == CONTROL {
            *locked(&CONTROL_BACK) = inherited(fd);
            continue;
        }
        match inherited(fd) {
            Some(socket) => sockets.push((name, socket)),
            None => log::warn!("the socket kept for {name} is not there: it is opened anew"),
        }
    }
    *locked(&REFUSED) = refused;
    AGAIN.store(true, Relaxed);
    Some(Received { workers, sockets })
}

/// The socket this process inherited as number `fd`, its own from now on,
/// and no longer one that a program it starts would inherit too. Nothing
/// that is not a socket, nor a number that is not open.
#[cfg(target_os = "linux")]
pub(crate) fn inherited(fd: RawFd) -> Option<OwnedFd> {
    let open = std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()?;
    if !open.to_string_lossy().starts_with("socket:") {
        return None;
    }
    // Open, as the system has just said, and nothing here closes it before
    // the copy is made.
    let socket = crate::takeover::duplicate(fd).ok()?;
    let _ = nix::unistd::close(fd);
    Some(socket)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn inherited(_: RawFd) -> Option<OwnedFd> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// The old proxy lets go when the new one has handed over in its turn,
    /// and takes the work back when the new one is told to stop, or is gone
    /// without a word, whatever else came before.
    #[tokio::test]
    async fn what_the_new_proxy_says_and_its_end_are_heard() {
        let said = async |words: &[u8], end: bool| {
            let (mut new, old) = tokio::net::UnixStream::pair().unwrap();
            new.write_all(words).await.unwrap();
            // Gone after its words, or still there.
            let there = if end {
                drop(new);
                None
            } else {
                Some(new)
            };
            let heard = tokio::time::timeout(Duration::from_secs(5), listen_to(old)).await;
            drop(there);
            heard.unwrap()
        };
        assert_eq!(said(b"moved on\n", false).await, Heard::MovedOn);
        assert_eq!(
            said(b"tunnels end\nmoved on\n", false).await,
            Heard::MovedOn
        );
        assert_eq!(
            said(b"stopping\n", false).await,
            Heard::Ended("is being stopped")
        );
        assert_eq!(
            said(b"something else\n", true).await,
            Heard::Ended("has ended")
        );
        assert_eq!(said(b"", true).await, Heard::Ended("has ended"));
        let long = [b'x'; 5000];
        assert_eq!(said(&long, true).await, Heard::Ended("has ended"));
    }

    /// What a proxy that takes the work back is told is read back as it was
    /// said, and only by the process it was said to.
    #[test]
    fn what_is_said_across_the_start_is_read_back_by_that_process_alone() {
        let refused = vec!["porten-b".to_string(), "porten-c".to_string()];
        let sockets = [(7, "tcp 0.0.0.0:8080 0"), (9, "admin 127.0.0.1:9180")];
        let said = spec(1, 4, &refused, &sockets);
        let (workers, back, named) = parsed(&said, 1).unwrap();
        assert_eq!((workers, back), (4, refused));
        assert_eq!(
            named,
            vec![
                (7, "tcp 0.0.0.0:8080 0".to_string()),
                (9, "admin 127.0.0.1:9180".to_string())
            ]
        );
        assert_eq!(parsed(&said, 4711), None);
        // Nobody refused, no sockets: as good.
        assert_eq!(parsed("1;2;", 1), Some((2, Vec::new(), Vec::new())));
        // What a pod is not called is no pod.
        assert_eq!(parsed("1;2;a b,c", 1).unwrap().1, vec!["c".to_string()]);
        for wrong in [
            "1;0;;",
            "1;x;;",
            "1;2;;1=stdout",
            "1;2;;7",
            "1;2;;x=y",
            "x;2;;",
        ] {
            assert_eq!(parsed(wrong, 1), None, "{wrong}");
        }
    }

    /// A socket inherited by number is taken as the very socket it is; a
    /// number that is no socket is not taken.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_inherited_socket_is_taken_as_it_is() {
        use std::os::fd::IntoRawFd;
        let listening = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listening.local_addr().unwrap();
        let socket = socket2::Socket::from(inherited(listening.into_raw_fd()).unwrap());
        assert_eq!(socket.local_addr().unwrap().as_socket(), Some(at));
        let file = tempfile::tempfile().unwrap().into_raw_fd();
        assert!(inherited(file).is_none());
        let _ = nix::unistd::close(file);
    }
}
