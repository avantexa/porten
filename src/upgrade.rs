//! The running proxy starts the one that replaces it.
//!
//! `run --replace` takes over from a running proxy, and somebody has to
//! start it. On a machine where the proxy is a service, the new one has to
//! be the service: started in its place, with its user, its limits and its
//! environment, and watched over as it was. Nobody outside can start such
//! a process. The proxy itself can: what it starts is its child and
//! inherits all of that.
//!
//! What others do:
//!
//! - nginx: on `USR2` the master runs its own binary again, as it was
//!   started, with the listening sockets inherited; the operator then
//!   stops the old one.
//! - HAProxy: in master-worker mode the master runs itself again on
//!   `USR2` and starts new workers; under systemd the unit is
//!   `Type=notify`, so that the service has a word for "ready".
//! - systemd follows a service by its main process. When that one ends
//!   the service has ended, and whatever else it started is stopped,
//!   unless the service has said beforehand which process is the main one
//!   from now on (`MAINPID=`), which a `Type=notify` service may.
//!
//! So here: `porten upgrade` asks the running proxy, over the socket its
//! commands arrive on, to start its successor. It runs the program it was
//! started as, which by now may be a new version, with the arguments it
//! was started with and `--replace`. That one takes over as any proxy
//! started with `--replace` does, and the command is answered when it has,
//! or when it has failed: then nothing has changed.
//!
//! Nothing in the request says what to run. It is what this process was
//! started as, noted when it started.
//!
//! Where it is refused:
//!
//! - In a container, where the proxy is the first process: the container
//!   ends with it, whatever it has started.
//! - Under systemd in a unit that is not `Type=notify`: systemd would
//!   take the service for stopped when this process ends, and stop the new
//!   proxy with it. So the upgrade would be an outage one grace period
//!   later.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicBool, AtomicU32};
use std::time::Duration;

use tokio::time::Instant;

/// The program this process was started as, and its arguments.
static STARTED_AS: OnceLock<(PathBuf, Vec<OsString>)> = OnceLock::new();
/// Whether a successor is being started.
static UPGRADING: AtomicBool = AtomicBool::new(false);
/// The successor this process started, while it is taking over.
static SUCCESSOR: AtomicU32 = AtomicU32::new(0);
/// How long a successor has to take over. The running proxy waits less
/// for one to be ready, so this is not what ends it.
const PATIENCE: Duration = Duration::from_secs(330);

/// Notes what this process was started as, for [`upgrade`] to start again.
/// To be called before anything changes the working directory.
///
/// A program that was named by a path is run by that path again, so that
/// a link that has been pointed at another version leads there. One that
/// was found by its name alone is run from where it was found.
pub fn remember() {
    let mut said = std::env::args_os();
    let program = said.next().map(PathBuf::from);
    let by_path = program
        .filter(|program| program.components().count() > 1)
        .and_then(|program| std::path::absolute(program).ok());
    let Some(program) = by_path.or_else(|| std::env::current_exe().ok()) else {
        return;
    };
    let _ = STARTED_AS.set((program, said.collect()));
}

/// Why this process cannot start its successor, if it cannot.
fn refused(first_process: bool, under_systemd: bool, notifies: bool) -> Option<&'static str> {
    if first_process {
        Some(
            "this proxy is the first process of its container, which ends when it does: start the new one in another container with `run --replace`",
        )
    } else if under_systemd && !notifies {
        Some(
            "the systemd unit of this proxy is not `Type=notify`: when this process ended, systemd would take the service for stopped and stop the new proxy with it. Make the unit `Type=notify`, restart it once, and upgrade from then on",
        )
    } else {
        None
    }
}

/// Tells the service manager something about this service, if there is
/// one that listens: `READY=1` when the proxy serves, and `MAINPID=` when
/// another process is the service from now on.
pub fn notify(state: &str) {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixDatagram;
    let Some(at) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let said = UnixDatagram::unbound().and_then(|socket| {
        match at.as_bytes().strip_prefix(b"@") {
            // A name that is no file: Linux has those.
            #[cfg(target_os = "linux")]
            Some(name) => {
                use std::os::linux::net::SocketAddrExt;
                let at = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
                socket.send_to_addr(state.as_bytes(), &at)
            }
            _ => socket.send_to(state.as_bytes(), std::path::Path::new(&at)),
        }
    });
    if let Err(e) = said {
        log::warn!("cannot tell the service manager \"{state}\": {e}");
    }
}

/// Why a proxy that asks to take over, process `process` by what the
/// kernel says, is refused while this one upgrades: only the one it
/// started takes over. Another of its user could ask first, between the
/// start and the asking, and be handed every client.
pub fn not_successor(process: Option<u32>) -> Option<&'static str> {
    refused_while_upgrading(UPGRADING.load(Relaxed), SUCCESSOR.load(Relaxed), process)
}

fn refused_while_upgrading(
    upgrading: bool,
    successor: u32,
    process: Option<u32>,
) -> Option<&'static str> {
    // Where the system does not say which process asks, nobody can be
    // told from the successor, and the upgrade goes on as before.
    if cfg!(not(any(target_os = "linux", target_vendor = "apple"))) {
        return None;
    }
    (upgrading && (successor == 0 || process != Some(successor)))
        .then_some("it is being upgraded, and hands over only to the proxy it started")
}

/// Called when a proxy has taken over from this one, before this one is
/// told to stop: if it is the successor this process started, the service
/// manager is told that the service is that process from now on.
pub fn handed_to(process: &str) {
    let successor = SUCCESSOR.load(Relaxed);
    if successor != 0 && process.parse() == Ok(successor) {
        notify(&format!("MAINPID={successor}"));
    }
}

/// Starts the proxy that replaces this one and waits until it has taken
/// over or has failed. Returns what to tell whoever asked.
pub async fn upgrade() -> Result<String, String> {
    let env = |name: &str| std::env::var_os(name).is_some();
    let first = std::process::id() == 1;
    if let Some(refused) = refused(first, env("INVOCATION_ID"), env("NOTIFY_SOCKET")) {
        return Err(refused.to_string());
    }
    if crate::takeover::handed_over() {
        return Err("this proxy has been replaced already, and is leaving".to_string());
    }
    let Some((program, arguments)) = STARTED_AS.get() else {
        return Err("this proxy does not know what it was started as".to_string());
    };
    if UPGRADING.swap(true, Relaxed) {
        return Err("this proxy is being upgraded already".to_string());
    }
    let outcome = started(program, arguments).await;
    SUCCESSOR.store(0, Relaxed);
    UPGRADING.store(false, Relaxed);
    outcome
}

async fn started(program: &PathBuf, arguments: &[OsString]) -> Result<String, String> {
    let mut command = std::process::Command::new(program);
    command.args(arguments);
    // What systemd passed is this process's: the successor is given the
    // sockets by this one.
    for variable in crate::activation::VARIABLES {
        command.env_remove(variable);
    }
    if !arguments.iter().any(|said| said == "--replace") {
        command.arg("--replace");
    }
    log::info!("upgrading: starting {} to take over", program.display());
    let mut successor = command
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", program.display()))?;
    let process = successor.id();
    SUCCESSOR.store(process, Relaxed);
    let began = Instant::now();
    loop {
        if crate::takeover::handed_over() {
            return Ok(format!(
                "process {process} has taken over; this proxy (process {}) finishes what it has and leaves\n",
                std::process::id()
            ));
        }
        match successor.try_wait() {
            Ok(None) => {}
            Ok(Some(ended)) => {
                log::warn!(
                    "upgrading: the new proxy (process {process}) ended before it had taken over ({ended}); this proxy carries on"
                );
                return Err(format!(
                    "the new proxy did not start ({ended}), and the running one serves on; what it said is in the proxy's log"
                ));
            }
            Err(e) => return Err(format!("cannot tell what became of the new proxy: {e}")),
        }
        if began.elapsed() > PATIENCE {
            let _ = successor.kill();
            let _ = successor.wait();
            log::warn!(
                "upgrading: the new proxy (process {process}) was not ready in time and was stopped; this proxy carries on"
            );
            return Err(
                "the new proxy was not ready in time and was stopped; the running one serves on"
                    .to_string(),
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(test)]
mod tests {
    /// While it upgrades, a proxy hands over only to the one it started.
    #[cfg(any(target_os = "linux", target_vendor = "apple"))]
    #[test]
    fn only_the_successor_takes_over_while_upgrading() {
        use super::refused_while_upgrading as refused;
        assert_eq!(refused(false, 0, Some(7)), None);
        assert!(refused(true, 0, Some(7)).is_some());
        assert_eq!(refused(true, 7, Some(7)), None);
        assert!(refused(true, 7, Some(8)).is_some());
        assert!(refused(true, 7, None).is_some());
    }

    use super::*;

    #[test]
    fn a_successor_is_not_started_where_it_would_be_stopped_again() {
        // The first process of a container.
        assert!(refused(true, false, false).is_some_and(|why| why.contains("container")));
        // A service that systemd follows by its first process alone.
        assert!(refused(false, true, false).is_some_and(|why| why.contains("Type=notify")));
        // A service that can say which process it is, and no service at all.
        assert_eq!(refused(false, true, true), None);
        assert_eq!(refused(false, false, false), None);
        assert_eq!(refused(false, false, true), None);
    }

    /// A successor that starts and never takes over, nor ends, is stopped
    /// when its time is up, and whoever asked is told that nothing has
    /// changed. One that ends before it has taken over is not waited for.
    /// The clock of the test runs ahead, so the wait is the real one
    /// without taking it.
    #[tokio::test(start_paused = true)]
    async fn a_successor_that_does_not_take_over_is_not_waited_for_without_end() {
        // Stands for a proxy that hangs as it starts: `--replace` is added
        // to what it is started with, which the shell takes for a name.
        let arguments = [OsString::from("-c"), OsString::from("exec sleep 100000")];
        let began = Instant::now();
        let outcome = started(&PathBuf::from("/bin/sh"), &arguments).await;
        assert_eq!(
            outcome,
            Err(
                "the new proxy was not ready in time and was stopped; the running one serves on"
                    .to_string()
            )
        );
        assert!(began.elapsed() > PATIENCE);
        assert!(began.elapsed() < PATIENCE + Duration::from_secs(1));
        // It was stopped and waited for: no such process is left behind.
        let successor = SUCCESSOR.swap(0, Relaxed);
        assert!(successor > 1);
        assert_eq!(
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(successor as i32), None),
            Err(nix::errno::Errno::ESRCH)
        );

        // One that ends is not waited out: the clock runs as it is, or it
        // would leap past the patience in the time a shell takes to start.
        tokio::time::resume();
        let arguments = [OsString::from("-c"), OsString::from("exit 3")];
        let began = Instant::now();
        let outcome = started(&PathBuf::from("/bin/sh"), &arguments).await;
        assert!(
            outcome
                .as_ref()
                .is_err_and(|why| why.starts_with("the new proxy did not start (exit status: 3)")),
            "{outcome:?}"
        );
        assert!(began.elapsed() < Duration::from_secs(10));
        SUCCESSOR.store(0, Relaxed);
    }
}
