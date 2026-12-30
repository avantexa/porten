//! How the process is told to stop, and how its workers hear of it.
//!
//! Each worker is a Pingora server of its own, and a Pingora server waits
//! for the signals itself, from the moment it runs and not before. A
//! signal that came while the workers started was heard by those that
//! listened already and by no other, so the process said it to itself
//! again every second for as long as it lived. And a proxy that had handed
//! its work to another stopped by sending itself the signal, after which
//! nobody could tell that signal from one that came from outside.
//!
//! A proxy that is the first process of a container has to tell them
//! apart. When it has handed over to a proxy in another container it must
//! not leave: whatever runs the container would start it again. It waits
//! for the stop from outside, which is Kubernetes deleting the old pod once
//! the new one is ready.
//!
//! What others do:
//!
//! - nginx's master process takes the signals and tells its workers over a
//!   channel of its own; a worker never reads a signal meant for the whole.
//! - HAProxy's master does the same, and its workers are told apart from
//!   it by what reaches them.
//! - Pingora lets whoever runs a server say what tells it to stop
//!   (`RunArgs::shutdown_signal`), which is what its own tests do.
//!
//! So here: one thread takes the signals, as before, and what it heard is
//! kept where every worker looks when it starts to listen, however late
//! that is. The proxy stops itself by saying the same word in the same
//! place, without a signal. Whatever arrives as a signal is from outside.

use std::sync::{Condvar, Mutex, OnceLock};

use async_trait::async_trait;
use porten_base::server::{RunArgs, ShutdownSignal, ShutdownSignalWatch};
use tokio::sync::watch;

/// How the process is to stop, by the signal that says so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// `SIGTERM`, and `SIGQUIT`: finish what there is within the grace
    /// period. (For Pingora `SIGQUIT` began its own way of upgrading, by
    /// handing the listening sockets to whoever waited at a path. That is
    /// gone from the crates: a proxy takes over through `takeover`.)
    Finish,
    /// `SIGINT`: at once.
    AtOnce,
}

/// What the workers were told, once they were: the first word counts.
fn told() -> &'static watch::Sender<Option<How>> {
    static TOLD: OnceLock<watch::Sender<Option<How>>> = OnceLock::new();
    TOLD.get_or_init(|| watch::channel(None).0)
}

/// Whether a signal to stop has come, and what wakes whoever waits for one.
static OUTSIDE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

/// Tells the workers to stop, as the proxy does to itself when another has
/// taken over. Said once: what was said first stands.
pub fn tell(how: How) {
    told().send_if_modified(|told| {
        let first = told.is_none();
        if first {
            *told = Some(how);
        }
        first
    });
}

/// Whether the workers have been told to stop, by a signal or by the proxy
/// itself after a hand-over.
pub fn stopping() -> bool {
    told().borrow().is_some()
}

/// Returns once the workers have been told to stop.
pub async fn told_to_stop() {
    let mut told = told().subscribe();
    if told.wait_for(|told| told.is_some()).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Waits until the workers have been told to stop, and says how.
pub fn wait_until_told() -> How {
    let mut told = told().subscribe();
    let runtime = tokio::runtime::Builder::new_current_thread().build();
    let how = runtime.ok().and_then(|runtime| {
        runtime.block_on(async {
            told.wait_for(Option::is_some)
                .await
                .ok()
                .and_then(|how| *how)
        })
    });
    // The sender is never dropped: it lives as long as the process.
    how.unwrap_or(How::Finish)
}

/// A signal to stop has come.
fn signalled(how: How) {
    // The one line that says so: Pingora's servers, one for each worker,
    // say nothing of their own any more (FORK.md). It is said before anyone
    // who waits for the signal is woken, who may be the thread that ends
    // the process, and by the first signal alone; only this thread, the
    // one that hears signals, comes here. "At once" is said where it is
    // what happens: a proxy that has told itself to stop, after a
    // hand-over, goes on finishing whatever a signal says.
    if !signal_came() {
        if how == How::AtOnce && !stopping() {
            log::info!("told to stop at once");
        } else {
            log::info!("told to stop");
        }
    }
    let (come, wake) = &OUTSIDE;
    *come.lock().unwrap_or_else(|e| e.into_inner()) = true;
    wake.notify_all();
    // The listening sockets are kept here too, for a proxy that takes
    // over. One that is told to stop has to let go of them with Pingora,
    // or the port would stay open with nobody answering on it: whoever
    // connects is to be refused at once.
    crate::takeover::let_go();
    // The proxy this one took over from, if it waits to take the work back,
    // takes it now: see `takeback`.
    crate::takeback::stopping();
    tell(how);
}

/// Whether a signal to stop has come from outside this process.
pub fn signal_came() -> bool {
    *OUTSIDE.0.lock().unwrap_or_else(|e| e.into_inner())
}

/// Waits for a signal to stop, if none has come yet.
pub fn wait_for_signal() {
    let (come, wake) = &OUTSIDE;
    let mut come = come.lock().unwrap_or_else(|e| e.into_inner());
    while !*come {
        come = wake.wait(come).unwrap_or_else(|e| e.into_inner());
    }
}

/// The signals that tell the process to stop.
fn stops() -> nix::sys::signal::SigSet {
    use nix::sys::signal::Signal::{SIGINT, SIGQUIT, SIGTERM};
    let mut stops = nix::sys::signal::SigSet::empty();
    for signal in [SIGTERM, SIGQUIT, SIGINT] {
        stops.add(signal);
    }
    stops
}

/// Keeps the signals to stop from this thread, until [`let_signals_in`]:
/// for the thread that is about to become this program again (see
/// `takeback`). One that comes meanwhile waits, the program it becomes
/// starts with it waiting, and hears it when it listens. Otherwise it came
/// to a program that no longer has anyone to hear it, or to one that does
/// not listen yet: and what the first process of a container does not
/// listen for, the system drops. The proxy then served on until it was
/// killed (found by the review of 2026-12-15).
pub fn keep_signals_out() {
    use nix::sys::signal::{SigmaskHow::SIG_BLOCK, pthread_sigmask};
    if let Err(e) = pthread_sigmask(SIG_BLOCK, Some(&stops()), None) {
        log::warn!("cannot keep a signal to stop for the program this one becomes: {e}");
    }
}

/// Lets the signals to stop come to this thread again, and with them one
/// that has waited.
pub fn let_signals_in() {
    use nix::sys::signal::{SigmaskHow::SIG_UNBLOCK, pthread_sigmask};
    if let Err(e) = pthread_sigmask(SIG_UNBLOCK, Some(&stops()), None) {
        log::warn!("cannot take signals to stop on this thread: {e}");
    }
}

/// Waits for a signal to stop for at most `long`: whether one has come.
pub fn wait_for_signal_within(long: std::time::Duration) -> bool {
    let (come, wake) = &OUTSIDE;
    let come = come.lock().unwrap_or_else(|e| e.into_inner());
    let (come, _) = wake
        .wait_timeout_while(come, long, |come| !*come)
        .unwrap_or_else(|e| e.into_inner());
    *come
}

/// What a worker waits on in place of the signals.
struct Told(watch::Receiver<Option<How>>);

#[async_trait]
impl ShutdownSignalWatch for Told {
    async fn recv(&self) -> ShutdownSignal {
        let mut told = self.0.clone();
        // What was said before this worker listened is there to be seen.
        let how = match told.wait_for(Option::is_some).await {
            Ok(how) => *how,
            Err(_) => None,
        };
        match how {
            Some(How::Finish) => ShutdownSignal::GracefulTerminate,
            Some(How::AtOnce) => ShutdownSignal::FastShutdown,
            // Nobody is left to say anything: nothing stops this worker.
            None => std::future::pending().await,
        }
    }
}

/// What a Pingora server of this process is run with: it stops when the
/// process is told to, by a signal or by itself.
pub fn args() -> RunArgs {
    RunArgs {
        shutdown_signal: Box::new(Told(told().subscribe())),
    }
}

/// Takes the signals to stop from here on, for as long as the process is
/// there. Called before the first worker runs.
pub fn listen() -> Result<(), String> {
    use tokio::signal::unix::{SignalKind, signal};

    let failed = |e: std::io::Error| format!("cannot listen for signals: {e}");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(failed)?;
    let (mut terminate, mut quit, mut interrupt) = {
        let _here = runtime.enter();
        (
            signal(SignalKind::terminate()).map_err(failed)?,
            signal(SignalKind::quit()).map_err(failed)?,
            signal(SignalKind::interrupt()).map_err(failed)?,
        )
    };
    // Someone listens now. A signal that came while this program was
    // started again in place was kept for this moment: see
    // `keep_signals_out`.
    let_signals_in();
    let listen = move || {
        runtime.block_on(async {
            loop {
                let how = tokio::select! {
                    _ = terminate.recv() => How::Finish,
                    _ = quit.recv() => How::Finish,
                    _ = interrupt.recv() => How::AtOnce,
                };
                signalled(how);
            }
        })
    };
    std::thread::Builder::new()
        .name("signals".into())
        .spawn(listen)
        .map(|_| ())
        .map_err(|e| format!("cannot start a thread for signals: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A signal to stop that comes to a thread which keeps them out waits
    /// there, each of the three, until they are let in again.
    #[test]
    fn a_signal_kept_out_waits() {
        use nix::sys::signal::{Signal, raise};
        // On a thread of its own: what it does to its signals is its own.
        let waited = std::thread::spawn(|| {
            keep_signals_out();
            let mut waited = Vec::new();
            for signal in [Signal::SIGTERM, Signal::SIGQUIT, Signal::SIGINT] {
                // To this thread alone, where it is kept out: it waits.
                raise(signal).unwrap();
                let kept_out = nix::sys::signal::SigSet::thread_get_mask().unwrap();
                assert!(kept_out.contains(signal), "{signal} is not kept out");
                // Taken here, so that letting them in again brings nothing.
                waited.push(stops().wait().unwrap());
            }
            let_signals_in();
            let mask = nix::sys::signal::SigSet::thread_get_mask().unwrap();
            assert!(!mask.contains(Signal::SIGTERM), "still kept out");
            waited
        });
        assert_eq!(
            waited.join().unwrap(),
            [Signal::SIGTERM, Signal::SIGQUIT, Signal::SIGINT]
        );
    }

    /// A worker that starts to listen after the word was said hears it all
    /// the same, and the first word stands.
    #[tokio::test]
    async fn a_worker_that_listens_late_hears_what_was_said() {
        let (said, _) = watch::channel(None);
        let say = |how| {
            said.send_if_modified(|told: &mut Option<How>| {
                let first = told.is_none();
                if first {
                    *told = Some(how);
                }
                first
            })
        };
        let early = Told(said.subscribe());
        let waits = tokio::time::timeout(std::time::Duration::from_millis(20), early.recv());
        assert!(waits.await.is_err(), "nothing was said yet");
        assert!(say(How::Finish));
        assert!(!say(How::AtOnce), "the first word stands");
        let late = Told(said.subscribe());
        for worker in [early, late] {
            let heard = worker.recv().await;
            assert!(matches!(heard, ShutdownSignal::GracefulTerminate));
        }
    }
}
