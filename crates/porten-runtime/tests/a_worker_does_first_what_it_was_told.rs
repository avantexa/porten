//! Porten: what `at_worker_start` promises. Every worker of a no-steal
//! runtime calls the function once, on its own thread, before it runs any
//! task, with the runtime's name and the runtime that this thread runs.
//!
//! The function is one for the process and the first one set stays, which
//! is why this test has a file, and so a process, of its own.

use std::sync::mpsc;
use std::sync::Mutex;
use std::thread::ThreadId;
use std::time::Duration;

use porten_runtime::{at_worker_start, Runtime};
use tokio::runtime::{Handle, Id};

/// For every call: the name it was told, the thread it ran on, and the
/// runtime it was given.
static STARTED: Mutex<Vec<(String, ThreadId, Id)>> = Mutex::new(Vec::new());

fn first(name: &str, worker: &Handle) {
    let started = (name.to_string(), std::thread::current().id(), worker.id());
    STARTED
        .lock()
        .expect("no test panics with it")
        .push(started);
}

fn never(_: &str, _: &Handle) {
    panic!("the first one set stays");
}

#[test]
fn a_worker_does_first_what_it_was_told() {
    at_worker_start(first);
    at_worker_start(never);

    const WORKERS: usize = 3;
    let Runtime::NoSteal(serving) = Runtime::new_no_steal(WORKERS, "serving") else {
        panic!("a no-steal runtime was asked for");
    };
    // A task on each worker says where it runs, and what had been noted
    // for its thread by then.
    let (tx, rx) = mpsc::channel();
    for at in 0..WORKERS {
        let tx = tx.clone();
        serving.get_runtime_at(at).spawn(async move {
            let here = (std::thread::current().id(), Handle::current().id());
            let noted = STARTED.lock().expect("no test panics with it").clone();
            let _ = tx.send((here, noted));
        });
    }
    let mut threads = Vec::new();
    for _ in 0..WORKERS {
        let ((thread, runtime), noted) = rx
            .recv_timeout(Duration::from_secs(30))
            .expect("every worker runs its task");
        let mine: Vec<_> = noted.iter().filter(|(_, on, _)| *on == thread).collect();
        assert_eq!(mine.len(), 1, "once, and before the task: {noted:?}");
        assert_eq!(mine[0].0, "serving");
        assert_eq!(mine[0].2, runtime, "the runtime that the thread runs");
        threads.push(thread);
    }
    threads.sort_unstable_by_key(|thread| format!("{thread:?}"));
    threads.dedup();
    assert_eq!(threads.len(), WORKERS, "a thread for each worker");
    assert_eq!(
        STARTED.lock().expect("no test panics with it").len(),
        WORKERS
    );

    // A runtime that steals has no workers of this kind.
    let stealing = Runtime::new_steal(2, "stealing");
    stealing.get_handle().block_on(async {});
    assert_eq!(
        STARTED.lock().expect("no test panics with it").len(),
        WORKERS
    );
    serving.shutdown_timeout(Duration::from_secs(10));
    stealing.shutdown_timeout(Duration::from_secs(10));
}
