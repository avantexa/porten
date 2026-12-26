//! `porten upgrade`: the running proxy starts the one that replaces it.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn config(port: u16, upstream: u16) -> String {
    format!(
        "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 2\n}}\n\
         http://x.test {{\n reverse_proxy :{upstream}\n}}\n"
    )
}

/// One request on a connection of its own: whether it was answered.
async fn ask(port: u16) -> Result<(), String> {
    let asked = async {
        let mut conn = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| format!("connect: {e}"))?;
        conn.write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n")
            .await
            .map_err(|e| format!("write: {e}"))?;
        let mut answer = Vec::new();
        conn.read_to_end(&mut answer)
            .await
            .map_err(|e| format!("read: {e}"))?;
        match answer.starts_with(b"HTTP/1.1 200 ") {
            true => Ok(()),
            false => Err(format!(
                "answered {:?}",
                String::from_utf8_lossy(&answer).lines().next()
            )),
        }
    };
    match tokio::time::timeout(Duration::from_secs(8), asked).await {
        Ok(answer) => answer,
        Err(_) => Err("no answer in 8 s".to_string()),
    }
}

/// Runs a command of the proxy's against the one that `proxy` is. Not by
/// the program that the proxy was started as, which these tests put other
/// things in the place of.
fn command(proxy: &Proxy, args: &[&str]) -> (bool, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_porten"))
        .args(args)
        .current_dir(proxy.dir.path())
        .env("XDG_DATA_HOME", proxy.dir.path().join("data"))
        .output()
        .unwrap();
    let said = [out.stdout, out.stderr].concat();
    (
        out.status.success(),
        String::from_utf8_lossy(&said).to_string(),
    )
}

/// The program under test in a place of the test's own, where another can
/// be put: a link to it. Not a copy. A file that anyone has open for
/// writing cannot be run ("Text file busy"), and anyone is also a process
/// that another test starts while the copy is being written: it holds
/// what this process held until it has become its own program, which is
/// after the copy was closed here and the proxy was started from it.
fn program(dir: &Path) -> PathBuf {
    let at = dir.join("porten");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_porten"), &at).unwrap();
    at
}

/// Puts a script where the program was, which stands for another version
/// of it. The program itself is kept beside it as `porten.real`.
fn put_in_its_place(program: &Path, script: &str) {
    use std::io::Write;
    let real = program.with_extension("real");
    if !real.exists() {
        std::fs::rename(program, &real).unwrap();
    }
    // Written beside and moved into place, by a process of its own: this
    // one never has the file open, so nothing that the tests start beside
    // it can hold it open for writing when the proxy comes to run it.
    let next = program.with_extension("next");
    let script = script.replace("REAL", &real.display().to_string());
    let mut writer = std::process::Command::new("sh")
        .arg("-c")
        .arg("cat > \"$1\" && chmod 755 \"$1\" && mv \"$1\" \"$2\"")
        .arg("sh")
        .arg(&next)
        .arg(program)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = writer.stdin.take().unwrap();
    said.write_all(format!("#!/bin/sh\n{script}\n").as_bytes())
        .unwrap();
    drop(said);
    assert!(writer.wait().unwrap().success());
}

/// A proxy that an upgrade started, which nobody else would stop when the
/// test ends.
struct Successor(u32);

impl Successor {
    /// The process that the answer to `upgrade` says has taken over.
    fn named_in(answer: &str) -> Successor {
        let process = answer
            .split_once("process ")
            .and_then(|(_, rest)| rest.split(' ').next()?.parse().ok());
        Successor(process.unwrap_or_else(|| panic!("{answer}")))
    }
}

impl Drop for Successor {
    fn drop(&mut self) {
        let _ = std::process::Command::new("kill")
            .args(["-9", &self.0.to_string()])
            .status();
    }
}

/// The running proxy starts the program it was started as again, which is
/// another version by then, and that one takes over: every connection is
/// answered meanwhile, the old one leaves, and the commands reach the new.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_running_proxy_starts_the_one_that_replaces_it() {
    let upstream = Upstream::start("app").await;
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let program = program(dir.path());
    let marker = dir.path().join("the-next-version-ran");
    let mut old = Proxy::start_as_program(
        program.clone(),
        dir,
        &config(port, upstream.port),
        port,
        &[],
    );
    let before = old.pid();

    let stop = Arc::new(AtomicBool::new(false));
    let clients: Vec<_> = (0..4)
        .map(|_| {
            let stop = stop.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                while !stop.load(Relaxed) {
                    got.push(ask(port).await);
                }
                got
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Another version where the program was: it leaves a mark and is the
    // same proxy otherwise.
    // It also notes what it was handed as it was started: its own files
    // and nothing of the old proxy's, which has every listening socket and
    // every client's connection open.
    put_in_its_place(
        &program,
        &format!(
            "ls -l /proc/$$/fd > {0} 2>/dev/null || echo unknown > {0}\nexec REAL \"$@\"",
            marker.display()
        ),
    );
    let (ok, answer) = command(&old, &["upgrade"]);
    assert!(
        ok && answer.contains("has taken over"),
        "{answer}\n{}",
        old.log()
    );
    let new = Successor::named_in(&answer);
    let handed = std::fs::read_to_string(&marker).expect("the next version ran");
    assert!(
        !handed.is_empty() && !handed.contains("socket:"),
        "{handed}"
    );
    assert_ne!(new.0, before);
    assert!(old.wait_exit(Duration::from_secs(60)), "{}", old.log());
    tokio::time::sleep(Duration::from_millis(300)).await;
    stop.store(true, Relaxed);
    let mut answers = Vec::new();
    for client in clients {
        answers.extend(client.await.unwrap());
    }
    let failed: Vec<_> = answers.iter().filter_map(|a| a.as_ref().err()).collect();
    assert!(
        failed.is_empty(),
        "{} of {}: {:?}\n{}",
        failed.len(),
        answers.len(),
        failed.first(),
        old.log()
    );
    assert_eq!(ask(port).await, Ok(()));
    let (ok, running) = command(&old, &["show-config"]);
    assert!(ok && running.contains("x.test"), "{running}");

    // And the one it started can be upgraded in its turn.
    let (ok, answer) = command(&old, &["upgrade"]);
    assert!(
        ok && answer.contains("has taken over"),
        "{answer}\n{}",
        old.log()
    );
    let third = Successor::named_in(&answer);
    assert_ne!(third.0, new.0);
    assert_eq!(ask(port).await, Ok(()));
}

/// A new version that cannot start changes nothing: the command says that
/// it failed, the running proxy serves on and answers its commands, and
/// an upgrade works again once the program does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_successor_that_cannot_start_changes_nothing() {
    let upstream = Upstream::start("app").await;
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let program = program(dir.path());
    let old = Proxy::start_as_program(
        program.clone(),
        dir,
        &config(port, upstream.port),
        port,
        &[],
    );

    put_in_its_place(&program, "echo this version is broken >&2\nexit 3");
    let (ok, answer) = command(&old, &["upgrade"]);
    assert!(!ok, "{answer}");
    assert!(
        answer.contains("the new proxy did not start (exit status: 3)"),
        "{answer}"
    );
    assert!(answer.contains("the running one serves on"), "{answer}");
    for _ in 0..20 {
        assert_eq!(ask(port).await, Ok(()));
    }
    let (ok, reloaded) = command(&old, &["reload"]);
    assert!(ok, "{reloaded}");

    // A program that is not there at all.
    std::fs::remove_file(&program).unwrap();
    let (ok, answer) = command(&old, &["upgrade"]);
    assert!(!ok && answer.contains("cannot start"), "{answer}");
    assert_eq!(ask(port).await, Ok(()));

    put_in_its_place(&program, "exec REAL \"$@\"");
    let (ok, answer) = command(&old, &["upgrade"]);
    assert!(
        ok && answer.contains("has taken over"),
        "{answer}\n{}",
        old.log()
    );
    let _new = Successor::named_in(&answer);
    assert_eq!(ask(port).await, Ok(()));
}

/// One upgrade at a time: while a new version is starting, another
/// upgrade is refused, and the first one goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_upgrade_at_a_time() {
    let upstream = Upstream::start("app").await;
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let program = program(dir.path());
    let old = Arc::new(Proxy::start_as_program(
        program.clone(),
        dir,
        &config(port, upstream.port),
        port,
        &[],
    ));

    put_in_its_place(&program, "sleep 3\nexec REAL \"$@\"");
    let first = {
        let old = old.clone();
        tokio::task::spawn_blocking(move || command(&old, &["upgrade"]))
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (ok, answer) = command(&old, &["upgrade"]);
    assert!(
        !ok && answer.contains("is being upgraded already"),
        "{answer}"
    );
    assert_eq!(ask(port).await, Ok(()));
    let (ok, answer) = first.await.unwrap();
    assert!(
        ok && answer.contains("has taken over"),
        "{answer}\n{}",
        old.log()
    );
    let _new = Successor::named_in(&answer);
    assert_eq!(ask(port).await, Ok(()));
}

/// Under a service manager that follows a service by the word it gives:
/// the proxy says when it serves, and when it has handed over, which
/// process the service is from then on. Under one that was not asked to
/// listen, an upgrade is refused: the service would be taken for stopped
/// when the old process ends, and the new one stopped with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_service_manager_is_told_which_process_the_service_is() {
    let upstream = Upstream::start("app").await;
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let program = program(dir.path());
    let listens = dir.path().join("notify.sock");
    let manager = std::os::unix::net::UnixDatagram::bind(&listens).unwrap();
    manager
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let told = move || {
        let mut said = [0u8; 256];
        let n = manager
            .recv(&mut said)
            .expect("a word for the service manager");
        String::from_utf8_lossy(&said[..n]).to_string()
    };
    let listens = listens.display().to_string();
    let service = [
        ("INVOCATION_ID", "0123"),
        ("NOTIFY_SOCKET", listens.as_str()),
    ];
    let mut old = Proxy::start_as_program(
        program.clone(),
        dir,
        &config(port, upstream.port),
        port,
        &service,
    );
    assert_eq!(told(), "READY=1");

    let (ok, answer) = command(&old, &["upgrade"]);
    assert!(
        ok && answer.contains("has taken over"),
        "{answer}\n{}",
        old.log()
    );
    let new = Successor::named_in(&answer);
    // The old one names the new one before it leaves. On Linux, where the
    // new one can tell that the old one started it, it says nothing itself:
    // the manager listens to one process of a service.
    let mut heard = told();
    if heard == "READY=1" && !cfg!(target_os = "linux") {
        heard = told();
    }
    assert_eq!(heard, format!("MAINPID={}", new.0));
    assert!(old.wait_exit(Duration::from_secs(60)), "{}", old.log());
    assert_eq!(ask(port).await, Ok(()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_that_would_be_stopped_is_not_upgraded() {
    let upstream = Upstream::start("app").await;
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let program = program(dir.path());
    let service = [("INVOCATION_ID", "0123")];
    let mut old =
        Proxy::start_as_program(program, dir, &config(port, upstream.port), port, &service);
    let (ok, answer) = command(&old, &["upgrade"]);
    assert!(!ok && answer.contains("is not `Type=notify`"), "{answer}");
    assert_eq!(ask(port).await, Ok(()));
    assert!(!old.wait_exit(Duration::from_millis(500)));
}
