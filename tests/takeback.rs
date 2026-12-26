//! A proxy that took the work back (see `takeback` in the source) from one
//! that had taken it over and ended: it listens on the sockets it kept,
//! never hands over to that pod again, tells that pod's probe why it is
//! held, and counts all of it. And the pod it refused starts again in place
//! once nobody serves any more.
//!
//! A real take-back is the first process of a container starting itself
//! again in place, which takes containers to see (they are in the runs with
//! containers). Here a proxy is started the way that one is: with what it
//! is told across the start, `PORTEN_TAKEN_BACK`, which names its process,
//! and the socket it kept as a file it has open.

mod common;

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// A proxy started as one that took the work back from the pod `refused`,
/// the pod `pod` itself. `kept`, if there is one, is the socket it kept for
/// the one worker of the HTTP port `port`. The shell it is started from
/// has the socket as its input, gives it to the proxy under a number of its
/// own, and becomes the proxy: the process that the words name.
struct TakenBack {
    child: Child,
}

impl TakenBack {
    fn start(
        dir: &Path,
        proxyfile: &str,
        refused: &str,
        kept: Option<(std::net::TcpListener, u16)>,
        pod: &str,
    ) -> TakenBack {
        let (input, spec) = match kept {
            Some((socket, port)) => (
                Stdio::from(std::os::fd::OwnedFd::from(socket)),
                format!("$$;1;{refused};7=tcp 127.0.0.1:{port} 0"),
            ),
            None => (Stdio::null(), format!("$$;1;{refused}")),
        };
        Self::start_with(dir, proxyfile, input, &spec, pod)
    }

    /// The same, with whatever it kept as the shell's input, which the
    /// proxy has as number 7, and the words `spec` that name it.
    fn start_with(dir: &Path, proxyfile: &str, input: Stdio, spec: &str, pod: &str) -> TakenBack {
        std::fs::write(dir.join("Proxyfile"), as_run(proxyfile).as_ref()).unwrap();
        let script = format!(
            "exec 7<&0 </dev/null; PORTEN_TAKEN_BACK=\"{spec}\" exec \"$0\" run --config Proxyfile"
        );
        let log = std::fs::File::create(dir.join("stdout.log")).unwrap();
        let child = Command::new("sh")
            .arg("-c")
            .arg(script)
            .arg(env!("CARGO_BIN_EXE_porten"))
            .current_dir(dir)
            .env("XDG_DATA_HOME", dir.join("data"))
            .env("POD_NAME", pod)
            .stdin(input)
            .stderr(log.try_clone().unwrap())
            .stdout(log)
            .spawn()
            .unwrap();
        TakenBack { child }
    }

    fn stop(&mut self) {
        let ok = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let began = Instant::now();
        while self.child.try_wait().unwrap().is_none() {
            assert!(began.elapsed() < Duration::from_secs(30), "it did not stop");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for TakenBack {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn config(port: u16, admin: Option<u16>, upstream: u16) -> String {
    let admin = admin.map_or(String::new(), |admin| format!(" admin 127.0.0.1:{admin}\n"));
    format!(
        "{{\n bind 127.0.0.1\n http_port {port}\n{admin} grace_period 2\n}}\n\
         http://x.test {{\n reverse_proxy :{upstream}\n}}\n"
    )
}

/// One request on a connection of its own: which upstream answered it.
async fn ask(port: u16, wait: Duration) -> Result<String, String> {
    let asked = async {
        let mut conn = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| format!("connect: {e}"))?;
        let request = "GET / HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n";
        conn.write_all(request.as_bytes())
            .await
            .map_err(|e| format!("write: {e}"))?;
        let mut answer = Vec::new();
        conn.read_to_end(&mut answer)
            .await
            .map_err(|e| format!("read: {e}"))?;
        let answer = String::from_utf8_lossy(&answer);
        let body = answer.split_once("\r\n\r\n").map_or("", |(_, body)| body);
        match answer.starts_with("HTTP/1.1 200 ") {
            true => Ok(body.lines().next().unwrap_or("").to_string()),
            false => Err(format!("answered {:?}", answer.lines().next())),
        }
    };
    match tokio::time::timeout(wait, asked).await {
        Ok(answer) => answer,
        Err(_) => Err(format!("no answer in {} s", wait.as_secs())),
    }
}

/// Waits until `log` has `text`: a minute, as a proxy takes seconds to
/// start where many start at once.
async fn logged(log: impl Fn() -> String, text: &str) {
    let began = Instant::now();
    while !log().contains(text) {
        assert!(
            began.elapsed() < Duration::from_secs(60),
            "\"{text}\" not in the log within a minute:\n{}",
            log()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn metric(admin: u16, name: &str) -> u64 {
    let all = client()
        .get(format!("http://127.0.0.1:{admin}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let line = all.lines().find(|line| line.starts_with(name));
    let value = line.and_then(|line| line.rsplit(' ').next()?.parse().ok());
    value.unwrap_or_else(|| panic!("no {name} in\n{all}"))
}

/// The proxy listens on the very socket it kept: a client that connected
/// before it was there waited in that socket's queue, and is answered. And
/// the metrics count the take-back.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_work_is_taken_back_on_the_socket_that_was_kept() {
    let upstream = Upstream::start("up").await;
    let (port, admin) = (free_port(), free_port());
    let kept = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let early = tokio::spawn(ask(port, Duration::from_secs(60)));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let dir = tempfile::tempdir().unwrap();
    let config = config(port, Some(admin), upstream.port);
    let _proxy = TakenBack::start(
        dir.path(),
        &config,
        "porten-gone",
        Some((kept, port)),
        "porten-here",
    );
    let log = || std::fs::read_to_string(dir.path().join("stdout.log")).unwrap_or_default();
    assert_eq!(early.await.unwrap().as_deref(), Ok("up"), "{}", log());
    assert!(
        log().contains("taking the work back: listening on the sockets this proxy kept"),
        "{}",
        log()
    );
    assert!(!log().contains("no longer listened on"), "{}", log());
    wait_for_port(admin);
    assert_eq!(metric(admin, "porten_handover_taken_back_total").await, 1);
    upstream.stop().await;
}

/// The proxy of a pod it took the work back from, started again, asks to
/// take over and is refused: it serves nothing and waits, and its probe is
/// told why the pod is held. When the proxy that serves is gone, it starts
/// again in place and serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pod_it_took_the_work_back_from_is_held_and_told_why() {
    let upstream = Upstream::start("up").await;
    let (port, admin) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let mut serving = TakenBack::start(
        dir.path(),
        &config(port, Some(admin), upstream.port),
        "porten-gone",
        None,
        "porten-here",
    );
    wait_for_port(port);
    let log = || std::fs::read_to_string(dir.path().join("stdout.log")).unwrap_or_default();
    logged(log, "the commands reach this proxy from now on").await;

    let again = Replacement::start_as(
        dir.path(),
        &config(port, None, upstream.port),
        "again",
        &[("POD_NAME", "porten-gone")],
    );
    logged(|| again.log(), "took the work back from this pod").await;
    assert_eq!(ask(port, Duration::from_secs(8)).await.as_deref(), Ok("up"));
    assert!(!again.log().contains("listening on"), "{}", again.log());
    let refused = "porten_handover_refused_total{reason=\"taken_back\"}";
    assert_eq!(metric(admin, refused).await, 1);
    // What its probe is told, which is what `kubectl describe pod` shows.
    let mut asks =
        std::os::unix::net::UnixStream::connect(sockets_of(dir.path()).join("porten.sock"))
            .unwrap();
    asks.write_all(b"ready porten-gone\n").unwrap();
    let mut said = String::new();
    asks.read_to_string(&mut said).unwrap();
    assert!(
        said.contains("the rollout waits here until it is rolled back or forward"),
        "{said}"
    );

    // Nobody serves once that one is gone: this one starts again, and does.
    serving.stop();
    logged(
        || again.log(),
        "the proxy that served here is gone: this one starts again",
    )
    .await;
    logged(
        || again.log(),
        "no proxy runs here to be replaced: starting as usual",
    )
    .await;
    let began = Instant::now();
    while ask(port, Duration::from_secs(8)).await.as_deref() != Ok("up") {
        assert!(began.elapsed() < Duration::from_secs(60), "{}", again.log());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    upstream.stop().await;
}

/// The control socket is in its place before the proxy starts again, made
/// by the program it was, and the proxy listens on that very one: whoever
/// asked meanwhile waited there and is answered, where the file of the
/// proxy that had ended answered nobody until this one served, and the
/// proxy of the pod that had ended, started again, took that for nobody
/// running and served beside this one.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_control_socket_it_was_given_is_the_one_it_answers_on() {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let upstream = Upstream::start("up").await;
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    // Where the proxy keeps its sockets, as the program it was left it.
    std::fs::create_dir_all(dir.path().join("data/porten")).unwrap();
    let sockets = sockets_of(dir.path());
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&sockets)
        .unwrap();
    let at = sockets.join("porten.sock");
    let control = std::os::unix::net::UnixListener::bind(&at).unwrap();
    let made = std::fs::metadata(&at).unwrap().ino();
    // One asks before the proxy is there, as the pod that ended does when
    // its container is started again: it waits, and is not refused.
    let mut early = std::os::unix::net::UnixStream::connect(&at).unwrap();
    early.write_all(b"ready\n").unwrap();
    early
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    let mut proxy = TakenBack::start_with(
        dir.path(),
        &config(port, None, upstream.port),
        Stdio::from(std::os::fd::OwnedFd::from(control)),
        "$$;1;porten-gone;7=control",
        "porten-here",
    );
    let log = || std::fs::read_to_string(dir.path().join("stdout.log")).unwrap_or_default();
    let mut said = String::new();
    early.read_to_string(&mut said).unwrap();
    assert!(said.starts_with("ok\n"), "{said:?}\n{}", log());
    wait_for_port(port);
    assert_eq!(ask(port, Duration::from_secs(8)).await.as_deref(), Ok("up"));
    // The same file as before: nothing was put in its place.
    assert_eq!(std::fs::metadata(&at).unwrap().ino(), made, "{}", log());
    assert!(
        !log().contains("the commands reach this proxy"),
        "{}",
        log()
    );
    // And it is the proxy's own from here on: answered again, and removed
    // when the proxy leaves.
    let mut later = std::os::unix::net::UnixStream::connect(&at).unwrap();
    later.write_all(b"ready\n").unwrap();
    let mut said = String::new();
    later.read_to_string(&mut said).unwrap();
    assert!(said.starts_with("ok\n"), "{said:?}");
    proxy.stop();
    assert!(!at.exists(), "{}", log());
    upstream.stop().await;
}

/// A signal to stop that came while the proxy started again in place waits
/// for it: the program it was kept such signals out of the thread that
/// became this one, and this one lets them in when it listens. Before, it
/// came to a program that was not listening yet, which as the first process
/// of a container never hears it: the proxy served on until it was killed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_that_came_while_it_started_again_is_heard() {
    use nix::sys::signal::{SigSet, SigmaskHow, Signal, pthread_sigmask};
    let upstream = Upstream::start("up").await;
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let config = config(port, None, upstream.port);
    let path = dir.path().to_path_buf();
    // Started by a thread that keeps the signal out, as the thread does
    // that becomes the proxy again: what it starts has it kept out too.
    let starting = std::thread::spawn(move || {
        let mut stops = SigSet::empty();
        stops.add(Signal::SIGTERM);
        pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&stops), None).unwrap();
        TakenBack::start(&path, &config, "porten-gone", None, "porten-here")
    });
    let mut proxy = starting.join().unwrap();
    // The signal, before the proxy listens for any: it waits.
    let pid = nix::unistd::Pid::from_raw(proxy.child.id() as i32);
    nix::sys::signal::kill(pid, Signal::SIGTERM).unwrap();
    let log = || std::fs::read_to_string(dir.path().join("stdout.log")).unwrap_or_default();
    // Heard once it listens: it leaves, and nothing else told it to.
    let began = Instant::now();
    let left = loop {
        if let Some(left) = proxy.child.try_wait().unwrap() {
            break left;
        }
        assert!(
            began.elapsed() < Duration::from_secs(60),
            "the signal was never heard:\n{}",
            log()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(left.success(), "{left:?}\n{}", log());
    assert!(log().contains("taking the work back"), "{}", log());
    upstream.stop().await;
}
