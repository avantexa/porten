//! A proxy started with `--replace` takes over from the one that runs.

mod common;

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn config(port: u16, admin: u16, upstream: u16, slow: u16) -> String {
    format!(
        "{{\n bind 127.0.0.1\n http_port {port}\n admin 127.0.0.1:{admin}\n grace_period 3\n}}\n\
         http://x.test {{\n reverse_proxy :{upstream}\n}}\n\
         http://slow.test {{\n reverse_proxy :{slow}\n}}\n"
    )
}

/// What the two proxies logged, but for the requests that went well: for
/// when something did not.
fn logs(old: &Proxy, new: &Replacement) -> String {
    let odd = |log: String| -> String {
        let lines = log.lines().filter(|l| !l.contains("status=200"));
        lines.collect::<Vec<_>>().join("\n")
    };
    format!(
        "the old one:\n{}\nthe new one:\n{}",
        odd(old.log()),
        odd(new.log())
    )
}

/// One request on a connection of its own. Says which upstream answered,
/// or what went wrong.
async fn ask(port: u16, host: &str, path: &str) -> Result<String, String> {
    // Nothing here takes long: a connection that nobody answers has failed.
    match tokio::time::timeout(Duration::from_secs(8), asked(port, host, path)).await {
        Ok(answer) => answer,
        Err(_) => Err("no answer in 8 s".to_string()),
    }
}

async fn asked(port: u16, host: &str, path: &str) -> Result<String, String> {
    let mut conn = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    conn.write_all(request.as_bytes())
        .await
        .map_err(|e| format!("write: {e}"))?;
    let mut answer = Vec::new();
    conn.read_to_end(&mut answer)
        .await
        .map_err(|e| format!("read: {e}"))?;
    let answer = String::from_utf8_lossy(&answer);
    if !answer.starts_with("HTTP/1.1 200 ") {
        return Err(format!(
            "answered {:?}",
            answer.lines().next().unwrap_or("")
        ));
    }
    let body = answer.split_once("\r\n\r\n").map_or("", |(_, body)| body);
    Ok(body.lines().next().unwrap_or("").to_string())
}

/// Waits until `proxy` has logged `text`. As long as `answers` waits, for
/// the same reason: a proxy takes seconds to start where many are starting
/// at once.
async fn logs_that(proxy: &Replacement, text: &str) {
    let started = std::time::Instant::now();
    while !proxy.log().contains(text) {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "\"{text}\" not in the log within a minute:\n{}",
            proxy.log()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Waits until what answers on `port` passes requests to that upstream:
/// until a proxy that was started has taken over. A proxy takes seconds to
/// start where many are starting at once, as when all of these tests run.
async fn answers(port: u16, upstream: &str) {
    let started = std::time::Instant::now();
    while ask(port, "x.test", "/").await.as_deref() != Ok(upstream) {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "no answer from \"{upstream}\" on port {port} within a minute"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// New connections one after another until told to stop: what each got.
fn keep_asking(
    port: u16,
    host: &'static str,
    path: &'static str,
    stop: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<Vec<Result<String, String>>> {
    tokio::spawn(async move {
        let mut got = Vec::new();
        while !stop.load(Relaxed) {
            got.push(ask(port, host, path).await);
        }
        got
    })
}

/// While a proxy is replaced, every new connection is answered: by the old
/// one or by the new one, which listen on the same sockets. What the old
/// one had in progress it finishes, and the commands and the health checks
/// find the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_is_replaced_without_a_gap() {
    let (before, after) = (
        Upstream::start("before").await,
        Upstream::start("after").await,
    );
    let slow = Upstream::start_slow("slow", Duration::from_millis(1500)).await;
    let (port, admin) = (free_port(), free_port());
    let mut old = Proxy::start(&config(port, admin, before.port, slow.port), port);

    let stop = Arc::new(AtomicBool::new(false));
    let clients: Vec<_> = (0..6)
        .map(|_| keep_asking(port, "x.test", "/", stop.clone()))
        .collect();
    let health = keep_asking(admin, "localhost", "/healthz", stop.clone());
    tokio::time::sleep(Duration::from_millis(300)).await;
    // In progress when the new one takes over, and for a second after.
    let in_progress = tokio::spawn(ask(port, "slow.test", "/"));
    tokio::time::sleep(Duration::from_millis(200)).await;

    let new = old.replacement(&config(port, admin, after.port, slow.port));
    answers(port, "after").await;
    let slow_one = in_progress.await.unwrap();
    assert_eq!(slow_one.as_deref(), Ok("slow"), "{}", logs(&old, &new));
    // The old one leaves by itself, within its grace period.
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
        "{} of {} connections: {:?}\n{}",
        failed.len(),
        answers.len(),
        &failed[..failed.len().min(5)],
        logs(&old, &new)
    );
    let from = |name: &str| answers.iter().filter(|a| a.as_deref() == Ok(name)).count();
    assert!(
        from("before") > 0 && from("after") > 0,
        "{} {}",
        from("before"),
        from("after")
    );
    assert_eq!(from("before") + from("after"), answers.len());
    let checks = health.await.unwrap();
    let failed: Vec<_> = checks.iter().filter_map(|a| a.as_ref().err()).collect();
    assert!(
        failed.is_empty(),
        "{} of {}: {:?}",
        failed.len(),
        checks.len(),
        failed.first()
    );

    // The commands are the new one's.
    let (ok, running) = old.cli(&["show-config"]);
    assert!(
        ok && running.contains(&format!("reverse_proxy :{}", after.port)),
        "{running}"
    );
    assert!(old.log().contains("has taken over"), "{}", old.log());
    assert!(new.log().contains("took over"), "{}", new.log());
}

/// A proxy that was to take over and fails before it is ready has changed
/// nothing: the one that runs serves on, answers its commands, and can be
/// replaced by the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_that_fails_changes_nothing() {
    let (before, after) = (
        Upstream::start("before").await,
        Upstream::start("after").await,
    );
    let (port, admin) = (free_port(), free_port());
    let mut old = Proxy::start(&config(port, admin, before.port, before.port), port);

    // An admin address that is somebody else's: found out after the
    // sockets have been handed over.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let elsewhere = taken.local_addr().unwrap().port();
    let mut failing = old.replacement(&config(port, elsewhere, after.port, after.port));
    assert_eq!(
        failing.wait_exit(Duration::from_secs(60)),
        Some(false),
        "{}",
        failing.log()
    );
    eventually("the old proxy notices", || async {
        old.log().contains("went away before it was ready")
    })
    .await;
    for _ in 0..50 {
        assert_eq!(ask(port, "x.test", "/").await.as_deref(), Ok("before"));
    }
    let (ok, said) = old.cli(&["reload"]);
    assert!(ok, "{said}");

    let new = old.replacement(&config(port, admin, after.port, after.port));
    answers(port, "after").await;
    assert!(old.wait_exit(Duration::from_secs(60)), "{}", old.log());
    assert_eq!(ask(port, "x.test", "/").await.as_deref(), Ok("after"));
    assert!(new.log().contains("took over"), "{}", new.log());
}

/// A proxy that is told to stop, with nobody to take over, refuses new
/// connections at once, as it always did: it keeps no listening socket
/// open that nobody answers on while it finishes what it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_that_is_stopped_refuses_at_once() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let long = config(port, admin, upstream.port, upstream.port)
        .replace("grace_period 3", "grace_period 20");
    let mut proxy = Proxy::start(&long, port);
    assert_eq!(ask(port, "x.test", "/").await.as_deref(), Ok("app"));
    // Something for it to finish, or it would leave at once once stopped.
    let mut unfinished = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    unfinished
        .write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    proxy.signal("TERM");
    let started = std::time::Instant::now();
    loop {
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "the port is still open"
        );
        match ask(port, "x.test", "/").await {
            // Until the signal has been heard.
            Ok(_) => {}
            Err(e) if e.starts_with("connect: ") => break,
            // One that was waiting to be accepted at that moment is cut
            // off, as it always was. None is left waiting.
            Err(e) => assert!(!e.starts_with("no answer"), "{e}"),
        }
    }
    assert!(!proxy.wait_exit(Duration::from_millis(100)));
    drop(unfinished);
}

/// `--replace` with nothing to replace is an ordinary start.
#[tokio::test]
async fn with_nothing_to_replace_it_starts_as_usual() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let proxy = Proxy::start_in(
        dir,
        &config(port, admin, upstream.port, upstream.port),
        port,
        &["--replace"],
    );
    assert_eq!(ask(port, "x.test", "/").await.as_deref(), Ok("app"));
    assert!(
        proxy.log().contains("no proxy runs here to be replaced"),
        "{}",
        proxy.log()
    );
}

/// What comes over `stream` within a moment, as text. Sockets that come
/// with it are let go.
fn heard_on(stream: &mut UnixStream) -> String {
    stream
        .set_read_timeout(Some(Duration::from_millis(700)))
        .unwrap();
    let mut all = Vec::new();
    let mut some = [0u8; 4096];
    while let Ok(n) = stream.read(&mut some) {
        if n == 0 {
            break;
        }
        all.extend_from_slice(&some[..n]);
    }
    String::from_utf8_lossy(&all).to_string()
}

/// Asks the proxy at `socket` to hand over, as a proxy of that version
/// would, and returns the connection with what it answered.
fn ask_to_take_over(socket: &Path, version: &str) -> (UnixStream, String) {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream
        .write_all(format!("takeover {version} 4242\n").as_bytes())
        .unwrap();
    let said = heard_on(&mut stream);
    (stream, said)
}

/// A proxy that asks for the sockets and then says nothing holds nothing
/// up: the one that runs serves on and answers its commands, and nobody
/// else is handed the sockets meanwhile. When the silent one goes, the next
/// one takes over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_that_asks_and_says_nothing_holds_nothing_up() {
    let (before, after) = (
        Upstream::start("before").await,
        Upstream::start("after").await,
    );
    let (port, admin) = (free_port(), free_port());
    let mut old = Proxy::start(&config(port, admin, before.port, before.port), port);

    let (silent, said) = ask_to_take_over(&old.socket(), "1");
    assert!(
        said.starts_with("ok ") && said.ends_with("\nend\n"),
        "{said}"
    );
    assert!(
        said.contains(&format!("tcp 127.0.0.1:{port} 0\n")),
        "{said}"
    );
    assert!(
        said.contains(&format!("admin 127.0.0.1:{admin}\n")),
        "{said}"
    );
    for _ in 0..20 {
        assert_eq!(ask(port, "x.test", "/").await.as_deref(), Ok("before"));
    }
    let (ok, reloaded) = old.cli(&["reload"]);
    assert!(ok, "{reloaded}");

    // Two at once: the second is refused, whoever it is.
    let (_, second) = ask_to_take_over(&old.socket(), "1");
    assert_eq!(second, "it is being replaced already\n");
    let mut refused = old.replacement(&config(port, admin, after.port, after.port));
    assert_eq!(refused.wait_exit(Duration::from_secs(60)), Some(false));
    assert!(
        refused
            .log()
            .contains("does not hand over: it is being replaced already"),
        "{}",
        refused.log()
    );
    assert_eq!(ask(port, "x.test", "/").await.as_deref(), Ok("before"));

    drop(silent);
    eventually("the old proxy notices", || async {
        old.log().contains("went away before it was ready")
    })
    .await;
    let _new = old.replacement(&config(port, admin, after.port, after.port));
    answers(port, "after").await;
    assert!(old.wait_exit(Duration::from_secs(60)), "{}", old.log());
}

/// A new proxy with other ports: what both serve is answered all along,
/// what only the old one served is refused once it has handed over, and
/// what only the new one serves is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_config_may_have_other_ports() {
    let (before, after) = (
        Upstream::start("before").await,
        Upstream::start("after").await,
    );
    let (port, gone, added) = (free_port(), free_port(), free_port());
    let ports = |upstream: u16, other: u16| {
        format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 3\n}}\n\
             http://x.test {{\n reverse_proxy :{upstream}\n}}\n\
             http://y.test:{other} {{\n reverse_proxy :{upstream}\n}}\n"
        )
    };
    let mut old = Proxy::start(&ports(before.port, gone), port);
    assert_eq!(ask(gone, "y.test", "/").await.as_deref(), Ok("before"));

    let stop = Arc::new(AtomicBool::new(false));
    let client = keep_asking(port, "x.test", "/", stop.clone());
    let new = old.replacement(&ports(after.port, added));
    answers(port, "after").await;
    assert_eq!(ask(added, "y.test", "/").await.as_deref(), Ok("after"));
    eventually("the port of the old one alone is closed", || async {
        ask(gone, "y.test", "/")
            .await
            .is_err_and(|e| e.starts_with("connect: "))
    })
    .await;
    assert!(old.wait_exit(Duration::from_secs(60)), "{}", old.log());
    stop.store(true, Relaxed);
    let answers = client.await.unwrap();
    let failed: Vec<_> = answers.iter().filter_map(|a| a.as_ref().err()).collect();
    assert!(
        failed.is_empty(),
        "{:?}\n{}",
        failed.first(),
        logs(&old, &new)
    );
}

/// The old proxy killed while it finishes what it had: the new one, which
/// has the sockets, is not touched by it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_old_one_dying_as_it_leaves_changes_nothing() {
    let (before, after) = (
        Upstream::start("before").await,
        Upstream::start("after").await,
    );
    let (port, admin) = (free_port(), free_port());
    let long = |upstream: u16| {
        config(port, admin, upstream, upstream).replace("grace_period 3", "grace_period 60")
    };
    let mut old = Proxy::start(&long(before.port), port);
    // Open with the old one, so that it has something to finish, and is
    // still there to be killed: with nothing it would leave by itself.
    let mut open = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    open.write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\n\r\n")
        .await
        .unwrap();
    let first = heard(&mut open, Duration::from_secs(5)).await;
    assert!(first.starts_with("HTTP/1.1 200 "), "{first}");
    let new = old.replacement(&long(after.port));
    answers(port, "after").await;
    assert!(!old.wait_exit(Duration::from_millis(500)), "{}", old.log());
    old.signal("KILL");
    assert!(old.wait_exit(Duration::from_secs(5)));
    for _ in 0..50 {
        assert_eq!(
            ask(port, "x.test", "/").await.as_deref(),
            Ok("after"),
            "{}",
            new.log()
        );
    }
    assert_eq!(
        ask(admin, "localhost", "/readyz").await.as_deref(),
        Ok("ready")
    );
}

/// A stand-in for a running proxy: the socket that commands reach it
/// through, in the place a proxy started in `dir` would look for it.
fn stand_in(dir: &Path) -> UnixListener {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::create_dir_all(dir.join("data/porten")).unwrap();
    let sockets = sockets_of(dir);
    let mut private = std::fs::DirBuilder::new();
    private.recursive(true).mode(0o700);
    private.create(&sockets).unwrap();
    UnixListener::bind(sockets.join("porten.sock")).unwrap()
}

/// A proxy from before there was such a thing as taking over answers the
/// request as it answers any word it does not know. The new one says what
/// that means and does not start beside it. And a proxy that speaks another
/// version of the exchange is told so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn versions_that_do_not_fit_are_refused_both_ways() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let running = stand_in(dir.path());
    let older = std::thread::spawn(move || {
        let (mut asking, _) = running.accept().unwrap();
        let asked = heard_on(&mut asking);
        let answer = format!("unknown command \"{}\"\n", asked.trim());
        asking.write_all(answer.as_bytes()).unwrap();
        asked
    });
    let mut new = Replacement::start_in(
        dir.path(),
        &config(port, admin, upstream.port, upstream.port),
    );
    assert_eq!(
        new.wait_exit(Duration::from_secs(60)),
        Some(false),
        "{}",
        new.log()
    );
    assert!(older.join().unwrap().starts_with("takeover 1 "));
    assert!(
        new.log()
            .contains("too old to be replaced while it runs: stop it and start this one"),
        "{}",
        new.log()
    );
    assert!(ask(port, "x.test", "/").await.is_err());

    let (port, admin) = (free_port(), free_port());
    let old = Proxy::start(&config(port, admin, upstream.port, upstream.port), port);
    let (_, said) = ask_to_take_over(&old.socket(), "3");
    assert_eq!(
        said,
        "it hands over in versions 1 and 2 of the exchange, not 3\n"
    );
    // What it knows of its clients it tells to one that asks for it, and
    // says so; one that does not ask, as a proxy from before there was
    // such a thing, is answered as it always was.
    let (asks_nothing, said) = ask_to_take_over(&old.socket(), "1");
    assert!(
        said.lines()
            .next()
            .is_some_and(|ok| !ok.ends_with(" state")),
        "{said}"
    );
    drop(asks_nothing);
    eventually("the old proxy to be free again", || async {
        old.log().matches("went away before it was ready").count() == 1
    })
    .await;
    let mut asks = UnixStream::connect(old.socket()).unwrap();
    asks.write_all(b"takeover 1 4242 state\n").unwrap();
    let said = heard_on(&mut asks);
    assert!(
        said.lines().next().is_some_and(|ok| ok.ends_with(" state")),
        "{said}"
    );
    assert_eq!(ask(port, "x.test", "/").await.as_deref(), Ok("app"));
}

/// Stands in for a running proxy that is asked to hand over: answers
/// with one listening socket, named as the one for `named`, hears what the
/// new proxy says next, says `then` to that, if anything, and is gone.
fn gives(
    running: UnixListener,
    named: u16,
    listening: std::net::TcpListener,
    then: &'static str,
) -> std::thread::JoinHandle<String> {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    use std::os::fd::AsFd;
    std::thread::spawn(move || {
        let (mut asking, _) = running.accept().unwrap();
        let mut asked = [0u8; 64];
        let _ = asking.read(&mut asked).unwrap();
        let text = format!("ok 1\ntcp 127.0.0.1:{named} 0\nend\n");
        let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let given = [listening.as_fd()];
        assert!(control.push(SendAncillaryMessage::ScmRights(&given)));
        let text = [std::io::IoSlice::new(text.as_bytes())];
        rustix::net::sendmsg(&asking, &text, &mut control, SendFlags::empty()).unwrap();
        let mut next = [0u8; 16];
        let n = asking.read(&mut next).unwrap_or(0);
        let _ = asking.write_all(then.as_bytes());
        String::from_utf8_lossy(&next[..n]).to_string()
    })
}

/// The running proxy dies after it has given its sockets and before the
/// new one is ready. The new one has the sockets, which are as good as
/// before, and serves on them alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_old_one_dying_in_the_middle_leaves_the_new_one_serving() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let running = stand_in(dir.path());
    let listening = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let dying = gives(running, port, listening, "");
    let new = Replacement::start_in(
        dir.path(),
        &config(port, admin, upstream.port, upstream.port),
    );
    assert_eq!(dying.join().unwrap(), "ready\n");
    answers(port, "app").await;
    // Said once it has heard the other's end, which may come after it
    // answers.
    eventually("the word that it serves alone", || async {
        new.log().contains("serves on its sockets alone")
    })
    .await;
    assert!(new.log().contains(" with 1 workers"), "{}", new.log());
}

/// The running proxy waits some minutes for the new one to be ready, and
/// then no longer: it serves on, and another may ask. A new proxy that is
/// ready after that is told so, and does not serve beside the one that
/// runs. (That the running one gives up, when, and what follows there, is
/// tested where its clock can be run ahead, in `takeover.rs`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_that_is_ready_too_late_does_not_serve() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let running = stand_in(dir.path());
    let listening = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let waited = gives(running, port, listening, "late\n");
    let mut new = Replacement::start_in(
        dir.path(),
        &config(port, admin, upstream.port, upstream.port),
    );
    assert_eq!(waited.join().unwrap(), "ready\n");
    assert_eq!(
        new.wait_exit(Duration::from_secs(60)),
        Some(false),
        "{}",
        new.log()
    );
    assert!(
        new.log()
            .contains("waited for this one, gave up, and serves on: start this one again"),
        "{}",
        new.log()
    );
    assert!(!new.log().contains("took over"), "{}", new.log());
    // Nothing of it is left: not on the port it was given, which the
    // stand-in no longer holds either, nor on the one it opened itself.
    for port in [port, admin] {
        let asked = ask(port, "x.test", "/").await;
        assert!(asked.is_err_and(|e| e.starts_with("connect: ")));
    }
}

/// What a socket is for is not taken on the word of whoever gives it: one
/// that is named for the port and listens somewhere else is not listened
/// on, and the new proxy does not start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_socket_that_is_not_what_it_is_named_for_is_refused() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let running = stand_in(dir.path());
    let elsewhere = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let lying = gives(running, port, elsewhere, "");
    let mut new = Replacement::start_in(
        dir.path(),
        &config(port, admin, upstream.port, upstream.port),
    );
    assert_eq!(
        new.wait_exit(Duration::from_secs(60)),
        Some(false),
        "{}",
        new.log()
    );
    assert_eq!(lying.join().unwrap(), "");
    assert!(
        new.log().contains(&format!(
            "gave a socket for it that is not one at 127.0.0.1:{port}"
        )),
        "{}",
        new.log()
    );
}

/// The sockets are for the proxy's own user, whoever else can reach the
/// socket they are asked for on: root can reach any, and is refused too.
/// Only where the tests run as root, which can start a proxy as another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_its_own_user_is_handed_the_sockets() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::process::CommandExt;
    if std::fs::metadata("/proc/self").map_or(true, |me| me.uid() != 0) {
        return;
    }
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::write(
        dir.path().join("Proxyfile"),
        config(port, admin, upstream.port, upstream.port),
    )
    .unwrap();
    let log = std::fs::File::create(dir.path().join("stdout.log")).unwrap();
    let mut other = std::process::Command::new(env!("CARGO_BIN_EXE_porten"))
        .arg("run")
        .current_dir(dir.path())
        .env("XDG_DATA_HOME", dir.path().join("data"))
        .stdout(log)
        .uid(65534)
        .gid(65534)
        .spawn()
        .unwrap();
    wait_for_port(port);
    let said = std::fs::read_to_string(dir.path().join("stdout.log")).unwrap();
    let sockets = said
        .lines()
        .find_map(|line| line.split_once("sockets are kept in "))
        .map(|(_, place)| place.trim().to_string())
        .unwrap_or_else(|| panic!("{said}"));
    let (_, answer) = ask_to_take_over(&Path::new(&sockets).join("porten.sock"), "1");
    let _ = other.kill();
    let _ = other.wait();
    assert_eq!(answer, "it hands over to its own user only\n");
}

/// The old proxy goes away while it tells the new one what it knows of its
/// clients, in the middle of a piece. The new one serves on with what it
/// was told, and says that it was not told all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_old_one_dying_as_it_tells_what_it_knows() {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    use std::os::fd::AsFd;
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let running = stand_in(dir.path());
    let listening = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let dying = std::thread::spawn(move || {
        let (mut asking, _) = running.accept().unwrap();
        let mut asked = [0u8; 64];
        let n = asking.read(&mut asked).unwrap();
        // PROTOTYPE: one more word follows it.
        assert!(String::from_utf8_lossy(&asked[..n]).contains(" state"));
        let text = format!("ok 1 state\ntcp 127.0.0.1:{port} 0\nend\n");
        let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let given = [listening.as_fd()];
        assert!(control.push(SendAncillaryMessage::ScmRights(&given)));
        let text = [std::io::IoSlice::new(text.as_bytes())];
        rustix::net::sendmsg(&asking, &text, &mut control, SendFlags::empty()).unwrap();
        let mut ready = [0u8; 16];
        let _ = asking.read(&mut ready).unwrap();
        // It leaves, and says a hundred bytes of bans are coming, and
        // twenty of them come.
        asking
            .write_all(b"ok\nstate bans 100\n[{\"banned\":{\"site\":")
            .unwrap();
    });
    let new = Replacement::start_in(
        dir.path(),
        &config(port, admin, upstream.port, upstream.port),
    );
    dying.join().unwrap();
    answers(port, "app").await;
    eventually("the new proxy to say so", || async {
        new.log()
            .contains("did not get to say all it knows of its clients")
    })
    .await;
    assert!(new.log().contains("took over"), "{}", new.log());
    assert_eq!(ask(port, "x.test", "/").await.as_deref(), Ok("app"));
}

/// The status that a request from `client` gets, as a proxy in front
/// that the one under test trusts would pass it on.
async fn status_for(port: u16, client: &str, path: &str) -> u16 {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: x.test\r\nX-Forwarded-For: {client}\r\nConnection: close\r\n\r\n"
    );
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = conn.read_to_end(&mut answer).await;
    let answer = String::from_utf8_lossy(&answer);
    let status = answer.split(' ').nth(1).and_then(|s| s.parse().ok());
    status.unwrap_or(0)
}

/// A client that was banned is refused all through a hand-over: the new
/// proxy serves from before the old one has passed its bans on, and waits
/// for them before it lets a client in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_banned_client_is_refused_all_through_a_hand_over() {
    let (before, after) = (
        Upstream::start("before").await,
        Upstream::start("after").await,
    );
    let port = free_port();
    let rules = |upstream: u16| {
        format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 3\n trusted_proxies 127.0.0.1\n}}\n\
             http://x.test {{\n ban for 10m after 3 failures\n \
             deny /forbidden/* 0.0.0.0/0\n reverse_proxy :{upstream}\n}}\n"
        )
    };
    let mut old = Proxy::start(&rules(before.port), port);
    for _ in 0..3 {
        assert_eq!(status_for(port, "198.51.100.4", "/forbidden/x").await, 403);
    }
    eventually("the ban", || async {
        status_for(port, "198.51.100.4", "/").await == 403
    })
    .await;
    // The banned client asks all the time, from a few connections at once,
    // until the new proxy has taken over and the old one is gone.
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let askers: Vec<_> = (0..4)
        .map(|_| {
            let done = done.clone();
            tokio::spawn(async move {
                let mut let_in = Vec::new();
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    let status = status_for(port, "198.51.100.4", "/").await;
                    // 0: a connection that the old proxy closed as it left.
                    if status != 403 && status != 0 {
                        let_in.push(status);
                    }
                }
                let_in
            })
        })
        .collect();
    let new = old.replacement(&rules(after.port));
    answers(port, "after").await;
    assert!(old.wait_exit(Duration::from_secs(60)), "{}", old.log());
    eventually("what the old one knew to have arrived", || async {
        new.log()
            .contains("from the proxy before this one: 1 bans in force")
    })
    .await;
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    for asker in askers {
        let let_in = asker.await.unwrap();
        assert!(
            let_in.is_empty(),
            "the banned client was answered {let_in:?}"
        );
    }
}

/// What the old proxy knew of its clients goes to the new one with its
/// work: a client that was banned stays banned, and one that had used up
/// most of a limit has that held against it, where a restart forgets both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bans_and_counts_go_to_the_new_proxy() {
    let (before, after) = (
        Upstream::start("before").await,
        Upstream::start("after").await,
    );
    let port = free_port();
    let rules = |upstream: u16| {
        format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 3\n trusted_proxies 127.0.0.1\n}}\n\
             http://x.test {{\n rate_limit /limited/* 5/h\n ban for 10m after 3 failures\n \
             deny /forbidden/* 0.0.0.0/0\n reverse_proxy :{upstream}\n}}\n"
        )
    };
    let mut old = Proxy::start(&rules(before.port), port);

    // One client gets itself banned, another uses up four of five.
    for _ in 0..3 {
        assert_eq!(status_for(port, "198.51.100.4", "/forbidden/x").await, 403);
    }
    eventually("the ban", || async {
        status_for(port, "198.51.100.4", "/").await == 403
    })
    .await;
    for _ in 0..4 {
        assert_eq!(status_for(port, "198.51.100.5", "/limited/x").await, 200);
    }
    // And a third has two failures towards a ban. Failures are counted in
    // ten minutes of the clock, and its third comes after the hand-over,
    // up to a minute and a half later: all of that in one of them.
    room_in_the_window(Duration::from_secs(600), Duration::from_secs(90)).await;
    for _ in 0..2 {
        assert_eq!(status_for(port, "198.51.100.6", "/forbidden/x").await, 403);
    }

    let new = old.replacement(&rules(after.port));
    answers(port, "after").await;
    assert!(old.wait_exit(Duration::from_secs(60)), "{}", old.log());
    eventually("what the old one knew to have arrived", || async {
        new.log()
            .contains("from the proxy before this one: 1 bans in force")
    })
    .await;

    // Nobody else is touched by any of it.
    assert_eq!(status_for(port, "198.51.100.9", "/").await, 200);
    // The banned one is still banned, and the command shows the ban.
    assert_eq!(status_for(port, "198.51.100.4", "/").await, 403);
    let (ok, security) = old.cli(&["security"]);
    assert!(ok && security.contains("198.51.100.4"), "{security}");
    // The one that had one request left has one request left, and not the
    // five that a proxy which knew nothing of it would give. (Two, if the
    // hour that the limit counts in has just turned.)
    let mut more = 0;
    while status_for(port, "198.51.100.5", "/limited/x").await == 200 {
        more += 1;
        assert!(
            more <= 2,
            "what the old proxy counted is not held against it"
        );
    }
    assert!(more >= 1);
    // The one that was a failure short of a ban is banned by the next.
    assert_eq!(status_for(port, "198.51.100.6", "/forbidden/x").await, 403);
    eventually("the ban that began with the old proxy", || async {
        status_for(port, "198.51.100.6", "/").await == 403
    })
    .await;
    // And a client that is new gets what the rule gives.
    room_in_the_window(Duration::from_secs(3600), Duration::from_secs(10)).await;
    for _ in 0..5 {
        assert_eq!(status_for(port, "198.51.100.7", "/limited/x").await, 200);
    }
    assert_eq!(status_for(port, "198.51.100.7", "/limited/x").await, 429);
}

/// Proxies that are told which pod they are say so to each other, and a
/// proxy gives nothing back to the pod it took over from. That is what a
/// proxy in a container comes to when it has handed over and ends: whatever
/// runs the container starts it again, and it asks for the work as any new
/// one does. It is refused, serves nothing beside the one that has the
/// work, waits to be told to stop and leaves when it is. A third pod is
/// handed everything as the second was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_gives_nothing_back_to_the_pod_it_took_over_from() {
    let upstream = Upstream::start("up").await;
    let (port, admin) = (free_port(), free_port());
    let config = config(port, admin, upstream.port, upstream.port);
    let program = std::path::PathBuf::from(env!("CARGO_BIN_EXE_porten"));
    let dir = tempfile::tempdir().unwrap();
    let pod = |name: &'static str| [("POD_NAME", name)];
    let mut first = Proxy::start_as_program(program, dir, &config, port, &pod("porten-first"));
    let second = Replacement::start_as(first.dir.path(), &config, "second", &pod("porten-second"));
    logs_that(&second, "took over: the proxy that ran before").await;
    assert!(first.wait_exit(Duration::from_secs(15)), "{}", first.log());

    // The first pod's proxy is started again.
    let mut again = Replacement::start_as(first.dir.path(), &config, "again", &pod("porten-first"));
    logs_that(&again, "was started again after handing over").await;
    assert!(
        second
            .log()
            .contains("was refused: it took over from that pod and does not hand back"),
        "{}",
        second.log()
    );
    // It serves nothing and has not left; the second has the work.
    assert_eq!(again.wait_exit(Duration::from_secs(1)), None);
    assert_eq!(ask(port, "x.test", "/").await.as_deref(), Ok("up"));
    assert!(!again.log().contains("listening on"), "{}", again.log());
    // Told to stop, it leaves, and well.
    again.stop();
    assert_eq!(
        again.wait_exit(Duration::from_secs(5)),
        Some(true),
        "{}",
        again.log()
    );
    assert_eq!(ask(port, "x.test", "/").await.as_deref(), Ok("up"));

    // A third pod is another pod: it is handed everything.
    let third = Replacement::start_as(first.dir.path(), &config, "third", &pod("porten-third"));
    logs_that(&third, "took over: the proxy that ran before").await;
    assert_eq!(ask(port, "x.test", "/").await.as_deref(), Ok("up"));
    upstream.stop().await;
}

/// A name that every proxy has keeps nobody out: three in a row that all
/// say they are the same pod, as proxies replaced by hand inside one pod
/// do, replace each other as they would without a name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxies_of_one_pod_replace_each_other_as_ever() {
    let upstream = Upstream::start("up").await;
    let (port, admin) = (free_port(), free_port());
    let config = config(port, admin, upstream.port, upstream.port);
    let program = std::path::PathBuf::from(env!("CARGO_BIN_EXE_porten"));
    let dir = tempfile::tempdir().unwrap();
    let pod = [("POD_NAME", "porten-only")];
    let mut first = Proxy::start_as_program(program, dir, &config, port, &pod);
    let mut second = Replacement::start_as(first.dir.path(), &config, "second", &pod);
    logs_that(&second, "took over: the proxy that ran before").await;
    assert!(first.wait_exit(Duration::from_secs(15)), "{}", first.log());
    let third = Replacement::start_as(first.dir.path(), &config, "third", &pod);
    logs_that(&third, "took over: the proxy that ran before").await;
    assert_eq!(second.wait_exit(Duration::from_secs(15)), Some(true));
    assert_eq!(ask(port, "x.test", "/").await.as_deref(), Ok("up"));
    upstream.stop().await;
}

/// A line of what comes over `stream`, all of it, as it came.
fn line_from(stream: &mut UnixStream) -> String {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while !line.ends_with(b"\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
        line.push(byte[0]);
    }
    String::from_utf8_lossy(&line).to_string()
}

/// Stands in for the proxy of another pod that hands over and stays, as
/// one does in a container: answers as the pod `porten-old`, with one
/// listening socket, named as the one for `named`; says `ok` when the new
/// proxy is ready, and hears what that one says from then on, until its
/// end. Returns what it was asked, and what it heard after.
fn stands_by(
    running: UnixListener,
    named: u16,
    listening: std::net::TcpListener,
) -> std::thread::JoinHandle<(String, String)> {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    use std::os::fd::AsFd;
    std::thread::spawn(move || {
        let (mut asking, _) = running.accept().unwrap();
        let asked = line_from(&mut asking);
        let text = format!("ok 1 pod porten-old\ntcp 127.0.0.1:{named} 0\nend\n");
        let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let given = [listening.as_fd()];
        assert!(control.push(SendAncillaryMessage::ScmRights(&given)));
        let text = [std::io::IoSlice::new(text.as_bytes())];
        rustix::net::sendmsg(&asking, &text, &mut control, SendFlags::empty()).unwrap();
        assert_eq!(line_from(&mut asking), "ready\n");
        asking.write_all(b"ok\n").unwrap();
        let mut after = String::new();
        let _ = asking.read_to_string(&mut after);
        (asked, after)
    })
}

/// A pod's proxy that has taken over keeps the connection it did that by
/// for as long as it lives, as it says when it asks, and says when it is
/// told to stop: the proxy before it, if it stays, then takes the work back
/// (see `takeback`; that part needs the first process of a container, and
/// is tested with containers).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pod_that_took_over_says_when_it_is_stopped() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let running = stand_in(dir.path());
    let listening = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let old = stands_by(running, port, listening);
    let config = config(port, admin, upstream.port, upstream.port);
    let mut new = Replacement::start_as(dir.path(), &config, "new", &[("POD_NAME", "porten-new")]);
    logs_that(&new, "took over: the proxy that ran before").await;
    answers(port, "app").await;
    new.stop();
    assert_eq!(
        new.wait_exit(Duration::from_secs(30)),
        Some(true),
        "{}",
        new.log()
    );
    let (asked, heard) = old.join().unwrap();
    assert!(asked.ends_with(" back pod porten-new\n"), "{asked}");
    assert_eq!(heard, "stopping\n");
    upstream.stop().await;
}

/// And one that hands over in its turn says so: the proxy before it lets
/// go of what it kept, and does not take the work back when this one ends,
/// as on a machine it then does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pod_that_took_over_says_when_it_hands_over_in_its_turn() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let running = stand_in(dir.path());
    let listening = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let old = stands_by(running, port, listening);
    let config = config(port, admin, upstream.port, upstream.port);
    let mut new = Replacement::start_as(dir.path(), &config, "new", &[("POD_NAME", "porten-new")]);
    logs_that(&new, "took over: the proxy that ran before").await;
    let third = Replacement::start_as(
        dir.path(),
        &config,
        "third",
        &[("POD_NAME", "porten-third")],
    );
    logs_that(&third, "took over: the proxy that ran before").await;
    assert_eq!(
        new.wait_exit(Duration::from_secs(30)),
        Some(true),
        "{}",
        new.log()
    );
    let (_, heard) = old.join().unwrap();
    assert_eq!(heard, "moved on\n");
    answers(port, "app").await;
    upstream.stop().await;
}

/// On a machine of its own, a proxy started to replace another that finds
/// nobody, and finds the admin port or the UDP port of HTTP/3 in use, fails
/// as any proxy does: that is what tells whoever started it. (Where it
/// would be started again and fail again, in a container, it waits: see
/// `takeover::waits`, and the runs with containers.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_a_machine_a_port_in_use_still_fails_a_replacement() {
    let upstream = Upstream::start("up").await;
    let (http, https, admin) = (free_port(), free_port(), free_port());
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n admin 127.0.0.1:{admin}\n grace_period 1\n http3\n}}\n\
         http://x.test {{\n reverse_proxy :{}\n}}\n\
         secure.test {{\n tls internal\n reverse_proxy :{}\n}}\n",
        upstream.port, upstream.port
    );
    let _admin_held = std::net::TcpListener::bind(("127.0.0.1", admin)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut new = Replacement::start_in(dir.path(), &config);
    assert_eq!(
        new.wait_exit(Duration::from_secs(60)),
        Some(false),
        "{}",
        new.log()
    );
    let log = new.log();
    assert!(log.contains("no proxy runs here to be replaced"), "{log}");
    assert!(log.contains("Address already in use"), "{log}");
    upstream.stop().await;
}

/// A config with a hand-over key in `keys`.
fn keyed(port: u16, admin: u16, upstream: u16, keys: &Path) -> String {
    config(port, admin, upstream, upstream).replace(
        " grace_period 3\n",
        &format!(
            " grace_period 3\n handover_key {}\n",
            keys.join("handover.key").display()
        ),
    )
}

/// What the proxy at `socket` answers to `said`, sent as it is.
fn answer_to(socket: &Path, said: &str) -> String {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.write_all(said.as_bytes()).unwrap();
    heard_on(&mut stream)
}

/// Where a hand-over key is set, a proxy of the same user that does not
/// have it is handed nothing, and is answered no command but `ready`: as a
/// pod of another namespace that runs as the same user and can reach the
/// sockets' directory on the host. One that has the key takes over, and
/// the command line has it too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_a_key_only_who_has_it_takes_over_or_commands() {
    let (before, after) = (
        Upstream::start("before").await,
        Upstream::start("after").await,
    );
    let keys = tempfile::tempdir().unwrap();
    let (port, admin) = (free_port(), free_port());
    let mut old = Proxy::start(&keyed(port, admin, before.port, keys.path()), port);
    assert!(
        old.log().contains("a hand-over key was made"),
        "{}",
        old.log()
    );

    let no_key = "it hands over only to a proxy that has its hand-over key\n";
    let (_, said) = ask_to_take_over(&old.socket(), "1");
    assert_eq!(said, no_key);
    let forged = "takeover 2 4242 state tunnels back proof 1.2.abcd pod p-1\n";
    assert_eq!(answer_to(&old.socket(), forged), no_key);
    for command in [
        "show-config\n",
        "config\n",
        "unban 192.0.2.1\n",
        "reload\n",
        "purge\n",
    ] {
        assert_eq!(
            answer_to(&old.socket(), command),
            "this proxy takes commands only from whoever has its hand-over key\n",
            "{command}"
        );
    }
    assert!(answer_to(&old.socket(), "ready\n").starts_with("ok\n"));
    // One that only looks whether somebody answers, and leaves, asked for
    // nothing: it is no command that came without the key.
    drop(UnixStream::connect(old.socket()).unwrap());
    assert!(answer_to(&old.socket(), "ready\n").starts_with("ok\n"));
    let (ok, shown) = old.cli(&["show-config"]);
    assert!(ok && shown.contains("handover_key"), "{shown}");
    let (ok, said) = old.cli(&["reload"]);
    assert!(ok, "{said}");
    // Five commands were, and are in the log by the time the reload that
    // came after them is: the log is written in order, by a thread of its
    // own.
    eventually("the reload in the log", || async {
        old.log().contains("config reloaded (reload command)")
    })
    .await;
    let refused = old.log().matches("came without the hand-over key").count();
    assert_eq!(refused, 5, "{}", old.log());
    for _ in 0..20 {
        assert_eq!(ask(port, "x.test", "/").await.as_deref(), Ok("before"));
    }

    let new = old.replacement(&keyed(port, admin, after.port, keys.path()));
    answers(port, "after").await;
    assert!(old.wait_exit(Duration::from_secs(60)), "{}", old.log());
    assert!(new.log().contains("took over"), "{}", new.log());
}

/// Where a hand-over key is set, a proxy does not take over from what
/// answers at the control socket without showing it has the key: whoever
/// could put a socket there would hand it sockets of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_a_key_one_that_does_not_show_it_is_not_taken_over_from() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let (dir, keys) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let running = stand_in(dir.path());
    let posing = std::thread::spawn(move || {
        let (mut asking, _) = running.accept().unwrap();
        let asked = heard_on(&mut asking);
        asking.write_all(b"ok 1 state\nend\n").unwrap();
        asked
    });
    let mut new =
        Replacement::start_in(dir.path(), &keyed(port, admin, upstream.port, keys.path()));
    assert_eq!(
        new.wait_exit(Duration::from_secs(60)),
        Some(false),
        "{}",
        new.log()
    );
    let asked = posing.join().unwrap();
    assert!(
        asked.starts_with("takeover ") && asked.contains(" proof "),
        "{asked}"
    );
    assert!(
        new.log()
            .contains("does not show that it has the hand-over key"),
        "{}",
        new.log()
    );
    assert!(ask(port, "x.test", "/").await.is_err());
}

/// Where a hand-over key is set: `ready` is answered without it, as a probe
/// asks from a pod whose key may not be there yet; a proxy with another key
/// does not take over; and the key is read when the proxy starts, so a
/// reload that changes it is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_a_key_ready_needs_none_and_another_key_is_refused() {
    let (before, after) = (
        Upstream::start("before").await,
        Upstream::start("after").await,
    );
    let (keys, others) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (port, admin) = (free_port(), free_port());
    let old = Proxy::start(&keyed(port, admin, before.port, keys.path()), port);

    let key = keys.path().join("handover.key");
    let aside = keys.path().join("aside");
    std::fs::rename(&key, &aside).unwrap();
    let (ok, said) = old.cli(&["ready"]);
    assert!(ok, "{said}");
    let (ok, said) = old.cli(&["reload"]);
    assert!(!ok && said.contains("handover_key"), "{said}");
    std::fs::rename(&aside, &key).unwrap();

    // One with a key of its own is handed nothing.
    let mut refused = old.replacement(&keyed(port, admin, after.port, others.path()));
    assert_eq!(
        refused.wait_exit(Duration::from_secs(60)),
        Some(false),
        "{}",
        refused.log()
    );
    assert!(
        refused
            .log()
            .contains("it hands over only to a proxy that has its hand-over key"),
        "{}",
        refused.log()
    );
    for _ in 0..20 {
        assert_eq!(ask(port, "x.test", "/").await.as_deref(), Ok("before"));
    }

    // A reload that drops the key, as a change to the file brings one, is
    // refused: the key is the one the proxy started with.
    std::fs::write(&old.config, config(port, admin, before.port, before.port)).unwrap();
    old.signal("HUP");
    eventually("the reload refused", || async {
        old.log()
            .contains("the hand-over key changed; restart to apply this config")
    })
    .await;
    assert_eq!(ask(port, "x.test", "/").await.as_deref(), Ok("before"));
}

/// The command line, with a key, asks a proxy from before there was one
/// again without it: that one took the proof for a command.
#[test]
fn a_command_with_a_key_is_asked_again_of_an_older_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let keys = tempfile::tempdir().unwrap();
    let running = stand_in(dir.path());
    let older = std::thread::spawn(move || {
        let mut heard = Vec::new();
        for _ in 0..2 {
            let (mut asking, _) = running.accept().unwrap();
            let asked = heard_on_until_quiet(&mut asking);
            let first = asked.lines().next().unwrap_or("").to_string();
            let answer = match first.starts_with("proof ") {
                true => format!("unknown command \"{first}\"\n"),
                false => "ok\n".to_string(),
            };
            asking.write_all(answer.as_bytes()).unwrap();
            heard.push(asked);
        }
        heard
    });
    let key = keys.path().join("handover.key");
    std::fs::write(&key, "0123456789abcdef0123456789abcdef\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (port, admin) = (free_port(), free_port());
    std::fs::write(
        dir.path().join("Proxyfile"),
        keyed(port, admin, 1, keys.path()),
    )
    .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_porten"))
        .arg("reload")
        .current_dir(dir.path())
        .env("XDG_DATA_HOME", dir.path().join("data"))
        .output()
        .unwrap();
    let said =
        String::from_utf8_lossy(&out.stderr).to_string() + &String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{said}");
    let heard = older.join().unwrap();
    assert!(
        heard[0].starts_with("proof ") && heard[0].ends_with("\nreload\n"),
        "{heard:?}"
    );
    assert_eq!(heard[1], "reload\n");
}

/// What comes over `stream` until the sender stops for a moment, or a
/// command has come after a line that proves the key.
fn heard_on_until_quiet(stream: &mut UnixStream) -> String {
    stream
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut all = Vec::new();
    let mut some = [0u8; 4096];
    while let Ok(n) = stream.read(&mut some) {
        if n == 0 {
            break;
        }
        all.extend_from_slice(&some[..n]);
        let text = String::from_utf8_lossy(&all);
        if text.ends_with('\n') && (!text.starts_with("proof ") || text.lines().count() >= 2) {
            break;
        }
    }
    String::from_utf8_lossy(&all).to_string()
}
