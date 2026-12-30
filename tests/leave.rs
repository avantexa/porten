//! A proxy that stops leaves once nothing is left to finish, and does not
//! wait out the rest of its grace period. What is left keeps it.

mod common;

use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// The grace period of these proxies: far longer than any of these tests
/// waits for one to leave.
const GRACE: u64 = 60;

fn config(http: u16, https: u16, upstream: u16) -> String {
    format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period {GRACE}\n idle_timeout 3\n}}\n\
         http://x.test {{\n reverse_proxy :{upstream}\n}}\n\
         internal.test {{\n tls internal\n reverse_proxy :{upstream}\n}}\n"
    )
}

/// One request on a connection of its own: what answered, or what went
/// wrong.
async fn ask(port: u16) -> Result<String, String> {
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
        let answer = String::from_utf8_lossy(&answer).into_owned();
        if !answer.starts_with("HTTP/1.1 200 ") {
            return Err(format!("answered {:?}", answer.lines().next()));
        }
        let body = answer.split_once("\r\n\r\n").map_or("", |(_, body)| body);
        Ok(body.lines().next().unwrap_or("").to_string())
    };
    match tokio::time::timeout(Duration::from_secs(10), asked).await {
        Ok(answer) => answer,
        Err(_) => Err("no answer in 10 s".to_string()),
    }
}

/// Says whether `proxy` is still there after `long`, in which it is given
/// every chance to leave.
fn still_there_after(proxy: &mut Proxy, long: Duration) -> bool {
    !proxy.wait_exit(long)
}

/// With nothing open, a proxy that is told to stop leaves at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_proxy_with_nothing_open_leaves_at_once() {
    let upstream = Upstream::start("up").await;
    let (http, https) = (free_port(), free_port());
    let mut proxy = Proxy::start(&config(http, https, upstream.port), http);
    assert_eq!(ask(http).await.as_deref(), Ok("up"));
    let told = Instant::now();
    proxy.signal("TERM");
    assert!(proxy.wait_exit(Duration::from_secs(10)), "{}", proxy.log());
    assert!(told.elapsed() < Duration::from_secs(10));
    assert!(
        proxy.log().contains("nothing is left to finish"),
        "{}",
        proxy.log()
    );
}

/// A start and a stop say each thing once, however many workers the proxy
/// has: the servers of Pingora's code, one for each worker, said every
/// step of their own starting and stopping, some ninety lines for a start
/// with sixteen workers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_and_a_stop_say_each_thing_once() {
    let upstream = Upstream::start("up").await;
    let (http, https) = (free_port(), free_port());
    let mut proxy = Proxy::start(&config(http, https, upstream.port), http);
    assert_eq!(ask(http).await.as_deref(), Ok("up"));
    proxy.signal("TERM");
    assert!(proxy.wait_exit(Duration::from_secs(10)), "{}", proxy.log());
    let log = proxy.log();
    assert!(log.contains(" told to stop\n"), "{log}");
    // What was said, without when, and without the line of the request.
    let mut said: Vec<&str> = log
        .lines()
        .filter(|line| !line.contains(" request client="))
        .filter_map(|line| line.split_once(' ').map(|(_when, said)| said))
        .collect();
    let lines = said.len();
    said.sort_unstable();
    said.dedup();
    assert_eq!(
        said.len(),
        lines,
        "something is said more than once:\n{log}"
    );
    assert!(lines <= 12, "{lines} lines for a start and a stop:\n{log}");
}

/// A request in progress keeps the proxy until it has been answered, and
/// no longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_in_progress_keeps_it_until_it_is_answered() {
    let upstream = Upstream::start_slow("slow", Duration::from_secs(3)).await;
    let (http, https) = (free_port(), free_port());
    let mut proxy = Proxy::start(&config(http, https, upstream.port), http);
    let asked = tokio::spawn(ask(http));
    tokio::time::sleep(Duration::from_millis(500)).await;
    proxy.signal("TERM");
    assert!(
        still_there_after(&mut proxy, Duration::from_secs(1)),
        "{}",
        proxy.log()
    );
    assert_eq!(asked.await.unwrap().as_deref(), Ok("slow"));
    assert!(proxy.wait_exit(Duration::from_secs(5)), "{}", proxy.log());
}

/// A proxy that leaves at the end of its grace period with something
/// still open says so, and what: nothing else in its log tells that stop
/// from one in which everything was finished.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_of_the_grace_period_is_said() {
    let upstream = Upstream::start_slow("slow", Duration::from_secs(8)).await;
    let (http, https) = (free_port(), free_port());
    let config = config(http, https, upstream.port)
        .replace(&format!("grace_period {GRACE}"), "grace_period 2");
    let mut proxy = Proxy::start(&config, http);
    let asked = tokio::spawn(ask(http));
    tokio::time::sleep(Duration::from_millis(500)).await;
    proxy.signal("TERM");
    assert!(proxy.wait_exit(Duration::from_secs(6)), "{}", proxy.log());
    let log = proxy.log();
    assert!(
        log.contains(
            "the grace period of 2 s is over, and this proxy leaves; what kept it until now: connections"
        ),
        "{log}"
    );
    asked.abort();
}

/// A connection with no request on it keeps the proxy too: a request may
/// be on its way, and is answered, with the connection closed after it. It
/// is closed when it has been idle for `idle_timeout`, and the proxy then
/// leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_connection_keeps_it_for_its_idle_time() {
    let upstream = Upstream::start("up").await;
    let (http, https) = (free_port(), free_port());
    let mut proxy = Proxy::start(&config(http, https, upstream.port), http);
    let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    conn.write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\n\r\n")
        .await
        .unwrap();
    // Read for a moment only: the connection is closed once it has been
    // idle for three seconds.
    let first = heard(&mut conn, Duration::from_millis(500)).await;
    assert!(first.starts_with("HTTP/1.1 200 "), "{first}");
    let told = Instant::now();
    proxy.signal("TERM");
    assert!(
        still_there_after(&mut proxy, Duration::from_secs(1)),
        "{}",
        proxy.log()
    );
    assert!(proxy.wait_exit(Duration::from_secs(10)), "{}", proxy.log());
    assert!(
        told.elapsed() >= Duration::from_secs(2),
        "{:?}",
        told.elapsed()
    );
}

/// A TLS connection whose handshake is not done is not yet with what
/// serves connections, and keeps the proxy all the same: until it is
/// closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tls_handshake_under_way_keeps_it() {
    let upstream = Upstream::start("up").await;
    let (http, https) = (free_port(), free_port());
    let mut proxy = Proxy::start(&config(http, https, upstream.port), http);
    wait_for_port(https);
    // Connected, and not a byte of the handshake sent.
    let shaking = TcpStream::connect(("127.0.0.1", https)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    proxy.signal("TERM");
    assert!(
        still_there_after(&mut proxy, Duration::from_millis(1500)),
        "{}",
        proxy.log()
    );
    drop(shaking);
    assert!(proxy.wait_exit(Duration::from_secs(5)), "{}", proxy.log());
}

/// A proxy that was replaced leaves once it has finished what it had,
/// long before its grace period is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_proxy_leaves_once_it_has_finished() {
    let (before, after) = (
        Upstream::start("before").await,
        Upstream::start("after").await,
    );
    let (http, https) = (free_port(), free_port());
    let mut old = Proxy::start(&config(http, https, before.port), http);
    let new = old.replacement(&config(http, https, after.port));
    let started = Instant::now();
    while ask(http).await.as_deref() != Ok("after") {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the new one does not answer:\n{}",
            new.log()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let took_over = Instant::now();
    assert!(old.wait_exit(Duration::from_secs(15)), "{}", old.log());
    assert!(took_over.elapsed() < Duration::from_secs(15));
    assert!(
        old.log().contains("nothing is left to finish"),
        "{}",
        old.log()
    );
    for _ in 0..20 {
        assert_eq!(ask(http).await.as_deref(), Ok("after"), "{}", new.log());
    }
}
