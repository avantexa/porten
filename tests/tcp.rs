//! A port that passes on what connects to it: `tcp://:5432`. No request is
//! read there. A connection goes to one of the port's upstreams and bytes
//! go both ways until an end has had enough.

mod common;

use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// An upstream that speaks no HTTP: to whoever connects it says its name
/// and a line feed, and then sends back what it is sent. When its client
/// has said all it closes; a slow one first waits and says `bye`.
struct Echo {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl Echo {
    async fn start(name: &'static str) -> Echo {
        Echo::serve(name, None).await
    }

    async fn start_slow(name: &'static str, before_goodbye: Duration) -> Echo {
        Echo::serve(name, Some(before_goodbye)).await
    }

    async fn serve(name: &'static str, goodbye: Option<Duration>) -> Echo {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let _ = conn.write_all(format!("{name}\n").as_bytes()).await;
                    let mut piece = vec![0; 64 * 1024];
                    loop {
                        match conn.read(&mut piece).await {
                            Ok(0) => break,
                            Ok(n) => {
                                if conn.write_all(&piece[..n]).await.is_err() {
                                    return;
                                }
                            }
                            Err(_) => return,
                        }
                    }
                    if let Some(wait) = goodbye {
                        tokio::time::sleep(wait).await;
                        let _ = conn.write_all(b"bye").await;
                    }
                });
            }
        });
        Echo { port, task }
    }
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A proxy with a site that speaks HTTP on `http`, by which it is known to
/// be up, and what `ports` says besides.
fn config(http: u16, grace: u64, ports: &str) -> String {
    format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n grace_period {grace}\n}}\n\
         http://x.test {{\n redirect https://example.com\n}}\n{ports}"
    )
}

/// Connects to a port of the proxy and reads the name of the upstream that
/// was reached: its first line.
async fn connect(port: u16) -> (TcpStream, String) {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = line(&mut conn).await.expect("the upstream's name");
    (conn, name)
}

/// The next line that comes, without its line feed. `None` if the
/// connection ends first, or nothing comes for ten seconds.
async fn line(conn: &mut TcpStream) -> Option<String> {
    let read = async {
        let mut line = Vec::new();
        loop {
            match conn.read_u8().await {
                Ok(b'\n') => return Some(String::from_utf8_lossy(&line).into_owned()),
                Ok(byte) => line.push(byte),
                Err(_) => return None,
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .ok()
        .flatten()
}

/// Sends `said` and reads as much back, which has to be the same.
async fn echoed(conn: &mut TcpStream, said: &[u8]) -> Result<(), String> {
    let exchange = async {
        conn.write_all(said)
            .await
            .map_err(|e| format!("write: {e}"))?;
        let mut back = vec![0; said.len()];
        conn.read_exact(&mut back)
            .await
            .map_err(|e| format!("read: {e}"))?;
        match back == said {
            true => Ok(()),
            false => Err("what came back is not what was sent".to_string()),
        }
    };
    match tokio::time::timeout(Duration::from_secs(20), exchange).await {
        Ok(done) => done,
        Err(_) => Err("nothing came back in 20 s".to_string()),
    }
}

/// How long until the connection is closed from the other end, with
/// nothing more sent on it: `None` if that takes longer than `wait`.
async fn closes(conn: &mut TcpStream, wait: Duration) -> Option<Duration> {
    let began = Instant::now();
    let mut rest = Vec::new();
    match tokio::time::timeout(wait, conn.read_to_end(&mut rest)).await {
        Ok(_) => Some(began.elapsed()),
        Err(_) => None,
    }
}

/// Bytes of every value, in an order that a shifted or doubled piece would
/// break.
fn bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + i / 251) as u8).collect()
}

/// What connects to the port reaches the upstream, and what either sends
/// reaches the other as it was sent: a few bytes, bytes of every value,
/// and more at once than any buffer on the way holds. The connection has
/// a line in the log when it is over, with how much went each way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_connects_to_a_port_reaches_an_upstream_and_comes_back() {
    let upstream = Echo::start("db").await;
    let (http, port) = (free_port(), free_port());
    let ports = format!(
        "tcp://:{port} {{\n reverse_proxy 127.0.0.1:{}\n}}\n",
        upstream.port
    );
    let proxy = Proxy::start(&config(http, 10, &ports), http);
    wait_for_port(port);

    let (mut conn, name) = connect(port).await;
    assert_eq!(name, "db");
    assert_eq!(echoed(&mut conn, b"hello").await, Ok(()));
    assert_eq!(echoed(&mut conn, &bytes(256)).await, Ok(()));
    // Sent and read at once: an end that only wrote would stand still
    // with the upstream, whose answer nobody took.
    let large = bytes(4 * 1024 * 1024);
    let (mut read, mut write) = conn.split();
    let sent = async {
        write.write_all(&large).await.unwrap();
    };
    let came = async {
        let mut back = vec![0; large.len()];
        read.read_exact(&mut back).await.unwrap();
        back
    };
    let both = async { tokio::join!(sent, came).1 };
    let back = tokio::time::timeout(Duration::from_secs(30), both)
        .await
        .expect("4 MiB there and back in 30 s");
    assert!(back == large, "what came back is not what was sent");
    drop(conn);

    // The HTTP site beside it answers as ever.
    let reply = get(http, "x.test", "/").await;
    assert_eq!(reply.status, 302);

    let total = 5 + 256 + large.len();
    eventually("the line of the connection", || async {
        let log = proxy.log();
        log.lines().any(|line| {
            line.contains("connection")
                && line.contains(&format!("site=tcp://:{port}"))
                && line.contains(&format!("upstream=127.0.0.1:{}", upstream.port))
                && line.contains(&format!("sent={total}"))
                // The name and its line feed came besides.
                && line.contains(&format!("received={}", total + 3))
        })
    })
    .await;
    assert!(
        proxy
            .log()
            .contains(&format!("listening on tcp://127.0.0.1:{port}")),
        "{}",
        proxy.log()
    );
}

/// Connections take turns over the upstreams, and with `balance ip_hash`
/// one client's all go to the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connections_are_spread_over_the_upstreams() {
    let (a, b) = (Echo::start("a").await, Echo::start("b").await);
    let (http, turns, sticky) = (free_port(), free_port(), free_port());
    let ports = format!(
        "tcp://:{turns} {{\n reverse_proxy 127.0.0.1:{0} 127.0.0.1:{1}\n}}\n\
         tcp://:{sticky} {{\n reverse_proxy 127.0.0.1:{0} 127.0.0.1:{1} {{\n  balance ip_hash\n }}\n}}\n",
        a.port, b.port
    );
    let _proxy = Proxy::start(&config(http, 10, &ports), http);
    wait_for_port(turns);
    wait_for_port(sticky);

    let mut reached = Vec::new();
    for _ in 0..10 {
        reached.push(connect(turns).await.1);
    }
    // Each in turn, give or take one that was not yet known to be up when
    // the first connection came.
    let to_a = reached.iter().filter(|name| *name == "a").count();
    assert!((4..=6).contains(&to_a), "{reached:?}");

    let mut reached = Vec::new();
    for _ in 0..10 {
        reached.push(connect(sticky).await.1);
    }
    assert!(
        reached.iter().all(|name| *name == reached[0]),
        "{reached:?}"
    );
}

/// An upstream that takes no connection is passed over, before anything
/// of the connection has gone anywhere: the client notices nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_that_is_down_is_passed_over() {
    let up = Echo::start("up").await;
    let (http, port, down) = (free_port(), free_port(), free_port());
    let ports = format!(
        "tcp://:{port} {{\n reverse_proxy 127.0.0.1:{down} 127.0.0.1:{}\n}}\n",
        up.port
    );
    let proxy = Proxy::start(&config(http, 10, &ports), http);
    wait_for_port(port);
    for _ in 0..6 {
        let (mut conn, name) = connect(port).await;
        assert_eq!(name, "up");
        assert_eq!(echoed(&mut conn, b"still here").await, Ok(()));
    }
    // With no upstream at all a connection is closed, and the log says why.
    drop(up);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert!(closes(&mut conn, Duration::from_secs(10)).await.is_some());
    eventually(
        "the line of the connection that reached nothing",
        || async {
            let log = proxy.log();
            log.contains("no upstream could be reached") || log.contains("no upstream is up")
        },
    )
    .await;
}

/// `allow` and `deny` say who may connect. Who may not is closed with
/// nothing said, and nothing of it reaches an upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_that_is_not_allowed_is_closed() {
    let upstream = Echo::start("db").await;
    let (http, open, closed, listed) = (free_port(), free_port(), free_port(), free_port());
    let ports = format!(
        "tcp://:{open} {{\n reverse_proxy 127.0.0.1:{0}\n allow 127.0.0.0/8\n}}\n\
         tcp://:{closed} {{\n reverse_proxy 127.0.0.1:{0}\n deny 127.0.0.1\n}}\n\
         tcp://:{listed} {{\n reverse_proxy 127.0.0.1:{0}\n allow 192.0.2.0/24\n}}\n",
        upstream.port
    );
    let proxy = Proxy::start(&config(http, 10, &ports), http);
    for port in [open, closed, listed] {
        wait_for_port(port);
    }
    assert_eq!(connect(open).await.1, "db");
    for port in [closed, listed] {
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut said = Vec::new();
        let read = conn.read_to_end(&mut said);
        let _ = tokio::time::timeout(Duration::from_secs(10), read)
            .await
            .expect("closed within 10 s");
        assert!(said.is_empty(), "{:?}", String::from_utf8_lossy(&said));
    }
    eventually("the lines of those that were refused", || async {
        let log = proxy.log();
        let refused = |port: u16| {
            log.lines().any(|line| {
                line.contains(&format!("site=tcp://:{port}"))
                    && line.contains("its address is not allowed here")
            })
        };
        refused(closed) && refused(listed)
    })
    .await;
}

/// On a port that listens on every address, IPv6's and IPv4's alike, an
/// IPv4 client is still an IPv4 address to `allow` and `deny`: the socket
/// gives it as one of IPv6 (`::ffff:127.0.0.1`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ipv4_client_of_a_port_on_every_address_is_judged_as_one() {
    let upstream = Echo::start("db").await;
    let (http, open, closed) = (free_port(), free_port(), free_port());
    let ports = format!(
        "tcp://:{open} {{\n reverse_proxy 127.0.0.1:{0}\n allow 127.0.0.0/8\n}}\n\
         tcp://:{closed} {{\n reverse_proxy 127.0.0.1:{0}\n deny 127.0.0.0/8\n}}\n",
        upstream.port
    );
    let config = config(http, 10, &ports).replace("bind 127.0.0.1", "bind ::");
    let proxy = Proxy::start(&config, http);
    for port in [open, closed] {
        wait_for_port(port);
    }
    assert_eq!(connect(open).await.1, "db");
    let mut conn = TcpStream::connect(("127.0.0.1", closed)).await.unwrap();
    let mut said = Vec::new();
    let read = conn.read_to_end(&mut said);
    let _ = tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .expect("closed within 10 s");
    assert!(said.is_empty(), "{:?}", String::from_utf8_lossy(&said));
    eventually("the line of the one refused", || async {
        proxy.log().lines().any(|line| {
            line.contains(&format!("site=tcp://:{closed}"))
                && line.contains("its address is not allowed here")
                && line.contains("client=127.0.0.1")
        })
    })
    .await;
}

/// An end that has said all it had to say is not the end of the connection:
/// the other end is told, and what it still says arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_end_may_finish_while_the_other_still_speaks() {
    let upstream = Echo::start_slow("slow", Duration::from_secs(2)).await;
    let (http, port) = (free_port(), free_port());
    let ports = format!(
        "tcp://:{port} {{\n reverse_proxy 127.0.0.1:{}\n}}\n",
        upstream.port
    );
    let _proxy = Proxy::start(&config(http, 10, &ports), http);
    wait_for_port(port);

    let (mut conn, name) = connect(port).await;
    assert_eq!(name, "slow");
    conn.write_all(b"that is all").await.unwrap();
    conn.shutdown().await.unwrap();
    let mut rest = Vec::new();
    let began = Instant::now();
    let read = conn.read_to_end(&mut rest);
    tokio::time::timeout(Duration::from_secs(20), read)
        .await
        .expect("the rest within 20 s")
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&rest), "that is allbye");
    // Its goodbye took two seconds, and was waited for.
    assert!(began.elapsed() >= Duration::from_millis(1500));
}

/// A connection on which neither end says anything for the `timeout` of
/// its port is closed, and one that speaks is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_with_nothing_said_is_closed_after_its_timeout() {
    let upstream = Echo::start("db").await;
    let (http, port) = (free_port(), free_port());
    let ports = format!(
        "tcp://:{port} {{\n reverse_proxy 127.0.0.1:{} {{\n  timeout 2\n }}\n}}\n",
        upstream.port
    );
    let proxy = Proxy::start(&config(http, 10, &ports), http);
    wait_for_port(port);

    let (mut quiet, _) = connect(port).await;
    let (mut busy, _) = connect(port).await;
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(4) {
        assert_eq!(echoed(&mut busy, b"tick").await, Ok(()));
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let closed = closes(&mut quiet, Duration::from_secs(10)).await;
    assert!(closed.is_some(), "{}", proxy.log());
    assert_eq!(echoed(&mut busy, b"still open").await, Ok(()));
    eventually("the line of the quiet one", || async {
        proxy.log().contains("nothing was said for 2s")
    })
    .await;
}

/// A proxy that stops closes its connections through ports within its
/// grace period, as it closes WebSockets, and leaves when they are gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_proxy_that_stops_closes_them_within_its_grace_period() {
    let upstream = Echo::start("db").await;
    let (http, port) = (free_port(), free_port());
    let ports = format!(
        "tcp://:{port} {{\n reverse_proxy 127.0.0.1:{}\n}}\n",
        upstream.port
    );
    let mut proxy = Proxy::start(&config(http, 3, &ports), http);
    wait_for_port(port);

    let mut open = Vec::new();
    for _ in 0..5 {
        let (mut conn, _) = connect(port).await;
        assert_eq!(echoed(&mut conn, b"before").await, Ok(()));
        open.push(conn);
    }
    let told = Instant::now();
    proxy.signal("TERM");
    for conn in open.iter_mut() {
        let closed = closes(conn, Duration::from_secs(10)).await;
        assert!(closed.is_some(), "{}", proxy.log());
    }
    assert!(
        told.elapsed() < Duration::from_secs(6),
        "{:?}",
        told.elapsed()
    );
    assert!(proxy.wait_exit(Duration::from_secs(10)), "{}", proxy.log());
}

/// `deny banned` on a port refuses whoever a site of the proxy has banned:
/// a port has no requests to count failures of, and goes by what the sites
/// found. A rule that only counts bans nobody here either, and a ban that
/// is lifted is lifted here too. It is asked when a connection or a
/// session begins.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_that_a_site_has_banned_is_refused_where_a_port_says_so() {
    let upstream = Echo::start("db").await;
    let datagrams = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let datagrams_port = datagrams.local_addr().unwrap().port();
    let answering = tokio::spawn(async move {
        let mut piece = [0u8; 1024];
        while let Ok((n, from)) = datagrams.recv_from(&mut piece).await {
            let _ = datagrams.send_to(&piece[..n], from).await;
        }
    });
    let (http, strict, open, udp) = (free_port(), free_port(), free_port(), free_port());
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n grace_period 10\n}}\n\
         http://counts.test {{\n ban for 10m after 2 failures count\n deny /forbidden/* 0.0.0.0/0\n redirect https://example.com\n}}\n\
         http://bans.test {{\n ban for 10m after 2 failures\n deny /forbidden/* 0.0.0.0/0\n redirect https://example.com\n}}\n\
         tcp://:{strict} {{\n reverse_proxy 127.0.0.1:{0}\n deny banned\n}}\n\
         tcp://:{open} {{\n reverse_proxy 127.0.0.1:{0}\n}}\n\
         udp://:{udp} {{\n reverse_proxy 127.0.0.1:{datagrams_port}\n deny banned\n}}\n",
        upstream.port
    );
    let proxy = Proxy::start(&config, http);
    for port in [strict, open] {
        wait_for_port(port);
    }
    // Whether a datagram from a new client comes back, asked a few times:
    // one may be lost before the proxy reads the port.
    let answered = |tries: usize| async move {
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(("127.0.0.1", udp)).await.unwrap();
        let mut piece = [0u8; 16];
        for _ in 0..tries {
            client.send(b"hi").await.unwrap();
            let came = tokio::time::timeout(Duration::from_millis(500), client.recv(&mut piece));
            if came.await.is_ok() {
                return true;
            }
        }
        false
    };
    let refused = |host: &'static str| async move { get(http, host, "/forbidden/x").await.status };
    let connects = |port: u16| async move {
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        line(&mut conn).await.is_some()
    };

    assert!(connects(strict).await && answered(20).await);
    // Whom a rule would ban that only counts is not banned.
    for _ in 0..3 {
        assert_eq!(refused("counts.test").await, 403);
    }
    eventually("the count", || async {
        proxy.log().contains("would be banned")
    })
    .await;
    assert!(connects(strict).await);

    // Two refused requests at a site that bans, and this address is shut
    // out of the site, and of the ports that say so.
    for _ in 0..2 {
        assert_eq!(refused("bans.test").await, 403);
    }
    eventually("the ban", || async {
        get(http, "bans.test", "/").await.status == 403
    })
    .await;
    assert!(!connects(strict).await, "{}", proxy.log());
    assert!(!answered(2).await);
    // A port that does not say so serves it as before.
    assert!(connects(open).await);
    eventually("the lines that say why", || async {
        let log = proxy.log();
        log.lines().any(|line| {
            line.contains(&format!("site=tcp://:{strict} "))
                && line.contains("its address is banned from bans.test")
        }) && log.contains("from addresses that a site has banned")
    })
    .await;

    // The ban is lifted: the ports take the address again.
    let (ok, said) = proxy.cli(&["unban", "127.0.0.1"]);
    assert!(ok, "{said}");
    assert!(connects(strict).await && answered(4).await);
    answering.abort();
}

/// What is said of a port in the config is checked when the proxy starts:
/// a reload that changes the ports is refused, and one that changes the
/// upstreams of a port is taken, for the connections that come after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_changes_the_upstreams_of_a_port_and_not_the_ports() {
    let (a, b) = (Echo::start("a").await, Echo::start("b").await);
    let (http, port, other) = (free_port(), free_port(), free_port());
    let with = |listen: u16, upstream: u16| {
        let ports = format!("tcp://:{listen} {{\n reverse_proxy 127.0.0.1:{upstream}\n}}\n");
        config(http, 10, &ports)
    };
    let proxy = Proxy::start(&with(port, a.port), http);
    wait_for_port(port);
    let (mut first, name) = connect(port).await;
    assert_eq!(name, "a");

    std::fs::write(&proxy.config, as_run(&with(port, b.port)).as_bytes()).unwrap();
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(ok, "{said}");
    assert_eq!(connect(port).await.1, "b");
    // The one from before is where it was.
    assert_eq!(echoed(&mut first, b"still with a").await, Ok(()));

    std::fs::write(&proxy.config, as_run(&with(other, b.port)).as_bytes()).unwrap();
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(!ok, "{said}");
    assert!(said.contains("the listening addresses changed"), "{said}");
    assert_eq!(connect(port).await.1, "b");
}

/// With `websocket_handover`, a connection through a port goes to the
/// proxy that takes over like a WebSocket: it is not closed, and what is
/// said on it afterwards goes through the new proxy. The old one leaves.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connections_go_to_the_proxy_that_takes_over() {
    let upstream = Echo::start("db").await;
    let (http, port) = (free_port(), free_port());
    let ports = format!(
        "tcp://:{port} {{\n reverse_proxy 127.0.0.1:{}\n}}\n",
        upstream.port
    );
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n grace_period 60\n websocket_handover\n}}\n\
         http://x.test {{\n redirect https://example.com\n}}\n{ports}"
    );
    let mut proxy = Proxy::start(&config, http);
    wait_for_port(port);

    let mut open = Vec::new();
    for n in 0..50 {
        let (mut conn, _) = connect(port).await;
        let said = format!("before {n}");
        assert_eq!(echoed(&mut conn, said.as_bytes()).await, Ok(()));
        open.push(conn);
    }
    // One is in the middle of something when it goes: what it sent is on
    // its way, and what comes back finds it at the new proxy.
    let large = bytes(2 * 1024 * 1024);
    let (mut busy, _) = connect(port).await;
    let (mut read, mut write) = busy.split();
    let sent = async {
        for piece in large.chunks(16 * 1024) {
            write.write_all(piece).await.unwrap();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    let came = async {
        let mut back = vec![0; large.len()];
        read.read_exact(&mut back).await.unwrap();
        back
    };
    let replaced = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let new = proxy.replacement(&config);
        let left = tokio::task::block_in_place(|| proxy.wait_exit(Duration::from_secs(30)));
        (new, left)
    };
    let all = async { tokio::join!(sent, came, replaced) };
    let ((), back, (new, left)) = tokio::time::timeout(Duration::from_secs(60), all)
        .await
        .expect("the hand-over and 2 MiB there and back in a minute");
    assert!(left, "{}", proxy.log());
    assert!(back == large, "what came back is not what was sent");

    let log = proxy.log();
    assert!(
        log.contains("0 WebSockets and 51 connections through ports handed to process"),
        "{log}"
    );
    assert!(log.contains("nothing is left to finish"), "{log}");
    assert!(
        new.log()
            .contains("took 0 WebSockets and 51 connections through ports"),
        "{}",
        new.log()
    );
    for (n, conn) in open.iter_mut().enumerate() {
        let said = format!("after {n}");
        assert_eq!(echoed(conn, said.as_bytes()).await, Ok(()), "{}", new.log());
    }
    assert_eq!(echoed(&mut busy, b"and after").await, Ok(()));
    drop(open);
    drop(busy);
    eventually(
        "the lines of the connections, in the new proxy's log",
        || async {
            let log = new.log();
            let lines = log
                .lines()
                .filter(|line| line.contains("connection") && line.contains("handed_over=1"));
            lines.count() == 51
        },
    )
    .await;
    new.stop();
}
