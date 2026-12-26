mod common;

use std::time::Duration;

use common::*;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{WebSocketStream, accept_async, client_async};

/// A WebSocket server that echoes text.
async fn echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut ws) = accept_async(conn).await else {
                    return;
                };
                while let Some(Ok(message)) = ws.next().await {
                    if let Message::Text(text) = message
                        && ws.send(Message::text(text)).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// Opens a connection, asks for a page on it and leaves it open with
/// nothing more asked, as a browser does.
async fn idle(port: u16) -> TcpStream {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    conn.write_all(b"GET / HTTP/1.1\r\nHost: web.test\r\n\r\n")
        .await
        .unwrap();
    let mut answer = Vec::new();
    let mut buf = [0u8; 4096];
    // The upstream's answer ends with the request it was sent.
    while !answer.ends_with(b"\r\n\r\n") || !answer.starts_with(b"HTTP/1.1 200") {
        let n = conn.read(&mut buf).await.unwrap();
        assert!(n > 0, "closed before the answer was whole");
        answer.extend_from_slice(&buf[..n]);
    }
    conn
}

/// Whether the other end has closed the connection.
async fn closed(conn: &mut TcpStream) -> bool {
    let mut buf = [0u8; 16];
    matches!(
        tokio::time::timeout(Duration::from_millis(50), conn.read(&mut buf)).await,
        Ok(Ok(0) | Err(_))
    )
}

async fn websocket(port: u16) -> Option<WebSocketStream<TcpStream>> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
    let opening = client_async("ws://ws.test/", tcp);
    let (ws, _) = tokio::time::timeout(Duration::from_secs(5), opening)
        .await
        .ok()?
        .ok()?;
    Some(ws)
}

fn metric(metrics: &str, name: &str) -> f64 {
    let line = metrics.lines().find_map(|l| l.strip_prefix(name));
    line.unwrap_or_else(|| panic!("no {name} in:\n{metrics}"))
        .trim()
        .parse()
        .unwrap()
}

/// A process that has used up the files it may open can accept nothing, not
/// even the health check that says it is alive. So the proxy stops short of
/// that: it closes idle connections to make room, then turns new ones away,
/// and goes on answering.
#[tokio::test]
async fn out_of_room_the_proxy_keeps_answering() {
    // This test holds some two hundred connections itself.
    use nix::sys::resource::{Resource, getrlimit, setrlimit};
    let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
    if soft < 2048 {
        setrlimit(Resource::RLIMIT_NOFILE, hard.min(4096), hard).unwrap();
    }

    let web = Upstream::start("web").await;
    let sockets = echo().await;
    let (port, admin) = (free_port(), free_port());
    let proxy = Proxy::start_with_files(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin :{admin}\n}}\n\
             http://web.test {{\n reverse_proxy :{}\n}}\n\
             http://ws.test {{\n reverse_proxy :{sockets}\n}}\n",
            web.port
        ),
        port,
        256,
    );
    assert!(
        proxy.log().contains("room for about"),
        "the proxy did not say how much room it has:\n{}",
        proxy.log()
    );

    // Twenty connections with nothing going on, then more WebSockets than
    // the files allow.
    let mut resting = Vec::new();
    for _ in 0..20 {
        resting.push(idle(port).await);
    }
    // Idle for a few seconds, which is what makes them the ones to close.
    tokio::time::sleep(Duration::from_secs(4)).await;
    let mut open = Vec::new();
    let mut refused = 0;
    for _ in 0..110 {
        match websocket(port).await {
            Some(ws) => open.push(ws),
            None => refused += 1,
        }
    }
    // 256 files are room for fewer than 110 proxied connections, whatever
    // the number of workers. How many it is depends on that number, since
    // every worker keeps some files back for itself: the proxy says how
    // many at its start, and most of those are taken.
    let log = proxy.log();
    let said = log.split("room for about ").nth(1).unwrap_or_default();
    let room: usize = said.split(' ').next().unwrap_or_default().parse().unwrap();
    assert!(
        refused > 0 && open.len() <= room && open.len() >= room * 3 / 4,
        "{} open, {refused} refused, with room for {room}",
        open.len()
    );

    // The idle ones were closed to make room before anyone was refused.
    let mut gone = 0;
    for conn in &mut resting {
        gone += closed(conn).await as usize;
    }
    assert_eq!(gone, resting.len());

    // The proxy still says it is alive, and what happened.
    assert_eq!(get(admin, "x", "/healthz").await.status, 200);
    let metrics = get(admin, "x", "/metrics").await.body;
    assert!(metric(&metrics, "porten_connection_room_used_ratio") > 0.9);
    assert!(metric(&metrics, "porten_connections_refused_total") >= refused as f64);
    // What the limit is, what it leaves room for, and what connections
    // hold: each WebSocket a file to its client and one to its upstream.
    assert_eq!(metric(&metrics, "process_max_fds"), 256.0);
    assert_eq!(
        metric(&metrics, "porten_connection_room_files") as usize / 2,
        room
    );
    assert!(metric(&metrics, "porten_connection_room_used_files") >= (2 * open.len()) as f64);
    // So few files are worth a warning, but where no more can be had.
    let line = (log.lines())
        .find(|line| line.contains("room for about"))
        .unwrap_or_default();
    assert_eq!(
        line.contains(" WARN ") && line.contains("LimitNOFILE"),
        !cfg!(target_os = "macos"),
        "{line}"
    );
    assert_eq!(
        metric(&metrics, "porten_idle_connections_closed_total"),
        resting.len() as f64
    );
    assert!(
        proxy.log().contains("no room for more connections"),
        "{}",
        proxy.log()
    );

    // It stopped short of the limit: at no point was it out of files.
    assert!(
        !proxy.log().contains("Too many open files"),
        "{}",
        proxy.log()
    );

    // Those that got in work.
    for (i, ws) in open.iter_mut().enumerate().step_by(7) {
        ws.send(Message::text(format!("still here {i}")))
            .await
            .unwrap();
        let answer = ws.next().await.unwrap().unwrap();
        assert_eq!(answer, Message::text(format!("still here {i}")));
    }

    // And as soon as some leave, others get in.
    open.truncate(open.len() / 2);
    eventually("there is room again", || async {
        websocket(port).await.is_some()
    })
    .await;
    assert_eq!(get(port, "web.test", "/").await.status, 200);
}

/// An upstream that reads each request with its body and answers how long
/// the body was.
async fn counting() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut data = Vec::new();
                let mut buf = [0u8; 16384];
                loop {
                    let head = loop {
                        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                            break end + 4;
                        }
                        match conn.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => data.extend_from_slice(&buf[..n]),
                        }
                    };
                    let length = String::from_utf8_lossy(&data[..head])
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                        .map_or(0, |(_, value)| value.trim().parse::<usize>().unwrap());
                    while data.len() < head + length {
                        match conn.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => data.extend_from_slice(&buf[..n]),
                        }
                    }
                    data.drain(..head + length);
                    let body = format!("a body of {length} bytes");
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if conn.write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// Reads from `conn` until `ending` has come, or it is closed, or five
/// seconds have passed, and returns all of it.
async fn until(conn: &mut TcpStream, ending: &str) -> String {
    let mut answer = Vec::new();
    let mut buf = [0u8; 16384];
    let reading = async {
        while !answer.ends_with(ending.as_bytes()) {
            match conn.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => answer.extend_from_slice(&buf[..n]),
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), reading).await;
    String::from_utf8_lossy(&answer).to_string()
}

#[tokio::test]
async fn what_a_client_does_wrong_is_no_error_of_the_proxy() {
    let upstream = counting().await;
    let http = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n log json\n}}\nhttp://web.test {{\n reverse_proxy :{upstream}\n}}\n"
        ),
        http,
    );
    // A head that is too large, half a head and then nothing, nothing at
    // all, and what is no request.
    let sent = [
        format!(
            "GET / HTTP/1.1\r\nHost: web.test\r\nX-Filler: {}\r\n\r\n",
            "a".repeat(70_000)
        ),
        "GET / HTTP/1.1\r\nHost: web".to_string(),
        String::new(),
        "\u{16}\u{3}\u{1}\u{2}\u{0}\u{1}\u{0}\u{1}\u{fc}\u{3}\u{3}\r\n\r\n".to_string(),
    ];
    for request in &sent {
        for _ in 0..5 {
            let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
            let _ = conn.write_all(request.as_bytes()).await;
            let _ = conn.shutdown().await;
            let mut rest = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut rest)).await;
        }
    }
    // The proxy is well, and says nothing else of itself: an error in its
    // log is for what is wrong with it, not for what anyone can send.
    let answer = get(http, "web.test", "/").await;
    assert_eq!(answer.status, 200);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let log = proxy.log();
    let errors: Vec<_> = log
        .lines()
        .filter(|line| line.contains("\"level\":\"error\""))
        .collect();
    assert!(
        errors.is_empty(),
        "{} lines:\n{}",
        errors.len(),
        errors.join("\n")
    );
    // Who sent a head that was too large is there to read, as news.
    let left = "127.0.0.1 is left: the head of the request is larger than 64 KiB";
    let told: Vec<_> = log.lines().filter(|line| line.contains(left)).collect();
    assert_eq!(told.len(), 5, "{log}");
    assert!(told[0].contains("\"level\":\"info\""), "{}", told[0]);
}

#[tokio::test]
async fn a_request_head_may_be_only_so_large() {
    let upstream = counting().await;
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\nhttp://web.test {{\n reverse_proxy :{upstream}\n}}\n"
        ),
        http,
    );
    let connect = || TcpStream::connect(("127.0.0.1", http));
    let head = |filler: usize| {
        format!(
            "GET / HTTP/1.1\r\nHost: web.test\r\nX-Filler: {}\r\n",
            "a".repeat(filler)
        )
    };

    // Sixty kilobytes are a head, time and again on one connection: each
    // request is measured by itself.
    let mut conn = connect().await.unwrap();
    for _ in 0..3 {
        let request = format!("{}\r\n", head(60_000));
        conn.write_all(request.as_bytes()).await.unwrap();
        let answer = until(&mut conn, "a body of 0 bytes").await;
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    }

    // A body is not a head, however large and in whatever pieces it comes
    // after one, also after a head that was large itself.
    for filler in [10, 60_000] {
        let request = format!(
            "{}Content-Length: 300000\r\n\r\n{}",
            head(filler),
            "b".repeat(300_000)
        );
        conn.write_all(request.as_bytes()).await.unwrap();
        let answer = until(&mut conn, "a body of 300000 bytes").await;
        assert!(answer.ends_with("a body of 300000 bytes"), "{answer}");
    }

    // Seventy kilobytes are not a head, whether it ends or not. The client
    // is told so and left.
    for ending in ["\r\n", ""] {
        let mut conn = connect().await.unwrap();
        let request = format!("{}{ending}", head(70_000));
        conn.write_all(request.as_bytes()).await.unwrap();
        let answer = until(&mut conn, "never").await;
        assert!(answer.starts_with("HTTP/1.1 431 "), "{answer:.80}");
        assert!(closed(&mut conn).await);
    }

    // Nor are empty lines without end, which may come before a request.
    let mut conn = connect().await.unwrap();
    conn.write_all("\r\n".repeat(40_000).as_bytes())
        .await
        .unwrap();
    let answer = until(&mut conn, "never").await;
    assert!(answer.starts_with("HTTP/1.1 431 "), "{answer:.80}");
}

#[tokio::test]
async fn a_request_head_may_take_only_so_long() {
    let upstream = counting().await;
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\nhttp://web.test {{\n reverse_proxy :{upstream}\n}}\n"
        ),
        http,
    );
    // A head that arrives a byte at a time, for as long as it is let. Every
    // byte is in time for a limit from one read to the next.
    let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    conn.write_all(b"GET / HTTP/1.1\r\nHost: web.test\r\nX-Slow: ")
        .await
        .unwrap();
    let began = std::time::Instant::now();
    let mut answer = Vec::new();
    let mut buf = [0u8; 1024];
    let left = loop {
        if conn.write_all(b"a").await.is_err() {
            break began.elapsed();
        }
        match tokio::time::timeout(Duration::from_millis(250), conn.read(&mut buf)).await {
            Ok(Ok(0) | Err(_)) => break began.elapsed(),
            Ok(Ok(n)) => answer.extend_from_slice(&buf[..n]),
            Err(_) => {}
        }
        assert!(
            began.elapsed() < Duration::from_secs(20),
            "still open after twenty seconds"
        );
    };
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.starts_with("HTTP/1.1 408 "), "{answer}");
    assert!(
        left > Duration::from_secs(9) && left < Duration::from_secs(13),
        "left after {left:?}"
    );

    // A connection with nothing asked on it yet is not a slow head: it may
    // wait as long as an idle one may, and is then served like any other.
    let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    tokio::time::sleep(Duration::from_secs(12)).await;
    conn.write_all(b"GET / HTTP/1.1\r\nHost: web.test\r\n\r\n")
        .await
        .unwrap();
    let answer = until(&mut conn, "a body of 0 bytes").await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
}

/// GET over HTTPS for `host`, from the proxy on this machine.
async fn https_get(port: u16, host: &'static str) -> Option<u16> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(host, ([127, 0, 0, 1], port).into())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let response = client.get(format!("https://{host}:{port}/")).send().await;
    response.map(|r| r.status().as_u16()).ok()
}

/// A connection is a file from the moment it is accepted, which over TLS is
/// before its handshake. Clients that connect and say nothing are counted
/// from then, only so many of them are kept, and the ones kept longest make
/// way for a client that means it.
#[tokio::test]
async fn connections_that_never_begin_their_handshake_leave_room() {
    // This test holds some six hundred connections itself.
    use nix::sys::resource::{Resource, getrlimit, setrlimit};
    let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
    if soft < 2048 {
        setrlimit(Resource::RLIMIT_NOFILE, hard.min(4096), hard).unwrap();
    }

    let web = Upstream::start("web").await;
    let (port, https, admin) = (free_port(), free_port(), free_port());
    let proxy = Proxy::start_with_files(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n https_port {https}\n admin :{admin}\n handshake_timeout 9\n}}\n\
             internal.test {{\n tls internal\n reverse_proxy :{}\n}}\n",
            web.port
        ),
        // Every connection to the port of the sites is counted, so the check
        // that the proxy listens is made where none is: one made there, and
        // closed before the proxy took it, would be one more turned away
        // than this test makes.
        admin,
        512,
    );
    // The proxy takes connections there, and has none left of the check.
    // The admin port listens before the others: until they do, a request is
    // refused, which leaves nothing behind to count.
    eventually("the port of the sites to answer", || async {
        https_get(https, "internal.test").await == Some(200)
    })
    .await;
    eventually("the proxy to be done with the check", || async {
        let metrics = get(admin, "x", "/metrics").await.body;
        metric(&metrics, "porten_tls_handshakes ") == 0.0
            && metric(&metrics, "porten_connection_room_used_files") == 0.0
    })
    .await;
    // How many proxied connections there is room for, of two files each:
    // as many handshakes may be under way.
    let log = proxy.log();
    let said = log.split("room for about ").nth(1).unwrap_or_default();
    let room: usize = said.split(' ').next().unwrap_or_default().parse().unwrap();
    // Whether the proxy has closed a connection that says nothing.
    async fn shut(conn: &mut TcpStream) -> bool {
        let mut buf = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_millis(2), conn.read(&mut buf));
        matches!(read.await, Ok(Ok(0) | Err(_)))
    }

    // More of them than the proxy has files.
    let began = std::time::Instant::now();
    let mut silent = Vec::new();
    for _ in 0..600 {
        if let Ok(conn) = TcpStream::connect(("127.0.0.1", https)).await {
            silent.push(conn);
        }
    }
    // The proxy still says it is alive, and never was out of files.
    assert_eq!(get(admin, "x", "/healthz").await.status, 200);
    assert!(
        !proxy.log().contains("Too many open files"),
        "{}",
        proxy.log()
    );
    // Some were kept, as many as half of the room is for, and each of
    // them is counted. The others were closed as they came.
    let counts = || async {
        let metrics = get(admin, "x", "/metrics").await.body;
        let kept = metric(&metrics, "porten_tls_handshakes ") as usize;
        let turned_away = metric(&metrics, "porten_connections_refused_total") as usize;
        let given_up = metric(&metrics, "porten_idle_connections_closed_total") as usize;
        (kept, turned_away + given_up, metrics)
    };
    let all = silent.len();
    let (kept, metrics) = loop {
        let (kept, closed, metrics) = counts().await;
        if kept + closed == all {
            break (kept, metrics);
        }
        assert!(
            began.elapsed() < Duration::from_secs(5),
            "{kept} kept and {closed} closed of {all}:\n{}",
            proxy.log()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        kept >= 4 && kept <= room.max(4),
        "{kept} kept, with room for {room}"
    );
    assert!(metric(&metrics, "porten_connection_room_used_ratio") > 0.0);
    let mut open = 0;
    for conn in &mut silent {
        open += !shut(conn).await as usize;
    }
    assert_eq!(open, kept);

    // A client that means it comes a few seconds later, when those that
    // were kept have had their chance: it is served at the cost of one.
    tokio::time::sleep(Duration::from_millis(4500).saturating_sub(began.elapsed())).await;
    assert_eq!(https_get(https, "internal.test").await, Some(200));
    // Which was before their own time was over.
    assert!(
        began.elapsed() < Duration::from_secs(8),
        "{:?}",
        began.elapsed()
    );
    let mut open = 0;
    for conn in &mut silent {
        open += !shut(conn).await as usize;
    }
    assert!(open < kept, "{open} of {kept} still open");

    // And all of them are gone when their time is over.
    eventually("the handshakes to be given up", || async {
        let metrics = get(admin, "x", "/metrics").await.body;
        metric(&metrics, "porten_tls_handshakes ") == 0.0
    })
    .await;
    for conn in &mut silent {
        assert!(closed(conn).await);
    }
    // Which is said, of every one that was still there.
    let metrics = get(admin, "x", "/metrics").await.body;
    let late = metric(&metrics, "porten_tls_handshakes_timed_out_total") as usize;
    assert_eq!(late, open);
    assert_eq!(https_get(https, "internal.test").await, Some(200));
}

/// A handshake has `handshake_timeout` from when its client connected,
/// whether the client says nothing or a little now and then.
#[tokio::test]
async fn a_handshake_may_take_only_so_long() {
    let web = Upstream::start("web").await;
    let (port, https) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n https_port {https}\n handshake_timeout 2\n}}\n\
             internal.test {{\n tls internal\n reverse_proxy :{}\n}}\n",
            web.port
        ),
        https,
    );
    let began = std::time::Instant::now();
    let silent = TcpStream::connect(("127.0.0.1", https)).await.unwrap();
    // The beginning of an opening message of 508 bytes, and one more of
    // them every so often.
    let mut slow = TcpStream::connect(("127.0.0.1", https)).await.unwrap();
    let beginning = [0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc];
    slow.write_all(&beginning).await.unwrap();
    let (mut slow, mut dripping) = slow.into_split();
    let drip = tokio::spawn(async move {
        while dripping.write_all(&[0]).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    });
    let mut silent = silent;
    let mut buf = [0u8; 16];
    for (name, read) in [
        ("silent", silent.read(&mut buf).await),
        ("slow", slow.read(&mut [0u8; 16]).await),
    ] {
        assert!(matches!(read, Ok(0) | Err(_)), "{name}: {read:?}");
        let after = began.elapsed();
        assert!(
            (Duration::from_millis(1800)..Duration::from_secs(6)).contains(&after),
            "{name}: closed after {after:?}"
        );
    }
    drip.abort();
    // One that goes about it as usual is served.
    assert_eq!(https_get(https, "internal.test").await, Some(200));
}

/// The files that connections may hold, as the proxy said at its start, to
/// within one: it says how many connections that is room for, at two files
/// each. How many it is depends on the number of workers, which is the
/// number of processors.
fn room_of(proxy: &Proxy) -> usize {
    let log = proxy.log();
    let said = log.split("room for about ").nth(1).unwrap_or_default();
    let connections: usize = said.split(' ').next().unwrap_or_default().parse().unwrap();
    connections * 2
}

/// These tests hold some hundreds of connections themselves.
fn many_files() {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};
    let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
    if soft < 4096 {
        setrlimit(Resource::RLIMIT_NOFILE, hard.min(4096), hard).unwrap();
    }
}

/// A connection that came in and got its place is of use only if what is
/// asked on it can be passed on. So the last of the room is kept for
/// requests on connections that are open: when connections have taken all
/// they may, a request over HTTP/2 still has a file for its upstream. When
/// that part is used up as well, a request waits a moment and is then
/// refused in the words that say nothing was done with it, for its client
/// to ask again; the connection it came on stays as it was.
#[tokio::test]
async fn a_request_on_an_open_connection_has_room_kept_for_it() {
    many_files();
    let web = Upstream::start("web").await;
    let slow = Upstream::start_slow("slow", Duration::from_secs(4)).await;
    let sockets = echo().await;
    let (port, admin) = (free_port(), free_port());
    let proxy = Proxy::start_with_files(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin :{admin}\n}}\n\
             http://fast.test {{\n reverse_proxy :{}\n}}\n\
             http://slow.test {{\n reverse_proxy :{}\n}}\n\
             http://ws.test {{\n reverse_proxy :{sockets}\n}}\n",
            web.port, slow.port
        ),
        port,
        1024,
    );
    let room = room_of(&proxy);
    let kept = room / 16;
    assert!((8..=80).contains(&kept), "room for {room} files");
    // One connection of HTTP/2, open before the room fills up.
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let ask = |host: &'static str| {
        let client = client.clone();
        async move {
            let mut client = client.ready().await.expect("the connection is open");
            let request = http::Request::get(format!("http://{host}/"))
                .body(())
                .unwrap();
            let (response, _) = client.send_request(request, true).unwrap();
            match response.await {
                Ok(response) => Ok(response.status().as_u16()),
                Err(e) => Err(e.reason()),
            }
        }
    };
    assert_eq!(ask("fast.test").await, Ok(200));

    // WebSockets take every place that connections may have: until ten
    // were turned away.
    let mut open = Vec::new();
    let mut turned_away = 0;
    while turned_away < 10 {
        assert!(open.len() <= room / 2, "the room has no end");
        match websocket(port).await {
            Some(ws) => open.push(ws),
            None => turned_away += 1,
        }
    }
    let refused = || async {
        let metrics = get(admin, "x", "/metrics").await.body;
        metric(&metrics, "porten_requests_refused_total") as usize
    };
    // What is asked on the connection that was open is passed on.
    for _ in 0..5 {
        assert_eq!(ask("fast.test").await, Ok(200));
    }
    assert_eq!(refused().await, 0);

    // Requests that take long, twenty more at once than what is kept for
    // requests: as many are passed on as there are files, to within the
    // one or two that the connections left over. The others wait a moment
    // and are refused, each in the words for it.
    let asked: Vec<_> = (0..kept + 20)
        .map(|_| tokio::spawn(ask("slow.test")))
        .collect();
    let (mut passed_on, mut were_refused) = (0, 0);
    for asked in asked {
        match asked.await.unwrap() {
            Ok(200) => passed_on += 1,
            Err(Some(h2::Reason::REFUSED_STREAM)) => were_refused += 1,
            other => panic!("{other:?}\n{}", proxy.log()),
        }
    }
    assert!(
        (kept - 1..=kept + 3).contains(&passed_on),
        "{passed_on} were passed on, {were_refused} refused, with {kept} of {room} files kept"
    );
    assert_eq!(refused().await, were_refused);
    // The connection is as it was, and with the files given back the next
    // request is passed on.
    assert_eq!(ask("fast.test").await, Ok(200));
    assert_eq!(refused().await, were_refused);
    drop(open);
}

/// When room is needed, the connections on which nothing was answered yet
/// are closed before any that was kept open after an answer, however long
/// those have been idle: one that was served is somebody's who may come
/// back to it, and one that came in and asked nothing holds a place and
/// no more.
#[tokio::test]
async fn a_connection_that_was_answered_outlasts_one_that_only_came_in() {
    many_files();
    let web = Upstream::start("web").await;
    let sockets = echo().await;
    let (port, admin) = (free_port(), free_port());
    let proxy = Proxy::start_with_files(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin :{admin}\n}}\n\
             http://web.test {{\n reverse_proxy :{}\n}}\n\
             http://ws.test {{\n reverse_proxy :{sockets}\n}}\n",
            web.port
        ),
        port,
        1024,
    );
    let room = room_of(&proxy);
    // Eight that were answered, and are the longer idle; then three that
    // only came in.
    let mut answered = Vec::new();
    for _ in 0..8 {
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        conn.write_all(b"GET / HTTP/1.1\r\nHost: web.test\r\n\r\n")
            .await
            .unwrap();
        let said = heard(&mut conn, Duration::from_millis(300)).await;
        assert!(said.starts_with("HTTP/1.1 200"), "{said}");
        answered.push(conn);
    }
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let mut came = Vec::new();
    for _ in 0..3 {
        came.push(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    }
    // All of them idle for long enough to be given up, and for longer:
    // the proxy counts the seconds as it gets to it.
    tokio::time::sleep(Duration::from_millis(4500)).await;
    let closed_for_room = || async {
        let metrics = get(admin, "x", "/metrics").await.body;
        metric(&metrics, "porten_idle_connections_closed_total")
    };
    assert_eq!(closed_for_room().await, 0.0);
    // WebSockets take the room, until three connections were closed for
    // them, or a few more: one is asked to go for each that finds none.
    let mut open = Vec::new();
    while closed_for_room().await < 3.0 {
        assert!(open.len() <= room / 2, "the room has no end");
        open.extend(websocket(port).await);
    }
    let closed = closed_for_room().await;
    assert!(closed <= 5.0, "{closed} were closed");
    // Whether a connection was closed: it ends, where one that is open
    // says nothing.
    async fn is_closed(conn: &mut TcpStream) -> bool {
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_millis(300), conn.read(&mut byte)).await;
        matches!(read, Ok(Ok(0) | Err(_)))
    }
    let mut gone = (0, 0);
    for conn in &mut came {
        gone.0 += usize::from(is_closed(conn).await);
    }
    for conn in &mut answered {
        gone.1 += usize::from(is_closed(conn).await);
    }
    // The three that only came in, and of the others as many as were
    // closed beyond those.
    assert_eq!(gone, (3, closed as usize - 3), "{closed} were closed");
    drop(open);
}

/// An HTTP/2 connection with nothing in flight is idle as an HTTP/1.1
/// connection between two requests is: when room is needed for another
/// connection, it is told to go on elsewhere and closed. One with a
/// request in flight stays, and the request is answered.
#[tokio::test]
async fn an_idle_http2_connection_makes_room_for_another() {
    many_files();
    let web = Upstream::start("web").await;
    // Slow enough to be in flight for all of the test, on a machine that
    // takes its time to open a few hundred WebSockets.
    let slow = Upstream::start_slow("slow", Duration::from_secs(20)).await;
    let sockets = echo().await;
    let (port, admin) = (free_port(), free_port());
    let proxy = Proxy::start_with_files(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin :{admin}\n}}\n\
             http://web.test {{\n reverse_proxy :{}\n}}\n\
             http://slow.test {{\n reverse_proxy :{}\n}}\n\
             http://ws.test {{\n reverse_proxy :{sockets}\n}}\n",
            web.port, slow.port
        ),
        port,
        1024,
    );
    let room = room_of(&proxy);
    // A connection of HTTP/2, what asks on it, and what is done when the
    // connection is over.
    let connect = || async {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (client, connection) = h2::client::handshake(tcp).await.unwrap();
        (client, tokio::spawn(connection))
    };
    let ask = |client: &h2::client::SendRequest<bytes::Bytes>, host: &'static str| {
        let client = client.clone();
        async move {
            let mut client = client.ready().await.expect("the connection is open");
            let request = http::Request::get(format!("http://{host}/"))
                .body(())
                .unwrap();
            let (response, _) = client.send_request(request, true).unwrap();
            response.await.map(|response| response.status().as_u16())
        }
    };
    // Three that were answered and have nothing more to ask, one that only
    // came in, and one whose request takes long.
    let mut idle = Vec::new();
    for _ in 0..3 {
        let (client, over) = connect().await;
        assert_eq!(ask(&client, "web.test").await.ok(), Some(200));
        idle.push((client, over));
    }
    idle.push(connect().await);
    let (busy, busy_over) = connect().await;
    let asked = tokio::spawn(ask(&busy, "slow.test"));
    // All of them idle for long enough to be given up, and for longer:
    // the proxy counts the seconds as it gets to it.
    tokio::time::sleep(Duration::from_millis(4500)).await;
    let closed_for_room = || async {
        let metrics = get(admin, "x", "/metrics").await.body;
        metric(&metrics, "porten_idle_connections_closed_total")
    };
    assert_eq!(closed_for_room().await, 0.0);
    // WebSockets take the room, until the four were closed for them.
    let (mut open, mut turned_away) = (Vec::new(), 0);
    while closed_for_room().await < 4.0 {
        assert!(open.len() <= room / 2, "the room has no end");
        match websocket(port).await {
            Some(ws) => open.push(ws),
            None => turned_away += 1,
        }
        assert!(
            turned_away < 40,
            "nothing is closed for room: {}\n{}",
            closed_for_room().await,
            proxy.log()
        );
    }
    assert_eq!(closed_for_room().await, 4.0);
    for (_, over) in idle {
        let over = tokio::time::timeout(Duration::from_secs(3), over).await;
        assert!(over.is_ok(), "an idle connection is still open");
    }
    // More of them find what the four gave back, and then nothing: no
    // other connection is asked to go for them.
    let mut turned_away = 0;
    while turned_away < 3 {
        assert!(open.len() <= room / 2, "the room has no end");
        match websocket(port).await {
            Some(ws) => open.push(ws),
            None => turned_away += 1,
        }
    }
    assert_eq!(closed_for_room().await, 4.0);
    // The one with a request in flight is as it was.
    assert!(!busy_over.is_finished(), "{}", proxy.log());
    assert_eq!(asked.await.unwrap().ok(), Some(200), "{}", proxy.log());
    drop(open);
}

/// A client that takes its time with its handshake or with the head of a
/// request holds a place for as long as it is let. While more than half of
/// the room is taken it is let for less: down to four seconds when the
/// room is full.
#[tokio::test]
async fn one_that_is_slow_to_say_something_has_less_time_while_the_room_is_full() {
    many_files();
    let web = Upstream::start("web").await;
    let sockets = echo().await;
    let (port, https) = (free_port(), free_port());
    let proxy = Proxy::start_with_files(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n https_port {https}\n}}\n\
             http://web.test {{\n reverse_proxy :{}\n}}\n\
             internal.test {{\n tls internal\n reverse_proxy :{}\n}}\n\
             http://ws.test {{\n reverse_proxy :{sockets}\n}}\n",
            web.port, web.port
        ),
        port,
        1024,
    );
    let room = room_of(&proxy);
    // WebSockets take every place that connections may have, and then
    // three of them leave.
    let (mut open, mut turned_away) = (Vec::new(), 0);
    while turned_away < 3 {
        assert!(open.len() <= room / 2, "the room has no end");
        match websocket(port).await {
            Some(ws) => open.push(ws),
            None => turned_away += 1,
        }
    }
    for _ in 0..3 {
        let mut ws = open.pop().unwrap();
        let _ = ws.close(None).await;
    }
    // A connection for TLS that says nothing, for as long as it is let: how
    // long that was, and whether it was closed then. One that is closed at
    // once found the places still taken, and comes again.
    let silent = tokio::spawn(async move {
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let mut conn = TcpStream::connect(("127.0.0.1", https)).await.unwrap();
            let began = std::time::Instant::now();
            let mut buf = [0u8; 16];
            let read = tokio::time::timeout(Duration::from_secs(20), conn.read(&mut buf)).await;
            let left = began.elapsed();
            if left > Duration::from_secs(1) {
                return Some((matches!(read, Ok(Ok(0) | Err(_))), left));
            }
        }
        None
    });
    // A head that arrives a byte at a time, for as long as it is let. One
    // that is closed at once found the places still taken, and comes again.
    let mut tries = 0;
    let (answer, left) = loop {
        tries += 1;
        assert!(tries < 20, "never let in\n{}", proxy.log());
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let began = std::time::Instant::now();
        if (conn
            .write_all(b"GET / HTTP/1.1\r\nHost: web.test\r\nX-Slow: ")
            .await)
            .is_err()
        {
            continue;
        }
        let mut answer = Vec::new();
        let mut buf = [0u8; 1024];
        let left = loop {
            if conn.write_all(b"a").await.is_err() {
                break began.elapsed();
            }
            match tokio::time::timeout(Duration::from_millis(250), conn.read(&mut buf)).await {
                Ok(Ok(0) | Err(_)) => break began.elapsed(),
                Ok(Ok(n)) => answer.extend_from_slice(&buf[..n]),
                Err(_) => {}
            }
            assert!(
                began.elapsed() < Duration::from_secs(20),
                "still open after twenty seconds"
            );
        };
        if !answer.is_empty() || left > Duration::from_secs(1) {
            break (String::from_utf8_lossy(&answer).into_owned(), left);
        }
    };
    assert!(answer.starts_with("HTTP/1.1 408 "), "{answer}");
    // With all but a sixteenth of the room taken, which is kept for
    // requests, that is under five seconds; with none of it, ten.
    let pressed = Duration::from_millis(3900)..Duration::from_millis(7500);
    assert!(pressed.contains(&left), "left after {left:?}");
    let (closed, left) = silent.await.unwrap().expect("never let in");
    assert!(
        closed && pressed.contains(&left),
        "{closed}, after {left:?}"
    );
    drop(open);
}

/// What a client of TLS says first, as the program `kind` says it: those
/// of one program say it alike, and each program offers ciphers of its
/// own choice.
fn opening_message(kind: usize) -> Vec<u8> {
    let mut provider = rustls::crypto::ring::default_provider();
    let mut older = 0;
    provider.cipher_suites.retain(|suite| {
        let rustls::SupportedCipherSuite::Tls12(_) = suite else {
            return true;
        };
        older += 1;
        kind & (1 << (older - 1)) == 0
    });
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = rustls::pki_types::ServerName::try_from("internal.test").unwrap();
    let mut client = rustls::ClientConnection::new(std::sync::Arc::new(tls), name).unwrap();
    let mut message = Vec::new();
    client.write_tls(&mut message).unwrap();
    message
}

/// Clients that connect and say nothing have every place a handshake can
/// have. One that means it is let in at once at the cost of one of them,
/// without the second or two that a handshake under way is given. And of
/// those that say what a client says first and then no more, one kind has
/// no part in the last eighth of the places, whatever addresses it comes
/// from: more of that kind are closed as soon as they have said it, while
/// clients of other kinds have their handshakes.
///
/// They come through a load balancer that says whose they are, so that no
/// address has a share to run into.
#[tokio::test]
async fn those_that_say_nothing_make_way_at_once_and_one_kind_leaves_the_last_places() {
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    many_files();
    let web = Upstream::start("web").await;
    let (port, https, admin) = (free_port(), free_port(), free_port());
    let proxy = Proxy::start_with_files(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n https_port {https}\n admin :{admin}\n handshake_timeout 60\n proxy_protocol 127.0.0.1\n}}\n\
             internal.test {{\n tls internal\n reverse_proxy :{}\n}}\n",
            web.port
        ),
        admin,
        512,
    );
    // A client that means it, of a kind of its own: whether its handshake
    // is done.
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(root.as_bytes()).unwrap())
        .unwrap();
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let program = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls));
    // A connection that has said whose it is, and nothing else yet.
    let from = |client: String| async move {
        let mut conn = TcpStream::connect(("127.0.0.1", https)).await.unwrap();
        let header = format!("PROXY TCP4 {client} 127.0.0.1 40000 443\r\n");
        conn.write_all(header.as_bytes()).await.unwrap();
        conn
    };
    let means_it = |n: usize| {
        let program = program.clone();
        async move {
            let conn = from(format!("198.51.100.{n}")).await;
            let name = ServerName::try_from("internal.test").unwrap();
            let shaken = tokio::time::timeout(Duration::from_secs(5), program.connect(name, conn));
            matches!(shaken.await, Ok(Ok(_)))
        }
    };
    eventually("the port of the sites to answer", || async {
        means_it(1).await
    })
    .await;
    let counts = || async {
        let metrics = get(admin, "x", "/metrics").await.body;
        let under_way = metric(&metrics, "porten_tls_handshakes ") as usize;
        let turned_away = metric(&metrics, "porten_connections_refused_total") as usize;
        let given_up = metric(&metrics, "porten_idle_connections_closed_total") as usize;
        (under_way, turned_away, given_up)
    };
    eventually("the proxy to be done with the check", || async {
        counts().await.0 == 0
    })
    .await;
    let (_, turned_away_first, given_up_first) = counts().await;

    // More that say nothing than there are places: as many as there are
    // places are kept, the others closed as they came or for a later one.
    let places = room_of(&proxy) / 2;
    let mut silent = Vec::new();
    for _ in 0..places + 40 {
        silent.push(TcpStream::connect(("127.0.0.1", https)).await.unwrap());
    }
    eventually("the connections to be counted", || async {
        let (under_way, turned_away, given_up) = counts().await;
        let closed = turned_away - turned_away_first + given_up - given_up_first;
        under_way == places && closed == 40
    })
    .await;
    let share = places / 8;
    assert!((4..60).contains(&share), "{places} places");

    // They have been there for a moment, and a client that means it has
    // its handshake at the first try, at the cost of one of them.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (_, _, given_up_before) = counts().await;
    assert!(means_it(2).await, "{}", proxy.log());
    eventually("one that says nothing to be given up", || async {
        counts().await.2 > given_up_before
    })
    .await;

    drop(silent);
    eventually("those that said nothing to be gone", || async {
        counts().await.0 == 0
    })
    .await;

    // One kind of client says its opening message and no more, each from
    // an address of its own, more of them than there are places.
    let of_a_kind = |n: usize, kind: usize| async move {
        let mut conn = from(format!("203.0.113.{}", n % 250)).await;
        let message = opening_message(kind);
        // One that came while every place was taken is closed by now.
        let _ = conn.write_all(&message).await;
        conn
    };
    // Whether the proxy has closed it, after what it may have said of its
    // own handshake.
    async fn is_closed(conn: &mut TcpStream) -> bool {
        let mut buf = [0u8; 4096];
        let read = tokio::time::timeout(Duration::from_millis(20), async {
            loop {
                match conn.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        });
        read.await.is_ok()
    }
    let (_, turned_away_before, given_up_before) = counts().await;
    let mut kind = Vec::new();
    for n in 0..places + 20 {
        kind.push(of_a_kind(n, 0).await);
    }
    // The last eighth of the places is not for it. Each beyond the others
    // was closed when it had said what it is, or as it came if the places
    // were all taken by those not yet looked at, or had one of the kind
    // that had been there for its second or two closed for it.
    eventually("the kind to have no more than its part", || async {
        let (under_way, turned_away, given_up) = counts().await;
        let closed = turned_away - turned_away_before + given_up - given_up_before;
        under_way == places - share && closed == share + 20
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut kept = 0;
    for conn in &mut kind {
        kept += usize::from(!is_closed(conn).await);
    }
    assert_eq!(
        kept,
        places - share,
        "{:?}\n{}",
        counts().await,
        proxy.log()
    );

    // A client of another kind is served meanwhile, at the cost of nobody,
    let before = counts().await;
    assert!(means_it(3).await, "{}", proxy.log());
    eventually("its handshake to be done", || async {
        counts().await.0 == before.0
    })
    .await;
    assert_eq!(counts().await, before, "{}", proxy.log());
    // and clients of other kinds that say no more than this one did have
    // the places it left, to the last.
    let mut others = Vec::new();
    for n in 0..share {
        others.push(of_a_kind(n, 1 + n).await);
    }
    eventually("the other kinds to have the last places", || async {
        counts().await.0 == places
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut gone = 0;
    for conn in &mut others {
        gone += usize::from(is_closed(conn).await);
    }
    assert_eq!(gone, 0, "{:?}\n{}", counts().await, proxy.log());
    drop((kind, others));
}
