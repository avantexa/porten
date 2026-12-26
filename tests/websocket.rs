mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{WebSocketStream, accept_async, client_async};

/// A WebSocket server that answers every text message with its own name
/// and the message. Returns the port it listens on.
async fn echo_server(name: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                // Health checks connect without speaking WebSocket.
                let Ok(mut ws) = accept_async(conn).await else {
                    return;
                };
                while let Some(Ok(message)) = ws.next().await {
                    if let Message::Text(text) = message {
                        let reply = format!("{name}: {text}");
                        if ws.send(Message::text(reply)).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    port
}

async fn open<S>(url: &str, stream: S) -> WebSocketStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (ws, response) = client_async(url, stream).await.unwrap();
    assert_eq!(response.status(), 101);
    ws
}

/// Sends `text` and returns the server's answer.
async fn ask<S>(ws: &mut WebSocketStream<S>, text: &str) -> String
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    ws.send(Message::text(text)).await.unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("an answer within five seconds");
    match answer {
        Some(Ok(Message::Text(text))) => text.to_string(),
        other => panic!("expected a text message, got {other:?}"),
    }
}

#[tokio::test]
async fn websockets_over_http_and_tls() {
    let app = echo_server("app").await;
    let (http, https) = (free_port(), free_port());

    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["secure.test".to_string()]).unwrap();
    std::fs::write(dir.path().join("cert.pem"), cert.cert.pem()).unwrap();
    std::fs::write(dir.path().join("key.pem"), cert.signing_key.serialize_pem()).unwrap();
    let _proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n}}\n\
             http://plain.test {{\n reverse_proxy :{app}\n}}\n\
             secure.test {{\n tls cert.pem key.pem\n reverse_proxy :{app}\n}}\n"
        ),
        https,
        &[],
    );

    let plain = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    let mut ws = open("ws://plain.test/chat", plain).await;
    assert_eq!(ask(&mut ws, "hello").await, "app: hello");
    assert_eq!(ask(&mut ws, "again").await, "app: again");
    // Binary frames pass through too: the server ignores them, and the
    // connection keeps working.
    ws.send(Message::binary(vec![0u8; 100_000])).await.unwrap();
    assert_eq!(ask(&mut ws, "after binary").await, "app: after binary");
    ws.close(None).await.unwrap();

    // Over TLS, the way a browser does it: HTTP/1.1 even though the site
    // also offers HTTP/2.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(("127.0.0.1", https)).await.unwrap();
    let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect("secure.test".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let mut wss = open("wss://secure.test/chat", stream).await;
    assert_eq!(ask(&mut wss, "hello").await, "app: hello");
}

#[tokio::test]
async fn websockets_outlive_a_reload_and_end_with_shutdown() {
    let (one, two) = (echo_server("one").await, echo_server("two").await);
    let port = free_port();
    let config = |upstream: u16| {
        format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 2\n}}\n\
             http://ws.test {{\n reverse_proxy :{upstream}\n}}\n"
        )
    };
    let mut proxy = Proxy::start(&config(one), port);
    let connect = || async {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        open("ws://ws.test/", tcp).await
    };

    let mut old = connect().await;
    assert_eq!(ask(&mut old, "before").await, "one: before");

    // A reload moves new connections to the new upstream and leaves the
    // open one where it was.
    std::fs::write(&proxy.config, config(two)).unwrap();
    assert!(proxy.cli(&["reload"]).0);
    let mut new = connect().await;
    assert_eq!(ask(&mut new, "after").await, "two: after");
    assert_eq!(ask(&mut old, "after").await, "one: after");

    // On SIGTERM both are closed at some moment of the grace period, told
    // that the service restarts, and neither keeps the process alive.
    let stopping = std::time::Instant::now();
    proxy.signal("TERM");
    for ws in [&mut old, &mut new] {
        let told = tokio::time::timeout(Duration::from_secs(15), ws.next()).await;
        let Ok(Some(Ok(Message::Close(Some(close))))) = &told else {
            panic!("expected a close frame, got {told:?}");
        };
        assert_eq!(u16::from(close.code), 1012, "{close:?}");
        // The client answers it, and the connection ends.
        let end = tokio::time::timeout(Duration::from_secs(15), ws.next()).await;
        assert!(
            matches!(end, Ok(None | Some(Err(_)))),
            "expected the connection to end, got {end:?}"
        );
    }
    assert!(stopping.elapsed() < Duration::from_secs(3));
    assert!(
        proxy.wait_exit(Duration::from_secs(15)),
        "proxy did not exit"
    );
}

/// What a restart of the proxy must not do is cut every WebSocket in the
/// same instant, because their clients would all come back in the same
/// instant too.
#[tokio::test]
async fn websockets_close_a_few_at_a_time_on_shutdown() {
    const OPEN: usize = 40;
    let grace = Duration::from_secs(3);
    let upstream = echo_server("app").await;
    let (port, admin) = (free_port(), free_port());
    let mut proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin :{admin}\n grace_period {}\n}}\n\
             http://ws.test {{\n reverse_proxy :{upstream}\n}}\n",
            grace.as_secs()
        ),
        port,
    );
    let mut sockets = Vec::new();
    for _ in 0..OPEN {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut ws = open("ws://ws.test/", tcp).await;
        assert_eq!(ask(&mut ws, "hello").await, "app: hello");
        sockets.push(ws);
    }
    let counted = get(admin, "x", "/metrics").await.body;
    assert!(
        counted.contains(&format!("porten_long_lived_requests {OPEN}\n")),
        "{counted}"
    );

    let stopping = std::time::Instant::now();
    proxy.signal("TERM");
    let mut closing = Vec::new();
    for mut ws in sockets {
        closing.push(tokio::spawn(async move {
            // The answer to a message already under way may still arrive.
            while let Ok(Some(Ok(_))) = tokio::time::timeout(grace * 3, ws.next()).await {}
            stopping.elapsed()
        }));
    }
    let mut closed = Vec::new();
    for connection in closing {
        closed.push(connection.await.unwrap());
    }
    closed.sort();
    let (first, last) = (closed[0], closed[OPEN - 1]);
    // Every one within the grace period, the first of them early in it and
    // the last of them late: of 40 moments drawn evenly, it takes a chance of
    // one in ten million for none to fall in a given third.
    assert!(last < grace + Duration::from_secs(1), "{closed:?}");
    assert!(first < grace / 3, "{closed:?}");
    assert!(last > grace * 2 / 3, "{closed:?}");
    let early = closed.iter().filter(|at| **at < grace / 2).count();
    assert!((8..=32).contains(&early), "{closed:?}");
    assert!(
        proxy
            .log()
            .contains("closing 40 WebSockets and event streams"),
        "{}",
        proxy.log()
    );
    assert!(
        proxy.wait_exit(Duration::from_secs(15)),
        "proxy did not exit"
    );
}

/// What a client sends over a WebSocket is not a request body, and is not
/// held to the size of one: a WebSocket may carry more than `max_body` in
/// all, for as long as it is open. A request with a body is still held to
/// it on the same route.
#[tokio::test]
async fn a_websocket_is_not_cut_when_its_client_has_sent_a_request_body_worth() {
    let app = echo_server("app").await;
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n max_body 64KB\n}}\n\
             http://plain.test {{\n reverse_proxy :{app}\n}}\n"
        ),
        http,
    );
    let conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    let mut ws = open("ws://plain.test/", conn).await;
    // Ten times the limit, in messages that are each well under it.
    let message = "m".repeat(16 * 1024);
    for _ in 0..40 {
        assert_eq!(ask(&mut ws, &message).await, format!("app: {message}"));
    }

    let body = vec![b'b'; 100 * 1024];
    let request = client()
        .post(format!("http://127.0.0.1:{http}/"))
        .body(body);
    assert_eq!(send(request, "plain.test").await.status, 413);
}

/// A client that sends an upgrade behind another request, and what it has
/// to say behind that, without waiting for an answer to either: all of it
/// is with the proxy before the upgrade is read. What came behind the
/// upgrade is the WebSocket's, and reaches the upstream.
#[tokio::test]
async fn what_came_behind_an_upgrade_that_came_behind_a_request_is_passed_on() {
    use tokio::io::AsyncWriteExt;
    let api = Upstream::start("api").await;
    let app = echo_server("app").await;
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             http://plain.test {{\n reverse_proxy /api/* 127.0.0.1:{}\n reverse_proxy :{app}\n}}\n",
            api.port
        ),
        http,
    );
    let upgrade =
        b"GET / HTTP/1.1\r\nHost: plain.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
          Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    // A text frame that says "hi", masked as a client's are.
    let mask = [1u8, 2, 3, 4];
    let mut frame = vec![0x81, 0x82];
    frame.extend_from_slice(&mask);
    frame.extend_from_slice(&[b'h' ^ mask[0], b'i' ^ mask[1]]);
    // With the upgrade first, and behind a request.
    for before in [&b""[..], b"GET /api/x HTTP/1.1\r\nHost: plain.test\r\n\r\n"] {
        let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
        conn.write_all(&[before, upgrade, &frame].concat())
            .await
            .unwrap();
        let all = heard(&mut conn, Duration::from_secs(3)).await;
        let (first, rest) = all.split_once("HTTP/1.1 101").expect(&all);
        if !before.is_empty() {
            assert!(first.starts_with("HTTP/1.1 200"), "{all}");
        }
        assert!(rest.contains("app: hi"), "{all}");
    }
}

/// The route's `timeout` closes a WebSocket on which nothing is said for
/// that long, by either end. One on which only the client speaks stays
/// open, and so does one on which only the upstream does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_websocket_is_closed_when_neither_end_speaks_for_the_routes_timeout() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // An upstream that agrees and then says something twice a second,
    // unless it was asked for `/silent`.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut head, mut one) = (Vec::new(), [0u8; 1]);
                while !head.ends_with(b"\r\n\r\n") {
                    if conn.read_exact(&mut one).await.is_err() {
                        return;
                    }
                    head.push(one[0]);
                }
                let agreed = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
                if conn.write_all(agreed).await.is_err() {
                    return;
                }
                let silent = head.starts_with(b"GET /silent");
                let (mut from, mut to) = conn.into_split();
                tokio::spawn(async move {
                    let mut some = [0u8; 1024];
                    while matches!(from.read(&mut some).await, Ok(n) if n > 0) {}
                });
                while silent || to.write_all(b"tick").await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    if silent && to.write_all(b"").await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n http_port {port}\n}}\nhttp://app.test {{\n reverse_proxy :{up} {{\n  timeout 3\n }}\n}}\n"
        ),
        port,
    );
    /// Opens a WebSocket for `path` and says how long it stays open, up
    /// to ten seconds; the client speaks twice a second if `speaks`.
    async fn stays_open(port: u16, path: &str, speaks: bool) -> Option<Duration> {
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let asks = format!(
            "GET {path} HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        conn.write_all(asks.as_bytes()).await.unwrap();
        let began = std::time::Instant::now();
        let (mut from, mut to) = conn.into_split();
        let speaking = tokio::spawn(async move {
            while speaks && to.write_all(b"tock").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            // Kept open, silent or not, until the other half is done.
            tokio::time::sleep(Duration::from_secs(12)).await;
            drop(to);
        });
        let mut some = [0u8; 1024];
        let closed = loop {
            let left = Duration::from_secs(10).saturating_sub(began.elapsed());
            match tokio::time::timeout(left, from.read(&mut some)).await {
                Err(_) => break None,
                Ok(Ok(0) | Err(_)) => break Some(began.elapsed()),
                Ok(Ok(_)) => {}
            }
        };
        speaking.abort();
        closed
    }
    let (client_silent, upstream_silent, both_speak, both_silent) = tokio::join!(
        stays_open(port, "/", false),
        stays_open(port, "/silent", true),
        stays_open(port, "/", true),
        stays_open(port, "/silent", false),
    );
    let log = proxy.log();
    assert_eq!(client_silent, None, "only its upstream speaks\n{log}");
    assert_eq!(upstream_silent, None, "only its client speaks\n{log}");
    assert_eq!(both_speak, None, "both speak\n{log}");
    let in_time =
        |after: Duration| after > Duration::from_secs(2) && after < Duration::from_secs(6);
    assert!(
        both_silent.is_some_and(in_time),
        "both silent: {both_silent:?}\n{log}"
    );
}

/// A request that asks for an upgrade and says it has a body is held to a
/// body's pace until the upstream agrees. From then on what its client
/// sends is no body: the client may be as quiet as the route's `timeout`
/// lets any WebSocket be, and not only for the time a body has to begin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upgrade_that_was_agreed_to_is_held_to_no_pace_of_a_body() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // An upstream that agrees at once and says back what it is told.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut head, mut one) = (Vec::new(), [0u8; 1]);
                while !head.ends_with(b"\r\n\r\n") {
                    if conn.read_exact(&mut one).await.is_err() {
                        return;
                    }
                    head.push(one[0]);
                }
                let agreed = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
                if conn.write_all(agreed).await.is_err() {
                    return;
                }
                let mut some = [0u8; 1024];
                while let Ok(n) = conn.read(&mut some).await {
                    if n == 0 || conn.write_all(&some[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n}}\nhttp://app.test {{\n reverse_proxy :{up} {{\n  timeout 60\n }}\n}}\n"
        ),
        port,
    );
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    conn.write_all(
        b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
          Content-Length: 10\r\n\r\n",
    )
    .await
    .unwrap();
    let mut head = Vec::new();
    let mut one = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let read = tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut one));
        read.await.expect("an answer").unwrap();
        head.push(one[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 101 "),
        "{}",
        String::from_utf8_lossy(&head)
    );
    // Quiet for longer than a body would have had to begin.
    tokio::time::sleep(Duration::from_secs(23)).await;
    conn.write_all(b"still here").await.unwrap();
    let mut back = [0u8; 10];
    let read = tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut back));
    read.await
        .expect("what was said, said back")
        .expect("an open connection");
    assert_eq!(&back, b"still here");
}
