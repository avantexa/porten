mod common;

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::{accept_hdr_async, client_async};

/// What an upstream saw.
#[derive(Default)]
struct Seen {
    /// Requests it was working on at once: now, and at most.
    now: AtomicUsize,
    most: AtomicUsize,
    /// The path of every request, and what `X-Request-Start` said.
    paths: Mutex<Vec<String>>,
    arrived: Mutex<Vec<String>>,
}

impl Seen {
    fn begin(&self) {
        let now = self.now.fetch_add(1, Relaxed) + 1;
        self.most.fetch_max(now, Relaxed);
    }
}

/// A WebSocket server that takes `delay` over every handshake, as one with
/// a slow login does, and then echoes text.
// The size of the error is the WebSocket library's choice.
#[allow(clippy::result_large_err)]
async fn slow_websockets(delay: Duration, seen: Arc<Seen>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                // Health checks connect and say nothing.
                if !matches!(conn.peek(&mut [0u8; 1]).await, Ok(1)) {
                    return;
                }
                seen.begin();
                tokio::time::sleep(delay).await;
                let note = |request: &Request, response: Response| {
                    let arrived = request.headers().get("x-request-start");
                    let arrived = arrived.and_then(|v| v.to_str().ok()).unwrap_or("");
                    seen.arrived.lock().unwrap().push(arrived.to_string());
                    Ok(response)
                };
                let accepted = accept_hdr_async(conn, note).await;
                seen.now.fetch_sub(1, Relaxed);
                let Ok(mut ws) = accepted else { return };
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

/// An HTTP server that takes `delay` over every request.
async fn slow_http(delay: Duration, seen: Arc<Seen>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&head).to_string();
                let path = head.split(' ').nth(1).unwrap_or("").to_string();
                seen.paths.lock().unwrap().push(path);
                seen.begin();
                tokio::time::sleep(delay).await;
                seen.now.fetch_sub(1, Relaxed);
                let _ = conn
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    port
}

fn metric(metrics: &str, line: &str) -> f64 {
    let found = metrics.lines().find_map(|l| l.strip_prefix(line));
    found
        .unwrap_or_else(|| panic!("no {line:?} in:\n{metrics}"))
        .trim()
        .parse()
        .unwrap()
}

/// The storm a WebSocket service is taken down by: every client connecting
/// in the same instant. The upstream is given two handshakes at a time, the
/// rest wait their turn, and all of them get in.
#[tokio::test]
async fn a_crowd_of_websockets_is_let_in_a_few_at_a_time() {
    const CROWD: usize = 12;
    let delay = Duration::from_millis(200);
    let seen = Arc::new(Seen::default());
    let upstream = slow_websockets(delay, seen.clone()).await;
    let (port, admin) = (free_port(), free_port());
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin :{admin}\n trusted_proxies 127.0.0.1\n}}\n\
             http://ws.test {{\n reverse_proxy :{upstream} {{\n  max_requests 2\n }}\n}}\n"
        ),
        port,
    );

    let began = Instant::now();
    let mut connecting = Vec::new();
    // A crowd of clients, each from an address of its own: one client
    // would have half of the places only.
    for n in 0..CROWD {
        connecting.push(tokio::spawn(async move {
            let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let mut request = "ws://ws.test/".into_client_request().unwrap();
            let from = format!("192.0.2.{n}").parse().unwrap();
            request.headers_mut().insert("x-forwarded-for", from);
            let (ws, response) = client_async(request, tcp).await.unwrap();
            assert_eq!(response.status(), 101);
            ws
        }));
    }
    let mut sockets = Vec::new();
    for socket in connecting {
        sockets.push(socket.await.unwrap());
    }
    // Two at a time, so six rounds of handshakes.
    assert_eq!(seen.most.load(Relaxed), 2);
    assert!(
        began.elapsed() >= delay * (CROWD as u32 / 2),
        "{:?}",
        began.elapsed()
    );

    // An open WebSocket is not a request in progress: all twelve are open
    // at once and work.
    for (i, ws) in sockets.iter_mut().enumerate() {
        ws.send(Message::text(format!("hello {i}"))).await.unwrap();
        let answer = ws.next().await.unwrap().unwrap();
        assert_eq!(answer, Message::text(format!("hello {i}")));
    }

    // The upstream was told when each request arrived at the proxy, which
    // for the last of them was a second before it got its turn.
    let arrived = seen.arrived.lock().unwrap().clone();
    assert_eq!(arrived.len(), CROWD);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    for arrived in &arrived {
        let at: f64 = arrived.strip_prefix("t=").expect(arrived).parse().unwrap();
        assert!((now - 30.0..=now).contains(&at), "{arrived}");
    }

    let metrics = get(admin, "x", "/metrics").await.body;
    let labels = r#"{site="ws.test",route="/*"}"#;
    assert_eq!(
        metric(&metrics, &format!("porten_queue_waiting{labels}")),
        0.0
    );
    assert_eq!(
        metric(&metrics, &format!("porten_queue_waited_total{labels}")),
        (CROWD - 2) as f64
    );
    assert!(
        metric(
            &metrics,
            &format!("porten_queue_wait_seconds_total{labels}")
        ) > 1.0
    );
    assert_eq!(metric(&metrics, "porten_long_lived_requests"), CROWD as f64);
    drop(sockets);
    eventually("the log says how long requests waited", || async {
        proxy.log().contains("queued_ms=")
    })
    .await;
}

#[tokio::test]
async fn a_request_waits_no_longer_than_the_queue_allows() {
    let seen = Arc::new(Seen::default());
    let slow = slow_http(Duration::from_millis(2500), seen.clone()).await;
    let (port, admin) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin :{admin}\n}}\n\
             http://wait.test {{\n reverse_proxy :{slow} {{\n  max_requests 1\n  queue 1s\n }}\n}}\n\
             http://off.test {{\n reverse_proxy :{slow} {{\n  max_requests 1\n  queue off\n }}\n}}\n"
        ),
        port,
    );
    let first = tokio::spawn(get(port, "wait.test", "/first"));
    let other = tokio::spawn(get(port, "off.test", "/other"));
    tokio::time::sleep(Duration::from_millis(300)).await;

    // With a queue, a second request waits for the time it was given.
    let began = Instant::now();
    let second = get(port, "wait.test", "/second").await;
    assert_eq!(second.status, 503);
    let waited = began.elapsed();
    assert!(waited >= Duration::from_millis(900) && waited < Duration::from_millis(1800));

    // Without one, it is turned away at once.
    let began = Instant::now();
    assert_eq!(get(port, "off.test", "/another").await.status, 503);
    assert!(began.elapsed() < Duration::from_millis(500));

    assert_eq!(first.await.unwrap().status, 200);
    assert_eq!(other.await.unwrap().status, 200);
    assert_eq!(seen.paths.lock().unwrap().len(), 2);

    let metrics = get(admin, "x", "/metrics").await.body;
    let refused = |site: &str, reason: &str| {
        metric(
            &metrics,
            &format!(r#"porten_queue_refused_total{{site="{site}",route="/*",reason="{reason}"}}"#),
        )
    };
    assert_eq!(refused("wait.test", "timeout"), 1.0);
    assert_eq!(refused("wait.test", "full"), 0.0);
    assert_eq!(refused("off.test", "full"), 1.0);
    // The place is free again afterwards.
    assert_eq!(get(port, "off.test", "/later").await.status, 200);
}

#[tokio::test]
async fn a_request_whose_client_left_never_reaches_the_upstream() {
    let seen = Arc::new(Seen::default());
    let slow = slow_http(Duration::from_millis(1000), seen.clone()).await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n}}\n\
             http://gone.test {{\n reverse_proxy :{slow} {{\n  max_requests 1\n }}\n}}\n"
        ),
        port,
    );
    let first = tokio::spawn(get(port, "gone.test", "/first"));
    tokio::time::sleep(Duration::from_millis(200)).await;

    // The second asks, waits a moment and hangs up.
    let mut impatient = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    impatient
        .write_all(b"GET /impatient HTTP/1.1\r\nHost: gone.test\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(impatient);

    let third = tokio::spawn(get(port, "gone.test", "/third"));
    assert_eq!(first.await.unwrap().status, 200);
    assert_eq!(third.await.unwrap().status, 200);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(*seen.paths.lock().unwrap(), ["/first", "/third"]);
    assert_eq!(seen.most.load(Relaxed), 1);
}

/// Sends `many` requests at once and waits for all the answers.
/// `many` requests at once, each from a client of its own.
async fn wave(port: u16, host: &'static str, many: usize) {
    let mut asking = Vec::new();
    for n in 0..many {
        let request = client()
            .get(format!("http://127.0.0.1:{port}/"))
            .header("X-Forwarded-For", format!("192.0.2.{n}"));
        asking.push(tokio::spawn(send(request, host)));
    }
    for answer in asking {
        assert_eq!(answer.await.unwrap().status, 200);
    }
}

/// An upstream that appears while the proxy runs has just started, and is
/// not given its full share of requests in its first second.
#[tokio::test]
async fn an_upstream_that_is_new_is_started_gently() {
    let (there, new) = (Arc::new(Seen::default()), Arc::new(Seen::default()));
    let delay = Duration::from_millis(100);
    let first = slow_http(delay, there.clone()).await;
    let second = slow_http(delay, new.clone()).await;
    let port = free_port();
    let config = |upstreams: String| {
        format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n trusted_proxies 127.0.0.1\n}}\n\
             http://grow.test {{\n reverse_proxy {upstreams} {{\n  max_requests 8\n  slow_start 4s\n }}\n}}\n"
        )
    };
    let proxy = Proxy::start(&config(format!(":{first}")), port);
    // The one there from the start takes its eight at once.
    wave(port, "grow.test", 40).await;
    assert_eq!(there.most.load(Relaxed), 8);

    // A second one is added, as when a pod is.
    std::fs::write(&proxy.config, config(format!(":{first} :{second}"))).unwrap();
    assert!(proxy.cli(&["reload"]).0);
    let began = Instant::now();
    while began.elapsed() < Duration::from_millis(1200) {
        wave(port, "grow.test", 40).await;
    }
    // After a second and a bit of its four it has a quarter or so of its
    // share, and has not been given more.
    let early = new.most.load(Relaxed);
    assert!((1..=4).contains(&early), "{early} at once so early");

    // When the four seconds are over it takes eight like the other.
    tokio::time::sleep(Duration::from_millis(5500).saturating_sub(began.elapsed())).await;
    wave(port, "grow.test", 60).await;
    assert_eq!(new.most.load(Relaxed), 8);
    assert_eq!(there.most.load(Relaxed), 8);
    eventually("the log says the upstream is started gently", || async {
        proxy.log().contains("is new or back")
    })
    .await;
}

/// An HTTP server that answers a request once it has all of its body, and
/// one for `/hold/<milliseconds>` that much later.
async fn reads_bodies(seen: Arc<Seen>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                let end = loop {
                    if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                };
                let head = String::from_utf8_lossy(&got[..end]).to_ascii_lowercase();
                let path = head.split(' ').nth(1).unwrap_or("").to_string();
                seen.paths.lock().unwrap().push(path.clone());
                let length = (head.lines())
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .map_or(0, |n| n.trim().parse::<usize>().unwrap());
                // A body that does not say its length comes in chunks,
                // and is over with the empty one.
                let chunked = head.contains("transfer-encoding: chunked");
                while got.len() < end + length || chunked && !got[end..].ends_with(b"0\r\n\r\n") {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                if let Some(held) = path.strip_prefix("/hold/") {
                    tokio::time::sleep(Duration::from_millis(held.parse().unwrap())).await;
                }
                let _ = conn
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    port
}

/// A GET as the client at `from`, where the proxy takes this one's word
/// for who it is from.
async fn get_from(port: u16, host: &'static str, from: &'static str) -> Reply {
    let request = client()
        .get(format!("http://127.0.0.1:{port}/"))
        .header("X-Forwarded-For", from);
    send(request, host).await
}

/// One client is given half of the places, whatever addresses of its /64
/// it comes from: its other requests wait for its own to end, and the next
/// client finds a place.
#[tokio::test]
async fn one_client_holds_half_of_the_places() {
    let seen = Arc::new(Seen::default());
    let delay = Duration::from_millis(1000);
    let slow = slow_http(delay, seen.clone()).await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n trusted_proxies 127.0.0.1\n}}\n\
             http://half.test {{\n reverse_proxy :{slow} {{\n  max_requests 2\n }}\n}}\n"
        ),
        port,
    );
    // The share is of the upstreams there are, which the route is told
    // within a second or so of starting.
    tokio::time::sleep(Duration::from_millis(2500)).await;

    let began = Instant::now();
    let greedy: Vec<_> = ["2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4"]
        .into_iter()
        .map(|from| tokio::spawn(get_from(port, "half.test", from)))
        .collect();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let asked = Instant::now();
    assert_eq!(
        get_from(port, "half.test", "2001:db8:0:1::1").await.status,
        200
    );
    // It did not wait behind any of the four.
    assert!(asked.elapsed() < delay * 3 / 2, "{:?}", asked.elapsed());
    for answer in greedy {
        assert_eq!(answer.await.unwrap().status, 200);
    }
    // Which went one after the other, with a place beside them free.
    assert!(began.elapsed() >= delay * 7 / 2, "{:?}", began.elapsed());
    assert_eq!(seen.most.load(Relaxed), 2);
}

/// A client that is slow to send a small body holds no place meanwhile.
#[tokio::test]
async fn a_small_body_is_read_before_a_place_is_taken() {
    let seen = Arc::new(Seen::default());
    let upstream = reads_bodies(seen.clone()).await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n}}\n\
             http://small.test {{\n reverse_proxy :{upstream} {{\n  max_requests 1\n }}\n}}\n"
        ),
        port,
    );
    let mut slow = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    slow.write_all(b"POST /slow HTTP/1.1\r\nHost: small.test\r\nContent-Length: 5\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    // The only place is free for whoever has a whole request.
    let asked = Instant::now();
    assert_eq!(get(port, "small.test", "/quick").await.status, 200);
    assert!(
        asked.elapsed() < Duration::from_secs(2),
        "{:?}",
        asked.elapsed()
    );
    assert_eq!(*seen.paths.lock().unwrap(), ["/quick"]);

    // And the slow one is answered when its body has come.
    slow.write_all(b"hello").await.unwrap();
    let answer = heard(&mut slow, Duration::from_secs(5)).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert_eq!(*seen.paths.lock().unwrap(), ["/quick", "/slow"]);
}

/// The content type of a gRPC call buys a body neither room nor time on a
/// route that can carry no call: towards an upstream that is spoken to
/// over HTTP/1.1, the request is one like any other, whatever it says of
/// itself. A call's body is held to the size of each message and to no
/// pace, which is for a route with an upstream to take calls.
#[tokio::test]
async fn the_content_type_of_a_call_buys_a_body_neither_room_nor_time() {
    let seen = Arc::new(Seen::default());
    let upstream = reads_bodies(seen.clone()).await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n}}\n\
             http://one.test {{\n reverse_proxy :{upstream} {{\n  max_requests 1\n }}\n}}\n\
             http://small.test {{\n reverse_proxy :{upstream} {{\n  max_body 1KB\n }}\n}}\n"
        ),
        port,
    );
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (sender, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);

    // Room: three messages of a call, each within `max_body` and together
    // beyond it, are a body beyond it. With the length said, and without.
    let mut message = vec![0u8, 0, 0, 3, 132];
    message.extend_from_slice(&[b'a'; 900]);
    for (path, declared) in [("/said", true), ("/unsaid", false)] {
        let mut sender = sender.clone().ready().await.unwrap();
        let mut request = http::Request::post(format!("http://small.test{path}"))
            .header("content-type", "application/grpc");
        if declared {
            request = request.header("content-length", (3 * message.len()).to_string());
        }
        let (response, mut body) = sender
            .send_request(request.body(()).unwrap(), false)
            .unwrap();
        // One at a time, so that the upstream has the first, which is
        // within the limit, before the second comes.
        for last in [false, false, true] {
            if body.send_data(message.clone().into(), last).is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let answer = tokio::time::timeout(Duration::from_secs(10), response);
        let answer = answer.await.expect("an answer").unwrap();
        // Refused in the terms of a call, which is what the client said it
        // made: RESOURCE_EXHAUSTED.
        let status = answer.headers().get("grpc-status").map(|v| v.as_bytes());
        assert_eq!(status, Some(&b"8"[..]), "{path}: {answer:?}");
    }
    // What had said its length never reached the upstream. What had not
    // was on its way there when it became too large, and was ended.
    assert_eq!(*seen.paths.lock().unwrap(), ["/unsaid"]);

    // Time: a byte a second.
    let began = Instant::now();
    let mut sender = sender.ready().await.unwrap();
    let request = http::Request::post("http://one.test/trickle")
        .header("content-type", "application/grpc")
        .header("content-length", "100000")
        .body(())
        .unwrap();
    let (response, mut body) = sender.send_request(request, false).unwrap();
    let trickle = tokio::spawn(async move {
        while body
            .send_data(bytes::Bytes::from_static(b"x"), false)
            .is_ok()
        {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    let answer = tokio::time::timeout(Duration::from_secs(40), response).await;
    let after = began.elapsed();
    trickle.abort();
    let answer = answer.expect("an answer to the trickle").unwrap();
    assert!(answer.headers().contains_key("grpc-status"), "{answer:?}");
    assert!(
        (Duration::from_secs(19)..Duration::from_secs(27)).contains(&after),
        "{after:?}"
    );
}

/// Nor does a header that asks for another protocol: no request is a
/// WebSocket before the upstream has agreed to it, and until then the body
/// that it says it has is a request's body, and is held to the pace.
#[tokio::test]
async fn asking_for_an_upgrade_buys_a_body_no_time() {
    let seen = Arc::new(Seen::default());
    let upstream = reads_bodies(seen.clone()).await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n}}\n\
             http://one.test {{\n reverse_proxy :{upstream} {{\n  max_requests 1\n }}\n}}\n"
        ),
        port,
    );
    let began = Instant::now();
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    conn.write_all(
        b"POST /trickle HTTP/1.1\r\nHost: one.test\r\nConnection: Upgrade\r\n\
          Upgrade: websocket\r\nContent-Length: 100000\r\n\r\n",
    )
    .await
    .unwrap();
    let (mut reading, mut writing) = conn.into_split();
    let trickle = tokio::spawn(async move {
        while writing.write_all(b"x").await.is_ok() {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    let mut answer = vec![0u8; 12];
    let read = tokio::time::timeout(Duration::from_secs(40), reading.read_exact(&mut answer));
    let read = read.await.expect("an answer to the trickle");
    let after = began.elapsed();
    trickle.abort();
    read.unwrap();
    assert_eq!(String::from_utf8_lossy(&answer), "HTTP/1.1 408");
    assert!(
        (Duration::from_secs(19)..Duration::from_secs(27)).contains(&after),
        "{after:?}"
    );
}

/// A body that comes a byte at a time is no body the upstream will ever
/// have: after twenty seconds, and what its bytes have earned it, the
/// request is ended and its place is free. Over HTTP/1.1 and HTTP/2.
#[tokio::test]
async fn a_body_that_trickles_is_let_go() {
    let seen = Arc::new(Seen::default());
    let upstream = reads_bodies(seen.clone()).await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n}}\n\
             http://one.test {{\n reverse_proxy :{upstream} {{\n  max_requests 1\n }}\n}}\n\
             http://two.test {{\n reverse_proxy :{upstream} {{\n  max_requests 1\n }}\n}}\n"
        ),
        port,
    );
    let began = Instant::now();

    // Over HTTP/1.1: a byte a second of a hundred thousand.
    let first = tokio::spawn(async move {
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        conn.write_all(
            b"POST /trickle HTTP/1.1\r\nHost: one.test\r\nContent-Length: 100000\r\n\r\n",
        )
        .await
        .unwrap();
        let (mut reading, mut writing) = conn.into_split();
        let trickle = tokio::spawn(async move {
            while writing.write_all(b"x").await.is_ok() {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        let mut answer = vec![0u8; 12];
        let read = tokio::time::timeout(Duration::from_secs(40), reading.read_exact(&mut answer));
        let read = read.await.expect("an answer to the trickle").map(|_| ());
        trickle.abort();
        (
            read.map(|()| String::from_utf8_lossy(&answer).to_string()),
            began.elapsed(),
        )
    });

    // Over HTTP/2, the same.
    let second = tokio::spawn(async move {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (sender, connection) = h2::client::handshake(tcp).await.unwrap();
        tokio::spawn(connection);
        let mut sender = sender.ready().await.unwrap();
        let request = http::Request::post("http://two.test/trickle")
            .header("content-length", "100000")
            .body(())
            .unwrap();
        let (response, mut body) = sender.send_request(request, false).unwrap();
        let trickle = tokio::spawn(async move {
            while body
                .send_data(bytes::Bytes::from_static(b"x"), false)
                .is_ok()
            {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        let answer = tokio::time::timeout(Duration::from_secs(40), response);
        let answer = answer.await.expect("an answer to the trickle");
        trickle.abort();
        (answer.map(|a| a.status().as_u16()), began.elapsed())
    });

    let (answer, after) = first.await.unwrap();
    assert_eq!(answer.unwrap(), "HTTP/1.1 408", "after {after:?}");
    assert!(
        (Duration::from_secs(19)..Duration::from_secs(27)).contains(&after),
        "{after:?}"
    );
    let (answer, after) = second.await.unwrap();
    assert_eq!(answer.unwrap(), 408, "after {after:?}");
    assert!(
        (Duration::from_secs(19)..Duration::from_secs(27)).contains(&after),
        "{after:?}"
    );

    // Their places are free.
    for host in ["one.test", "two.test"] {
        let asked = Instant::now();
        assert_eq!(get(port, host, "/after").await.status, 200);
        assert!(
            asked.elapsed() < Duration::from_secs(2),
            "{:?}",
            asked.elapsed()
        );
    }
}

/// Over HTTP/2 a client that no longer wants its answer resets the
/// request's stream and keeps its connection. A request that waits for a
/// place is gone then, whatever it had sent of its body.
#[tokio::test]
async fn a_request_that_is_reset_while_it_waits_never_reaches_the_upstream() {
    let seen = Arc::new(Seen::default());
    let slow = slow_http(Duration::from_millis(3000), seen.clone()).await;
    let (port, admin) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin :{admin}\n}}\n\
             http://gone.test {{\n reverse_proxy :{slow} {{\n  max_requests 1\n }}\n}}\n"
        ),
        port,
    );
    let first = tokio::spawn(get(port, "gone.test", "/first"));
    tokio::time::sleep(Duration::from_millis(200)).await;

    // The second says it has a body to send, larger than is read ahead,
    // sends none of it, waits a moment and takes the request back.
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (sender, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let mut sender = sender.ready().await.unwrap();
    let request = http::Request::post("http://gone.test/impatient")
        .header("content-length", "100000")
        .body(())
        .unwrap();
    let (_response, mut body) = sender.send_request(request, false).unwrap();
    let waiting = r#"porten_queue_waiting{site="gone.test",route="/*"}"#;
    eventually("the second to wait", || async {
        metric(&get(admin, "x", "/metrics").await.body, waiting) == 1.0
    })
    .await;
    body.send_reset(h2::Reason::CANCEL);
    eventually("the second to be gone", || async {
        metric(&get(admin, "x", "/metrics").await.body, waiting) == 0.0
    })
    .await;
    // All of which was while the first still had the place.
    assert!(!first.is_finished());

    assert_eq!(first.await.unwrap().status, 200);
    assert_eq!(get(port, "gone.test", "/third").await.status, 200);
    assert_eq!(*seen.paths.lock().unwrap(), ["/first", "/third"]);
    drop(sender);
}

/// The time a body has is the time the proxy reads it in. A request that
/// waits for a place longer than a body has to begin, with a body too large
/// to be read ahead, has lost none of it when its turn comes.
#[tokio::test]
async fn a_body_that_waited_for_a_place_has_its_time_from_then() {
    let seen = Arc::new(Seen::default());
    let upstream = reads_bodies(seen.clone()).await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n}}\n\
             http://held.test {{\n reverse_proxy :{upstream} {{\n  max_requests 1\n }}\n}}\n"
        ),
        port,
    );
    let first = tokio::spawn(async move {
        let request = client()
            .get(format!("http://127.0.0.1:{port}/hold/23000"))
            .timeout(Duration::from_secs(40));
        send(request, "held.test").await.status
    });
    eventually("the first to have the place", || async {
        !seen.paths.lock().unwrap().is_empty()
    })
    .await;
    let began = Instant::now();
    let upload = client()
        .post(format!("http://127.0.0.1:{port}/upload"))
        .timeout(Duration::from_secs(40))
        .body(vec![b'x'; 100_000]);
    assert_eq!(send(upload, "held.test").await.status, 200);
    // It did wait, for longer than a body has to begin.
    assert!(
        began.elapsed() > Duration::from_secs(21),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(first.await.unwrap(), 200);
}
