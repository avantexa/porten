//! A client over HTTP/2 that asks and takes the question back, over and
//! over ("rapid reset", CVE-2023-44487), is not served a request each time,
//! and not for long.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// What an upstream that takes its time saw: the requests it was sent, the
/// connections they came on, and the most it had in hand at once.
#[derive(Default)]
struct Seen {
    requests: AtomicUsize,
    connections: AtomicUsize,
    at_once: AtomicUsize,
    most: AtomicUsize,
}

/// An upstream that answers each request after `delay`, unless the
/// connection it came on is closed first.
async fn slow(delay: Duration) -> (u16, Arc<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let all = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let seen = all.clone();
            seen.connections.fetch_add(1, Relaxed);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match conn.read(&mut buf).await {
                            Ok(n) if n > 0 => head.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    head.clear();
                    seen.requests.fetch_add(1, Relaxed);
                    let now = seen.at_once.fetch_add(1, Relaxed) + 1;
                    seen.most.fetch_max(now, Relaxed);
                    // It works on it for as long as its client is there.
                    let left = tokio::select! {
                        () = tokio::time::sleep(delay) => false,
                        read = conn.read(&mut buf) => !matches!(read, Ok(n) if n > 0),
                    };
                    seen.at_once.fetch_sub(1, Relaxed);
                    if left {
                        return;
                    }
                    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                    if conn.write_all(answer).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, seen)
}

/// Asks over one connection, ten requests at a time, and takes each back:
/// at once, in the same write, or `after` a moment. Written by hand, since
/// a client's library does not send a request it has already given up.
/// Says how many it had sent when the proxy closed the connection, or all
/// 3000 if it never did.
async fn taken_back(http: u16, after: Option<Duration>) -> (u32, bool) {
    let mut tcp = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    let (mut from, mut to) = tcp.split();
    // The beginning of HTTP/2, and settings that say nothing.
    to.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
        .await
        .unwrap();
    // :method GET, :scheme http, :path /, :authority plain.test
    let head = b"\x82\x86\x84\x01\x0aplain.test";
    let sent = AtomicU32::new(0);
    let sending = async {
        for _ in 0..300 {
            let first = sent.load(Relaxed);
            let (mut asked, mut resets) = (Vec::new(), Vec::new());
            for n in first..first + 10 {
                let stream = (2 * n + 1).to_be_bytes();
                // HEADERS that end the request, and RST_STREAM (CANCEL).
                asked.extend_from_slice(&[0, 0, head.len() as u8, 1, 5]);
                asked.extend_from_slice(&stream);
                asked.extend_from_slice(head);
                let reset = if after.is_some() {
                    &mut resets
                } else {
                    &mut asked
                };
                reset.extend_from_slice(&[0, 0, 4, 3, 0]);
                reset.extend_from_slice(&stream);
                reset.extend_from_slice(&8u32.to_be_bytes());
            }
            if to.write_all(&asked).await.is_err() {
                return;
            }
            sent.fetch_add(10, Relaxed);
            tokio::time::sleep(after.unwrap_or(Duration::from_millis(3))).await;
            if to.write_all(&resets).await.is_err() {
                return;
            }
        }
        // All sent: whether the proxy closes it yet is seen below.
        tokio::time::sleep(Duration::from_secs(2)).await;
    };
    let reading = async {
        let mut buf = [0u8; 4096];
        while matches!(from.read(&mut buf).await, Ok(n) if n > 0) {}
    };
    let ended = tokio::select! {
        () = sending => false,
        () = reading => true,
    };
    (sent.load(Relaxed), ended)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_taken_back_as_they_are_made_end_the_connection() {
    let (upstream, seen) = slow(Duration::from_secs(1)).await;
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             http://plain.test {{\n reverse_proxy 127.0.0.1:{upstream}\n}}\n"
        ),
        http,
    );
    let said = |what: &str, sent: u32| {
        let (requests, most) = (seen.requests.load(Relaxed), seen.most.load(Relaxed));
        format!("{what}: of {sent} sent, the upstream saw {requests}, {most} at once")
    };

    // Taken back in the same breath: none is served, and after a few
    // hundred the connection is closed.
    let (sent, ended) = taken_back(http, None).await;
    let told = said("at once", sent);
    assert!(ended && sent <= 1000, "{told}");
    assert!(seen.requests.load(Relaxed) <= 50, "{told}");

    // Taken back a moment later, when each is on its way to the upstream:
    // no more at once than a connection may have streams, and closed too.
    let before = seen.requests.load(Relaxed);
    let (sent, ended) = taken_back(http, Some(Duration::from_millis(30))).await;
    let told = said("a moment later", sent);
    assert!(ended && sent <= 1000, "{told}");
    assert!(seen.most.load(Relaxed) <= 100, "{told}");
    assert!(seen.requests.load(Relaxed) - before <= 600, "{told}");
}

/// A client that gives up a request now and then, as a browser does when
/// its user goes elsewhere, keeps its connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_takes_back_some_of_what_it_asks_is_served() {
    let (upstream, _seen) = slow(Duration::from_millis(20)).await;
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             http://plain.test {{\n reverse_proxy 127.0.0.1:{upstream}\n}}\n"
        ),
        http,
    );
    let tcp = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    let (client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let mut answered = 0;
    for n in 0..800 {
        let mut client = client
            .clone()
            .ready()
            .await
            .expect("the connection is open");
        let request = http::Request::get("http://plain.test/").body(()).unwrap();
        let (response, _) = client.send_request(request, true).unwrap();
        // One in three is given up before its answer, on its way.
        if n % 3 == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
            drop(response);
            continue;
        }
        let response = response.await.expect("an answer");
        assert_eq!(response.status(), 200);
        answered += 1;
    }
    assert_eq!(answered, 533);
}
