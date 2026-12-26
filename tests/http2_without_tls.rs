//! HTTP/2 from a client without TLS, which begins with it: told from
//! HTTP/1.1 by the first bytes of the connection, on the same port.

mod common;

use std::time::{Duration, Instant};

use bytes::Bytes;
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn config(http: u16, global: &str, upstream: u16) -> String {
    format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n grace_period 1\n{global}}}\n\
         http://plain.test {{\n reverse_proxy :{upstream}\n}}\n"
    )
}

/// A GET over a connection that speaks HTTP/2: the status and the body.
async fn got(client: &h2::client::SendRequest<Bytes>, path: &str) -> (u16, String) {
    let mut client = client.clone().ready().await.unwrap();
    let request = http::Request::get(format!("http://plain.test{path}"))
        .body(())
        .unwrap();
    let (response, _) = client.send_request(request, true).unwrap();
    let response = response.await.unwrap();
    let status = response.status().as_u16();
    let mut body = response.into_body();
    let mut all = Vec::new();
    while let Some(piece) = body.data().await {
        let piece = piece.unwrap();
        body.flow_control().release_capacity(piece.len()).unwrap();
        all.extend_from_slice(&piece);
    }
    (status, String::from_utf8_lossy(&all).to_string())
}

/// What comes back for `sent`, until the connection is closed or `wait` is
/// over, and how long that took.
async fn answered(port: u16, sent: &[u8], wait: Duration) -> (String, Duration) {
    let began = Instant::now();
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    conn.write_all(sent).await.unwrap();
    let back = heard(&mut conn, wait).await;
    (back, began.elapsed())
}

/// A connection without TLS that begins as HTTP/2 does is spoken to over
/// HTTP/2, and one that begins as anything else over HTTP/1.1 as before,
/// on the same port.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_begins_with_http2_is_spoken_to_so() {
    let upstream = Upstream::start("app").await;
    let http = free_port();
    let _proxy = Proxy::start(&config(http, "", upstream.port), http);

    let tcp = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    let (client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let (status, body) = got(&client, "/one?x=1").await;
    assert_eq!(status, 200);
    let body = body.to_lowercase();
    assert!(body.starts_with("app\nget /one?x=1 http/1.1"), "{body}");
    assert!(body.contains("host: plain.test"), "{body}");
    assert!(body.contains("x-forwarded-proto: http\r\n"), "{body}");
    assert!(body.contains("x-forwarded-for: 127.0.0.1\r\n"), "{body}");
    // Many at once on the one connection.
    let mut all = Vec::new();
    for n in 0..30 {
        let client = client.clone();
        all.push(tokio::spawn(async move {
            got(&client, &format!("/many/{n}")).await.0
        }));
    }
    for one in all {
        assert_eq!(one.await.unwrap(), 200);
    }

    // HTTP/1.1 as ever, also where a request begins like HTTP/2 does for a
    // letter or more, and where all of it is shorter than that beginning.
    assert_eq!(get(http, "plain.test", "/").await.upstream(), "app");
    for method in ["POST", "PUT", "PATCH", "PRI"] {
        let sent = format!("{method} /x HTTP/1.1\r\nHost: plain.test\r\nContent-Length: 0\r\n\r\n");
        let (back, _) = answered(http, sent.as_bytes(), Duration::from_secs(2)).await;
        let expected = match method {
            "PRI" => "HTTP/1.1 ",
            _ => "HTTP/1.1 200 ",
        };
        assert!(back.starts_with(expected), "{method}: {back}");
    }
    for short in [&b"GET / HTTP/1.0\r\n\r\n"[..], b"PRI * HTTP/1.1\r\n\r\n"] {
        let (back, _) = answered(http, short, Duration::from_secs(2)).await;
        assert!(back.starts_with("HTTP/1."), "{back}");
    }
    // A beginning that comes in two parts is one all the same.
    let mut tcp = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    tcp.write_all(b"PRI * HTTP/2.0\r\n").await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    tcp.write_all(b"\r\nSM\r\n\r\n").await.unwrap();
    // The settings of a client with nothing to set, and the proxy's back.
    tcp.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
    let mut frame = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut frame))
        .await
        .expect("no settings came back")
        .unwrap();
    assert_eq!(frame[3], 4, "{frame:?}");
}

/// A connection that has begun as HTTP/2 does and stops halfway has the
/// time that the head of a request has, and one that says nothing at all
/// goes when a connection with no request on it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_beginning_that_never_ends_is_not_waited_for() {
    let upstream = Upstream::start("app").await;
    let http = free_port();
    let _proxy = Proxy::start(&config(http, " idle_timeout 3\n", upstream.port), http);

    let half = tokio::spawn(answered(
        http,
        b"PRI * HTTP/2.0\r\n",
        Duration::from_secs(20),
    ));
    let silent = tokio::spawn(answered(http, b"", Duration::from_secs(20)));
    // One that takes its time over the first byte is served.
    let mut late = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    late.write_all(b"GET / HTTP/1.1\r\nHost: plain.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let back = heard(&mut late, Duration::from_secs(5)).await;
    assert!(back.starts_with("HTTP/1.1 200 "), "{back}");

    let (back, took) = silent.await.unwrap();
    assert_eq!(back, "");
    assert!(
        took > Duration::from_secs(2) && took < Duration::from_secs(8),
        "{took:?}"
    );
    let (back, took) = half.await.unwrap();
    assert_eq!(back, "");
    assert!(
        took > Duration::from_secs(8) && took < Duration::from_secs(14),
        "{took:?}"
    );
}

/// Behind a load balancer that says whose connection it passes on, the
/// PROXY header comes first and HTTP/2 begins after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_begins_after_a_proxy_header() {
    let upstream = Upstream::start("app").await;
    let http = free_port();
    let _proxy = Proxy::start(
        &config(http, " proxy_protocol 127.0.0.1\n", upstream.port),
        http,
    );
    let mut tcp = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    tcp.write_all(b"PROXY TCP4 203.0.113.7 192.0.2.1 40000 80\r\n")
        .await
        .unwrap();
    let (client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let (status, body) = got(&client, "/").await;
    assert_eq!(status, 200);
    assert!(
        body.to_lowercase()
            .contains("x-forwarded-for: 203.0.113.7\r\n"),
        "{body}"
    );
}
