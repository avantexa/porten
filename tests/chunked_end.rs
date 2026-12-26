//! A request body that goes to an HTTP/1.1 upstream in chunks is ended
//! once. An HTTP/2 client may end its body with an empty DATA frame; written
//! as a chunk, that is `0\r\n\r\n`, the end of the body, and the end written
//! after it would be left on the connection for whoever is given it next.

mod common;

use std::time::Duration;

use bytes::Bytes;
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const END: &[u8] = b"0\r\n\r\n";

/// Reads until what was read holds `until`, or for `wait` if it is `None`:
/// what came.
async fn read(conn: &mut TcpStream, got: &mut Vec<u8>, until: Option<&[u8]>, wait: Duration) {
    let mut buf = [0u8; 4096];
    loop {
        if until.is_some_and(|u| got.windows(u.len()).any(|w| w == u)) {
            return;
        }
        match tokio::time::timeout(wait, conn.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => got.extend_from_slice(&buf[..n]),
            _ => return,
        }
    }
}

/// An upstream that takes, on one connection, a request with a body in
/// chunks, then one without a body: everything it was sent after the first
/// request's head, up to the second request's head. A connection that
/// closes without a word is not that one.
async fn upstream() -> (u16, tokio::task::JoinHandle<(Vec<u8>, Vec<u8>)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (mut conn, mut head) = loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            read(
                &mut conn,
                &mut head,
                Some(b"\r\n\r\n"),
                Duration::from_secs(10),
            )
            .await;
            if !head.is_empty() {
                break (conn, head);
            }
        };
        assert!(
            String::from_utf8_lossy(&head)
                .to_ascii_lowercase()
                .contains("transfer-encoding: chunked"),
            "{}",
            String::from_utf8_lossy(&head)
        );
        // The start of the body may have come in the same read as the head.
        let end = head.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let mut body = head.split_off(end);
        read(&mut conn, &mut body, Some(END), Duration::from_secs(10)).await;
        // Anything written after the end has the time to arrive before the
        // answer lets the connection be used again.
        read(&mut conn, &mut body, None, Duration::from_millis(300)).await;
        conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        let mut second = Vec::new();
        read(
            &mut conn,
            &mut second,
            Some(b"\r\n\r\n"),
            Duration::from_secs(10),
        )
        .await;
        conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        (body, second)
    });
    (port, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_ended_by_an_empty_frame_is_ended_once_upstream() {
    let (app, upstream) = upstream().await;
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n grace_period 1\n}}\n\
             http://a.test {{\n reverse_proxy :{app}\n}}\n"
        ),
        http,
    );
    let tcp = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    let (client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let mut client = client.ready().await.unwrap();

    // No length, and a pause before the end: the body goes on in chunks.
    let request = http::Request::post("http://a.test/first").body(()).unwrap();
    let (response, mut sending) = client.send_request(request, false).unwrap();
    sending
        .send_data(Bytes::from_static(b"body-data"), false)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    sending.send_data(Bytes::new(), true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(10), response)
        .await
        .expect("no answer to the first request")
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);

    let mut client = client.ready().await.unwrap();
    let request = http::Request::get("http://a.test/second").body(()).unwrap();
    let (response, _) = client.send_request(request, true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(10), response)
        .await
        .expect("no answer to the second request")
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);

    let (body, second) = tokio::time::timeout(Duration::from_secs(10), upstream)
        .await
        .expect("the upstream did not finish")
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&body),
        "9\r\nbody-data\r\n0\r\n\r\n",
        "the body in chunks, ended once"
    );
    assert!(
        second.starts_with(b"GET /second HTTP/1.1\r\n"),
        "the second request on the same connection: {:?}",
        String::from_utf8_lossy(&second)
    );
}

/// A body in chunks is read as RFC 9112 writes one, and as nothing else. A
/// line for a chunk's size that has no size, or a line feed inside what
/// follows the size, is read by one program as one thing and by another as
/// another: where two of them stand in a row, the first sees a body end
/// where the second sees it go on, and what is left is taken for a request
/// of its own that nobody looked at. Such a body is refused, and nothing
/// that came behind it is read.
#[tokio::test]
async fn a_body_in_chunks_that_two_readers_would_part_differently_is_refused() {
    let upstream = Upstream::start("api").await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n}}\n:{port} {{\n reverse_proxy 127.0.0.1:{}\n}}\n",
            upstream.port
        ),
        port,
    );
    let behind = "GET /behind HTTP/1.1\r\nHost: x.test\r\n\r\n";
    for body in [
        // No size: the end of the body to some, and to others not.
        "5\r\nhello\r\n\r\n\r\n",
        // A line feed in an extension: the end of the line to some.
        "5;x\nhello\r\n0\r\n\r\n",
        "5;x\n1\r\nhello\r\n0\r\n\r\n",
    ] {
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let request = format!(
            "POST /first HTTP/1.1\r\nHost: x.test\r\nTransfer-Encoding: chunked\r\n\r\n{body}{behind}"
        );
        conn.write_all(request.as_bytes()).await.unwrap();
        let reply = heard(&mut conn, Duration::from_secs(2)).await;
        assert!(reply.starts_with("HTTP/1.1 400"), "{body:?}: {reply}");
        assert!(!reply.contains("/behind"), "{body:?}: {reply}");
        assert_eq!(reply.matches("HTTP/1.1 ").count(), 1, "{body:?}: {reply}");
    }
    // As it is written, with an extension, it is taken.
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = "POST /first HTTP/1.1\r\nHost: x.test\r\nTransfer-Encoding: chunked\r\n\r\n\
                   5;a=\"b c\"\r\nhello\r\n0\r\n\r\n";
    conn.write_all(request.as_bytes()).await.unwrap();
    let reply = heard(&mut conn, Duration::from_secs(2)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
}
