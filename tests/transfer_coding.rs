//! `chunked` is the one transfer coding that a request may name, and once.

mod common;

use std::time::Duration;

use common::*;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// The answer to a request written by hand, all of it, until the proxy
/// closes: the request asks for that after it, or is one that the proxy
/// refuses and closes after of its own.
async fn said(port: u16, request: &str) -> String {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    conn.write_all(request.as_bytes()).await.unwrap();
    heard(&mut conn, Duration::from_secs(5)).await
}

/// `gzip, chunked` was read as `chunked`, and so written to the upstream:
/// the body went on compressed, with no word of it. `chunked, chunked` and
/// `, chunked` were read as `chunked` as well, where whoever stands in
/// front of the proxy may have read them otherwise. A coding that is not
/// understood is answered with a 501 (RFC 9112, section 6.1), as nginx and
/// Caddy answer these; one that leaves the body's end unknown with a 400,
/// as it was.
#[tokio::test]
async fn a_transfer_coding_beside_chunked_is_refused() {
    let upstream = Upstream::start("the-upstream").await;
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             http://site.test {{\n reverse_proxy 127.0.0.1:{}\n}}\n",
            upstream.port
        ),
        http,
    );
    let request = |coding: &str| {
        format!(
            "POST / HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n{coding}\r\n\r\n\
             5\r\nhello\r\n0\r\n\r\n"
        )
    };
    // The same without a word about the connection, and a request behind
    // the body: what the proxy does with the connection is its own doing.
    let kept = |coding: &str| {
        format!(
            "POST / HTTP/1.1\r\nHost: site.test\r\n{coding}\r\n\r\n5\r\nhello\r\n0\r\n\r\n\
             GET /behind HTTP/1.1\r\nHost: site.test\r\n\r\n"
        )
    };
    for (coding, status) in [
        ("Transfer-Encoding: gzip, chunked", "501"),
        ("Transfer-Encoding: chunked, chunked", "501"),
        ("Transfer-Encoding: , chunked", "501"),
        (
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
            "501",
        ),
        (
            "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked",
            "501",
        ),
        ("Transfer-Encoding: chunked, gzip", "400"),
        ("Transfer-Encoding: gzip", "400"),
    ] {
        let began = std::time::Instant::now();
        let answer = said(http, &kept(coding)).await;
        let line = answer.split("\r\n").next().unwrap_or("");
        assert!(
            line.starts_with(&format!("HTTP/1.1 {status} ")),
            "{coding}: {answer}"
        );
        assert!(!answer.contains("the-upstream"), "{coding}: {answer}");
        // Nothing is read after it, where the body would be taken for a
        // request and the request behind it answered: the proxy says that
        // it closes, answers once and closes, well before `said` gives up.
        assert!(
            answer.to_ascii_lowercase().contains("connection: close"),
            "{coding}: {answer}"
        );
        assert_eq!(answer.matches("HTTP/1.1 ").count(), 1, "{coding}: {answer}");
        assert!(
            began.elapsed() < Duration::from_secs(4),
            "{coding}: the connection was left open"
        );
    }
    // `chunked`, however it is written, is passed on as it was.
    for coding in [
        "Transfer-Encoding: chunked",
        "Transfer-Encoding: CHUNKED",
        "Transfer-Encoding:\tchunked ",
    ] {
        let answer = said(http, &request(coding)).await;
        let line = answer.split("\r\n").next().unwrap_or("");
        assert!(line.starts_with("HTTP/1.1 200 "), "{coding}: {answer}");
        assert!(answer.contains("the-upstream"), "{coding}: {answer}");
        assert!(
            answer
                .to_ascii_lowercase()
                .contains("\r\ntransfer-encoding: chunked\r\n"),
            "{coding}: {answer}"
        );
    }
}
