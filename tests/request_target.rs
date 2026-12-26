//! A request line with a space or a control byte in its target is refused,
//! not corrected and passed on.

mod common;

use std::time::Duration;

use common::*;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// The answer to a request written by hand, all of it: the request asks
/// for the connection to be closed after it.
async fn said(port: u16, request: &str) -> String {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    conn.write_all(request.as_bytes()).await.unwrap();
    heard(&mut conn, Duration::from_secs(5)).await
}

/// `GET /pa th HTTP/1.1` was passed on as `/pa%20th`, and a control byte in
/// a target as its escape. A line corrected so means what the proxy made of
/// it, and whoever stands in front of the proxy may have made something
/// else of it: RFC 9112 (section 3) asks for a 400 and says not to correct
/// the line. nginx, HAProxy and Caddy refuse these.
#[tokio::test]
async fn a_target_with_a_space_or_a_control_byte_is_refused() {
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
    let request = |target: &str| {
        format!("GET {target} HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n")
    };
    for target in [
        "/pa th",
        "/?q=a b",
        "/pa\tth",
        "/pa\rth",
        "/pa\x01th",
        "/pa\x7fth",
        // A second space before the version, which was passed on as
        // `/pa%20`, and one after the method, which the proxy refused before
        // too, for a target that asks for no path.
        "/pa ",
        " /pa",
    ] {
        let answer = said(http, &request(target)).await;
        let line = answer.split("\r\n").next().unwrap_or("");
        assert!(line.starts_with("HTTP/1.1 400 "), "{target:?}: {answer}");
        assert!(!answer.contains("the-upstream"), "{target:?}: {answer}");
    }
    // What is written as it should be is passed on as it was written, and
    // so are the bytes above ASCII.
    for target in ["/pa%20th", "/?q=a%20b", "/caf\u{e9}"] {
        let answer = said(http, &request(target)).await;
        let line = answer.split("\r\n").next().unwrap_or("");
        assert!(line.starts_with("HTTP/1.1 200 "), "{target:?}: {answer}");
        assert!(
            answer.contains(&format!("GET {target} HTTP/1.1\r\n")),
            "{target:?}: {answer}"
        );
    }
}
