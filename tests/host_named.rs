//! What a request names as its host is a host, with nothing after it or a
//! port, and over HTTP/1.1 a request names one.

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

fn status(answer: &str) -> &str {
    answer.split("\r\n").next().unwrap_or("")
}

/// The proxy reads the name off a `Host` and passes the `Host` on as it
/// was written. With more than a port after the name it picked the site
/// of the name and sent the upstream the rest as well: `:80@evil.example`
/// in a link that an application builds from its `Host` leads to
/// `evil.example`. nginx, HAProxy and Caddy refuse what is refused here.
#[tokio::test]
async fn a_host_with_more_than_a_port_after_it_is_refused() {
    let upstream = Upstream::start("the-upstream").await;
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             http://site.test, http://*.site.test {{\n reverse_proxy 127.0.0.1:{}\n}}\n",
            upstream.port
        ),
        http,
    );
    for host in [
        // What a wildcard would take for a name of its own, and an
        // application that reads a host up to its first colon for another.
        "evil.test:x.site.test:80",
        "evil.test:x.site.test",
        "[x.site.test]",
        "[evil.test:x.site.test]:80",
        "[site.test]",
        "site.test:abc",
        "site.test:80/path",
        "site.test:80, other.test",
        "site.test:80,other.test",
        "site.test:65536",
        "site.test:+80",
        "site.test:80 x",
        "[::1",
        "[::1]80",
    ] {
        let answer = said(
            http,
            &format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(
            status(&answer).starts_with("HTTP/1.1 400 "),
            "{host}: {answer}"
        );
        assert!(!answer.contains("the-upstream"), "{host}: {answer}");
    }
    // A name, and a name and a port, are passed on as they were written.
    for host in [
        "site.test",
        "site.test:8080",
        "SITE.test:",
        "site.test.:80",
        "x.site.test:80",
    ] {
        let answer = said(
            http,
            &format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(
            status(&answer).starts_with("HTTP/1.1 200 "),
            "{host}: {answer}"
        );
        assert!(answer.contains("the-upstream"), "{host}: {answer}");
        let line = format!("\r\nhost: {}\r\n", host.to_ascii_lowercase());
        assert!(
            answer.to_ascii_lowercase().contains(&line),
            "{host}: {answer}"
        );
    }
}

/// RFC 9112, section 3.2: a request over HTTP/1.1 without a `Host` is
/// answered with a 400. It was looked up as a request for no site, and
/// given to the site that answers for a whole port where there was one.
#[tokio::test]
async fn a_request_over_http_1_1_names_its_host() {
    let upstream = Upstream::start("the-upstream").await;
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             :{http} {{\n reverse_proxy 127.0.0.1:{}\n}}\n",
            upstream.port
        ),
        http,
    );
    for request in [
        "GET / HTTP/1.1\r\nConnection: close\r\n\r\n",
        "GET / HTTP/1.1\r\nHost:\r\nConnection: close\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: \r\nConnection: close\r\n\r\n",
        // No name before the port, over HTTP/1.0 too.
        "GET / HTTP/1.0\r\nHost: :80\r\n\r\n",
        // A target written in full names a host as well, and the upstream
        // would be sent a `Host` made of it.
        "GET http://evil.test:abc/ HTTP/1.0\r\n\r\n",
        "GET http://evil.test/ HTTP/1.0\r\n\r\n",
    ] {
        let answer = said(http, request).await;
        assert!(status(&answer).contains(" 400 "), "{request:?}: {answer}");
        assert!(!answer.contains("the-upstream"), "{request:?}: {answer}");
    }
    // HTTP/1.0 has no `Host` to leave out, and one that names a host over
    // HTTP/1.1 is served as it was.
    for request in [
        "GET / HTTP/1.0\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: anything.test\r\nConnection: close\r\n\r\n",
    ] {
        let answer = said(http, request).await;
        assert!(status(&answer).contains(" 200 "), "{request:?}: {answer}");
        assert!(answer.contains("the-upstream"), "{request:?}: {answer}");
    }
}
