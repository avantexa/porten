//! The case of the header names the proxy sends on over HTTP/1.1. A name
//! goes on in lower case, or in its usual form for the most common ones,
//! unless `header_case preserve` asks to keep it as it came.

mod common;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Sends a request with a header of no common name, and returns the answer's
/// head and what the upstream says it was sent.
async fn exchange(port: u16) -> (String, String) {
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let request = "GET / HTTP/1.1\r\nHost: a.test\r\nX-Trace-Id: 7\r\nConnection: close\r\n\r\n";
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    conn.read_to_end(&mut answer).await.unwrap();
    let answer = String::from_utf8_lossy(&answer).to_string();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    (head.to_string(), body.to_string())
}

fn proxyfile(http: u16, app: u16, global: &str) -> String {
    format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n{global}}}\nhttp://a.test {{\n reverse_proxy :{app}\n}}\n"
    )
}

#[tokio::test]
async fn names_go_on_in_lower_case_but_the_common_ones() {
    let app = Upstream::start("app").await;
    let http = free_port();
    let _proxy = Proxy::start(&proxyfile(http, app.port, ""), http);

    let (head, told) = exchange(http).await;
    // To the upstream.
    assert!(told.contains("\r\nx-trace-id: 7\r\n"), "{told}");
    assert!(told.contains("\r\nHost: a.test\r\n"), "{told}");
    // To the client: the upstream wrote "X-Powered-By".
    assert!(head.contains("\r\nx-powered-by: test"), "{head}");
    assert!(head.contains("\r\nContent-Type: text/plain"), "{head}");
}

#[tokio::test]
async fn header_case_preserve_keeps_names_as_they_came_and_a_reload_changes_it() {
    let app = Upstream::start("app").await;
    let http = free_port();
    let proxy = Proxy::start(&proxyfile(http, app.port, " header_case preserve\n"), http);

    let (head, told) = exchange(http).await;
    assert!(told.contains("\r\nX-Trace-Id: 7\r\n"), "{told}");
    assert!(told.contains("\r\nHost: a.test\r\n"), "{told}");
    assert!(head.contains("\r\nX-Powered-By: test"), "{head}");
    assert!(head.contains("\r\nContent-Type: text/plain"), "{head}");

    // Taken away by a reload, it no longer holds for the next requests.
    std::fs::write(&proxy.config, proxyfile(http, app.port, "")).unwrap();
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(ok, "{said}");
    let (head, told) = exchange(http).await;
    assert!(told.contains("\r\nx-trace-id: 7\r\n"), "{told}");
    assert!(head.contains("\r\nx-powered-by: test"), "{head}");
}
