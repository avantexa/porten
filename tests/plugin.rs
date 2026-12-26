//! Plugins, through the custom build in `examples/custom.rs`.

mod common;

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use tokio::io::AsyncWriteExt;

use common::{Proxy, Upstream, client, free_port, send};

/// The example build, next to the proxy's own binary. `cargo test` builds
/// the examples; asked for this test alone, it does not.
fn custom_build() -> PathBuf {
    let stock = PathBuf::from(env!("CARGO_BIN_EXE_porten"));
    let custom = stock.parent().unwrap().join("examples").join("custom");
    assert!(
        custom.exists(),
        "{} is missing: run all of `cargo test`, or `cargo build --example custom` first",
        custom.display()
    );
    custom
}

#[tokio::test]
async fn a_custom_build_adds_directives() {
    let upstream = Upstream::start("api").await;
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let site = dir.path().join("site");
    std::fs::create_dir(&site).unwrap();
    std::fs::write(site.join("index.html"), "<p>home</p>").unwrap();
    let proxyfile = format!(
        "{{\n bind 127.0.0.1\n}}\n\
         :{port} {{\n request_id\n cors /api/* https://app.example {{\n  methods GET POST\n }}\n \
         reverse_proxy /api/* 127.0.0.1:{}\n file_server {{\n  root {}\n }}\n}}\n",
        upstream.port,
        site.display()
    );
    let proxy = Proxy::start_binary(custom_build(), dir, &proxyfile, port, &[]);
    let url = |path: &str| format!("http://127.0.0.1:{port}{path}");

    // A request from the allowed origin: the response says so, and both
    // the upstream and the client get the request's id.
    let request = client()
        .get(url("/api/users"))
        .header("Origin", "https://app.example");
    let reply = send(request, "x.test").await;
    assert_eq!(reply.status, 200);
    assert_eq!(reply.upstream(), "api");
    assert_eq!(
        reply.header("access-control-allow-origin"),
        "https://app.example"
    );
    assert_eq!(reply.header("vary"), "Origin");
    let id = reply.header("x-request-id").to_string();
    assert!(!id.is_empty());
    assert!(
        reply
            .body
            .to_ascii_lowercase()
            .contains(&format!("x-request-id: {id}")),
        "{}",
        reply.body
    );

    // An id the client sent is kept.
    let request = client()
        .get(url("/api/users"))
        .header("X-Request-Id", "abc");
    let reply = send(request, "x.test").await;
    assert_eq!(reply.header("x-request-id"), "abc");
    assert!(
        reply
            .body
            .to_ascii_lowercase()
            .contains("x-request-id: abc")
    );
    assert_eq!(reply.header("access-control-allow-origin"), "");

    // What the plugin set is the proxy's word to the upstream, and not the
    // client's to take back or to say beside it: neither by naming the
    // header as one that ends at the proxy, nor by sending it under a name
    // that an application reads as the same.
    for connection in [
        "x-request-id",
        "close, X-Request-Id",
        "keep-alive, x-request-id",
    ] {
        let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let request = format!(
            "GET /api/users HTTP/1.1\r\nHost: x.test\r\nX-Request-Id: abc\r\n\
             X_Request_Id: theirs\r\nConnection: {connection}\r\n\r\n"
        );
        conn.write_all(request.as_bytes()).await.unwrap();
        let reply = common::heard(&mut conn, Duration::from_secs(1))
            .await
            .to_ascii_lowercase();
        assert!(reply.starts_with("http/1.1 200"), "{connection}: {reply}");
        // The answer's own head has the id too: what the upstream was sent
        // is in the body.
        let (_, sent) = reply.split_once("\r\n\r\n").unwrap();
        assert!(sent.contains("x-request-id: abc"), "{connection}: {reply}");
        assert!(!sent.contains("theirs"), "{connection}: {reply}");
    }

    // Another origin learns nothing.
    let request = client()
        .get(url("/api/users"))
        .header("Origin", "https://evil.example");
    let reply = send(request, "x.test").await;
    assert_eq!(reply.status, 200);
    assert_eq!(reply.header("access-control-allow-origin"), "");

    // A preflight is answered by the plugin; the upstream never sees it.
    let request = client()
        .request(reqwest::Method::OPTIONS, url("/api/users"))
        .header("Origin", "https://app.example")
        .header("Access-Control-Request-Method", "POST");
    let reply = send(request, "x.test").await;
    assert_eq!(reply.status, 204);
    assert_eq!(reply.header("access-control-allow-methods"), "GET, POST");
    assert_eq!(reply.body, "");
    // Headers asked for by a directive that ran earlier are on it too.
    assert!(!reply.header("x-request-id").is_empty());

    // Outside the matcher only request_id applies, also to a response
    // that the proxy writes itself.
    let request = client()
        .get(url("/index.html"))
        .header("Origin", "https://app.example");
    let reply = send(request, "x.test").await;
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body, "<p>home</p>");
    assert_eq!(reply.header("access-control-allow-origin"), "");
    assert!(!reply.header("x-request-id").is_empty());

    // A plugin's complaint about its directive comes with the line.
    let bad = proxy.dir.path().join("bad");
    std::fs::write(&bad, format!(":{port} {{\n cors nowhere\n}}\n")).unwrap();
    let (ok, output) = proxy.cli(&["validate", "--config", "bad"]);
    assert!(!ok);
    assert!(
        output.starts_with("bad:2:2: \"nowhere\" is not an origin"),
        "{output}"
    );

    // A site may consist of plugin directives alone.
    let alone = proxy.dir.path().join("alone");
    std::fs::write(&alone, format!(":{port} {{\n cors any\n}}\n")).unwrap();
    let (ok, output) = proxy.cli(&["validate", "--config", "alone"]);
    assert!(ok, "{output}");

    // The stock build has never heard of these directives.
    let stock = Command::new(env!("CARGO_BIN_EXE_porten"))
        .args(["validate", "--config", "Proxyfile"])
        .current_dir(proxy.dir.path())
        .output()
        .unwrap();
    assert!(!stock.status.success());
    let output = String::from_utf8_lossy(&stock.stderr);
    // A line further down where the suite runs with a setting more.
    let line = 5 + common::as_run("{\n}\n").lines().count() - 2;
    assert!(
        output.starts_with(&format!(
            "Proxyfile:{line}:2: unknown directive \"request_id\""
        )),
        "{output}"
    );
}
