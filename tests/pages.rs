//! Pages for errors, and sites down for maintenance.

mod common;

use std::time::Duration;

use common::{Proxy, Reply, client, free_port, heard, send};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// An upstream that answers `/fail` with 500 in text, `/json` with 500 in
/// JSON, and everything else with 200 and its path.
async fn upstream() -> u16 {
    let port = free_port();
    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                return;
            };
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
                let path = head.split(' ').nth(1).unwrap_or_default().to_string();
                let (status, kind, body) = match path.as_str() {
                    "/fail" => (
                        "500 Internal Server Error",
                        "text/plain",
                        "a stack trace\n".to_string(),
                    ),
                    "/json" => (
                        "500 Internal Server Error",
                        "application/json",
                        "{\"error\":\"x\"}".to_string(),
                    ),
                    "/empty" => ("503 Service Unavailable", "text/plain", String::new()),
                    path => ("200 OK", "text/plain", format!("upstream {path}\n")),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nETag: \"e\"\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = conn.write_all(response.as_bytes()).await;
            });
        }
    });
    port
}

async fn ask(port: u16, host: &str, path: &str, accept: &str) -> Reply {
    let request = client().get(format!("http://127.0.0.1:{port}{path}"));
    let request = match accept {
        "" => request,
        accept => request.header("Accept", accept),
    };
    send(request, host).await
}

const BROWSER: &str = "text/html,application/xhtml+xml,*/*;q=0.8";

#[tokio::test(flavor = "multi_thread")]
async fn the_proxys_own_errors_and_upstreams_errors_for_browsers_are_answered_with_pages() {
    let up = upstream().await;
    let gone = free_port();
    let http = free_port();
    let dir = tempfile::tempdir().unwrap();
    let page = dir.path().join("error.html");
    std::fs::write(&page, "<h1>{status} {text}</h1>\n").unwrap();
    let only = dir.path().join("only.html");
    std::fs::write(&only, "<p>not here</p>\n").unwrap();
    let proxy = Proxy::start(
        &format!(
            "{{\n    http_port {http}\n    https_port {}\n}}\n\
             http://pages.test {{\n    errors 5xx {} {{\n        upstream\n    }}\n    errors 404 {}\n    \
             reverse_proxy /gone/* 127.0.0.1:{gone}\n    reverse_proxy /fail 127.0.0.1:{up}\n    \
             reverse_proxy /json 127.0.0.1:{up}\n    reverse_proxy /empty 127.0.0.1:{up}\n    reverse_proxy /up 127.0.0.1:{up}\n}}\n",
            free_port(),
            page.display(),
            only.display()
        ),
        http,
    );

    // The proxy's own: an upstream it cannot reach, and a path it has
    // nothing for.
    let gone = ask(http, "pages.test", "/gone/x", "").await;
    assert_eq!(gone.status, 502);
    assert_eq!(gone.body, "<h1>502 Bad Gateway</h1>\n");
    assert_eq!(gone.header("content-type"), "text/html; charset=utf-8");
    assert_eq!(gone.header("cache-control"), "no-store");
    let none = ask(http, "pages.test", "/nothing", "application/json").await;
    assert_eq!(
        (none.status, none.body.as_str()),
        (404, "<p>not here</p>\n")
    );
    let head = send(
        client().head(format!("http://127.0.0.1:{http}/nothing")),
        "pages.test",
    )
    .await;
    assert_eq!((head.status, head.body.as_str()), (404, ""));
    assert_eq!(head.header("content-type"), "text/html; charset=utf-8");

    // An upstream's error, for a browser: the page, and nothing of what the
    // upstream said.
    let browser = ask(http, "pages.test", "/fail", BROWSER).await;
    assert_eq!(browser.status, 500);
    assert_eq!(browser.body, "<h1>500 Internal Server Error</h1>\n");
    assert_eq!(browser.header("etag"), "");
    assert_eq!(browser.header("cache-control"), "no-store");
    // In chunks, and the connection is kept.
    assert_eq!(browser.header("transfer-encoding"), "chunked");
    assert_ne!(browser.header("connection"), "close");
    let navigates = send(
        client()
            .get(format!("http://127.0.0.1:{http}/fail"))
            .header("Sec-Fetch-Mode", "navigate"),
        "pages.test",
    )
    .await;
    assert_eq!(navigates.body, "<h1>500 Internal Server Error</h1>\n");
    // A browser's upgrade that the upstream refuses, also where the proxy
    // takes upgrades in hand itself, to hand them over.
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", http))
        .await
        .unwrap();
    let upgrade = "GET /fail HTTP/1.1\r\nHost: pages.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                   Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                   Sec-Fetch-Mode: navigate\r\n\r\n";
    conn.write_all(upgrade.as_bytes()).await.unwrap();
    let refused = heard(&mut conn, Duration::from_secs(2)).await;
    assert!(refused.starts_with("HTTP/1.1 500 "), "{refused}");
    assert!(
        refused.contains("<h1>500 Internal Server Error</h1>"),
        "{refused}"
    );
    assert!(!refused.contains("stack trace"), "{refused}");
    // An error with no body is passed on as it is, and whole.
    let empty = ask(http, "pages.test", "/empty", BROWSER).await;
    assert_eq!((empty.status, empty.body.as_str()), (503, ""));
    assert_eq!(empty.header("content-type"), "text/plain");
    // For a program, what the upstream said.
    let program = ask(http, "pages.test", "/fail", "application/json").await;
    assert_eq!(
        (program.status, program.body.as_str()),
        (500, "a stack trace\n")
    );
    let json = ask(http, "pages.test", "/json", BROWSER).await;
    assert_eq!(
        (json.status, json.body.as_str()),
        (500, "{\"error\":\"x\"}")
    );
    // And what is no error is passed on as it is.
    let fine = ask(http, "pages.test", "/up", BROWSER).await;
    assert_eq!((fine.status, fine.body.as_str()), (200, "upstream /up\n"));
    drop(proxy);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_site_down_for_maintenance_says_so_until_it_is_brought_back_across_a_restart() {
    let up = upstream().await;
    let gone = free_port();
    let http = free_port();
    let dir = tempfile::tempdir().unwrap();
    let page = dir.path().join("down.html");
    std::fs::write(&page, "<h1>Back soon</h1>\n").unwrap();
    let pagefile = page.display().to_string();
    let mut proxy = Proxy::start(
        &format!(
            "{{\n    http_port {http}\n    https_port {}\n}}\n\
             http://shop.test {{\n    maintenance {pagefile} {{\n        retry_after 2m\n        allow 10.0.0.0/8\n    }}\n    \
             reverse_proxy 127.0.0.1:{up}\n}}\n\
             http://team.test {{\n    maintenance {{\n        allow 127.0.0.1\n    }}\n    reverse_proxy 127.0.0.1:{up}\n}}\n\
             http://dark.test {{\n    maintenance\n    reverse_proxy /robots.txt 127.0.0.1:{gone}\n    reverse_proxy 127.0.0.1:{up}\n}}\n",
            free_port()
        ),
        http,
    );
    assert_eq!(ask(http, "shop.test", "/a", "").await.status, 200);
    for site in ["shop.test", "team.test", "dark.test"] {
        let (ok, said) = proxy.cli(&["maintenance", "on", site]);
        assert!(ok, "{said}");
        assert!(
            said.contains(&format!("{site} is down for maintenance")),
            "{said}"
        );
    }
    let (ok, said) = proxy.cli(&["maintenance", "on", "other.test"]);
    assert!(
        !ok && said.contains("no site called \"other.test\" has maintenance"),
        "{said}"
    );

    let check = |proxy_said: Reply| {
        assert_eq!(proxy_said.status, 503);
        assert_eq!(proxy_said.header("retry-after"), "120");
        assert_eq!(proxy_said.body, "<h1>Back soon</h1>\n");
    };
    check(ask(http, "shop.test", "/a", BROWSER).await);
    // A search engine still reads what it may read, and nothing else is
    // passed on that way.
    assert_eq!(
        ask(http, "shop.test", "/robots.txt?rest_route=/x", "")
            .await
            .status,
        503
    );
    let posted = send(
        client().post(format!("http://127.0.0.1:{http}/robots.txt")),
        "shop.test",
    )
    .await;
    assert_eq!(posted.status, 503);
    let robots = ask(http, "shop.test", "/robots.txt", "").await;
    assert_eq!(
        (robots.status, robots.body.as_str()),
        (200, "upstream /robots.txt\n")
    );
    // And is told there is nothing, where the upstream cannot say.
    assert_eq!(ask(http, "dark.test", "/robots.txt", "").await.status, 404);
    let dark = ask(http, "dark.test", "/", "").await;
    assert_eq!(
        (dark.status, dark.body.as_str()),
        (503, "Down for maintenance\n")
    );
    // Those who do the work are let through.
    assert_eq!(ask(http, "team.test", "/a", "").await.status, 200);

    let (_, listed) = proxy.cli(&["maintenance"]);
    assert!(
        listed.contains("shop.test: down for maintenance"),
        "{listed}"
    );

    // A restart keeps it down.
    proxy.restart(http);
    tokio::time::sleep(Duration::from_millis(200)).await;
    check(ask(http, "shop.test", "/a", BROWSER).await);

    let (ok, said) = proxy.cli(&["maintenance", "off", "shop.test"]);
    assert!(ok && said.contains("shop.test is up again"), "{said}");
    assert_eq!(ask(http, "shop.test", "/a", "").await.status, 200);
    assert_eq!(ask(http, "dark.test", "/a", "").await.status, 503);
}
