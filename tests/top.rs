//! `porten top`: what the requests of the moment have in common.

mod common;

use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// What `porten top` says as JSON, with the arguments `more`.
fn top(proxy: &Proxy, more: &[&str]) -> serde_json::Value {
    let args: Vec<&str> = ["top", "--json"].iter().chain(more).copied().collect();
    let (ok, said) = proxy.cli(&args);
    assert!(ok, "{said}");
    serde_json::from_str(&said).unwrap_or_else(|e| panic!("{e}: {said}"))
}

/// The row of `value` in the list of what is counted by `by`.
fn row<'a>(report: &'a serde_json::Value, by: &str, value: &str) -> &'a serde_json::Value {
    let rows = report["by"][by]["rows"].as_array();
    let rows = rows.unwrap_or_else(|| panic!("nothing by {by}: {report}"));
    let found = rows.iter().find(|row| row["value"] == value);
    found.unwrap_or_else(|| panic!("no {value} by {by}: {report}"))
}

/// A flood from many addresses of one network, with one `User-Agent`, at
/// one part of a site, a new path each time: no client asks for much, and
/// what they have in common is first in each list. Every request is
/// counted, those the proxy refuses itself as such.
#[tokio::test]
async fn what_most_requests_have_in_common_is_shown() {
    let web = Upstream::start("web").await;
    let (port, admin) = (free_port(), free_port());
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin :{admin}\n trusted_proxies 127.0.0.1\n}}\n\
             http://a.test {{\n reverse_proxy :{}\n}}\n\
             http://b.test {{\n allow 10.0.0.0/8\n reverse_proxy :{}\n}}\n",
            web.port, web.port
        ),
        port,
    );
    let ask = |host: &'static str, path: String, from: String, agent: &'static str| async move {
        let request = client()
            .get(format!("http://127.0.0.1:{port}{path}"))
            .header("X-Forwarded-For", from)
            .header("User-Agent", agent);
        send(request, host).await.status
    };
    for n in 0..20 {
        let from = format!("203.0.113.{n}");
        let status = ask("a.test", format!("/search/{n}?q={n}"), from, "flood/1.0").await;
        assert_eq!(status, 200);
    }
    for _ in 0..3 {
        let status = ask("a.test", "/".into(), "198.51.100.4".into(), "browser").await;
        assert_eq!(status, 200);
    }
    for _ in 0..4 {
        let status = ask("b.test", "/".into(), "203.0.113.9".into(), "flood/1.0").await;
        assert_eq!(status, 403);
    }
    // A request is counted when it is over, which is a moment after its
    // client has its answer.
    eventually("every request to be counted", || async {
        top(&proxy, &[])["requests"] == 27
    })
    .await;
    let report = top(&proxy, &[]);
    assert_eq!(report["refused"], 14.8, "{report}");
    assert_eq!(report["errors"], 0.0, "{report}");
    // The network, which no address of it shows: each has asked once or
    // five times.
    let network = row(&report, "subnet", "203.0.113.0/24");
    assert_eq!(
        (&network["requests"], &network["share"]),
        (&24.into(), &88.9.into())
    );
    assert_eq!(row(&report, "subnet", "198.51.100.0/24")["requests"], 3);
    assert_eq!(row(&report, "client", "203.0.113.9")["requests"], 5);
    // Five of each kind unless more are asked for, and the rest in one.
    let clients = &report["by"]["client"];
    assert_eq!(clients["rows"].as_array().unwrap().len(), 5);
    assert_eq!(
        (&clients["values"], &clients["others"]),
        (&21.into(), &16.into())
    );
    assert_eq!(row(&report, "agent", "flood/1.0")["requests"], 24);
    assert_eq!(row(&report, "agent", "browser")["requests"], 3);
    // A path is counted without its query, and by its first part.
    assert_eq!(row(&report, "folder", "/search/")["requests"], 20);
    assert_eq!(row(&report, "folder", "/")["requests"], 7);
    assert_eq!(row(&report, "path", "/")["requests"], 7);
    assert!(!report["by"]["path"].to_string().contains('?'), "{report}");
    // What the proxy refused itself is told apart from what was served.
    let refused = row(&report, "host", "b.test");
    assert_eq!(
        (&refused["requests"], &refused["refused"]),
        (&4.into(), &100.0.into())
    );
    assert_eq!(row(&report, "host", "a.test")["refused"], 0.0);
    // Nothing is counted by what is not known: no fingerprint without TLS,
    // no country without a database.
    for unknown in ["fingerprint", "asn", "country"] {
        assert!(report["by"].get(unknown).is_none(), "{report}");
    }

    // One kind, with more rows.
    let report = top(&proxy, &["client"]);
    assert_eq!(report["by"]["client"]["rows"].as_array().unwrap().len(), 20);
    assert_eq!(report["by"]["client"]["others"], 1);
    assert_eq!(report["by"]["client"]["unknown"], 0);
    assert!(report["by"].get("subnet").is_none(), "{report}");
    // Of the last seconds, which these requests are in unless the machine
    // stood still meanwhile.
    let report = top(&proxy, &["client", "--window", "10s"]);
    assert!(
        report["requests"].as_u64().is_some_and(|n| n <= 27),
        "{report}"
    );
    let report = top(&proxy, &["path", "--rows", "2", "--window", "10m"]);
    assert_eq!(report["by"]["path"]["rows"].as_array().unwrap().len(), 2);

    // As text, for whoever looks.
    let (ok, text) = proxy.cli(&["top", "subnet"]);
    assert!(ok, "{text}");
    assert!(text.contains(": 27 requests"), "{text}");
    let line = text.lines().find(|line| line.starts_with("203.0.113.0/24"));
    let line: Vec<&str> = line.expect(&text).split_whitespace().collect();
    assert_eq!(line[1..5], ["24", "88.9%", "0%", "16.7%"], "{text}");

    // What it cannot count by, it says.
    for (asked, said) in [
        (
            &["top", "nonsense"][..],
            "is not something requests are counted by",
        ),
        (&["top", "--window", "2h"][..], "is not 10s, 1m or 10m"),
        (&["top", "--rows", "0"][..], "is not a number of rows"),
    ] {
        let (ok, refused) = proxy.cli(asked);
        assert!(!ok && refused.contains(said), "{asked:?}: {refused}");
    }
    // And nothing of it is on the port that anybody can ask.
    assert_eq!(get(admin, "x", "/top").await.status, 404);
}

/// Where the config asks for the fingerprint of a client, requests are
/// counted by it too, as the log and a limit name it.
#[tokio::test]
async fn requests_are_counted_by_fingerprint_where_the_config_asks_for_it() {
    let web = Upstream::start("web").await;
    let (port, https, admin) = (free_port(), free_port(), free_port());
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n https_port {https}\n admin :{admin}\n}}\n\
             a.test {{\n tls internal\n header X-Print \"{{fingerprint}}\"\n reverse_proxy :{}\n}}\n",
            web.port
        ),
        https,
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(root.as_bytes()).unwrap())
        .resolve("a.test", ([127, 0, 0, 1], https).into())
        .build()
        .unwrap();
    let mut print = String::new();
    for _ in 0..3 {
        let answer = client
            .get(format!("https://a.test:{https}/"))
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), 200);
        print = answer.headers()["x-print"].to_str().unwrap().to_string();
    }
    assert_eq!(print.len(), 16, "{print}");
    eventually("every request to be counted", || async {
        top(&proxy, &["fingerprint"])["requests"] == 3
    })
    .await;
    let report = top(&proxy, &["fingerprint"]);
    assert_eq!(row(&report, "fingerprint", &print)["requests"], 3);
}

/// A server of the tests' own: `status` answers each request head with the
/// status line it gives for it.
async fn serving(status: fn(&str) -> &'static str) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut head, mut buf) = (Vec::new(), [0u8; 4096]);
                while !head.ends_with(b"\r\n\r\n") {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let status = status(&String::from_utf8_lossy(&head));
                let answer = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                );
                let _ = conn.write_all(answer.as_bytes()).await;
            });
        }
    });
    port
}

/// What an upstream, or the service that a site asks who a client is,
/// refuses is not refused by the proxy: a flood that the application turns
/// away, or fails under, does not read as one that the proxy holds off.
#[tokio::test]
async fn what_another_program_refuses_is_not_refused_by_the_proxy() {
    let upstream = serving(|head| match head {
        head if head.starts_with("GET /busy ") => "503 Service Unavailable",
        head if head.starts_with("GET /no ") => "403 Forbidden",
        head if head.starts_with("GET /chat ") => "403 Forbidden",
        _ => "200 OK",
    })
    .await;
    // The service lets nobody in, and is out of order for one path.
    let auth = serving(|head| match head.contains("/private/busy") {
        true => "503 Service Unavailable",
        false => "401 Unauthorized",
    })
    .await;
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n}}\n\
             http://a.test {{\n deny /shut/* 127.0.0.1\n forward_auth /private/* :{auth}\n reverse_proxy :{upstream}\n}}\n"
        ),
        port,
    );
    for (path, status) in [
        ("/busy", 503),
        ("/no", 403),
        ("/", 200),
        ("/shut/a", 403),
        ("/private/busy", 503),
        ("/private/a", 401),
    ] {
        assert_eq!(get(port, "a.test", path).await.status, status, "{path}");
    }
    // A WebSocket that the upstream does not agree to.
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let asked = "GET /chat HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                 Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    conn.write_all(asked.as_bytes()).await.unwrap();
    let answer = heard(&mut conn, Duration::from_secs(2)).await;
    assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
    eventually("every request to be counted", || async {
        top(&proxy, &["path"])["requests"] == 7
    })
    .await;
    let report = top(&proxy, &["path", "--rows", "10"]);
    // Two of seven failed, and one the proxy refused itself.
    assert_eq!(
        (&report["errors"], &report["refused"]),
        (&28.6.into(), &14.3.into())
    );
    for (path, errors, refused) in [
        ("/busy", 100.0, 0.0),
        ("/no", 0.0, 0.0),
        ("/", 0.0, 0.0),
        ("/shut/a", 0.0, 100.0),
        ("/private/busy", 100.0, 0.0),
        ("/private/a", 0.0, 0.0),
        ("/chat", 0.0, 0.0),
    ] {
        let row = row(&report, "path", path);
        assert_eq!(
            (&row["errors"], &row["refused"]),
            (&errors.into(), &refused.into()),
            "{path}"
        );
    }
}

/// A request is counted in the seconds it ended in, asked about or not:
/// what was half a minute ago is not of the last seconds because nobody
/// looked in between.
#[tokio::test]
async fn requests_are_counted_when_they_end_and_not_when_somebody_looks() {
    let web = Upstream::start("web").await;
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n}}\nhttp://a.test {{\n reverse_proxy :{}\n}}\n",
            web.port
        ),
        port,
    );
    for _ in 0..3 {
        assert_eq!(get(port, "a.test", "/").await.status, 200);
    }
    // The last seconds are the ten that are under way and the ten before.
    tokio::time::sleep(Duration::from_secs(31)).await;
    assert_eq!(top(&proxy, &["--window", "10s"])["requests"], 0);
    assert_eq!(top(&proxy, &["--window", "1m"])["requests"], 3);
}
