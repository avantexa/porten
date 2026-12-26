mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// What an upstream does with a request whose body it has not been sent.
#[derive(Clone, Copy)]
enum Origin {
    /// Says "go on" before it reads the body, though nobody asked it to.
    SaysGoOn,
    /// Waits for the body without a word.
    Waits,
    /// Refuses the request without reading its body.
    Refuses,
}

/// An upstream of that kind; the heads of the requests it got are kept.
async fn origin(kind: Origin) -> (u16, Arc<Mutex<Vec<String>>>) {
    let port = free_port();
    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let kept = heads.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                return;
            };
            let kept = kept.clone();
            tokio::spawn(async move {
                let mut seen = Vec::new();
                let mut buf = [0u8; 4096];
                let end = loop {
                    if let Some(at) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                    }
                };
                let head = String::from_utf8_lossy(&seen[..end]).to_lowercase();
                kept.lock().unwrap().push(head.clone());
                let length: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .map_or(0, |v| v.trim().parse().unwrap());
                if let Origin::Refuses = kind {
                    let _ = conn
                        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 3\r\nConnection: close\r\n\r\nno\n")
                        .await;
                    return;
                }
                if matches!(kind, Origin::SaysGoOn) {
                    let _ = conn.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
                }
                while seen.len() < end + length {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                    }
                }
                let body = format!("got {length}\n");
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = conn.write_all(answer.as_bytes()).await;
            });
        }
    });
    (port, heads)
}

const GO_ON: &str = "HTTP/1.1 100 Continue\r\n\r\n";
/// Long enough for an answer to have come, were one coming.
const WAIT: Duration = Duration::from_millis(600);

fn config(port: u16, up: u16, limit: &str) -> String {
    format!(
        "{{\n bind 127.0.0.1\n http_port {port}\n}}\n\
         http://up.test {{\n reverse_proxy :{up} {{\n  max_body {limit}\n }}\n}}\n"
    )
}

/// Sends the head of a request with five bytes of body to come, and returns
/// what was heard before the body was sent and after.
async fn upload(conn: &mut TcpStream, first_line: &str, expect: &str) -> (String, String) {
    let head = format!("{first_line}\r\nHost: up.test\r\nContent-Length: 5\r\n{expect}\r\n");
    conn.write_all(head.as_bytes()).await.unwrap();
    let before = heard(conn, WAIT).await;
    // The connection may be closed by now, and that is for the caller to see.
    let _ = conn.write_all(b"hello").await;
    (before, heard(conn, WAIT).await)
}

/// curl, with a megabyte or more to send over HTTP/1.1, asks first and
/// waits a second for the answer. The proxy gives it: the upstream is never
/// asked, and many would not say.
#[tokio::test]
async fn a_client_that_waits_is_told_to_go_on() {
    let (up, heads) = origin(Origin::Waits).await;
    let port = free_port();
    let _proxy = Proxy::start(&config(port, up, "1MB"), port);
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

    let (before, after) = upload(&mut conn, "POST /in HTTP/1.1", "Expect: 100-continue\r\n").await;
    assert_eq!(before, GO_ON);
    assert!(
        after.starts_with("HTTP/1.1 200 OK\r\n") && after.ends_with("got 5\n"),
        "{after}"
    );
    // The connection is as good as before: the next request goes over it.
    assert!(after.contains("Connection: keep-alive\r\n"), "{after}");
    let (before, after) = upload(
        &mut conn,
        "POST /again HTTP/1.1",
        "expect: 100-Continue\r\n",
    )
    .await;
    assert_eq!(before, GO_ON);
    assert!(after.starts_with("HTTP/1.1 200 OK\r\n"), "{after}");

    let heads = heads.lock().unwrap();
    assert_eq!(heads.len(), 2);
    assert!(
        heads.iter().all(|head| !head.contains("expect")),
        "{heads:?}"
    );
}

/// Nothing else that a client may expect is answered, and none of it
/// reaches the upstream: where a proxy and the server behind it read
/// `Expect` differently, one request can be made to look like two.
#[tokio::test]
async fn what_else_is_expected_is_neither_answered_nor_passed_on() {
    let (up, heads) = origin(Origin::Waits).await;
    let port = free_port();
    let _proxy = Proxy::start(&config(port, up, "1MB"), port);
    let asked = [
        ("POST /other HTTP/1.1", "Expect: something-else\r\n"),
        ("POST /two HTTP/1.1", "Expect: y 100-continue\r\n"),
        ("POST /list HTTP/1.1", "Expect: 100-continue, more\r\n"),
        // HTTP/1.0 has no answer that comes before the answer.
        ("POST /old HTTP/1.0", "Expect: 100-continue\r\n"),
        ("POST /none HTTP/1.1", ""),
    ];
    for (first_line, expect) in asked {
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (before, after) = upload(&mut conn, first_line, expect).await;
        assert_eq!(before, "", "{first_line} {expect}");
        assert!(
            after.contains(" 200 OK\r\n") && after.ends_with("got 5\n"),
            "{first_line}: {after}"
        );
    }
    let heads = heads.lock().unwrap();
    assert_eq!(heads.len(), asked.len());
    assert!(
        heads.iter().all(|head| !head.contains("expect")),
        "{heads:?}"
    );
}

/// What the proxy refuses by itself, it refuses in place of saying "go on",
/// and the body it never asked for is not waited for: the connection ends.
#[tokio::test]
async fn a_refusal_comes_in_place_of_the_go_ahead() {
    let (up, heads) = origin(Origin::Waits).await;
    let nobody = free_port();
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://down.test {{\n reverse_proxy :{nobody}\n}}\n",
            config(port, up, "3")
        ),
        port,
    );
    // A body longer than the route takes, by what the request says of it.
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (before, after) = upload(&mut conn, "POST /in HTTP/1.1", "Expect: 100-continue\r\n").await;
    assert!(before.starts_with("HTTP/1.1 413 "), "{before}");
    assert!(
        before.contains("Connection: close\r\n") && !before.contains("100 Continue"),
        "{before}"
    );
    assert_eq!(after, "");
    assert!(heads.lock().unwrap().is_empty());

    // An upstream that is not there.
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head =
        "POST /in HTTP/1.1\r\nHost: down.test\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n";
    conn.write_all(head.as_bytes()).await.unwrap();
    let before = heard(&mut conn, WAIT).await;
    assert!(before.starts_with("HTTP/1.1 502 "), "{before}");
    assert!(
        before.contains("Connection: close\r\n") && !before.contains("100 Continue"),
        "{before}"
    );
}

/// An upstream that answers without reading the body leaves the proxy with
/// a connection it cannot tell the rest of: the answer is passed on and the
/// connection ends. And one that says "go on" unasked is heard out.
#[tokio::test]
async fn upstreams_that_answer_early_or_unasked() {
    let (refuses, _) = origin(Origin::Refuses).await;
    let port = free_port();
    let _proxy = Proxy::start(&config(port, refuses, "1MB"), port);
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (before, after) = upload(&mut conn, "POST /in HTTP/1.1", "Expect: 100-continue\r\n").await;
    let refusal = before
        .strip_prefix(GO_ON)
        .unwrap_or_else(|| panic!("{before}"));
    assert!(
        refusal.starts_with("HTTP/1.1 403 ") && refusal.ends_with("no\n"),
        "{before}"
    );
    assert!(refusal.contains("Connection: close\r\n"), "{before}");
    assert_eq!(after, "");

    let (unasked, heads) = origin(Origin::SaysGoOn).await;
    let port = free_port();
    let _proxy = Proxy::start(&config(port, unasked, "1MB"), port);
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (before, after) = upload(&mut conn, "POST /in HTTP/1.1", "Expect: 100-continue\r\n").await;
    assert!(before.starts_with(GO_ON), "{before}");
    let all = format!("{before}{after}");
    let answer = all.replace(GO_ON, "");
    assert!(
        answer.starts_with("HTTP/1.1 200 OK\r\n") && answer.ends_with("got 5\n"),
        "{all}"
    );
    assert!(!heads.lock().unwrap()[0].contains("expect"));
}
