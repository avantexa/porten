//! Several HTTP/1.1 requests sent at once on one connection are each
//! answered, in their order.

mod common;

use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// What comes back on `conn`, up to the proxy closing the connection or a
/// moment of nothing: the status and body of each answer, in order, and
/// whether the connection was closed.
async fn answers(conn: &mut TcpStream) -> (Vec<(u16, String)>, bool) {
    let mut all = Vec::new();
    let mut some = [0u8; 16384];
    let closed = loop {
        match tokio::time::timeout(Duration::from_millis(1500), conn.read(&mut some)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break true,
            Ok(Ok(n)) => all.extend_from_slice(&some[..n]),
            Err(_) => break false,
        }
    };
    let mut answers = Vec::new();
    let mut rest = &all[..];
    while let Some(end) = rest.windows(4).position(|w| w == b"\r\n\r\n") {
        let head = String::from_utf8_lossy(&rest[..end]).to_string();
        let status = head.split(' ').nth(1).and_then(|s| s.parse().ok());
        let length = head
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length:")?
                    .trim()
                    .parse::<usize>()
                    .ok()
            })
            .unwrap_or(0);
        let body = &rest[end + 4..(end + 4 + length).min(rest.len())];
        answers.push((
            status.unwrap_or(0),
            String::from_utf8_lossy(body).to_string(),
        ));
        rest = &rest[(end + 4 + length).min(rest.len())..];
    }
    (answers, closed)
}

fn config(port: u16, upstream: u16) -> String {
    format!(
        "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n}}\n\
         http://x.test {{\n rate_limit /limited/* 3/min\n deny /forbidden/* 0.0.0.0/0\n reverse_proxy :{upstream}\n}}\n"
    )
}

/// The request line that the upstream saw, which it says in its answer.
fn asked(body: &str) -> &str {
    body.lines().nth(1).unwrap_or("")
}

/// Requests written in one go, some of them with bodies, are answered one
/// after the other in the order they were asked, and the connection stays
/// what it was.
#[tokio::test]
async fn requests_sent_at_once_are_each_answered_in_their_order() {
    let upstream = Upstream::start("app").await;
    let port = free_port();
    let _proxy = Proxy::start(&config(port, upstream.port), port);
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let chunked = "POST /third HTTP/1.1\r\nHost: x.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n3\r\n, t\r\n0\r\n\r\n";
    let all = format!(
        "GET /first HTTP/1.1\r\nHost: x.test\r\n\r\n\
         POST /second HTTP/1.1\r\nHost: x.test\r\nContent-Length: 11\r\n\r\nhello there\
         {chunked}\
         GET /fourth HTTP/1.1\r\nHost: x.test\r\n\r\n"
    );
    conn.write_all(all.as_bytes()).await.unwrap();
    let (got, closed) = answers(&mut conn).await;
    let statuses: Vec<u16> = got.iter().map(|(status, _)| *status).collect();
    assert_eq!(statuses, [200, 200, 200, 200], "{got:?}");
    let lines: Vec<&str> = got.iter().map(|(_, body)| asked(body)).collect();
    assert_eq!(
        lines,
        [
            "GET /first HTTP/1.1",
            "POST /second HTTP/1.1",
            "POST /third HTTP/1.1",
            "GET /fourth HTTP/1.1"
        ]
    );
    assert!(!closed, "the connection was closed");
    // And it goes on being used.
    conn.write_all(b"GET /fifth HTTP/1.1\r\nHost: x.test\r\n\r\n")
        .await
        .unwrap();
    let (got, _) = answers(&mut conn).await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(asked(&got[0].1), "GET /fifth HTTP/1.1");
}

/// The head of a request may be no larger when it comes behind another
/// than when it comes alone, to the byte: the first is answered, the second
/// is told that its head is too large, and the connection is closed. (The
/// first bytes of a head that is sent right behind another request arrive
/// with that one, where nothing counts them as a head.)
#[tokio::test]
async fn a_head_is_held_to_its_size_behind_another_request_too() {
    const LARGEST: usize = 64 * 1024;
    let upstream = Upstream::start("app").await;
    let port = free_port();
    let _proxy = Proxy::start(&config(port, upstream.port), port);
    // A request whose head is `size` bytes in all.
    let second = |size: usize| {
        let line = "GET /second HTTP/1.1\r\nHost: x.test\r\nX-Large: ";
        format!("{line}{}\r\n\r\n", "a".repeat(size - line.len() - 4))
    };
    let firsts = [
        ("alone", String::new()),
        (
            "behind a request without a body",
            "GET /first HTTP/1.1\r\nHost: x.test\r\n\r\n".to_string(),
        ),
        (
            "behind a request with a body",
            format!(
                "POST /first HTTP/1.1\r\nHost: x.test\r\nContent-Length: 3000\r\n\r\n{}",
                "b".repeat(3000)
            ),
        ),
        (
            "behind a request with a body in chunks",
            "POST /first HTTP/1.1\r\nHost: x.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                .to_string(),
        ),
    ];
    for (where_, first) in firsts {
        let before = usize::from(!first.is_empty());
        // At the limit it is served.
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let all = format!("{first}{}", second(LARGEST));
        conn.write_all(all.as_bytes()).await.unwrap();
        let (got, _) = answers(&mut conn).await;
        let statuses: Vec<u16> = got.iter().map(|(status, _)| *status).collect();
        assert_eq!(statuses.len(), before + 1, "{where_}: {statuses:?}");
        assert_eq!(statuses.last(), Some(&200), "{where_}, at the limit");
        // A byte over, a few kilobytes over, and far over, it is not.
        for over in [1, 2048, 4096, 40 * 1024, 300 * 1024] {
            let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let all = format!("{first}{}", second(LARGEST + over));
            // The proxy may close before all of it is written.
            let _ = conn.write_all(all.as_bytes()).await;
            let (got, closed) = answers(&mut conn).await;
            let statuses: Vec<u16> = got.iter().map(|(status, _)| *status).collect();
            assert_eq!(
                statuses.len(),
                before + 1,
                "{where_}, {over} over: {statuses:?}"
            );
            assert_eq!(statuses.last(), Some(&431), "{where_}, {over} over");
            assert!(
                closed,
                "{where_}, {over} over: the connection is still open"
            );
        }
    }
}

/// A head that came in part with the request before it, and of which no
/// more comes, does not hold its connection for good: it is closed when
/// the connection has been idle for its time, as one that sent nothing.
#[tokio::test]
async fn half_a_head_behind_another_request_does_not_hold_the_connection() {
    let upstream = Upstream::start("app").await;
    let port = free_port();
    let idle =
        config(port, upstream.port).replace("grace_period 1", "grace_period 1\n idle_timeout 2");
    let _proxy = Proxy::start(&idle, port);
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let all = "GET /first HTTP/1.1\r\nHost: x.test\r\n\r\nGET /second HTTP/1.1\r\nHost: x.te";
    conn.write_all(all.as_bytes()).await.unwrap();
    let began = std::time::Instant::now();
    let mut all = Vec::new();
    let mut some = [0u8; 4096];
    let closed = loop {
        match tokio::time::timeout(Duration::from_secs(8), conn.read(&mut some)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break true,
            Ok(Ok(n)) => all.extend_from_slice(&some[..n]),
            Err(_) => break false,
        }
    };
    assert!(closed, "still open after {:?}", began.elapsed());
    assert!(
        began.elapsed() < Duration::from_secs(6),
        "{:?}",
        began.elapsed()
    );
    // The first was answered, and nothing was made of the half.
    let all = String::from_utf8_lossy(&all);
    let lines = all.lines().filter(|line| line.starts_with("HTTP/1.1 "));
    assert_eq!(lines.collect::<Vec<_>>(), ["HTTP/1.1 200 OK"], "{all}");
}

/// Each request counts for itself, however it arrived: a limit is used up
/// by requests sent at once as by requests sent one by one, and a rule
/// that refuses a path refuses it behind another request.
#[tokio::test]
async fn requests_sent_at_once_are_each_held_to_the_rules() {
    let upstream = Upstream::start("app").await;
    let port = free_port();
    let _proxy = Proxy::start(&config(port, upstream.port), port);
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(5)).await;
    let limited = "GET /limited/x HTTP/1.1\r\nHost: x.test\r\n\r\n".repeat(5);
    let all = format!(
        "{limited}GET /forbidden/x HTTP/1.1\r\nHost: x.test\r\n\r\nGET /open HTTP/1.1\r\nHost: x.test\r\n\r\n"
    );
    conn.write_all(all.as_bytes()).await.unwrap();
    let (got, _) = answers(&mut conn).await;
    let statuses: Vec<u16> = got.iter().map(|(status, _)| *status).collect();
    assert_eq!(statuses, [200, 200, 200, 429, 429, 403, 200], "{got:?}");
}

/// What comes behind a request to upgrade is a request like any other
/// where the upstream does not agree to upgrade: it is read as one and
/// held to the rules, not passed to the upstream unseen.
#[tokio::test]
async fn a_request_behind_an_upgrade_that_is_not_agreed_to_is_a_request() {
    // This upstream answers 200 to everything.
    let upstream = Upstream::start("app").await;
    let port = free_port();
    let _proxy = Proxy::start(&config(port, upstream.port), port);
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let all = "GET /chat HTTP/1.1\r\nHost: x.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n\
               GET /forbidden/x HTTP/1.1\r\nHost: x.test\r\n\r\n\
               GET /open HTTP/1.1\r\nHost: x.test\r\n\r\n";
    conn.write_all(all.as_bytes()).await.unwrap();
    let (got, _) = answers(&mut conn).await;
    let statuses: Vec<u16> = got.iter().map(|(status, _)| *status).collect();
    assert_eq!(statuses, [200, 403, 200], "{got:?}");
    // The upstream was asked the first and the third, and never saw the
    // second.
    assert_eq!(asked(&got[0].1), "GET /chat HTTP/1.1");
    assert_eq!(asked(&got[2].1), "GET /open HTTP/1.1");
    assert!(!got[0].1.contains("forbidden"), "{}", got[0].1);
}

/// Where the upstream does agree to upgrade, what the client sent behind
/// its request is the first of what it says over the upgraded connection,
/// and goes to the upstream as that: the proxy answers nothing to it.
#[tokio::test]
async fn what_comes_behind_an_upgrade_that_is_agreed_to_goes_to_the_upstream() {
    // Agrees to any upgrade, and then sends back what it is sent.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut some = [0u8; 4096];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut some).await {
                        Ok(n) if n > 0 => got.extend_from_slice(&some[..n]),
                        _ => return,
                    }
                }
                let end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                // Health checks and the like get a plain answer.
                if !String::from_utf8_lossy(&got[..end])
                    .to_ascii_lowercase()
                    .contains("upgrade: websocket")
                {
                    let _ = conn
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                }
                let agreed = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
                if conn.write_all(agreed).await.is_err()
                    || conn.write_all(&got[end..]).await.is_err()
                {
                    return;
                }
                while let Ok(n) = conn.read(&mut some).await {
                    if n == 0 || conn.write_all(&some[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let port = free_port();
    let _proxy = Proxy::start(&config(port, upstream), port);
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let behind = "GET /forbidden/x HTTP/1.1\r\nHost: x.test\r\n\r\n";
    let all = format!(
        "GET /chat HTTP/1.1\r\nHost: x.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n{behind}"
    );
    conn.write_all(all.as_bytes()).await.unwrap();
    let mut got = Vec::new();
    let mut some = [0u8; 4096];
    while let Ok(Ok(n)) =
        tokio::time::timeout(Duration::from_millis(1500), conn.read(&mut some)).await
    {
        if n == 0 {
            break;
        }
        got.extend_from_slice(&some[..n]);
    }
    let got = String::from_utf8_lossy(&got);
    assert!(got.starts_with("HTTP/1.1 101 "), "{got}");
    // It came back from the upstream, as it was sent, and that is all:
    // the proxy made no request of it.
    assert!(got.ends_with(behind), "{got}");
    assert_eq!(got.matches("HTTP/1.1 ").count(), 1, "{got}");
    assert!(!got.contains(" 403 "), "{got}");
}
