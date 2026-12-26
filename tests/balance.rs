//! `balance random`: of two upstreams drawn at random, the one with fewer
//! requests or connections in progress, on a site and on a port.

mod common;

use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Two upstreams are both drawn every time: one that is busy with a slow
/// request is passed over while it is.
#[tokio::test]
async fn of_two_the_less_busy_takes_the_request() {
    let slow = Upstream::start_slow("slow", Duration::from_secs(6)).await;
    let fast = Upstream::start("fast").await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n}}\n\
             http://a.test {{\n reverse_proxy :{} :{} {{\n  balance random\n }}\n}}\n",
            slow.port, fast.port
        ),
        port,
    );
    // First requests, sent together, so that none that follows is slow for
    // being the first: the fast one has one, and the slow one has one or
    // its first is the one held below.
    let first: Vec<_> = (0..4)
        .map(|_| tokio::spawn(async move { get(port, "a.test", "/").await }))
        .collect();
    for request in first {
        let _ = request.await;
    }
    // One request held by the slow one. Of two idle either is taken: one
    // that went to the fast one is answered at once, and another is sent.
    let mut held = None;
    for _ in 0..20 {
        let request = tokio::spawn(async move { get(port, "a.test", "/").await });
        tokio::time::sleep(Duration::from_millis(500)).await;
        if !request.is_finished() {
            held = Some(request);
            break;
        }
    }
    let held = held.expect("a request held by the slow upstream");
    // Meanwhile what comes goes to the one that is free. A request counts
    // until the proxy is done with it, which is after its client has the
    // answer: the next is sent a moment later, when the fast one is free
    // again. Of two equally busy either is taken: one that goes to the slow
    // one all the same, as on a machine where that moment was not enough,
    // makes it busier still, and is not waited for.
    let mut to_fast = 0;
    let mut to_slow = Vec::new();
    for _ in 0..12 {
        let mut request = tokio::spawn(async move { get(port, "a.test", "/").await });
        match tokio::time::timeout(Duration::from_secs(1), &mut request).await {
            Ok(answered) => to_fast += u32::from(answered.unwrap().upstream() == "fast"),
            Err(_) => to_slow.push(request),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(to_fast >= 10, "{to_fast} of 12");
    assert_eq!(held.await.unwrap().upstream(), "slow");
}

/// An upstream that speaks no HTTP: it says its name and keeps the
/// connection until its client leaves.
async fn named(name: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = conn.write_all(format!("{name}\n").as_bytes()).await;
                let mut rest = [0u8; 64];
                while matches!(conn.read(&mut rest).await, Ok(n) if n > 0) {}
            });
        }
    });
    port
}

/// The name of the upstream that a connection reached.
async fn reached(conn: &mut TcpStream) -> String {
    let read = async {
        let mut name = Vec::new();
        loop {
            match conn.read_u8().await.unwrap() {
                b'\n' => return String::from_utf8(name).unwrap(),
                byte => name.push(byte),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .expect("the upstream's name")
}

/// On a port, connections that stay: each that comes when one upstream
/// has more goes to the other, so that they never differ by two.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connections_through_a_port_go_to_the_less_busy() {
    let (a, b) = (named("a").await, named("b").await);
    let (http, tcp) = (free_port(), free_port());
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             http://x.test {{\n redirect https://example.com\n}}\n\
             tcp://:{tcp} {{\n reverse_proxy 127.0.0.1:{a} 127.0.0.1:{b} {{\n  balance random\n }}\n}}\n"
        ),
        http,
    );
    wait_for_port(tcp);
    // Until both are known to be up, each reached once by a connection
    // that is then over, and whose count has gone with its line.
    let mut seen = Vec::new();
    for _ in 0..100 {
        let mut conn = TcpStream::connect(("127.0.0.1", tcp)).await.unwrap();
        seen.push(reached(&mut conn).await);
        if seen.contains(&"a".to_string()) && seen.contains(&"b".to_string()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        seen.contains(&"a".to_string()) && seen.contains(&"b".to_string()),
        "{seen:?}"
    );
    let over = seen.len();
    eventually("the lines of those connections", || async {
        proxy.log().matches("INFO  connection ").count() >= over
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut held = Vec::new();
    let mut on = [0i32; 2];
    for n in 0..12 {
        let mut conn = TcpStream::connect(("127.0.0.1", tcp)).await.unwrap();
        let name = reached(&mut conn).await;
        on[usize::from(name == "b")] += 1;
        held.push(conn);
        // With an even number they are even: the second of each two
        // went where the first did not.
        if n % 2 == 1 {
            assert_eq!(on[0], on[1], "after {} connections", n + 1);
        }
    }
}
