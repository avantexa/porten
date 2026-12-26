//! Weighted upstreams, and a canary: a share of a route's clients on
//! upstreams of its own.

mod common;

use std::collections::HashMap;

use common::*;

fn global(http_port: u16, more: &str) -> String {
    format!("{{\n bind 127.0.0.1\n http_port {http_port}\n grace_period 1\n{more}}}\n")
}

/// Who answers so many requests in a row, and how often.
async fn answered(port: u16, requests: usize) -> HashMap<String, usize> {
    let mut by = HashMap::new();
    for _ in 0..requests {
        let reply = get(port, "a.test", "/").await;
        assert_eq!(reply.status, 200);
        *by.entry(reply.upstream().to_string()).or_default() += 1;
    }
    by
}

/// A request as from a client at `address`, which the proxy believes of
/// the test: it is told that this machine is a proxy in front of it.
async fn from(port: u16, address: &str, header: Option<(&str, &str)>) -> Reply {
    let request = client().get(format!("http://127.0.0.1:{port}/"));
    let request = request.header("X-Forwarded-For", address);
    let request = match header {
        Some((name, value)) => request.header(name, value),
        None => request,
    };
    send(request, "a.test").await
}

#[tokio::test]
async fn upstreams_are_given_requests_by_their_weights() {
    let (a, b, c) = (
        Upstream::start("a").await,
        Upstream::start("b").await,
        Upstream::start("c").await,
    );
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n reverse_proxy :{1} :{2} :{3} {{\n  weight :{1} 5\n }}\n}}\n",
            global(port, ""),
            a.port,
            b.port,
            c.port
        ),
        port,
    );
    let by = answered(port, 70).await;
    assert_eq!((by["a"], by["b"], by["c"]), (50, 10, 10), "{by:?}");
}

#[tokio::test]
async fn an_upstream_of_no_weight_keeps_who_stays_with_it_and_gets_nobody_new() {
    let (a, b) = (Upstream::start("a").await, Upstream::start("b").await);
    let port = free_port();
    let config = |weight: &str| {
        format!(
            "{}http://a.test {{\n reverse_proxy :{} :{} {{\n  sticky\n{weight} }}\n}}\n",
            global(port, ""),
            a.port,
            b.port
        )
    };
    let proxy = Proxy::start(&config(""), port);
    // A client that is with `b`.
    let mut with_b = None;
    while with_b.is_none() {
        let reply = get(port, "a.test", "/").await;
        if reply.upstream() == "b" {
            let cookie = reply
                .header("set-cookie")
                .split(';')
                .next()
                .unwrap()
                .to_string();
            with_b = Some(cookie);
        }
    }
    let with_b = with_b.unwrap();
    // `b` is to be taken out: it is given no weight, and the config loaded.
    std::fs::write(&proxy.config, config(&format!("  weight :{} 0\n", b.port))).unwrap();
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(ok, "{said}");
    // Nobody new gets there, and who was there stays.
    let by = answered(port, 20).await;
    assert_eq!(by.get("a"), Some(&20), "{by:?}");
    for _ in 0..5 {
        let request = client().get(format!("http://127.0.0.1:{port}/"));
        let reply = send(request.header("Cookie", &with_b), "a.test").await;
        assert_eq!(reply.upstream(), "b");
        assert_eq!(reply.header("set-cookie"), "");
    }
}

#[tokio::test]
async fn a_share_of_the_clients_is_answered_by_the_canary() {
    let (a, c) = (Upstream::start("a").await, Upstream::start("c").await);
    let (port, admin) = (free_port(), free_port());
    let config = |share: u32| {
        format!(
            "{}http://a.test {{\n reverse_proxy :{} {{\n  canary :{} {share}% header X-Canary yes\n }}\n}}\n",
            global(
                port,
                &format!(" admin 127.0.0.1:{admin}\n trusted_proxies 127.0.0.1\n")
            ),
            a.port,
            c.port
        )
    };
    let proxy = Proxy::start(&config(20), port);
    let address = |n: u32| format!("198.51.{}.{}", n / 250, n % 250 + 1);
    let mut canarys = Vec::new();
    for n in 0..400 {
        let reply = from(port, &address(n), None).await;
        match reply.upstream() {
            "c" => canarys.push(n),
            "a" => {}
            other => panic!("{other}"),
        }
    }
    // A fifth of them, give or take what chance gives and takes.
    assert!((50..=110).contains(&canarys.len()), "{}", canarys.len());
    // A client is the canary's every time, or never.
    for n in 0..40 {
        let expected = if canarys.contains(&n) { "c" } else { "a" };
        for _ in 0..3 {
            assert_eq!(from(port, &address(n), None).await.upstream(), expected);
        }
    }
    // Whoever asks for it by the header gets it, and only by that value.
    let other = (0..400).find(|n| !canarys.contains(n)).unwrap();
    let asks = from(port, &address(other), Some(("X-Canary", "yes"))).await;
    assert_eq!(asks.upstream(), "c");
    let asks = from(port, &address(other), Some(("X-Canary", "no"))).await;
    assert_eq!(asks.upstream(), "a");

    // It is counted, and said in the log.
    let metrics = get(admin, "127.0.0.1", "/metrics").await.body;
    let counted = |arm: &str| -> u64 {
        let name =
            format!("porten_canary_requests_total{{site=\"a.test\",route=\"/*\",arm=\"{arm}\"}} ");
        let line = metrics.lines().find(|line| line.starts_with(&name));
        line.unwrap_or_else(|| panic!("{name} in {metrics}"))[name.len()..]
            .parse()
            .unwrap()
    };
    assert_eq!(counted("canary") + counted("stable"), 400 + 120 + 2);
    assert!(counted("canary") > canarys.len() as u64);
    assert_eq!(counted("fallback"), 0);
    eventually("the log", || async { proxy.log().contains(" arm=canary") }).await;

    // A larger share: who was the canary's still is.
    std::fs::write(&proxy.config, config(60)).unwrap();
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(ok, "{said}");
    let mut now = 0;
    for n in 0..400 {
        let reply = from(port, &address(n), None).await;
        if reply.upstream() == "c" {
            now += 1;
        } else {
            assert!(!canarys.contains(&n), "client {n} was the canary's");
        }
    }
    assert!((200..=280).contains(&now), "{now}");

    // All of them: the switch from the one to the other.
    std::fs::write(&proxy.config, config(100)).unwrap();
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(ok, "{said}");
    for n in 0..50 {
        assert_eq!(from(port, &address(n), None).await.upstream(), "c");
    }
}

#[tokio::test]
async fn a_canary_that_is_down_is_no_error_for_its_clients() {
    let (a, c) = (Upstream::start("a").await, Upstream::start("c").await);
    let (port, admin) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n reverse_proxy :{} {{\n  canary :{} 100%\n }}\n}}\n",
            global(port, &format!(" admin 127.0.0.1:{admin}\n")),
            a.port,
            c.port
        ),
        port,
    );
    assert_eq!(get(port, "a.test", "/").await.upstream(), "c");
    c.stop().await;
    // The request that finds it gone may fail. The ones after it are
    // answered by the others.
    get(port, "a.test", "/").await;
    for _ in 0..5 {
        let reply = get(port, "a.test", "/").await;
        assert_eq!((reply.status, reply.upstream()), (200, "a"));
    }
    let metrics = get(admin, "127.0.0.1", "/metrics").await.body;
    assert!(
        metrics.contains(
            "porten_canary_requests_total{site=\"a.test\",route=\"/*\",arm=\"fallback\"} 5"
        ),
        "{metrics}"
    );
}

/// An upstream whose page may be kept for a minute, and says who it is.
async fn kept(name: &'static str) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{name}",
                    name.len()
                );
                let _ = conn.write_all(answer.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn what_the_canary_answers_is_kept_apart_from_what_the_others_do() {
    let (a, c) = (kept("old").await, kept("new").await);
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n cache\n reverse_proxy :{a} {{\n  canary :{c} 0% header X-Canary yes\n }}\n}}\n",
            global(port, "")
        ),
        port,
    );
    let asks = |canary: bool| async move {
        let request = client().get(format!("http://127.0.0.1:{port}/page"));
        let request = match canary {
            true => request.header("X-Canary", "yes"),
            false => request,
        };
        send(request, "a.test").await
    };
    // Each kind of client is answered its own page, the first time and
    // from the cache.
    for _ in 0..3 {
        assert_eq!(asks(false).await.body, "old");
        assert_eq!(asks(true).await.body, "new");
    }
    assert!(!asks(true).await.header("age").is_empty());
}
