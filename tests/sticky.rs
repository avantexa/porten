//! Sticky sessions: a client stays with the upstream that answered it
//! first, by a cookie.

mod common;

use std::collections::HashSet;
use std::time::Duration;

use common::*;

fn global(http_port: u16) -> String {
    format!("{{\n bind 127.0.0.1\n http_port {http_port}\n grace_period 1\n}}\n")
}

/// A GET with these cookies, if any.
async fn asked(port: u16, path: &str, cookies: Option<&str>) -> Reply {
    let request = client().get(format!("http://127.0.0.1:{port}{path}"));
    let request = match cookies {
        Some(cookies) => request.header("Cookie", cookies),
        None => request,
    };
    send(request, "a.test").await
}

/// A GET with these cookies from the client at 192.0.2.`n`, where the proxy
/// takes this one's word for that.
async fn asked_from(port: u16, n: u8, cookies: &str) -> Reply {
    let request = client()
        .get(format!("http://127.0.0.1:{port}/"))
        .header("X-Forwarded-For", format!("192.0.2.{n}"))
        .header("Cookie", cookies);
    send(request, "a.test").await
}

/// The cookie a reply sets, as a client sends it back: `name=value`.
fn given(reply: &Reply) -> Option<String> {
    let set = reply.header("set-cookie");
    (!set.is_empty()).then(|| set.split(';').next().unwrap().to_string())
}

#[tokio::test]
async fn a_client_stays_with_the_upstream_that_answered_it_first() {
    let (a, b, c) = (
        Upstream::start("a").await,
        Upstream::start("b").await,
        Upstream::start("c").await,
    );
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n reverse_proxy :{} :{} :{} {{\n  sticky\n }}\n}}\n",
            global(port),
            a.port,
            b.port,
            c.port
        ),
        port,
    );
    // Without a cookie a client is given one, and its upstreams take turns.
    let mut cookies = std::collections::HashMap::new();
    for _ in 0..6 {
        let reply = asked(port, "/", None).await;
        let set = reply.header("set-cookie").to_string();
        let cookie = given(&reply).expect("a cookie");
        let (name, value) = cookie.split_once('=').unwrap();
        assert_eq!(name, "sticky");
        assert!(
            value.len() == 16 && value.bytes().all(|b| b.is_ascii_hexdigit()),
            "{set}"
        );
        assert_eq!(set, format!("{cookie}; Path=/; HttpOnly; SameSite=Lax"));
        // What sets it is for this client alone, a cache in between is told.
        assert_eq!(reply.header("cache-control"), "private");
        cookies.insert(reply.upstream().to_string(), cookie);
    }
    assert_eq!(cookies.len(), 3, "{cookies:?}");
    let values: HashSet<&String> = cookies.values().collect();
    assert_eq!(values.len(), 3);

    // With its cookie it stays, and is not given the cookie again.
    for (upstream, cookie) in &cookies {
        for _ in 0..5 {
            let reply = asked(port, "/page", Some(cookie)).await;
            assert_eq!(reply.upstream(), upstream);
            assert_eq!(given(&reply), None);
            assert_eq!(reply.header("cache-control"), "");
        }
        // Among other cookies, and whatever else has the name.
        let among = format!("theme=dark; {cookie}; sticky=ffffffffffffffff; lang=en");
        assert_eq!(asked(port, "/", Some(&among)).await.upstream(), upstream);
    }

    // A cookie that names no upstream of the route is no cookie: the
    // client is answered by whoever's turn it is, and given a real one.
    for forged in [
        "sticky=0000000000000000",
        "sticky=",
        "sticky=127.0.0.1",
        "sticky=a",
    ] {
        let reply = asked(port, "/", Some(forged)).await;
        assert_eq!(reply.status, 200);
        let cookie = given(&reply).expect("a cookie");
        assert_eq!(cookies.get(reply.upstream()), Some(&cookie), "{forged}");
    }
}

#[tokio::test]
async fn a_client_whose_upstream_is_gone_moves_and_stays_where_it_went() {
    let (a, b) = (Upstream::start("a").await, Upstream::start("b").await);
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n reverse_proxy :{} :{} {{\n  sticky\n }}\n}}\n",
            global(port),
            a.port,
            b.port
        ),
        port,
    );
    let mut cookie_of = std::collections::HashMap::new();
    while cookie_of.len() < 2 {
        let reply = asked(port, "/", None).await;
        cookie_of.insert(reply.upstream().to_string(), given(&reply).unwrap());
    }
    let (with_a, with_b) = (cookie_of["a"].clone(), cookie_of["b"].clone());
    a.stop().await;
    // The first request finds it gone, and every one after that as well:
    // answered by the other, with the other's cookie.
    for _ in 0..4 {
        let reply = asked(port, "/", Some(&with_a)).await;
        assert_eq!((reply.status, reply.upstream()), (200, "b"));
        assert_eq!(given(&reply), Some(with_b.clone()));
    }
    // With the new cookie it stays, and nothing is set.
    let reply = asked(port, "/", Some(&with_b)).await;
    assert_eq!((reply.upstream(), given(&reply)), ("b", None));
}

#[tokio::test]
async fn the_cookie_is_for_the_route_and_has_the_name_it_is_given() {
    let (a, b) = (Upstream::start("a").await, Upstream::start("b").await);
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n reverse_proxy /api/* :{1} :{2} {{\n  sticky lb\n }}\n \
             reverse_proxy /one :{1} :{2} {{\n  sticky\n }}\n \
             reverse_proxy /app* :{1} :{2} {{\n  sticky\n }}\n reverse_proxy :{1} :{2}\n}}\n",
            global(port),
            a.port,
            b.port
        ),
        port,
    );
    let reply = asked(port, "/api/users", None).await;
    let api = given(&reply).unwrap();
    assert!(api.starts_with("lb="), "{api}");
    assert_eq!(
        reply.header("set-cookie"),
        format!("{api}; Path=/api; HttpOnly; SameSite=Lax")
    );
    let reply = asked(port, "/one", None).await;
    let one = given(&reply).unwrap();
    assert_eq!(
        reply.header("set-cookie"),
        format!("{one}; Path=/one; HttpOnly; SameSite=Lax")
    );
    // A prefix that is not a directory covers `/apple` as it covers
    // `/app/x`, and the cookie has to come back with both.
    let reply = asked(port, "/apple", None).await;
    let app = given(&reply).unwrap();
    assert_eq!(
        reply.header("set-cookie"),
        format!("{app}; Path=/; HttpOnly; SameSite=Lax")
    );
    // A route without it sets nothing, and goes by no cookie.
    let upstreams: HashSet<String> =
        futures_util::future::join_all((0..6).map(|_| asked(port, "/else", Some(&api))))
            .await
            .iter()
            .map(|reply| {
                assert_eq!(given(reply), None);
                reply.upstream().to_string()
            })
            .collect();
    assert_eq!(upstreams.len(), 2);
    // The cookie of one route means nothing on another, though both lead
    // to the same upstreams: it does not say which upstream it is for.
    let other = one.replace("sticky=", "lb=");
    assert_ne!(other, api);
    let reply = asked(port, "/api/users", Some(&other)).await;
    assert!(given(&reply).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_whose_upstream_is_full_is_answered_by_another_and_keeps_its_cookie() {
    let wait = Duration::from_millis(400);
    let (a, b) = (
        Upstream::start_slow("a", wait).await,
        Upstream::start_slow("b", wait).await,
    );
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n reverse_proxy :{} :{} {{\n  sticky\n  max_requests 1\n  slow_start off\n }}\n}}\n",
            global(port).replace(
                "grace_period 1",
                "grace_period 1\n trusted_proxies 127.0.0.1"
            ),
            a.port,
            b.port
        ),
        port,
    );
    let first = asked(port, "/", None).await;
    let (own, cookie) = (first.upstream().to_string(), given(&first).unwrap());
    let other = if own == "a" { "b" } else { "a" };
    // Two at once with that cookie, and each upstream takes one at a
    // time: one is answered by its own, and the other by the one that
    // has a place, without waiting for its own and without a new cookie.
    // From two addresses, as of two people behind a name that leads to
    // either: one address holds one of the two places only.
    let began = std::time::Instant::now();
    let both = futures_util::future::join_all((1..=2).map(|n| asked_from(port, n, &cookie)));
    let both = both.await;
    assert!(began.elapsed() < wait * 2, "{:?}", began.elapsed());
    let mut by: Vec<&str> = both.iter().map(|reply| reply.upstream()).collect();
    by.sort_unstable();
    assert_eq!(by, ["a", "b"]);
    assert!(both.iter().all(|reply| given(reply).is_none()), "{both:?}");
    // A client that has no cookie and is answered by the other at the
    // same moment is not held up by one that would rather be elsewhere.
    let began = std::time::Instant::now();
    let (with, without) = tokio::join!(
        async {
            let two = (1..=2).map(|n| asked_from(port, n, &cookie));
            futures_util::future::join_all(two).await
        },
        async {
            tokio::time::sleep(wait + Duration::from_millis(100)).await;
            asked(port, "/", None).await
        }
    );
    assert_eq!(without.status, 200);
    assert!(with.iter().all(|reply| reply.status == 200));
    assert!(began.elapsed() < wait * 3, "{:?}", began.elapsed());
    // With its next request it is back with its own.
    let back = asked(port, "/", Some(&cookie)).await;
    assert_eq!((back.upstream(), given(&back)), (own.as_str(), None));
    let _ = other;
}

#[tokio::test]
async fn a_cookie_is_good_after_the_proxy_has_started_again() {
    let (a, b) = (Upstream::start("a").await, Upstream::start("b").await);
    let port = free_port();
    let mut proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n reverse_proxy :{} :{} {{\n  sticky\n }}\n}}\n",
            global(port),
            a.port,
            b.port
        ),
        port,
    );
    let first = asked(port, "/", None).await;
    let (upstream, cookie) = (first.upstream().to_string(), given(&first).unwrap());
    proxy.restart(port);
    // The key the cookies are made with is kept: the client is still
    // with its upstream, and is not given another cookie.
    for _ in 0..4 {
        let reply = asked(port, "/", Some(&cookie)).await;
        assert_eq!((reply.upstream(), given(&reply)), (upstream.as_str(), None));
    }
}

/// An upstream whose page may be kept for a minute, and says which of
/// two it is.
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
async fn a_cookie_is_not_kept_with_a_page_that_is() {
    let (a, b) = (kept("a").await, kept("b").await);
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n cache\n reverse_proxy :{a} :{b} {{\n  sticky\n }}\n}}\n",
            global(port)
        ),
        port,
    );
    // The client that the page is fetched for is tied to the upstream
    // that answered, and told that this answer is its own.
    let first = asked(port, "/page", None).await;
    assert!(given(&first).is_some());
    let said: Vec<&str> = (first.headers.get_all("cache-control").iter())
        .map(|value| value.to_str().unwrap())
        .collect();
    assert_eq!(said, ["max-age=60", "private"]);
    // The page is kept, without the cookie: who is answered from the
    // cache went to no upstream, and is tied to none.
    for _ in 0..3 {
        let again = asked(port, "/page", None).await;
        assert_eq!(again.body, first.body);
        assert_eq!(given(&again), None);
        assert_eq!(again.header("cache-control"), "max-age=60");
        assert!(!again.header("age").is_empty());
    }
}
