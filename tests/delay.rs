//! `delay` of a `rate_limit`: a request over its limit is held for a
//! while before it is told so, within bounds. Clients are told apart by
//! X-Forwarded-For, which the proxy believes from this machine.

mod common;

use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn global(port: u16, admin: u16) -> String {
    format!(
        "{{\n bind 127.0.0.1\n http_port {port}\n admin 127.0.0.1:{admin}\n grace_period 1\n trusted_proxies 127.0.0.1\n}}\n"
    )
}

/// A client that waits for longer than any request is held here, with a
/// runner's standstill on top.
fn patient() -> reqwest::Client {
    drop(client());
    reqwest::Client::builder()
        .timeout(Duration::from_secs(40))
        .build()
        .unwrap()
}

/// The status of the answer to a request of the client `from`, and how
/// long it took.
async fn asked(port: u16, from: &str, path: &str) -> (u16, Duration) {
    let began = Instant::now();
    let request = patient()
        .get(format!("http://127.0.0.1:{port}{path}"))
        .header("X-Forwarded-For", from);
    let status = send(request, "a.test").await.status;
    (status, began.elapsed())
}

/// The value of the line of `/metrics` that begins with `name`.
async fn metric(admin: u16, name: &str) -> u64 {
    let metrics = get(admin, "127.0.0.1", "/metrics").await.body;
    let line = metrics.lines().find_map(|line| line.strip_prefix(name));
    let value = line.and_then(|value| value.trim().parse().ok());
    value.unwrap_or_else(|| panic!("no {name} in\n{metrics}"))
}

/// A connection that was served a page of `b.test`, which has no limit,
/// and is kept: it has a file of the proxy's, and is not one that has
/// said nothing yet, of which a client has a share only. `None` if the
/// proxy had no room for it.
async fn served(port: u16) -> Option<TcpStream> {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
    let request = b"GET / HTTP/1.1\r\nHost: b.test\r\n\r\n";
    conn.write_all(request).await.ok()?;
    let mut answer = Vec::new();
    while !answer.windows(4).any(|end| end == b"\r\n\r\n") {
        let mut some = [0; 1024];
        let read = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut some));
        match read.await {
            Ok(Ok(n)) if n > 0 => answer.extend_from_slice(&some[..n]),
            _ => return None,
        }
    }
    answer.starts_with(b"HTTP/1.1 200").then_some(conn)
}

const HELD_NOW: &str = "porten_delayed_requests ";
const HELD: &str = "porten_delayed_requests_total ";
const NOT_FOR_CLIENT: &str = "porten_requests_not_delayed_total{why=\"client\"} ";
const NOT_FOR_FULL: &str = "porten_requests_not_delayed_total{why=\"full\"} ";
const NOT_FOR_ROOM: &str = "porten_requests_not_delayed_total{why=\"room\"} ";

/// What "at once" is at the most here, and so what a delay is at the
/// least: a runner can stand still for a second or two.
const AT_ONCE: Duration = Duration::from_secs(3);

/// A request over its limit is told so after the time that the limit
/// says. One of a client at a time: its next is told at once, as is the
/// next of an address of its /64. A request that brings a body is not
/// held.
#[tokio::test]
async fn a_request_over_its_limit_is_held_before_it_is_told_so() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n rate_limit 2/min delay 4s\n reverse_proxy :{}\n}}\n",
            global(port, admin),
            upstream.port
        ),
        port,
    );
    let delay = Duration::from_secs(4);
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(30)).await;
    for from in ["198.51.100.1", "198.51.100.2", "2001:db8::1"] {
        for _ in 0..2 {
            assert_eq!(asked(port, from, "/").await.0, 200, "{from}");
        }
    }
    // Over the limit: told so, after the delay.
    let (status, took) = asked(port, "198.51.100.1", "/").await;
    assert_eq!(status, 429);
    assert!(took >= delay && took < delay + AT_ONCE, "{took:?}");
    assert_eq!(metric(admin, HELD_NOW).await, 0);
    assert_eq!(metric(admin, HELD).await, 1);

    // While one of a client's is held, its next is told at once.
    let held = tokio::spawn(async move { asked(port, "198.51.100.1", "/").await });
    eventually("the request to be held", || async {
        metric(admin, HELD_NOW).await == 1
    })
    .await;
    let (status, took) = asked(port, "198.51.100.1", "/").await;
    assert_eq!(status, 429);
    assert!(took < AT_ONCE, "{took:?}");
    assert_eq!(metric(admin, NOT_FOR_CLIENT).await, 1);
    // So is that of another address of its /64, which is one client.
    let held_too = tokio::spawn(async move { asked(port, "2001:db8::1", "/").await });
    eventually("the second request to be held", || async {
        metric(admin, HELD_NOW).await == 2
    })
    .await;
    let (status, took) = asked(port, "2001:db8::2", "/").await;
    assert_eq!(status, 429);
    assert!(took < AT_ONCE, "{took:?}");
    assert_eq!(metric(admin, NOT_FOR_CLIENT).await, 2);

    // A request with more of a body than a form has is told at once: its
    // client is still sending, and is not waited on twice. So is one that
    // does not say how long its body is.
    let post = |body: reqwest::Body| async move {
        let began = Instant::now();
        let request = patient()
            .post(format!("http://127.0.0.1:{port}/"))
            .header("X-Forwarded-For", "198.51.100.2")
            .body(body);
        (send(request, "a.test").await.status, began.elapsed())
    };
    let (status, took) = post(vec![b'a'; 8 * 1024 + 1].into()).await;
    assert_eq!(status, 429);
    assert!(took < AT_ONCE, "{took:?}");
    let began = Instant::now();
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let in_chunks = "POST / HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-For: 198.51.100.2\r\n\
                     Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                     11\r\nuser=a&password=b\r\n0\r\n\r\n";
    conn.write_all(in_chunks.as_bytes()).await.unwrap();
    let mut answer = [0; 12];
    conn.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"HTTP/1.1 429");
    assert!(began.elapsed() < AT_ONCE, "{:?}", began.elapsed());
    assert_eq!(metric(admin, HELD).await, 3);
    // A form is held: a login is one.
    let (status, took) = post("user=a&password=b".into()).await;
    assert_eq!(status, 429);
    assert!(took >= delay && took < delay + AT_ONCE, "{took:?}");
    assert_eq!(metric(admin, HELD).await, 4);

    for held in [held, held_too] {
        let (status, took) = held.await.unwrap();
        assert_eq!(status, 429);
        assert!(took >= delay && took < delay + AT_ONCE, "{took:?}");
    }
    assert_eq!(metric(admin, HELD_NOW).await, 0);
    assert_eq!(metric(admin, HELD).await, 4);
}

/// A client that does not wait to be told was refused all the same: where
/// a ban counts what a limit refuses, what the client left unanswered
/// counts as the answers would have.
#[tokio::test]
async fn a_client_that_leaves_while_held_was_refused_all_the_same() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n rate_limit 1/min delay 5s\n ban for 10m after 3 failures {{\n  status 429\n }}\n reverse_proxy :{}\n}}\n",
            global(port, admin),
            upstream.port
        ),
        port,
    );
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(40)).await;
    let from = "198.51.100.40";
    assert_eq!(asked(port, from, "/").await.0, 200);
    for nth in 1..=3 {
        let leaving = tokio::spawn(async move { asked(port, from, "/").await });
        eventually("the request to be held", || async {
            metric(admin, HELD_NOW).await == 1
        })
        .await;
        leaving.abort();
        eventually("the place of the client that left", || async {
            metric(admin, HELD_NOW).await == 0
        })
        .await;
        assert_eq!(metric(admin, HELD).await, nth);
    }
    // So with a form, which is held to its time whatever its client does:
    // one that resets its connection meanwhile cannot be told, and was
    // refused.
    let other = "198.51.100.41";
    assert_eq!(asked(port, other, "/").await.0, 200);
    for nth in 4..=6 {
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let form = format!(
            "POST / HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-For: {other}\r\n\
             Content-Length: 17\r\n\r\nuser=a&password=b"
        );
        conn.write_all(form.as_bytes()).await.unwrap();
        eventually("the form to be held", || async {
            metric(admin, HELD).await == nth
        })
        .await;
        socket2::SockRef::from(&conn)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(conn);
        eventually("the time of the form that is held", || async {
            metric(admin, HELD_NOW).await == 0
        })
        .await;
    }
    eventually("the ban of the client that reset", || async {
        let (status, took) = asked(port, other, "/").await;
        status == 403 && took < AT_ONCE
    })
    .await;
    // Banned, and told so at once: nothing is held of what a ban refuses.
    eventually("the ban", || async {
        let (status, took) = asked(port, from, "/").await;
        status == 403 && took < AT_ONCE
    })
    .await;
    assert_eq!(metric(admin, HELD).await, 6);
}

/// Where more than one limit is full, the request is held for as long as
/// the longest of them says, whichever of them refuses: here the one for
/// the path, which is looked at first and has no delay.
#[tokio::test]
async fn the_longest_delay_of_the_limits_that_are_full_holds() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n rate_limit /login 1/min\n rate_limit 2/min delay 4s\n reverse_proxy :{}\n}}\n",
            global(port, admin),
            upstream.port
        ),
        port,
    );
    let delay = Duration::from_secs(4);
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(30)).await;
    let from = "198.51.100.50";
    assert_eq!(asked(port, from, "/login").await.0, 200);
    // Only the one without a delay is full.
    let (status, took) = asked(port, from, "/login").await;
    assert_eq!(status, 429);
    assert!(took < AT_ONCE, "{took:?}");
    assert_eq!(metric(admin, HELD).await, 0);
    // Both are.
    assert_eq!(asked(port, from, "/a").await.0, 200);
    let (status, took) = asked(port, from, "/login").await;
    assert_eq!(status, 429);
    assert!(took >= delay && took < delay + AT_ONCE, "{took:?}");
    assert_eq!(metric(admin, HELD).await, 1);
    // The limit for the path refused both times.
    eventually("the lines of the two that were refused", || async {
        let by_path = "rule=\"rate_limit /login 1/min\"";
        _proxy.log().matches(by_path).count() == 2
    })
    .await;
}

/// Over HTTP/2 it is a stream that is held: the next of the client on the
/// same connection is told at once, and the connection goes on.
#[tokio::test]
async fn over_http2_a_stream_is_held_and_its_connection_goes_on() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n rate_limit 2/min delay 4s\n reverse_proxy :{}\n}}\n",
            global(port, admin),
            upstream.port
        ),
        port,
    );
    let delay = Duration::from_secs(4);
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(30)).await;
    drop(client());
    let over_h2 = reqwest::Client::builder()
        .http2_prior_knowledge()
        .resolve("a.test", ([127, 0, 0, 1], port).into())
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    let ask = || async {
        let began = Instant::now();
        let request = over_h2
            .get(format!("http://a.test:{port}/"))
            .header("X-Forwarded-For", "198.51.100.9");
        let answer = request.send().await.unwrap();
        assert_eq!(answer.version(), reqwest::Version::HTTP_2);
        (answer.status().as_u16(), began.elapsed())
    };
    for _ in 0..2 {
        assert_eq!(ask().await.0, 200);
    }
    // Two at once on the one connection: one is held, the other is not.
    let (one, other) = tokio::join!(ask(), ask());
    assert_eq!((one.0, other.0), (429, 429));
    let (short, long) = (one.1.min(other.1), one.1.max(other.1));
    assert!(short < AT_ONCE, "{short:?}");
    assert!(long >= delay && long < delay + AT_ONCE, "{long:?}");
    assert_eq!(metric(admin, HELD).await, 1);
    assert_eq!(metric(admin, NOT_FOR_CLIENT).await, 1);
    // And the connection is there for the next.
    let (status, took) = ask().await;
    assert_eq!(status, 429);
    assert!(took >= delay, "{took:?}");
    assert_eq!(metric(admin, HELD).await, 2);
    assert_eq!(metric(admin, HELD_NOW).await, 0);
}

/// The form of a stream is held as one over HTTP/1.1 is, where the
/// connection is its client's. On a connection of a proxy in front it is
/// told at once: what is not read of it is taken from the window that
/// every client behind that proxy sends through.
#[tokio::test]
async fn the_form_of_a_stream_is_held_where_the_connection_is_its_clients() {
    let upstream = Upstream::start("app").await;
    let delay = Duration::from_secs(3);
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(30)).await;
    drop(client());
    for in_front in [false, true] {
        let (port, admin) = (free_port(), free_port());
        let trusted = if in_front {
            " trusted_proxies 127.0.0.1\n"
        } else {
            ""
        };
        let _proxy = Proxy::start(
            &format!(
                "{{\n bind 127.0.0.1\n http_port {port}\n admin 127.0.0.1:{admin}\n{trusted}}}\n\
                 http://a.test {{\n rate_limit 1/min delay 3s\n reverse_proxy :{}\n}}\n",
                upstream.port
            ),
            port,
        );
        let over_h2 = reqwest::Client::builder()
            .http2_prior_knowledge()
            .resolve("a.test", ([127, 0, 0, 1], port).into())
            .timeout(Duration::from_secs(20))
            .build()
            .unwrap();
        let url = format!("http://a.test:{port}/");
        assert_eq!(over_h2.get(&url).send().await.unwrap().status(), 200);
        let began = Instant::now();
        let form = over_h2.post(&url).body("user=a&password=b");
        let answer = form.send().await.unwrap();
        assert_eq!(answer.version(), reqwest::Version::HTTP_2);
        assert_eq!(answer.status(), 429);
        let took = began.elapsed();
        if in_front {
            assert!(took < AT_ONCE, "{took:?}");
            assert_eq!(metric(admin, HELD).await, 0);
        } else {
            assert!(took >= delay && took < delay + AT_ONCE, "{took:?}");
            assert_eq!(metric(admin, HELD).await, 1);
        }
    }
}

/// A client that leaves gives its place back, over HTTP/1.1 and over
/// HTTP/2; and a proxy that is told to stop answers what it holds, and
/// does not wait for it.
#[tokio::test]
async fn a_client_that_leaves_and_a_proxy_that_stops_end_the_wait() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let mut proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n rate_limit 1/min delay 10s\n reverse_proxy :{}\n}}\n",
            global(port, admin),
            upstream.port
        ),
        port,
    );
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(40)).await;
    drop(client());
    let over_h2 = reqwest::Client::builder()
        .http2_prior_knowledge()
        .resolve("a.test", ([127, 0, 0, 1], port).into())
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();
    let by_h2 = move || {
        let request = over_h2
            .get(format!("http://a.test:{port}/"))
            .header("X-Forwarded-For", "198.51.100.22");
        async move { request.send().await.map(|answer| answer.status().as_u16()) }
    };
    for from in ["198.51.100.21", "198.51.100.23"] {
        assert_eq!(asked(port, from, "/").await.0, 200);
    }
    assert_eq!(by_h2().await.unwrap(), 200);

    let first = tokio::spawn(async move { asked(port, "198.51.100.21", "/").await });
    let second = tokio::spawn(by_h2());
    eventually("both requests to be held", || async {
        metric(admin, HELD_NOW).await == 2
    })
    .await;
    let began = Instant::now();
    first.abort();
    eventually("the place of the client that closed", || async {
        metric(admin, HELD_NOW).await == 1
    })
    .await;
    second.abort();
    eventually(
        "the place of the client that took its request back",
        || async { metric(admin, HELD_NOW).await == 0 },
    )
    .await;
    // Long before their time was up.
    assert!(
        began.elapsed() < Duration::from_secs(6),
        "{:?}",
        began.elapsed()
    );

    // Told to stop, the proxy answers the one it holds, and is gone
    // sooner than that one would have been held.
    let third = tokio::spawn(async move { asked(port, "198.51.100.23", "/").await });
    eventually("the third request to be held", || async {
        metric(admin, HELD_NOW).await == 1
    })
    .await;
    let began = Instant::now();
    proxy.signal("TERM");
    let (status, _) = third.await.unwrap();
    assert_eq!(status, 429);
    assert!(
        began.elapsed() < Duration::from_secs(6),
        "{:?}",
        began.elapsed()
    );
    assert!(proxy.wait_exit(Duration::from_secs(6)));
}

/// No more are held at once than a sixteenth of the connections there
/// is room for: the rest are told at once. None is while more than half
/// of the room is taken; and when a connection finds no room, those held
/// are answered, and their connections go.
#[tokio::test]
async fn no_more_are_held_than_there_is_room_for() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let proxy = Proxy::start_with_files(
        &format!(
            "{}http://a.test {{\n rate_limit 1/min delay 8s\n reverse_proxy :{up}\n}}\n\
             http://b.test {{\n reverse_proxy :{up}\n}}\n",
            global(port, admin),
            up = upstream.port
        ),
        port,
        // Enough for more than one to be held where the workers are many:
        // with 256 files and 16 workers there is room for 24 connections.
        512,
    );
    let delay = Duration::from_secs(8);
    let log = proxy.log();
    // The proxy says for how many connections it has room, at two files
    // each: a sixteenth as many requests are held.
    let room = log.split("room for about ").nth(1);
    let room: usize = (room.and_then(|rest| rest.split(' ').next()))
        .and_then(|room| room.parse().ok())
        .unwrap_or_else(|| panic!("the proxy did not say how much room it has:\n{log}"));
    let files = room * 2;
    let most = (room / 16).clamp(1, 1024);
    assert!((2..=64).contains(&most), "room for {room} connections");
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(45)).await;

    // Three more clients than may be held, each over its limit.
    let clients: Vec<String> = (0..most + 3).map(|n| format!("203.0.113.{n}")).collect();
    for from in &clients {
        assert_eq!(asked(port, from, "/").await.0, 200, "{from}");
    }
    let asking: Vec<_> = (clients.iter().cloned())
        .map(|from| tokio::spawn(async move { asked(port, &from, "/").await }))
        .collect();
    let (mut held, mut at_once) = (0, 0);
    for one in asking {
        let (status, took) = one.await.unwrap();
        assert_eq!(status, 429);
        match took {
            took if took >= delay => held += 1,
            took if took < AT_ONCE => at_once += 1,
            took => panic!("neither held nor told at once: {took:?}"),
        }
    }
    assert_eq!((held, at_once), (most, 3));
    assert_eq!(metric(admin, HELD).await, most as u64);
    assert_eq!(metric(admin, NOT_FOR_FULL).await, 3);
    assert_eq!(metric(admin, HELD_NOW).await, 0);

    // A request that is held, then connections until there is no room:
    // it is answered before its time, and its connection goes.
    let (first, second) = ("203.0.113.100", "203.0.113.101");
    for from in [first, second] {
        assert_eq!(asked(port, from, "/").await.0, 200);
    }
    let waiting = tokio::spawn(async move {
        let began = Instant::now();
        let request = patient()
            .get(format!("http://127.0.0.1:{port}/"))
            .header("X-Forwarded-For", first);
        let answer = send(request, "a.test").await;
        (
            answer.status,
            answer.header("connection").to_string(),
            began.elapsed(),
        )
    });
    eventually("the request to be held", || async {
        metric(admin, HELD_NOW).await == 1
    })
    .await;
    // Connections that are kept, each with one to the upstream, until
    // more than half of the room is taken: nothing more is held.
    let mut kept = Vec::new();
    for _ in 0..files / 4 + 4 {
        kept.push(served(port).await.expect("room for a connection"));
    }
    let (status, took) = asked(port, second, "/").await;
    assert_eq!(status, 429);
    assert!(took < AT_ONCE, "{took:?}");
    assert_eq!(metric(admin, NOT_FOR_ROOM).await, 1);
    assert_eq!(metric(admin, HELD_NOW).await, 1);
    // And more, until one finds no room: the request that is held is
    // answered for it, before its time, and its connection goes.
    for _ in 0..files {
        if waiting.is_finished() {
            break;
        }
        kept.extend(served(port).await);
    }
    let (status, connection, took) = waiting.await.unwrap();
    assert_eq!(status, 429);
    assert!(took < delay - Duration::from_secs(2), "{took:?}");
    assert_eq!(connection, "close");
    assert_eq!(metric(admin, HELD_NOW).await, 0);
    drop(kept);
}
