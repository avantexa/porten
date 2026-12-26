//! A page past its time, served when the upstream cannot answer: because
//! it fails, or because it has no place for one more request.

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// An upstream whose answers say the how-manieth request each is.
///
/// - `/said/<Cache-Control>/...`: with that `Cache-Control`, `+` for a
///   space and `|` for a comma;
/// - `/hold/...`: answered once `release` is called, and not kept.
struct Pages {
    port: u16,
    /// The targets of the requests, as they came.
    asked: Arc<Mutex<Vec<String>>>,
    release: Arc<tokio::sync::Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl Pages {
    async fn start() -> Pages {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let release = Arc::new(tokio::sync::Notify::new());
        let (heard, released) = (asked.clone(), release.clone());
        let task = tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                let (heard, released) = (heard.clone(), released.clone());
                tokio::spawn(async move {
                    let (mut head, mut buf) = (Vec::new(), [0u8; 4096]);
                    while !head.ends_with(b"\r\n\r\n") {
                        match conn.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    let head = String::from_utf8_lossy(&head).to_string();
                    let target = head.split(' ').nth(1).unwrap_or("").to_string();
                    let nth = {
                        let mut heard = heard.lock().unwrap();
                        heard.push(target.clone());
                        heard.len()
                    };
                    let mut parts = target.trim_start_matches('/').split('/');
                    let said = match (parts.next(), parts.next()) {
                        (Some("said"), Some(said)) => {
                            let said = said.replace('+', " ").replace('|', ",");
                            format!("Cache-Control: {said}\r\n")
                        }
                        _ => {
                            released.notified().await;
                            String::new()
                        }
                    };
                    let body = nth.to_string();
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\n{said}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = conn.write_all(answer.as_bytes()).await;
                });
            }
        });
        Pages {
            port,
            asked,
            release,
            task,
        }
    }

    /// How often `target` was asked for.
    fn asked(&self, target: &str) -> usize {
        let asked = self.asked.lock().unwrap();
        asked.iter().filter(|asked| *asked == target).count()
    }
}

/// The answers to `path` asked for twice on one connection, the second
/// time once the first answer is there: each its status line and body.
async fn twice_on_one_connection(port: u16, path: &str) -> Vec<(String, String)> {
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut answers = Vec::new();
    for _ in 0..2 {
        let request = format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n");
        conn.write_all(request.as_bytes()).await.unwrap();
        let (mut all, mut buf) = (Vec::new(), [0u8; 4096]);
        let answer = loop {
            let read = tokio::time::timeout(Duration::from_secs(10), conn.read(&mut buf));
            match read.await {
                Ok(Ok(n)) if n > 0 => all.extend_from_slice(&buf[..n]),
                other => panic!("the connection ended, or said nothing: {other:?}"),
            }
            let text = String::from_utf8_lossy(&all).to_string();
            let Some((head, body)) = text.split_once("\r\n\r\n") else {
                continue;
            };
            let length = head.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                (name.eq_ignore_ascii_case("content-length")).then(|| value.trim().parse::<usize>())
            });
            if body.len() >= length.unwrap().unwrap() {
                let status = head.lines().next().unwrap_or("").to_string();
                break (status, body.to_string());
            }
        };
        answers.push(answer);
    }
    answers
}

/// The answers to `path` asked for by `many` clients at once: each has
/// its connection before any of them asks. The status line and body of
/// each.
async fn at_once(port: u16, path: &str, many: usize) -> Vec<(String, String)> {
    let mut conns = Vec::new();
    for _ in 0..many {
        conns.push(tokio::net::TcpStream::connect(("127.0.0.1", port)).await);
    }
    let request = format!("GET {path} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n");
    for conn in &mut conns {
        conn.as_mut()
            .unwrap()
            .write_all(request.as_bytes())
            .await
            .unwrap();
    }
    let mut answers = Vec::new();
    for conn in &mut conns {
        let mut answer = String::new();
        let read = conn.as_mut().unwrap().read_to_string(&mut answer);
        let read = tokio::time::timeout(Duration::from_secs(20), read).await;
        assert!(matches!(read, Ok(Ok(_))), "{read:?}");
        let (head, body) = answer.split_once("\r\n\r\n").unwrap_or((&answer, ""));
        let status = head.lines().next().unwrap_or("").to_string();
        answers.push((status, body.to_string()));
    }
    answers
}

const ALLOWED: &str = "/said/max-age=1|+stale-if-error=60/page";
/// Pages that may not be served past their time, each for its reason.
const NOT_ALLOWED: [&str; 5] = [
    "/said/max-age=1/unsaid",
    "/said/max-age=1|+stale-if-error=60|+must-revalidate/must",
    "/said/max-age=1|+stale-if-error=60|+proxy-revalidate/proxy",
    "/said/s-maxage=1|+stale-if-error=60/shared",
    "/said/max-age=1|+stale-if-error=0/zero",
];

/// A client that has as many places as one client may waits for one of
/// its own, beside places that others are given: its page past its time
/// is not served at once, since the upstream can be asked. It is when
/// the wait was for nothing, and that is no warning in the log.
#[tokio::test]
async fn a_page_past_its_time_is_served_to_one_that_waited_for_nothing() {
    let pages = Pages::start().await;
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n}}\n\
             http://a.test {{\n cache\n reverse_proxy :{} {{\n  max_requests 2\n  queue 3s\n }}\n}}\n",
            pages.port
        ),
        port,
    );
    let kept = get(port, "a.test", ALLOWED).await;
    assert_eq!((kept.status, kept.body.as_str()), (200, "1"));
    // Past its time, and past the second after which the proxy knows how
    // many places there are.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    // One of the two places is this client's: as many as it may have.
    let patient = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .unwrap();
    let held = tokio::spawn(async move {
        let url = format!("http://127.0.0.1:{port}/hold/a");
        let answer = patient.get(url).header("host", "a.test").send().await;
        answer.unwrap().status().as_u16()
    });
    eventually("the upstream to be asked", || async {
        pages.asked("/hold/a") == 1
    })
    .await;

    let began = Instant::now();
    let stale = get(port, "a.test", ALLOWED).await;
    assert_eq!((stale.status, stale.body.as_str()), (200, "1"));
    let took = began.elapsed();
    assert!(
        took >= Duration::from_millis(2500) && took < Duration::from_secs(8),
        "{took:?}"
    );
    assert_eq!(pages.asked(ALLOWED), 1);
    // A page that may not be served so has the answer of one that waited
    // for nothing.
    assert_eq!(
        get(port, "a.test", "/said/max-age=60/new").await.status,
        503
    );
    // The line of the last request is there: so are those before it.
    eventually("the line of the request that was refused", || async {
        let log = proxy.log();
        log.lines()
            .any(|line| line.contains("/said/max-age=60/new") && line.contains("status=503"))
    })
    .await;
    let log = proxy.log();
    // What the crate says of each such answer is left out of the log.
    assert!(!log.contains("serving stale"), "{log}");
    pages.release.notify_waiters();
    assert_eq!(held.await.unwrap(), 200);
}

/// With every place of the upstream taken, a page that is kept, past its
/// time, and may be served so when the upstream fails, is served at once:
/// its request does not wait in the line, to a client of HTTP/1.1 and of
/// HTTP/2 alike, to many at once as to one, and on a connection that
/// stays. One that may not be served so waits as before.
#[tokio::test]
async fn a_page_past_its_time_is_served_at_once_when_no_upstream_has_a_place() {
    let pages = Pages::start().await;
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n}}\n\
             http://a.test {{\n cache\n reverse_proxy :{} {{\n  max_requests 1\n  queue 6s\n }}\n}}\n",
            pages.port
        ),
        port,
    );
    let kept = get(port, "a.test", ALLOWED).await;
    assert_eq!((kept.status, kept.body.as_str()), (200, "1"));
    // From a client that begins with HTTP/2 too. It names the port with
    // the host, which makes its page another one.
    let over_h2 = reqwest::Client::builder()
        .http2_prior_knowledge()
        .resolve("a.test", ([127, 0, 0, 1], port).into())
        .build()
        .unwrap();
    let over_h2 = || async {
        let url = format!("http://a.test:{port}{ALLOWED}");
        let answer = over_h2.get(url).send().await.unwrap();
        let said = (answer.status().as_u16(), answer.version());
        (said, answer.text().await.unwrap())
    };
    let served = (200, reqwest::Version::HTTP_2);
    assert_eq!(over_h2().await, (served, "2".to_string()));
    for path in NOT_ALLOWED {
        assert_eq!(get(port, "a.test", path).await.status, 200, "{path}");
    }
    tokio::time::sleep(Duration::from_millis(1300)).await;
    // The one place is taken.
    // By a client that waits for longer than this test takes.
    let patient = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .unwrap();
    let held = tokio::spawn(async move {
        let url = format!("http://127.0.0.1:{port}/hold/a");
        let answer = patient.get(url).header("host", "a.test").send().await;
        answer.unwrap().status().as_u16()
    });
    eventually("the upstream to be asked", || async {
        pages.asked("/hold/a") == 1
    })
    .await;

    let began = Instant::now();
    for _ in 0..3 {
        let stale = get(port, "a.test", ALLOWED).await;
        assert_eq!((stale.status, stale.body.as_str()), (200, "1"));
        assert!(stale.header("age").parse::<u64>().is_ok_and(|age| age >= 1));
    }
    assert_eq!(over_h2().await, (served, "2".to_string()));
    // Many at once: none waits for another, as each would that went on
    // to ask for the page.
    for (status, body) in at_once(port, ALLOWED, 30).await {
        assert_eq!((status.as_str(), body.as_str()), ("HTTP/1.1 200 OK", "1"));
    }
    // And the connection of one that is answered so stays.
    for (status, body) in twice_on_one_connection(port, ALLOWED).await {
        assert_eq!((status.as_str(), body.as_str()), ("HTTP/1.1 200 OK", "1"));
    }
    // None of them waited for the place, which is six seconds away.
    assert!(
        began.elapsed() < Duration::from_secs(4),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(pages.asked(ALLOWED), 2);

    // What may not be served past its time waits its turn, and has none.
    let refused =
        NOT_ALLOWED.map(|path| tokio::spawn(async move { get(port, "a.test", path).await }));
    for (answer, path) in refused.into_iter().zip(NOT_ALLOWED) {
        assert_eq!(answer.await.unwrap().status, 503, "{path}");
        assert_eq!(pages.asked(path), 1, "{path}");
    }
    // So does a page that is not kept.
    assert_eq!(
        get(port, "a.test", "/said/max-age=60/new").await.status,
        503
    );

    // The lines of the requests say it, and it is no warning each.
    eventually("the lines of the stale answers", || async {
        proxy.log().matches(" cache=stale").count() == 36
    })
    .await;
    let log = proxy.log();
    // What the crate says of each such answer is left out of the log.
    assert!(!log.contains("serving stale"), "{log}");

    // With a place again, the page is fetched anew.
    pages.release.notify_waiters();
    assert_eq!(held.await.unwrap(), 200);
    eventually("the new page", || async {
        get(port, "a.test", ALLOWED).await.body != "1"
    })
    .await;
    assert_eq!(pages.asked(ALLOWED), 3);
}

/// `stale` of a `cache` says for how long a page that says nothing of it
/// is served past its time when the upstream cannot answer. A page that
/// rules it out is not.
#[tokio::test]
async fn a_cache_says_for_how_long_a_page_is_served_past_its_time() {
    let pages = Pages::start().await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n}}\n\
             http://a.test {{\n cache /said/* {{\n  stale 1m\n }}\n reverse_proxy :{}\n}}\n\
             http://short.test {{\n cache {{\n  stale 1s\n }}\n reverse_proxy :{}\n}}\n",
            pages.port, pages.port
        ),
        port,
    );
    let unsaid = "/said/max-age=1/unsaid";
    let own = "/said/max-age=1|+stale-if-error=2/own";
    let kept = get(port, "a.test", unsaid).await.body;
    assert_eq!(get(port, "a.test", own).await.status, 200);
    assert_eq!(get(port, "short.test", unsaid).await.status, 200);
    for path in &NOT_ALLOWED[1..] {
        assert_eq!(get(port, "a.test", path).await.status, 200, "{path}");
    }
    // The upstream is gone, and the pages are past their time, by more
    // than the two seconds that one of them gives itself and the one that
    // the other site gives.
    pages.task.abort();
    tokio::time::sleep(Duration::from_millis(3300)).await;
    let stale = get(port, "a.test", unsaid).await;
    assert_eq!((stale.status, stale.body), (200, kept));
    // What a page says of itself counts, not what the `cache` says.
    assert_eq!(get(port, "a.test", own).await.status, 502);
    for path in &NOT_ALLOWED[1..] {
        assert_eq!(get(port, "a.test", path).await.status, 502, "{path}");
    }
    assert_eq!(get(port, "short.test", unsaid).await.status, 502);
}

/// A page that may be served past its time is, for as long as that is,
/// while no upstream is there to be asked: when its upstream has just
/// gone, and when the proxy has found that out.
#[tokio::test]
async fn a_page_past_its_time_is_served_while_no_upstream_is_there() {
    let pages = Pages::start().await;
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n}}\n\
             http://a.test {{\n cache {{\n  stale 1m\n }}\n reverse_proxy :{}\n}}\n",
            pages.port
        ),
        port,
    );
    let unsaid = "/said/max-age=1/unsaid";
    let kept = get(port, "a.test", unsaid).await.body;
    pages.task.abort();
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let stale = get(port, "a.test", unsaid).await;
    assert_eq!((stale.status, stale.body.as_str()), (200, kept.as_str()));
    // Two checks of the upstream, five seconds apart, and it is known to
    // be gone: a request is no longer sent to find that out.
    tokio::time::sleep(Duration::from_secs(13)).await;
    let told = proxy.log().matches("serving stale").count();
    for (status, body) in at_once(port, unsaid, 20).await {
        assert_eq!((status.as_str(), body), ("HTTP/1.1 200 OK", kept.clone()));
    }
    for (status, body) in twice_on_one_connection(port, unsaid).await {
        assert_eq!((status.as_str(), body), ("HTTP/1.1 200 OK", kept.clone()));
    }
    // Nothing was tried for them, and nothing said of each.
    assert_eq!(proxy.log().matches("serving stale").count(), told);
    // A page that is not kept has nobody to be asked for it.
    assert_eq!(
        get(port, "a.test", "/said/max-age=60/new").await.status,
        502
    );
}
