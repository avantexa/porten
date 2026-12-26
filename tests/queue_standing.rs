mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// `quick` at bcrypt cost 4, checked at once.
const QUICK: &str = "$2y$04$gpQdXNW2Zxi67ZWSwvGw1uVN6YMBC9INNyKEbCqbBeuL0A66CRggy";

type Paths = Arc<Mutex<Vec<String>>>;

/// An upstream that notes the paths in the order it was given them, and
/// answers each at once, or when it is let go if it is told to hold.
async fn upstream(paths: Paths, hold: watch::Receiver<bool>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let (paths, mut hold) = (paths.clone(), hold.clone());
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
                let path = head.split(' ').nth(1).unwrap_or("").to_string();
                paths.lock().unwrap().push(path);
                while *hold.borrow_and_update() {
                    if hold.changed().await.is_err() {
                        return;
                    }
                }
                let _ = conn
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    port
}

fn metric(metrics: &str, line: &str) -> f64 {
    let found = metrics.lines().find_map(|l| l.strip_prefix(line));
    found
        .unwrap_or_else(|| panic!("no {line:?} in:\n{metrics}"))
        .trim()
        .parse()
        .unwrap()
}

/// A proxy, the admin port its counts are read from, and what the upstream
/// behind it was asked.
struct Bed {
    port: u16,
    admin: u16,
    paths: Paths,
    hold: watch::Sender<bool>,
    _proxy: Proxy,
}

impl Bed {
    /// `sites` is the config's sites, with `{slow}` for the upstream.
    async fn start(sites: &str) -> Bed {
        let paths = Paths::default();
        let (hold, held) = watch::channel(false);
        let slow = upstream(paths.clone(), held).await;
        let (port, admin) = (free_port(), free_port());
        let config = format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin :{admin}\n trusted_proxies 127.0.0.1\n}}\n{}",
            sites.replace("{slow}", &slow.to_string())
        );
        let proxy = Proxy::start(&config, port);
        Bed {
            port,
            admin,
            paths,
            hold,
            _proxy: proxy,
        }
    }

    /// A GET as the client at `from`, whose word for it the proxy takes
    /// here.
    fn get(&self, host: &'static str, path: &'static str, from: &'static str) -> JoinHandle<Reply> {
        let request = client()
            .get(format!("http://127.0.0.1:{}{path}", self.port))
            .header("X-Forwarded-For", from);
        tokio::spawn(send(request, host))
    }

    async fn metric(&self, line: &str) -> f64 {
        metric(&get(self.admin, "x", "/metrics").await.body, line)
    }

    /// Waits until `host` has this many requests waiting for a place.
    async fn waiting(&self, host: &str, waiting: usize) {
        let line = format!("porten_queue_waiting{{site=\"{host}\",route=\"/*\"}}");
        let began = Instant::now();
        loop {
            let now = self.metric(&line).await;
            if now == waiting as f64 {
                return;
            }
            assert!(
                began.elapsed() < Duration::from_secs(10),
                "{now} waiting at {host}, not {waiting}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// A request that has the one place of `host`, and is with the
    /// upstream, which answers nothing until it is let go.
    async fn held(&self, host: &'static str) -> JoinHandle<Reply> {
        self.hold.send(true).unwrap();
        let holds = self.get(host, "/holds", "198.51.100.9");
        let began = Instant::now();
        while !self.paths.lock().unwrap().iter().any(|p| p == "/holds") {
            assert!(began.elapsed() < Duration::from_secs(10), "nothing holds");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        holds
    }

    /// Three clients the route has not seen, each asking once, in the
    /// queue of `host` one after the other.
    async fn crowd(&self, host: &'static str) -> Vec<JoinHandle<Reply>> {
        let mut crowd = Vec::new();
        for (n, (path, from)) in [
            ("/rest1", "198.51.100.1"),
            ("/rest2", "198.51.100.2"),
            ("/rest3", "198.51.100.3"),
        ]
        .into_iter()
        .enumerate()
        {
            crowd.push(self.get(host, path, from));
            self.waiting(host, n + 1).await;
        }
        crowd
    }

    /// Lets the upstream answer, and waits for every request to be.
    async fn let_go(&self, requests: Vec<JoinHandle<Reply>>) {
        self.hold.send(false).unwrap();
        all_ok(requests).await;
    }

    /// What the upstream was asked since the last time, in order: the
    /// first `first` as they came, the others sorted, since the rest take
    /// turns among themselves.
    fn asked(&self, first: usize) -> Vec<String> {
        let mut paths = std::mem::take(&mut *self.paths.lock().unwrap());
        paths[first..].sort();
        paths
    }
}

async fn all_ok(requests: Vec<JoinHandle<Reply>>) {
    for request in requests {
        assert_eq!(request.await.unwrap().status, 200);
    }
}

/// A client that the site exempts from its limits waits ahead of those
/// that came before it.
#[tokio::test]
async fn a_client_the_site_exempts_waits_ahead_of_the_rest() {
    let bed = Bed::start(
        "http://own.test {\n exempt 203.0.113.0/24\n reverse_proxy :{slow} {\n  max_requests 1\n }\n}\n",
    )
    .await;
    let holds = bed.held("own.test").await;
    let mut all = bed.crowd("own.test").await;
    all.push(bed.get("own.test", "/own", "203.0.113.7"));
    bed.waiting("own.test", 4).await;
    all.push(holds);
    bed.let_go(all).await;
    assert_eq!(
        bed.asked(2),
        ["/holds", "/own", "/rest1", "/rest2", "/rest3"]
    );
}

/// So does one that logged in at the proxy, whatever the log is told to
/// say of it.
#[tokio::test]
async fn a_client_that_logged_in_waits_ahead_of_the_rest() {
    let bed = Bed::start(&format!(
        "http://club.test {{\n basic_auth /members/* bob {QUICK}\n reverse_proxy :{{slow}} {{\n  max_requests 1\n }}\n}}\n"
    ))
    .await;
    let holds = bed.held("club.test").await;
    let mut all = bed.crowd("club.test").await;
    // With no password it is turned away, and is in nobody's way.
    let nobody = bed.get("club.test", "/members/none", "198.51.100.4");
    assert_eq!(nobody.await.unwrap().status, 401);
    let wrong = client()
        .get(format!("http://127.0.0.1:{}/members/wrong", bed.port))
        .basic_auth("bob", Some("slow"));
    assert_eq!(send(wrong, "club.test").await.status, 401);
    let request = client()
        .get(format!("http://127.0.0.1:{}/members/bob", bed.port))
        .header("X-Forwarded-For", "198.51.100.5")
        .basic_auth("bob", Some("quick"));
    all.push(tokio::spawn(send(request, "club.test")));
    bed.waiting("club.test", 4).await;
    all.push(holds);
    bed.let_go(all).await;
    assert_eq!(
        bed.asked(2),
        ["/holds", "/members/bob", "/rest1", "/rest2", "/rest3"]
    );
}

/// A client that was given a place twice, some seconds apart, while nobody
/// waited, is a regular of the route: it waits ahead of those the route has
/// not seen before, and a queue that is full of those is not full for it.
#[tokio::test]
async fn a_client_that_came_back_waits_ahead_of_the_rest() {
    let bed = Bed::start(
        "http://line.test {\n reverse_proxy :{slow} {\n  max_requests 1\n }\n}\n\
         http://full.test {\n reverse_proxy :{slow} {\n  max_requests 1\n  queue 30s 2\n }\n}\n",
    )
    .await;
    let (regular, hasty) = ("192.0.2.7", "192.0.2.8");
    // Once, and again more than ten seconds later, on both routes; and one
    // that asks twice in a row, which makes it nobody's regular.
    for host in ["line.test", "full.test"] {
        all_ok(vec![bed.get(host, "/first", regular)]).await;
        all_ok(vec![bed.get(host, "/hasty", hasty)]).await;
        all_ok(vec![bed.get(host, "/hasty", hasty)]).await;
    }
    // One of these may have come before the place of the one before it was
    // given back, and waited: nobody is noted for ten seconds after that.
    tokio::time::sleep(Duration::from_secs(12)).await;
    for host in ["line.test", "full.test"] {
        all_ok(vec![bed.get(host, "/again", regular)]).await;
    }
    for route in ["line.test", "full.test"] {
        let regulars = format!("porten_queue_regulars{{site=\"{route}\",route=\"/*\"}}");
        assert_eq!(bed.metric(&regulars).await, 1.0);
    }
    bed.asked(0);

    // The regular comes last and goes first; the hasty one goes with the
    // rest.
    let holds = bed.held("line.test").await;
    let mut all = bed.crowd("line.test").await;
    all.push(bed.get("line.test", "/hasty", hasty));
    bed.waiting("line.test", 4).await;
    all.push(bed.get("line.test", "/known", regular));
    bed.waiting("line.test", 5).await;
    all.push(holds);
    bed.let_go(all).await;
    assert_eq!(
        bed.asked(2),
        ["/holds", "/known", "/hasty", "/rest1", "/rest2", "/rest3"]
    );

    // Two may wait. With two of the rest waiting, a third is turned away,
    // and the regular is not: the newer of the two makes way for it,
    // however their turns stand after the looks of the seconds between.
    let holds = bed.held("full.test").await;
    let older = bed.get("full.test", "/older", "198.51.100.1");
    bed.waiting("full.test", 1).await;
    let newer = bed.get("full.test", "/newer", "198.51.100.2");
    bed.waiting("full.test", 2).await;
    let third = bed.get("full.test", "/third", "198.51.100.3");
    assert_eq!(third.await.unwrap().status, 503);
    let known = bed.get("full.test", "/known", regular);
    assert_eq!(newer.await.unwrap().status, 503);
    bed.waiting("full.test", 2).await;
    bed.let_go(vec![known, holds, older]).await;
    assert_eq!(bed.asked(3), ["/holds", "/known", "/older"]);
    let made_way =
        "porten_queue_refused_total{site=\"full.test\",route=\"/*\",reason=\"made_way\"}";
    assert_eq!(bed.metric(made_way).await, 1.0);
}
