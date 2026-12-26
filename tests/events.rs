mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// How many requests the upstream was getting ready to answer at once.
#[derive(Default)]
struct Seen {
    now: AtomicUsize,
    most: AtomicUsize,
}

/// A server of server-sent events: it takes `delay` to begin a stream and
/// then sends an event every 100 ms for as long as the client listens.
async fn events(delay: Duration, seen: Arc<Seen>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let now = seen.now.fetch_add(1, Relaxed) + 1;
                seen.most.fetch_max(now, Relaxed);
                tokio::time::sleep(delay).await;
                seen.now.fetch_sub(1, Relaxed);
                let begin = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n\
                             Cache-Control: no-cache\r\nConnection: close\r\n\r\n";
                if conn.write_all(begin.as_bytes()).await.is_err() {
                    return;
                }
                while conn.write_all(b"data: tick\n\n").await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            });
        }
    });
    port
}

/// Opens `many` event streams with `client`, waits until each has had an
/// event, and returns them.
async fn listen(client: &reqwest::Client, url: &str, many: usize) -> Vec<reqwest::Response> {
    let mut opening = Vec::new();
    for n in 0..many {
        // Over HTTPS the address already names the site.
        let request = match url.starts_with("https") {
            true => client.get(url),
            false => client.get(url).header("Host", "events.test"),
        };
        // Each from a client of its own, where the proxy takes this one's
        // word for it: one client has half of a route's places only.
        let request = request.header("X-Forwarded-For", format!("192.0.2.{n}"));
        opening.push(tokio::spawn(async move {
            let mut response = request.send().await.unwrap();
            assert_eq!(response.status(), 200);
            let first = response.chunk().await.unwrap().unwrap();
            assert!(first.starts_with(b"data: tick"));
            response
        }));
    }
    let mut streams = Vec::new();
    for stream in opening {
        streams.push(stream.await.unwrap());
    }
    streams
}

/// Reads every stream to its end and says when each ended, counted from
/// `since`, earliest first.
async fn ends(streams: Vec<reqwest::Response>, since: Instant) -> Vec<Duration> {
    let mut reading = Vec::new();
    for mut stream in streams {
        reading.push(tokio::spawn(async move {
            while let Ok(Some(_)) = stream.chunk().await {}
            since.elapsed()
        }));
    }
    let mut ended = Vec::new();
    for stream in reading {
        ended.push(stream.await.unwrap());
    }
    ended.sort();
    ended
}

/// That the ends are spread over the grace period and not all in one moment.
fn spread(ended: &[Duration], grace: Duration) {
    let (first, last) = (ended[0], ended[ended.len() - 1]);
    assert!(last < grace + Duration::from_secs(1), "{ended:?}");
    assert!(first < grace / 3, "{ended:?}");
    assert!(last > grace * 2 / 3, "{ended:?}");
    let early = ended.iter().filter(|at| **at < grace / 2).count();
    assert!(
        early >= ended.len() / 5 && early <= ended.len() * 4 / 5,
        "{ended:?}"
    );
}

fn patient() -> reqwest::ClientBuilder {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder().danger_accept_invalid_certs(true)
}

/// An event stream is as long-lived as a WebSocket, and its clients come
/// back by themselves a few seconds after it ends, so a shutdown ends them a
/// few at a time as well.
#[tokio::test]
async fn event_streams_end_a_few_at_a_time_on_shutdown() {
    const OPEN: usize = 40;
    let grace = Duration::from_secs(3);
    let upstream = events(Duration::ZERO, Arc::default()).await;
    let (port, admin) = (free_port(), free_port());
    let mut proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin :{admin}\n grace_period {}\n}}\n\
             http://events.test {{\n reverse_proxy :{upstream}\n}}\n",
            grace.as_secs()
        ),
        port,
    );
    let client = patient().build().unwrap();
    let streams = listen(&client, &format!("http://127.0.0.1:{port}/"), OPEN).await;
    let counted = get(admin, "x", "/metrics").await.body;
    assert!(
        counted.contains(&format!("porten_long_lived_requests {OPEN}\n")),
        "{counted}"
    );

    let stopping = Instant::now();
    proxy.signal("TERM");
    spread(&ends(streams, stopping).await, grace);
    assert!(
        proxy.wait_exit(Duration::from_secs(15)),
        "proxy did not exit"
    );
}

/// Over HTTP/2 the streams of one connection end one by one too, each at its
/// own moment, and not with the connection.
#[tokio::test]
async fn event_streams_over_http2_end_one_by_one() {
    const OPEN: usize = 30;
    let grace = Duration::from_secs(3);
    let upstream = events(Duration::ZERO, Arc::default()).await;
    let (http, https) = (free_port(), free_port());
    let mut proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period {}\n}}\n\
             events.test {{\n tls internal\n reverse_proxy :{upstream}\n}}\n",
            grace.as_secs()
        ),
        https,
    );
    let client = patient()
        .resolve("events.test", ([127, 0, 0, 1], https).into())
        .build()
        .unwrap();
    let url = format!("https://events.test:{https}/");
    let streams = listen(&client, &url, OPEN).await;
    assert!(
        streams
            .iter()
            .all(|s| s.version() == reqwest::Version::HTTP_2)
    );

    let stopping = Instant::now();
    proxy.signal("TERM");
    spread(&ends(streams, stopping).await, grace);
    assert!(
        proxy.wait_exit(Duration::from_secs(15)),
        "proxy did not exit"
    );
}

/// With a limit on requests in progress, an event stream counts until it
/// has begun, as a WebSocket does until its upgrade is answered. Otherwise
/// the first few listeners would keep everyone else out for good.
#[tokio::test]
async fn an_open_event_stream_is_not_a_request_in_progress() {
    const CROWD: usize = 10;
    let delay = Duration::from_millis(200);
    let seen = Arc::new(Seen::default());
    let upstream = events(delay, seen.clone()).await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n trusted_proxies 127.0.0.1\n}}\n\
             http://events.test {{\n reverse_proxy :{upstream} {{\n  max_requests 2\n }}\n}}\n"
        ),
        port,
    );
    let client = patient().build().unwrap();
    let began = Instant::now();
    let mut streams = listen(&client, &format!("http://127.0.0.1:{port}/"), CROWD).await;
    // Two at a time were begun, and all ten are open and sending.
    assert_eq!(seen.most.load(Relaxed), 2);
    assert!(began.elapsed() >= delay * (CROWD as u32 / 2));
    for stream in &mut streams {
        assert!(stream.chunk().await.unwrap().is_some());
    }
}
