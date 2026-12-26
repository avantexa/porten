//! HTTP/3 connections at a hand-over (see `src/relay.rs`): those that are
//! open go on with the old proxy, whose packets the new one passes on to
//! it, while the new one answers new connections from the moment it takes
//! over. And a client whose address changes reaches its connection still.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Buf;
use common::*;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::task::JoinHandle;

/// A client endpoint that trusts only `root_pem`.
fn client(root_pem: &str) -> quinn::Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(root_pem.as_bytes()).unwrap())
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    // A client that waits for data says something now and then, as
    // browsers do while a stream is open: a proxy can only answer what it
    // is sent, and the one that took over from a proxy that died tells the
    // client with a reset to its next packet. Without, a client that had
    // caught up with the proxy, all of its packets acknowledged, waited in
    // silence until its own timeout (once in CI, 2026-12-09).
    transport.keep_alive_interval(Some(Duration::from_millis(500)));
    config.transport_config(Arc::new(transport));
    endpoint.set_default_client_config(config);
    endpoint
}

/// A QUIC connection to the proxy over `endpoint`.
async fn quic(endpoint: &quinn::Endpoint, port: u16) -> Result<quinn::Connection, String> {
    let connecting = endpoint
        .connect(([127, 0, 0, 1], port).into(), "internal.test")
        .unwrap();
    match tokio::time::timeout(Duration::from_secs(5), connecting).await {
        Ok(Ok(quic)) => Ok(quic),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("no answer in five seconds".to_string()),
    }
}

type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>;

/// HTTP/3 over a QUIC connection.
async fn h3(quic: quinn::Connection) -> Result<Sender, String> {
    let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(quic))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    Ok(sender)
}

/// What came of a request: its status, which proxy answered, its body, and
/// the longest wait between two pieces of it.
struct Got {
    status: u16,
    from: String,
    body: Vec<u8>,
    longest_wait: Duration,
}

/// A GET over `sender`, read at `rate` bytes a second at the most (none: as
/// fast as it comes).
async fn get_over(
    sender: &mut Sender,
    port: u16,
    path: &str,
    rate: Option<f64>,
) -> Result<Got, String> {
    get_over_telling(sender, port, path, rate, None).await
}

/// The same, and `begun` is told when the head of the answer has come.
async fn get_over_telling(
    sender: &mut Sender,
    port: u16,
    path: &str,
    rate: Option<f64>,
    begun: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<Got, String> {
    let url = format!("https://internal.test:{port}{path}");
    let request = http::Request::get(url).body(()).unwrap();
    let mut stream = sender
        .send_request(request)
        .await
        .map_err(|e| e.to_string())?;
    stream.finish().await.map_err(|e| e.to_string())?;
    let head = tokio::time::timeout(Duration::from_secs(10), stream.recv_response()).await;
    let head = head.map_err(|_| "no answer in 10 s".to_string())?;
    let head = head.map_err(|e| e.to_string())?;
    let from = head
        .headers()
        .get("x-proxy")
        .map_or("", |v| v.to_str().unwrap());
    let from = from.to_string();
    if let Some(begun) = begun {
        let _ = begun.send(());
    }
    let mut body = Vec::new();
    let (began, mut last, mut longest_wait) = (Instant::now(), Instant::now(), Duration::ZERO);
    loop {
        let piece = tokio::time::timeout(Duration::from_secs(10), stream.recv_data()).await;
        let piece = piece.map_err(|_| format!("{} bytes, then nothing for 10 s", body.len()))?;
        let piece = piece.map_err(|e| format!("{} bytes, then: {e}", body.len()))?;
        let Some(mut piece) = piece else { break };
        longest_wait = longest_wait.max(last.elapsed());
        body.extend_from_slice(&piece.copy_to_bytes(piece.remaining()));
        if let Some(rate) = rate {
            let due = Duration::from_secs_f64(body.len() as f64 / rate);
            if let Some(early) = due.checked_sub(began.elapsed()) {
                tokio::time::sleep(early).await;
            }
        }
        last = Instant::now();
    }
    Ok(Got {
        status: head.status().as_u16(),
        from,
        body,
        longest_wait,
    })
}

/// One GET over a new connection.
async fn get(port: u16, root: &str, path: &str, rate: Option<f64>) -> Result<Got, String> {
    let endpoint = client(root);
    let mut sender = h3(quic(&endpoint, port).await?).await?;
    get_over(&mut sender, port, path, rate).await
}

/// A download of the big file over a new connection, in progress: the head
/// of its answer has come, so the proxy that sent it has the request.
///
/// Not a download asked for a second ago. On a runner short of CPU (CI,
/// 2026-12-24) such a one had not begun when its proxy was replaced, twice
/// in one run: the connection of one was made a moment later, with the
/// proxy that had taken over, which answered it; the other had its
/// connection and no request on it yet, and the proxy told to leave closed
/// it, as it does a connection with nothing asked on it.
async fn download(port: u16, root: &str) -> JoinHandle<Result<Got, String>> {
    let (begun, has_begun) = tokio::sync::oneshot::channel();
    let root = root.to_string();
    let download = tokio::spawn(async move {
        let endpoint = client(&root);
        let mut sender = h3(quic(&endpoint, port).await?).await?;
        get_over_telling(&mut sender, port, "/big.bin", Some(RATE), Some(begun)).await
    });
    // One that failed before it began says so where it is awaited.
    let waited = tokio::time::timeout(Duration::from_secs(30), has_begun).await;
    assert!(waited.is_ok(), "the download had not begun in 30 s");
    download
}

/// A client over TCP, for the admin port.
fn client_tcp() -> reqwest::Client {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::new()
}

/// What the download is: 48 MiB, read in about eight seconds.
const SIZE: usize = 48 * 1024 * 1024;
const RATE: f64 = 6.0 * 1024.0 * 1024.0;

/// Bytes that say where in the file they are, so that anything out of
/// place shows.
fn contents(size: usize) -> Vec<u8> {
    (0..size).map(|at| (at / 7 % 251) as u8).collect()
}

/// A site with the download and a page, and a config that names which
/// proxy answers.
struct Site {
    dir: Option<tempfile::TempDir>,
    https: u16,
    http: u16,
    admin: u16,
}

impl Site {
    fn new() -> Site {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("site")).unwrap();
        std::fs::write(dir.path().join("site/big.bin"), contents(SIZE)).unwrap();
        std::fs::write(dir.path().join("site/page.txt"), "hello over quic").unwrap();
        Site {
            dir: Some(dir),
            https: free_port(),
            http: free_port(),
            admin: free_port(),
        }
    }

    fn config(&self, who: &str, grace: u64) -> String {
        let Site {
            http, https, admin, ..
        } = self;
        format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n admin 127.0.0.1:{admin}\n grace_period {grace}\n http3\n}}\n\
             internal.test {{\n tls internal\n header X-Proxy {who}\n file_server {{\n  root site\n }}\n}}\n"
        )
    }

    fn start(&mut self, who: &str, grace: u64) -> (Proxy, String) {
        let proxy = Proxy::start_in(
            self.dir.take().unwrap(),
            &self.config(who, grace),
            self.https,
            &[],
        );
        let (ok, root) = proxy.cli(&["root-cert"]);
        assert!(ok, "{root}");
        (proxy, root)
    }
}

/// Until a new connection is answered by `who` over HTTP/3, within `long`.
async fn answered_by(port: u16, root: &str, who: &str, long: Duration) -> Option<Duration> {
    let began = Instant::now();
    while began.elapsed() < long {
        if let Ok(got) = get(port, root, "/page.txt", None).await
            && got.from == who
        {
            return Some(began.elapsed());
        }
    }
    None
}

/// A download over HTTP/3 that is in progress when the proxy is replaced
/// goes on to its last byte, with the old proxy, through the new one; and
/// a client that comes during it is answered by the new proxy at once, over
/// HTTP/3, and told by it that HTTP/3 is to be had.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_download_goes_on_with_the_old_proxy_while_the_new_one_answers_new_connections() {
    let mut site = Site::new();
    let (old, root) = site.start("old", 30);
    let https = site.https;
    let before = get(https, &root, "/page.txt", None).await.unwrap();
    assert_eq!((before.status, before.from.as_str()), (200, "old"));
    let downloading = download(https, &root).await;
    let new = old.replacement(&site.config("new", 30));
    eventually("the new proxy to take over", || async {
        new.log().contains("took over")
    })
    .await;
    let took_over = Instant::now();
    let first = answered_by(https, &root, "new", Duration::from_secs(5)).await;
    let first =
        first.unwrap_or_else(|| panic!("no answer over HTTP/3 from the new proxy\n{}", new.log()));
    assert!(first < Duration::from_secs(1), "{first:?}");
    assert!(
        !downloading.is_finished(),
        "the download was over too soon to show anything"
    );
    // The new one says so over TCP too.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let tcp = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve("internal.test", ([127, 0, 0, 1], https).into())
        .build()
        .unwrap();
    let answer = tcp
        .get(format!("https://internal.test:{https}/page.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(answer.headers().get("x-proxy").unwrap(), "new");
    assert!(
        answer.headers().get("alt-svc").is_some(),
        "{:?}",
        answer.headers()
    );

    let got = downloading.await.unwrap();
    let got = got.unwrap_or_else(|e| panic!("{e}\nold:\n{}\nnew:\n{}", old.log(), new.log()));
    assert_eq!((got.status, got.from.as_str()), (200, "old"));
    assert!(
        got.body == contents(SIZE),
        "{} bytes, other than sent",
        got.body.len()
    );
    println!(
        "HANDOVER the first answer from the new proxy {first:?} after it took over, {:?} ago; the download's longest wait {:?}",
        took_over.elapsed(),
        got.longest_wait
    );
    assert!(
        got.longest_wait < Duration::from_secs(1),
        "{:?}",
        got.longest_wait
    );
    let (old_log, new_log) = (old.log(), new.log());
    assert!(
        old_log.contains("HTTP/3: the proxy that took over reads the UDP sockets"),
        "{old_log}"
    );
    assert!(
        new_log.contains("HTTP/3: the connections of the proxy before this one go on with it"),
        "{new_log}"
    );
    // It never waited for the port.
    let opened = format!("listening for HTTP/3 on UDP port {https} now");
    assert!(!new_log.contains(&opened), "{new_log}");
}

/// Two replacements, the second while the first proxy still finishes: a
/// download from each of the two old ones goes on to its end, with the one
/// that has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn downloads_go_on_through_two_replacements_in_a_row() {
    let mut site = Site::new();
    let (first, root) = site.start("first", 40);
    let https = site.https;
    let from_first = download(https, &root).await;
    let second = first.replacement(&site.config("second", 40));
    eventually("the second to take over", || async {
        second.log().contains("took over")
    })
    .await;
    assert!(
        answered_by(https, &root, "second", Duration::from_secs(5))
            .await
            .is_some()
    );
    let from_second = download(https, &root).await;
    let dir = first.dir.path();
    let third = Replacement::start_as(dir, &site.config("third", 40), "third", &[]);
    eventually("the third to take over", || async {
        third.log().contains("took over")
    })
    .await;
    assert!(
        answered_by(https, &root, "third", Duration::from_secs(5))
            .await
            .is_some(),
        "{}",
        third.log()
    );
    for (download, who) in [(from_first, "first"), (from_second, "second")] {
        let got = download.await.unwrap();
        let got = got.unwrap_or_else(|e| {
            panic!(
                "{who}: {e}\n{}\n{}\n{}",
                first.log(),
                second.log(),
                third.log()
            )
        });
        assert_eq!((got.status, got.from.as_str()), (200, who));
        assert!(
            got.body == contents(SIZE),
            "{who}: {} bytes, other than sent",
            got.body.len()
        );
    }
    let log = third.log();
    assert!(log.contains("2 proxies with"), "{log}");
}

/// A client of a proxy that has died, with a download from it in progress,
/// is told so by the proxy that took over, with a reset it believes, and
/// can connect again at once, where it would have waited out its timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_clients_of_a_proxy_that_has_died_are_told_at_once() {
    let mut site = Site::new();
    let (old, root) = site.start("old", 30);
    let https = site.https;
    let downloading = download(https, &root).await;
    let new = old.replacement(&site.config("new", 30));
    eventually("the new proxy to take over", || async {
        new.log().contains("took over")
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    // Gone, with nothing said to its clients.
    old.signal("KILL");
    let killed = Instant::now();
    let came = downloading.await.unwrap();
    let took = killed.elapsed();
    let came = match came {
        Ok(got) => panic!("the download ended well, {} bytes", got.body.len()),
        Err(e) => e,
    };
    // What the proxy that took over did is shown with a failure: once in
    // CI (2026-12-09) the client heard nothing for 10 s, at a moment when
    // it was still reading, and so still sending.
    assert!(
        came.to_lowercase().contains("reset"),
        "{came}\n{}",
        new.log()
    );
    assert!(
        took < Duration::from_secs(3),
        "{took:?}: {came}\n{}",
        new.log()
    );
    // And a new connection is the new proxy's.
    let again = answered_by(https, &root, "new", Duration::from_secs(5)).await;
    assert!(again.is_some(), "{}", new.log());
    assert!(
        new.log().contains("the proxy before this one has left"),
        "{}",
        new.log()
    );
}

/// A client whose address changes, as behind a NAT, goes on over the same
/// connection: its packets come in on whichever worker's socket its new
/// address leads to, and go to the worker whose connection it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_whose_address_changes_goes_on_over_its_connection() {
    let mut site = Site::new();
    let (proxy, root) = site.start("one", 5);
    let https = site.https;
    let endpoint = client(&root);
    let quic = quic(&endpoint, https).await.unwrap();
    let mut sender = h3(quic.clone()).await.unwrap();
    assert_eq!(
        get_over(&mut sender, https, "/page.txt", None)
            .await
            .unwrap()
            .status,
        200
    );
    // Each time from another port: with several workers, most land on
    // another worker's socket.
    for round in 0..8 {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        endpoint.rebind(socket).unwrap();
        let got = get_over(&mut sender, https, "/page.txt", None).await;
        let got = got
            .unwrap_or_else(|e| panic!("after moving {} times: {e}\n{}", round + 1, proxy.log()));
        assert_eq!(
            (got.status, got.body.as_slice()),
            (200, &b"hello over quic"[..])
        );
    }
    assert_eq!(quic.close_reason(), None);
    // They went to the worker whose connection it is. On Linux, where the
    // workers' sockets on a port each get the clients that hash to them:
    // other systems give all of a port's packets to one socket.
    if !cfg!(target_os = "linux") {
        return;
    }
    let metrics = format!("http://127.0.0.1:{}/metrics", site.admin);
    let metrics = client_tcp()
        .get(metrics)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let moved = (metrics.lines())
        .find_map(|line| line.strip_prefix("porten_http3_packets_passed_total{to=\"worker\"} "));
    let moved: u64 = moved.and_then(|n| n.parse().ok()).unwrap_or(0);
    assert!(moved > 0, "{metrics}");
}
