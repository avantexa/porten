//! WebSockets that go to the proxy which takes over (`websocket_handover`):
//! a WebSocket is taken out of Pingora at its upgrade, its TLS moved into
//! the kernel, and the connection handed on at a replacement. And what
//! happens where that cannot be done exactly.
//!
//! Only where the kernel does TLS: Linux with its `tls` module.
#![cfg(target_os = "linux")]

mod common;

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type Tls = tokio_rustls::client::TlsStream<TcpStream>;

/// Whether this machine's kernel does TLS at all.
fn kernel_does_tls() -> bool {
    std::path::Path::new("/proc/net/tls_stat").exists()
}

/// What an upstream of these tests does once it has agreed to an upgrade.
#[derive(Clone, Default)]
struct Upstream {
    /// All that it was sent behind the heads of the requests.
    heard: Arc<Mutex<Vec<u8>>>,
    /// Told to close every connection it has.
    leave: Arc<tokio::sync::Notify>,
    /// The heads of the requests it was sent, as they came.
    heads: Arc<Mutex<Vec<String>>>,
    /// While this is set, it agrees to no upgrade.
    holds: Arc<tokio::sync::watch::Sender<bool>>,
}

impl Upstream {
    /// Agrees to no upgrade until it is told to. A test whose client
    /// speaks before it is answered says when the answer comes: a wait of
    /// a fixed length was over, on a machine with much to do, before the
    /// client had spoken.
    fn holds(&self) {
        self.holds.send_replace(true);
    }

    /// Agrees to the upgrades it was asked for, and to those to come.
    fn agrees(&self) {
        self.holds.send_replace(false);
    }
}

const AGREED: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";

/// An upstream that agrees to any upgrade, after `wait`, and then sends
/// back what it is sent. A request that is no upgrade, or one for
/// `/refused`, is answered with a body, and another may follow it.
async fn echo(wait: Duration) -> (u16, Upstream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let upstream = Upstream::default();
    let all = upstream.clone();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            tokio::spawn(echoes(conn, all.clone(), wait));
        }
    });
    (port, upstream)
}

/// What the upstream of these tests does on one connection.
async fn echoes<S: AsyncRead + AsyncWrite + Unpin>(
    mut conn: S,
    upstream: Upstream,
    wait: Duration,
) {
    let Some((head, early)) = head_of(&mut conn).await else {
        return;
    };
    upstream.heads.lock().unwrap().push(head.clone());
    let head = head.to_ascii_lowercase();
    if !head.contains("upgrade: websocket") || head.starts_with("get /refused") {
        let said = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 7\r\n\r\nnot you";
        let _ = conn.write_all(said).await;
        let _ = conn.flush().await;
        return;
    }
    tokio::time::sleep(wait).await;
    let mut holds = upstream.holds.subscribe();
    drop(holds.wait_for(|holds| !holds).await);
    upstream.heard.lock().unwrap().extend_from_slice(&early);
    if conn.write_all(AGREED).await.is_err() || conn.write_all(&early).await.is_err() {
        return;
    }
    if conn.flush().await.is_err() {
        return;
    }
    echoes_on(&mut conn, &upstream).await;
}

/// Reads the head of a request, and returns it with what came behind it.
async fn head_of<S: AsyncRead + Unpin>(conn: &mut S) -> Option<(String, Vec<u8>)> {
    let mut some = [0u8; 16384];
    let mut got = Vec::new();
    let end = loop {
        if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        match conn.read(&mut some).await {
            Ok(n) if n > 0 => got.extend_from_slice(&some[..n]),
            _ => return None,
        }
    };
    let head = String::from_utf8_lossy(&got[..end]).into_owned();
    Some((head, got.split_off(end)))
}

/// Sends back what comes, until the connection ends or the upstream is
/// told to leave.
async fn echoes_on<S: AsyncRead + AsyncWrite + Unpin>(conn: &mut S, upstream: &Upstream) {
    let mut some = [0u8; 16384];
    loop {
        tokio::select! {
            () = upstream.leave.notified() => return,
            read = conn.read(&mut some) => match read {
                Ok(n) if n > 0 => {
                    upstream.heard.lock().unwrap().extend_from_slice(&some[..n]);
                    if conn.write_all(&some[..n]).await.is_err() || conn.flush().await.is_err() {
                        return;
                    }
                }
                _ => return,
            },
        }
    }
}

/// A proxy's ports, and the config of one that hands its WebSockets over.
struct Ports {
    https: u16,
    http: u16,
    admin: u16,
}

impl Ports {
    fn free() -> Ports {
        Ports {
            https: free_port(),
            http: free_port(),
            admin: free_port(),
        }
    }

    /// `upstreams` as the route names them; `more` goes into its block.
    fn config(&self, upstreams: &str, grace: u64, more: &str) -> String {
        let Ports { https, http, admin } = self;
        format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n admin 127.0.0.1:{admin}\n grace_period {grace}\n websocket_handover\n}}\n\
             internal.test {{\n tls internal\n reverse_proxy {upstreams} {{\n{more} }}\n}}\n\
             http://plain.test {{\n reverse_proxy {upstreams}\n}}\n"
        )
    }

    /// The value of a metric, as the proxy that listens now gives it.
    async fn metric(&self, name: &str) -> u64 {
        let url = format!("http://127.0.0.1:{}/metrics", self.admin);
        let all = client().get(url).send().await.unwrap().text().await;
        let all = all.unwrap();
        let line = all.lines().find(|line| line.starts_with(name));
        let value = line.and_then(|line| line.rsplit(' ').next()?.parse().ok());
        value.unwrap_or_else(|| panic!("no {name} in\n{all}"))
    }
}

fn client_config(
    root: &str,
    versions: &[&'static rustls::SupportedProtocolVersion],
    suite: Option<rustls::SupportedCipherSuite>,
) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(root.as_bytes()).unwrap())
        .unwrap();
    let mut provider = rustls::crypto::ring::default_provider();
    if let Some(suite) = suite {
        provider.cipher_suites = vec![suite];
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

fn tls13(root: &str) -> Arc<rustls::ClientConfig> {
    client_config(root, &[&rustls::version::TLS13], None)
}

fn request(path: &str, host: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    )
}

/// A connection over TLS on which the upgrade has been asked for, with
/// `behind` written right behind the request, in the same go.
async fn asked(port: u16, config: Arc<rustls::ClientConfig>, behind: &[u8]) -> Tls {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    let name = ServerName::try_from("internal.test").unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(config)
        .connect(name, tcp)
        .await
        .unwrap();
    // The request is a TLS record of its own, and what is behind it comes
    // in others.
    let asks = request("/chat", "internal.test");
    tls.write_all(asks.as_bytes()).await.unwrap();
    tls.write_all(behind).await.unwrap();
    tls.flush().await.unwrap();
    tls
}

/// The same, with the request and `behind` in one TLS record: what is
/// behind the request is then with its head, in Pingora's hands.
async fn asked_in_one(port: u16, config: Arc<rustls::ClientConfig>, behind: &[u8]) -> Tls {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    let name = ServerName::try_from("internal.test").unwrap();
    let connector = tokio_rustls::TlsConnector::from(config);
    let mut tls = connector.connect(name, tcp).await.unwrap();
    let said = [request("/chat", "internal.test").as_bytes(), behind].concat();
    tls.write_all(&said).await.unwrap();
    tls.flush().await.unwrap();
    tls
}

/// Reads the answer to the upgrade, and returns what came behind it in the
/// same reads. Or the status, if the upgrade was not agreed to.
async fn answered<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, u16> {
    let mut got = Vec::new();
    let mut some = [0u8; 16384];
    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut some))
            .await
            .expect("an answer to the upgrade")
            .unwrap();
        assert!(n > 0, "closed before the upgrade was answered");
        got.extend_from_slice(&some[..n]);
    }
    let end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let status = String::from_utf8_lossy(&got[9..12]).parse().unwrap_or(0);
    if status == 101 {
        Ok(got.split_off(end))
    } else {
        Err(status)
    }
}

async fn agreed<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let behind = answered(stream).await;
    behind.expect("the upgrade to be agreed to")
}

/// Sends `said` and expects it back. Says what came instead, if not.
async fn echoed<S>(stream: &mut S, said: &[u8]) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Err(e) = stream.write_all(said).await {
        return Err(format!("could not be sent: {e}"));
    }
    let _ = stream.flush().await;
    back(stream, said, Vec::new()).await
}

/// Expects `said` to come back, of which `have` is here already.
async fn back<S>(stream: &mut S, said: &[u8], mut have: Vec<u8>) -> Result<(), String>
where
    S: AsyncRead + Unpin,
{
    let mut some = [0u8; 16384];
    while have.len() < said.len() {
        let so_far = format!("{} of {} bytes", have.len(), said.len());
        match tokio::time::timeout(Duration::from_secs(8), stream.read(&mut some)).await {
            Err(_) => return Err(format!("{so_far}, and then nothing")),
            Ok(Ok(0)) => return Err(format!("{so_far}, and then the end")),
            Ok(Err(e)) => return Err(format!("{so_far}, and then: {e}")),
            Ok(Ok(n)) => have.extend_from_slice(&some[..n]),
        }
    }
    if have == said {
        Ok(())
    } else {
        Err("other bytes than were sent".to_string())
    }
}

/// The close frame that a proxy that stops sends: 1012, "Service Restart".
const RESTART: [u8; 4] = [0x88, 0x02, 0x03, 0xf4];

/// A client's frame: binary, masked, `payload` of at most 125 bytes.
fn frame(payload: &[u8]) -> Vec<u8> {
    let key = [7, 1, 8, 2];
    let mut frame = vec![0x82, 0x80 | payload.len() as u8];
    frame.extend_from_slice(&key);
    frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    frame
}

/// How a connection that nothing is sent on ends: closed, and after how
/// long, or still open after `wait`. A close frame that says the service
/// restarts is answered with the client's own, as a client does.
async fn closes<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    wait: Duration,
) -> Option<Duration> {
    told_and_closed(stream, wait).await.map(|(_, after)| after)
}

/// The same, and whether the client was told that the service restarts.
async fn told_and_closed<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    wait: Duration,
) -> Option<(bool, Duration)> {
    let began = Instant::now();
    let mut some = [0u8; 4096];
    let mut got = Vec::new();
    let mut told = false;
    loop {
        let left = wait.saturating_sub(began.elapsed());
        match tokio::time::timeout(left, stream.read(&mut some)).await {
            Err(_) => return None,
            Ok(Ok(0) | Err(_)) => return Some((told, began.elapsed())),
            Ok(Ok(n)) => got.extend_from_slice(&some[..n]),
        }
        if !told && got.ends_with(&RESTART) {
            told = true;
            let close = [0x88, 0x82, 1, 2, 3, 4, 0x03 ^ 1, 0xf4 ^ 2];
            let _ = stream.write_all(&close).await;
            let _ = stream.flush().await;
        }
    }
}

/// A proxy with an echoing upstream behind it, and what its clients trust.
struct Bed {
    ports: Ports,
    config: String,
    proxy: Proxy,
    root: String,
    upstream: Upstream,
    /// For an upstream over TLS: the file of the authority that the proxy
    /// is to trust for it, which it is told of as by the system.
    trusted: Option<tempfile::TempPath>,
}

async fn bed(wait: Duration, grace: u64, more: &str) -> Bed {
    let (port, upstream) = echo(wait).await;
    let ports = Ports::free();
    let config = ports.config(&format!(":{port}"), grace, more);
    let dir = tempfile::tempdir().unwrap();
    let proxy = Proxy::start_in(dir, &config, ports.https, &[]);
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    Bed {
        ports,
        config,
        proxy,
        root,
        upstream,
        trusted: None,
    }
}

impl Bed {
    /// What a proxy of this bed has in its environment besides.
    fn environment(&self) -> Vec<(&str, &str)> {
        match &self.trusted {
            Some(trusted) => vec![("SSL_CERT_FILE", trusted.to_str().unwrap())],
            None => Vec::new(),
        }
    }

    /// A WebSocket over TLS 1.3, opened and agreed to.
    async fn open(&self) -> Tls {
        let mut tls = asked(self.ports.https, tls13(&self.root), b"").await;
        assert!(agreed(&mut tls).await.is_empty());
        tls
    }

    /// Replaces the proxy and waits until the new one has taken over.
    async fn replace(&self) -> Replacement {
        let dir = self.proxy.dir.path();
        let new = Replacement::start_as(dir, &self.config, "next", &self.environment());
        eventually("the new proxy to take over", || async {
            new.log().contains("took over")
        })
        .await;
        new
    }
}

/// A WebSocket that is open when a proxy is replaced goes on, over the
/// same connection, with the proxy that took over: with each cipher that
/// a client may choose, for TLS 1.3 and for TLS 1.2, and without TLS;
/// during the old proxy's leaving and after it. What it was known by goes
/// with it, down to the line of its request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_websocket_goes_to_the_proxy_that_takes_over() {
    if !kernel_does_tls() {
        return;
    }
    let mut bed = bed(Duration::ZERO, 3, "").await;
    let log = bed.proxy.log();
    let said = "websocket_handover: WebSockets go to a proxy that takes over";
    assert!(log.contains(said), "{log}");
    let mut open = Vec::new();
    for suite in rustls::crypto::ring::default_provider().cipher_suites {
        let versions: &[&rustls::SupportedProtocolVersion] = match suite {
            rustls::SupportedCipherSuite::Tls13(_) => &[&rustls::version::TLS13],
            // The proxy's certificate is of one kind, and half of the
            // suites of TLS 1.2 are for the other.
            rustls::SupportedCipherSuite::Tls12(_) if format!("{suite:?}").contains("RSA") => {
                continue;
            }
            rustls::SupportedCipherSuite::Tls12(_) => &[&rustls::version::TLS12],
        };
        for _ in 0..2 {
            let config = client_config(&bed.root, versions, Some(suite));
            let mut tls = asked(bed.ports.https, config, b"").await;
            assert!(agreed(&mut tls).await.is_empty());
            assert_eq!(echoed(&mut tls, b"before").await, Ok(()), "{suite:?}");
            open.push(tls);
        }
    }
    assert_eq!(
        open.len(),
        12,
        "three ciphers, for two versions of TLS, twice"
    );
    let mut plain = TcpStream::connect(("127.0.0.1", bed.ports.http)).await;
    let plain = plain.as_mut().unwrap();
    let asks = request("/chat", "plain.test");
    plain.write_all(asks.as_bytes()).await.unwrap();
    assert!(agreed(plain).await.is_empty());
    assert_eq!(echoed(plain, b"before").await, Ok(()));
    assert_eq!(bed.ports.metric("porten_handover_websockets").await, 13);
    assert_eq!(bed.ports.metric("porten_long_lived_requests").await, 13);

    let new = bed.replace().await;
    for round in 0..3 {
        for (n, tls) in open.iter_mut().enumerate() {
            let said = format!("round {round} of connection {n} ").repeat(50);
            let came = echoed(tls, said.as_bytes()).await;
            assert_eq!(came, Ok(()), "{}\n{}", bed.proxy.log(), new.log());
        }
        assert_eq!(echoed(plain, b"and without TLS").await, Ok(()));
        if round == 1 {
            let left = bed.proxy.wait_exit(Duration::from_secs(30));
            assert!(left, "{}", bed.proxy.log());
        }
    }
    let log = bed.proxy.log();
    assert!(log.contains("13 WebSockets handed to process"), "{log}");
    assert!(new.log().contains("took 13 WebSockets"), "{}", new.log());
    // Nothing was written about them by the proxy that gave them away.
    assert!(!log.contains("status=101"), "{log}");
    let taken = "porten_handover_total{direction=\"taken\"}";
    assert_eq!(bed.ports.metric(taken).await, 13);
    assert_eq!(bed.ports.metric("porten_handover_websockets").await, 13);
    assert_eq!(bed.ports.metric("porten_long_lived_requests").await, 13);
    // When one ends, its request is written down by the proxy that has it.
    drop(open);
    let _ = plain.shutdown().await;
    eventually("the lines of the requests", || async {
        new.log().matches("status=101").count() == 13
    })
    .await;
    let log = new.log();
    let line = log.lines().find(|line| line.contains("host=plain.test"));
    let line = line.unwrap();
    for part in [
        "client=127.0.0.1",
        "method=GET",
        "path=/chat",
        "handed_over=1",
        "upstream=127.0.0.1:",
    ] {
        assert!(line.contains(part), "{line}");
    }
    assert!(!line.contains("error"), "{line}");
    assert_eq!(bed.ports.metric("porten_handover_websockets").await, 0);
    assert_eq!(bed.ports.metric("porten_long_lived_requests").await, 0);
    assert_eq!(bed.ports.metric("porten_requests_in_flight").await, 0);
}

/// A WebSocket that says more than a proxy takes over is closed, and
/// those after it are handed over all the same. What is said of one has
/// its path, and the fields its line picks: of a request that comes near
/// the most a head may be, with headers that grow as they are said, that
/// is more than its head was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_websocket_that_says_too_much_costs_no_other_its_hand_over() {
    let (port, _upstream) = echo(Duration::ZERO).await;
    let ports = Ports::free();
    let fields = " websocket_handover\n log text {\n  fields status error path uri\n  request_header X-Pad X-Pad2\n }\n";
    let config = ports
        .config(&format!(":{port}"), 3, "")
        .replace(" websocket_handover\n", fields);
    let proxy = Proxy::start_in(tempfile::tempdir().unwrap(), &config, ports.https, &[]);
    // Each `"` is said as `\"`: a header of a thousand is two thousand.
    let pad = "\"".repeat(1000);
    let ask = |path: &str| {
        request(path, "plain.test").replace(
            "\r\n\r\n",
            &format!("\r\nX-Pad: {pad}\r\nX-Pad2: {pad}\r\n\r\n"),
        )
    };
    let http = ports.http;
    let open = |asks: String| async move {
        let mut plain = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
        plain.write_all(asks.as_bytes()).await.unwrap();
        assert!(agreed(&mut plain).await.is_empty());
        assert_eq!(echoed(&mut plain, b"before").await, Ok(()));
        plain
    };
    let long_path = format!("/chat/{}", "c".repeat(61_000));
    let long_ask = ask(&long_path);
    // The head is taken; what is said of it, at the least its path, its
    // URI as a field cut to a KiB, and the two headers said, is more than
    // a proxy takes over.
    assert!(long_ask.len() < 64 * 1024, "{}", long_ask.len());
    assert!(long_path.len() + 1024 + 2 * 2 * pad.len() > 64 * 1024);
    // Others on either side of it, so that some go over after it, in
    // whichever order they go.
    let mut others = Vec::new();
    for n in 0..5 {
        others.push(open(ask(&format!("/chat/{n}"))).await);
    }
    let mut long = open(long_ask).await;
    for n in 5..10 {
        others.push(open(ask(&format!("/chat/{n}"))).await);
    }
    let new = Replacement::start_as(proxy.dir.path(), &config, "next", &[]);
    eventually("the new proxy to take over", || async {
        new.log().contains("took over")
    })
    .await;
    for (n, other) in others.iter_mut().enumerate() {
        let came = echoed(other, b"after").await;
        assert_eq!(came, Ok(()), "{n}\n{}\n{}", proxy.log(), new.log());
    }
    assert!(closes(&mut long, Duration::from_secs(10)).await.is_some());
    // Its line is written a moment after, and the new proxy says what it
    // took once the old one has said that there is no more.
    eventually("the line of the one that said too much", || async {
        proxy
            .log()
            .contains("what goes with it is more than a proxy takes over")
    })
    .await;
    eventually("the new proxy to say what it took", || async {
        new.log().contains("took 10 WebSockets")
    })
    .await;
}

/// A proxy that has handed its WebSockets over leaves once they have gone,
/// and not at the end of its grace period, and its leaving cuts none of
/// them: those that are on their way when it looks whether anything is
/// left keep it there. More of them than go over in one turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_that_has_handed_its_websockets_over_leaves() {
    if !kernel_does_tls() {
        return;
    }
    let mut bed = bed(Duration::ZERO, 60, "").await;
    let mut open = Vec::new();
    for n in 0..300 {
        let mut tls = bed.open().await;
        let said = format!("before {n}");
        assert_eq!(echoed(&mut tls, said.as_bytes()).await, Ok(()));
        open.push(tls);
    }
    let new = bed.replace().await;
    let took_over = Instant::now();
    let left = bed.proxy.wait_exit(Duration::from_secs(30));
    assert!(left, "{}", bed.proxy.log());
    assert!(took_over.elapsed() < Duration::from_secs(30));
    let log = bed.proxy.log();
    assert!(log.contains("300 WebSockets handed to process"), "{log}");
    assert!(log.contains("nothing is left to finish"), "{log}");
    for (n, tls) in open.iter_mut().enumerate() {
        let said = format!("after {n}");
        let came = echoed(tls, said.as_bytes()).await;
        assert_eq!(came, Ok(()), "{}", new.log());
    }
}

/// A connection is handed on again at the next replacement, and at the one
/// after: by a proxy that took it as by one that answered its upgrade.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_websocket_is_handed_on_again_and_again() {
    if !kernel_does_tls() {
        return;
    }
    let mut bed = bed(Duration::ZERO, 2, "").await;
    let mut open = Vec::new();
    for _ in 0..4 {
        open.push(bed.open().await);
    }
    let mut before = bed.replace().await;
    assert!(bed.proxy.wait_exit(Duration::from_secs(30)));
    for n in 2..=3 {
        for tls in open.iter_mut() {
            let said = format!("before replacement {n}");
            assert_eq!(echoed(tls, said.as_bytes()).await, Ok(()));
        }
        let next = Replacement::start_in(bed.proxy.dir.path(), &bed.config);
        eventually("the next proxy to take the WebSockets", || async {
            next.log().contains("took 4 WebSockets")
        })
        .await;
        // The one before it leaves by itself.
        let left = before.wait_exit(Duration::from_secs(30));
        assert_eq!(left, Some(true), "{}", before.log());
        before = next;
    }
    for tls in open.iter_mut() {
        assert_eq!(echoed(tls, b"after three").await, Ok(()));
    }
    drop(open);
    eventually("the lines of the requests", || async {
        before.log().matches("handed_over=3").count() == 4
    })
    .await;
}

/// More WebSockets than go over at once go over a few at a time, while the
/// others are still carried by the old proxy, and every one of them goes
/// on with what it was saying when its turn came. The old proxy stops as
/// they go, and over a grace period of a second some reach their moment to
/// be closed while they wait: those go over then, out of turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_websockets_go_over_a_few_at_a_time_and_none_is_lost() {
    const MANY: usize = 1000;
    // Both ends of each are in this process.
    use nix::sys::resource::{Resource, getrlimit, setrlimit};
    let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
    if soft < 8192 {
        setrlimit(Resource::RLIMIT_NOFILE, hard.min(8192), hard).unwrap();
    }
    let mut bed = bed(Duration::ZERO, 1, "").await;
    let mut open = Vec::new();
    for _ in 0..MANY {
        let mut plain = TcpStream::connect(("127.0.0.1", bed.ports.http))
            .await
            .unwrap();
        let asks = request("/chat", "plain.test");
        plain.write_all(asks.as_bytes()).await.unwrap();
        assert!(agreed(&mut plain).await.is_empty());
        open.push(plain);
    }
    let carried = bed.ports.metric("porten_handover_websockets").await;
    assert_eq!(carried, MANY as u64);
    // Each one talks all through the replacement.
    let stop = Arc::new(AtomicBool::new(false));
    let mut talking = Vec::new();
    for (n, mut plain) in open.into_iter().enumerate() {
        let stop = stop.clone();
        talking.push(tokio::spawn(async move {
            let mut said = 0u64;
            while !stop.load(Relaxed) {
                let line = format!("connection {n}, message {said} ");
                echoed(&mut plain, line.as_bytes()).await?;
                said += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            echoed(&mut plain, b"after the old proxy left").await?;
            Ok::<u64, String>(said)
        }));
    }
    let new = bed.replace().await;
    let took = format!("took {MANY} WebSockets");
    eventually("all of them to go over", || async {
        new.log().contains(&took)
    })
    .await;
    let left = bed.proxy.wait_exit(Duration::from_secs(30));
    assert!(left, "{}", bed.proxy.log());
    stop.store(true, Relaxed);
    for (n, talk) in talking.into_iter().enumerate() {
        let talked = talk.await.unwrap();
        let logs = || format!("{}\n{}", bed.proxy.log(), new.log());
        assert!(talked.is_ok(), "connection {n}: {talked:?}\n{}", logs());
    }
    let log = bed.proxy.log();
    assert!(
        log.contains(&format!("{MANY} WebSockets handed to process")),
        "{log}"
    );
    let taken = "porten_handover_total{direction=\"taken\"}";
    assert_eq!(bed.ports.metric(taken).await, MANY as u64);
}

/// The old proxy does not leave while its WebSockets go over, even once its
/// grace period is over: with none at all, it stays until every one has
/// gone and the new proxy has been told so, and none is cut. It used to
/// leave at the end of the grace period whatever was on its way, and a
/// thousand took a whole second of a Raspberry Pi 3.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_old_proxy_stays_past_its_grace_period_until_its_websockets_have_gone() {
    const MANY: usize = 200;
    let mut bed = bed(Duration::ZERO, 0, "").await;
    let mut open = Vec::new();
    for _ in 0..MANY {
        let mut plain = TcpStream::connect(("127.0.0.1", bed.ports.http))
            .await
            .unwrap();
        let asks = request("/chat", "plain.test");
        plain.write_all(asks.as_bytes()).await.unwrap();
        assert!(agreed(&mut plain).await.is_empty());
        open.push(plain);
    }
    let new = bed.replace().await;
    let took = format!("took {MANY} WebSockets");
    eventually("all of them to go over", || async {
        new.log().contains(&took)
    })
    .await;
    assert!(
        bed.proxy.wait_exit(Duration::from_secs(30)),
        "{}",
        bed.proxy.log()
    );
    let log = bed.proxy.log();
    assert!(
        log.contains(&format!("{MANY} WebSockets handed to process")),
        "{log}"
    );
    // Every one goes on, with the new proxy.
    for (n, plain) in open.iter_mut().enumerate() {
        let said = format!("connection {n}, after the old proxy left ");
        let echo = echoed(plain, said.as_bytes()).await;
        assert!(
            echo.is_ok(),
            "connection {n}: {echo:?}\n{log}\n{}",
            new.log()
        );
    }
}

/// A client that speaks before its upgrade is answered: with its request,
/// in the request's own TLS record or in one behind it, or a moment
/// later, while the upstream is asked; a few bytes, 8 KB, a record of the
/// largest size and a smaller one, whose end comes to rustls through
/// Pingora's own buffer under TLS, and 100 KB.
///
/// Every byte it said is passed on, in its place. Such a connection is not
/// handed over: its TLS stays with rustls, since nothing could tell
/// whether part of a record of it is still on its way. It is served as
/// without the setting, by Pingora if its bytes came up with the head of
/// the request and from the read before the answer if they came later,
/// and at a replacement it is closed in the old proxy's grace period.
/// Nothing is cut, and nothing hangs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_client_says_before_it_is_answered_is_passed_on_exactly() {
    if !kernel_does_tls() {
        return;
    }
    // The upstream agrees when all of it has been said, however long that
    // takes: twelve connections are not made in a set time.
    let mut bed = bed(Duration::ZERO, 3, "").await;
    bed.upstream.holds();
    let patterned =
        |len: usize, by: usize| -> Vec<u8> { (0..len).map(|n| (n % by) as u8).collect() };
    let cases = [
        b"said while waiting".to_vec(),
        patterned(8 * 1024, 251),
        patterned(16 * 1024 + 3000, 241),
        patterned(100_000, 239),
    ];
    let config = tls13(&bed.root);
    let mut open = Vec::new();
    for early in &cases {
        // In the request's own TLS record, in one behind it, and later.
        let one = asked_in_one(bed.ports.https, config.clone(), early).await;
        let two = asked(bed.ports.https, config.clone(), early).await;
        let later = asked(bed.ports.https, config.clone(), b"").await;
        open.extend([(one, early), (two, early), (later, early)]);
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    for (tls, early) in open.iter_mut().skip(2).step_by(3) {
        tls.write_all(early).await.unwrap();
        tls.flush().await.unwrap();
    }
    // It is in the proxy's hands before the answer is.
    tokio::time::sleep(Duration::from_millis(150)).await;
    bed.upstream.agrees();
    for (tls, early) in open.iter_mut() {
        let have = agreed(tls).await;
        let came = back(tls, early, have).await;
        assert_eq!(came, Ok(()), "{} early\n{}", early.len(), bed.proxy.log());
        assert_eq!(echoed(tls, b"and again").await, Ok(()));
    }
    let stayed = "porten_handover_stayed_total{reason=\"sent_early\"}";
    assert_eq!(bed.ports.metric(stayed).await, 12, "{}", bed.proxy.log());
    assert_eq!(bed.ports.metric("porten_handover_websockets").await, 0);
    assert_eq!(bed.ports.metric("porten_long_lived_requests").await, 12);
    // At a replacement each is closed by the old proxy in its grace
    // period, and works until then.
    let new = bed.replace().await;
    let closing = open.iter_mut().map(|(tls, _)| async move {
        let mut ended = None;
        while ended.is_none() {
            match echoed(tls, b"until its moment").await {
                Ok(()) => tokio::time::sleep(Duration::from_millis(50)).await,
                Err(how) => ended = Some(how),
            }
        }
        ended.unwrap()
    });
    let closed = tokio::time::timeout(
        Duration::from_secs(8),
        futures_util::future::join_all(closing),
    );
    for how in closed.await.expect("all closed in the grace period") {
        assert!(!how.ends_with("nothing"), "it hangs: {how}");
    }
    let left = bed.proxy.wait_exit(Duration::from_secs(30));
    assert!(left, "{}", bed.proxy.log());
    assert!(
        !new.log().contains("WebSockets from the proxy"),
        "{}",
        new.log()
    );
    let cut = "porten_handover_closed_total{reason=\"early_record\"}";
    assert_eq!(bed.ports.metric(cut).await, 0);
}

/// A client's end of a TLS connection whose records are made here and put
/// on the wire as the test likes: in parts, or not as they were made.
struct ByHand {
    tls: rustls::ClientConnection,
    tcp: std::net::TcpStream,
}

impl ByHand {
    fn connect(port: u16, config: Arc<rustls::ClientConfig>) -> ByHand {
        let name = ServerName::try_from("internal.test").unwrap();
        let mut tls = rustls::ClientConnection::new(config, name).unwrap();
        let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_nodelay(true).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        while tls.is_handshaking() {
            tls.complete_io(&mut tcp).unwrap();
        }
        while tls.wants_write() {
            tls.write_tls(&mut tcp).unwrap();
        }
        ByHand { tls, tcp }
    }

    /// `plain` as the TLS records that carry it, not sent.
    fn records(&mut self, plain: &[u8]) -> Vec<u8> {
        let mut records = Vec::new();
        // A record's worth at a time: rustls holds only so much unsent.
        for piece in plain.chunks(16 * 1024) {
            self.tls.writer().write_all(piece).unwrap();
            while self.tls.wants_write() {
                self.tls.write_tls(&mut records).unwrap();
            }
        }
        records
    }

    /// Reads until `until` says that enough has come, and returns it. An
    /// error says how the connection ended instead.
    fn read(&mut self, until: impl Fn(&[u8]) -> bool) -> Result<Vec<u8>, String> {
        let began = Instant::now();
        let mut plain = Vec::new();
        let mut some = [0u8; 4096];
        while !until(&plain) {
            match self.tls.read_tls(&mut self.tcp) {
                Ok(0) => return Err(format!("closed after {:?}", began.elapsed())),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    return Err("still open after 8 s".to_string());
                }
                Err(e) => return Err(format!("closed ({e}) after {:?}", began.elapsed())),
                Ok(_) => {}
            }
            if self.tls.process_new_packets().is_err() {
                return Err(format!("closed after {:?}", began.elapsed()));
            }
            while let Ok(n) = self.tls.reader().read(&mut some) {
                if n == 0 {
                    break;
                }
                plain.extend_from_slice(&some[..n]);
            }
        }
        Ok(plain)
    }

    /// Reads the answer to the upgrade; what came behind it is returned.
    fn agreed(&mut self) -> Vec<u8> {
        let head = self.read(|plain| plain.windows(4).any(|w| w == b"\r\n\r\n"));
        let head = head.unwrap();
        let text = String::from_utf8_lossy(&head).into_owned();
        assert!(head.starts_with(b"HTTP/1.1 101 "), "{text}");
        let end = head.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        head[end..].to_vec()
    }
}

/// Part of a record, and nothing else: what the client sends before it is
/// answered is the beginning of a TLS record. rustls has read that part
/// and can make nothing of it, and nothing tells that it has it: to all
/// that can be seen, this client has waited for its answer.
///
/// So the next bytes of a client are looked at, in its socket, before its
/// TLS is moved. The rest of that record is not the head of one: the TLS
/// stays with rustls, which puts the record together, and every byte is
/// passed on. The connection is served to its end, and not handed over.
/// With the request or a moment after it, for TLS 1.3 and for TLS 1.2.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn part_of_a_record_before_the_answer_is_put_together() {
    if !kernel_does_tls() {
        return;
    }
    let bed = bed(Duration::ZERO, 3, "").await;
    for versions in [
        &[&rustls::version::TLS13][..],
        &[&rustls::version::TLS12][..],
    ] {
        for later in [false, true] {
            let config = client_config(&bed.root, versions, None);
            let https = bed.ports.https;
            // The upstream agrees when the client has spoken.
            let upstream = bed.upstream.clone();
            upstream.holds();
            let served = tokio::task::spawn_blocking(move || {
                let mut client = ByHand::connect(https, config);
                let asks = client.records(request("/chat", "internal.test").as_bytes());
                let record = client.records(&[b'h'; 3000]);
                let (first, second) = record.split_at(record.len() - 100);
                if later {
                    client.tcp.write_all(&asks).unwrap();
                    std::thread::sleep(Duration::from_millis(100));
                    client.tcp.write_all(first).unwrap();
                } else {
                    client.tcp.write_all(&[&asks[..], first].concat()).unwrap();
                }
                std::thread::sleep(Duration::from_millis(100));
                upstream.agrees();
                assert!(client.agreed().is_empty());
                std::thread::sleep(Duration::from_millis(50));
                client.tcp.write_all(second).unwrap();
                let rest = client.read(|plain| plain.len() >= 3000);
                assert_eq!(rest, Ok(vec![b'h'; 3000]));
                let again = client.records(b"and again");
                client.tcp.write_all(&again).unwrap();
                client.read(|plain| plain.len() >= 9)
            });
            let served = served.await.unwrap();
            assert_eq!(served, Ok(b"and again".to_vec()), "{}", bed.proxy.log());
        }
    }
    let stayed = "porten_handover_stayed_total{reason=\"sent_early\"}";
    assert_eq!(bed.ports.metric(stayed).await, 4);
    assert_eq!(bed.ports.metric("porten_handover_websockets").await, 0);
    let cut = "porten_handover_closed_total{reason=\"early_record\"}";
    assert_eq!(bed.ports.metric(cut).await, 0);
}

/// The one case in which the setting closes a connection that would have
/// been served without it: a client sends the beginning of a TLS record
/// before it is answered, and the rest of it more than a second after the
/// answer. Its TLS has been moved by then, and the kernel, which gets the
/// rest as if a record began there, refuses it. The connection is closed
/// at once, and nothing of that record, right or wrong, is passed on. It
/// is said in the log, with the client's address, and counted, apart from
/// a record that is refused later in a connection's life.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn part_of_a_record_whose_rest_comes_late_ends_in_a_close_and_passes_nothing_on() {
    if !kernel_does_tls() {
        return;
    }
    let bed = bed(Duration::from_millis(100), 3, "").await;
    let closed = "porten_handover_closed_total{reason=\"early_record\"}";
    let mut cut = 0;
    for versions in [
        &[&rustls::version::TLS13][..],
        &[&rustls::version::TLS12][..],
    ] {
        let config = client_config(&bed.root, versions, None);
        let https = bed.ports.https;
        let outcome = tokio::task::spawn_blocking(move || {
            let mut client = ByHand::connect(https, config);
            let asks = client.records(request("/chat", "internal.test").as_bytes());
            let record = client.records(&[b'h'; 3000]);
            let (first, second) = record.split_at(record.len() - 100);
            client.tcp.write_all(&[&asks[..], first].concat()).unwrap();
            assert!(client.agreed().is_empty());
            std::thread::sleep(Duration::from_millis(1500));
            // The rest of it. Whatever comes now is not the echo.
            client.tcp.write_all(second).unwrap();
            match client.read(|plain| !plain.is_empty()) {
                Ok(plain) => format!("{} bytes came back", plain.len()),
                Err(how) => how,
            }
        });
        let outcome = outcome.await.unwrap();
        assert!(
            outcome.starts_with("closed"),
            "{outcome}\n{}",
            bed.proxy.log()
        );
        cut += 1;
        assert_eq!(bed.ports.metric(closed).await, cut, "{}", bed.proxy.log());
    }
    // The upstream was sent nothing of those records.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!bed.upstream.heard.lock().unwrap().contains(&b'h'));
    let log = bed.proxy.log();
    let said = |line: &&str| line.contains("part of a TLS record");
    let lines: Vec<&str> = log.lines().filter(said).collect();
    assert_eq!(lines.len(), 2, "{log}");
    let whose = |line: &&str| line.contains("client=127.0.0.1") && line.contains("WARN");
    assert!(lines.iter().all(whose), "{log}");
    let later = "porten_handover_closed_total{reason=\"record\"}";
    assert_eq!(bed.ports.metric(later).await, 0);
}

/// Part of a record behind a whole one: the client has sent a record of
/// the largest size and most of another before it is answered, and the
/// rest of that comes after. Both came to rustls through Pingora's own
/// buffer under TLS, in the read before the answer. The whole record
/// shows that this client did not wait, so its TLS stays with rustls,
/// which takes the rest when it comes: every byte is passed on, and the
/// connection is served to its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn part_of_a_record_behind_a_whole_one_loses_nothing() {
    if !kernel_does_tls() {
        return;
    }
    let bed = bed(Duration::ZERO, 3, "").await;
    for versions in [
        &[&rustls::version::TLS13][..],
        &[&rustls::version::TLS12][..],
    ] {
        let config = client_config(&bed.root, versions, None);
        let https = bed.ports.https;
        // The upstream agrees when the client has spoken.
        let upstream = bed.upstream.clone();
        upstream.holds();
        let served = tokio::task::spawn_blocking(move || {
            let mut client = ByHand::connect(https, config);
            let asks = client.records(request("/chat", "internal.test").as_bytes());
            let whole = client.records(&[b'w'; 16 * 1024]);
            let record = client.records(&[b'h'; 3000]);
            let (first, second) = record.split_at(record.len() - 100);
            client.tcp.write_all(&asks).unwrap();
            std::thread::sleep(Duration::from_millis(100));
            client.tcp.write_all(&[&whole[..], first].concat()).unwrap();
            std::thread::sleep(Duration::from_millis(100));
            upstream.agrees();
            let mut came = client.agreed();
            let more = client.read(|plain| came.len() + plain.len() >= 16 * 1024);
            came.extend(more.unwrap());
            assert_eq!(came, vec![b'w'; 16 * 1024]);
            client.tcp.write_all(second).unwrap();
            let rest = client.read(|plain| plain.len() >= 3000);
            assert_eq!(rest, Ok(vec![b'h'; 3000]));
            let again = client.records(b"and again");
            client.tcp.write_all(&again).unwrap();
            client.read(|plain| plain.len() >= 9)
        });
        assert_eq!(
            served.await.unwrap(),
            Ok(b"and again".to_vec()),
            "{}",
            bed.proxy.log()
        );
    }
    let stayed = "porten_handover_stayed_total{reason=\"sent_early\"}";
    assert_eq!(bed.ports.metric(stayed).await, 2);
    let cut = "porten_handover_closed_total{reason=\"early_record\"}";
    assert_eq!(bed.ports.metric(cut).await, 0);
}

/// Later in a connection's life, the kernel reads what the client sends
/// as TLS, and what is no record of this connection ends it: closed at
/// once, nothing passed on, and counted apart from the case above.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_no_record_ends_a_connection_and_passes_nothing_on() {
    if !kernel_does_tls() {
        return;
    }
    let bed = bed(Duration::ZERO, 3, "").await;
    let config = tls13(&bed.root);
    let https = bed.ports.https;
    let outcome = tokio::task::spawn_blocking(move || {
        let mut client = ByHand::connect(https, config);
        let asks = client.records(request("/chat", "internal.test").as_bytes());
        client.tcp.write_all(&asks).unwrap();
        assert!(client.agreed().is_empty());
        let said = client.records(b"a good one");
        client.tcp.write_all(&said).unwrap();
        let came = client.read(|plain| plain.len() >= 10);
        assert_eq!(came.unwrap(), b"a good one");
        // A record that this connection's key did not make.
        let mut forged = client.records(&[b'f'; 200]);
        let last = forged.len() - 1;
        forged[last] ^= 1;
        client.tcp.write_all(&forged).unwrap();
        match client.read(|plain| !plain.is_empty()) {
            Ok(plain) => format!("{} bytes came back", plain.len()),
            Err(how) => how,
        }
    });
    let outcome = outcome.await.unwrap();
    let log = bed.proxy.log();
    assert!(outcome.starts_with("closed"), "{outcome}\n{log}");
    assert!(!bed.upstream.heard.lock().unwrap().contains(&b'f'));
    let later = "porten_handover_closed_total{reason=\"record\"}";
    assert_eq!(bed.ports.metric(later).await, 1);
    let early = "porten_handover_closed_total{reason=\"early_record\"}";
    assert_eq!(bed.ports.metric(early).await, 0);
    eventually("the line that says it", || async {
        (bed.proxy.log()).contains("a TLS record from its client was refused")
    })
    .await;
}

/// A client that renews its keys. The kernel was given one key and nobody
/// gives it the next, so the connection ends there: closed at once, with
/// everything that was said before answered, and said in the log.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_renews_its_keys_is_closed_at_that_moment() {
    if !kernel_does_tls() {
        return;
    }
    let bed = bed(Duration::ZERO, 3, "").await;
    let mut tls = bed.open().await;
    for n in 0..20 {
        let said = format!("message {n}");
        assert_eq!(echoed(&mut tls, said.as_bytes()).await, Ok(()));
    }
    tls.get_mut().1.refresh_traffic_keys().unwrap();
    let _ = tls.write_all(b"under the new key").await;
    let _ = tls.flush().await;
    // Closed, and not reset: the end of the connection as TCP says it.
    let began = Instant::now();
    let mut some = [0u8; 64];
    let read = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut some)).await;
    let how = match read.expect("closed at that moment") {
        Ok(0) => std::io::ErrorKind::UnexpectedEof,
        Ok(n) => panic!("{n} bytes came back"),
        Err(e) => e.kind(),
    };
    let log = bed.proxy.log();
    assert_eq!(how, std::io::ErrorKind::UnexpectedEof, "{log}");
    assert!(
        began.elapsed() < Duration::from_secs(1),
        "{:?}",
        began.elapsed()
    );
    let heard = bed.upstream.heard.lock().unwrap().clone();
    assert!(!heard.windows(5).any(|w| w == b"under"));
    let renewed = "porten_handover_closed_total{reason=\"key_update\"}";
    assert_eq!(bed.ports.metric(renewed).await, 1);
    eventually("the line that says it", || async {
        (bed.proxy.log()).contains("its client renews its TLS keys")
    })
    .await;
}

/// The route's `timeout` holds for a WebSocket that is carried here,
/// before a replacement and after it: when nothing is said for that long,
/// it is closed, and one that speaks goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_websocket_that_says_nothing_for_the_routes_timeout_is_closed() {
    if !kernel_does_tls() {
        return;
    }
    let mut bed = bed(Duration::ZERO, 2, "  timeout 3\n").await;
    let mut quiet = bed.open().await;
    let mut talks = bed.open().await;
    let _new = bed.replace().await;
    assert!(bed.proxy.wait_exit(Duration::from_secs(30)));
    let began = Instant::now();
    let speaking = async {
        while began.elapsed() < Duration::from_secs(6) {
            assert_eq!(echoed(&mut talks, b"still here").await, Ok(()));
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    };
    let quiet = closes(&mut quiet, Duration::from_secs(8));
    let (closed, ()) = tokio::join!(quiet, speaking);
    let closed = closed.expect("the quiet one to be closed");
    assert!(closed < Duration::from_secs(6), "{closed:?}");
}

/// A WebSocket that the proxy carries is told, when it is closed at the
/// proxy's stop, that the service restarts: over TLS in the kernel and
/// without TLS, on a proxy that took it over, which knows where its frames
/// stand from the proxy that gave it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn carried_websockets_are_told_that_the_service_restarts() {
    if !kernel_does_tls() {
        return;
    }
    let mut bed = bed(Duration::ZERO, 2, "").await;
    let mut tls = bed.open().await;
    let mut plain = TcpStream::connect(("127.0.0.1", bed.ports.http))
        .await
        .unwrap();
    let asks = request("/chat", "plain.test");
    plain.write_all(asks.as_bytes()).await.unwrap();
    assert!(agreed(&mut plain).await.is_empty());
    // Frames, as the upstream sends them back: the client's own.
    assert_eq!(echoed(&mut tls, &frame(b"before")).await, Ok(()));
    assert_eq!(echoed(&mut plain, &frame(b"before")).await, Ok(()));
    eventually("both to be carried", || async {
        bed.ports.metric("porten_handover_websockets").await == 2
    })
    .await;

    let new = bed.replace().await;
    assert!(
        bed.proxy.wait_exit(Duration::from_secs(30)),
        "{}",
        bed.proxy.log()
    );
    assert_eq!(echoed(&mut tls, &frame(b"after")).await, Ok(()));
    assert_eq!(echoed(&mut plain, &frame(b"after")).await, Ok(()));

    new.stop();
    for (conn, over) in [
        (
            told_and_closed(&mut tls, Duration::from_secs(10)).await,
            "TLS",
        ),
        (
            told_and_closed(&mut plain, Duration::from_secs(10)).await,
            "no TLS",
        ),
    ] {
        let (told, after) = conn.expect("closed in the grace period");
        assert!(told, "over {over}: {}", new.log());
        assert!(after < Duration::from_secs(4), "over {over}: {after:?}");
    }
}

/// A proxy that is stopped, with nobody to take over, closes the
/// WebSockets it carries a few at a time over its grace period, like the
/// ones that Pingora serves: none stays to the end, and none hangs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn carried_websockets_close_a_few_at_a_time_when_the_proxy_stops() {
    if !kernel_does_tls() {
        return;
    }
    let mut bed = bed(Duration::ZERO, 4, "").await;
    let mut open = Vec::new();
    for _ in 0..40 {
        open.push(bed.open().await);
    }
    bed.proxy.signal("TERM");
    let closing = (open.iter_mut()).map(|tls| closes(tls, Duration::from_secs(10)));
    let mut closed: Vec<Duration> = futures_util::future::join_all(closing)
        .await
        .into_iter()
        .map(|closed| closed.expect("closed in the grace period"))
        .collect();
    closed.sort();
    assert!(closed[0] < Duration::from_millis(1500), "{closed:?}");
    assert!(closed[39] > Duration::from_millis(2500), "{closed:?}");
    assert!(closed[39] < Duration::from_millis(4600), "{closed:?}");
    let early = closed.iter().filter(|at| **at < Duration::from_secs(2));
    let early = early.count();
    assert!(
        (8..=32).contains(&early),
        "{early} in the first half: {closed:?}"
    );
    assert!(bed.proxy.wait_exit(Duration::from_secs(20)));
    let log = bed.proxy.log();
    assert!(log.contains("closing 40 WebSockets"), "{log}");
    // None but by chance was open for the second that a WebSocket is looked
    // at before it is carried, by the proxy's own count. Each asked for its
    // moment again there, was given a new one, and was closed at once where
    // that had passed: eight of the 40 on average, where chance has one in
    // five runs.
    let open_for = |line: &str| line.split(" ms=").nth(1)?.split(' ').next()?.parse().ok();
    let lines = log.lines().filter(|line| line.contains(" status=101 "));
    let open_for: Vec<u64> = lines.filter_map(open_for).collect();
    // Nearly every one has its line: one whose moment is the last instant
    // of the grace period may be gone with the proxy before it is written.
    assert!(open_for.len() >= 38, "{log}");
    let looked = open_for.iter().filter(|ms| (1000..1020).contains(*ms));
    let looked = looked.count();
    assert!(
        looked <= 3,
        "{looked} closed a second after their upgrade: {open_for:?}"
    );
}

/// A WebSocket whose upgrade the upstream refuses is an answer like any
/// other: passed on with its body, and the connection takes the next
/// request. Nothing was carried.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upgrade_that_the_upstream_refuses_is_answered_like_any_request() {
    if !kernel_does_tls() {
        return;
    }
    let bed = bed(Duration::ZERO, 2, "").await;
    let tcp = TcpStream::connect(("127.0.0.1", bed.ports.https)).await;
    let name = ServerName::try_from("internal.test").unwrap();
    let connector = tokio_rustls::TlsConnector::from(tls13(&bed.root));
    let mut tls = connector.connect(name, tcp.unwrap()).await.unwrap();
    for _ in 0..2 {
        let asks = request("/refused", "internal.test");
        tls.write_all(asks.as_bytes()).await.unwrap();
        let mut got = Vec::new();
        let mut some = [0u8; 4096];
        while !got.ends_with(b"not you") {
            let read = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut some));
            let n = read.await.expect("the answer").unwrap();
            assert!(n > 0, "closed after {}", String::from_utf8_lossy(&got));
            got.extend_from_slice(&some[..n]);
        }
        let text = String::from_utf8_lossy(&got).into_owned();
        assert!(got.starts_with(b"HTTP/1.1 403 "), "{text}");
    }
    // And then one that is agreed to, on the same connection.
    let asks = request("/chat", "internal.test");
    tls.write_all(asks.as_bytes()).await.unwrap();
    agreed(&mut tls).await;
    assert_eq!(echoed(&mut tls, b"after two refusals").await, Ok(()));
    assert_eq!(bed.ports.metric("porten_handover_websockets").await, 1);
}

/// An upstream that is down is passed over for the next one, and marked,
/// as for any request: the WebSocket is answered by the one that is up.
/// With none up, the answer is the one that any request gets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstream_that_is_down_is_passed_over_for_a_websocket() {
    if !kernel_does_tls() {
        return;
    }
    let (up, _upstream) = echo(Duration::ZERO).await;
    let down = free_port();
    let ports = Ports::free();
    let config = ports.config(&format!(":{down} :{up}"), 2, "");
    let proxy = Proxy::start(&config, ports.https);
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    for n in 0..6 {
        let mut tls = asked(ports.https, tls13(&root), b"").await;
        assert!(agreed(&mut tls).await.is_empty(), "connection {n}");
        assert_eq!(echoed(&mut tls, b"hello").await, Ok(()));
    }
    let log = proxy.log();
    let tried = format!("upstream 127.0.0.1:{down} failed, trying again");
    assert!(log.contains(&tried), "{log}");

    let ports = Ports::free();
    let proxy = Proxy::start(&ports.config(&format!(":{down}"), 2, ""), ports.https);
    let (_, root) = proxy.cli(&["root-cert"]);
    let mut tls = asked(ports.https, tls13(&root), b"").await;
    assert_eq!(answered(&mut tls).await, Err(502));
}

/// Both ends send more than the sockets between them hold, at the same
/// time, and neither reads. Each direction stands still by itself then,
/// with what was read and could not be written waiting in the proxy. A
/// replacement in that state takes the connection all the same, and what
/// waited goes with it: when the ends read at last, each gets every byte
/// the other sent, in its order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_ends_sending_at_once_are_handed_over_with_what_waits() {
    if !kernel_does_tls() {
        return;
    }
    const EACH: usize = 48 * 1024 * 1024;
    fn pattern(from: usize, len: usize, by: usize) -> Vec<u8> {
        (from..from + len).map(|n| (n % by) as u8).collect()
    }
    async fn send(mut to: impl AsyncWrite + Unpin, by: usize, sent: Arc<AtomicU64>) {
        let mut at = 0;
        while at < EACH {
            let piece = pattern(at, 64 * 1024, by);
            if to.write_all(&piece).await.is_err() {
                return;
            }
            let _ = to.flush().await;
            at += piece.len();
            sent.store(at as u64, Relaxed);
        }
    }
    /// `have` is what has come already.
    async fn receive(
        mut from: impl AsyncRead + Unpin,
        by: usize,
        have: Vec<u8>,
    ) -> Result<(), String> {
        if have != pattern(0, have.len(), by) {
            return Err("other bytes than were sent, at first".to_string());
        }
        let mut at = have.len();
        let mut some = vec![0u8; 64 * 1024];
        while at < EACH {
            let read = tokio::time::timeout(Duration::from_secs(20), from.read(&mut some));
            match read.await {
                Ok(Ok(n)) if n > 0 => {
                    if some[..n] != pattern(at, n, by)[..] {
                        return Err(format!("other bytes than were sent, after {at}"));
                    }
                    at += n;
                }
                other => return Err(format!("{at} of {EACH} bytes, and then {other:?}")),
            }
        }
        Ok(())
    }
    // An upstream that agrees, sends its own, and reads when it is told.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let go = Arc::new(AtomicBool::new(false));
    let upstream_sent = Arc::new(AtomicU64::new(0));
    let upstream_got = Arc::new(Mutex::new(None));
    let (reads, sent, got) = (go.clone(), upstream_sent.clone(), upstream_got.clone());
    tokio::spawn(async move {
        // Whoever only looks whether it is up is let go.
        let mut conn = loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut one = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && conn.read_exact(&mut one).await.is_ok() {
                head.push(one[0]);
            }
            if head.ends_with(b"\r\n\r\n") {
                break conn;
            }
        };
        conn.write_all(AGREED).await.unwrap();
        let (from, to) = conn.into_split();
        tokio::spawn(send(to, 233, sent));
        while !reads.load(Relaxed) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let all = receive(from, 229, Vec::new()).await;
        *got.lock().unwrap() = Some(all);
    });
    let ports = Ports::free();
    let config = ports.config(&format!(":{port}"), 3, "");
    let dir = tempfile::tempdir().unwrap();
    let mut old = Proxy::start_in(dir, &config, ports.https, &[]);
    let (_, root) = old.cli(&["root-cert"]);
    let mut tls = asked(ports.https, tls13(&root), b"").await;
    // The upstream sends at once: its first bytes may be here already.
    let have = agreed(&mut tls).await;
    let (from, to) = tokio::io::split(tls);
    let client_sent = Arc::new(AtomicU64::new(0));
    tokio::spawn(send(to, 229, client_sent.clone()));
    // Until both stand still: neither gets anything more in.
    let mut before = (0, 0);
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let now = (client_sent.load(Relaxed), upstream_sent.load(Relaxed));
        if now == before && now.0 > 0 && now.1 > 0 {
            break;
        }
        before = now;
    }
    let (most, held) = (EACH as u64, before);
    assert!(
        held.0 < most && held.1 < most,
        "{held:?}: no more than is held"
    );
    // Replaced as it stands, and the old proxy leaves.
    let new = old.replacement(&config);
    eventually("the new proxy to take it", || async {
        new.log().contains("took 1 WebSockets")
    })
    .await;
    assert!(old.wait_exit(Duration::from_secs(30)), "{}", old.log());
    // Now both read.
    go.store(true, Relaxed);
    assert_eq!(receive(from, 233, have).await, Ok(()), "{}", new.log());
    eventually("the upstream to have read it all", || async {
        upstream_got.lock().unwrap().is_some()
    })
    .await;
    assert_eq!(upstream_got.lock().unwrap().take(), Some(Ok(())));
}

/// A client that sends without end and reads nothing while its proxy is
/// replaced, and then leaves: the connection ends when its client does.
/// And one whose upstream closes while the proxy is replaced is closed, by
/// whichever proxy has it. Neither hangs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_and_a_leaving_upstream_at_a_replacement_hang_nothing() {
    if !kernel_does_tls() {
        return;
    }
    let mut bed = bed(Duration::ZERO, 3, "").await;
    let mut flood = asked(bed.ports.https, tls13(&bed.root), b"").await;
    agreed(&mut flood).await;
    let (unread, mut to) = tokio::io::split(flood);
    let flooding = tokio::spawn(async move {
        let piece = vec![b'x'; 64 * 1024];
        while to.write_all(&piece).await.is_ok() {}
    });
    let mut open = Vec::new();
    for _ in 0..20 {
        open.push(bed.open().await);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let new = bed.proxy.replacement(&bed.config);
    // The upstream closes what it has as the new proxy comes.
    eventually("the new proxy to ask", || async {
        bed.proxy.log().contains("asks to take over")
    })
    .await;
    bed.upstream.leave.notify_waiters();
    for tls in open.iter_mut() {
        let closed = closes(tls, Duration::from_secs(5)).await;
        let logs = format!("{}\n{}", bed.proxy.log(), new.log());
        assert!(closed.is_some(), "open after its upstream left\n{logs}");
    }
    let left = bed.proxy.wait_exit(Duration::from_secs(30));
    assert!(left, "{}", bed.proxy.log());
    // The flood ends with its client, wherever it is by now.
    flooding.abort();
    let _ = flooding.await;
    drop(unread);
    eventually("nothing to be carried any more", || async {
        bed.ports.metric("porten_handover_websockets").await == 0
    })
    .await;
}

/// A new proxy that dies right after it has taken the connections. They
/// were its, and end with it: their clients see them closed at once, and
/// none hangs. The old proxy finishes as it would have.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_proxy_that_dies_with_the_connections_closes_them() {
    if !kernel_does_tls() {
        return;
    }
    let mut bed = bed(Duration::ZERO, 3, "").await;
    let mut open = Vec::new();
    for _ in 0..10 {
        open.push(bed.open().await);
    }
    let new = bed.proxy.replacement(&bed.config);
    eventually("the new proxy to take them", || async {
        new.log().contains("took 10 WebSockets")
    })
    .await;
    drop(new);
    for tls in open.iter_mut() {
        let closed = closes(tls, Duration::from_secs(5)).await;
        assert!(
            closed.is_some_and(|after| after < Duration::from_secs(2)),
            "{closed:?}"
        );
    }
    let left = bed.proxy.wait_exit(Duration::from_secs(30));
    assert!(left, "{}", bed.proxy.log());
}

/// What is not handed over is closed at its moment, as without the
/// setting: here the WebSockets of a proxy whose successor does not take
/// them, because the setting is off there. Each works until its moment in
/// the old proxy's grace period, loses nothing before it, and does not
/// hang.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_successor_without_the_setting_leaves_the_websockets_to_be_closed() {
    // Not where the whole suite is run with the setting on: there is no
    // proxy without it then.
    if !kernel_does_tls() || as_run("x") != "x" {
        return;
    }
    let mut bed = bed(Duration::ZERO, 3, "").await;
    let mut open = Vec::new();
    for _ in 0..10 {
        open.push(bed.open().await);
    }
    let without = bed.config.replace(" websocket_handover\n", "");
    let new = bed.proxy.replacement(&without);
    eventually("the new proxy to take over", || async {
        new.log().contains("took over")
    })
    .await;
    let began = Instant::now();
    let mut closed = Vec::new();
    for tls in open.iter_mut() {
        // Whatever is echoed is echoed whole, until the connection ends.
        // These bytes are no WebSocket frames ("u" has bits of unknown
        // extensions set), so the proxy follows none, and no close frame
        // comes in among them: the connection is cut. With bytes that read
        // as frames, the close frame would come instead of an echo, and the
        // end would show as other bytes than were sent.
        let mut ended = None;
        while ended.is_none() && began.elapsed() < Duration::from_secs(8) {
            match echoed(tls, b"until its moment").await {
                Ok(()) => tokio::time::sleep(Duration::from_millis(50)).await,
                Err(how) => ended = Some(how),
            }
        }
        let how = ended.expect("closed in the grace period");
        assert!(!how.ends_with("nothing"), "it hangs: {how}");
        closed.push(began.elapsed());
    }
    assert!(closed[9] < Duration::from_millis(4500), "{closed:?}");
    assert!(bed.proxy.wait_exit(Duration::from_secs(30)));
}

/// Not a test but a count, run by name: how often a client that sends a
/// first message together with its request is cut, served by Pingora as
/// without the setting, or carried and handed over.
///
/// `cargo test --test handover -- --ignored --nocapture how_often`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a count, not a test"]
async fn how_often_a_client_that_sends_with_its_request_is_cut() {
    if !kernel_does_tls() {
        return;
    }
    let bed = bed(Duration::ZERO, 3, "").await;
    println!("COUNT the proxy listens on {}", bed.ports.https);
    // Time for whoever runs this to slow that port down.
    if let Ok(wait) = std::env::var("HANDOVER_COUNT_WAIT") {
        let wait = wait.parse().unwrap_or(0);
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
    let stayed = "porten_handover_stayed_total{reason=\"sent_early\"}";
    let cut = "porten_handover_closed_total{reason=\"early_record\"}";
    for (size, in_one) in [
        (8 * 1024, true),
        (8 * 1024, false),
        (100, true),
        (100, false),
        (14 * 1024, false),
        (16 * 1024, false),
        (100_000, false),
    ] {
        let before = (bed.ports.metric(stayed).await, bed.ports.metric(cut).await);
        let (mut exact, mut lost) = (0, 0);
        for _ in 0..100 {
            let config = tls13(&bed.root);
            let https = bed.ports.https;
            let served = tokio::task::spawn_blocking(move || {
                let mut client = ByHand::connect(https, config);
                let asks = request("/chat", "internal.test");
                let early = vec![b'e'; size];
                let sent = match in_one {
                    true => client.records(&[asks.as_bytes(), &early[..]].concat()),
                    false => [client.records(asks.as_bytes()), client.records(&early)].concat(),
                };
                client.tcp.write_all(&sent).unwrap();
                let behind = client.agreed();
                let rest = size - behind.len();
                if client.read(|plain| plain.len() >= rest).is_err() {
                    return false;
                }
                let again = client.records(b"and again");
                client.tcp.write_all(&again).unwrap();
                client.read(|plain| plain.len() >= 9).is_ok()
            });
            match served.await.unwrap() {
                true => exact += 1,
                false => lost += 1,
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let stayed = bed.ports.metric(stayed).await - before.0;
        let cut = bed.ports.metric(cut).await - before.1;
        let how = match in_one {
            true => "in the request's TLS record",
            false => "in records of its own, same write",
        };
        println!(
            "COUNT {size} bytes {how}: of 100, {exact} answered exactly ({stayed} of them not to be handed over, {} to be), {lost} cut ({cut} counted as early_record)",
            exact - stayed
        );
    }
}

/// A WebSocket whose client says nothing after its upgrade, and only
/// listens to what its upstream sends, is handed over like any other:
/// one that was open for a while, whose TLS is in the kernel by then, and
/// one opened a moment before the replacement, whose TLS is moved for it.
/// What the upstream sends, a number after a number, arrives without one
/// missing, across the replacement and after the old proxy has left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_websocket_whose_client_only_listens_is_handed_over() {
    if !kernel_does_tls() {
        return;
    }
    // An upstream that agrees and then counts, fifty numbers a second.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut head, mut one) = (Vec::new(), [0u8; 1]);
                while !head.ends_with(b"\r\n\r\n") {
                    if conn.read_exact(&mut one).await.is_err() {
                        return;
                    }
                    head.push(one[0]);
                }
                if conn.write_all(AGREED).await.is_err() {
                    return;
                }
                let mut n = 0u32;
                while conn.write_all(&n.to_be_bytes()).await.is_ok() {
                    n += 1;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            });
        }
    });
    /// Reads what comes for `long` and holds it to the count: `next` is
    /// the number expected, `part` what has come of it.
    async fn counted(
        tls: &mut Tls,
        long: Duration,
        next: &mut u32,
        part: &mut Vec<u8>,
    ) -> Result<(), String> {
        let until = Instant::now() + long;
        let mut some = [0u8; 4096];
        while Instant::now() < until {
            let left = until.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, tls.read(&mut some)).await {
                Err(_) => break,
                Ok(Ok(0)) => return Err(format!("closed at {next}")),
                Ok(Err(e)) => return Err(format!("closed at {next}: {e}")),
                Ok(Ok(n)) => part.extend_from_slice(&some[..n]),
            }
            while part.len() >= 4 {
                let got = u32::from_be_bytes([part[0], part[1], part[2], part[3]]);
                if got != *next {
                    return Err(format!("{got} came where {next} was expected"));
                }
                *next += 1;
                part.drain(..4);
            }
        }
        Ok(())
    }
    let ports = Ports::free();
    let config = ports.config(&format!(":{port}"), 2, "");
    let dir = tempfile::tempdir().unwrap();
    let mut old = Proxy::start_in(dir, &config, ports.https, &[]);
    let (_, root) = old.cli(&["root-cert"]);
    let mut open = Vec::new();
    for _ in 0..5 {
        let mut tls = asked(ports.https, tls13(&root), b"").await;
        let part = agreed(&mut tls).await;
        open.push((tls, 0u32, part));
    }
    // Long enough for their TLS to be in the kernel.
    for (tls, next, part) in open.iter_mut() {
        assert_eq!(
            counted(tls, Duration::from_millis(300), next, part).await,
            Ok(())
        );
    }
    assert_eq!(ports.metric("porten_handover_websockets").await, 5);
    // And five that are a moment old when the proxy is replaced.
    for _ in 0..5 {
        let mut tls = asked(ports.https, tls13(&root), b"").await;
        let part = agreed(&mut tls).await;
        open.push((tls, 0u32, part));
    }
    let new = old.replacement(&config);
    eventually("the new proxy to take them", || async {
        new.log().contains("took 10 WebSockets")
    })
    .await;
    for (tls, next, part) in open.iter_mut() {
        let came = counted(tls, Duration::from_millis(100), next, part).await;
        assert_eq!(came, Ok(()), "{}\n{}", old.log(), new.log());
    }
    assert!(old.wait_exit(Duration::from_secs(30)), "{}", old.log());
    for (tls, next, part) in open.iter_mut() {
        let came = counted(tls, Duration::from_millis(300), next, part).await;
        assert_eq!(came, Ok(()), "{}", new.log());
        assert!(*next > 50, "{next} numbers came");
    }
    assert_eq!(
        ports
            .metric("porten_handover_total{direction=\"taken\"}")
            .await,
        10
    );
    assert_eq!(ports.metric("porten_handover_websockets").await, 10);
    let stayed = "porten_handover_stayed_total{reason=\"sent_early\"}";
    assert_eq!(ports.metric(stayed).await, 0);
}

/// How many sockets a process holds open.
fn sockets_of_process(process: u32) -> usize {
    let files = std::fs::read_dir(format!("/proc/{process}/fd")).unwrap();
    let is_socket = |file: std::io::Result<std::fs::DirEntry>| {
        let link = std::fs::read_link(file.ok()?.path()).ok()?;
        link.to_string_lossy().starts_with("socket:").then_some(())
    };
    files.filter_map(is_socket).count()
}

/// A proxy that the running one starts to replace itself (`porten
/// upgrade`) has each WebSocket once: what its predecessor took from the
/// one before is not inherited as well. Upgrade after upgrade, the
/// sockets a proxy holds stay as many, and the WebSockets go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_started_by_the_one_before_it_holds_each_websocket_once() {
    if !kernel_does_tls() {
        return;
    }
    let bed = bed(Duration::ZERO, 1, "").await;
    let mut open = Vec::new();
    for _ in 0..30 {
        open.push(bed.open().await);
    }
    let mut held = Vec::new();
    for round in 1..=4 {
        let (ok, answer) = bed.proxy.cli(&["upgrade"]);
        assert!(
            ok && answer.contains("has taken over"),
            "upgrade {round}: {answer}"
        );
        let new = answer
            .split("process ")
            .nth(1)
            .and_then(|rest| rest.split(' ').next());
        let new: u32 = new.and_then(|n| n.parse().ok()).expect("its process");
        for tls in open.iter_mut() {
            let said = format!("after upgrade {round}");
            assert_eq!(echoed(tls, said.as_bytes()).await, Ok(()));
        }
        // When the one before has left, and with it what it still held.
        tokio::time::sleep(Duration::from_millis(2500)).await;
        held.push(sockets_of_process(new));
    }
    // Thirty WebSockets are sixty sockets; inherited once more with each
    // upgrade, they would be sixty more each time.
    assert!(held[0] >= 60, "{held:?}");
    assert!(
        held[3] < held[0] + 20,
        "sockets held after each upgrade: {held:?}"
    );
    let last = bed.ports.metric("porten_handover_websockets").await;
    assert_eq!(last, 30);
}

/// What reaches the upstream of a WebSocket, and what its client is
/// answered, is the same with the setting as without it, byte for byte:
/// for the request as browsers send it, with headers that are for one
/// connection only, and with headers in which a client says who it is.
/// And a request that asks for more than a plain upgrade is not answered
/// here at all: one that has `Connection` name a header, and one that
/// asks for another protocol, such as HTTP/2 in clear, which the upstream
/// is not even told of.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_upstream_is_asked_the_same_with_the_setting_as_without() {
    // Not where the whole suite is run with the setting on: there is no
    // proxy without it then.
    if !kernel_does_tls() || as_run("x") != "x" {
        return;
    }
    let with = bed(Duration::ZERO, 2, "").await;
    let other = Ports::free();
    let config = with.config.replace(" websocket_handover\n", "");
    let config = config
        .replace(&with.ports.https.to_string(), &other.https.to_string())
        .replace(&with.ports.http.to_string(), &other.http.to_string())
        .replace(&with.ports.admin.to_string(), &other.admin.to_string());
    let without = Proxy::start(&config, other.https);
    let (_, root) = without.cli(&["root-cert"]);
    let ask = |more: &str, upgrade: &str, connection: &str| {
        format!(
            "GET /chat?room=1 HTTP/1.1\r\nHost: internal.test\r\nUser-Agent: test\r\n{more}Connection: {connection}\r\nUpgrade: {upgrade}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nOrigin: https://internal.test\r\n\r\n"
        )
    };
    let requests = [
        ask("", "websocket", "Upgrade"),
        ask("", "WebSocket", "keep-alive, Upgrade"),
        ask(
            "Keep-Alive: timeout=5\r\nTE: trailers\r\nProxy-Authorization: Basic eDp5\r\nProxy-Connection: keep-alive\r\n",
            "websocket",
            "upgrade",
        ),
        ask(
            "X-Forwarded-For: 192.0.2.1\r\nX-Real-IP: 192.0.2.1\r\nForwarded: for=192.0.2.1\r\nCookie: a=b\r\nSec-WebSocket-Protocol: chat\r\n",
            "websocket",
            "Upgrade",
        ),
        // Not plain upgrades: left to Pingora with the setting too.
        ask("X-Secret: 1\r\n", "websocket", "Upgrade, X-Secret"),
        ask(
            "HTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n",
            "h2c",
            "Upgrade, HTTP2-Settings",
        ),
        ask("Content-Length: 0\r\n", "websocket", "Upgrade"),
    ];
    for (n, request) in requests.iter().enumerate() {
        let mut answers = Vec::new();
        for (https, root) in [(with.ports.https, &with.root), (other.https, &root)] {
            let tcp = TcpStream::connect(("127.0.0.1", https)).await.unwrap();
            let name = ServerName::try_from("internal.test").unwrap();
            let connector = tokio_rustls::TlsConnector::from(tls13(root));
            let mut tls = connector.connect(name, tcp).await.unwrap();
            tls.write_all(request.as_bytes()).await.unwrap();
            let mut got = Vec::new();
            let mut some = [0u8; 4096];
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                let read = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut some));
                match read.await.expect("an answer") {
                    Ok(n) if n > 0 => got.extend_from_slice(&some[..n]),
                    _ => break,
                }
            }
            let end = got
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map_or(got.len(), |at| at + 4);
            // The value of a date is left out, as two answers can have
            // their dates a second apart; that there is one, and where, is
            // still compared.
            let answer = String::from_utf8_lossy(&got[..end]);
            let answer: String = answer
                .split_inclusive("\r\n")
                .map(
                    |line| match line.to_ascii_lowercase().starts_with("date:") {
                        true => "Date: -\r\n",
                        false => line,
                    },
                )
                .collect();
            answers.push(answer);
        }
        assert_eq!(answers[0], answers[1], "the answer to request {n}");
        let heads = std::mem::take(&mut *with.upstream.heads.lock().unwrap());
        assert_eq!(heads.len(), 2, "request {n}: {heads:?}");
        assert_eq!(
            heads[0], heads[1],
            "what the upstream was sent for request {n}"
        );
        let sent = heads[0].to_ascii_lowercase();
        match n {
            0..=3 => assert!(answers[0].starts_with("HTTP/1.1 101 "), "{}", answers[0]),
            4 => assert!(!sent.contains("x-secret"), "{sent}"),
            5 => assert!(
                !sent.contains("upgrade") && !sent.contains("http2-settings"),
                "{sent}"
            ),
            _ => {}
        }
    }
    // Four were answered here, and three left to Pingora.
    let stayed = "porten_handover_stayed_total{reason=\"request\"}";
    assert_eq!(with.ports.metric(stayed).await, 3);
    assert_eq!(
        with.ports
            .metric("porten_handover_total{direction=\"given\"}")
            .await,
        0
    );
}

/// Run by name, since it takes minutes: an upstream sends without end to
/// a client that reads, over TLS 1.3 with AES-GCM, until the key that the
/// kernel encrypts with has been used for as many records as rustls
/// allows one, 2^24. The proxy closes the connection just before, without
/// a reset, says why in the log and counts it.
///
/// `cargo test --test handover -- --ignored the_key`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "256 GiB through the proxy"]
async fn the_key_of_a_carried_connection_is_used_to_its_limit_and_no_further() {
    if !kernel_does_tls() {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut one = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if conn.read_exact(&mut one).await.is_err() {
                        return;
                    }
                    head.push(one[0]);
                }
                let _ = conn.write_all(AGREED).await;
                let piece = vec![b'k'; 64 * 1024];
                while conn.write_all(&piece).await.is_ok() {}
            });
        }
    });
    let ports = Ports::free();
    let proxy = Proxy::start(
        &ports.config(&format!(":{port}"), 2, "  timeout 600\n"),
        ports.https,
    );
    let (_, root) = proxy.cli(&["root-cert"]);
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384;
    let config = client_config(&root, &[&rustls::version::TLS13], Some(suite));
    let mut tls = asked(ports.https, config, b"").await;
    let have = agreed(&mut tls).await;
    let began = Instant::now();
    let mut got = have.len() as u64;
    let mut some = vec![0u8; 256 * 1024];
    let how = loop {
        match tokio::time::timeout(Duration::from_secs(30), tls.read(&mut some)).await {
            Ok(Ok(0)) => break "the end".to_string(),
            Ok(Ok(n)) => got += n as u64,
            Ok(Err(e)) => break format!("{:?}", e.kind()),
            Err(_) => break "nothing for 30 s".to_string(),
        }
    };
    // 2^24 records, of 16 KiB at the most: one for each write to the
    // kernel, and what a read from the upstream brought is not always a
    // whole 16 KiB.
    let most = (1u64 << 24) * 16 * 1024;
    println!(
        "KEY closed after {got} bytes ({:.1} GiB, {} records of 16 KiB, {} short of 2^24) in {:?}: {how}",
        got as f64 / (1u64 << 30) as f64,
        got / (16 * 1024),
        (most - got) / (16 * 1024),
        began.elapsed()
    );
    assert!(got <= most && got > most / 10 * 9, "{got} of {most}");
    // Without a reset, and without TLS's own word for the end.
    assert!(how == "the end" || how == "UnexpectedEof", "{how}");
    let limit = "porten_handover_closed_total{reason=\"key_limit\"}";
    assert_eq!(ports.metric(limit).await, 1);
    eventually("the line that says it", || async {
        (proxy.log()).contains("its TLS key has encrypted as much as its cipher allows")
    })
    .await;
}

/// What an upstream over TLS of these tests does once a request has come.
#[derive(Clone, Copy, PartialEq)]
enum Then {
    /// What `echoes` does.
    Echoes,
    /// Agrees, and greets the client at once: in the record of its answer
    /// with more than a read of the answer takes, and then with a record
    /// of which the first bytes are sent, and the rest a moment later.
    Greets,
    /// Agrees, sends back the first thing it is sent, and then renews its
    /// keys and says something under the new one.
    Renews,
}

/// What the greeting upstream says behind its answer, and then.
const FIRST: &[u8] = &[b'1'; 12 * 1024];
const SECOND: &[u8] = b"and this came in a record that was on its way";

/// An upstream over TLS that agrees to upgrades, with this version of TLS
/// and cipher, and does `then`. Returns its port, what it saw, and the file
/// of its authority.
async fn tls_upstream(
    version: &'static rustls::SupportedProtocolVersion,
    suite: rustls::SupportedCipherSuite,
    then: Then,
) -> (u16, Upstream, tempfile::TempPath) {
    let (config, trusted) = upstream_tls_config(version, suite);
    let (port, upstream) = serve_tls(config, then).await;
    (port, upstream, trusted)
}

/// An upstream that speaks TLS with `config`, agrees to upgrades and does
/// `then`. Returns its port and what it saw.
async fn serve_tls(config: Arc<rustls::ServerConfig>, then: Then) -> (u16, Upstream) {
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let upstream = Upstream::default();
    let all = upstream.clone();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            let (acceptor, upstream) = (acceptor.clone(), all.clone());
            tokio::spawn(async move {
                let _ = conn.set_nodelay(true);
                let Ok(tls) = acceptor.accept(conn).await else {
                    return;
                };
                match then {
                    Then::Echoes => echoes(tls, upstream, Duration::ZERO).await,
                    Then::Greets => greets(tls, upstream).await,
                    Then::Renews => renews(tls, upstream).await,
                }
            });
        }
    });
    (port, upstream)
}

/// An upstream over TLS 1.3 that asks for a certificate from an authority
/// of its own, and agrees to upgrades and echoes. With the file of the
/// authority of its own certificate, and the files of a certificate that
/// it takes, with its key.
async fn tls_upstream_that_asks() -> (
    u16,
    Upstream,
    tempfile::TempPath,
    [tempfile::NamedTempFile; 2],
) {
    use std::io::Write;
    let (trusted, certificate, key) = upstream_identity();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let authority_key = rcgen::KeyPair::generate().unwrap();
    let authority = params.self_signed(&authority_key).unwrap();
    let issuer = rcgen::Issuer::new(params, authority_key);
    let shown_key = rcgen::KeyPair::generate().unwrap();
    let shown = rcgen::CertificateParams::new(vec!["proxy.internal".to_string()])
        .unwrap()
        .signed_by(&shown_key, &issuer)
        .unwrap();
    let mut files = [(); 2].map(|()| tempfile::NamedTempFile::new().unwrap());
    files[0].write_all(shown.pem().as_bytes()).unwrap();
    files[1]
        .write_all(shown_key.serialize_pem().as_bytes())
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(authority.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let asks = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(asks)
        .with_single_cert(vec![certificate], key)
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let (port, upstream) = serve_tls(Arc::new(config), Then::Echoes).await;
    (port, upstream, trusted, files)
}

type UpstreamTls = tokio_rustls::server::TlsStream<TcpStream>;

async fn greets(mut tls: UpstreamTls, upstream: Upstream) {
    if head_of(&mut tls).await.is_none() {
        return;
    }
    // One write, one record: the answer and what is behind it.
    let said = [AGREED, FIRST].concat();
    if tls.write_all(&said).await.is_err() || tls.flush().await.is_err() {
        return;
    }
    // A record made by hand, and sent in two parts.
    let (socket, session) = tls.get_mut();
    session.writer().write_all(SECOND).unwrap();
    let mut record = Vec::new();
    while session.wants_write() {
        session.write_tls(&mut record).unwrap();
    }
    let _ = socket.write_all(&record[..10]).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = socket.write_all(&record[10..]).await;
    echoes_on(&mut tls, &upstream).await;
}

async fn renews(mut tls: UpstreamTls, upstream: Upstream) {
    if head_of(&mut tls).await.is_none() {
        return;
    }
    if tls.write_all(AGREED).await.is_err() || tls.flush().await.is_err() {
        return;
    }
    let mut some = [0u8; 4096];
    let Ok(n) = tls.read(&mut some).await else {
        return;
    };
    let _ = tls.write_all(&some[..n]).await;
    let _ = tls.flush().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    tls.get_mut().1.refresh_traffic_keys().unwrap();
    let _ = tls.write_all(b"under a new key").await;
    let _ = tls.flush().await;
    echoes_on(&mut tls, &upstream).await;
}

/// A proxy in front of an upstream over TLS that it trusts.
async fn tls_bed(
    version: &'static rustls::SupportedProtocolVersion,
    suite: rustls::SupportedCipherSuite,
    then: Then,
    grace: u64,
) -> Bed {
    let (port, upstream, trusted) = tls_upstream(version, suite, then).await;
    let ports = Ports::free();
    let config = ports.config(&format!("https://127.0.0.1:{port}"), grace, "");
    let binary = std::path::PathBuf::from(env!("CARGO_BIN_EXE_porten"));
    let dir = tempfile::tempdir().unwrap();
    let environment = [("SSL_CERT_FILE", trusted.to_str().unwrap())];
    let proxy = Proxy::start_as_program(binary, dir, &config, ports.https, &environment);
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    Bed {
        ports,
        config,
        proxy,
        root,
        upstream,
        trusted: Some(trusted),
    }
}

impl Bed {
    /// A WebSocket without TLS, opened and agreed to.
    async fn open_plain(&self) -> (TcpStream, Vec<u8>) {
        let mut plain = TcpStream::connect(("127.0.0.1", self.ports.http))
            .await
            .unwrap();
        let asks = request("/chat", "plain.test");
        plain.write_all(asks.as_bytes()).await.unwrap();
        let behind = agreed(&mut plain).await;
        (plain, behind)
    }
}

/// A WebSocket whose upstream is reached over TLS goes on with the proxy
/// that takes over, as one whose upstream is not: the upstream's TLS is in
/// the kernel too, with each cipher an upstream may choose, of TLS 1.3 and
/// of TLS 1.2; and with a client over TLS as with one without. The upstream
/// sees one connection for each, from the first proxy to the last.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_websocket_to_an_upstream_over_tls_goes_to_the_proxy_that_takes_over() {
    if !kernel_does_tls() {
        return;
    }
    use rustls::crypto::ring::cipher_suite as suites;
    let tls12 = &rustls::version::TLS12;
    let tls13 = &rustls::version::TLS13;
    for (version, suite) in [
        (tls13, suites::TLS13_AES_128_GCM_SHA256),
        (tls13, suites::TLS13_AES_256_GCM_SHA384),
        (tls13, suites::TLS13_CHACHA20_POLY1305_SHA256),
        // The upstream's certificate is of the kind these are for.
        (tls12, suites::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256),
        (tls12, suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384),
        (tls12, suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256),
    ] {
        let mut bed = tls_bed(version, suite, Then::Echoes, 2).await;
        let mut tls = bed.open().await;
        let (mut plain, behind) = bed.open_plain().await;
        assert!(behind.is_empty());
        assert_eq!(echoed(&mut tls, b"before").await, Ok(()), "{suite:?}");
        assert_eq!(echoed(&mut plain, b"before").await, Ok(()), "{suite:?}");
        assert_eq!(
            bed.ports.metric("porten_handover_websockets").await,
            2,
            "{suite:?}"
        );
        let stayed = "porten_handover_stayed_total{reason=\"upstream_tls\"}";
        assert_eq!(bed.ports.metric(stayed).await, 0, "{suite:?}");

        let new = bed.replace().await;
        for round in 0..3 {
            let said = format!("round {round} ").repeat(2000);
            for mut end in [&mut tls as &mut dyn Duplex, &mut plain] {
                let came = echoed(&mut end, said.as_bytes()).await;
                assert_eq!(
                    came,
                    Ok(()),
                    "{suite:?}\n{}\n{}",
                    bed.proxy.log(),
                    new.log()
                );
            }
            if round == 1 {
                let left = bed.proxy.wait_exit(Duration::from_secs(30));
                assert!(left, "{}", bed.proxy.log());
            }
        }
        assert!(new.log().contains("took 2 WebSockets"), "{}", new.log());
        // One upgrade each, from the first proxy to the last.
        assert_eq!(bed.upstream.heads.lock().unwrap().len(), 2, "{suite:?}");
        drop((tls, plain));
        eventually("the lines of the requests", || async {
            new.log().matches("handed_over=1").count() == 2
        })
        .await;
        let log = new.log();
        assert!(!log.contains("error="), "{log}");
    }
}

/// A WebSocket to an upstream that a `tls` block says how to speak to goes
/// on with the proxy that takes over as well, with nothing that the system
/// trusts: the authority that the block names, a certificate that the
/// proxy shows to an upstream that asks for one, and no check at all with
/// `verify off`, are taken up for its TLS as Pingora takes them up for
/// requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_websocket_to_an_upstream_with_a_tls_block_goes_to_the_proxy_that_takes_over() {
    if !kernel_does_tls() {
        return;
    }
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
    for block in ["ca", "client_cert", "verify off"] {
        // For a certificate of the proxy's, an upstream that will not go on
        // without one.
        let (port, upstream, trusted, files) = match block {
            "client_cert" => {
                let (port, upstream, trusted, files) = tls_upstream_that_asks().await;
                (port, upstream, trusted, Some(files))
            }
            _ => {
                let (port, upstream, trusted) =
                    tls_upstream(&rustls::version::TLS13, suite, Then::Echoes).await;
                (port, upstream, trusted, None)
            }
        };
        let ca = trusted.to_str().unwrap();
        let settings = match (block, &files) {
            ("client_cert", Some([cert, key])) => format!(
                "   ca {ca}\n   client_cert {} {}\n",
                cert.path().display(),
                key.path().display()
            ),
            ("ca", _) => format!("   ca {ca}\n"),
            _ => "   verify off\n".to_string(),
        };
        let ports = Ports::free();
        let upstreams = format!("https://127.0.0.1:{port}");
        let config = ports.config(&upstreams, 2, &format!("  tls {{\n{settings}  }}\n"));
        let binary = std::path::PathBuf::from(env!("CARGO_BIN_EXE_porten"));
        let dir = tempfile::tempdir().unwrap();
        let proxy = Proxy::start_as_program(binary, dir, &config, ports.https, &[]);
        let (ok, root) = proxy.cli(&["root-cert"]);
        assert!(ok, "{root}");
        let mut bed = Bed {
            ports,
            config,
            proxy,
            root,
            upstream,
            trusted: Some(trusted),
        };
        let mut tls = bed.open().await;
        assert_eq!(echoed(&mut tls, b"before").await, Ok(()), "{block}");
        let stayed = "porten_handover_stayed_total{reason=\"upstream_tls\"}";
        assert_eq!(bed.ports.metric(stayed).await, 0, "{block}");
        let open = bed.ports.metric("porten_handover_websockets").await;
        assert_eq!(open, 1, "{block}");

        let new = bed.replace().await;
        let said = "after ".repeat(2000);
        let came = echoed(&mut tls, said.as_bytes()).await;
        assert_eq!(came, Ok(()), "{block}\n{}\n{}", bed.proxy.log(), new.log());
        let left = bed.proxy.wait_exit(Duration::from_secs(30));
        assert!(left, "{block}\n{}", bed.proxy.log());
        let came = echoed(&mut tls, b"with the first one gone").await;
        assert_eq!(came, Ok(()), "{block}\n{}", new.log());
        assert!(
            new.log().contains("took 1 WebSocket"),
            "{block}\n{}",
            new.log()
        );
        // One upgrade, from the first proxy to the last.
        assert_eq!(bed.upstream.heads.lock().unwrap().len(), 1, "{block}");
    }
}

/// What a test may read from and write to, either way.
trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> Duplex for S {}

/// What the upstream said with its answer, in the same record, comes to
/// the client whole, however little of it the exchange read: what rustls
/// still held is taken from it as its TLS goes into the kernel. And a
/// record that was half on its way then is put together by the kernel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_upstream_over_tls_says_with_its_answer_reaches_the_client_whole() {
    if !kernel_does_tls() {
        return;
    }
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
    let bed = tls_bed(&rustls::version::TLS13, suite, Then::Greets, 2).await;
    let mut open = Vec::new();
    for over_tls in [true, false] {
        let mut end: Box<dyn Duplex> = match over_tls {
            true => {
                let mut tls = asked(bed.ports.https, tls13(&bed.root), b"").await;
                let behind = agreed(&mut tls).await;
                let said = [FIRST, SECOND].concat();
                assert_eq!(back(&mut tls, &said, behind).await, Ok(()));
                Box::new(tls)
            }
            false => {
                let (mut plain, behind) = bed.open_plain().await;
                let said = [FIRST, SECOND].concat();
                assert_eq!(back(&mut plain, &said, behind).await, Ok(()));
                Box::new(plain)
            }
        };
        assert_eq!(echoed(&mut end, b"and on").await, Ok(()));
        open.push(end);
    }
    assert_eq!(bed.ports.metric("porten_handover_websockets").await, 2);
    let stayed = "porten_handover_stayed_total{reason=\"upstream_tls\"}";
    assert_eq!(bed.ports.metric(stayed).await, 0);
}

/// An upstream that renews its keys is cut at that moment, as a client
/// that does: neither the kernel here nor the proxy that would take the
/// connection over can follow it. Its client is told that this is the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstream_over_tls_that_renews_its_keys_is_closed_at_that_moment() {
    if !kernel_does_tls() {
        return;
    }
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384;
    let bed = tls_bed(&rustls::version::TLS13, suite, Then::Renews, 2).await;
    let mut tls = bed.open().await;
    assert_eq!(echoed(&mut tls, b"before").await, Ok(()));
    let ended = closes(&mut tls, Duration::from_secs(10)).await;
    assert!(ended.is_some(), "still open");
    let renewed = "porten_handover_closed_total{reason=\"key_update\"}";
    assert_eq!(bed.ports.metric(renewed).await, 1);
    eventually("the line that says it", || async {
        (bed.proxy.log()).contains("its upstream renews its TLS keys")
    })
    .await;
}

/// An upstream whose certificate is not from an authority the proxy trusts
/// is not spoken to, and the client is answered as without the setting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstream_over_tls_that_is_not_trusted_is_not_spoken_to() {
    if !kernel_does_tls() {
        return;
    }
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
    let (port, upstream, _trusted) =
        tls_upstream(&rustls::version::TLS13, suite, Then::Echoes).await;
    // Another authority than the upstream's.
    let (other, _, _) = upstream_identity();
    let ports = Ports::free();
    let config = ports.config(&format!("https://127.0.0.1:{port}"), 2, "");
    let binary = std::path::PathBuf::from(env!("CARGO_BIN_EXE_porten"));
    let environment = [("SSL_CERT_FILE", other.to_str().unwrap())];
    let dir = tempfile::tempdir().unwrap();
    let proxy = Proxy::start_as_program(binary, dir, &config, ports.https, &environment);
    let mut plain = TcpStream::connect(("127.0.0.1", ports.http)).await.unwrap();
    plain
        .write_all(request("/chat", "plain.test").as_bytes())
        .await
        .unwrap();
    assert_eq!(answered(&mut plain).await, Err(502), "{}", proxy.log());
    assert!(upstream.heads.lock().unwrap().is_empty());
    assert_eq!(ports.metric("porten_handover_websockets").await, 0);
}
