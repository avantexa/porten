//! This build takes over from the last release, and the last release takes
//! over from this build: the next upgrade a user makes, and the way back
//! from it. The hand-over is worth what that moment is worth, and it comes
//! between two versions, never two of the same.
//!
//! The last release is the binary in `PORTEN_LAST_RELEASE`. CI takes it from
//! main's image as it is when a branch is tested (`.forgejo/last-release.sh`),
//! which for main itself is the one before. Each way, on one machine and as
//! two pods that say their names, as on Kubernetes: with requests coming in
//! all the while, a client banned before, and WebSockets open, over TLS
//! where the kernel does it.
//!
//! A change that is not to hand over with the last release, on purpose, has
//! the step that runs this in `.forgejo/workflows/ci.yml` say so.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

use common::*;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The binary of the last release.
fn last_release() -> PathBuf {
    let Some(path) = std::env::var_os("PORTEN_LAST_RELEASE") else {
        panic!("PORTEN_LAST_RELEASE is not set: it names the binary of the last release");
    };
    let path = PathBuf::from(path);
    assert!(path.is_file(), "{} is not there", path.display());
    path
}

fn this_build() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_porten"))
}

/// Whether this machine's kernel does TLS, which WebSockets over TLS need
/// to be handed over.
fn kernel_does_tls() -> bool {
    Path::new("/proc/net/tls_stat").exists()
}

const AGREED: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";

/// An upstream that agrees to every upgrade and sends back what it is sent.
async fn websocket_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            tokio::spawn(echoes(conn));
        }
    });
    port
}

/// The same over TLS, with a certificate from an authority of the tests'
/// own, whose file the proxies are told to trust.
async fn websocket_echo_over_tls() -> (u16, tempfile::TempPath) {
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
    let (config, trusted) = upstream_tls_config(&rustls::version::TLS13, suite);
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(conn).await {
                    echoes(tls).await;
                }
            });
        }
    });
    (port, trusted)
}

/// What the upstreams of WebSockets do on a connection.
async fn echoes<S: AsyncRead + AsyncWrite + Unpin>(mut conn: S) {
    let mut head = Vec::new();
    let mut some = [0u8; 16384];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match conn.read(&mut some).await {
            Ok(n) if n > 0 => head.extend_from_slice(&some[..n]),
            _ => return,
        }
    }
    if conn.write_all(AGREED).await.is_err() || conn.flush().await.is_err() {
        return;
    }
    while let Ok(n) = conn.read(&mut some).await {
        if n == 0 || conn.write_all(&some[..n]).await.is_err() || conn.flush().await.is_err() {
            return;
        }
    }
}

struct Ports {
    http: u16,
    https: u16,
    admin: u16,
}

/// What both run: WebSockets with and without TLS, one to an upstream
/// over TLS, and requests to `upstream`, where clients are banned after
/// three refusals.
fn config(ports: &Ports, websockets: (u16, u16), upstream: u16) -> String {
    let Ports { http, https, admin } = ports;
    let (websockets, tls_upstream) = websockets;
    format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n admin 127.0.0.1:{admin}\n grace_period 5\n websocket_handover\n http3\n trusted_proxies 127.0.0.1\n}}\n\
         internal.test {{\n tls internal\n reverse_proxy :{websockets}\n}}\n\
         http://plain.test {{\n reverse_proxy :{websockets}\n}}\n\
         http://tls-upstream.test {{\n reverse_proxy https://127.0.0.1:{tls_upstream}\n}}\n\
         h3.test {{\n tls internal\n reverse_proxy :{upstream}\n}}\n\
         http://x.test {{\n ban for 10m after 3 failures\n deny /forbidden/* 0.0.0.0/0\n reverse_proxy :{upstream}\n}}\n"
    )
}

/// The status of a request from `client`, as a proxy in front would say.
async fn status_for(port: u16, client: &str, path: &str) -> u16 {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: x.test\r\nX-Forwarded-For: {client}\r\nConnection: close\r\n\r\n"
    );
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = conn.read_to_end(&mut answer).await;
    let answer = String::from_utf8_lossy(&answer);
    answer
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// One request on a connection of its own: which upstream answered it, or
/// what went wrong.
async fn ask(port: u16) -> Result<String, String> {
    let asked = async {
        let mut conn = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|e| format!("connect: {e}"))?;
        let request = "GET / HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n";
        conn.write_all(request.as_bytes())
            .await
            .map_err(|e| format!("write: {e}"))?;
        let mut answer = Vec::new();
        conn.read_to_end(&mut answer)
            .await
            .map_err(|e| format!("read: {e}"))?;
        let answer = String::from_utf8_lossy(&answer);
        if !answer.starts_with("HTTP/1.1 200 ") {
            return Err(format!("answered {:?}", answer.lines().next()));
        }
        let body = answer.split_once("\r\n\r\n").map_or("", |(_, body)| body);
        Ok(body.lines().next().unwrap_or("").to_string())
    };
    match tokio::time::timeout(Duration::from_secs(8), asked).await {
        Ok(answer) => answer,
        Err(_) => Err("no answer in 8 s".to_string()),
    }
}

/// Waits until what answers on `port` is the proxy that passes requests to
/// `upstream`, the new one: a proxy takes seconds to start where many start
/// at once. One that ends instead has said why.
async fn answers(port: u16, upstream: &str, old: &Proxy, new: &mut Replacement) {
    let started = Instant::now();
    while ask(port).await.as_deref() != Ok(upstream) {
        if let Some(well) = new.wait_exit(Duration::from_millis(1)) {
            let how = if well { "well" } else { "failing" };
            panic!(
                "the new one ended ({how}) instead of serving:\n{}",
                logs(old, new)
            );
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "no answer from \"{upstream}\" within a minute:\n{}",
            logs(old, new)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

type Tls = tokio_rustls::client::TlsStream<TcpStream>;

const UPGRADE: &str = "GET /chat HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";

/// Asks `stream` for the upgrade to a WebSocket, and waits for the answer.
async fn upgraded<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, host: &str) {
    let asks = UPGRADE.replace("{host}", host);
    stream.write_all(asks.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut got = Vec::new();
    let mut some = [0u8; 4096];
    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut some))
            .await
            .expect("an answer to the upgrade")
            .unwrap();
        assert!(n > 0, "closed before the upgrade was answered");
        got.extend_from_slice(&some[..n]);
    }
    assert!(got.starts_with(b"HTTP/1.1 101 "), "{got:?}");
}

async fn over_tls(port: u16, root: &str) -> Tls {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(root.as_bytes()).unwrap())
        .unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = ServerName::try_from("internal.test").unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let mut tls = connector.connect(name, tcp).await.unwrap();
    upgraded(&mut tls, "internal.test").await;
    tls
}

/// Which upstream answered one request over HTTP/3, on a connection of its
/// own.
async fn over_http3(port: u16, root: &str) -> Result<String, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(root.as_bytes()).unwrap())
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
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let asked = async {
        let connecting = endpoint.connect(([127, 0, 0, 1], port).into(), "h3.test");
        let quic = connecting
            .map_err(|e| e.to_string())?
            .await
            .map_err(|e| e.to_string())?;
        let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(quic))
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let url = format!("https://h3.test:{port}/");
        let request = http::Request::get(url).body(()).unwrap();
        let mut stream = sender
            .send_request(request)
            .await
            .map_err(|e| e.to_string())?;
        stream.finish().await.map_err(|e| e.to_string())?;
        let head = stream.recv_response().await.map_err(|e| e.to_string())?;
        let mut body = Vec::new();
        while let Some(mut piece) = stream.recv_data().await.map_err(|e| e.to_string())? {
            use bytes::Buf;
            body.extend_from_slice(&piece.copy_to_bytes(piece.remaining()));
        }
        let body = String::from_utf8_lossy(&body);
        match head.status().as_u16() {
            200 => Ok(body.lines().next().unwrap_or("").to_string()),
            status => Err(format!("answered {status}")),
        }
    };
    match tokio::time::timeout(Duration::from_secs(8), asked).await {
        Ok(answered) => answered,
        Err(_) => Err("no answer over HTTP/3 in 8 s".to_string()),
    }
}

async fn plain(port: u16, host: &str) -> TcpStream {
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    upgraded(&mut tcp, host).await;
    tcp
}

/// Sends `said` and expects it back.
async fn echoed<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    said: &[u8],
) -> Result<(), String> {
    stream
        .write_all(said)
        .await
        .map_err(|e| format!("could not be sent: {e}"))?;
    let _ = stream.flush().await;
    let mut have = Vec::new();
    let mut some = [0u8; 4096];
    while have.len() < said.len() {
        match tokio::time::timeout(Duration::from_secs(8), stream.read(&mut some)).await {
            Err(_) => {
                return Err(format!(
                    "{} of {} bytes, then nothing",
                    have.len(),
                    said.len()
                ));
            }
            Ok(Ok(0)) => {
                return Err(format!(
                    "{} of {} bytes, then the end",
                    have.len(),
                    said.len()
                ));
            }
            Ok(Err(e)) => return Err(format!("{} of {} bytes, then: {e}", have.len(), said.len())),
            Ok(Ok(n)) => have.extend_from_slice(&some[..n]),
        }
    }
    match have == said {
        true => Ok(()),
        false => Err("other bytes than were sent".to_string()),
    }
}

/// What the two logged.
fn logs(old: &Proxy, new: &Replacement) -> String {
    format!("the old one:\n{}\nthe new one:\n{}", old.log(), new.log())
}

/// The proxy of `from` runs, and one of `to` takes over from it: as two
/// pods, if `pods`. Nobody who asks meanwhile goes unanswered, a client
/// banned before stays banned, and the WebSockets that were open go on
/// with the new one once the old one has left. Where WebSockets are handed
/// over at all: on Linux, and over TLS where the kernel does TLS.
async fn hand_over(from: &Path, to: &Path, pods: bool) {
    let (before, after) = (
        Upstream::start("before").await,
        Upstream::start("after").await,
    );
    let websockets = websocket_echo().await;
    let (tls_upstream, trusted) = websocket_echo_over_tls().await;
    let websockets = (websockets, tls_upstream);
    let ports = Ports {
        http: free_port(),
        https: free_port(),
        admin: free_port(),
    };
    // Both trust the upstream over TLS, as the system would have them.
    let trusted = trusted.to_str().unwrap();
    let named = |pod: &'static str| match pods {
        true => vec![("POD_NAME", pod), ("SSL_CERT_FILE", trusted)],
        false => vec![("SSL_CERT_FILE", trusted)],
    };
    let dir = tempfile::tempdir().unwrap();
    let old_config = config(&ports, websockets, before.port);
    let mut old = Proxy::start_as_program(
        from.to_path_buf(),
        dir,
        &old_config,
        ports.http,
        &named("porten-old"),
    );
    wait_for_port(ports.https);
    let (ok, root) = old.cli(&["root-cert"]);
    assert!(ok, "{root}");

    // A client banned by the old one.
    for _ in 0..3 {
        assert_eq!(
            status_for(ports.http, "198.51.100.4", "/forbidden/x").await,
            403
        );
    }
    eventually("the ban", || async {
        status_for(ports.http, "198.51.100.4", "/").await == 403
    })
    .await;
    // WebSockets open with the old one.
    let mut open_plain = Vec::new();
    if cfg!(target_os = "linux") {
        for _ in 0..3 {
            open_plain.push(plain(ports.http, "plain.test").await);
        }
    }
    let mut open_tls = Vec::new();
    if kernel_does_tls() {
        for _ in 0..3 {
            open_tls.push(over_tls(ports.https, &root).await);
        }
    }
    // And one whose upstream is reached over TLS.
    let mut to_tls_upstream = Vec::new();
    if kernel_does_tls() {
        to_tls_upstream.push(plain(ports.http, "tls-upstream.test").await);
    }
    for ws in to_tls_upstream.iter_mut() {
        assert_eq!(echoed(ws, b"before, to an upstream over TLS").await, Ok(()));
    }
    for ws in open_plain.iter_mut() {
        assert_eq!(echoed(ws, b"before, without TLS").await, Ok(()));
    }
    for ws in open_tls.iter_mut() {
        assert_eq!(echoed(ws, b"before, over TLS").await, Ok(()));
    }

    // Requests all the while.
    let stop = Arc::new(AtomicBool::new(false));
    let askers: Vec<_> = (0..4)
        .map(|_| {
            let stop = stop.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                while !stop.load(Relaxed) {
                    got.push(ask(ports.http).await);
                }
                got
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let new_config = config(&ports, websockets, after.port);
    let new_pod = named("porten-new");
    let mut new = Replacement::start_program(to, old.dir.path(), &new_config, "new", &new_pod);
    answers(ports.http, "after", &old, &mut new).await;
    assert!(
        old.wait_exit(Duration::from_secs(60)),
        "{}",
        logs(&old, &new)
    );
    let logs = || logs(&old, &new);
    tokio::time::sleep(Duration::from_millis(300)).await;
    stop.store(true, Relaxed);
    for asker in askers {
        for got in asker.await.unwrap() {
            assert!(
                matches!(got.as_deref(), Ok("before" | "after")),
                "{got:?}\n{}",
                logs()
            );
        }
    }

    // What the old one had goes on with the new one, the old one gone.
    for ws in open_plain.iter_mut() {
        assert_eq!(
            echoed(ws, b"after, without TLS").await,
            Ok(()),
            "{}",
            logs()
        );
    }
    for ws in open_tls.iter_mut() {
        assert_eq!(echoed(ws, b"after, over TLS").await, Ok(()), "{}", logs());
    }
    // That one goes on with the new one where both carry such ones, and
    // was closed as the old one left where either does not: never given to
    // one that does not, and never answered with anything else.
    for ws in to_tls_upstream.iter_mut() {
        match echoed(ws, b"after, to an upstream over TLS").await {
            Ok(()) => {}
            Err(e) if e.contains("then the end") || e.contains("could not be sent") => {}
            Err(e) if e.contains("reset") => {}
            Err(e) => panic!("{e}\n{}", logs()),
        }
    }
    assert_eq!(
        status_for(ports.http, "198.51.100.4", "/").await,
        403,
        "{}",
        logs()
    );
    assert_eq!(status_for(ports.http, "198.51.100.9", "/").await, 200);
    // And HTTP/3 is served by the new one, whichever way it went.
    let answered = over_http3(ports.https, &root).await;
    assert_eq!(answered.as_deref(), Ok("after"), "{}", logs());
    before.stop().await;
    after.stop().await;
}

/// The next upgrade: this build takes over from the last release.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the last release's binary in PORTEN_LAST_RELEASE, as CI gives it"]
async fn this_build_takes_over_from_the_last_release() {
    let last = last_release();
    hand_over(&last, &this_build(), false).await;
    hand_over(&last, &this_build(), true).await;
}

/// And the way back: the last release takes over from this build.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the last release's binary in PORTEN_LAST_RELEASE, as CI gives it"]
async fn the_last_release_takes_over_from_this_build() {
    let last = last_release();
    hand_over(&this_build(), &last, false).await;
    hand_over(&this_build(), &last, true).await;
}
