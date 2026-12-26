//! A WebSocket that is not handed over is carried by the proxy's own loop,
//! not Pingora's: over TLS with rustls in the proxy. What passes through it
//! arrives whole both ways at once, each end's close reaches the other, and
//! a client that renews its TLS keys goes on.

mod common;

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// An upstream that agrees to every upgrade and then does `then` with the
/// connection.
async fn upstream<F, Fut>(then: F) -> u16
where
    F: FnOnce(TcpStream) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            let then = then.clone();
            tokio::spawn(async move {
                // Connections that ask nothing, such as the proxy's look at
                // whether the upstream is there, are passed over.
                if head_of(&mut conn).await.is_none() {
                    return;
                }
                let agreed = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
                conn.write_all(agreed).await.unwrap();
                then(conn).await;
            });
        }
    });
    port
}

/// Sends back all it is sent, and ends when its client does.
async fn echo(conn: TcpStream) {
    let (mut from, mut to) = conn.into_split();
    let _ = tokio::io::copy(&mut from, &mut to).await;
    let _ = to.shutdown().await;
}

/// Reads up to the empty line that ends a head, and returns the head:
/// none if the connection ends first.
async fn head_of<S: AsyncRead + Unpin>(conn: &mut S) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if !matches!(conn.read(&mut byte).await, Ok(1)) {
            return None;
        }
        head.push(byte[0]);
    }
    Some(head)
}

/// A proxy before the upstream at `upstream`, over plain HTTP and over
/// TLS: its ports.
fn proxy(upstream: u16) -> (Proxy, u16, u16) {
    let (http, https) = (free_port(), free_port());
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n}}\n\
             ws.test {{\n tls internal\n reverse_proxy :{upstream}\n}}\n\
             http://ws.test {{\n reverse_proxy :{upstream}\n}}\n"
        ),
        http,
    );
    (proxy, http, https)
}

type Client = tokio_rustls::client::TlsStream<TcpStream>;

trait Conn: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Conn for T {}

async fn tls_to(port: u16) -> Client {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Anyone))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    connector
        .connect("ws.test".try_into().unwrap(), tcp)
        .await
        .unwrap()
}

/// Asks for a WebSocket on `conn` and reads the answer, which agrees.
async fn upgrade<S: Conn>(mut conn: S) -> S {
    let asked = "GET /chat HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                 Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    conn.write_all(asked.as_bytes()).await.unwrap();
    let head = head_of(&mut conn).await.expect("an answer");
    let head = String::from_utf8(head).unwrap();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    conn
}

/// A client that has asked for a WebSocket and been answered, over TLS or
/// not.
async fn upgraded(http: u16, https: u16, tls: bool) -> Box<dyn Conn> {
    match tls {
        false => Box::new(upgrade(TcpStream::connect(("127.0.0.1", http)).await.unwrap()).await),
        true => Box::new(upgrade(tls_to(https).await).await),
    }
}

/// Whether the suite runs with `websocket_handover` (`common::as_run`).
/// Then a WebSocket over TLS has its TLS moved into the kernel, and is cut
/// where its client renews its keys (see "WebSockets that go to the new
/// proxy"): that case is this file's only one without the setting.
fn handed_over() -> bool {
    std::env::var("PORTEN_TEST_HANDOVER").is_ok_and(|set| !set.is_empty())
}

/// The ways the client is tried: with and without TLS.
fn ways() -> Vec<bool> {
    vec![false, true]
}

/// A client that says all it has and closes, right after its answer or a
/// moment later, with an upstream over TLS: with the setting, the
/// upstream's TLS is in the kernel, and the client's is too if it was
/// still open both ways when it was to move, or stays with rustls if it
/// had closed. Either way the upstream is told of the client's close as
/// TLS says it, and the client gets the upstream's answer and then its
/// close.
#[tokio::test]
async fn a_client_that_closes_is_answered_through_an_upstream_over_tls() {
    // Without the setting such a WebSocket is Pingora's, and the kernel's
    // TLS is Linux's.
    if !handed_over() || !std::path::Path::new("/proc/net/tls_stat").exists() {
        return;
    }
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
    let (config, trusted) = upstream_tls_config(&rustls::version::TLS13, suite);
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (heard, mut said) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (conn, _) = listener.accept().await.unwrap();
            let (acceptor, heard) = (acceptor.clone(), heard.clone());
            tokio::spawn(async move {
                let Ok(mut conn) = acceptor.accept(conn).await else {
                    return;
                };
                if head_of(&mut conn).await.is_none() {
                    return;
                }
                let agreed = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
                conn.write_all(agreed).await.unwrap();
                conn.flush().await.unwrap();
                // An end without a close_notify is an error to rustls.
                let mut all = Vec::new();
                let closed = conn.read_to_end(&mut all).await;
                let closed = closed.map(|_| ()).map_err(|e| e.to_string());
                let _ = heard.send((all, closed));
                conn.write_all(b"after you").await.unwrap();
                conn.shutdown().await.unwrap();
            });
        }
    });
    let (http, https) = (free_port(), free_port());
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n}}\n\
         ws.test {{\n tls internal\n reverse_proxy https://127.0.0.1:{port}\n}}\n"
    );
    let binary = std::path::PathBuf::from(env!("CARGO_BIN_EXE_porten"));
    let environment = [("SSL_CERT_FILE", trusted.to_str().unwrap())];
    let dir = tempfile::tempdir().unwrap();
    let proxy = Proxy::start_as_program(binary, dir, &config, http, &environment);
    // At once, the client has mostly closed before its TLS is to move, and
    // stays with rustls; after a moment, its TLS has moved into the kernel.
    for at_once in [true, false, true, false] {
        let mut conn = upgraded(http, https, true).await;
        conn.write_all(b"that is all").await.unwrap();
        conn.flush().await.unwrap();
        if !at_once {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        conn.shutdown().await.unwrap();
        let mut rest = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(10), conn.read_to_end(&mut rest));
        if let Err(e) = read.await.expect("the end came") {
            panic!(
                "{e}; read {:?}\n{}",
                String::from_utf8_lossy(&rest),
                proxy.log()
            );
        }
        assert_eq!(rest, b"after you");
        let (all, closed) = said.recv().await.unwrap();
        assert_eq!(all, b"that is all");
        assert_eq!(closed, Ok(()), "{}", proxy.log());
    }
}

/// `n` bytes that are not all the same.
fn bytes(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 % 251) as u8).collect()
}

#[tokio::test]
async fn much_both_ways_at_once_arrives_whole() {
    let port = upstream(echo).await;
    let (_proxy, http, https) = proxy(port);
    for tls in ways() {
        let conn = upgraded(http, https, tls).await;
        let (mut from, mut to) = tokio::io::split(conn);
        // More than any socket holds, written while it comes back: neither
        // direction may wait for the other.
        let sent = bytes(8 << 20);
        let sending = {
            let sent = sent.clone();
            tokio::spawn(async move {
                to.write_all(&sent).await.unwrap();
                to.flush().await.unwrap();
                to.shutdown().await.unwrap();
            })
        };
        let mut back = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(60), from.read_to_end(&mut back));
        read.await.expect("all came back in time").unwrap();
        sending.await.unwrap();
        assert_eq!(back.len(), sent.len(), "over TLS: {tls}");
        assert!(
            back == sent,
            "what came back is what was sent, over TLS: {tls}"
        );
    }
}

#[tokio::test]
async fn each_end_closing_is_passed_on_to_the_other() {
    for tls in ways() {
        // The client says all it has first: the upstream hears the end of
        // it, and then answers, and ends too.
        let (heard, mut said) = mpsc::unbounded_channel();
        let port = upstream(|mut conn| async move {
            let mut all = Vec::new();
            let _ = conn.read_to_end(&mut all).await;
            let _ = heard.send(all);
            conn.write_all(b"after you").await.unwrap();
            conn.shutdown().await.unwrap();
        })
        .await;
        let (first, http, https) = proxy(port);
        let mut conn = upgraded(http, https, tls).await;
        conn.write_all(b"that is all").await.unwrap();
        conn.flush().await.unwrap();
        conn.shutdown().await.unwrap();
        let mut rest = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(10), conn.read_to_end(&mut rest));
        read.await.expect("the end came").unwrap();
        assert_eq!(
            said.recv().await.unwrap(),
            b"that is all",
            "over TLS: {tls}"
        );
        assert_eq!(rest, b"after you", "over TLS: {tls}");
        drop(first);

        // The upstream ends first: the client hears it, and may still say
        // what it has, which the upstream hears.
        let (heard, mut said) = mpsc::unbounded_channel();
        let port = upstream(|mut conn| async move {
            conn.write_all(b"bye").await.unwrap();
            conn.shutdown().await.unwrap();
            let mut all = Vec::new();
            let _ = conn.read_to_end(&mut all).await;
            let _ = heard.send(all);
        })
        .await;
        let (_proxy, http, https) = proxy(port);
        let mut conn = upgraded(http, https, tls).await;
        let mut rest = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(10), conn.read_to_end(&mut rest));
        read.await.expect("the end came").unwrap();
        assert_eq!(rest, b"bye", "over TLS: {tls}");
        conn.write_all(b"still here").await.unwrap();
        conn.flush().await.unwrap();
        conn.shutdown().await.unwrap();
        let said = tokio::time::timeout(Duration::from_secs(10), said.recv());
        assert_eq!(
            said.await.expect("heard in time").unwrap(),
            b"still here",
            "over TLS: {tls}"
        );
    }
}

#[tokio::test]
async fn a_client_that_renews_its_tls_keys_goes_on() {
    if handed_over() {
        return;
    }
    let port = upstream(echo).await;
    let (_proxy, _, https) = proxy(port);
    let mut conn = upgrade(tls_to(https).await).await;
    let mut said = [0u8; 3];
    for word in [b"one", b"two", b"six"] {
        conn.write_all(word).await.unwrap();
        conn.flush().await.unwrap();
        let read = tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut said));
        read.await.expect("an answer in time").unwrap();
        assert_eq!(&said, word);
        // New keys for what follows: TLS 1.3's KeyUpdate.
        conn.get_mut().1.refresh_traffic_keys().unwrap();
    }
}

/// A client banned while its upgrade waits for `forward_auth` gets no
/// WebSocket: as before a request goes to an upstream, the ban is looked
/// at once more.
#[tokio::test]
async fn a_client_banned_while_its_upgrade_waits_gets_no_websocket() {
    // An upstream that refuses `/wrong` and agrees to any upgrade.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let Some(head) = head_of(&mut conn).await else {
                    return;
                };
                let reply: &[u8] = match head.starts_with(b"GET /wrong") {
                    true => b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    false => b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                };
                let _ = conn.write_all(reply).await;
                echo(conn).await;
            });
        }
    });
    // An authority that lets everyone in, after a while, and says when it
    // has been asked.
    let (asked, mut was_asked) = mpsc::unbounded_channel();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            let asked = asked.clone();
            tokio::spawn(async move {
                if head_of(&mut conn).await.is_some() {
                    let _ = asked.send(());
                    // Well within the 10 s that `forward_auth` waits.
                    tokio::time::sleep(Duration::from_secs(6)).await;
                    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = conn.write_all(ok).await;
                }
            });
        }
    });
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n grace_period 1\n trusted_proxies 127.0.0.1\n}}\n\
             :{port} {{\n ban for 10m after 3 failures\n forward_auth /ws* :{auth}\n reverse_proxy :{up}\n}}\n"
        ),
        port,
    );
    let from = "198.51.100.30";
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let asked = format!(
        "GET /ws HTTP/1.1\r\nHost: x.test\r\nX-Forwarded-For: {from}\r\nConnection: Upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    conn.write_all(asked.as_bytes()).await.unwrap();
    let waited = tokio::time::timeout(Duration::from_secs(10), was_asked.recv());
    waited.await.expect("the authority asked in time");
    // Banned while the authority takes its time.
    let ask = |path: &'static str| async move {
        let request = client()
            .get(format!("http://127.0.0.1:{port}{path}"))
            .header("X-Forwarded-For", from);
        send(request, "x.test").await.status
    };
    for _ in 0..3 {
        assert_eq!(ask("/wrong").await, 401);
    }
    eventually("the ban", || async { ask("/").await == 403 }).await;
    let head = tokio::time::timeout(Duration::from_secs(20), head_of(&mut conn));
    let head = head.await.expect("an answer in time").expect("an answer");
    let head = String::from_utf8(head).unwrap();
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
}

#[derive(Debug)]
struct Anyone;

impl rustls::client::danger::ServerCertVerifier for Anyone {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
