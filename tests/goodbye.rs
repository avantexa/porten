//! A WebSocket closed at the proxy's shutdown is told so with a close frame,
//! 1012 "Service Restart", where its frames allow: between two of them.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// The close frame the proxy sends: 1012, no reason.
const RESTART: [u8; 4] = [0x88, 0x02, 0x03, 0xf4];

/// An upstream that agrees to one upgrade, sends `then`, and says when its
/// connection was closed.
async fn upstream(then: &'static [u8]) -> (u16, oneshot::Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (closed, gone) = oneshot::channel();
    tokio::spawn(async move {
        // Connections that ask nothing, such as the proxy's look at whether
        // the upstream is there, are passed over.
        let mut conn = loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            if head_of(&mut conn).await.is_some() {
                break conn;
            }
        };
        let agreed = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        conn.write_all(agreed).await.unwrap();
        conn.write_all(then).await.unwrap();
        let mut some = [0u8; 1024];
        while matches!(conn.read(&mut some).await, Ok(n) if n > 0) {}
        let _ = closed.send(());
    });
    (port, gone)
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
/// TLS, that stops within `grace`.
fn proxy(upstream: u16, grace: u64) -> (Proxy, u16, u16) {
    let (http, https) = (free_port(), free_port());
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period {grace}\n}}\n\
             ws.test {{\n tls internal\n reverse_proxy :{upstream}\n}}\n\
             http://ws.test {{\n reverse_proxy :{upstream}\n}}\n"
        ),
        http,
    );
    (proxy, http, https)
}

trait Conn: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Conn for T {}

/// A client that has asked for a WebSocket and been answered.
async fn upgraded(port: u16, tls: bool) -> Box<dyn Conn> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut conn: Box<dyn Conn> = match tls {
        false => Box::new(tcp),
        true => {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let config = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Anyone))
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            Box::new(
                connector
                    .connect("ws.test".try_into().unwrap(), tcp)
                    .await
                    .unwrap(),
            )
        }
    };
    let asked = "GET /chat HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                 Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    conn.write_all(asked.as_bytes()).await.unwrap();
    let head = head_of(&mut conn).await.expect("an answer");
    let head = String::from_utf8(head).unwrap();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    conn
}

/// The client reads what the proxy sends until the connection closes, and
/// for how long after the close frame came, answering it with its own
/// after `answer`.
async fn rest_of(conn: &mut Box<dyn Conn>, answer: Duration) -> (Vec<u8>, Duration) {
    let mut rest = Vec::new();
    let mut some = [0u8; 1024];
    let mut answered = None;
    loop {
        let read = tokio::time::timeout(Duration::from_secs(10), conn.read(&mut some)).await;
        match read.expect("the connection was closed in time") {
            Ok(0) | Err(_) => break,
            Ok(n) => rest.extend_from_slice(&some[..n]),
        }
        if answered.is_none() && rest.ends_with(&RESTART) {
            let told = Instant::now();
            tokio::time::sleep(answer).await;
            // Its own close, masked as a client's is.
            let close = [0x88, 0x82, 1, 2, 3, 4, 0x03 ^ 1, 0xe8 ^ 2];
            conn.write_all(&close).await.unwrap();
            answered = Some(told);
        }
    }
    (rest, answered.map_or(Duration::ZERO, |at| at.elapsed()))
}

/// Between frames, the client is told that the service restarts, and the
/// connection is closed once it has answered: over plain HTTP and over TLS.
#[tokio::test]
async fn a_websocket_is_told_that_the_service_restarts() {
    for tls in [false, true] {
        // A text frame, "hi".
        let (port, upstream_gone) = upstream(&[0x81, 0x02, b'h', b'i']).await;
        let (mut proxy, http, https) = proxy(port, 2);
        let mut conn = upgraded(if tls { https } else { http }, tls).await;
        let mut frame = [0u8; 4];
        conn.read_exact(&mut frame).await.unwrap();
        assert_eq!(&frame, &[0x81, 0x02, b'h', b'i']);

        proxy.signal("TERM");
        let (rest, after) = rest_of(&mut conn, Duration::ZERO).await;
        assert_eq!(rest, RESTART, "over TLS: {tls}\n{}", proxy.log());
        assert!(
            after < Duration::from_secs(1),
            "closed {after:?} after the answer"
        );
        tokio::time::timeout(Duration::from_secs(5), upstream_gone)
            .await
            .expect("the upstream's connection was closed")
            .unwrap();
        assert!(
            proxy.wait_exit(Duration::from_secs(10)),
            "proxy did not exit"
        );
    }
}

/// A client that takes a moment to answer finds the connection open: the
/// proxy, with nothing else left, waits for it before it leaves, within
/// its grace period.
#[tokio::test]
async fn a_client_that_answers_late_is_waited_for() {
    const GRACE: Duration = Duration::from_secs(4);
    // Over plain HTTP nothing but the waiting connection keeps the proxy:
    // that is where it shows. Over TLS it is looked at too.
    let mut checked_plain = false;
    let mut plain_runs = 0;
    for tls in [true, false, false, false, false, false] {
        if !tls && (checked_plain || plain_runs == 5) {
            continue;
        }
        plain_runs += usize::from(!tls);
        let (port, _upstream_gone) = upstream(&[0x81, 0x02, b'h', b'i']).await;
        let (mut proxy, http, https) = proxy(port, GRACE.as_secs());
        let mut conn = upgraded(if tls { https } else { http }, tls).await;
        let mut frame = [0u8; 4];
        conn.read_exact(&mut frame).await.unwrap();

        let stopped = Instant::now();
        proxy.signal("TERM");
        let mut told = [0u8; 4];
        conn.read_exact(&mut told).await.unwrap();
        assert_eq!(told, RESTART, "over TLS: {tls}");
        // As late as the grace period lets it be: the proxy leaves at its
        // end, whatever is open.
        let late = Duration::from_millis(700)
            .min(GRACE.saturating_sub(stopped.elapsed() + Duration::from_millis(400)));
        if late >= Duration::from_millis(400) {
            tokio::time::sleep(late).await;
            let log = proxy.log();
            assert!(
                !log.contains("this proxy leaves"),
                "over TLS: {tls}, it left before the client answered:\n{log}"
            );
            checked_plain |= !tls;
        }
        let close = [0x88, 0x82, 1, 2, 3, 4, 0x03 ^ 1, 0xe8 ^ 2];
        conn.write_all(&close).await.unwrap();
        let mut rest = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut rest));
        let _ = read.await.expect("closed after the answer");
        assert!(rest.is_empty(), "{rest:?}");
        assert!(
            proxy.wait_exit(Duration::from_secs(10)),
            "proxy did not exit"
        );
    }
    // Each moment falls where it falls in the grace period; one late in it
    // leaves no time to answer late. About one in five comes that late, so
    // five runs fail to show it once in 3,000.
    assert!(checked_plain, "no moment came early enough to answer late");
}

/// Inside a frame nothing can be added: the connection is cut as before.
#[tokio::test]
async fn a_websocket_inside_a_frame_is_cut() {
    // A binary frame of ten bytes, of which three come.
    let (port, _upstream_gone) = upstream(&[0x82, 0x0a, 1, 2, 3]).await;
    let (mut proxy, http, _) = proxy(port, 2);
    let mut conn = upgraded(http, false).await;
    let mut part = [0u8; 5];
    conn.read_exact(&mut part).await.unwrap();

    proxy.signal("TERM");
    let (rest, _) = rest_of(&mut conn, Duration::ZERO).await;
    assert!(rest.is_empty(), "{rest:?}");
    assert!(
        proxy.wait_exit(Duration::from_secs(10)),
        "proxy did not exit"
    );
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
