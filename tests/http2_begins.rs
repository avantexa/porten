//! A client that agreed on HTTP/2 in its TLS handshake and never begins it.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Whatever certificate the proxy shows is taken: this is about what
/// comes after it.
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

/// The TLS handshake has its limit and so has a connection with no
/// request on it, and between the two there was none: a client that had
/// agreed on HTTP/2 and then said nothing, or the beginning of HTTP/2 in
/// part, kept its place for good. It has the time a request's head has.
#[tokio::test]
async fn http2_that_is_agreed_on_and_never_begun_is_not_waited_for() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("site")).unwrap();
    std::fs::write(dir.path().join("site/page.txt"), "hello").unwrap();
    let (http, https) = (free_port(), free_port());
    let _proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n idle_timeout 600\n}}\n\
             internal.test {{\n tls internal\n file_server {{\n  root site\n }}\n}}\n"
        ),
        https,
        &[],
    );
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut tls = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Anyone))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(tls));

    let began = Instant::now();
    let mut waits = Vec::new();
    for sent in [&b""[..], &b"PRI * HTTP/2.0\r\n"[..]] {
        let tcp = TcpStream::connect(("127.0.0.1", https)).await.unwrap();
        let mut conn = (tls.connect("internal.test".try_into().unwrap(), tcp))
            .await
            .unwrap();
        assert_eq!(conn.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        conn.write_all(sent).await.unwrap();
        conn.flush().await.unwrap();
        waits.push(tokio::spawn(async move {
            // The proxy's own beginning comes, and then the end.
            let mut buf = [0u8; 4096];
            let ended = tokio::time::timeout(Duration::from_secs(25), async {
                while matches!(conn.read(&mut buf).await, Ok(n) if n > 0) {}
            });
            ended.await.is_ok()
        }));
    }
    for wait in waits {
        let ended = wait.await.unwrap();
        let after = began.elapsed();
        assert!(ended, "still open after {after:?}");
        assert!(after >= Duration::from_secs(8), "closed after {after:?}");
    }

    // One that begins it is served as before.
    let tcp = TcpStream::connect(("127.0.0.1", https)).await.unwrap();
    let conn = (tls.connect("internal.test".try_into().unwrap(), tcp))
        .await
        .unwrap();
    let (client, connection) = h2::client::handshake(conn).await.unwrap();
    tokio::spawn(connection);
    let mut client = client.ready().await.unwrap();
    let request = http::Request::get("https://internal.test/page.txt")
        .body(())
        .unwrap();
    let (response, _) = client.send_request(request, true).unwrap();
    assert_eq!(response.await.unwrap().status(), 200);
}
