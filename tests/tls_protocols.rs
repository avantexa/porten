mod common;

use std::sync::Arc;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A client of these TLS versions, and of only these suites and key
/// exchanges where it names any: what it is answered when it asks for
/// `host` on a connection made for `name`, or why it is not.
async fn ask(
    port: u16,
    name: &str,
    host: &str,
    versions: &[&'static rustls::SupportedProtocolVersion],
    suites: &[rustls::CipherSuite],
    curves: &[rustls::NamedGroup],
) -> Result<(String, rustls::CipherSuite), String> {
    let mut provider = rustls::crypto::ring::default_provider();
    if !suites.is_empty() {
        provider
            .cipher_suites
            .retain(|s| suites.contains(&s.suite()));
    }
    if !curves.is_empty() {
        provider.kx_groups.retain(|g| curves.contains(&g.name()));
    }
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Anyone))
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(name.to_string().try_into().unwrap(), tcp)
        .await
        .map_err(|e| e.to_string())?;
    let suite = stream
        .get_ref()
        .1
        .negotiated_cipher_suite()
        .unwrap()
        .suite();
    let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer).await;
    let answer = String::from_utf8_lossy(&answer);
    Ok((answer.lines().next().unwrap_or("").to_string(), suite))
}

const TLS12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
const BOTH: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS12, &rustls::version::TLS13];

/// A site served over TLS 1.3 alone fails the handshake of a client that
/// cannot speak it, and tells one that asks for it on a connection of TLS
/// 1.2 made for another site to make one of its own. Other sites are
/// served over TLS 1.2 as ever.
#[tokio::test]
async fn a_site_can_be_served_over_tls13_alone() {
    let upstream = Upstream::start("app").await;
    let (http, https) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n}}\n\
             a.test {{\n tls internal\n tls_protocols tls1.3\n reverse_proxy :{0}\n}}\n\
             b.test {{\n tls internal\n reverse_proxy :{0}\n}}\n",
            upstream.port
        ),
        https,
    );
    use rustls::CipherSuite::*;
    let ok = "HTTP/1.1 200 OK".to_string();
    let misdirected = "HTTP/1.1 421 Misdirected Request".to_string();
    // A client of TLS 1.2 alone, which offers no suite of TLS 1.3, as
    // OpenSSL and Go then do and an old client always: no handshake.
    let of_tls12 = [
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    ];
    let refused = ask(https, "a.test", "a.test", TLS12, &of_tls12, &[]).await;
    assert!(refused.is_err(), "{refused:?}");
    // One that offers them and asks for TLS 1.2 all the same, as rustls
    // then does, is told to go elsewhere.
    assert_eq!(
        ask(https, "a.test", "a.test", TLS12, &[], &[])
            .await
            .unwrap()
            .0,
        misdirected
    );
    assert_eq!(
        ask(https, "a.test", "a.test", BOTH, &[], &[])
            .await
            .unwrap()
            .0,
        ok
    );
    assert_eq!(
        ask(https, "a.test", "a.test", TLS13, &[], &[])
            .await
            .unwrap()
            .0,
        ok
    );
    assert_eq!(
        ask(https, "b.test", "b.test", TLS12, &[], &[])
            .await
            .unwrap()
            .0,
        ok
    );
    assert_eq!(
        ask(https, "b.test", "b.test", TLS12, &of_tls12, &[])
            .await
            .unwrap()
            .0,
        ok
    );
    // A connection of TLS 1.2 made for another site.
    assert_eq!(
        ask(https, "b.test", "a.test", TLS12, &[], &[])
            .await
            .unwrap()
            .0,
        misdirected
    );
}

/// A name that another site, on another port, or a port that ends TLS
/// also answers for keeps its TLS 1.2 clients there: the handshake cannot
/// tell which a connection is for. A site of TLS 1.3 alone still serves
/// them nothing.
#[tokio::test]
async fn a_name_shared_keeps_its_tls12_clients_where_they_are_served() {
    use rustls::CipherSuite::*;
    let upstream = Upstream::start("app").await;
    let (http, https, other, db) = (free_port(), free_port(), free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n}}\n\
             a.test:{other} {{\n tls internal\n tls_protocols tls1.3\n reverse_proxy :{0}\n}}\n\
             a.test {{\n tls internal\n reverse_proxy :{0}\n}}\n\
             *.w.test {{\n tls internal\n tls_protocols tls1.3\n reverse_proxy :{0}\n}}\n\
             tcp://db.w.test:{db} {{\n tls internal\n reverse_proxy 127.0.0.1:{0}\n}}\n",
            upstream.port
        ),
        https,
    );
    wait_for_port(other);
    wait_for_port(db);
    let of_tls12 = [
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    ];
    let ok = "HTTP/1.1 200 OK".to_string();
    let tls12 = |port, name: &'static str| ask(port, name, name, TLS12, &of_tls12, &[]);
    assert_eq!(tls12(https, "a.test").await.unwrap().0, ok);
    assert_eq!(
        tls12(other, "a.test").await.unwrap().0,
        "HTTP/1.1 421 Misdirected Request"
    );
    assert_eq!(tls12(db, "db.w.test").await.unwrap().0, ok);
    // Where only sites of TLS 1.3 alone answer, no handshake.
    assert!(tls12(https, "x.w.test").await.is_err());
}

/// What the whole proxy offers: the versions, cipher suites and key
/// exchanges that the config names, and nothing else.
#[tokio::test]
async fn only_what_is_named_is_offered() {
    let upstream = Upstream::start("app").await;
    let (http, https, db) = (free_port(), free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n \
             tls_protocols tls1.3\n tls_ciphers TLS_AES_256_GCM_SHA384 tls_chacha20_poly1305_sha256\n \
             tls_curves x25519\n}}\n\
             a.test {{\n tls internal\n reverse_proxy :{0}\n}}\n\
             tcp://db.test:{db} {{\n tls internal\n reverse_proxy 127.0.0.1:{0}\n}}\n",
            upstream.port
        ),
        https,
    );
    wait_for_port(db);
    use rustls::CipherSuite::*;
    let ok = "HTTP/1.1 200 OK".to_string();
    assert!(
        ask(https, "a.test", "a.test", TLS12, &[], &[])
            .await
            .is_err()
    );
    let (status, suite) = ask(https, "a.test", "a.test", BOTH, &[], &[])
        .await
        .unwrap();
    assert_eq!(status, ok);
    assert_ne!(suite, TLS13_AES_128_GCM_SHA256);
    // A suite that is not named is not agreed on.
    let only_aes128 = [TLS13_AES_128_GCM_SHA256];
    assert!(
        ask(https, "a.test", "a.test", BOTH, &only_aes128, &[])
            .await
            .is_err()
    );
    let (status, suite) = ask(
        https,
        "a.test",
        "a.test",
        BOTH,
        &[TLS13_AES_256_GCM_SHA384],
        &[],
    )
    .await
    .unwrap();
    assert_eq!((status, suite), (ok.clone(), TLS13_AES_256_GCM_SHA384));
    // Nor a key exchange.
    let p256 = [rustls::NamedGroup::secp256r1];
    assert!(
        ask(https, "a.test", "a.test", BOTH, &[], &p256)
            .await
            .is_err()
    );
    // And so on a port that ends TLS.
    assert!(
        ask(db, "db.test", "db.test", TLS12, &[], &[])
            .await
            .is_err()
    );
    assert!(
        ask(db, "db.test", "db.test", BOTH, &only_aes128, &[])
            .await
            .is_err()
    );
    assert!(
        ask(db, "db.test", "db.test", BOTH, &[], &p256)
            .await
            .is_err()
    );
    let (status, suite) = ask(db, "db.test", "db.test", BOTH, &[], &[]).await.unwrap();
    assert_eq!(status, ok);
    assert_ne!(suite, TLS13_AES_128_GCM_SHA256);
}

/// Whatever certificate the proxy shows is taken: these tests are about
/// what it agrees to.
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
