//! TLS on ports that pass on what connects to them. A port may be shared
//! by names, `tcp://mqtt.example.com:8883`: the name a client asks for as
//! its TLS begins says whose site the connection is. The site ends that
//! TLS with a certificate of its own, or passes it on unread. And an
//! upstream written `tls://host:port` is reached over TLS.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type ClientTls = tokio_rustls::client::TlsStream<TcpStream>;

/// What an upstream does with a connection before it sends back what it
/// is sent.
#[derive(Clone)]
enum Speaks {
    /// Nothing: it says its name and a line feed, in the clear.
    Plain,
    /// TLS, and then its name.
    Tls(Arc<rustls::ServerConfig>),
    /// It reads a line first, then TLS, and then says the line it read.
    LineThenTls(Arc<rustls::ServerConfig>),
    /// TLS, and then the protocol that was agreed on in it, or `none`.
    TlsSaysProtocol(Arc<rustls::ServerConfig>),
}

/// An upstream that sends back what it is sent, after its name.
struct Echo {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl Echo {
    async fn start(name: &'static str, speaks: Speaks) -> Echo {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else {
                    return;
                };
                let speaks = speaks.clone();
                tokio::spawn(async move {
                    match speaks {
                        Speaks::Plain => echo(conn, name.to_string()).await,
                        Speaks::Tls(config) => {
                            let acceptor = tokio_rustls::TlsAcceptor::from(config);
                            if let Ok(tls) = acceptor.accept(conn).await {
                                echo(tls, name.to_string()).await;
                            }
                        }
                        Speaks::TlsSaysProtocol(config) => {
                            let acceptor = tokio_rustls::TlsAcceptor::from(config);
                            if let Ok(tls) = acceptor.accept(conn).await {
                                let agreed = tls.get_ref().1.alpn_protocol();
                                let agreed = agreed.map_or("none".to_string(), |protocol| {
                                    String::from_utf8_lossy(protocol).into_owned()
                                });
                                echo(tls, agreed).await;
                            }
                        }
                        Speaks::LineThenTls(config) => {
                            let mut line = Vec::new();
                            while !line.ends_with(b"\r\n") {
                                match conn.read_u8().await {
                                    Ok(byte) => line.push(byte),
                                    Err(_) => return,
                                }
                            }
                            let acceptor = tokio_rustls::TlsAcceptor::from(config);
                            if let Ok(tls) = acceptor.accept(conn).await {
                                let line = String::from_utf8_lossy(&line);
                                echo(tls, line.trim_end().to_string()).await;
                            }
                        }
                    }
                });
            }
        });
        Echo { port, task }
    }
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Says `first` and a line feed, sends back what comes, and when its
/// client has said all, says `bye` and closes.
async fn echo<S: AsyncRead + AsyncWrite + Unpin>(mut conn: S, first: String) {
    let _ = conn.write_all(format!("{first}\n").as_bytes()).await;
    let _ = conn.flush().await;
    let mut piece = vec![0; 64 * 1024];
    loop {
        match conn.read(&mut piece).await {
            Ok(0) => break,
            Ok(n) => {
                if conn.write_all(&piece[..n]).await.is_err() || conn.flush().await.is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let _ = conn.write_all(b"bye").await;
    let _ = conn.shutdown().await;
}

/// An authority of the test's own, and what a server speaks TLS with that
/// has a certificate from it for `names`.
fn identity(names: &[&str]) -> (String, Arc<rustls::ServerConfig>) {
    let mut authority = rcgen::CertificateParams::default();
    authority.distinguished_name = rcgen::DistinguishedName::new();
    (authority.distinguished_name).push(rcgen::DnType::CommonName, "an upstream's authority");
    authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    authority.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let key = rcgen::KeyPair::generate().unwrap();
    let root = authority.self_signed(&key).unwrap().pem();
    let issuer = rcgen::Issuer::new(authority, key);
    let names: Vec<String> = names.iter().map(ToString::to_string).collect();
    let leaf = rcgen::CertificateParams::new(names).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = leaf.signed_by(&key, &issuer).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.der().clone()], key.into())
        .unwrap();
    (root, Arc::new(config))
}

/// A client that trusts the authority in `root` and no other.
fn trusting(root: &str) -> tokio_rustls::TlsConnector {
    offering(root, &[])
}

/// Such a client that offers these protocols by ALPN.
fn offering(root: &str, protocols: &[&str]) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(root.as_bytes()).unwrap())
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = (protocols.iter())
        .map(|name| name.as_bytes().to_vec())
        .collect();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

/// A connection over TLS to a port of the proxy, asking for `name`.
async fn connect(
    connector: &tokio_rustls::TlsConnector,
    port: u16,
    name: &str,
) -> std::io::Result<ClientTls> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let name = ServerName::try_from(name.to_string()).unwrap();
    let shaken = connector.connect(name, tcp);
    match tokio::time::timeout(Duration::from_secs(15), shaken).await {
        Ok(done) => done,
        Err(_) => Err(std::io::ErrorKind::TimedOut.into()),
    }
}

/// The next line that comes, without its line feed.
async fn line<S: AsyncRead + Unpin>(conn: &mut S) -> Option<String> {
    let read = async {
        let mut line = Vec::new();
        loop {
            match conn.read_u8().await {
                Ok(b'\n') => return Some(String::from_utf8_lossy(&line).into_owned()),
                Ok(byte) => line.push(byte),
                Err(_) => return None,
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .ok()
        .flatten()
}

/// Sends `said` and reads as much back, which has to be the same.
async fn echoed<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut S,
    said: &[u8],
) -> Result<(), String> {
    let exchange = async {
        conn.write_all(said)
            .await
            .map_err(|e| format!("write: {e}"))?;
        conn.flush().await.map_err(|e| format!("flush: {e}"))?;
        let mut back = vec![0; said.len()];
        conn.read_exact(&mut back)
            .await
            .map_err(|e| format!("read: {e}"))?;
        match back == said {
            true => Ok(()),
            false => Err("what came back is not what was sent".to_string()),
        }
    };
    match tokio::time::timeout(Duration::from_secs(30), exchange).await {
        Ok(done) => done,
        Err(_) => Err("nothing came back in 30 s".to_string()),
    }
}

fn bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + i / 251) as u8).collect()
}

fn config(http: u16, more: &str, ports: &str) -> String {
    format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n grace_period 60\n{more}}}\n\
         http://x.test {{\n redirect https://example.com\n}}\n{ports}"
    )
}

/// The proxy's own authority, which signs what `tls internal` serves.
fn root_of(proxy: &Proxy) -> String {
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    root
}

/// Names share a port, and each connection goes to the site of the name
/// its client asks for: TLS is ended with that name's certificate, and
/// what was in it goes to that site's upstream, in the clear.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_is_ended_for_the_name_that_is_asked_for() {
    let a = Echo::start("a", Speaks::Plain).await;
    let b = Echo::start("b", Speaks::Plain).await;
    let (http, port) = (free_port(), free_port());
    let ports = format!(
        "tcp://a.internal.test:{port} {{\n tls internal\n reverse_proxy 127.0.0.1:{}\n}}\n\
         tcp://b.internal.test:{port}, tcp://*.wide.test:{port} {{\n tls internal\n reverse_proxy 127.0.0.1:{}\n}}\n",
        a.port, b.port
    );
    let proxy = Proxy::start(&config(http, "", &ports), http);
    wait_for_port(port);
    let client = trusting(&root_of(&proxy));

    for (name, upstream) in [
        ("a.internal.test", "a"),
        ("b.internal.test", "b"),
        ("any.wide.test", "b"),
    ] {
        let mut conn = connect(&client, port, name).await.expect(name);
        assert_eq!(line(&mut conn).await.as_deref(), Some(upstream), "{name}");
        assert_eq!(echoed(&mut conn, b"hello").await, Ok(()));
        assert_eq!(echoed(&mut conn, &bytes(1024 * 1024)).await, Ok(()));
        // It says that this was all, and still hears the upstream's last.
        conn.shutdown().await.unwrap();
        let mut rest = Vec::new();
        let read = conn.read_to_end(&mut rest);
        let _ = tokio::time::timeout(Duration::from_secs(10), read).await;
        assert_eq!(String::from_utf8_lossy(&rest), "bye", "{name}");
    }
    eventually("the lines of the connections", || async {
        let log = proxy.log();
        let total = 5 + 1024 * 1024;
        let line_of = |site: &str, upstream: u16| {
            log.lines().any(|line| {
                line.contains(" connection ")
                    && line.contains(&format!("site={site} "))
                    && line.contains(&format!("upstream=127.0.0.1:{upstream} "))
                    && line.contains(&format!("sent={total} received={}", total + 2 + 3))
            })
        };
        line_of(&format!("tcp://a.internal.test:{port}"), a.port)
            && line_of(&format!("tcp://b.internal.test:{port}"), b.port)
    })
    .await;

    // A name that no site of the port has, and no TLS at all: closed, with
    // nothing reaching an upstream.
    assert!(connect(&client, port, "c.internal.test").await.is_err());
    let mut plain = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    plain.write_all(b"SELECT 1;\r\n\r\n").await.unwrap();
    let mut said = Vec::new();
    let read = plain.read_to_end(&mut said);
    let _ = tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .expect("closed within 10 s");
    assert!(said.is_empty(), "{:?}", String::from_utf8_lossy(&said));
    eventually("the lines of those turned away", || async {
        let log = proxy.log();
        log.contains("no site of this port has the name it asks for, c.internal.test")
            && log.contains("it did not begin with TLS that names a host")
    })
    .await;
}

/// TLS that is passed through is not the proxy's to read: the upstream
/// ends it, with its own certificate, and the proxy takes the name from
/// its beginning and nothing else. Beside a name whose TLS the proxy ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_that_is_passed_through_is_ended_by_the_upstream() {
    let (their_root, their_tls) = identity(&["through.test"]);
    let through = Echo::start("the upstream's own", Speaks::Tls(their_tls)).await;
    let ended = Echo::start("ended here", Speaks::Plain).await;
    let (http, port) = (free_port(), free_port());
    let ports = format!(
        "tcp://through.test:{port} {{\n tls passthrough\n reverse_proxy 127.0.0.1:{}\n}}\n\
         tcp://ended.test:{port} {{\n tls internal\n reverse_proxy 127.0.0.1:{}\n}}\n",
        through.port, ended.port
    );
    let proxy = Proxy::start(&config(http, "", &ports), http);
    wait_for_port(port);

    // Who trusts the upstream's authority and not the proxy's is served:
    // the certificate it sees is the upstream's.
    let theirs = trusting(&their_root);
    let mut conn = connect(&theirs, port, "through.test").await.unwrap();
    assert_eq!(line(&mut conn).await.as_deref(), Some("the upstream's own"));
    assert_eq!(echoed(&mut conn, &bytes(256 * 1024)).await, Ok(()));
    drop(conn);
    let ours = trusting(&root_of(&proxy));
    assert!(connect(&ours, port, "through.test").await.is_err());
    // And the other way round for the name whose TLS ends here.
    let mut conn = connect(&ours, port, "ended.test").await.unwrap();
    assert_eq!(line(&mut conn).await.as_deref(), Some("ended here"));
    assert!(connect(&theirs, port, "ended.test").await.is_err());
    eventually("the line of the one passed through", || async {
        let log = proxy.log();
        log.lines().any(|line| {
            line.contains(&format!("site=tcp://through.test:{port} "))
                && line.contains(&format!("upstream=127.0.0.1:{} ", through.port))
                && !line.contains("error=")
        })
    })
    .await;
}

/// An upstream written `tls://` is spoken to over TLS, and its certificate
/// is held to the name it is written by. One whose certificate is not
/// from an authority the proxy trusts gets nothing passed on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_is_reached_over_tls() {
    let (trusted, certificate, key) = upstream_identity();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let known = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    let known = Arc::new(known);
    let (_, unknown) = identity(&["127.0.0.1"]);
    let good = Echo::start("over tls", Speaks::Tls(known.clone())).await;
    let told = Echo::start("told", Speaks::LineThenTls(known)).await;
    let bad = Echo::start("not trusted", Speaks::Tls(unknown)).await;
    let (http, plain, announced, untrusted, both) = (
        free_port(),
        free_port(),
        free_port(),
        free_port(),
        free_port(),
    );
    let ports = format!(
        "tcp://:{plain} {{\n reverse_proxy tls://127.0.0.1:{0}\n}}\n\
         tcp://:{announced} {{\n reverse_proxy tls://127.0.0.1:{1} {{\n  proxy_protocol v1\n }}\n}}\n\
         tcp://:{untrusted} {{\n reverse_proxy tls://127.0.0.1:{2}\n}}\n\
         tcp://both.internal.test:{both} {{\n tls internal\n reverse_proxy tls://127.0.0.1:{0}\n}}\n",
        good.port, told.port, bad.port
    );
    let dir = tempfile::tempdir().unwrap();
    let trusted_file = trusted.to_str().unwrap().to_string();
    let proxy = Proxy::start_as_program(
        std::path::PathBuf::from(env!("CARGO_BIN_EXE_porten")),
        dir,
        &config(http, "", &ports),
        http,
        &[("SSL_CERT_FILE", &trusted_file)],
    );
    for port in [plain, announced, untrusted, both] {
        wait_for_port(port);
    }

    // The client speaks in the clear, and the upstream hears it over TLS.
    let mut conn = TcpStream::connect(("127.0.0.1", plain)).await.unwrap();
    assert_eq!(line(&mut conn).await.as_deref(), Some("over tls"));
    assert_eq!(echoed(&mut conn, &bytes(256 * 1024)).await, Ok(()));

    // An upstream that is told whose connection it gets is told before
    // TLS begins, in the clear, as the protocol has it.
    let mut conn = TcpStream::connect(("127.0.0.1", announced)).await.unwrap();
    let from = conn.local_addr().unwrap().port();
    let expected = format!("PROXY TCP4 127.0.0.1 127.0.0.1 {from} {announced}");
    assert_eq!(line(&mut conn).await.as_deref(), Some(expected.as_str()));
    assert_eq!(echoed(&mut conn, b"hello").await, Ok(()));

    // TLS on both sides: ended here, and begun again towards the upstream.
    let ours = trusting(&root_of(&proxy));
    let mut conn = connect(&ours, both, "both.internal.test").await.unwrap();
    assert_eq!(line(&mut conn).await.as_deref(), Some("over tls"));
    assert_eq!(echoed(&mut conn, &bytes(256 * 1024)).await, Ok(()));

    // An upstream that shows a certificate from nobody the proxy knows.
    let mut conn = TcpStream::connect(("127.0.0.1", untrusted)).await.unwrap();
    let mut said = Vec::new();
    let read = conn.read_to_end(&mut said);
    let _ = tokio::time::timeout(Duration::from_secs(15), read)
        .await
        .expect("closed within 15 s");
    assert!(said.is_empty(), "{:?}", String::from_utf8_lossy(&said));
    eventually("the line that says why", || async {
        let log = proxy.log();
        log.contains(&format!(
            "upstream 127.0.0.1:{} of tcp://:{untrusted} failed",
            bad.port
        )) && log.contains("no upstream could be reached")
    })
    .await;
}

/// With `alpn`, a protocol is agreed on wherever the proxy speaks TLS: a
/// client whose TLS ends here is agreed with on one that the site names,
/// and refused if it offers only others, and an upstream over TLS is
/// offered what the client was agreed with, or all that the site names.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_protocol_is_agreed_on_where_the_proxy_speaks_tls() {
    let (trusted, certificate, key) = upstream_identity();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut theirs = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    theirs.alpn_protocols = vec![b"postgresql".to_vec(), b"mqtt".to_vec()];
    let over_tls = Echo::start("", Speaks::TlsSaysProtocol(Arc::new(theirs))).await;
    let plain = Echo::start("in the clear", Speaks::Plain).await;
    let (http, ended, both, towards, without) = (
        free_port(),
        free_port(),
        free_port(),
        free_port(),
        free_port(),
    );
    let ports = format!(
        "tcp://db.internal.test:{ended} {{\n tls internal\n alpn postgresql mqtt\n reverse_proxy 127.0.0.1:{0}\n}}\n\
         tcp://db.internal.test:{both} {{\n tls internal\n alpn postgresql mqtt\n reverse_proxy tls://127.0.0.1:{1}\n}}\n\
         tcp://:{towards} {{\n alpn mqtt\n reverse_proxy tls://127.0.0.1:{1}\n}}\n\
         tcp://:{without} {{\n reverse_proxy tls://127.0.0.1:{1}\n}}\n",
        plain.port, over_tls.port
    );
    let dir = tempfile::tempdir().unwrap();
    let trusted_file = trusted.to_str().unwrap().to_string();
    let proxy = Proxy::start_as_program(
        std::path::PathBuf::from(env!("CARGO_BIN_EXE_porten")),
        dir,
        &config(http, "", &ports),
        http,
        &[("SSL_CERT_FILE", &trusted_file)],
    );
    for port in [ended, both, towards, without] {
        wait_for_port(port);
    }
    let root = root_of(&proxy);
    let agreed = |conn: &ClientTls| {
        let protocol = conn.get_ref().1.alpn_protocol();
        protocol.map(|protocol| String::from_utf8_lossy(protocol).into_owned())
    };

    // The first of the site's that the client offers, whatever the
    // client's order.
    let mut conn = connect(
        &offering(&root, &["mqtt", "postgresql"]),
        ended,
        "db.internal.test",
    )
    .await
    .unwrap();
    assert_eq!(agreed(&conn).as_deref(), Some("postgresql"));
    assert_eq!(line(&mut conn).await.as_deref(), Some("in the clear"));
    let conn = connect(&offering(&root, &["mqtt"]), ended, "db.internal.test")
        .await
        .unwrap();
    assert_eq!(agreed(&conn).as_deref(), Some("mqtt"));
    // A client that offers none is taken, and one that offers only others
    // is not.
    let conn = connect(&trusting(&root), ended, "db.internal.test")
        .await
        .unwrap();
    assert_eq!(agreed(&conn), None);
    let refused = connect(
        &offering(&root, &["h2", "http/1.1"]),
        ended,
        "db.internal.test",
    )
    .await;
    assert!(refused.is_err());
    eventually("the line of the one refused", || async {
        proxy.log().contains("its TLS handshake failed")
    })
    .await;

    // The upstream is offered what the client was agreed with.
    let mut conn = connect(&offering(&root, &["mqtt"]), both, "db.internal.test")
        .await
        .unwrap();
    assert_eq!(line(&mut conn).await.as_deref(), Some("mqtt"));
    assert_eq!(echoed(&mut conn, b"hello").await, Ok(()));
    // Where the client offered nothing, or is not spoken to over TLS: all
    // that the site names, of which the upstream takes its first.
    let mut conn = connect(&trusting(&root), both, "db.internal.test")
        .await
        .unwrap();
    assert_eq!(line(&mut conn).await.as_deref(), Some("postgresql"));
    let mut conn = TcpStream::connect(("127.0.0.1", towards)).await.unwrap();
    assert_eq!(line(&mut conn).await.as_deref(), Some("mqtt"));
    // And without `alpn`, none is offered.
    let mut conn = TcpStream::connect(("127.0.0.1", without)).await.unwrap();
    assert_eq!(line(&mut conn).await.as_deref(), Some("none"));
}

/// A connection whose TLS is passed through is two sockets to the proxy,
/// and goes to the proxy that takes over. So does one whose TLS ends here,
/// where the kernel does TLS; where it does not, that one stays with the
/// proxy that ended it, and is closed within its grace period.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_that_is_passed_through_goes_to_the_proxy_that_takes_over() {
    let (their_root, their_tls) = identity(&["through.test"]);
    let through = Echo::start("the upstream's own", Speaks::Tls(their_tls)).await;
    let ended = Echo::start("ended here", Speaks::Plain).await;
    let (http, port) = (free_port(), free_port());
    let ports = format!(
        "tcp://through.test:{port} {{\n tls passthrough\n reverse_proxy 127.0.0.1:{}\n}}\n\
         tcp://ended.test:{port} {{\n tls internal\n reverse_proxy 127.0.0.1:{}\n}}\n",
        through.port, ended.port
    );
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n grace_period 4\n websocket_handover\n}}\n\
         http://x.test {{\n redirect https://example.com\n}}\n{ports}"
    );
    let mut proxy = Proxy::start(&config, http);
    wait_for_port(port);
    let theirs = trusting(&their_root);
    let ours = trusting(&root_of(&proxy));
    let mut passed = Vec::new();
    for n in 0..10 {
        let mut conn = connect(&theirs, port, "through.test").await.unwrap();
        assert_eq!(line(&mut conn).await.as_deref(), Some("the upstream's own"));
        let said = format!("before {n}");
        assert_eq!(echoed(&mut conn, said.as_bytes()).await, Ok(()));
        passed.push(conn);
    }
    let mut kept = connect(&ours, port, "ended.test").await.unwrap();
    assert_eq!(line(&mut kept).await.as_deref(), Some("ended here"));
    assert_eq!(echoed(&mut kept, b"before").await, Ok(()));

    let new = proxy.replacement(&config);
    let left = tokio::task::block_in_place(|| proxy.wait_exit(Duration::from_secs(30)));
    assert!(left, "{}", proxy.log());
    let log = proxy.log();
    let in_kernel = std::path::Path::new("/proc/net/tls_stat").exists();
    let handed = if in_kernel { 11 } else { 10 };
    assert!(
        log.contains(&format!(
            "0 WebSockets and {handed} connections through ports handed to process"
        )),
        "{log}"
    );
    for (n, conn) in passed.iter_mut().enumerate() {
        let said = format!("after {n}");
        assert_eq!(echoed(conn, said.as_bytes()).await, Ok(()), "{}", new.log());
    }
    if in_kernel {
        // The one whose TLS ended in the old proxy is the new one's now.
        assert_eq!(echoed(&mut kept, b"after").await, Ok(()), "{}", new.log());
    } else {
        // It went with the old proxy.
        let mut rest = Vec::new();
        let read = kept.read_to_end(&mut rest);
        let _ = tokio::time::timeout(Duration::from_secs(10), read)
            .await
            .expect("closed with the old proxy");
    }
    // A new one is served by the new proxy.
    let mut conn = connect(&ours, port, "ended.test").await.unwrap();
    assert_eq!(line(&mut conn).await.as_deref(), Some("ended here"));
    new.stop();
}

/// TLS that the proxy speaks itself, to a client, to an upstream or to
/// both, is moved into the kernel where the kernel does it, and the
/// connection goes to the proxy that takes over like any other: what is
/// under way on it arrives whole, and what is said afterwards goes through
/// the new proxy.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_that_the_proxy_speaks_goes_to_the_proxy_that_takes_over() {
    if !std::path::Path::new("/proc/net/tls_stat").exists() {
        return;
    }
    let (trusted, certificate, key) = upstream_identity();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let theirs = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    let over_tls = Echo::start("over tls", Speaks::Tls(Arc::new(theirs))).await;
    let plain = Echo::start("in the clear", Speaks::Plain).await;
    let (http, ended, towards, both) = (free_port(), free_port(), free_port(), free_port());
    let ports = format!(
        "tcp://ended.internal.test:{ended} {{\n tls internal\n reverse_proxy 127.0.0.1:{0}\n}}\n\
         tcp://:{towards} {{\n reverse_proxy tls://127.0.0.1:{1}\n}}\n\
         tcp://both.internal.test:{both} {{\n tls internal\n reverse_proxy tls://127.0.0.1:{1}\n}}\n",
        plain.port, over_tls.port
    );
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n grace_period 60\n websocket_handover\n}}\n\
         http://x.test {{\n redirect https://example.com\n}}\n{ports}"
    );
    let dir = tempfile::tempdir().unwrap();
    let trusted_file = trusted.to_str().unwrap().to_string();
    let environment = [("SSL_CERT_FILE", trusted_file.as_str())];
    let mut proxy = Proxy::start_as_program(
        std::path::PathBuf::from(env!("CARGO_BIN_EXE_porten")),
        dir,
        &config,
        http,
        &environment,
    );
    for port in [ended, towards, both] {
        wait_for_port(port);
    }
    let ours = trusting(&root_of(&proxy));

    // A few of each kind, each heard from before the hand-over.
    let mut over_ours = Vec::new();
    for (port, name, upstream) in [
        (ended, "ended.internal.test", "in the clear"),
        (both, "both.internal.test", "over tls"),
    ] {
        for n in 0..5 {
            let mut conn = connect(&ours, port, name).await.unwrap();
            assert_eq!(line(&mut conn).await.as_deref(), Some(upstream), "{name}");
            let said = format!("before {n}");
            assert_eq!(echoed(&mut conn, said.as_bytes()).await, Ok(()));
            over_ours.push(conn);
        }
    }
    let mut in_the_clear = Vec::new();
    for n in 0..5 {
        let mut conn = TcpStream::connect(("127.0.0.1", towards)).await.unwrap();
        assert_eq!(line(&mut conn).await.as_deref(), Some("over tls"));
        let said = format!("before {n}");
        assert_eq!(echoed(&mut conn, said.as_bytes()).await, Ok(()));
        in_the_clear.push(conn);
    }
    // One of each kind of TLS is in the middle of something when it goes.
    let large = bytes(2 * 1024 * 1024);
    let mut busy_ended = connect(&ours, ended, "ended.internal.test").await.unwrap();
    assert_eq!(line(&mut busy_ended).await.as_deref(), Some("in the clear"));
    let mut busy_both = connect(&ours, both, "both.internal.test").await.unwrap();
    assert_eq!(line(&mut busy_both).await.as_deref(), Some("over tls"));
    async fn there_and_back(conn: &mut ClientTls, large: &[u8]) -> Vec<u8> {
        let (mut read, mut write) = tokio::io::split(conn);
        let sent = async {
            for piece in large.chunks(16 * 1024) {
                write.write_all(piece).await.unwrap();
                write.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        };
        let came = async {
            let mut back = vec![0; large.len()];
            read.read_exact(&mut back).await.unwrap();
            back
        };
        tokio::join!(sent, came).1
    }
    let replaced = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let new = Replacement::start_as(proxy.dir.path(), &config, "next", &environment);
        let left = tokio::task::block_in_place(|| proxy.wait_exit(Duration::from_secs(30)));
        (new, left)
    };
    let all = async {
        tokio::join!(
            there_and_back(&mut busy_ended, &large),
            there_and_back(&mut busy_both, &large),
            replaced
        )
    };
    let (back_ended, back_both, (new, left)) = tokio::time::timeout(Duration::from_secs(90), all)
        .await
        .expect("the hand-over and 2 MiB there and back twice in 90 s");
    assert!(left, "{}", proxy.log());
    assert!(back_ended == large, "what came back is not what was sent");
    assert!(back_both == large, "what came back is not what was sent");
    let log = proxy.log();
    assert!(
        log.contains("0 WebSockets and 17 connections through ports handed to process"),
        "{log}"
    );
    assert!(log.contains("nothing is left to finish"), "{log}");
    for (n, conn) in over_ours.iter_mut().enumerate() {
        let said = format!("after {n}");
        assert_eq!(echoed(conn, said.as_bytes()).await, Ok(()), "{}", new.log());
    }
    for (n, conn) in in_the_clear.iter_mut().enumerate() {
        let said = format!("after {n}");
        assert_eq!(echoed(conn, said.as_bytes()).await, Ok(()), "{}", new.log());
    }
    assert_eq!(echoed(&mut busy_ended, b"and after").await, Ok(()));
    assert_eq!(echoed(&mut busy_both, b"and after").await, Ok(()));
    new.stop();
}

/// A connection through a port is no WebSocket: when the proxy stops, it
/// is closed with nothing added to what its client is sent, also where
/// what came, read as a WebSocket's frames, ends between two of them.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_through_a_port_is_sent_nothing_more_when_the_proxy_stops() {
    if !std::path::Path::new("/proc/net/tls_stat").exists() {
        return;
    }
    let upstream = Echo::start("A", Speaks::Plain).await;
    let (http, port) = (free_port(), free_port());
    let ports = format!(
        "tcp://a.internal.test:{port} {{\n tls internal\n reverse_proxy 127.0.0.1:{}\n}}\n",
        upstream.port
    );
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n grace_period 2\n websocket_handover\n}}\n\
         http://x.test {{\n redirect https://example.com\n}}\n{ports}"
    );
    let mut proxy = Proxy::start(&config, http);
    wait_for_port(port);
    let client = trusting(&root_of(&proxy));
    let mut conn = connect(&client, port, "a.internal.test").await.unwrap();
    assert_eq!(line(&mut conn).await.as_deref(), Some("A"));
    // "A\n", taken for a frame, is the head of a text frame of ten bytes,
    // compressed: these ten end it.
    assert_eq!(echoed(&mut conn, b"0123456789").await, Ok(()));

    proxy.signal("TERM");
    let mut rest = Vec::new();
    let read = conn.read_to_end(&mut rest);
    let _ = tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .expect("closed in the grace period");
    assert!(rest.is_empty(), "{rest:?}");
    assert!(
        proxy.wait_exit(Duration::from_secs(10)),
        "proxy did not exit"
    );
}
