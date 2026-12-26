//! `tls` in a `reverse_proxy` block: the authorities that the upstreams'
//! certificates are held to, the certificate the proxy shows them, the
//! name it asks for, and no check at all.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// An authority of a test's own, which nothing else trusts, with its
/// certificate in a file.
struct Authority {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    der: CertificateDer<'static>,
    file: tempfile::TempPath,
}

impl Authority {
    fn new(name: &str) -> Authority {
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        (params.distinguished_name).push(rcgen::DnType::CommonName, name);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key).unwrap();
        Authority {
            der: certificate.der().clone(),
            file: written(&certificate.pem()),
            issuer: rcgen::Issuer::new(params, key),
        }
    }

    /// A certificate from it for these names, with the name a client
    /// certificate is known by, and its key.
    fn issue(&self, names: &[&str], common_name: &str) -> Identity {
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let mut params = rcgen::CertificateParams::new(names).unwrap();
        (params.distinguished_name).push(rcgen::DnType::CommonName, common_name);
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = params.signed_by(&key, &self.issuer).unwrap();
        Identity {
            der: certificate.der().clone(),
            key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            cert_file: written(&certificate.pem()),
            key_file: written(&key.serialize_pem()),
        }
    }

    fn path(&self) -> &str {
        self.file.to_str().unwrap()
    }
}

struct Identity {
    der: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    cert_file: tempfile::TempPath,
    key_file: tempfile::TempPath,
}

fn written(text: &str) -> tempfile::TempPath {
    use std::io::Write;
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(text.as_bytes()).unwrap();
    file.into_temp_path()
}

/// How an upstream speaks TLS: with this certificate, and asking clients
/// for one from `clients` if it is given.
fn serving(identity: &Identity, clients: Option<&Authority>) -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap();
    let builder = match clients {
        None => builder.with_no_client_auth(),
        Some(authority) => {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(authority.der.clone()).unwrap();
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build()
            .unwrap();
            builder.with_client_cert_verifier(verifier)
        }
    };
    let mut config = builder
        .with_single_cert(vec![identity.der.clone()], identity.key.clone_key())
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// What an upstream saw: a line for each request.
#[derive(Default)]
struct Seen {
    lines: Mutex<Vec<String>>,
    connections: AtomicUsize,
}

impl Seen {
    fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }
}

/// An upstream over TLS that answers each request with a line of what it
/// saw: which of its connections it came over, the name the client asked
/// for, the name of the certificate it showed, the path and the Host. It
/// keeps its connections unless `close`. The config it speaks with can be
/// changed while it runs.
async fn upstream(
    config: Arc<rustls::ServerConfig>,
    close: bool,
) -> (u16, Arc<Seen>, Arc<Mutex<Arc<rustls::ServerConfig>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let speaks = Arc::new(Mutex::new(config));
    let (all, speaking) = (seen.clone(), speaks.clone());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let config = speaking.lock().unwrap().clone();
            let seen = all.clone();
            tokio::spawn(async move {
                let acceptor = tokio_rustls::TlsAcceptor::from(config);
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let number = seen.connections.fetch_add(1, Ordering::SeqCst) + 1;
                let session = tls.get_ref().1;
                let sni = session.server_name().unwrap_or("-").to_string();
                let client = (session.peer_certificates())
                    .and_then(|certificates| certificates.first())
                    .map_or("-".to_string(), |certificate| {
                        let (_, parsed) = x509_parser::parse_x509_certificate(certificate).unwrap();
                        let name = parsed.subject().iter_common_name().next();
                        name.and_then(|n| n.as_str().ok())
                            .unwrap_or("?")
                            .to_string()
                    });
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    let head = String::from_utf8_lossy(&buf[..end]).to_string();
                    buf.drain(..end);
                    let path = head.split(' ').nth(1).unwrap_or("").to_string();
                    let host = (head.lines())
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("host")
                                .then(|| value.trim().to_string())
                        })
                        .unwrap_or_default();
                    let line =
                        format!("connection={number} sni={sni} client={client} {path} host={host}");
                    seen.lines.lock().unwrap().push(line.clone());
                    let closing = if close { "Connection: close\r\n" } else { "" };
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{closing}\r\n{line}",
                        line.len()
                    );
                    if tls.write_all(answer.as_bytes()).await.is_err() || close {
                        let _ = tls.shutdown().await;
                        return;
                    }
                }
            });
        }
    });
    (port, seen, speaks)
}

/// The answer to a GET of `path` for `host`, over `client`'s connections.
async fn ask(client: &reqwest::Client, port: u16, host: &str, path: &str) -> (u16, String) {
    let url = format!("http://127.0.0.1:{port}{path}");
    let response = client.get(url).header("Host", host).send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.text().await.unwrap())
}

/// An authority named in one route's block is trusted for that route alone.
/// The connections made under it are kept for that route, and never taken
/// by another to the same upstream that trusts what the system trusts: one
/// client, over one connection, asks both routes in turn. The other route
/// is asked last: the proxy closes a client's connection after an error,
/// and on Linux the next one may go to another worker, whose connections
/// to upstreams are its own.
#[tokio::test]
async fn an_authority_is_trusted_by_the_route_that_names_it_alone() {
    let authority = Authority::new("a homelab's own");
    let identity = authority.issue(&["127.0.0.1"], "upstream");
    let (up, seen, _) = upstream(serving(&identity, None), false).await;
    let port = free_port();
    let config = format!(
        "http://a.test:{port} {{\n reverse_proxy https://127.0.0.1:{up} {{\n  tls {{\n   ca {}\n  }}\n }}\n}}\n\
         http://b.test:{port} {{\n reverse_proxy https://127.0.0.1:{up}\n}}\n",
        authority.path()
    );
    let proxy = Proxy::start(&config, port);
    let client = client();

    let (status, body) = ask(&client, port, "a.test", "/first").await;
    assert_eq!(status, 200, "{body}\n{}", proxy.log());
    assert!(body.starts_with("connection=1 "), "{body}");
    // The route keeps its connection.
    let (status, body) = ask(&client, port, "a.test", "/again").await;
    assert_eq!(status, 200, "{body}");
    assert!(body.starts_with("connection=1 "), "{body}");
    // Which the other route does not take.
    let (status, body) = ask(&client, port, "b.test", "/other").await;
    assert_eq!(status, 502, "{body}\n{:?}", seen.lines());
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
    let log = proxy.log();
    assert!(!log.contains("verify off"), "{log}");
}

/// `verify off` takes a certificate that nobody trusts, for a name it is
/// not for, and still asks for the name of `server_name`: also on a machine
/// that trusts no authority at all, as a small container (only Linux reads
/// that it has none). Each load names every route that has it, also one
/// whose canary alone is over TLS.
#[tokio::test]
async fn verify_off_takes_any_certificate() {
    let authority = Authority::new("nobody's");
    let identity = authority.issue(&["somewhere.else"], "upstream");
    let (up, seen, _) = upstream(serving(&identity, None), false).await;
    let (port, elsewhere) = (free_port(), free_port());
    let off = "  tls {\n   verify off\n   server_name nas.home.arpa\n  }\n";
    let config = format!(
        "http://a.test:{port} {{\n reverse_proxy https://127.0.0.1:{up} {{\n{off} }}\n}}\n\
         http://b.test:{port} {{\n reverse_proxy https://127.0.0.1:{up} {{\n{off} }}\n}}\n\
         http://c.test:{port} {{\n reverse_proxy :{elsewhere} {{\n  canary https://127.0.0.1:{up} 0% header X-Canary yes\n{off} }}\n}}\n"
    );
    let roots = NoRoots::new();
    let proxy = Proxy::start_as_program(
        std::path::PathBuf::from(env!("CARGO_BIN_EXE_porten")),
        tempfile::tempdir().unwrap(),
        &config,
        port,
        &roots.environment(),
    );
    let (status, body) = ask(&client(), port, "a.test", "/").await;
    assert_eq!(status, 200, "{body}\n{}", proxy.log());
    assert_eq!(
        seen.lines(),
        ["connection=1 sni=nas.home.arpa client=- / host=a.test"]
    );
    let warned = |log: &str| {
        log.matches(&format!(
            "reverse_proxy https://127.0.0.1:{up} has \"verify off\""
        ))
        .count()
    };
    // A line is in the log a moment after it is said: another thread
    // writes it, also once a reload has been answered.
    eventually("a warning for each route", || async {
        warned(&proxy.log()) == 3
    })
    .await;
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(ok, "{said}");
    eventually("the same again for the reload", || async {
        warned(&proxy.log()) == 6
    })
    .await;
}

/// `server_name` is the name asked for and the one the certificate is held
/// to, in place of the upstream's address. The Host of the request is the
/// client's still.
#[tokio::test]
async fn server_name_is_asked_for_and_held_to() {
    let authority = Authority::new("a homelab's own");
    let identity = authority.issue(&["backend.internal"], "upstream");
    let (up, seen, _) = upstream(serving(&identity, None), false).await;
    let port = free_port();
    let config = format!(
        "http://a.test:{port} {{\n reverse_proxy https://127.0.0.1:{up} {{\n  tls {{\n   ca {ca}\n   server_name backend.internal\n  }}\n }}\n}}\n\
         http://b.test:{port} {{\n reverse_proxy https://127.0.0.1:{up} {{\n  tls {{\n   ca {ca}\n  }}\n }}\n}}\n",
        ca = authority.path()
    );
    let proxy = Proxy::start(&config, port);
    let client = client();
    let (status, body) = ask(&client, port, "a.test", "/x").await;
    assert_eq!(status, 200, "{body}\n{}", proxy.log());
    assert_eq!(
        body,
        "connection=1 sni=backend.internal client=- /x host=a.test"
    );
    // Held to its address, the certificate is not for it.
    let (status, _) = ask(&client, port, "b.test", "/y").await;
    assert_eq!(status, 502);
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
}

/// The proxy shows the certificate of `client_cert` to an upstream that
/// asks for one; a route without it is refused there, and does not take
/// the connections of the route that has it.
#[tokio::test]
async fn a_client_certificate_is_shown_to_the_upstream() {
    let authority = Authority::new("a homelab's own");
    let identity = authority.issue(&["127.0.0.1"], "upstream");
    let clients = Authority::new("the clients'");
    let proxy_identity = clients.issue(&["porten.internal"], "the proxy");
    let (up, seen, _) = upstream(serving(&identity, Some(&clients)), false).await;
    let port = free_port();
    let config = format!(
        "http://a.test:{port} {{\n reverse_proxy https://127.0.0.1:{up} {{\n  tls {{\n   ca {ca}\n   client_cert {cert} {key}\n  }}\n }}\n}}\n\
         http://b.test:{port} {{\n reverse_proxy https://127.0.0.1:{up} {{\n  tls {{\n   ca {ca}\n  }}\n }}\n}}\n",
        ca = authority.path(),
        cert = proxy_identity.cert_file.to_str().unwrap(),
        key = proxy_identity.key_file.to_str().unwrap(),
    );
    let proxy = Proxy::start(&config, port);
    let client = client();
    let (status, body) = ask(&client, port, "a.test", "/x").await;
    assert_eq!(status, 200, "{body}\n{}", proxy.log());
    assert_eq!(body, "connection=1 sni=- client=the proxy /x host=a.test");
    let (status, _) = ask(&client, port, "b.test", "/y").await;
    assert_eq!(status, 502, "{:?}", seen.lines());
    assert_eq!(seen.connections.load(Ordering::SeqCst), 1);
}

/// The health checks of a route are made with its settings: an upstream
/// that only they reach is checked over TLS, and found up.
#[tokio::test]
async fn health_checks_are_made_with_the_routes_settings() {
    let authority = Authority::new("a homelab's own");
    let identity = authority.issue(&["backend.internal"], "upstream");
    let (up, seen, _) = upstream(serving(&identity, None), true).await;
    let (port, admin) = (free_port(), free_port());
    let config = format!(
        "{{\n admin 127.0.0.1:{admin}\n}}\n\
         http://a.test:{port} {{\n reverse_proxy https://127.0.0.1:{up} {{\n  health_check /up\n  tls {{\n   ca {}\n   server_name backend.internal\n  }}\n }}\n}}\n",
        authority.path()
    );
    let proxy = Proxy::start(&config, port);
    let checked = || {
        (seen.lines().iter())
            .any(|line| line.ends_with(" sni=backend.internal client=- /up host=127.0.0.1"))
    };
    let since = Instant::now();
    while !checked() {
        assert!(
            since.elapsed() < Duration::from_secs(20),
            "{:?}\n{}",
            seen.lines(),
            proxy.log()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let metrics = format!("http://127.0.0.1:{admin}/metrics");
    let healthy = format!("porten_upstream_healthy{{upstream=\"127.0.0.1:{up}\"}} 1");
    let all = client()
        .get(metrics)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(all.contains(&healthy), "{all}");
    let log = proxy.log();
    assert!(!log.contains("unhealthy"), "{log}");
}

/// The files are read at every reload, also where the Proxyfile is the same:
/// an authority renewed at the same path is trusted from then on. A file
/// that cannot be used fails the reload, and what runs goes on as it was.
#[tokio::test]
async fn the_files_are_read_again_at_a_reload() {
    let first = Authority::new("the first");
    let (up, _, speaks) = upstream(
        serving(&first.issue(&["127.0.0.1"], "upstream"), None),
        true,
    )
    .await;
    let port = free_port();
    let ca = first.path().to_string();
    let config = format!(
        "http://a.test:{port} {{\n reverse_proxy https://127.0.0.1:{up} {{\n  tls {{\n   ca {ca}\n  }}\n }}\n}}\n"
    );
    let proxy = Proxy::start(&config, port);
    let client = client();
    assert_eq!(
        ask(&client, port, "a.test", "/").await.0,
        200,
        "{}",
        proxy.log()
    );

    // The upstream's certificate is from another authority now, and the
    // file of the first says so after it.
    let second = Authority::new("the second");
    *speaks.lock().unwrap() = serving(&second.issue(&["127.0.0.1"], "upstream"), None);
    assert_eq!(ask(&client, port, "a.test", "/").await.0, 502);
    std::fs::copy(second.path(), &ca).unwrap();
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(ok, "{said}");
    assert_eq!(
        ask(&client, port, "a.test", "/").await.0,
        200,
        "{}",
        proxy.log()
    );

    // What cannot be used fails the reload.
    let missing = format!("{ca}.gone");
    let bad = Authority::new("a third");
    let identity = bad.issue(&["porten.internal"], "the proxy");
    let encrypted = written(
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIBvTBXBgkqhkiG9w0BBQ0wSjApBgkqhkiG9w0BBQwwHAQI\n-----END ENCRYPTED PRIVATE KEY-----\n",
    );
    let not_pem = written("not a certificate\n");
    let cert = identity.cert_file.to_str().unwrap();
    let other_key = bad.issue(&["porten.internal"], "the proxy").key_file;
    for (inner, says) in [
        (
            format!("ca {missing}"),
            format!("reverse_proxy tls: {missing}:"),
        ),
        (
            format!("ca {}", not_pem.to_str().unwrap()),
            "there is no certificate in it".to_string(),
        ),
        (
            format!(
                "ca {ca}\n   client_cert {cert} {}",
                encrypted.to_str().unwrap()
            ),
            "the key is encrypted".to_string(),
        ),
        (
            format!(
                "ca {ca}\n   client_cert {cert} {}",
                other_key.to_str().unwrap()
            ),
            format!("client_cert {cert}"),
        ),
    ] {
        let config = format!(
            "http://a.test:{port} {{\n reverse_proxy https://127.0.0.1:{up} {{\n  tls {{\n   {inner}\n  }}\n }}\n}}\n"
        );
        std::fs::write(&proxy.config, config).unwrap();
        let (ok, said) = proxy.cli(&["reload"]);
        assert!(!ok, "{inner}: {said}");
        assert!(said.contains(&says), "{inner}: {said}");
        assert_eq!(ask(&client, port, "a.test", "/").await.0, 200, "{inner}");
    }
}

/// With `--watch`, a file of a tls block that changes is read as the
/// Proxyfile is when it changes: an authority renewed in place is trusted
/// without a word to the proxy.
#[tokio::test]
async fn a_file_renewed_in_place_is_read_with_watch() {
    let first = Authority::new("the first");
    let identity = first.issue(&["127.0.0.1"], "upstream");
    let (up, _, speaks) = upstream(serving(&identity, None), true).await;
    let port = free_port();
    let ca = first.path().to_string();
    let config = format!(
        "http://a.test:{port} {{\n reverse_proxy https://127.0.0.1:{up} {{\n  tls {{\n   ca {ca}\n  }}\n }}\n}}\n"
    );
    let proxy = Proxy::start_in(tempfile::tempdir().unwrap(), &config, port, &["--watch"]);
    let client = client();
    assert_eq!(
        ask(&client, port, "a.test", "/").await.0,
        200,
        "{}",
        proxy.log()
    );
    let second = Authority::new("the second");
    *speaks.lock().unwrap() = serving(&second.issue(&["127.0.0.1"], "upstream"), None);
    assert_eq!(ask(&client, port, "a.test", "/").await.0, 502);
    std::fs::copy(second.path(), &ca).unwrap();
    eventually("the renewed authority", || async {
        ask(&client, port, "a.test", "/").await.0 == 200
    })
    .await;
}
