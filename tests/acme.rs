//! Obtains a real certificate from a local Pebble server (Let's Encrypt's
//! test authority). Ignored by default because it needs Docker; run it with
//! `tests/pebble.sh`.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use common::*;

const HOST: &str = "acme-test.example.com";

/// Issuer and fingerprint of the certificate presented for `HOST`.
fn presented(port: u16) -> String {
    presented_for(port, HOST)
}

/// Issuer and fingerprint of the certificate presented for `host`; empty if
/// the handshake fails.
fn presented_for(port: u16, host: &str) -> String {
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            "openssl s_client -connect 127.0.0.1:{port} -servername {host} </dev/null 2>/dev/null \
             | openssl x509 -noout -issuer -fingerprint"
        ))
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[test]
#[ignore = "needs a Pebble server, see tests/pebble.sh"]
fn obtains_stores_and_reuses_a_certificate() {
    let directory = std::env::var("ACME_TEST_DIRECTORY").expect("ACME_TEST_DIRECTORY");
    let root = std::env::var("ACME_TEST_ROOT").expect("ACME_TEST_ROOT");
    // Pebble validates HTTP-01 challenges on this port.
    let http = 5002;
    let https = free_port();
    let storage = tempfile::tempdir().unwrap();
    let proxyfile = format!(
        "{{\n http_port {http}\n https_port {https}\n grace_period 1\n email admin@example.com\n \
         acme_ca {directory}\n acme_ca_root {root}\n storage {}\n}}\n{HOST} {{\n file_server\n}}\n",
        storage.path().display()
    );

    let proxy = Proxy::start(&proxyfile, https);
    // Until the order completes, a self-signed placeholder is served.
    let start = Instant::now();
    let issued = loop {
        let cert = presented(https);
        if cert.contains("Pebble") {
            break cert;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "no certificate from Pebble after 60s; still serving: {cert}"
        );
        std::thread::sleep(Duration::from_millis(500));
    };

    // The certificate, its key and the account are stored privately.
    let ca_dir = std::fs::read_dir(storage.path().join("certs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    for file in ["cert.pem", "key.pem"] {
        let meta = std::fs::metadata(ca_dir.join(HOST).join(file)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{file}");
    }
    // No challenge tokens are left behind.
    let leftovers = std::fs::read_dir(storage.path().join("challenges"))
        .map(|d| d.count())
        .unwrap_or(0);
    assert_eq!(leftovers, 0);

    // A restart serves the stored certificate at once instead of ordering again.
    drop(proxy);
    let _proxy = Proxy::start(&proxyfile, https);
    assert_eq!(presented(https), issued);
}

/// A service that approves `ON_DEMAND_HOST` and nothing else, and counts
/// how often it is asked.
fn approval_service() -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = asked.clone();
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let mut buf = [0u8; 2048];
            let n = conn.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let status = if head.contains(&format!("domain={ON_DEMAND_HOST} ")) {
                "200 OK"
            } else {
                "403 Forbidden"
            };
            let _ = conn.write_all(
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
        }
    });
    (port, asked)
}

const ON_DEMAND_HOST: &str = "on-demand.example.com";

#[test]
#[ignore = "needs a Pebble server, see tests/pebble.sh"]
fn obtains_a_certificate_during_the_first_handshake() {
    use std::sync::atomic::Ordering::SeqCst;
    let directory = std::env::var("ACME_TEST_DIRECTORY").expect("ACME_TEST_DIRECTORY");
    let root = std::env::var("ACME_TEST_ROOT").expect("ACME_TEST_ROOT");
    let http = 5002;
    let https = free_port();
    let (ask, asked) = approval_service();
    let storage = tempfile::tempdir().unwrap();
    let proxyfile = format!(
        "{{\n http_port {http}\n https_port {https}\n grace_period 1\n email admin@example.com\n \
         acme_ca {directory}\n acme_ca_root {root}\n storage {}\n}}\n\
         :{https} {{\n tls on_demand http://127.0.0.1:{ask}/check\n file_server\n}}\n",
        storage.path().display()
    );
    let mut proxy = Proxy::start(&proxyfile, https);

    // Nothing is obtained before a client asks.
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(asked.load(SeqCst), 0);

    // The very first handshake waits for the certificate and gets it.
    let first = presented_for(https, ON_DEMAND_HOST);
    assert!(
        first.contains("Pebble"),
        "first handshake presented: {first}"
    );
    assert_eq!(asked.load(SeqCst), 1);
    // After that it is served from memory, without asking again.
    assert_eq!(presented_for(https, ON_DEMAND_HOST), first);
    assert_eq!(asked.load(SeqCst), 1);

    // A name that is refused gets no certificate.
    assert_eq!(presented_for(https, "refused.example.com"), "");

    // A restart finds the certificate in storage: no new order, no question.
    proxy.restart(https);
    assert_eq!(presented_for(https, ON_DEMAND_HOST), first);
    assert_eq!(
        asked.load(SeqCst),
        2,
        "only the refused name was asked about"
    );
}
