//! Certificates on demand, as far as they go without a certificate
//! authority: the name is read from the handshake, the approval service is
//! asked, and a certificate that is already in storage is served. Obtaining
//! a new one is covered by the Pebble test in `acme.rs`.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// How long the service takes to answer for a name it is slow about.
const SLOW: Duration = Duration::from_secs(5);

/// A service that approves names starting with "ok." and records every
/// name it has answered for.
async fn approval_service() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            let log = log.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 2048];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&head).to_string();
                let line = head.lines().next().unwrap_or("");
                let name = line
                    .split_once("/check?domain=")
                    .and_then(|(_, rest)| rest.split(' ').next())
                    .unwrap_or("?")
                    .to_string();
                let status = if name.starts_with("ok.") {
                    "200 OK"
                } else {
                    "403 Forbidden"
                };
                // Asked about a name that begins with "slow.", it takes
                // its time to say no.
                if name.starts_with("slow.") {
                    tokio::time::sleep(SLOW).await;
                }
                log.lock().unwrap().push(name);
                let _ = conn
                    .write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    (port, asked)
}

#[tokio::test]
async fn asks_before_serving_unknown_names() {
    let upstream = Upstream::start("app").await;
    let (ask, asked) = approval_service().await;
    let (http, https) = (free_port(), free_port());

    // A certificate from an earlier run, for a name no site mentions.
    let dir = tempfile::tempdir().unwrap();
    let stored = dir
        .path()
        .join("store/certs/http___127_0_0_1_1_dir/stored.example.com");
    std::fs::create_dir_all(&stored).unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["stored.example.com".to_string()]).unwrap();
    std::fs::write(stored.join("cert.pem"), cert.cert.pem()).unwrap();
    std::fs::write(stored.join("key.pem"), cert.signing_key.serialize_pem()).unwrap();

    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n storage store\n \
             acme_ca http://127.0.0.1:1/dir\n}}\n\
             :{https} {{\n tls on_demand http://127.0.0.1:{ask}/check\n reverse_proxy :{}\n}}\n\
             internal.test {{\n tls internal\n reverse_proxy :{}\n}}\n",
            upstream.port, upstream.port
        ),
        https,
        &[],
    );
    let fetch = |host: &'static str| async move {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .resolve(host, ([127, 0, 0, 1], https).into())
            .timeout(Duration::from_secs(20))
            .build()
            .unwrap();
        let response = client.get(format!("https://{host}:{https}/")).send().await;
        response.map(|r| r.status().as_u16()).ok()
    };
    let asked_about = |name: &str| asked.lock().unwrap().iter().filter(|n| *n == name).count();

    // A site with a certificate of its own is served as before, and nobody
    // is asked about it.
    assert_eq!(fetch("internal.test").await, Some(200));
    assert_eq!(asked_about("internal.test"), 0);

    // A certificate that is already in storage is served without asking.
    assert_eq!(fetch("stored.example.com").await, Some(200));
    assert_eq!(asked_about("stored.example.com"), 0);
    assert_eq!(fetch("stored.example.com").await, Some(200));

    // A name the service refuses gets no handshake, and is not asked about
    // again right away.
    assert_eq!(fetch("no.example.com").await, None);
    assert_eq!(fetch("no.example.com").await, None);
    assert_eq!(asked_about("no.example.com"), 1);

    // An approved name is asked about and then ordered; with no authority
    // to order from, that fails and is reported.
    assert_eq!(fetch("ok.example.com").await, None);
    assert_eq!(asked_about("ok.example.com"), 1);
    // The log is written by a thread of its own, a moment later.
    eventually("the failed order in the log", || async {
        proxy
            .log()
            .contains("no certificate on demand for ok.example.com: ")
    })
    .await;

    // Names no authority could issue for are not even asked about.
    assert_eq!(fetch("localhost").await, None);
    assert_eq!(asked_about("localhost"), 0);
    // The site still works after all of that.
    assert_eq!(fetch("stored.example.com").await, Some(200));
}

#[tokio::test]
async fn the_service_is_asked_from_a_machine_without_root_certificates() {
    let upstream = Upstream::start("app").await;
    let (ask, asked) = approval_service().await;
    let (http, https) = (free_port(), free_port());
    let roots = common::NoRoots::new();
    let _proxy = Proxy::start_as_program(
        std::path::PathBuf::from(env!("CARGO_BIN_EXE_porten")),
        tempfile::tempdir().unwrap(),
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n storage store\n \
             acme_ca http://127.0.0.1:1/dir\n}}\n\
             :{https} {{\n tls on_demand http://127.0.0.1:{ask}/check\n reverse_proxy :{}\n}}\n",
            upstream.port
        ),
        https,
        &roots.environment(),
    );
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve("ok.example.com", ([127, 0, 0, 1], https).into())
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    let _ = client
        .get(format!("https://ok.example.com:{https}/"))
        .send()
        .await;
    let asked = asked.lock().unwrap();
    assert_eq!(asked.iter().filter(|n| *n == "ok.example.com").count(), 1);
}

/// A handshake that waits for a certificate holds its connection, and a
/// client that has gone has no use for it: its connection is let go while
/// the certificate is still being seen to, which the next client finds.
#[tokio::test]
async fn a_client_that_leaves_is_not_kept_while_its_certificate_is_seen_to() {
    let upstream = Upstream::start("app").await;
    let (ask, asked) = approval_service().await;
    let (http, https, admin) = (free_port(), free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n admin :{admin}\n grace_period 1\n \
             acme_ca http://127.0.0.1:1/dir\n}}\n\
             :{https} {{\n tls on_demand http://127.0.0.1:{ask}/check\n reverse_proxy :{}\n}}\n",
            upstream.port
        ),
        https,
    );
    let under_way = || async {
        let metrics = get(admin, "x", "/metrics").await.body;
        let found = (metrics.lines()).find_map(|l| l.strip_prefix("porten_tls_handshakes "));
        found.map(|n| n.trim().to_string())
    };

    // The client asks for a name, and gives up after a second and a half.
    let began = std::time::Instant::now();
    let impatient = tokio::spawn(async move {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .resolve("slow.example.com", ([127, 0, 0, 1], https).into())
            .timeout(Duration::from_millis(1500))
            .build()
            .unwrap();
        let url = format!("https://slow.example.com:{https}/");
        client.get(url).send().await.is_err()
    });
    eventually("the handshake to wait", || async {
        under_way().await.as_deref() == Some("1")
    })
    .await;
    assert!(impatient.await.unwrap());
    eventually("the connection to be let go", || async {
        under_way().await.as_deref() == Some("0")
    })
    .await;
    // All of which was before the service had answered.
    assert!(began.elapsed() < SLOW, "{:?}", began.elapsed());
    assert!(asked.lock().unwrap().is_empty());

    // The question goes on without the client, and is not put again for
    // the next one that asks for the name.
    eventually("the service to answer", || async {
        !asked.lock().unwrap().is_empty()
    })
    .await;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve("slow.example.com", ([127, 0, 0, 1], https).into())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let again = client
        .get(format!("https://slow.example.com:{https}/"))
        .send()
        .await;
    assert!(again.is_err());
    assert_eq!(*asked.lock().unwrap(), ["slow.example.com"]);
}
