//! The fingerprint of a client: what its opening message of TLS looks
//! like, as a placeholder, a field of the log and what a limit counts by.

mod common;

use common::*;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

/// A proxy with a site that counts by fingerprint and says it in a header
/// of its answers, and what connects to it.
struct Bed {
    https: u16,
    roots: rustls::RootCertStore,
    /// Whether connections begin with a PROXY header that says whose they
    /// are.
    header: bool,
    proxy: Proxy,
    _upstream: Upstream,
}

impl Bed {
    async fn start(global: &str, limit: &str, header: bool) -> Bed {
        let upstream = Upstream::start("app").await;
        let (http, https, admin) = (free_port(), free_port(), free_port());
        let config = format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n admin 127.0.0.1:{admin}\n grace_period 1\n{global} log json {{\n  fields client status fingerprint\n }}\n}}\n\
             a.test {{\n tls internal\n rate_limit {limit}\n header X-Print \"{{fingerprint}}\"\n reverse_proxy 127.0.0.1:{}\n}}\n",
            upstream.port
        );
        let proxy = Proxy::start(&config, https);
        let (ok, root) = proxy.cli(&["root-cert"]);
        assert!(ok, "{root}");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(root.as_bytes()).unwrap())
            .unwrap();
        Bed {
            https,
            roots,
            header,
            proxy,
            _upstream: upstream,
        }
    }

    /// A kind of program: one that offers these protocols in its opening
    /// message.
    fn program(&self, protocols: &[&[u8]]) -> tokio_rustls::TlsConnector {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        tls.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
        tokio_rustls::TlsConnector::from(Arc::new(tls))
    }

    async fn connect(
        &self,
        program: &tokio_rustls::TlsConnector,
        from: &str,
    ) -> TlsStream<TcpStream> {
        (self.connect_after(program, from, b"").await).expect("a handshake")
    }

    /// A connection of a program that sends `first` before its opening
    /// message: `None` if it had no handshake.
    async fn connect_after(
        &self,
        program: &tokio_rustls::TlsConnector,
        from: &str,
        first: &[u8],
    ) -> Option<TlsStream<TcpStream>> {
        let mut tcp = TcpStream::connect(("127.0.0.1", self.https)).await.unwrap();
        if self.header {
            let header = format!("PROXY TCP4 {from} 127.0.0.1 40000 443\r\n");
            tcp.write_all(header.as_bytes()).await.unwrap();
        }
        tcp.write_all(first).await.unwrap();
        let name = ServerName::try_from("a.test").unwrap();
        let shaken = tokio::time::timeout(Duration::from_secs(10), program.connect(name, tcp));
        shaken.await.expect("an end within 10 s").ok()
    }

    /// The status of one request of a program over a connection of its
    /// own, and the fingerprint that the answer names.
    async fn get(&self, program: &tokio_rustls::TlsConnector, from: &str) -> (u16, String) {
        let mut conn = self.connect(program, from).await;
        asked(&mut conn, "").await
    }
}

/// One request over a connection that is kept: the answer's status and the
/// fingerprint it names.
async fn asked(conn: &mut TlsStream<TcpStream>, headers: &str) -> (u16, String) {
    let request = format!("GET / HTTP/1.1\r\nHost: a.test\r\n{headers}\r\n");
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut read = Vec::new();
    let answer = async {
        let mut buf = [0u8; 4096];
        loop {
            let text = String::from_utf8_lossy(&read).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = (head.lines())
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        (name.eq_ignore_ascii_case("content-length"))
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if body.len() >= length {
                    return head.to_string();
                }
            }
            match conn.read(&mut buf).await {
                Ok(n) if n > 0 => read.extend_from_slice(&buf[..n]),
                _ => panic!("the answer ended early: {text}"),
            }
        }
    };
    let head = tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("an answer within 10 s");
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    let print = (head.lines())
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            (name.eq_ignore_ascii_case("x-print")).then(|| value.trim().to_string())
        })
        .unwrap_or_default();
    (status, print)
}

fn is_a_print(print: &str) -> bool {
    print.len() == 16
        && print
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A limit per fingerprint is one share for a kind of program, whatever
/// addresses it comes from: a tool that sends each request from another
/// address is counted as one. Another kind of program has its own share.
#[tokio::test]
async fn a_kind_of_program_has_one_share_whatever_its_address() {
    let bed = Bed::start(" proxy_protocol 127.0.0.1\n", "3/min per fingerprint", true).await;
    let (tool, browser) = (bed.program(&[]), bed.program(&[b"http/1.1"]));
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(10)).await;
    // Three requests, each from an address of another part of the net.
    // The later ones offer the session of the first, which changes what
    // the opening message holds and not what it looks like. Whether the
    // session is taken up is another matter: a worker knows the sessions
    // it began, and where connections are spread over the workers (Linux)
    // the next one mostly comes to another.
    let mut prints = Vec::new();
    for (nth, from) in ["198.51.100.1", "203.0.113.1", "192.0.2.1"]
        .iter()
        .enumerate()
    {
        let mut conn = bed.connect(&tool, from).await;
        let (status, print) = asked(&mut conn, "").await;
        assert_eq!(status, 200);
        assert!(is_a_print(&print), "{print}");
        prints.push(print);
        let kind = conn.get_ref().1.handshake_kind();
        if nth == 0 {
            assert_eq!(kind, Some(rustls::HandshakeKind::Full));
        }
    }
    prints.dedup();
    assert_eq!(prints.len(), 1, "{prints:?}");
    // The fourth is refused, wherever it comes from. (A refusal is the
    // proxy's own answer, which has none of the site's headers.)
    assert_eq!(bed.get(&tool, "198.18.0.1").await.0, 429);
    assert_eq!(bed.get(&tool, "198.51.100.1").await.0, 429);
    // Another kind of program at one of those addresses is somebody else:
    // over one connection, which has one fingerprint for all it asks.
    let mut conn = bed.connect(&browser, "198.51.100.1").await;
    let (status, other) = asked(&mut conn, "").await;
    assert_eq!(status, 200);
    assert!(is_a_print(&other) && other != prints[0], "{other}");
    assert_eq!(asked(&mut conn, "").await, (200, other.clone()));
    assert_eq!(asked(&mut conn, "").await, (200, other.clone()));
    assert_eq!(asked(&mut conn, "").await.0, 429);

    // The log has it as a field, of the refused ones too. It is written a
    // moment after the answer.
    eventually("the log", || async {
        bed.proxy.log().matches("\"status\":429").count() >= 3
    })
    .await;
    let log = bed.proxy.log();
    let lines = |status: u16, print: &str| {
        (log.lines())
            .filter(|line| line.contains(&format!("\"status\":{status}")))
            .filter(|line| line.contains(&format!("\"fingerprint\":\"{print}\"")))
            .count()
    };
    assert_eq!(lines(200, &prints[0]), 3, "{log}");
    assert_eq!(lines(429, &prints[0]), 2, "{log}");
    assert_eq!(lines(200, &other), 3, "{log}");
    assert_eq!(lines(429, &other), 1, "{log}");
}

/// A fingerprint within a part of the net: the same kind of program in
/// another part has its own share.
#[tokio::test]
async fn a_limit_per_fingerprint_and_subnet_counts_a_program_in_a_part_of_the_net() {
    let global = " proxy_protocol 127.0.0.1\n";
    let bed = Bed::start(global, "2/min per subnet fingerprint", true).await;
    let (tool, browser) = (bed.program(&[]), bed.program(&[b"http/1.1"]));
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(10)).await;
    assert_eq!(bed.get(&tool, "198.51.100.1").await.0, 200);
    assert_eq!(bed.get(&tool, "198.51.100.2").await.0, 200);
    assert_eq!(bed.get(&tool, "198.51.100.3").await.0, 429);
    assert_eq!(bed.get(&tool, "198.51.101.3").await.0, 200);
    assert_eq!(bed.get(&browser, "198.51.100.3").await.0, 200);
}

/// What comes through a trusted proxy has no fingerprint: the connection
/// is that proxy's, and what it looks like is the same for every client
/// behind it. Such requests are counted by their client.
#[tokio::test]
async fn a_request_through_a_trusted_proxy_is_counted_by_its_client() {
    let bed = Bed::start(
        " trusted_proxies 127.0.0.1\n",
        "2/min per fingerprint",
        false,
    )
    .await;
    let front = bed.program(&[b"http/1.1"]);
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(10)).await;
    let mut conn = bed.connect(&front, "").await;
    let from = |client: &str| format!("X-Forwarded-For: {client}\r\n");
    // Five clients behind it, over its one connection: each has its own
    // share, and none of their answers names a fingerprint.
    for last in 1..=5 {
        let client = from(&format!("198.51.100.{last}"));
        assert_eq!(asked(&mut conn, &client).await, (200, String::new()));
    }
    let client = from("198.51.100.1");
    assert_eq!(asked(&mut conn, &client).await, (200, String::new()));
    assert_eq!(asked(&mut conn, &client).await, (429, String::new()));
    assert_eq!(asked(&mut conn, &from("198.51.100.2")).await.0, 200);
}

/// Over HTTP/2 a connection has its fingerprint as over HTTP/1.1, for
/// every request it carries.
#[tokio::test]
async fn a_connection_of_http2_has_its_fingerprint() {
    let bed = Bed::start("", "2/min per fingerprint", false).await;
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(10)).await;
    let https = bed.https;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve("a.test", ([127, 0, 0, 1], https).into())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let mut prints = Vec::new();
    for _ in 0..2 {
        let answer = (client.get(format!("https://a.test:{https}/")).send().await).unwrap();
        assert_eq!(answer.version(), reqwest::Version::HTTP_2);
        assert_eq!(answer.status(), 200);
        let print = answer.headers()["x-print"].to_str().unwrap().to_string();
        assert!(is_a_print(&print), "{print}");
        prints.push(print);
    }
    assert_eq!(prints[0], prints[1]);
    let answer = (client.get(format!("https://a.test:{https}/")).send().await).unwrap();
    assert_eq!(answer.status(), 429);
    // Another kind of program from the same address has its own share.
    let other = bed.program(&[b"http/1.1"]);
    let (status, print) = bed.get(&other, "").await;
    assert_eq!(status, 200);
    assert!(is_a_print(&print) && print != prints[0], "{print}");
}

/// A program cannot come without a fingerprint: where the config asks for
/// it, a connection whose opening message cannot be read has no handshake.
/// TLS by itself would take a warning sent before the message, and the
/// program would be counted by its address, apart from its kind.
#[tokio::test]
async fn a_program_that_hides_its_opening_message_has_no_handshake() {
    let bed = Bed::start(" proxy_protocol 127.0.0.1\n", "3/min per fingerprint", true).await;
    let tool = bed.program(&[]);
    // A warning ("no renegotiation") before the opening message.
    let warning = [21, 3, 3, 0, 2, 1, 100];
    let hidden = bed.connect_after(&tool, "198.51.100.1", &warning).await;
    assert!(hidden.is_none());
    // Without it the same program comes in.
    assert_eq!(bed.get(&tool, "198.51.100.1").await.0, 200);
}

/// At an address: a kind of program has its share there, another kind
/// beside it its own, and the same kind at another address too.
#[tokio::test]
async fn a_limit_per_client_and_fingerprint_counts_a_program_at_an_address() {
    let global = " proxy_protocol 127.0.0.1\n";
    let bed = Bed::start(global, "2/min per client fingerprint", true).await;
    let (tool, browser) = (bed.program(&[]), bed.program(&[b"http/1.1"]));
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(10)).await;
    assert_eq!(bed.get(&tool, "198.51.100.1").await.0, 200);
    assert_eq!(bed.get(&tool, "198.51.100.1").await.0, 200);
    assert_eq!(bed.get(&tool, "198.51.100.1").await.0, 429);
    assert_eq!(bed.get(&browser, "198.51.100.1").await.0, 200);
    assert_eq!(bed.get(&tool, "198.51.100.2").await.0, 200);
}

/// With a door that is shut to a banned client, the opening message is
/// read once for both: who is banned has no handshake, and everybody else
/// has, with a fingerprint.
#[tokio::test]
async fn the_fingerprint_is_read_where_a_door_is_shut_too() {
    let rules = "100/min per fingerprint\n ban for 1m after 2 failures {\n  challenge off\n }\n deny /forbidden/* 0.0.0.0/0";
    let bed = Bed::start(" proxy_protocol 127.0.0.1\n", rules, true).await;
    let tool = bed.program(&[]);
    let (banned, other) = ("198.51.100.7", "198.51.100.8");
    let print = bed.get(&tool, other).await.1;
    assert!(is_a_print(&print), "{print}");
    // Banned, and told so until the door is shut.
    let mut shut = false;
    for _ in 0..40 {
        let Some(mut conn) = bed.connect_after(&tool, banned, b"").await else {
            shut = true;
            break;
        };
        let request = b"GET /forbidden/x HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n";
        conn.write_all(request).await.unwrap();
        let mut answer = Vec::new();
        let _ = conn.read_to_end(&mut answer).await;
        let answer = String::from_utf8_lossy(&answer);
        assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    }
    assert!(shut, "the door was never shut");
    // The other comes in as before, and is the same kind of program.
    assert_eq!(bed.get(&tool, other).await, (200, print));
}

/// A connection that ends before its opening message is whole, as a check
/// that only connects makes, is no error where the fingerprint is asked
/// for: nothing of it is in the log.
#[tokio::test]
async fn a_connection_that_only_connects_is_no_error() {
    let bed = Bed::start(" proxy_protocol 127.0.0.1\n", "3/min per fingerprint", true).await;
    let tool = bed.program(&[]);
    for sent in [&b""[..], &[22, 3, 1, 0, 200, 1, 0, 0]] {
        let mut tcp = TcpStream::connect(("127.0.0.1", bed.https)).await.unwrap();
        let header = "PROXY TCP4 198.51.100.9 127.0.0.1 40000 443\r\n";
        tcp.write_all(header.as_bytes()).await.unwrap();
        tcp.write_all(sent).await.unwrap();
        tcp.shutdown().await.unwrap();
        // Until the proxy has closed its side.
        let mut rest = Vec::new();
        let ended = tokio::time::timeout(Duration::from_secs(10), tcp.read_to_end(&mut rest));
        let _ = ended.await.expect("an end within 10 s");
    }
    // A request after them, whose line in the log comes after theirs
    // would have.
    assert_eq!(bed.get(&tool, "198.51.100.1").await.0, 200);
    eventually("the log", || async {
        bed.proxy.log().contains("\"status\":200")
    })
    .await;
    // (The harness's own look at the port came without a PROXY header.)
    let log = bed.proxy.log();
    let errors =
        (log.lines()).filter(|l| l.contains("handshake error") && !l.contains("no PROXY header"));
    assert_eq!(errors.collect::<Vec<_>>(), [""; 0], "{log}");
}
