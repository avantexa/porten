//! A banned client that keeps coming is no longer answered: its
//! connections are closed before their TLS or QUIC handshake.

mod common;

use common::*;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

/// How often a banned client is told so before the door is shut to it, and
/// how long it is shut the first time: `shut::AT_ONCE` and `shut::FIRST`.
const AT_ONCE: usize = 8;
const FIRST: Duration = Duration::from_secs(10);

/// What a browser sends with a request for a page.
const PAGE: &str = "Sec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n";

/// A proxy with sites that ban after two refusals, and what connects to it.
struct Bed {
    https: u16,
    admin: u16,
    tls: tokio_rustls::TlsConnector,
    root: String,
    /// Whether connections begin with a PROXY header that says whose they
    /// are.
    header: bool,
    proxy: Proxy,
    _upstream: Upstream,
}

impl Bed {
    /// `a.test` and `b.test` refuse a banned client, `c.test` lets a
    /// browser show that it is not the one that was banned.
    async fn start(global: &str, header: bool) -> Bed {
        let upstream = Upstream::start("app").await;
        let (http, https, admin) = (free_port(), free_port(), free_port());
        let site = |name: &str, ban: &str| {
            format!(
                "{name} {{\n tls internal\n ban for 1m after 2 failures{ban}\n deny /forbidden/* 0.0.0.0/0\n reverse_proxy 127.0.0.1:{}\n}}\n",
                upstream.port
            )
        };
        let plain = " {\n  challenge off\n }";
        let config = format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n admin 127.0.0.1:{admin}\n grace_period 1\n{global}}}\n{}{}{}",
            site("a.test", plain),
            site("b.test", plain),
            site("c.test", ""),
        );
        let proxy = Proxy::start(&config, https);
        let (ok, root) = proxy.cli(&["root-cert"]);
        assert!(ok, "{root}");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(root.as_bytes()).unwrap())
            .unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Bed {
            https,
            admin,
            tls: tokio_rustls::TlsConnector::from(Arc::new(tls)),
            root,
            header,
            proxy,
            _upstream: upstream,
        }
    }

    /// A connection of `client` for the site `name`, after its handshake:
    /// `None` if there was none.
    async fn connect(&self, client: &str, name: &str) -> Option<TlsStream<TcpStream>> {
        self.connect_with(&self.tls, client, name).await
    }

    async fn connect_with(
        &self,
        tls: &tokio_rustls::TlsConnector,
        client: &str,
        name: &str,
    ) -> Option<TlsStream<TcpStream>> {
        let mut tcp = TcpStream::connect(("127.0.0.1", self.https)).await.unwrap();
        if self.header {
            let header = format!("PROXY TCP4 {client} 127.0.0.1 40000 443\r\n");
            tcp.write_all(header.as_bytes()).await.unwrap();
        }
        let name = ServerName::try_from(name.to_string()).unwrap();
        let shaken = tokio::time::timeout(Duration::from_secs(10), tls.connect(name, tcp));
        shaken.await.expect("an end within 10 s").ok()
    }

    /// The status of one request over a connection of its own, and whether
    /// the proxy said that it closes the connection: `None` if there was no
    /// handshake.
    async fn get(&self, client: &str, host: &str, path: &str) -> Option<(u16, bool)> {
        let mut conn = self.connect(client, host).await?;
        let answer = asked(&mut conn, host, path, "").await;
        Some((answer.status, answer.closes))
    }

    /// Has `client` banned from `host`, and waits for the ban: a refusal
    /// is counted a moment after its answer. What the client asks in that
    /// moment is let in, and refused on its way if the ban begins then,
    /// which is not being told that it is banned: the connection is closed
    /// with that answer, and the door does not count it.
    async fn ban(&self, client: &str, host: &str) {
        for _ in 0..2 {
            let refused = self.get(client, host, "/forbidden/x").await;
            assert_eq!(refused.map(|(status, _)| status), Some(403));
        }
        eventually("the ban", || async {
            let (ok, report) = self.proxy.cli(&["security"]);
            assert!(ok, "{report}");
            let report: serde_json::Value = serde_json::from_str(&report).unwrap();
            (report["bans"].as_array().unwrap().iter())
                .any(|ban| ban["client"] == client && ban["site"] == host)
        })
        .await;
    }

    async fn closed_at_the_door(&self) -> f64 {
        let metrics = get(self.admin, "x", "/metrics").await.body;
        let line = (metrics.lines())
            .find(|line| line.starts_with("porten_banned_connections_closed_total "))
            .unwrap_or_else(|| panic!("{metrics}"));
        line.rsplit(' ').next().unwrap().parse().unwrap()
    }
}

struct Answer {
    status: u16,
    /// `Connection: close` was among its headers.
    closes: bool,
    head: String,
    body: String,
}

/// One request over a connection that is kept, and its answer.
async fn asked(conn: &mut TlsStream<TcpStream>, host: &str, path: &str, headers: &str) -> Answer {
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{headers}\r\n");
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
                    return (head.to_string(), body.to_string());
                }
            }
            match conn.read(&mut buf).await {
                Ok(n) if n > 0 => read.extend_from_slice(&buf[..n]),
                _ => panic!("the answer ended early: {text}"),
            }
        }
    };
    let (head, body) = tokio::time::timeout(Duration::from_secs(10), answer)
        .await
        .expect("an answer within 10 s");
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    let closes = head.to_ascii_lowercase().contains("\r\nconnection: close");
    Answer {
        status,
        closes,
        head,
        body,
    }
}

/// Works out the task of a challenge page for a salt, as the page's script
/// does, and returns the cookie's value.
fn work(page: &str, salt: &str) -> String {
    let task = page.split("\"porten-clearance ").nth(1).unwrap();
    let mut words = task.split(' ');
    let (subject, until) = (words.next().unwrap(), words.next().unwrap());
    (0u64..)
        .find_map(|n| {
            let text = format!("porten-clearance {subject} {until} {salt} {n}");
            let hash = ring::digest::digest(&ring::digest::SHA256, text.as_bytes());
            (hash.as_ref()[..2] == [0, 0]).then(|| format!("{until}.{salt}.{n}"))
        })
        .unwrap()
}

/// A banned client is told so a few times, each with a handshake. Then the
/// door of that site is shut to its address: no handshake, no answer, no
/// line in the log. Not to another client, not for another site, and not
/// once the ban is lifted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_banned_client_that_keeps_coming_is_closed_at_the_door() {
    let bed = Bed::start(" proxy_protocol 127.0.0.1\n", true).await;
    let (banned, other) = ("198.51.100.7", "198.51.100.8");
    bed.ban(banned, "a.test").await;
    // A connection that is kept from before the door is shut.
    let mut kept = bed.connect(banned, "a.test").await.unwrap();
    let first = asked(&mut kept, "a.test", "/", "").await;
    assert_eq!((first.status, first.closes), (403, false), "{}", first.head);
    for _ in 1..AT_ONCE {
        assert_eq!(bed.get(banned, "a.test", "/").await, Some((403, false)));
    }
    assert_eq!(bed.closed_at_the_door().await, 0.0);

    // Once too often: that one is answered and its connection closed, and
    // the next has no handshake.
    assert_eq!(bed.get(banned, "a.test", "/").await, Some((403, true)));
    let shut = std::time::Instant::now();
    assert_eq!(bed.get(banned, "a.test", "/").await, None);
    assert_eq!(bed.get(banned, "a.test", "/").await, None);
    assert_eq!(bed.closed_at_the_door().await, 2.0);
    // What is asked over the connection from before is answered, and that
    // connection closed.
    let again = asked(&mut kept, "a.test", "/", "").await;
    assert_eq!((again.status, again.closes), (403, true), "{}", again.head);
    let mut rest = Vec::new();
    let end = tokio::time::timeout(Duration::from_secs(10), kept.read_to_end(&mut rest));
    assert!(end.await.is_ok(), "the connection was not closed");

    // The site that did not ban it serves it, and the site that did serves
    // everybody else.
    assert_eq!(bed.get(banned, "b.test", "/").await, Some((200, false)));
    assert_eq!(bed.get(other, "a.test", "/").await, Some((200, false)));
    // One that names no site of the proxy has no handshake either, while a
    // site keeps it out; anybody else has, for what it is worth.
    assert!(bed.connect(banned, "nowhere.test").await.is_none());
    assert_eq!(bed.closed_at_the_door().await, 3.0);
    // A site's door is its own: one that two sites banned, and that kept
    // coming to the one, is still told by the other.
    let twice = "198.51.100.9";
    for host in ["a.test", "b.test"] {
        bed.ban(twice, host).await;
    }
    for _ in 0..AT_ONCE {
        assert_eq!(bed.get(twice, "a.test", "/").await, Some((403, false)));
    }
    assert_eq!(bed.get(twice, "a.test", "/").await, Some((403, true)));
    assert_eq!(bed.get(twice, "a.test", "/").await, None);
    assert_eq!(bed.get(twice, "b.test", "/").await, Some((403, false)));
    assert_eq!(bed.closed_at_the_door().await, 4.0);

    // The door opens again after ten seconds, for a page and what comes
    // with it, and is shut for longer then.
    tokio::time::sleep(FIRST.saturating_sub(shut.elapsed()) + Duration::from_millis(500)).await;
    for _ in 0..3 {
        assert_eq!(bed.get(banned, "a.test", "/").await, Some((403, false)));
    }
    assert_eq!(bed.get(banned, "a.test", "/").await, Some((403, true)));
    assert_eq!(bed.get(banned, "a.test", "/").await, None);
    assert_eq!(bed.closed_at_the_door().await, 5.0);

    // Not one line for each in the log: one that says it happens, every
    // ten seconds at the most.
    let log = bed.proxy.log();
    assert!(
        !log.contains("the client is banned and keeps coming"),
        "{log}"
    );
    let said = "connections of banned clients that keep coming are closed before their handshake";
    assert!((1..=2).contains(&log.matches(said).count()), "{log}");

    // The door is the ban's: lifted, the client is served at once.
    let (ok, said) = bed.proxy.cli(&["unban", banned]);
    assert!(ok, "{said}");
    assert_eq!(bed.get(banned, "a.test", "/").await, Some((200, false)));
    assert_eq!(bed.closed_at_the_door().await, 5.0);
}

/// Over HTTP/2 a client asks again and again over one connection. Once it
/// was told too often, the connection is told to go, and the next has to
/// come to the door.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_of_http2_is_told_to_go() {
    let bed = Bed::start(" proxy_protocol 127.0.0.1\n", true).await;
    let banned = "198.51.100.9";
    bed.ban(banned, "a.test").await;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(bed.root.as_bytes()).unwrap())
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let conn = bed.connect_with(&tls, banned, "a.test").await.unwrap();
    let (mut client, connection) = h2::client::handshake(conn).await.unwrap();
    let ended = tokio::spawn(connection);
    let ask = async |client: &mut h2::client::SendRequest<bytes::Bytes>| {
        let request = http::Request::get("https://a.test/").body(()).unwrap();
        let (response, _) = client.send_request(request, true).ok()?;
        Some(response.await.ok()?.status().as_u16())
    };
    for _ in 0..=AT_ONCE {
        assert_eq!(ask(&mut client).await, Some(403));
    }
    // It is told to go: the connection ends by itself, with nothing asked.
    let end = tokio::time::timeout(Duration::from_secs(10), ended);
    assert!(end.await.is_ok(), "the connection was not ended");
    // And the next has no handshake.
    assert!(bed.connect_with(&tls, banned, "a.test").await.is_none());
    assert_eq!(bed.closed_at_the_door().await, 1.0);
}

/// Where a browser behind the banned address did the work that shows it
/// is not the one that was banned, the door stays open to the address: the
/// cookie that lets it in is said after the handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_door_stays_open_where_somebody_showed_itself() {
    let bed = Bed::start(" proxy_protocol 127.0.0.1\n", true).await;
    let (shared, alone) = ("198.51.100.20", "198.51.100.21");
    for client in [shared, alone] {
        bed.ban(client, "c.test").await;
    }
    // A browser behind the first is shown the task, does it and is let in.
    let mut browser = bed.connect(shared, "c.test").await.unwrap();
    let page = asked(&mut browser, "c.test", "/", PAGE).await;
    assert_eq!(page.status, 403);
    let done = work(&page.body, "00112233445566778899aabbccddeeff");
    let mut sent = bed.connect(shared, "c.test").await.unwrap();
    let send = format!(
        "POST /.well-known/porten-clearance HTTP/1.1\r\nHost: c.test\r\nporten-clearance: {done}\r\nSec-Fetch-Site: same-origin\r\nContent-Length: 0\r\n\r\n"
    );
    sent.write_all(send.as_bytes()).await.unwrap();
    let mut answer = [0u8; 12];
    sent.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"HTTP/1.1 204");
    let cookie = format!("Cookie: porten_clearance={done}\r\n");
    let mut browser = bed.connect(shared, "c.test").await.unwrap();
    assert_eq!(
        asked(&mut browser, "c.test", "/", &cookie).await.status,
        200
    );

    // Whatever else comes from that address without the cookie is told that
    // it is banned, however often: each has its handshake.
    for _ in 0..3 * AT_ONCE {
        let told = bed.get(shared, "c.test", "/").await;
        assert_eq!(told.map(|(status, _)| status), Some(403));
    }
    // And the browser comes in over a new connection.
    let mut browser = bed.connect(shared, "c.test").await.unwrap();
    assert_eq!(
        asked(&mut browser, "c.test", "/", &cookie).await.status,
        200
    );
    assert_eq!(bed.closed_at_the_door().await, 0.0);

    // Where nobody did, the door is shut as anywhere.
    for _ in 0..=AT_ONCE {
        let told = bed.get(alone, "c.test", "/").await;
        assert_eq!(told.map(|(status, _)| status), Some(403));
    }
    assert_eq!(bed.get(alone, "c.test", "/").await, None);
    assert_eq!(bed.closed_at_the_door().await, 1.0);
}

/// Tries to open a QUIC connection to the proxy: what came of it if it was
/// not opened, and how long that took to know.
async fn quic(port: u16, host: &str, root_pem: &str) -> (Option<String>, Duration) {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(root_pem.as_bytes()).unwrap())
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
    let asked = std::time::Instant::now();
    let connecting = endpoint
        .connect(([127, 0, 0, 1], port).into(), host)
        .unwrap();
    let came = match tokio::time::timeout(Duration::from_secs(5), connecting).await {
        Ok(Ok(_)) => None,
        Ok(Err(e)) => Some(e.to_string()),
        Err(_) => Some("no answer in five seconds".to_string()),
    };
    (came, asked.elapsed())
}

/// A connection says whose it is by where it comes from, without a header
/// before it. And QUIC does not say which site it is for before its
/// handshake: an address that a site shut its door to is told at once to
/// go on over TCP, whatever it asks for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_is_refused_while_a_door_is_shut() {
    let bed = Bed::start(" http3\n", false).await;
    let me = "127.0.0.1";
    assert_eq!(quic(bed.https, "b.test", &bed.root).await.0, None);
    bed.ban(me, "a.test").await;
    for _ in 0..AT_ONCE {
        assert_eq!(bed.get(me, "a.test", "/").await, Some((403, false)));
    }
    // Banned and told, and QUIC is still taken: the door is not shut yet.
    assert_eq!(quic(bed.https, "b.test", &bed.root).await.0, None);
    assert_eq!(bed.get(me, "a.test", "/").await, Some((403, true)));
    assert_eq!(bed.get(me, "a.test", "/").await, None);
    for name in ["a.test", "b.test"] {
        let (came, took) = quic(bed.https, name, &bed.root).await;
        assert!(came.is_some(), "a QUIC connection for {name}");
        assert!(took < Duration::from_secs(2), "{came:?} after {took:?}");
    }
    // Three, and one more for each first packet that the client sent again.
    let closed = bed.closed_at_the_door().await;
    assert!((3.0..=6.0).contains(&closed), "{closed}");
    // Over TCP the other site is there.
    assert_eq!(bed.get(me, "b.test", "/").await, Some((200, false)));
}

/// A proxy in front brings the requests of many over a connection of its
/// own. A banned client behind it is told that it is banned however often
/// it asks: the connection is the front's, and it is not closed for it, nor
/// is the front closed at the door.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_connection_of_a_proxy_in_front_is_not_closed() {
    let bed = Bed::start(" trusted_proxies 127.0.0.1\n", false).await;
    let (banned, other) = (
        "X-Forwarded-For: 198.51.100.40\r\n",
        "X-Forwarded-For: 198.51.100.41\r\n",
    );
    let mut front = bed.connect("", "a.test").await.unwrap();
    for _ in 0..2 {
        let refused = asked(&mut front, "a.test", "/forbidden/x", banned).await;
        assert_eq!(refused.status, 403);
    }
    for _ in 0..2 * AT_ONCE {
        let told = asked(&mut front, "a.test", "/", banned).await;
        assert_eq!((told.status, told.closes), (403, false));
    }
    // Somebody else behind the front is served over it, and the front's
    // next connection has its handshake.
    assert_eq!(asked(&mut front, "a.test", "/", other).await.status, 200);
    let mut next = bed.connect("", "a.test").await.unwrap();
    assert_eq!(asked(&mut next, "a.test", "/", banned).await.status, 403);
    assert_eq!(bed.closed_at_the_door().await, 0.0);
}

/// A browser that has a connection when the door is shut keeps it: it is
/// shown the task over it and sends the work in over it, which a new
/// connection could not do. A program's is told to go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_browser_does_the_task_over_the_connection_it_has() {
    let bed = Bed::start(" proxy_protocol 127.0.0.1\n", true).await;
    let shared = "198.51.100.50";
    bed.ban(shared, "c.test").await;
    let mut browser = bed.connect(shared, "c.test").await.unwrap();
    let mut program = bed.connect(shared, "c.test").await.unwrap();
    // Something else behind the address asks until the door is shut.
    for _ in 0..AT_ONCE {
        assert_eq!(bed.get(shared, "c.test", "/").await, Some((403, false)));
    }
    assert_eq!(bed.get(shared, "c.test", "/").await, Some((403, true)));
    assert_eq!(bed.get(shared, "c.test", "/").await, None);
    // A program's connection, which says nothing of a browser, is told to
    // go with its next answer.
    let told = asked(&mut program, "c.test", "/", "").await;
    assert_eq!((told.status, told.closes), (403, true));

    // The browser is shown the task, and asks for what a page asks for
    // besides: its connection stays.
    let page = asked(&mut browser, "c.test", "/", PAGE).await;
    assert_eq!((page.status, page.closes), (403, false), "{}", page.head);
    let icon = "Sec-Fetch-Mode: no-cors\r\nSec-Fetch-Dest: image\r\n";
    let icon = asked(&mut browser, "c.test", "/favicon.ico", icon).await;
    assert_eq!((icon.status, icon.closes), (403, false), "{}", icon.head);
    let done = work(&page.body, "ffeeddccbbaa99887766554433221100");
    let send = format!(
        "POST /.well-known/porten-clearance HTTP/1.1\r\nHost: c.test\r\nporten-clearance: {done}\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: cors\r\nContent-Length: 0\r\n\r\n"
    );
    browser.write_all(send.as_bytes()).await.unwrap();
    let mut answer = [0u8; 12];
    browser.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"HTTP/1.1 204");
    // From then on the door is open to the address: the browser comes in
    // over a new connection.
    let cookie = format!("Cookie: porten_clearance={done}\r\n");
    let mut again = bed.connect(shared, "c.test").await.unwrap();
    assert_eq!(asked(&mut again, "c.test", "/", &cookie).await.status, 200);
}

/// A client of HTTP/2 that takes no notice of anything it is told: it
/// acknowledges nothing, and asks when it likes.
struct Deaf {
    conn: TlsStream<TcpStream>,
    stream: u32,
    /// The answers that began, and the codes of the GOAWAYs.
    answers: usize,
    told_to_go: Vec<u32>,
    ended: bool,
}

impl Deaf {
    async fn begin(mut conn: TlsStream<TcpStream>) -> Deaf {
        conn.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        // Its settings: none.
        conn.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
        Deaf {
            conn,
            stream: 1,
            answers: 0,
            told_to_go: Vec::new(),
            ended: false,
        }
    }

    /// Asks `host` for `/`. Whether it could be sent.
    async fn ask(&mut self, host: &str) -> bool {
        // GET, https, "/", and the authority as it is written.
        let mut block = vec![0x82, 0x87, 0x84, 0x01, host.len() as u8];
        block.extend_from_slice(host.as_bytes());
        // HEADERS that end the headers and the stream.
        let mut frame = vec![0, 0, block.len() as u8, 1, 0x05];
        frame.extend_from_slice(&self.stream.to_be_bytes());
        frame.extend_from_slice(&block);
        self.stream += 2;
        self.conn.write_all(&frame).await.is_ok()
    }

    /// Reads what the proxy sends until `enough` says so, the connection
    /// ends or `limit` is over. Whether `enough` did.
    async fn hear(&mut self, limit: Duration, enough: impl Fn(&Deaf) -> bool) -> bool {
        let by = tokio::time::Instant::now() + limit;
        while !enough(self) && !self.ended {
            let mut head = [0u8; 9];
            match tokio::time::timeout_at(by, self.conn.read_exact(&mut head)).await {
                Err(_) => return false,
                Ok(Err(_)) => {
                    self.ended = true;
                    break;
                }
                Ok(Ok(_)) => {}
            }
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
            let mut payload = vec![0u8; length];
            match tokio::time::timeout_at(by, self.conn.read_exact(&mut payload)).await {
                Err(_) => return false,
                Ok(Err(_)) => {
                    self.ended = true;
                    break;
                }
                Ok(Ok(_)) => {}
            }
            match head[3] {
                1 => self.answers += 1,
                7 => {
                    let code = [payload[4], payload[5], payload[6], payload[7]];
                    self.told_to_go.push(u32::from_be_bytes(code));
                }
                _ => {}
            }
        }
        enough(self)
    }
}

/// A connection of HTTP/2 that was told to go and stays is closed: when
/// nothing is asked over it for a while, and when it goes on asking.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_of_http2_that_stays_is_closed() {
    let bed = Bed::start(" proxy_protocol 127.0.0.1\n", true).await;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(bed.root.as_bytes()).unwrap())
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let (silent, asking) = ("198.51.100.60", "198.51.100.61");
    let mut told = Vec::new();
    for banned in [silent, asking] {
        bed.ban(banned, "a.test").await;
        let conn = bed.connect_with(&tls, banned, "a.test").await.unwrap();
        let mut deaf = Deaf::begin(conn).await;
        for _ in 0..=AT_ONCE {
            assert!(deaf.ask("a.test").await);
        }
        let all = |deaf: &Deaf| deaf.answers == AT_ONCE + 1 && !deaf.told_to_go.is_empty();
        assert!(deaf.hear(Duration::from_secs(10), all).await);
        // Told to go, with no error: what it has under way is answered.
        assert_eq!(deaf.told_to_go, [0]);
        told.push(deaf);
    }
    let (mut silent, mut asking) = (told.remove(0), told.remove(0));

    // What a client sent before it could have heard is not held against
    // it, however much that is: it is answered, and the connection stays.
    for _ in 0..7 {
        for _ in 0..20 {
            assert!(asking.ask("a.test").await);
        }
        let so_far = asking.answers;
        let more = move |deaf: &Deaf| deaf.answers >= so_far + 20;
        assert!(asking.hear(Duration::from_secs(10), more).await);
    }
    assert_eq!(asking.told_to_go, [0]);
    assert!(!asking.ended);

    // One goes on asking, and is answered while it has not heard: over a
    // hundred times, and no further. What it asks in the first second is
    // not counted: it may not have heard yet.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let before = asking.answers;
    let mut sent = 0;
    while !asking.ended && sent < 400 {
        for _ in 0..20 {
            sent += usize::from(asking.ask("a.test").await);
        }
        let so_far = asking.answers;
        let more = move |deaf: &Deaf| deaf.answers >= so_far + 20;
        asking.hear(Duration::from_secs(10), more).await;
    }
    assert!(asking.ended, "it was answered {} times", asking.answers);
    // ENHANCE_YOUR_CALM.
    assert_eq!(
        asking.told_to_go.last(),
        Some(&0xb),
        "{:?}",
        asking.told_to_go
    );
    let after = asking.answers - before;
    assert!((100..=160).contains(&after), "{after}");

    // The other asks nothing more: its connection is closed, not kept for
    // as long as it likes.
    let began = std::time::Instant::now();
    let never = |_: &Deaf| false;
    silent.hear(Duration::from_secs(30), never).await;
    assert!(silent.ended, "still open after {:?}", began.elapsed());
}

/// With replicas, the one that let a browser in from a banned address
/// tells the others. Where the door was shut to the address, it opens: the
/// browser shows its cookie there too, which it could not at a door that
/// is shut.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_browser_let_in_at_one_replica_comes_in_at_the_other() {
    let storage = tempfile::tempdir().unwrap();
    let (peers_a, peers_b) = (free_port(), free_port());
    let global = |own: u16, other: u16| {
        format!(
            " proxy_protocol 127.0.0.1\n storage \"{}\"\n replicas {own} 127.0.0.1:{other}\n",
            storage.path().display()
        )
    };
    let a = Bed::start(&global(peers_a, peers_b), true).await;
    let b = Bed::start(&global(peers_b, peers_a), true).await;
    let shared = "198.51.100.70";
    a.ban(shared, "c.test").await;
    // The other hears of the ban, and something behind the address asks
    // there until the door is shut.
    let mut told = Vec::new();
    for _ in 0..100 {
        match b.get(shared, "c.test", "/").await {
            Some((403, closes)) => told.push(closes),
            Some(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            None => break,
        }
    }
    // A request that was under way when the ban was heard of is refused
    // too, and its connection closed: that is not being told, and comes
    // before.
    if told.len() == AT_ONCE + 2 && told[0] {
        told.remove(0);
    }
    let mut expected = vec![false; AT_ONCE];
    expected.push(true);
    assert_eq!(told, expected);
    let shut = std::time::Instant::now();
    assert!(b.connect(shared, "c.test").await.is_none());

    // A browser does the task at the first.
    let mut browser = a.connect(shared, "c.test").await.unwrap();
    let page = asked(&mut browser, "c.test", "/", PAGE).await;
    let done = work(&page.body, "0123456789abcdef0123456789abcdef");
    let send = format!(
        "POST /.well-known/porten-clearance HTTP/1.1\r\nHost: c.test\r\nporten-clearance: {done}\r\nSec-Fetch-Site: same-origin\r\nContent-Length: 0\r\n\r\n"
    );
    browser.write_all(send.as_bytes()).await.unwrap();
    let mut answer = [0u8; 12];
    browser.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"HTTP/1.1 204");

    // The second lets it in with its cookie, well before the door would
    // have opened by itself.
    let cookie = format!("Cookie: porten_clearance={done}\r\n");
    let mut there = loop {
        match b.connect(shared, "c.test").await {
            Some(conn) => break conn,
            None => tokio::time::sleep(Duration::from_millis(100)).await,
        }
        assert!(shut.elapsed() < FIRST / 2, "the door stayed shut");
    };
    assert_eq!(asked(&mut there, "c.test", "/", &cookie).await.status, 200);
    // And the door stays open, whatever else asks from that address.
    let closed = b.closed_at_the_door().await;
    for _ in 0..2 * AT_ONCE {
        let told = b.get(shared, "c.test", "/").await;
        assert_eq!(told.map(|(status, _)| status), Some(403));
    }
    assert_eq!(b.closed_at_the_door().await, closed);
}

/// The task is cheap for a program too: one that does it and floods on
/// without its cookie is not let off. Beyond what an office behind one
/// address comes to, the door is shut to the address, cookie or not. A
/// browser goes on over the connection it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flood_from_an_address_that_showed_itself_is_closed_too() {
    let bed = Bed::start(" proxy_protocol 127.0.0.1\n", true).await;
    let shared = "198.51.100.80";
    bed.ban(shared, "c.test").await;
    let mut browser = bed.connect(shared, "c.test").await.unwrap();
    let page = asked(&mut browser, "c.test", "/", PAGE).await;
    let done = work(&page.body, "8899aabbccddeeff0011223344556677");
    let send = format!(
        "POST /.well-known/porten-clearance HTTP/1.1\r\nHost: c.test\r\nporten-clearance: {done}\r\nSec-Fetch-Site: same-origin\r\nContent-Length: 0\r\n\r\n"
    );
    browser.write_all(send.as_bytes()).await.unwrap();
    let mut answer = [0u8; 12];
    browser.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"HTTP/1.1 204");
    // What follows the status line is read with the next answer.
    let cookie = format!("Cookie: porten_clearance={done}\r\n");
    let mut kept = bed.connect(shared, "c.test").await.unwrap();
    assert_eq!(asked(&mut kept, "c.test", "/", &cookie).await.status, 200);

    // Something else behind the address asks as fast as it can, sixteen
    // connections at a time: a hundred are told, and ten more a second.
    let began = std::time::Instant::now();
    let (mut told, mut shut) = (0, false);
    while !shut {
        let at_once = (0..16).map(|_| bed.get(shared, "c.test", "/"));
        for answer in futures_util::future::join_all(at_once).await {
            match answer {
                Some((status, _)) => {
                    assert_eq!(status, 403);
                    told += 1;
                }
                None => shut = true,
            }
        }
        assert!(told < 2000, "the door was never shut");
    }
    let most = 100 + 10 * (began.elapsed().as_secs() as usize + 1) + 16;
    assert!(
        (101..=most).contains(&told),
        "{told} in {:?}",
        began.elapsed()
    );
    // Shut to the one with the cookie too, for a new connection. Over the
    // one it has it is served.
    assert!(bed.connect(shared, "c.test").await.is_none());
    assert_eq!(asked(&mut kept, "c.test", "/", &cookie).await.status, 200);
    assert!(bed.closed_at_the_door().await >= 2.0);
}
