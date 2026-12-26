//! The PROXY protocol: a load balancer in front of the proxy says at the
//! beginning of each connection whose it is, and the proxy says the same
//! to upstreams that expect it. Read only from those listed to send it.

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Who the load balancer says is connecting, and where to.
const LINE: &str = "PROXY TCP4 203.0.113.9 192.0.2.1 56324 443\r\n";

/// The same in version 2.
fn binary() -> Vec<u8> {
    let mut header = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    header.extend([0x21, 0x11, 0, 12]);
    header.extend([203, 0, 113, 9, 192, 0, 2, 1]);
    header.extend(56324u16.to_be_bytes());
    header.extend(443u16.to_be_bytes());
    header
}

/// An upstream that speaks no HTTP and sends back what it is sent. What
/// each connection began with is kept, up to its first 64 bytes.
struct Echo {
    port: u16,
    began: Arc<Mutex<Vec<Vec<u8>>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Echo {
    async fn start() -> Echo {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let began = Arc::new(Mutex::new(Vec::new()));
        let kept = began.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else {
                    return;
                };
                let kept = kept.clone();
                tokio::spawn(async move {
                    let at = {
                        let mut kept = kept.lock().unwrap();
                        kept.push(Vec::new());
                        kept.len() - 1
                    };
                    let mut piece = vec![0; 64 * 1024];
                    loop {
                        match conn.read(&mut piece).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                {
                                    let mut kept = kept.lock().unwrap();
                                    let room = 64usize.saturating_sub(kept[at].len());
                                    kept[at].extend(&piece[..n.min(room)]);
                                }
                                if conn.write_all(&piece[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        Echo { port, began, task }
    }

    /// What the connections so far began with.
    fn began(&self) -> Vec<Vec<u8>> {
        self.began.lock().unwrap().clone()
    }
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Reads until `enough` says so of what has come, or ten seconds pass.
async fn read_until<S: AsyncRead + Unpin>(conn: &mut S, enough: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    let mut came = Vec::new();
    let read = async {
        let mut piece = [0u8; 4096];
        while !enough(&came) {
            match conn.read(&mut piece).await {
                Ok(0) | Err(_) => break,
                Ok(n) => came.extend_from_slice(&piece[..n]),
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(10), read).await;
    came
}

/// One request on a connection that has begun already: the answer whole.
async fn asked<S: AsyncRead + AsyncWrite + Unpin>(conn: &mut S, host: &str) -> String {
    let request = format!("GET /who HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let read = conn.read_to_end(&mut answer);
    let _ = tokio::time::timeout(Duration::from_secs(10), read).await;
    String::from_utf8_lossy(&answer).into_owned()
}

/// How long until the other end closes, with nothing sent to it: `None`
/// if that takes longer than `wait`. And what it said before.
async fn closes(conn: &mut TcpStream, wait: Duration) -> (Option<Duration>, Vec<u8>) {
    let began = Instant::now();
    let mut said = Vec::new();
    match tokio::time::timeout(wait, conn.read_to_end(&mut said)).await {
        Ok(_) => (Some(began.elapsed()), said),
        Err(_) => (None, said),
    }
}

/// On the ports of sites, a connection from an address that
/// `proxy_protocol` lists begins with a header, and is then its client's:
/// in the log, in what the upstream is told, and for `allow` and `deny`.
/// One that does not begin with a header is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_site_takes_the_client_from_the_header() {
    let upstream = Upstream::start("up").await;
    let http = free_port();
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n proxy_protocol 127.0.0.0/8\n}}\n\
         http://x.test {{\n reverse_proxy :{0}\n}}\n\
         http://closed.test {{\n deny 203.0.113.0/24\n reverse_proxy :{0}\n}}\n",
        upstream.port
    );
    let proxy = Proxy::start(&config, http);

    for header in [LINE.as_bytes().to_vec(), binary()] {
        // The header and the request in one go, as a load balancer sends
        // them, and then in pieces.
        for pieces in [1, 3] {
            let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
            conn.set_nodelay(true).unwrap();
            for piece in header.chunks(header.len().div_ceil(pieces)) {
                conn.write_all(piece).await.unwrap();
                if pieces > 1 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
            let answer = asked(&mut conn, "x.test").await;
            assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
            let told = answer.to_ascii_lowercase();
            assert!(
                told.contains("x-forwarded-for: 203.0.113.9\r\n"),
                "{answer}"
            );
        }
        // Its address is refused where the site says so.
        let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
        conn.write_all(&header).await.unwrap();
        let answer = asked(&mut conn, "closed.test").await;
        assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
    }
    eventually("the lines of the requests", || async {
        let log = proxy.log();
        let from_client = |host: &str, status: u16| {
            let served = |line: &&str| {
                line.contains("client=203.0.113.9 ")
                    && line.contains(&format!("host={host} "))
                    && line.contains(&format!("status={status} "))
            };
            log.lines().filter(served).count()
        };
        from_client("x.test", 200) == 4 && from_client("closed.test", 403) == 2
    })
    .await;

    // The sender's own connection, which is nobody's it passes on.
    let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    conn.write_all(b"PROXY UNKNOWN\r\n").await.unwrap();
    let answer = asked(&mut conn, "x.test").await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    assert!(
        answer
            .to_ascii_lowercase()
            .contains("x-forwarded-for: 127.0.0.1\r\n"),
        "{answer}"
    );

    // No header: closed with nothing said, and nothing reaches a site.
    let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    let answer = asked(&mut conn, "x.test").await;
    assert_eq!(answer, "");
    // A header that is none, or only half of one.
    for sent in [
        &b"PROXY TCP4 203.0.113.9 192.0.2.1 x 443\r\n"[..],
        &binary()[..20],
    ] {
        let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
        conn.write_all(sent).await.unwrap();
        conn.shutdown().await.unwrap();
        let (closed, said) = closes(&mut conn, Duration::from_secs(10)).await;
        assert!(closed.is_some() && said.is_empty(), "{said:?}");
    }
    eventually("the lines of those that were closed", || async {
        let log = proxy.log();
        let closed = |why: &str| {
            log.lines().any(|line| {
                line.contains("a connection from 127.0.0.1, which is to begin with a PROXY header, was closed")
                    && line.contains(why)
            })
        };
        closed("it does not begin with a PROXY header")
            && closed("a port in its PROXY line is not one")
            && closed("it ended before its PROXY header was whole")
    })
    .await;
}

/// On a socket of every address, IPv6's and IPv4's alike, a sender of IPv4
/// is given as one of IPv6 (`::ffff:127.0.0.1`), and is still the one that
/// `proxy_protocol 127.0.0.0/8` names.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sender_of_ipv4_is_known_on_a_socket_of_every_address() {
    let upstream = Upstream::start("up").await;
    let http = free_port();
    let config = format!(
        "{{\n bind ::\n http_port {http}\n proxy_protocol 127.0.0.0/8\n}}\n\
         http://x.test {{\n reverse_proxy 127.0.0.1:{0}\n}}\n",
        upstream.port
    );
    let _proxy = Proxy::start(&config, http);
    let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    conn.write_all(LINE.as_bytes()).await.unwrap();
    let answer = asked(&mut conn, "x.test").await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    let told = answer.to_ascii_lowercase();
    assert!(
        told.contains("x-forwarded-for: 203.0.113.9\r\n"),
        "{answer}"
    );
}

/// One that says nothing at all is closed after five seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_whose_header_does_not_come_is_closed() {
    let upstream = Upstream::start("up").await;
    let http = free_port();
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n proxy_protocol 127.0.0.1\n}}\n\
         http://x.test {{\n reverse_proxy :{}\n}}\n",
        upstream.port
    );
    let proxy = Proxy::start(&config, http);
    let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    conn.write_all(b"PROXY TCP4 203.0.").await.unwrap();
    let (closed, said) = closes(&mut conn, Duration::from_secs(20)).await;
    let closed = closed.expect("closed within 20 s");
    assert!(said.is_empty(), "{said:?}");
    assert!(
        (Duration::from_secs(4)..Duration::from_secs(9)).contains(&closed),
        "{closed:?}"
    );
    eventually("the line that says why", || async {
        proxy.log().contains("no whole PROXY header came in 5 s")
    })
    .await;
}

/// Addresses that are not listed are served as ever: nothing is expected
/// of them, and a header from one of them is no request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_is_not_listed_sends_no_header() {
    let upstream = Upstream::start("up").await;
    let http = free_port();
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n proxy_protocol 192.0.2.0/24\n}}\n\
         http://x.test {{\n reverse_proxy :{}\n}}\n",
        upstream.port
    );
    let _proxy = Proxy::start(&config, http);
    let reply = get(http, "x.test", "/").await;
    assert_eq!(reply.status, 200);
    assert!(
        reply
            .body
            .to_ascii_lowercase()
            .contains("x-forwarded-for: 127.0.0.1\r\n"),
        "{}",
        reply.body
    );
    let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    conn.write_all(LINE.as_bytes()).await.unwrap();
    let answer = asked(&mut conn, "x.test").await;
    assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
    assert!(!answer.contains("203.0.113.9"), "{answer}");
}

/// Over TLS the header comes first, before the handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_header_comes_before_tls() {
    let upstream = Upstream::start("up").await;
    let (http, https) = (free_port(), free_port());
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n proxy_protocol 127.0.0.1\n}}\n\
         internal.test {{\n tls internal\n reverse_proxy :{}\n}}\n",
        upstream.port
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
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let name = || ServerName::try_from("internal.test").unwrap();

    for header in [LINE.as_bytes().to_vec(), binary()] {
        let mut tcp = TcpStream::connect(("127.0.0.1", https)).await.unwrap();
        tcp.write_all(&header).await.unwrap();
        let mut conn = connector.connect(name(), tcp).await.unwrap();
        let answer = asked(&mut conn, "internal.test").await;
        assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
        let told = answer.to_ascii_lowercase();
        assert!(
            told.contains("x-forwarded-for: 203.0.113.9\r\n"),
            "{answer}"
        );
    }
    // Without the header there is no handshake.
    let tcp = TcpStream::connect(("127.0.0.1", https)).await.unwrap();
    let shaken = tokio::time::timeout(Duration::from_secs(10), connector.connect(name(), tcp));
    assert!(shaken.await.expect("an end within 10 s").is_err());
    eventually(
        "the lines of the requests and of the one closed",
        || async {
            let log = proxy.log();
            let served = log.lines().filter(|line| {
                line.contains("client=203.0.113.9 ") && line.contains("status=200 ")
            });
            served.count() == 2 && log.contains("it does not begin with a PROXY header")
        },
    )
    .await;
}

/// A port that passes on what connects to it reads the header where its
/// site says who sends one, and passes on what comes behind it and not the
/// header. Its `allow` and `deny` go by the client the header names.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_port_takes_the_client_from_the_header() {
    let upstream = Echo::start().await;
    let (http, port, closed) = (free_port(), free_port(), free_port());
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
         http://x.test {{\n redirect https://example.com\n}}\n\
         tcp://:{port} {{\n reverse_proxy 127.0.0.1:{0}\n proxy_protocol 127.0.0.1\n}}\n\
         tcp://:{closed} {{\n reverse_proxy 127.0.0.1:{0}\n proxy_protocol 127.0.0.1\n deny 203.0.113.9\n}}\n",
        upstream.port
    );
    let proxy = Proxy::start(&config, http);
    wait_for_port(port);
    wait_for_port(closed);

    // The site that speaks HTTP expects none: the global option is not set.
    assert_eq!(get(http, "x.test", "/").await.status, 302);

    for header in [LINE.as_bytes().to_vec(), binary()] {
        // What follows the header comes in the same go, and later.
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut sent = header.clone();
        sent.extend(b"right behind it");
        conn.write_all(&sent).await.unwrap();
        let back = read_until(&mut conn, |came| came.len() >= 15).await;
        assert_eq!(String::from_utf8_lossy(&back), "right behind it");
        conn.write_all(b", and later").await.unwrap();
        let back = read_until(&mut conn, |came| came.len() >= 11).await;
        assert_eq!(String::from_utf8_lossy(&back), ", and later");

        let mut conn = TcpStream::connect(("127.0.0.1", closed)).await.unwrap();
        conn.write_all(&sent).await.unwrap();
        let (gone, said) = closes(&mut conn, Duration::from_secs(10)).await;
        assert!(gone.is_some() && said.is_empty(), "{said:?}");
    }
    // No header reached the upstream, and nothing of those refused.
    let began = upstream.began();
    let with_data: Vec<_> = began.iter().filter(|first| !first.is_empty()).collect();
    assert_eq!(with_data.len(), 2, "{began:?}");
    for first in with_data {
        assert_eq!(String::from_utf8_lossy(first), "right behind it, and later");
    }
    eventually("the lines of the connections", || async {
        let log = proxy.log();
        let lines = |site: u16, more: &str| {
            log.lines()
                .filter(|line| {
                    line.contains("connection client=203.0.113.9 ")
                        && line.contains(&format!("site=tcp://:{site} "))
                        && line.contains(more)
                })
                .count()
        };
        lines(port, "sent=26 received=26") == 2
            && lines(closed, "its address is not allowed here") == 2
    })
    .await;

    // One without a header is closed, and nothing of it is passed on.
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    conn.write_all(b"SELECT 1;").await.unwrap();
    let (gone, said) = closes(&mut conn, Duration::from_secs(10)).await;
    assert!(gone.is_some() && said.is_empty(), "{said:?}");
    assert!(
        !(upstream.began().iter()).any(|first| first.starts_with(b"SELECT")),
        "{:?}",
        upstream.began()
    );
}

/// An upstream that expects it is told whose connection it is given, at
/// the beginning and before anything else, in the version asked for. And
/// the checks of it say that they are the proxy's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_is_told_whose_connection_it_is() {
    let (two, one) = (Echo::start().await, Echo::start().await);
    let (http, v2, v1) = (free_port(), free_port(), free_port());
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
         http://x.test {{\n redirect https://example.com\n}}\n\
         tcp://:{v2} {{\n reverse_proxy 127.0.0.1:{} {{\n  proxy_protocol\n }}\n}}\n\
         tcp://:{v1} {{\n reverse_proxy 127.0.0.1:{} {{\n  proxy_protocol v1\n }}\n}}\n",
        two.port, one.port
    );
    let _proxy = Proxy::start(&config, http);
    wait_for_port(v2);
    wait_for_port(v1);

    // The upstream sends back what it got: the header first, which says
    // where this connection comes from and where it went.
    let mut conn = TcpStream::connect(("127.0.0.1", v1)).await.unwrap();
    let from = conn.local_addr().unwrap().port();
    conn.write_all(b"hello").await.unwrap();
    let back = read_until(&mut conn, |came| came.ends_with(b"hello")).await;
    let expected = format!("PROXY TCP4 127.0.0.1 127.0.0.1 {from} {v1}\r\nhello");
    assert_eq!(String::from_utf8_lossy(&back), expected);

    let mut conn = TcpStream::connect(("127.0.0.1", v2)).await.unwrap();
    let from = conn.local_addr().unwrap().port();
    conn.write_all(b"hello").await.unwrap();
    let back = read_until(&mut conn, |came| came.ends_with(b"hello")).await;
    let mut expected = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    expected.extend([0x21, 0x11, 0, 12, 127, 0, 0, 1, 127, 0, 0, 1]);
    expected.extend(from.to_be_bytes());
    expected.extend(v2.to_be_bytes());
    expected.extend(b"hello");
    assert_eq!(back, expected);

    // An upstream that speaks first is heard before the client says
    // anything, and has had its header by then: it came with the
    // connection. Seen from the upstream's side, with the checks: every
    // connection it was given began with a header.
    eventually("a check of each upstream", || async {
        let own_v2 = |first: &Vec<u8>| first.len() == 16 && first[12..] == [0x20, 0, 0, 0];
        let own_v1 = |first: &Vec<u8>| first == b"PROXY UNKNOWN\r\n";
        two.began().iter().any(own_v2) && one.began().iter().any(own_v1)
    })
    .await;
    for first in two.began() {
        assert!(
            first.is_empty() || first.starts_with(b"\r\n\r\n\0\r\nQUIT\n"),
            "{first:?}"
        );
    }
    for first in one.began() {
        assert!(
            first.is_empty() || first.starts_with(b"PROXY "),
            "{first:?}"
        );
    }
}

/// Behind a load balancer and in front of an upstream that both speak it:
/// the upstream is told of the client the load balancer named, and where
/// that one had connected to.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_header_said_is_passed_on() {
    let upstream = Echo::start().await;
    let (http, port) = (free_port(), free_port());
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
         http://x.test {{\n redirect https://example.com\n}}\n\
         tcp://:{port} {{\n proxy_protocol 127.0.0.1\n reverse_proxy 127.0.0.1:{} {{\n  proxy_protocol v1\n }}\n}}\n",
        upstream.port
    );
    let _proxy = Proxy::start(&config, http);
    wait_for_port(port);
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut sent = binary();
    sent.extend(b"hello");
    conn.write_all(&sent).await.unwrap();
    let back = read_until(&mut conn, |came| came.ends_with(b"hello")).await;
    assert_eq!(String::from_utf8_lossy(&back), format!("{LINE}hello"));
}
