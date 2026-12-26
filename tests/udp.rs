//! A port that passes on datagrams: `udp://:53`. A client, which is an
//! address and a port, has a session with one upstream: what it sends
//! goes there, and what comes back from there goes to it.

mod common;

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use tokio::net::UdpSocket;

/// Where a datagram came from, and what it was.
type Got = (SocketAddr, Vec<u8>);

/// An upstream that answers every datagram with its name, a colon, and
/// the datagram. It keeps where each one came from, and what it was.
struct Echo {
    port: u16,
    got: Arc<Mutex<Vec<Got>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Echo {
    async fn start(name: &'static str) -> Echo {
        Echo::answering(name, 1).await
    }

    /// One that sends `answers` datagrams for each one it gets.
    async fn answering(name: &'static str, answers: usize) -> Echo {
        Echo::on(name, answers, 0).await
    }

    /// The same on a port of the caller's choosing, or on any for 0.
    async fn on(name: &'static str, answers: usize, port: u16) -> Echo {
        let socket = UdpSocket::bind(("127.0.0.1", port)).await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let got = Arc::new(Mutex::new(Vec::new()));
        let kept = got.clone();
        let task = tokio::spawn(async move {
            let mut piece = vec![0u8; 65_535];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut piece).await else {
                    return;
                };
                kept.lock().unwrap().push((from, piece[..n].to_vec()));
                let mut answer = format!("{name}:").into_bytes();
                answer.extend_from_slice(&piece[..n]);
                for _ in 0..answers {
                    let _ = socket.send_to(&answer, from).await;
                }
            }
        });
        Echo { port, got, task }
    }

    /// Where the datagrams so far came from: one port for each session.
    fn sources(&self) -> HashSet<SocketAddr> {
        (self.got.lock().unwrap().iter())
            .map(|(from, _)| *from)
            .collect()
    }
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A proxy with a site that speaks HTTP on `http`, by which it is known to
/// be up, and what `ports` says besides.
fn config(http: u16, ports: &str) -> String {
    format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n grace_period 60\n}}\n\
         http://x.test {{\n redirect https://example.com\n}}\n{ports}"
    )
}

/// A client: a socket of its own that sends to the proxy's port.
async fn client(port: u16) -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(("127.0.0.1", port)).await.unwrap();
    socket
}

/// The next datagram that comes to `socket`, within `wait`.
async fn next(socket: &UdpSocket, wait: Duration) -> Option<Vec<u8>> {
    let mut piece = vec![0u8; 65_535];
    match tokio::time::timeout(wait, socket.recv(&mut piece)).await {
        Ok(Ok(n)) => Some(piece[..n].to_vec()),
        _ => None,
    }
}

/// Sends `said` and gives what comes back, as text. The proxy's sockets
/// are there when it says so, a moment after its HTTP port answers: until
/// then a datagram is lost, and sent again.
async fn asked(socket: &UdpSocket, said: &[u8]) -> Option<String> {
    for _ in 0..20 {
        socket.send(said).await.ok()?;
        if let Some(answer) = next(socket, Duration::from_millis(500)).await {
            return Some(String::from_utf8_lossy(&answer).into_owned());
        }
    }
    None
}

/// Sends `said` once and gives what comes back, as text: for a proxy that
/// is known to be up, where nothing is to be lost.
async fn asked_once(socket: &UdpSocket, said: &[u8]) -> Option<String> {
    socket.send(said).await.ok()?;
    let answer = next(socket, Duration::from_secs(5)).await?;
    Some(String::from_utf8_lossy(&answer).into_owned())
}

/// Waits until the proxy passes datagrams on at `port`.
async fn up(port: u16) {
    let probe = client(port).await;
    assert!(asked(&probe, b"up?").await.is_some(), "nothing came back");
}

/// What a client sends reaches the upstream and what that answers reaches
/// the client, from the port it sent to. Each client has a session of its
/// own, which the upstream sees as a port of its own, and a session has a
/// line in the log when it is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn datagrams_go_to_an_upstream_and_come_back() {
    let upstream = Echo::start("dns").await;
    let (http, port) = (free_port(), free_port());
    let ports = format!(
        "udp://:{port} {{\n reverse_proxy 127.0.0.1:{} {{\n  timeout 2\n }}\n}}\n",
        upstream.port
    );
    let proxy = Proxy::start(&config(http, &ports), http);
    up(port).await;
    let before = upstream.sources().len();

    let mut clients = Vec::new();
    for n in 0..5 {
        let socket = client(port).await;
        // The datagram that begins a session is passed on like any other.
        let said = format!("question {n}");
        let answer = asked_once(&socket, said.as_bytes()).await;
        assert_eq!(answer, Some(format!("dns:{said}")), "{}", proxy.log());
        clients.push(socket);
    }
    // More from the same clients, in their sessions: no new port upstream.
    for (n, socket) in clients.iter().enumerate() {
        let said = format!("another {n}");
        let answer = asked_once(socket, said.as_bytes()).await;
        assert_eq!(answer, Some(format!("dns:{said}")));
    }
    assert_eq!(upstream.sources().len(), before + 5, "{}", proxy.log());

    // Bytes of every value, and as many as one datagram carries anywhere.
    let large: Vec<u8> = (0..8000).map(|i| (i * 31 + i / 251) as u8).collect();
    clients[0].send(&large).await.unwrap();
    let back = next(&clients[0], Duration::from_secs(5))
        .await
        .expect("the large one");
    assert_eq!(&back[..4], b"dns:");
    assert!(
        back[4..] == large[..],
        "what came back is not what was sent"
    );

    // Nothing for two seconds: the sessions are over, and say so.
    eventually("the lines of the sessions", || async {
        let log = proxy.log();
        let lines = log.lines().filter(|line| {
            line.contains(" session ")
                && line.contains(&format!("site=udp://:{port} "))
                && line.contains(&format!("upstream=127.0.0.1:{} ", upstream.port))
                && line.contains("client=127.0.0.1 ")
        });
        lines.count() >= 6
    })
    .await;
    let log = proxy.log();
    // The first client's: two questions, 10 and 9 bytes, and the large one.
    let first = "sent=8019 received=8031 datagrams_sent=3 datagrams_received=3";
    assert!(log.lines().any(|line| line.contains(first)), "{log}");
    assert!(
        log.contains(&format!("listening on udp://127.0.0.1:{port}")),
        "{log}"
    );
    // Who goes on after that has a new session, on a new port upstream.
    let before = upstream.sources().len();
    assert_eq!(
        asked(&clients[0], b"again").await,
        Some("dns:again".to_string())
    );
    assert_eq!(upstream.sources().len(), before + 1);
}

/// Where `responses` says how many datagrams answer one, a session is
/// over when they have come, and the next question begins a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_ends_with_its_answer_where_that_is_known() {
    let upstream = Echo::start("dns").await;
    let (http, port) = (free_port(), free_port());
    let ports = format!(
        "udp://:{port} {{\n reverse_proxy 127.0.0.1:{} {{\n  responses 1\n }}\n}}\n",
        upstream.port
    );
    let proxy = Proxy::start(&config(http, &ports), http);
    up(port).await;
    let before = upstream.sources().len();
    let socket = client(port).await;
    for n in 0..4 {
        let said = format!("question {n}");
        let answer = asked_once(&socket, said.as_bytes()).await;
        assert_eq!(answer, Some(format!("dns:{said}")));
    }
    // Four sessions, each over at once: the timeout is a minute.
    assert_eq!(upstream.sources().len(), before + 4);
    eventually("the lines of the four", || async {
        let log = proxy.log();
        let one = "datagrams_sent=1 datagrams_received=1";
        log.lines().filter(|line| line.contains(one)).count() >= 5
    })
    .await;
}

/// Sessions take turns over the upstreams, and a session stays with its
/// own. With `balance ip_hash` all of one address go to the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sessions_are_spread_over_the_upstreams() {
    let (a, b) = (Echo::start("a").await, Echo::start("b").await);
    let (http, turns, sticky) = (free_port(), free_port(), free_port());
    let ports = format!(
        "udp://:{turns} {{\n reverse_proxy 127.0.0.1:{0} 127.0.0.1:{1}\n}}\n\
         udp://:{sticky} {{\n reverse_proxy 127.0.0.1:{0} 127.0.0.1:{1} {{\n  balance ip_hash\n }}\n}}\n",
        a.port, b.port
    );
    let _proxy = Proxy::start(&config(http, &ports), http);
    up(turns).await;
    up(sticky).await;

    let mut reached = Vec::new();
    for _ in 0..10 {
        let socket = client(turns).await;
        let first = asked(&socket, b"x").await.expect("an answer");
        // The same session, the same upstream.
        for _ in 0..3 {
            assert_eq!(asked(&socket, b"x").await.as_ref(), Some(&first));
        }
        reached.push(first);
    }
    let to_a = reached.iter().filter(|answer| *answer == "a:x").count();
    assert!((3..=7).contains(&to_a), "{reached:?}");

    let mut reached = HashSet::new();
    for _ in 0..10 {
        let socket = client(sticky).await;
        reached.insert(asked(&socket, b"x").await.expect("an answer"));
    }
    assert_eq!(reached.len(), 1, "{reached:?}");
}

/// `allow` and `deny` say whose datagrams are passed on. Others are
/// dropped: nothing comes back, nothing reaches an upstream, and the log
/// says how many, now and then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn datagrams_from_an_address_that_is_not_allowed_are_dropped() {
    let upstream = Echo::start("dns").await;
    let (http, open, closed) = (free_port(), free_port(), free_port());
    let ports = format!(
        "udp://:{open} {{\n reverse_proxy 127.0.0.1:{0}\n allow 127.0.0.0/8\n}}\n\
         udp://:{closed} {{\n reverse_proxy 127.0.0.1:{0}\n deny 127.0.0.1\n}}\n",
        upstream.port
    );
    let proxy = Proxy::start(&config(http, &ports), http);
    up(open).await;
    let before = upstream.got.lock().unwrap().len();
    let socket = client(closed).await;
    for _ in 0..5 {
        socket.send(b"let me in").await.unwrap();
    }
    assert_eq!(next(&socket, Duration::from_secs(1)).await, None);
    assert_eq!(upstream.got.lock().unwrap().len(), before);
    eventually("the line that says so", || async {
        let log = proxy.log();
        log.lines().any(|line| {
            line.contains(&format!("datagrams to udp://:{closed} were dropped"))
                && line.contains("from addresses that are not allowed here")
        })
    })
    .await;
}

/// On a port that listens on every address, IPv6's and IPv4's alike, an
/// IPv4 client is still an IPv4 address to `allow` and `deny`: the socket
/// gives it as one of IPv6 (`::ffff:127.0.0.1`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ipv4_client_of_a_port_on_every_address_is_judged_as_one() {
    let upstream = Echo::start("dns").await;
    let (http, open, closed) = (free_port(), free_port(), free_port());
    let ports = format!(
        "udp://:{open} {{\n reverse_proxy 127.0.0.1:{0}\n allow 127.0.0.0/8\n}}\n\
         udp://:{closed} {{\n reverse_proxy 127.0.0.1:{0}\n deny 127.0.0.0/8\n}}\n",
        upstream.port
    );
    let config = config(http, &ports).replace("bind 127.0.0.1", "bind ::");
    let _proxy = Proxy::start(&config, http);
    up(open).await;
    let before = upstream.got.lock().unwrap().len();
    let socket = client(closed).await;
    for _ in 0..5 {
        socket.send(b"let me in").await.unwrap();
    }
    assert_eq!(next(&socket, Duration::from_secs(1)).await, None);
    assert_eq!(upstream.got.lock().unwrap().len(), before);
}

/// An upstream that is to be told whose datagrams it gets is told in each
/// of them: a PROXY header of version 2 that says it is a datagram, with
/// the client and the port it sent to.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_datagram_says_whose_it_is_where_asked() {
    let upstream = Echo::start("dns").await;
    let (http, port) = (free_port(), free_port());
    let ports = format!(
        "udp://:{port} {{\n reverse_proxy 127.0.0.1:{} {{\n  proxy_protocol\n }}\n}}\n",
        upstream.port
    );
    let _proxy = Proxy::start(&config(http, &ports), http);
    let socket = client(port).await;
    let from = socket.local_addr().unwrap().port();
    let mut header = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    header.extend([0x21, 0x12, 0, 12, 127, 0, 0, 1, 127, 0, 0, 1]);
    header.extend(from.to_be_bytes());
    header.extend(port.to_be_bytes());
    for said in [&b"one"[..], &b"two"[..]] {
        let answer = {
            let mut answer = None;
            for _ in 0..20 {
                socket.send(said).await.unwrap();
                answer = next(&socket, Duration::from_millis(500)).await;
                if answer.is_some() {
                    break;
                }
            }
            answer.expect("an answer")
        };
        // The upstream sent back what it got: the header, and what was
        // sent. Nothing of the header is the client's to see otherwise.
        let mut expected = b"dns:".to_vec();
        expected.extend(&header);
        expected.extend(said);
        assert_eq!(answer, expected);
    }
}

/// A site may pass on both what connects to a port and the datagrams that
/// come to it, as a name server is asked both ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_site_may_listen_both_ways() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // The same port number for both, as a name server has it: one that
    // is nobody's. A port that the system gave the one would be free for
    // the other only by chance, with every connection of the other tests
    // being given its port from among the same.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", free_port()))
        .await
        .unwrap();
    let upstream = Echo::on("dns", 1, listener.local_addr().unwrap().port()).await;
    let accepts = tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut piece = [0u8; 1024];
                while let Ok(n) = conn.read(&mut piece).await {
                    if n == 0 || conn.write_all(&piece[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let (http, port) = (free_port(), free_port());
    let ports = format!(
        "tcp://:{port}, udp://:{port} {{\n reverse_proxy 127.0.0.1:{}\n}}\n",
        upstream.port
    );
    let proxy = Proxy::start(&config(http, &ports), http);
    wait_for_port(port);
    up(port).await;
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    conn.write_all(b"over tcp").await.unwrap();
    let mut back = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut back))
        .await
        .expect("an answer over TCP in 10 s")
        .unwrap();
    assert_eq!(&back, b"over tcp");
    let socket = client(port).await;
    assert_eq!(
        asked(&socket, b"over udp").await,
        Some("dns:over udp".to_string())
    );
    // It is one site, called by its first address.
    drop(conn);
    eventually("the line of the connection", || async {
        let log = proxy.log();
        log.lines().any(|line| {
            line.contains(" connection ") && line.contains(&format!("site=tcp://:{port} "))
        })
    })
    .await;
    accepts.abort();
}

/// An upstream that is not there shows when it is sent to: its session
/// ends, and the next ones go to another for a while.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_that_is_not_there_is_passed_over() {
    let up = Echo::start("up").await;
    let (http, port) = (free_port(), free_port());
    // A port that nothing reads: what is sent there comes back as an error.
    let nobody = {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap().port()
    };
    let ports = format!(
        "udp://:{port} {{\n reverse_proxy 127.0.0.1:{nobody} 127.0.0.1:{}\n}}\n",
        up.port
    );
    let proxy = Proxy::start(&config(http, &ports), http);
    // Every client is answered, if not at its first try: one whose
    // session was with the upstream that is not there has a new one.
    for n in 0..8 {
        let socket = client(port).await;
        let said = format!("question {n}");
        let answer = asked(&socket, said.as_bytes()).await;
        assert_eq!(answer, Some(format!("up:{said}")), "{}", proxy.log());
    }
    eventually("the line of a session that reached nobody", || async {
        proxy.log().contains("its upstream could not be reached")
    })
    .await;
}

/// A proxy that is told to stop no longer reads the port, and its sessions
/// do not keep it: it leaves at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sessions_do_not_keep_a_proxy_that_stops() {
    let upstream = Echo::start("dns").await;
    let (http, port) = (free_port(), free_port());
    let ports = format!(
        "udp://:{port} {{\n reverse_proxy 127.0.0.1:{}\n}}\n",
        upstream.port
    );
    let mut proxy = Proxy::start(&config(http, &ports), http);
    let mut clients = Vec::new();
    for _ in 0..5 {
        let socket = client(port).await;
        assert_eq!(asked(&socket, b"x").await, Some("dns:x".to_string()));
        clients.push(socket);
    }
    let told = Instant::now();
    proxy.signal("TERM");
    assert!(proxy.wait_exit(Duration::from_secs(10)), "{}", proxy.log());
    assert!(told.elapsed() < Duration::from_secs(10));
    // Their lines are written as they end.
    let log = proxy.log();
    let lines = log.lines().filter(|line| line.contains(" session "));
    assert_eq!(lines.count(), 5, "{log}");
}
