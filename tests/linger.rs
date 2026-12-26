//! A client that is answered while it still sends: an upload that is
//! refused, or one that the upstream answers before it has all of it. The
//! proxy closes the connection after such an answer, and a connection that
//! is closed while its client sends is reset by the kernel: the client's
//! next write fails, and the answer may be lost with it. So the proxy says
//! that it is done, and then takes what the client still sends, and throws
//! it away, until the client has closed too: for so long and no longer.

mod common;

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// More than the sockets between the client and the proxy hold: the client
/// is still sending when it is answered, whatever the system.
const UPLOAD: usize = 32 * 1024 * 1024;

/// What became of an upload.
#[derive(Debug)]
struct Told {
    /// Whether all of it could be sent.
    sent: io::Result<()>,
    /// What the proxy said.
    said: String,
    /// Whether what it said ended as a stream does, and not in an error.
    ended: io::Result<()>,
}

impl Told {
    /// The upload was answered with `status`, and nothing failed: all of
    /// it was sent, and the answer ended with the end of the stream.
    #[track_caller]
    fn answered(&self, status: &str) {
        assert!(
            self.said.starts_with(&format!("HTTP/1.1 {status} ")),
            "{self:?}"
        );
        assert!(self.sent.is_ok(), "the upload was cut: {self:?}");
        assert!(self.ended.is_ok(), "the answer was cut: {self:?}");
    }
}

/// Sends `head` and then a body of `length` bytes, all of it, and only then
/// reads what the proxy says, until the proxy closes: as a client does that
/// does not look for an answer while it has something to send, which is
/// most of them.
async fn upload<S>(conn: &mut S, head: &str, length: usize) -> Told
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let piece = vec![b'a'; 64 * 1024];
    let sent = async {
        conn.write_all(head.as_bytes()).await?;
        let mut left = length;
        while left > 0 {
            let some = left.min(piece.len());
            conn.write_all(&piece[..some]).await?;
            left -= some;
        }
        conn.flush().await
    };
    let sent = tokio::time::timeout(Duration::from_secs(20), sent)
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
    let mut said = Vec::new();
    let ended = tokio::time::timeout(Duration::from_secs(20), conn.read_to_end(&mut said))
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        .map(|_| ());
    Told {
        sent,
        said: String::from_utf8_lossy(&said).to_string(),
        ended,
    }
}

/// The head of an upload of `length` bytes to `host`.
fn post(host: &str, path: &str, length: usize) -> String {
    format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {length}\r\n\r\n")
}

/// The value of `name` among the proxy's metrics.
async fn metric(admin: u16, name: &str) -> f64 {
    let metrics = get(admin, "x", "/metrics").await.body;
    let line = metrics
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '));
    line.unwrap_or_else(|| panic!("no {name} in:\n{metrics}"))
        .trim()
        .parse()
        .unwrap()
}

/// Connections that the proxy waits on now, after their answer.
async fn lingering(admin: u16) -> f64 {
    metric(admin, "porten_lingering_connections").await
}

/// Connections that it has waited on so far.
async fn lingered(admin: u16) -> f64 {
    metric(admin, "porten_lingered_connections_total").await
}

/// Waits until `count` are waited on. A client reads the end of its answer
/// a moment before the proxy has counted it: the proxy says that it is
/// done first, and then sees to the wait.
async fn lingering_is(admin: u16, count: usize) {
    eventually(&format!("{count} waited on"), || async move {
        lingering(admin).await == count as f64
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_that_is_refused_is_told_so() {
    // Slow to answer: an upload that is too large has grown so by then.
    let app = Upstream::start_slow("app", Duration::from_millis(500)).await;
    let (port, admin) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin 127.0.0.1:{admin}\n grace_period 1\n max_body 100KB\n}}\n\
             http://a.test {{\n reverse_proxy :{}\n}}\n",
            app.port
        ),
        port,
    );

    // Refused by its length, before any of it is read.
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let told = upload(&mut conn, &post("a.test", "/up", UPLOAD), UPLOAD).await;
    told.answered("413");
    assert!(told.said.contains("Request body too large"), "{told:?}");
    drop(conn);

    // And one that does not say how long it is, refused when it has grown
    // too large: the client goes on sending the rest.
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = "POST /up HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n2000000\r\n";
    let told = upload(&mut conn, head, UPLOAD).await;
    told.answered("413");
    drop(conn);

    // Both were waited on, and neither is any more.
    assert_eq!(lingered(admin).await, 2.0);
    eventually("nothing is waited on", || async move {
        lingering(admin).await == 0.0
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn over_tls_the_answer_ends_as_one_that_is_whole() {
    // Slow to answer: an upload that is too large has grown so by then.
    let app = Upstream::start_slow("app", Duration::from_millis(500)).await;
    let (one, two) = (hasty().await, hasty_h2().await);
    let (http, https) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let hosts = ["a.test", "one.test", "two.test"];
    let cert = rcgen::generate_simple_self_signed(hosts.map(String::from).to_vec()).unwrap();
    std::fs::write(dir.path().join("cert.pem"), cert.cert.pem()).unwrap();
    std::fs::write(dir.path().join("key.pem"), cert.signing_key.serialize_pem()).unwrap();
    let _proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n max_body 64MB\n}}\n\
             a.test {{\n tls cert.pem key.pem\n reverse_proxy :{} {{\n  max_body 100KB\n }}\n}}\n\
             one.test {{\n tls cert.pem key.pem\n reverse_proxy 127.0.0.1:{one}\n}}\n\
             two.test {{\n tls cert.pem key.pem\n reverse_proxy h2c://127.0.0.1:{two}\n}}\n",
            app.port
        ),
        https,
        &[],
    );

    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(tls));

    // Refused by the proxy, and answered early by an upstream over either
    // protocol. Each answer ends as TLS says that a stream ends: its
    // client is told that nothing was cut, and `ended` is an error without.
    for (host, status) in [("a.test", "413"), ("one.test", "401"), ("two.test", "401")] {
        let tcp = TcpStream::connect(("127.0.0.1", https)).await.unwrap();
        let mut conn = tls.connect(host.try_into().unwrap(), tcp).await.unwrap();
        let told = upload(&mut conn, &post(host, "/up", UPLOAD), UPLOAD).await;
        assert!(told.ended.is_ok(), "{host}: {told:?}");
        told.answered(status);
    }

    // And an upload that does not say how long it is, refused when it has
    // grown too large. Its request ends in an error, half-way through, and
    // its answer is whole all the same: it ends as one too.
    let tcp = TcpStream::connect(("127.0.0.1", https)).await.unwrap();
    let mut conn = tls
        .connect("a.test".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let head = "POST /up HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n2000000\r\n";
    let told = upload(&mut conn, head, UPLOAD).await;
    assert!(told.ended.is_ok(), "chunked: {told:?}");
    told.answered("413");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_protect_refuses_is_told_so() {
    let app = Upstream::start("app").await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n max_body 64MB\n}}\n\
             http://a.test {{\n protect\n reverse_proxy :{}\n}}\n",
            app.port
        ),
        port,
    );

    // Refused for where it goes, with all of its body still to come.
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let told = upload(&mut conn, &post("a.test", "/.env", UPLOAD), UPLOAD).await;
    told.answered("403");
}

/// An upstream that answers every upload when it has seen its head, and
/// reads none of it: over HTTP/1.1, where it then closes its connection as
/// a server should, taking what still comes.
async fn hasty() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = vec![0u8; 64 * 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let answer = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 7\r\nConnection: close\r\n\r\nwho is\n";
                let _ = conn.write_all(answer.as_bytes()).await;
                let _ = conn.shutdown().await;
                while matches!(conn.read(&mut buf).await, Ok(n) if n > 0) {}
            });
        }
    });
    port
}

/// The same over HTTP/2 without TLS: the request is dropped with its body
/// unread, and h2 then resets its stream with NO_ERROR, which is how an
/// HTTP/2 server says that it wants no more of an upload (RFC 9113, 8.1).
async fn hasty_h2() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((io, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut conn) = h2::server::handshake(io).await else {
                    return;
                };
                while let Some(Ok((_request, mut respond))) = conn.accept().await {
                    let head = http::Response::builder().status(401).body(()).unwrap();
                    let Ok(mut body) = respond.send_response(head, false) else {
                        continue;
                    };
                    let _ = body.send_data(Bytes::from_static(b"who is\n"), true);
                }
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_that_the_upstream_gives_early_reaches_the_client() {
    let (one, two) = (hasty().await, hasty_h2().await);
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n max_body 64MB\n}}\n\
             http://one.test {{\n reverse_proxy 127.0.0.1:{one}\n}}\n\
             http://two.test {{\n reverse_proxy h2c://127.0.0.1:{two}\n}}\n\
             http://read.one.test {{\n protect {{\n  body on\n }}\n reverse_proxy 127.0.0.1:{one}\n}}\n\
             http://read.two.test {{\n protect {{\n  body on\n }}\n reverse_proxy h2c://127.0.0.1:{two}\n}}\n"
        ),
        port,
    );

    // Over either protocol, and where the proxy reads the start of a body
    // before it passes any of it on.
    for host in ["one.test", "two.test", "read.one.test", "read.two.test"] {
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let told = upload(&mut conn, &post(host, "/up", UPLOAD), UPLOAD).await;
        told.answered("401");
        assert!(told.said.contains("who is\n"), "{host}: {told:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_that_nobody_sends_into_is_not_waited_for() {
    let app = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin 127.0.0.1:{admin}\n grace_period 1\n max_body 1KB\n}}\n\
             http://a.test {{\n reverse_proxy :{}\n}}\n",
            app.port
        ),
        port,
    );

    // A request that asks for the connection to be closed, and one whose
    // body is refused but was all there with its head: nothing more comes
    // from either client, so there is nothing to take. Both keep their
    // side open, which a wait would last as long as.
    let asks = [
        "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n".to_string(),
        format!("{}{}", post("a.test", "/up", 2000), "a".repeat(2000)),
    ];
    let mut open = Vec::new();
    for (ask, status) in asks.iter().zip(["200", "413"]) {
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        conn.write_all(ask.as_bytes()).await.unwrap();
        let mut said = String::new();
        conn.read_to_string(&mut said).await.unwrap();
        assert!(said.starts_with(&format!("HTTP/1.1 {status} ")), "{said}");
        open.push(conn);
    }
    // Not at once, when the proxy may not have got to it, but after the
    // time in which it would long have counted them.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(lingered(admin).await, 0.0);
    assert_eq!(lingering(admin).await, 0.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_sends_nothing_more_is_left_after_five_seconds() {
    let app = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin 127.0.0.1:{admin}\n grace_period 1\n max_body 1KB\n}}\n\
             http://a.test {{\n reverse_proxy :{}\n}}\n",
            app.port
        ),
        port,
    );

    // The head of an upload, and then nothing: not the rest, and not the
    // end of the connection.
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    conn.write_all(post("a.test", "/up", UPLOAD).as_bytes())
        .await
        .unwrap();
    let mut said = String::new();
    conn.read_to_string(&mut said).await.unwrap();
    assert!(said.starts_with("HTTP/1.1 413 "), "{said}");
    let answered = Instant::now();

    // It is waited on, for five seconds since it last sent anything.
    lingering_is(admin, 1).await;
    tokio::time::sleep(Duration::from_millis(3500).saturating_sub(answered.elapsed())).await;
    assert_eq!(lingering(admin).await, 1.0);
    tokio::time::sleep(Duration::from_millis(6500).saturating_sub(answered.elapsed())).await;
    assert_eq!(lingering(admin).await, 0.0);
    assert_eq!(lingered(admin).await, 1.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_was_too_slow_is_waited_on_for_two_seconds() {
    // An upstream that waits for all of a request before it answers, as
    // far as this test goes: a body that does not come is the proxy's to
    // give up on.
    let app = Upstream::start_slow("app", Duration::from_secs(40)).await;
    let (port, admin) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin 127.0.0.1:{admin}\n grace_period 1\n}}\n\
             http://a.test {{\n reverse_proxy :{}\n}}\n",
            app.port
        ),
        port,
    );

    // A head that never ends, whose client is told so after ten seconds,
    // and a body that never begins, after twenty.
    let slow = |ask: String| async move {
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        conn.write_all(ask.as_bytes()).await.unwrap();
        let mut said = String::new();
        conn.read_to_string(&mut said).await.unwrap();
        assert!(said.starts_with("HTTP/1.1 408 "), "{said}");
        (conn, Instant::now())
    };
    let body = tokio::spawn(slow(post("a.test", "/up", 1000)));
    let head = tokio::spawn(slow("GET / HTTP/1.1\r\nHost: a.test\r\n".to_string()));

    // Each has had its time: what it is given to read its answer is
    // short, and not the five seconds of one that was only refused.
    for (slow, after) in [(head, 10), (body, 20)] {
        let (_conn, answered) = slow.await.unwrap();
        lingering_is(admin, 1).await;
        tokio::time::sleep(Duration::from_millis(1000).saturating_sub(answered.elapsed())).await;
        assert_eq!(lingering(admin).await, 1.0, "after {after} s");
        tokio::time::sleep(Duration::from_millis(3500).saturating_sub(answered.elapsed())).await;
        assert_eq!(lingering(admin).await, 0.0, "after {after} s");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shutdown_does_not_wait_for_a_client_that_goes_on_sending() {
    let app = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let mut proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin 127.0.0.1:{admin}\n grace_period 60\n max_body 1KB\n}}\n\
             http://a.test {{\n reverse_proxy :{}\n}}\n",
            app.port
        ),
        port,
    );

    // An upload that is refused, and goes on a little at a time for as
    // long as it is let: the proxy would take it for half a minute.
    let upload = Trickle::begin(port).await;
    assert!(upload.told);
    lingering_is(admin, 1).await;

    // Told to stop, the proxy gives it two seconds more and leaves: it
    // does not stay for the half minute, let alone its grace period.
    let stopped = Instant::now();
    proxy.signal("TERM");
    assert!(proxy.wait_exit(Duration::from_secs(10)), "{}", proxy.log());
    let took = stopped.elapsed();
    assert!(took > Duration::from_millis(1500), "{took:?}");
    assert!(took < Duration::from_secs(6), "{took:?}");
}

/// An upload to `port` that is refused, and whose client goes on with it a
/// little at a time for as long as it is let: until this is dropped.
struct Trickle {
    sending: tokio::task::JoinHandle<()>,
    /// Whether its client could read that it was refused.
    told: bool,
}

impl Trickle {
    async fn begin(port: u16) -> Trickle {
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        conn.write_all(post("a.test", "/up", UPLOAD).as_bytes())
            .await
            .unwrap();
        let (mut from, mut to) = conn.into_split();
        let sending = tokio::spawn(async move {
            while to.write_all(&[b'a'; 100]).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let mut said = String::new();
        let ended = from.read_to_string(&mut said).await;
        let told = ended.is_ok() && said.starts_with("HTTP/1.1 413 ");
        Trickle { sending, told }
    }
}

impl Drop for Trickle {
    fn drop(&mut self) {
        self.sending.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn few_are_waited_on_and_they_are_the_first_to_go() {
    let app = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let _proxy = Proxy::start_with_files(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin 127.0.0.1:{admin}\n grace_period 1\n max_body 1KB\n}}\n\
             http://a.test {{\n reverse_proxy :{}\n}}\n",
            app.port
        ),
        port,
        256,
    );
    // An eighth of the files that connections may take, which is not many
    // of so few.
    let room = metric(admin, "porten_connection_room_files").await as usize;
    let most = room / 8;
    assert!((2..=32).contains(&most), "room for {room}");

    // Three more than that are refused and go on: those three were closed
    // as soon as they were answered, and the others are waited on.
    // Those are told so for sure; the three may find a reset instead.
    let mut refused = Vec::new();
    for n in 0..most + 3 {
        refused.push(Trickle::begin(port).await);
        assert!(refused[n].told || n >= most, "upload {n} of {most}");
    }
    lingering_is(admin, most).await;
    eventually("three closed at once", || async move {
        metric(admin, "porten_lingering_connections_refused_total").await == 3.0
    })
    .await;

    // Then connections fill what of the room is theirs, all but the
    // sixteenth kept for requests on those that are open, each of two
    // files where one that is waited on is one. The one that finds none
    // left is served all the same: those that were only waited on are
    // closed for it, and nobody that could still ask for something is.
    let theirs = room - room / 16;
    let mut open = Vec::new();
    for _ in 0..(theirs - most) / 2 {
        open.push(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    }
    eventually("the room is taken", || async move {
        metric(admin, "porten_connection_room_used_files").await as usize + 2 > theirs
    })
    .await;
    assert_eq!(lingering(admin).await, most as f64);
    assert!(most >= 2, "those waited on do not make room for one more");
    eventually("one more is served", || async move {
        let Ok(mut conn) = TcpStream::connect(("127.0.0.1", port)).await else {
            return false;
        };
        let ask = b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n";
        let mut said = String::new();
        conn.write_all(ask).await.is_ok()
            && conn.read_to_string(&mut said).await.is_ok()
            && said.starts_with("HTTP/1.1 200 ")
    })
    .await;
    assert_eq!(lingering(admin).await, 0.0);
    assert_eq!(
        metric(admin, "porten_idle_connections_closed_total").await,
        0.0
    );
    drop((refused, open));
}

/// Over HTTP/2 nothing is closed for an early answer but the request's own
/// stream, and there is a word for it: the answer ends, and the stream is
/// then reset with NO_ERROR, which tells the client to send no more of a
/// request that was answered in full (RFC 9113, 8.1). Any other code would
/// have it take its answer for a failure. The connection goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn over_http2_only_the_upload_is_ended() {
    let app = Upstream::start("app").await;
    let two = hasty_h2().await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n max_body 64MB\n}}\n\
             http://a.test {{\n reverse_proxy :{} {{\n  max_body 100KB\n }}\n}}\n\
             http://two.test {{\n reverse_proxy h2c://127.0.0.1:{two}\n}}\n\
             http://read.two.test {{\n protect {{\n  body on\n }}\n reverse_proxy h2c://127.0.0.1:{two}\n}}\n",
            app.port
        ),
        port,
    );
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);

    // Refused by the proxy for its length, and answered early by an
    // upstream that speaks HTTP/2 and so says itself that it wants no more.
    for (host, status) in [("a.test", 413), ("two.test", 401), ("read.two.test", 401)] {
        let mut client = client.clone().ready().await.unwrap();
        let request = http::Request::post(format!("http://{host}/up"))
            .header("content-length", UPLOAD)
            .body(())
            .unwrap();
        let (response, mut upload) = client.send_request(request, false).unwrap();
        // The upload goes on for as long as the proxy takes it, as fast
        // as it is let, and says how it was stopped.
        let uploading = tokio::spawn(async move {
            let mut left = UPLOAD;
            while left > 0 {
                upload.reserve_capacity(left.min(64 * 1024));
                let Some(Ok(room)) = std::future::poll_fn(|cx| upload.poll_capacity(cx)).await
                else {
                    break;
                };
                let some = room.min(left);
                if upload
                    .send_data(vec![b'a'; some].into(), some == left)
                    .is_err()
                {
                    break;
                }
                left -= some;
            }
            let stopped = std::future::poll_fn(|cx| upload.poll_reset(cx)).await;
            (stopped, UPLOAD - left)
        });
        let within = |what| format!("{host}: no {what} within ten seconds");
        let response = tokio::time::timeout(Duration::from_secs(10), response)
            .await
            .unwrap_or_else(|_| panic!("{}", within("answer")))
            .unwrap_or_else(|e| panic!("{host}: {e}"));
        assert_eq!(response.status(), status, "{host}");
        let mut answer = response.into_body();
        let whole = async {
            let mut whole = Vec::new();
            while let Some(piece) = answer.data().await {
                whole.extend_from_slice(&piece.unwrap_or_else(|e| panic!("{host}: {e}")));
            }
            whole
        };
        let whole = tokio::time::timeout(Duration::from_secs(10), whole)
            .await
            .unwrap_or_else(|_| panic!("{}", within("end of the answer")));
        assert!(!whole.is_empty(), "{host}");
        let stopped = tokio::time::timeout(Duration::from_secs(10), uploading)
            .await
            .unwrap_or_else(|_| panic!("{}", within("word to stop the upload")));
        let (stopped, sent) = stopped.unwrap();
        assert_eq!(stopped.unwrap(), h2::Reason::NO_ERROR, "{host}");
        // Long before all of it was sent.
        assert!(sent < UPLOAD / 2, "{host}: {sent} bytes were taken");
    }

    // The connection is as it was.
    let mut client = client.ready().await.unwrap();
    let request = http::Request::get("http://a.test/").body(()).unwrap();
    let (response, _) = client.send_request(request, true).unwrap();
    assert_eq!(response.await.unwrap().status(), 200);
}
