//! A client that leaves before its answer is over, as a browser does when
//! its user goes to another page: the line of its request says so in a
//! word, and not as an error. A stream of server-sent events, which ends no
//! other way, has nothing said of it at all.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// What each piece of every answer says.
const PIECE: &[u8] = b"data: tick\n\n";

/// An upstream whose answers come in pieces:
///
/// - `/events/…`, a stream of server-sent events, a piece every 50 ms for
///   as long as the client listens;
/// - `/big/…`, 32 MB as fast as they are taken, so that the proxy is
///   writing, and waiting for room to write, when its client lets go;
/// - `/kept/…`, twenty pieces over a second that the cache may keep;
/// - anything else, as `/events/…` but plain text.
async fn upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let asked = |path: &str| head.starts_with(format!("GET {path}").as_bytes());
                let (kind, length, pieces, pause) = match () {
                    _ if asked("/events/") => ("text/event-stream", None, usize::MAX, 50),
                    _ if asked("/big/") => ("text/plain", None, (32 << 20) / PIECE.len(), 0),
                    _ if asked("/kept/") => ("text/plain", Some(20 * PIECE.len()), 20, 50),
                    _ => ("text/plain", None, usize::MAX, 50),
                };
                let (length, cached) = match length {
                    Some(length) => (
                        format!("Content-Length: {length}\r\n"),
                        "public, max-age=60",
                    ),
                    None => ("Connection: close\r\n".to_string(), "no-cache"),
                };
                let begin = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nCache-Control: {cached}\r\n{length}\r\n"
                );
                if conn.write_all(begin.as_bytes()).await.is_err() {
                    return;
                }
                let many = match pause {
                    // Written in large writes, not to wait on the upstream.
                    0 => 1024,
                    _ => 1,
                };
                let some = PIECE.repeat(many);
                let mut left = pieces;
                while left > 0 {
                    let now = left.min(many);
                    if conn.write_all(&some[..now * PIECE.len()]).await.is_err() {
                        return;
                    }
                    left -= now;
                    if pause > 0 {
                        tokio::time::sleep(Duration::from_millis(pause)).await;
                    }
                }
            });
        }
    });
    port
}

/// A proxy before `upstream` over HTTP/1.1 and HTTP/2 without TLS on its
/// first port, and HTTP/3 on its second, with the root it is trusted by.
/// Site `kept.test` keeps what it may.
async fn proxy() -> (Proxy, u16, u16, String) {
    let upstream = upstream().await;
    let (http, https) = (free_port(), free_port());
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n http3\n}}\n\
             http://left.test {{\n reverse_proxy :{upstream}\n}}\n\
             http://kept.test {{\n reverse_proxy :{upstream}\n cache\n}}\n\
             left.test {{\n tls internal\n reverse_proxy :{upstream}\n}}\n"
        ),
        https,
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    (proxy, http, https, root)
}

/// The line of the one request for `path`, once it is there.
async fn line_of(proxy: &Proxy, path: &str) -> String {
    let field = format!(" path={path} ");
    let mut found = String::new();
    eventually(&format!("the line of {path}"), || {
        let line = (proxy.log().lines())
            .find(|l| l.contains(&field))
            .map(str::to_string);
        let there = line.is_some();
        found = line.unwrap_or_default();
        async move { there }
    })
    .await;
    found
}

/// How long a client waits, once its answer has begun, before it lets go:
/// long enough for the proxy to have filled whatever room there was to
/// write into, and to wait for more.
const BEFORE_LEAVING: Duration = Duration::from_millis(300);

/// How a client over HTTP/1.1 lets go of a request whose answer has begun.
#[derive(Clone, Copy, Debug)]
enum H1Leaves {
    /// Closes its connection.
    Closes,
    /// Resets its connection, as a client does that closes with something
    /// left unread.
    Resets,
}

async fn h1_leaves(port: u16, host: &str, path: &str, how: H1Leaves) {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let ask = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    conn.write_all(ask.as_bytes()).await.unwrap();
    let mut buf = [0u8; 4096];
    let mut heard = Vec::new();
    while !heard.windows(PIECE.len()).any(|w| w == PIECE) {
        let n = conn.read(&mut buf).await.unwrap();
        assert!(n > 0, "{}", String::from_utf8_lossy(&heard));
        heard.extend_from_slice(&buf[..n]);
    }
    tokio::time::sleep(BEFORE_LEAVING).await;
    if let H1Leaves::Resets = how {
        conn.set_zero_linger().unwrap();
    }
}

/// How a client over HTTP/2 lets go of a request whose answer has begun.
#[derive(Clone, Copy, Debug)]
enum H2Leaves {
    /// Resets the stream with this reason, and keeps its connection.
    Resets(h2::Reason),
    /// Drops the answer, which resets the stream with CANCEL.
    Drops,
    /// Closes the whole connection.
    Hangs,
}

/// Over HTTP/2 without TLS, which the proxy serves on the same port: it
/// takes HTTP/2 as it does over TLS. What arrives is not acknowledged, so
/// the proxy has no more room to write into than the first 64 KiB.
async fn h2_leaves(port: u16, host: &str, path: &str, how: H2Leaves) {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (client, connection) = h2::client::handshake(tcp).await.unwrap();
    let driving = tokio::spawn(connection);
    let mut client = client.ready().await.unwrap();
    let request = http::Request::get(format!("http://{host}{path}"))
        .body(())
        .unwrap();
    let (response, mut sending) = client.send_request(request, true).unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    let piece = body.data().await.unwrap().unwrap();
    assert!(piece.starts_with(PIECE));
    tokio::time::sleep(BEFORE_LEAVING).await;
    match how {
        H2Leaves::Resets(reason) => sending.send_reset(reason),
        H2Leaves::Drops => drop((body, sending)),
        H2Leaves::Hangs => driving.abort(),
    }
    // The connection is kept until its stream has been let go of.
    tokio::time::sleep(Duration::from_millis(300)).await;
}

/// A QUIC connection to the proxy, trusting only `root_pem`.
async fn quic(port: u16, root_pem: &str) -> quinn::Connection {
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
    endpoint
        .connect(([127, 0, 0, 1], port).into(), "left.test")
        .unwrap()
        .await
        .expect("a QUIC connection")
}

/// How a client over HTTP/3 lets go of a request whose answer has begun.
#[derive(Clone, Copy, Debug)]
enum H3Leaves {
    /// Stops the request with this code and keeps its connection (RFC
    /// 9114, 4.1.1).
    Stops(h3::error::Code),
    /// Closes the whole connection with this code.
    Hangs(h3::error::Code),
}

/// Over HTTP/3. Nothing of the body is read, so the proxy has no more room
/// to write into than the stream's window.
async fn h3_leaves(port: u16, root: &str, path: &str, how: H3Leaves) {
    let conn = quic(port, root).await;
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let url = format!("https://left.test:{port}{path}");
    let request = http::Request::get(url).body(()).unwrap();
    let mut stream = sender.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    let head = stream.recv_response().await.unwrap();
    assert_eq!(head.status(), 200);
    tokio::time::sleep(BEFORE_LEAVING).await;
    // Let go of before a piece is read: h3-quinn has no stream to stop
    // while it waits for one.
    match how {
        H3Leaves::Stops(code) => {
            stream.stop_sending(code);
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        H3Leaves::Hangs(code) => conn.close(code.value().try_into().unwrap(), b"gone"),
    }
}

/// Lets go of a request for `/{kind}/…` in every way a client can that
/// says nothing was wrong, and returns the line of each, with what it was.
async fn every_way(kind: &str) -> Vec<(String, String)> {
    use h3::error::Code;
    let (proxy, http, https, root) = proxy().await;
    let mut ways = Vec::new();
    for how in [H1Leaves::Closes, H1Leaves::Resets] {
        let path = format!("/{kind}/h1-{how:?}");
        h1_leaves(http, "left.test", &path, how).await;
        ways.push(path);
    }
    for (name, how) in [
        ("no-error", H2Leaves::Resets(h2::Reason::NO_ERROR)),
        ("cancel", H2Leaves::Resets(h2::Reason::CANCEL)),
        ("drops", H2Leaves::Drops),
        ("hangs", H2Leaves::Hangs),
    ] {
        let path = format!("/{kind}/h2-{name}");
        h2_leaves(http, "left.test", &path, how).await;
        ways.push(path);
    }
    for (name, how) in [
        ("cancelled", H3Leaves::Stops(Code::H3_REQUEST_CANCELLED)),
        ("no-error", H3Leaves::Stops(Code::H3_NO_ERROR)),
        ("hangs", H3Leaves::Hangs(Code::H3_NO_ERROR)),
        // As a connection dropped without being closed is closed.
        ("drops", H3Leaves::Hangs(Code::from(0))),
    ] {
        let path = format!("/{kind}/h3-{name}");
        h3_leaves(https, &root, &path, how).await;
        ways.push(path);
    }
    let mut lines = Vec::new();
    for path in ways {
        let line = line_of(&proxy, &path).await;
        lines.push((path, line));
    }
    assert!(!warned(&proxy.log()), "{}", proxy.log());
    lines
}

/// Nothing is said of an event stream whose client left: it is how one
/// ends, over and over as a user moves from page to page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_event_stream_that_its_client_leaves_has_nothing_said_of_it() {
    for (path, line) in every_way("events").await {
        assert!(line.contains(" status=200 "), "{path}: {line}");
        assert!(!line.contains(" error="), "{path}: {line}");
        assert!(!line.contains(" ended="), "{path}: {line}");
        assert!(line.contains(" INFO "), "{path}: {line}");
    }
}

/// An answer that its client left half way through is said to have been
/// ended by the client, and not to have failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_that_its_client_leaves_was_ended_by_the_client() {
    for (path, line) in every_way("plain").await {
        assert!(line.contains(" status=200 "), "{path}: {line}");
        assert!(line.contains(" ended=client"), "{path}: {line}");
        assert!(!line.contains(" error="), "{path}: {line}");
        assert!(line.contains(" INFO "), "{path}: {line}");
    }
}

/// The same while the proxy is in the middle of writing, waiting for room
/// to write into, as it is when a download or a video is stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_that_its_client_leaves_while_it_is_written_was_ended_by_the_client() {
    for (path, line) in every_way("big").await {
        assert!(line.contains(" status=200 "), "{path}: {line}");
        assert!(line.contains(" ended=client"), "{path}: {line}");
        assert!(!line.contains(" error="), "{path}: {line}");
        assert!(line.contains(" INFO "), "{path}: {line}");
    }
}

/// A page that the cache goes on fetching after its client left: nothing
/// failed, and the client ended its request. (Over HTTP/1.1 Pingora does
/// not find out that the client left while the page is fetched, and the
/// line says nothing of it.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_being_kept_that_its_client_leaves_was_ended_by_the_client() {
    let (proxy, http, _, _) = proxy().await;
    let cancel = H2Leaves::Resets(h2::Reason::CANCEL);
    h2_leaves(http, "kept.test", "/kept/page", cancel).await;
    let line = line_of(&proxy, "/kept/page").await;
    assert!(line.contains(" status=200 "), "{line}");
    assert!(line.contains(" cache=miss"), "{line}");
    assert!(line.contains(" ended=client"), "{line}");
    assert!(!line.contains(" error="), "{line}");
    assert!(!warned(&proxy.log()), "{}", proxy.log());
}

/// A client that stops a request for an error has not only left: it says
/// that something was wrong, and the line says so, even of an event
/// stream, whether the proxy was waiting or writing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_lets_go_for_an_error_is_heard() {
    use h3::error::Code;
    let (proxy, http, https, root) = proxy().await;
    for kind in ["events", "big"] {
        let path = format!("/{kind}/h2-protocol-error");
        h2_leaves(
            http,
            "left.test",
            &path,
            H2Leaves::Resets(h2::Reason::PROTOCOL_ERROR),
        )
        .await;
        let line = line_of(&proxy, &path).await;
        let said = format!(
            " error=\"H2Error: Client closed H2, reason: {}\"",
            h2::Reason::PROTOCOL_ERROR
        );
        assert!(line.contains(&said), "{line}");
        assert!(!line.contains(" ended="), "{line}");

        for (name, how) in [
            ("stops", H3Leaves::Stops(Code::H3_INTERNAL_ERROR)),
            ("hangs", H3Leaves::Hangs(Code::H3_GENERAL_PROTOCOL_ERROR)),
        ] {
            let path = format!("/{kind}/h3-{name}-for-an-error");
            h3_leaves(https, &root, &path, how).await;
            let line = line_of(&proxy, &path).await;
            assert!(line.contains(" error="), "{line}");
            assert!(!line.contains(" ended="), "{line}");
            assert!(line.contains(" INFO "), "{line}");
        }
    }
}

/// Whether the proxy warned of anything but a small open files limit, which
/// it does where the tests run in a container that has one.
fn warned(log: &str) -> bool {
    log.lines()
        .any(|line| line.contains(" WARN ") && !line.contains("from an open files limit of"))
}
