//! HTTP/2 towards upstreams: `h2c://` without TLS, and by agreement in the
//! TLS handshake with `https://`.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use common::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn global(http: u16, https: u16) -> String {
    format!("{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n}}\n")
}

/// What an upstream of these tests was asked.
#[derive(Default)]
struct Seen {
    /// Connections on which HTTP/2 was begun.
    over_two: AtomicUsize,
    /// Connections that spoke HTTP/1.1.
    over_one: AtomicUsize,
    /// A line for each request: its version, method and path.
    requests: Mutex<Vec<String>>,
    /// The most requests that one connection had under way at once.
    most_at_once: AtomicUsize,
    /// Told when the upstream is to say that it is leaving.
    leave: tokio::sync::Notify,
    /// How many requests have come that it refuses every other one of.
    refusable: AtomicUsize,
}

impl Seen {
    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    fn asked(&self, line: &str) -> usize {
        self.requests().iter().filter(|r| *r == line).count()
    }
}

#[derive(Clone)]
enum Way {
    /// HTTP/2 from the first byte, without TLS.
    Clear,
    /// Over TLS: HTTP/2 where the handshake agrees on it, HTTP/1.1 else.
    Tls(Arc<rustls::ServerConfig>),
}

/// An upstream that speaks HTTP/2, and HTTP/1.1 where TLS agrees on that.
struct Two {
    port: u16,
    seen: Arc<Seen>,
    task: tokio::task::JoinHandle<()>,
}

impl Two {
    async fn start(name: &'static str, way: Way) -> Two {
        Two::start_with(name, way, 250).await
    }

    /// With this many requests allowed at once on a connection.
    async fn start_with(name: &'static str, way: Way, streams: u32) -> Two {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Seen::default());
        let all = seen.clone();
        let task = tokio::spawn(async move {
            // Its connections end with it.
            let mut conns = tokio::task::JoinSet::new();
            while let Ok((conn, _)) = listener.accept().await {
                let (way, seen) = (way.clone(), all.clone());
                conns.spawn(async move {
                    let _ = conn.set_nodelay(true);
                    match way {
                        Way::Clear => two(conn, name, seen, streams).await,
                        Way::Tls(config) => {
                            let acceptor = tokio_rustls::TlsAcceptor::from(config);
                            let Ok(tls) = acceptor.accept(conn).await else {
                                return;
                            };
                            if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
                                two(tls, name, seen, streams).await
                            } else {
                                one(tls, name, seen).await
                            }
                        }
                    }
                });
            }
        });
        Two { port, seen, task }
    }

    async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

/// A certificate for 127.0.0.1 and the protocols its holder agrees to,
/// with the file of the authority it is from.
fn tls(protocols: &[&[u8]]) -> (Way, tempfile::TempPath) {
    let (trusted, certificate, key) = upstream_identity();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    config.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
    (Way::Tls(Arc::new(config)), trusted)
}

async fn two<S>(io: S, name: &'static str, seen: Arc<Seen>, streams: u32)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(streams);
    let Ok(mut conn) = builder.handshake::<_, Bytes>(io).await else {
        return;
    };
    seen.over_two.fetch_add(1, Relaxed);
    let at_once = Arc::new(AtomicUsize::new(0));
    loop {
        let next = tokio::select! {
            next = conn.accept() => next,
            () = seen.leave.notified() => {
                conn.graceful_shutdown();
                continue;
            }
        };
        let Some(Ok((request, respond))) = next else {
            return;
        };
        let (seen, at_once) = (seen.clone(), at_once.clone());
        tokio::spawn(async move {
            let now = at_once.fetch_add(1, Relaxed) + 1;
            seen.most_at_once.fetch_max(now, Relaxed);
            let _ = answer(request, respond, name, &seen).await;
            at_once.fetch_sub(1, Relaxed);
        });
    }
}

/// Sends all of `data`, as much at a time as the other end takes.
async fn send_all(
    to: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    end: bool,
) -> Result<(), h2::Error> {
    while !data.is_empty() {
        to.reserve_capacity(data.len());
        let room = match std::future::poll_fn(|cx| to.poll_capacity(cx)).await {
            Some(room) => room?,
            None => return Err(h2::Reason::CANCEL.into()),
        };
        let piece = data.split_to(room.min(data.len()));
        to.send_data(piece, end && data.is_empty())?;
    }
    Ok(())
}

/// The whole of a body, with the room it took given back as it is read.
async fn body_of(body: &mut h2::RecvStream) -> Result<Vec<u8>, h2::Error> {
    let mut all = Vec::new();
    while let Some(piece) = body.data().await {
        let piece = piece?;
        body.flow_control().release_capacity(piece.len())?;
        all.extend_from_slice(&piece);
    }
    Ok(all)
}

/// A megabyte that is not the same all through.
/// A page of text, of a length that is compressed in one go where it is
/// said.
fn page() -> Vec<u8> {
    let mut all = Vec::new();
    for line in 0..600 {
        all.extend_from_slice(
            format!("<p>line {line} of the page, {}</p>\n", line * 7919).as_bytes(),
        );
    }
    all
}

fn megabytes(n: usize) -> Vec<u8> {
    (0..n * 1024 * 1024)
        .map(|i| (i % 251) as u8 ^ (i >> 16) as u8)
        .collect()
}

async fn answer(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    name: &'static str,
    seen: &Seen,
) -> Result<(), h2::Error> {
    let (head, mut body) = request.into_parts();
    let path = head.uri.path().to_string();
    let line = format!("{:?} {} {}", head.version, head.method, path);
    seen.requests.lock().unwrap().push(line.clone());
    let ok = || http::Response::builder().status(200).body(()).unwrap();
    match path.as_str() {
        "/echo" => {
            let all = body_of(&mut body).await?;
            let mut send = respond.send_response(ok(), false)?;
            send_all(&mut send, all.into(), true).await
        }
        "/slow" => {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let mut send = respond.send_response(ok(), false)?;
            send_all(&mut send, Bytes::from_static(b"slow"), true).await
        }
        "/trailers" => {
            let mut send = respond.send_response(ok(), false)?;
            send_all(&mut send, Bytes::from_static(b"and then"), false).await?;
            let mut trailers = http::HeaderMap::new();
            trailers.insert("x-checked", "yes".parse().unwrap());
            send.send_trailers(trailers)
        }
        // A page and then trailers: `/page/sized` says how long it is,
        // `/page/unsized` does not.
        "/page/sized" | "/page/unsized" => {
            let page = page();
            let mut head = http::Response::builder()
                .status(200)
                .header("content-type", "text/html");
            if path == "/page/sized" {
                head = head.header("content-length", page.len());
            }
            let mut send = respond.send_response(head.body(()).unwrap(), false)?;
            send_all(&mut send, page.into(), false).await?;
            let mut trailers = http::HeaderMap::new();
            trailers.insert("x-checked", "yes".parse().unwrap());
            send.send_trailers(trailers)
        }
        "/reset" => {
            respond.send_reset(h2::Reason::INTERNAL_ERROR);
            Ok(())
        }
        // A page that is good for a second and has a name for what it
        // says, by which it can be asked whether that has changed. It does
        // not say how long it is.
        _ if path.starts_with("/tagged/") => {
            let has = head.headers.get("if-none-match");
            let same = has.is_some_and(|has| has.as_bytes() == b"\"v1\"");
            let answer = http::Response::builder()
                .status(if same { 304 } else { 200 })
                .header("cache-control", "max-age=1")
                .header("etag", "\"v1\"");
            let mut send = respond.send_response(answer.body(()).unwrap(), same)?;
            match same {
                true => Ok(()),
                false => send_all(&mut send, Bytes::from_static(b"tagged"), true).await,
            }
        }
        // A page that may be kept: for a minute, or for a second and then
        // served a minute more while it is fetched again. It says how
        // often it has been asked for.
        _ if path.starts_with("/kept/") || path.starts_with("/renewed/") => {
            let good = match path.starts_with("/kept/") {
                true => "max-age=60",
                false => "max-age=1, stale-while-revalidate=60",
            };
            let head = http::Response::builder()
                .status(200)
                .header("cache-control", good);
            let mut send = respond.send_response(head.body(()).unwrap(), false)?;
            let said = format!("{path} {}", seen.asked(&line));
            send_all(&mut send, said.into(), true).await
        }
        "/silent" => {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(())
        }
        "/big" => {
            let mut send = respond.send_response(ok(), false)?;
            send_all(&mut send, megabytes(6).into(), true).await
        }
        "/leave" => {
            let mut send = respond.send_response(ok(), false)?;
            send_all(&mut send, Bytes::from_static(b"leaving"), true).await?;
            seen.leave.notify_one();
            Ok(())
        }
        // Every other one is refused unseen, which is what happens to a
        // request that arrives as its upstream closes the connection.
        "/refused" => {
            if seen.refusable.fetch_add(1, Relaxed).is_multiple_of(2) {
                // Not before some of the body has come, so that what is
                // tried is a proxy that has already passed it on: more
                // than it keeps, where the body is that large.
                let mut come = 0;
                while come < 200_000 {
                    let Some(Ok(piece)) = body.data().await else {
                        break;
                    };
                    come += piece.len();
                    let _ = body.flow_control().release_capacity(piece.len());
                }
                respond.send_reset(h2::Reason::REFUSED_STREAM);
                return Ok(());
            }
            let all = body_of(&mut body).await?;
            let mut send = respond.send_response(ok(), false)?;
            send_all(&mut send, all.into(), true).await
        }
        // The same, as soon as some of the body has come: a try that ends
        // with the rest of the body still to come from the client.
        "/refused-early" => {
            if seen.refusable.fetch_add(1, Relaxed).is_multiple_of(2) {
                let mut come = 0;
                while come < 10_000 {
                    let Some(Ok(piece)) = body.data().await else {
                        break;
                    };
                    come += piece.len();
                    let _ = body.flow_control().release_capacity(piece.len());
                }
                respond.send_reset(h2::Reason::REFUSED_STREAM);
                return Ok(());
            }
            let all = body_of(&mut body).await?;
            let mut send = respond.send_response(ok(), false)?;
            send_all(&mut send, all.into(), true).await
        }
        "/down" => {
            let down = http::Response::builder().status(503).body(()).unwrap();
            respond.send_response(down, true).map(|_| ())
        }
        _ => {
            let mut said = format!("{name}\n{line}\n");
            if let Some(authority) = head.uri.authority() {
                said.push_str(&format!(":authority: {authority}\n"));
            }
            for (name, value) in &head.headers {
                said.push_str(&format!("{name}: {}\n", value.to_str().unwrap_or("?")));
            }
            let mut send = respond.send_response(ok(), false)?;
            send_all(&mut send, said.into(), true).await
        }
    }
}

const AGREED: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";

/// HTTP/1.1, as an upstream speaks it that also speaks HTTP/2: one request
/// on a connection, and what follows an upgrade is sent back as it comes.
async fn one<S>(mut io: S, name: &'static str, seen: Arc<Seen>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match io.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    seen.over_one.fetch_add(1, Relaxed);
    let head = String::from_utf8_lossy(&head).to_string();
    let first = head.lines().next().unwrap_or_default();
    let mut words = first.split(' ');
    let (method, path) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
    let line = format!("HTTP/1.1 {method} {path}");
    seen.requests.lock().unwrap().push(line.clone());
    if head.to_ascii_lowercase().contains("upgrade: websocket") {
        if io.write_all(AGREED).await.is_err() {
            return;
        }
        while let Ok(n) = io.read(&mut buf).await {
            if n == 0 || io.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
        return;
    }
    let body = format!("{name}\n{line}\n{head}");
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = io.write_all(response.as_bytes()).await;
    let _ = io.shutdown().await;
}

/// A proxy that trusts the authority in `trusted` for its upstreams.
fn proxy_that_trusts(trusted: &tempfile::TempPath, proxyfile: &str, ready: u16) -> Proxy {
    let trusted = trusted.to_str().unwrap().to_string();
    Proxy::start_as_program(
        std::path::PathBuf::from(env!("CARGO_BIN_EXE_porten")),
        tempfile::tempdir().unwrap(),
        proxyfile,
        ready,
        &[("SSL_CERT_FILE", &trusted)],
    )
}

/// A connection to the proxy over TLS that speaks HTTP/2, for `host`.
async fn two_to(https: u16, host: &'static str) -> h2::client::SendRequest<Bytes> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut tls = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Anyone))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = TcpStream::connect(("127.0.0.1", https)).await.unwrap();
    let stream = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(host.try_into().unwrap(), tcp)
        .await
        .unwrap();
    let (client, connection) = h2::client::Builder::new()
        .handshake::<_, Bytes>(stream)
        .await
        .unwrap();
    tokio::spawn(connection);
    client
}

/// Whatever certificate the proxy shows is taken: these tests are about
/// what is behind it.
#[derive(Debug)]
struct Anyone;

impl rustls::client::danger::ServerCertVerifier for Anyone {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// What a request over such a connection is answered: the status, the body
/// and the trailers.
async fn asked(
    client: &mut h2::client::SendRequest<Bytes>,
    request: http::Request<()>,
    body: Option<Bytes>,
) -> Result<(u16, Vec<u8>, Option<http::HeaderMap>), h2::Error> {
    let client = client.clone().ready().await?;
    let mut client = client;
    let (response, mut send) = client.send_request(request, body.is_none())?;
    if let Some(body) = body {
        send_all(&mut send, body, true).await?;
    }
    let response = response.await?;
    let status = response.status().as_u16();
    let mut body = response.into_body();
    let all = body_of(&mut body).await?;
    let trailers = body.trailers().await?;
    Ok((status, all, trailers))
}

fn get_of(host: &str, path: &str) -> http::Request<()> {
    http::Request::get(format!("https://{host}{path}"))
        .body(())
        .unwrap()
}

/// An upstream written `h2c://` is spoken to over HTTP/2 without TLS,
/// whatever the client speaks: it is told the host as HTTP/2 tells it, and
/// what the proxy says of the client, and nothing that only HTTP/1.1 says
/// about a connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_written_h2c_is_spoken_to_over_http2() {
    let upstream = Two::start("two", Way::Clear).await;
    let (http, https) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{}http://plain.test {{\n reverse_proxy h2c://127.0.0.1:{1}\n}}\n\
             two.internal.test {{\n tls internal\n reverse_proxy h2c://127.0.0.1:{1}\n}}\n",
            global(http, https),
            upstream.port
        ),
        https,
    );

    // From a client that speaks HTTP/1.1.
    let reply = send(
        client()
            .get(format!("http://127.0.0.1:{http}/a/b?c=1"))
            .header("Connection", "keep-alive, x-secret")
            .header("X-Secret", "gone")
            .header("X-Kept", "stays"),
        "plain.test",
    )
    .await;
    assert_eq!(reply.status, 200);
    let said = reply.body.to_lowercase();
    assert!(said.starts_with("two\nhttp/2.0 get /a/b\n"), "{said}");
    assert!(said.contains(":authority: plain.test\n"), "{said}");
    assert!(said.contains("x-forwarded-for: 127.0.0.1\n"), "{said}");
    assert!(said.contains("x-forwarded-proto: http\n"), "{said}");
    assert!(said.contains("x-forwarded-host: plain.test\n"), "{said}");
    assert!(said.contains("x-kept: stays\n"), "{said}");
    for gone in ["connection:", "keep-alive", "x-secret", "transfer-encoding"] {
        assert!(!said.contains(gone), "{gone} in {said}");
    }

    // A body of more than the proxy lets an upstream have under way at
    // once, there and back, as it was sent.
    let sent = megabytes(3);
    let response = client()
        .post(format!("http://127.0.0.1:{http}/echo"))
        .header("Host", "plain.test")
        .body(sent.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    assert!(response.bytes().await.unwrap() == sent);

    // From a client that speaks HTTP/2: the same, and what the upstream
    // says after its body, which only HTTP/2 passes on, arrives too.
    let mut client = two_to(https, "two.internal.test").await;
    let host = "two.internal.test";
    let (status, body, _) = asked(&mut client, get_of(host, "/x"), None).await.unwrap();
    let said = String::from_utf8_lossy(&body).to_lowercase();
    assert_eq!(status, 200);
    assert!(said.starts_with("two\nhttp/2.0 get /x\n"), "{said}");
    assert!(said.contains(":authority: two.internal.test\n"), "{said}");
    assert!(said.contains("x-forwarded-proto: https\n"), "{said}");

    let (status, body, trailers) = asked(&mut client, get_of(host, "/trailers"), None)
        .await
        .unwrap();
    assert_eq!((status, body.as_slice()), (200, &b"and then"[..]));
    let trailers = trailers.expect("the trailers did not arrive");
    assert_eq!(trailers.get("x-checked").unwrap(), "yes");

    let post = http::Request::post(format!("https://{host}/echo"))
        .body(())
        .unwrap();
    let (status, body, _) = asked(&mut client, post, Some(sent.clone().into()))
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert!(body == sent);

    // A response of more than the proxy takes at once.
    let (status, body, _) = asked(&mut client, get_of(host, "/big"), None)
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert!(body == megabytes(6));
    assert_eq!(upstream.seen.over_one.load(Relaxed), 0);
}

/// Requests share a connection to an upstream that speaks HTTP/2, as many
/// at once as the upstream allows and never more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_share_a_connection_as_far_as_the_upstream_allows() {
    let many = Two::start("many", Way::Clear).await;
    let few = Two::start_with("few", Way::Clear, 2).await;
    let (http, https) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{}many.internal.test {{\n tls internal\n reverse_proxy h2c://127.0.0.1:{}\n}}\n\
             few.internal.test {{\n tls internal\n reverse_proxy h2c://127.0.0.1:{}\n}}\n",
            global(http, https),
            many.port,
            few.port
        ),
        https,
    );

    // One connection of a client is one worker's, so what it asks at once
    // is for one worker to pass on, over the connections that worker has.
    let at_once = |client: h2::client::SendRequest<Bytes>, host: &'static str, n: usize| async move {
        let mut all = Vec::new();
        for _ in 0..n {
            let mut client = client.clone();
            all.push(tokio::spawn(async move {
                asked(&mut client, get_of(host, "/slow"), None)
                    .await
                    .map(|(status, _, _)| status)
            }));
        }
        let mut answers = Vec::new();
        for one in all {
            answers.push(one.await.unwrap());
        }
        answers
    };

    // The first request makes the connection, which the rest then share.
    let client = two_to(https, "many.internal.test").await;
    let answers = at_once(client.clone(), "many.internal.test", 1).await;
    assert!(answers.iter().all(|a| matches!(a, Ok(200))), "{answers:?}");
    let answers = at_once(client, "many.internal.test", 20).await;
    assert!(answers.iter().all(|a| matches!(a, Ok(200))), "{answers:?}");
    assert_eq!(many.seen.most_at_once.load(Relaxed), 20);
    assert_eq!(many.seen.over_two.load(Relaxed), 1);

    // An upstream that allows two at once is given two at once on a
    // connection and never more, which it would refuse.
    let client = two_to(https, "few.internal.test").await;
    let answers = at_once(client.clone(), "few.internal.test", 1).await;
    assert!(answers.iter().all(|a| matches!(a, Ok(200))), "{answers:?}");
    let answers = at_once(client, "few.internal.test", 12).await;
    assert!(answers.iter().all(|a| matches!(a, Ok(200))), "{answers:?}");
    assert_eq!(few.seen.most_at_once.load(Relaxed), 2);
    // Over more connections than one. How many is not said: a request
    // beyond what the connections take has another one made for it, or
    // waits for a place on one that is there.
    assert!(
        few.seen.over_two.load(Relaxed) >= 2,
        "{:?}",
        few.seen.over_two
    );
}

/// With `http2 on`, an upstream reached over TLS says in the handshake
/// whether it speaks HTTP/2. One that does is spoken to so, and one that
/// does not over HTTP/1.1. Without it, HTTP/1.1 is kept to with one that
/// would speak HTTP/2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_over_tls_says_what_it_speaks() {
    let (both, trusted) = tls(&[b"h2", b"http/1.1"]);
    let Way::Tls(config) = &both else {
        unreachable!()
    };
    let mut old = (**config).clone();
    old.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut silent = (**config).clone();
    silent.alpn_protocols = Vec::new();
    let new = Two::start("new", both.clone()).await;
    let old = Two::start("old", Way::Tls(Arc::new(old))).await;
    let silent = Two::start("silent", Way::Tls(Arc::new(silent))).await;
    let kept = Two::start("kept", both).await;
    let (http, https) = (free_port(), free_port());
    let _proxy = proxy_that_trusts(
        &trusted,
        &format!(
            "{}http://new.test {{\n reverse_proxy https://127.0.0.1:{} {{\n  http2 on\n }}\n}}\n\
             http://old.test {{\n reverse_proxy https://127.0.0.1:{} {{\n  http2 on\n }}\n}}\n\
             http://silent.test {{\n reverse_proxy https://127.0.0.1:{} {{\n  http2 on\n }}\n}}\n\
             http://kept.test {{\n reverse_proxy https://127.0.0.1:{}\n}}\n",
            global(http, https),
            new.port,
            old.port,
            silent.port,
            kept.port
        ),
        http,
    );

    for _ in 0..3 {
        let reply = get(http, "new.test", "/").await;
        assert!(reply.body.starts_with("new\nHTTP/2.0 GET /\n"), "{reply:?}");
        let reply = get(http, "old.test", "/").await;
        assert!(reply.body.starts_with("old\nHTTP/1.1 GET /\n"), "{reply:?}");
        let reply = get(http, "silent.test", "/").await;
        assert!(
            reply.body.starts_with("silent\nHTTP/1.1 GET /\n"),
            "{reply:?}"
        );
        let reply = get(http, "kept.test", "/").await;
        assert!(
            reply.body.starts_with("kept\nHTTP/1.1 GET /\n"),
            "{reply:?}"
        );
    }
    assert_eq!(new.seen.over_one.load(Relaxed), 0);
    assert_eq!(old.seen.over_two.load(Relaxed), 0);
    assert_eq!(kept.seen.over_two.load(Relaxed), 0);
}

/// A WebSocket is asked for over HTTP/1.1, also of an upstream that is
/// otherwise spoken to over HTTP/2: over HTTP/2 an upstream is not asked
/// to speak something else on the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_websocket_is_asked_for_over_http1() {
    let (both, trusted) = tls(&[b"h2", b"http/1.1"]);
    let upstream = Two::start("both", both).await;
    let (http, https) = (free_port(), free_port());
    let _proxy = proxy_that_trusts(
        &trusted,
        &format!(
            "{}http://ws.test {{\n reverse_proxy https://127.0.0.1:{} {{\n  http2 on\n }}\n}}\n",
            global(http, https),
            upstream.port
        ),
        http,
    );

    // A request first, which goes over HTTP/2 and leaves its connection.
    let reply = get(http, "ws.test", "/").await;
    assert!(
        reply.body.starts_with("both\nHTTP/2.0 GET /\n"),
        "{reply:?}"
    );

    let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    conn.write_all(
        b"GET /socket HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
          Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
    )
    .await
    .unwrap();
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut buf))
            .await
            .expect("no answer to the upgrade")
            .unwrap();
        assert!(n > 0, "closed: {}", String::from_utf8_lossy(&head));
        head.extend_from_slice(&buf[..n]);
    }
    let head = String::from_utf8_lossy(&head).to_string();
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    for said in [&b"one"[..], &[7u8; 5000][..]] {
        conn.write_all(said).await.unwrap();
        let mut back = vec![0u8; said.len()];
        tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut back))
            .await
            .expect("nothing came back")
            .unwrap();
        assert!(back == said);
    }
    assert_eq!(upstream.seen.asked("HTTP/1.1 GET /socket"), 1);

    // And requests go on over HTTP/2 while it is open.
    let reply = get(http, "ws.test", "/after").await;
    assert!(
        reply.body.starts_with("both\nHTTP/2.0 GET /after\n"),
        "{reply:?}"
    );
}

/// `health_check` asks an upstream that speaks only HTTP/2 over HTTP/2,
/// and an upstream that fails it is passed over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_is_checked_the_way_it_is_spoken_to() {
    let up = Two::start("up", Way::Clear).await;
    let down = Two::start("down", Way::Clear).await;
    let (http, https) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{}http://checked.test {{\n reverse_proxy h2c://127.0.0.1:{} {{\n  health_check /healthz\n }}\n}}\n\
             http://failing.test {{\n reverse_proxy h2c://127.0.0.1:{} {{\n  health_check /down\n }}\n}}\n",
            global(http, https),
            up.port,
            down.port
        ),
        http,
    );

    eventually("the upstream is checked over HTTP/2", || async {
        up.seen.asked("HTTP/2.0 GET /healthz") >= 2
    })
    .await;
    for _ in 0..3 {
        assert_eq!(get(http, "checked.test", "/").await.upstream(), "up");
    }
    // Two checks that fail, five seconds apart, take an upstream out.
    let began = std::time::Instant::now();
    while get(http, "failing.test", "/").await.status != 502 {
        assert!(
            began.elapsed() < Duration::from_secs(20),
            "the upstream that fails its check is still asked"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(down.seen.asked("HTTP/2.0 GET /down") >= 2);
}

/// What goes wrong with an upstream over HTTP/2 is answered as over
/// HTTP/1.1: one that is not there is passed over for the next, one that
/// breaks a request off is a 502, one that stays silent a 504, a body over
/// the route's limit a 413, and one that says it is leaving has had its
/// last request on that connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_goes_wrong_over_http2_is_answered_as_ever() {
    let upstream = Two::start("there", Way::Clear).await;
    let gone = free_port();
    let (http, https) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{}http://one.test {{\n reverse_proxy h2c://127.0.0.1:{1} {{\n  timeout 1\n }}\n}}\n\
             http://two.test {{\n reverse_proxy h2c://127.0.0.1:{gone} h2c://127.0.0.1:{1}\n}}\n\
             http://none.test {{\n reverse_proxy h2c://127.0.0.1:{gone}\n}}\n\
             http://small.test {{\n reverse_proxy h2c://127.0.0.1:{1} {{\n  max_body 16KB\n }}\n}}\n",
            global(http, https),
            upstream.port
        ),
        http,
    );

    for _ in 0..4 {
        assert_eq!(get(http, "two.test", "/").await.upstream(), "there");
    }
    // A body that turns out larger than the route takes, having said
    // nothing of its length, is refused when it is, and not waited out.
    let began = std::time::Instant::now();
    let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    conn.write_all(
        b"POST /echo HTTP/1.1\r\nHost: small.test\r\nTransfer-Encoding: chunked\r\n\r\n",
    )
    .await
    .unwrap();
    for _ in 0..64 {
        let piece = [&b"400\r\n"[..], &[7u8; 1024], b"\r\n"].concat();
        if conn.write_all(&piece).await.is_err() {
            break;
        }
    }
    let back = heard(&mut conn, Duration::from_secs(5)).await;
    assert!(back.starts_with("HTTP/1.1 413 "), "{back}");
    assert!(
        began.elapsed() < Duration::from_secs(4),
        "{:?}",
        began.elapsed()
    );
    let none = get(http, "none.test", "/").await.status;
    assert!(none == 502 || none == 503, "{none}");
    assert_eq!(get(http, "one.test", "/reset").await.status, 502);
    assert_eq!(get(http, "one.test", "/silent").await.status, 504);
    assert_eq!(get(http, "one.test", "/").await.upstream(), "there");

    // It says it is leaving: the requests after that are answered all the
    // same, on a connection made for them.
    let before = upstream.seen.over_two.load(Relaxed);
    for _ in 0..3 {
        assert_eq!(get(http, "one.test", "/leave").await.body, "leaving");
        for _ in 0..5 {
            assert_eq!(get(http, "one.test", "/").await.upstream(), "there");
        }
    }
    assert!(upstream.seen.over_two.load(Relaxed) > before);

    // And when it is gone altogether, it is a 502 and no hang.
    upstream.stop().await;
    let status = get(http, "one.test", "/").await.status;
    assert!(status == 502 || status == 503, "{status}");
}

/// An upstream that says it has not looked at a request, as one does that
/// is closing the connection the request came on, is no upstream that
/// failed: the request is sent again, also one that would not be safe to
/// send twice, since it has not been done once. Unless its body was more
/// than the proxy keeps to send again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_its_upstream_did_not_look_at_is_sent_again() {
    let upstream = Two::start("there", Way::Clear).await;
    let (http, https) = (free_port(), free_port());
    let proxy = Proxy::start(
        &format!(
            "{}http://again.test {{\n reverse_proxy h2c://127.0.0.1:{}\n}}\n",
            global(http, https),
            upstream.port
        ),
        http,
    );
    let post = |body: Vec<u8>| {
        client()
            .post(format!("http://127.0.0.1:{http}/refused"))
            .header("Host", "again.test")
            .body(body)
            .send()
    };
    for n in 0..10u8 {
        let sent = vec![n; 3000];
        let answer = post(sent.clone()).await.unwrap();
        assert_eq!(answer.status().as_u16(), 200);
        assert!(answer.bytes().await.unwrap() == sent);
    }
    // Each was refused once and answered the second time.
    assert_eq!(upstream.seen.asked("HTTP/2.0 POST /refused"), 20);
    // Nothing is said of an upstream that has not failed.
    assert!(!proxy.log().contains("trying again"), "{}", proxy.log());

    // More than is kept of a body cannot be sent again.
    let large = post(megabytes(1)).await.unwrap();
    assert_eq!(large.status().as_u16(), 502);
}

/// A gRPC call refused in the middle of a message, and sent again: the
/// proxy reads its messages to hold each to max_body, and the part of
/// the body that is sent again was read once more, in the middle of the
/// message where the first try ended. Data of a message was then taken
/// for the length of the next, and the call was refused as too large.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_sent_again_has_its_messages_read_once() {
    let upstream = Two::start("there", Way::Clear).await;
    let (http, https) = (free_port(), free_port());
    let host = "again.internal.test";
    let _proxy = Proxy::start(
        &format!(
            "{}{host} {{\n tls internal\n reverse_proxy h2c://127.0.0.1:{} {{\n  max_body 1MB\n }}\n}}\n",
            global(http, https),
            upstream.port
        ),
        https,
    );
    // Three messages of 10,000 bytes, any five of which, read as the
    // head of a message, say one of 4 GB.
    let mut sent = Vec::new();
    for _ in 0..3 {
        sent.extend_from_slice(&[0, 0, 0, 0x27, 0x10]);
        sent.extend(std::iter::repeat_n(0xff, 10_000));
    }
    let mut client = two_to(https, host).await.ready().await.unwrap();
    let call = http::Request::post(format!("https://{host}/refused-early"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .unwrap();
    let (response, mut send) = client.send_request(call, false).unwrap();
    // As far as the middle of the second message; the rest once the
    // first try has been refused and the second has begun.
    let half = Bytes::copy_from_slice(&sent[..15_000]);
    send_all(&mut send, half, false).await.unwrap();
    eventually("the second try", || async {
        upstream.seen.asked("HTTP/2.0 POST /refused-early") == 2
    })
    .await;
    let rest = Bytes::copy_from_slice(&sent[15_000..]);
    send_all(&mut send, rest, true).await.unwrap();
    let response = response.await.unwrap();
    let status = response.status().as_u16();
    let said = response.headers().get("grpc-status").cloned();
    let mut body = response.into_body();
    let all = body_of(&mut body).await.unwrap();
    assert_eq!((status, said), (200, None));
    assert!(all == sent, "{} bytes back", all.len());
}

/// An answer that ends with trailers, on a site that compresses: its
/// client gets all of its body. It did not: the trailers ended the answer
/// before what was left of the body had gone out, which was all of it for
/// a page compressed in one go. The trailers are not passed on with a
/// compressed answer; with one that is left as it is they are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_compressed_answer_that_ends_with_trailers_has_its_body() {
    let upstream = Two::start("two", Way::Clear).await;
    let (http, https) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{}http://zip.test {{\n compress\n reverse_proxy h2c://127.0.0.1:{1}\n}}\n\
             zip.internal.test {{\n tls internal\n compress\n reverse_proxy h2c://127.0.0.1:{1}\n}}\n",
            global(http, https),
            upstream.port
        ),
        https,
    );
    let host = "zip.internal.test";
    let mut two = two_to(https, host).await;
    for path in ["/page/sized", "/page/unsized"] {
        for coding in ["zstd", "gzip", "br"] {
            // To a client that speaks HTTP/1.1.
            let response = client()
                .get(format!("http://127.0.0.1:{http}{path}"))
                .header("Host", "zip.test")
                .header("Accept-Encoding", coding)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 200, "{coding} {path}");
            let said = response.headers().get("content-encoding").cloned();
            assert_eq!(said.unwrap(), coding, "{coding} {path}");
            let body = response.bytes().await.unwrap();
            let back = decoded(coding, &body);
            assert!(
                back.as_ref().is_ok_and(|back| *back == page()),
                "{coding} {path} over HTTP/1.1: {} bytes, {:?}",
                body.len(),
                back.map(|back| back.len())
            );

            // To one that speaks HTTP/2.
            let request = http::Request::get(format!("https://{host}{path}"))
                .header("accept-encoding", coding)
                .body(())
                .unwrap();
            let (status, body, trailers) = asked(&mut two, request, None).await.unwrap();
            assert_eq!(status, 200, "{coding} {path}");
            let back = decoded(coding, &body);
            assert!(
                back.as_ref().is_ok_and(|back| *back == page()),
                "{coding} {path} over HTTP/2: {} bytes, {:?}",
                body.len(),
                back.map(|back| back.len())
            );
            assert!(trailers.is_none(), "{coding} {path}: {trailers:?}");
        }
        // Left as it is: the body and the trailers.
        let (status, body, trailers) = asked(&mut two, get_of(host, path), None).await.unwrap();
        assert_eq!(status, 200, "{path}");
        assert!(body == page(), "{path}: {} bytes", body.len());
        let trailers = trailers.expect("the trailers did not arrive");
        assert_eq!(trailers.get("x-checked").unwrap(), "yes");
    }
}

/// Answers are kept and served again whatever the client speaks and
/// whatever the upstream does: a client of HTTP/1.1 and one of HTTP/2 are
/// answered the same page from the cache, fetched over HTTP/2 once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answers_are_kept_whatever_is_spoken_on_either_side() {
    let upstream = Two::start("two", Way::Clear).await;
    let (http, https) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{}http://plain.test {{\n cache\n reverse_proxy h2c://127.0.0.1:{1}\n}}\n\
             two.internal.test {{\n tls internal\n cache\n reverse_proxy h2c://127.0.0.1:{1}\n}}\n",
            global(http, https),
            upstream.port
        ),
        https,
    );
    // A client that speaks HTTP/1.1.
    for _ in 0..3 {
        let reply = get(http, "plain.test", "/kept/one").await;
        assert_eq!((reply.status, reply.body.as_str()), (200, "/kept/one 1"));
    }
    assert_eq!(upstream.seen.asked("HTTP/2.0 GET /kept/one"), 1);

    // One that speaks HTTP/2, on one connection and on another.
    let mut client = two_to(https, "two.internal.test").await;
    for _ in 0..3 {
        let request = get_of("two.internal.test", "/kept/two");
        let (status, body, _) = asked(&mut client, request, None).await.unwrap();
        assert_eq!((status, body.as_slice()), (200, &b"/kept/two 1"[..]));
    }
    let mut other = two_to(https, "two.internal.test").await;
    let request = get_of("two.internal.test", "/kept/two");
    let (_, body, _) = asked(&mut other, request, None).await.unwrap();
    assert_eq!(body, b"/kept/two 1");
    assert_eq!(upstream.seen.asked("HTTP/2.0 GET /kept/two"), 1);

    // A client of HTTP/1.1 over TLS is answered what one of HTTP/2 left:
    // the two name the host in different places, and it is one host.
    let named = format!("two.internal.test:{https}");
    let request = get_of(&named, "/kept/three");
    let (_, body, _) = asked(&mut client, request, None).await.unwrap();
    assert_eq!(body, b"/kept/three 1");
    let one = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .http1_only()
        .resolve("two.internal.test", ([127, 0, 0, 1], https).into())
        .build()
        .unwrap();
    let reply = one
        .get(format!("https://{named}/kept/three"))
        .send()
        .await
        .unwrap();
    assert_eq!(reply.version(), reqwest::Version::HTTP_11);
    assert_eq!(reply.text().await.unwrap(), "/kept/three 1");
    assert_eq!(upstream.seen.asked("HTTP/2.0 GET /kept/three"), 1);

    // A page that is past its time is asked after, and is good again when
    // the upstream says that it has not changed: also one that came over
    // HTTP/2 without saying how long it is.
    for asked in [1, 1, 2, 2] {
        if asked == 2 && upstream.seen.asked("HTTP/2.0 GET /tagged/page") == 1 {
            tokio::time::sleep(Duration::from_millis(1300)).await;
        }
        let reply = get(http, "plain.test", "/tagged/page").await;
        assert_eq!((reply.status, reply.body.as_str()), (200, "tagged"));
        assert_eq!(upstream.seen.asked("HTTP/2.0 GET /tagged/page"), asked);
    }

    // A page that is past its time, and that its upstream lets be served
    // while it is fetched again: such a client waits for the new one.
    // (Pingora cannot fetch behind the back of a client of HTTP/2, see
    // `should_serve_stale`. Served the old page, every client would be,
    // for as long as the upstream allows.)
    let request = || get_of("two.internal.test", "/renewed/page");
    let (_, first, _) = asked(&mut client, request(), None).await.unwrap();
    assert_eq!(first, b"/renewed/page 1");
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let (status, new, _) = asked(&mut client, request(), None).await.unwrap();
    assert_eq!((status, new.as_slice()), (200, &b"/renewed/page 2"[..]));
    let (_, kept, _) = asked(&mut client, request(), None).await.unwrap();
    assert_eq!(kept, b"/renewed/page 2");
    assert_eq!(upstream.seen.asked("HTTP/2.0 GET /renewed/page"), 2);
}
