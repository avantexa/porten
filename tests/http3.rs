//! HTTP/3: a real QUIC client against the proxy.

mod common;

use std::time::Duration;

use std::sync::Arc;

use bytes::{Buf, Bytes};
use common::*;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

struct H3Reply {
    status: u16,
    headers: http::HeaderMap,
    body: Vec<u8>,
}

/// A QUIC connection to the proxy, trusting only `root_pem`.
async fn quic(port: u16, host: &str, root_pem: &str) -> quinn::Connection {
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
        .connect(([127, 0, 0, 1], port).into(), host)
        .unwrap()
        .await
        .expect("a QUIC connection")
}

/// Tries to open a QUIC connection to the proxy. Says what came of it if
/// it was not opened, or nothing if it was, and how long that took to
/// know: up to five seconds.
async fn turned_away(port: u16, host: &str, root_pem: &str) -> (Option<String>, Duration) {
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

/// One request over a new HTTP/3 connection, trusting only `root_pem`.
async fn h3(
    port: u16,
    host: &str,
    root_pem: &str,
    request: http::request::Builder,
    body: Option<Bytes>,
) -> H3Reply {
    let quic = quic(port, host, root_pem).await;
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(quic))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let mut stream = sender
        .send_request(request.body(()).unwrap())
        .await
        .unwrap();
    if let Some(body) = body {
        stream.send_data(body).await.unwrap();
    }
    stream.finish().await.unwrap();
    let head = stream.recv_response().await.unwrap();
    let mut received = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        received.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    H3Reply {
        status: head.status().as_u16(),
        headers: head.headers().clone(),
        body: received,
    }
}

#[tokio::test]
async fn serves_sites_over_http3() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("site")).unwrap();
    std::fs::write(dir.path().join("site/page.txt"), "hello over quic").unwrap();
    let big = "0123456789".repeat(40_000);
    std::fs::write(dir.path().join("site/big.txt"), &big).unwrap();

    // An authority for the clients of a second site, which asks them for
    // certificates on some of its paths.
    let authority = rcgen::generate_simple_self_signed(vec!["staff".to_string()]).unwrap();
    std::fs::write(dir.path().join("staff.pem"), authority.cert.pem()).unwrap();

    let upstream = Upstream::start("app").await;
    let (http, https) = (free_port(), free_port());
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n http3\n}}\n\
             internal.test {{\n tls internal\n header X-Site yes\n \
             reverse_proxy /api/* :{} {{\n  max_body 1KB\n }}\n file_server {{\n  root site\n }}\n}}\n\
             certs.test {{\n tls internal\n client_cert /staff/* signed by staff.pem\n \
             file_server {{\n  root site\n }}\n}}\n",
            upstream.port
        ),
        https,
        &[],
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    let url = |path: &str| format!("https://internal.test:{https}{path}");
    let get3 = |path: &'static str| {
        let (root, url) = (root.clone(), url(path));
        async move { h3(https, "internal.test", &root, http::Request::get(url), None).await }
    };

    // A file, small and large.
    let page = get3("/page.txt").await;
    assert_eq!(
        (page.status, page.body.as_slice()),
        (200, &b"hello over quic"[..])
    );
    assert_eq!(page.headers["content-type"], "text/plain; charset=utf-8");
    assert_eq!(page.headers["x-site"], "yes");
    let large = get3("/big.txt").await;
    assert_eq!((large.status, large.body.len()), (200, 400_000));
    assert_eq!(large.body, big.as_bytes());
    assert_eq!(get3("/missing").await.status, 404);

    // A head as large as passes over TCP passes here: cookies and tokens
    // run to tens of kilobytes.
    for size in [20_000, 50_000] {
        let request = http::Request::get(url("/page.txt")).header("x-long", "a".repeat(size));
        let long = h3(https, "internal.test", &root, request, None).await;
        assert_eq!(long.status, 200, "a header of {size} bytes");
    }

    // A proxied request: the upstream is told what the client really did.
    let api = get3("/api/users?id=7").await;
    let seen = String::from_utf8_lossy(&api.body).to_ascii_lowercase();
    assert_eq!(api.status, 200);
    for expected in [
        "get /api/users?id=7 http/1.1",
        "host: internal.test",
        "x-forwarded-proto: https",
        "x-forwarded-for: 127.0.0.1",
    ] {
        assert!(seen.contains(expected), "{expected} in {seen}");
    }

    // A request body is passed on, and counted against the route's limit.
    let post = |size: usize| {
        let (root, url) = (root.clone(), url("/api/upload"));
        async move {
            let body = Bytes::from("x".repeat(size));
            h3(
                https,
                "internal.test",
                &root,
                http::Request::post(url),
                Some(body),
            )
            .await
        }
    };
    let small = post(500).await;
    assert_eq!(small.status, 200);
    assert!(String::from_utf8_lossy(&small.body).starts_with("app\nPOST /api/upload"));
    assert_eq!(post(5000).await.status, 413);

    // Responses over TCP say that HTTP/3 is on offer.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let tcp = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve("internal.test", ([127, 0, 0, 1], https).into())
        .build()
        .unwrap();
    let over_tcp = tcp.get(url("/api/x")).send().await.unwrap();
    assert_eq!(
        over_tcp.headers()["alt-svc"],
        format!("h3=\":{https}\"; ma=86400").as_str()
    );

    // A site that asks clients for certificates does not offer HTTP/3,
    // over which none can be shown. A client that tries all the same is
    // sent to where one can, on the paths that ask, and served on the rest.
    let certs = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve("certs.test", ([127, 0, 0, 1], https).into())
        .build()
        .unwrap();
    let page = format!("https://certs.test:{https}/page.txt");
    let over_tcp = certs.get(&page).send().await.unwrap();
    assert_eq!(over_tcp.status(), 200);
    assert!(!over_tcp.headers().contains_key("alt-svc"));
    let get3 = |path: &'static str| {
        let (root, url) = (root.clone(), format!("https://certs.test:{https}{path}"));
        async move { h3(https, "certs.test", &root, http::Request::get(url), None).await }
    };
    assert_eq!(get3("/page.txt").await.status, 200);
    assert_eq!(get3("/staff/page.txt").await.status, 421);

    // The log names the real client of the HTTP/3 requests.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let log = proxy.log();
    assert!(
        log.lines()
            .any(|l| l.contains("path=/page.txt") && l.contains("client=127.0.0.1")),
        "{log}"
    );
}

/// Writes zeros on a stream for as long as the other end takes them, and
/// returns how many it took.
async fn taken(send: &mut quinn::SendStream, at_most: usize) -> usize {
    let piece = vec![0u8; 64 * 1024];
    let mut taken = 0;
    while taken < at_most {
        let written = send.write_all(&piece);
        match tokio::time::timeout(std::time::Duration::from_secs(3), written).await {
            Ok(Ok(())) => taken += piece.len(),
            // Told to stop, or held back for good.
            _ => break,
        }
    }
    taken
}

#[tokio::test]
async fn what_a_client_can_make_the_proxy_hold_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("site")).unwrap();
    std::fs::write(dir.path().join("site/page.txt"), "hello over quic").unwrap();
    let (http, https) = (free_port(), free_port());
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n http3\n}}\n\
             internal.test {{\n tls internal\n file_server {{\n  root site\n }}\n}}\n"
        ),
        https,
        &[],
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    const MUCH: usize = 48 * 1024 * 1024;
    const LITTLE: usize = 2 * 1024 * 1024;

    // The headers of a request, said to be a gigabyte long: the HTTP/3 code
    // would keep them until the last byte, and QUIC would let them all in.
    let client = quic(https, "internal.test", &root).await;
    let (mut send, _receive) = client.open_bi().await.unwrap();
    send.write_all(&[0x01, 0xc0, 0, 0, 0, 0x40, 0, 0, 0])
        .await
        .unwrap();
    let headers = taken(&mut send, MUCH).await;
    assert!(headers < LITTLE, "{headers} bytes of headers were taken");

    // A frame of a kind nobody knows, after a request's headers would have
    // gone by: kept the same way, until it can be skipped.
    let (mut send, _receive) = client.open_bi().await.unwrap();
    send.write_all(&[0x21, 0xc0, 0, 0, 0, 0x40, 0, 0, 0])
        .await
        .unwrap();
    let unknown = taken(&mut send, MUCH).await;
    assert!(
        unknown < LITTLE,
        "{unknown} bytes of an unknown frame were taken"
    );

    // The same on the stream that a client says its settings on.
    let client = quic(https, "internal.test", &root).await;
    let mut control = client.open_uni().await.unwrap();
    control
        .write_all(&[0x00, 0x21, 0xc0, 0, 0, 0x40, 0, 0, 0])
        .await
        .unwrap();
    let on_control = taken(&mut control, MUCH).await;
    assert!(
        on_control < LITTLE,
        "{on_control} bytes were taken on the control stream"
    );

    // And a stream that nobody reads takes what fits in its window.
    let client = quic(https, "internal.test", &root).await;
    let mut other = client.open_uni().await.unwrap();
    other.write_all(&[0x02]).await.unwrap();
    let unread = taken(&mut other, MUCH).await;
    assert!(
        unread < LITTLE,
        "{unread} bytes were taken on a stream nobody reads"
    );

    // After all of which a request is answered as before.
    let url = format!("https://internal.test:{https}/page.txt");
    let page = h3(https, "internal.test", &root, http::Request::get(url), None).await;
    assert_eq!(
        (page.status, page.body.as_slice()),
        (200, &b"hello over quic"[..])
    );
}

/// What the upstream of `counting` has noted, a line each.
type Seen = Arc<std::sync::Mutex<Vec<String>>>;

/// Whether the upstream of `counting` has noted this.
fn has_noted(seen: &Seen, what: &str) -> bool {
    seen.lock().unwrap().iter().any(|noted| noted == what)
}

/// Waits until the upstream of `counting` has a request whole: only then is
/// it in progress at the proxy for certain. A moment's sleep is not that, on
/// a machine with much else to do.
async fn in_progress_at(seen: &Seen) {
    eventually("the request to reach the upstream", || async {
        has_noted(seen, "asked")
    })
    .await;
}

/// An upstream that reads every request whole, body and all, and answers
/// after `delay` with how many bytes the body had and how it was framed.
/// What it is given back with gets a line for every request it has whole,
/// `asked`, and one for every request that was left alone before its
/// answer, `left`: the proxy closed the connection it came on.
async fn counting(delay: std::time::Duration) -> (u16, Seen) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let port = free_port();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let noted = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                return;
            };
            let noted = noted.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    // One request: its head, then its body.
                    let end = loop {
                        if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                            break at + 4;
                        }
                        match conn.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&got[..end]).to_ascii_lowercase();
                    let mut rest = got.split_off(end);
                    let length = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .map(|length| length.trim().parse::<usize>().unwrap());
                    let chunked = head.contains("transfer-encoding: chunked");
                    let (count, framed) = match (length, chunked) {
                        (Some(length), _) => {
                            while rest.len() < length {
                                let n = conn.read(&mut buf).await.unwrap_or(0);
                                if n == 0 {
                                    return;
                                }
                                rest.extend_from_slice(&buf[..n]);
                            }
                            (length, "by length")
                        }
                        (None, true) => {
                            // Chunks until the one of no length.
                            let mut count = 0;
                            loop {
                                let Some(line) = rest.windows(2).position(|w| w == b"\r\n") else {
                                    let n = conn.read(&mut buf).await.unwrap_or(0);
                                    if n == 0 {
                                        return;
                                    }
                                    rest.extend_from_slice(&buf[..n]);
                                    continue;
                                };
                                let size = String::from_utf8_lossy(&rest[..line]).to_string();
                                let size = usize::from_str_radix(size.trim(), 16).unwrap();
                                while rest.len() < line + 2 + size + 2 {
                                    let n = conn.read(&mut buf).await.unwrap_or(0);
                                    if n == 0 {
                                        return;
                                    }
                                    rest.extend_from_slice(&buf[..n]);
                                }
                                rest.drain(..line + 2 + size + 2);
                                if size == 0 {
                                    break;
                                }
                                count += size;
                            }
                            (count, "in chunks")
                        }
                        (None, false) => (0, "without a body"),
                    };
                    noted.lock().unwrap().push("asked".to_string());
                    tokio::select! {
                        () = tokio::time::sleep(delay) => {}
                        _ = conn.read(&mut buf) => {
                            noted.lock().unwrap().push("left".to_string());
                            return;
                        }
                    }
                    let body = format!("{count} bytes {framed}\n");
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\n\r\n{body}",
                        body.len()
                    );
                    if conn.write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                    got = Vec::new();
                }
            });
        }
    });
    (port, seen)
}

#[tokio::test]
async fn bodies_go_both_ways_whole() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("site")).unwrap();
    let page = "A page of text that says the same thing many times over. ".repeat(600);
    std::fs::write(dir.path().join("site/page.html"), &page).unwrap();
    let (upstream, _) = counting(std::time::Duration::ZERO).await;
    let (http, https) = (free_port(), free_port());
    let gone = free_port();
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n http3\n}}\n\
             internal.test {{\n tls internal\n compress\n \
             reverse_proxy /up/* :{upstream}\n reverse_proxy /gone/* :{gone}\n \
             file_server {{\n  root site\n }}\n}}\n"
        ),
        https,
        &[],
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    let url = |path: &str| format!("https://internal.test:{https}{path}");

    // A body larger than anything that is kept for a second try, with and
    // without its length said first, and one of nothing.
    for (size, says_length, framed) in [
        (1_000_000, false, "in chunks"),
        (1_000_000, true, "by length"),
        (100_000, false, "in chunks"),
        (0, true, "by length"),
    ] {
        let mut request = http::Request::post(url("/up/load"));
        if says_length {
            request = request.header("content-length", size);
        }
        let body = Bytes::from(vec![b'x'; size]);
        let reply = h3(https, "internal.test", &root, request, Some(body)).await;
        let said = String::from_utf8_lossy(&reply.body).to_string();
        assert_eq!(
            (reply.status, said.as_str()),
            (200, format!("{size} bytes {framed}\n").as_str())
        );
    }
    // No body at all is said to the upstream as none.
    let reply = h3(
        https,
        "internal.test",
        &root,
        http::Request::get(url("/up/x")),
        None,
    )
    .await;
    assert_eq!(
        String::from_utf8_lossy(&reply.body),
        "0 bytes without a body\n"
    );

    // An answer is compressed for a client that asks, as over TCP.
    let request = http::Request::get(url("/page.html")).header("accept-encoding", "gzip");
    let zipped = h3(https, "internal.test", &root, request, None).await;
    assert_eq!(zipped.status, 200);
    assert_eq!(zipped.headers["content-encoding"], "gzip");
    assert!(zipped.body.len() < page.len() / 10, "{}", zipped.body.len());
    let plain = h3(
        https,
        "internal.test",
        &root,
        http::Request::get(url("/page.html")),
        None,
    )
    .await;
    assert!(!plain.headers.contains_key("content-encoding"));
    assert_eq!(plain.body, page.as_bytes());

    // A question for the head alone gets the head alone.
    let head = h3(
        https,
        "internal.test",
        &root,
        http::Request::head(url("/page.html")),
        None,
    )
    .await;
    assert_eq!((head.status, head.body.len()), (200, 0));
    assert_eq!(
        head.headers["content-length"],
        page.len().to_string().as_str()
    );

    // An upstream that is not there is an answer too, and not a stream
    // that just ends.
    let reply = h3(
        https,
        "internal.test",
        &root,
        http::Request::get(url("/gone/x")),
        None,
    )
    .await;
    assert_eq!(reply.status, 502);
}

#[tokio::test]
async fn many_requests_share_a_connection_and_a_client_that_leaves_is_not_waited_for() {
    let dir = tempfile::tempdir().unwrap();
    let (quick, _) = counting(std::time::Duration::ZERO).await;
    let (slow, seen) = counting(std::time::Duration::from_secs(30)).await;
    let (http, https) = (free_port(), free_port());
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n http3\n}}\n\
             internal.test {{\n tls internal\n reverse_proxy /slow/* :{slow}\n reverse_proxy :{quick}\n}}\n"
        ),
        https,
        &[],
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");

    // Sixty requests at once on one connection, each with a body of its
    // own length, and each answered with that length.
    let conn = quic(https, "internal.test", &root).await;
    let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let mut asked = Vec::new();
    for n in 0..60usize {
        let mut sender = sender.clone();
        let url = format!("https://internal.test:{https}/n/{n}");
        asked.push(tokio::spawn(async move {
            let request = http::Request::post(url).body(()).unwrap();
            let mut stream = sender.send_request(request).await.unwrap();
            stream
                .send_data(Bytes::from(vec![b'x'; n * 100]))
                .await
                .unwrap();
            stream.finish().await.unwrap();
            let head = stream.recv_response().await.unwrap();
            let mut body = Vec::new();
            while let Some(mut piece) = stream.recv_data().await.unwrap() {
                body.extend_from_slice(&piece.copy_to_bytes(piece.remaining()));
            }
            (head.status().as_u16(), String::from_utf8(body).unwrap())
        }));
    }
    for (n, asked) in asked.into_iter().enumerate() {
        let (status, said) = asked.await.unwrap();
        let framed = if n == 0 {
            "without a body"
        } else {
            "in chunks"
        };
        assert_eq!(
            (status, said),
            (200, format!("{} bytes {framed}\n", n * 100))
        );
    }

    // A request whose upstream takes its time, and a client that does not
    // wait for it: the upstream's connection is closed, not kept until the
    // answer comes that nobody is there to take.
    let mut waiting = sender.clone();
    let url = format!("https://internal.test:{https}/slow/x");
    let request = http::Request::get(url).body(()).unwrap();
    let mut stream = waiting.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    in_progress_at(&seen).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(!has_noted(&seen, "left"), "left alone too early");
    conn.close(0u32.into(), b"gone");
    eventually("the upstream to be let go", || async {
        has_noted(&seen, "left")
    })
    .await;
    drop(proxy);
}

/// One GET on a connection that is open already, and its status, once its
/// answer has arrived whole.
async fn asked(
    mut sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    url: String,
) -> u16 {
    let request = http::Request::get(url).body(()).unwrap();
    let mut stream = sender.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    let head = stream.recv_response().await.unwrap();
    while stream.recv_data().await.unwrap().is_some() {}
    head.status().as_u16()
}

#[tokio::test]
async fn a_connection_is_given_streams_past_its_first_hundred() {
    // A client may have a hundred requests open at once on a connection,
    // and is told it may open more as its requests end: those the proxy
    // answers itself, which end in the task of their connection, and those
    // passed on to an upstream, which end in a task of their own. Of each,
    // a thousand one after the other, and then bursts of more at once than
    // are allowed, which wait for streams to end in the middle of the burst.
    let dir = tempfile::tempdir().unwrap();
    let (quick, _) = counting(Duration::ZERO).await;
    let (http, https) = (free_port(), free_port());
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n http3\n}}\n\
             internal.test {{\n tls internal\n redirect /moved /n/0\n reverse_proxy :{quick}\n}}\n"
        ),
        https,
        &[],
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    let conn = quic(https, "internal.test", &root).await;
    let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let ask = |n: usize, answered: bool| {
        let path = if answered {
            "/moved".to_string()
        } else {
            format!("/n/{n}")
        };
        asked(
            sender.clone(),
            format!("https://internal.test:{https}{path}"),
        )
    };

    for (answered, status, kind) in [
        (true, 302, "answered by the proxy"),
        (false, 200, "passed on"),
    ] {
        let one_by_one = async {
            for n in 0..1000 {
                assert_eq!(ask(n, answered).await, status, "request {n}, {kind}");
            }
        };
        tokio::time::timeout(Duration::from_secs(60), one_by_one)
            .await
            .unwrap_or_else(|_| {
                panic!("a thousand requests {kind}, one after the other, in a minute")
            });

        for round in 0..4 {
            let burst: Vec<_> = (0..250).map(|n| tokio::spawn(ask(n, answered))).collect();
            let all = async {
                for (n, one) in burst.into_iter().enumerate() {
                    assert_eq!(
                        one.await.unwrap(),
                        status,
                        "request {n} of burst {round}, {kind}"
                    );
                }
            };
            tokio::time::timeout(Duration::from_secs(60), all)
                .await
                .unwrap_or_else(|_| panic!("burst {round} of 250 requests {kind}, in a minute"));
        }
    }
    drop(proxy);
}

#[tokio::test]
async fn a_shutdown_lets_what_was_asked_be_answered() {
    let dir = tempfile::tempdir().unwrap();
    let (slow, seen) = counting(std::time::Duration::from_millis(1500)).await;
    let (http, https) = (free_port(), free_port());
    let mut proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 5\n http3\n}}\n\
             internal.test {{\n tls internal\n reverse_proxy :{slow}\n}}\n"
        ),
        https,
        &[],
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    let conn = quic(https, "internal.test", &root).await;
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    // A request that takes a while, and a shutdown while it is waited for.
    let url = format!("https://internal.test:{https}/x");
    let request = http::Request::get(&url).body(()).unwrap();
    let mut stream = sender.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    in_progress_at(&seen).await;
    let began = std::time::Instant::now();
    proxy.signal("TERM");

    // Whoever comes now is told at once that it is not taken, so that it
    // goes on over TCP. It is not left to wait for an answer.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let (came, took) = turned_away(https, "internal.test", &root).await;
    let came = came.expect("no connection during a shutdown");
    assert!(came.contains("refused"), "{came}");
    assert!(took < Duration::from_millis(500), "{took:?}");

    // What was asked before is answered all the same.
    let head = stream.recv_response().await.expect("an answer");
    let mut body = Vec::new();
    while let Some(mut piece) = stream.recv_data().await.unwrap() {
        body.extend_from_slice(&piece.copy_to_bytes(piece.remaining()));
    }
    assert_eq!(head.status(), 200);
    assert_eq!(String::from_utf8_lossy(&body), "0 bytes without a body\n");
    assert!(began.elapsed() > std::time::Duration::from_millis(900));

    // After which the connection is closed from the proxy's side, when
    // this client, which does not close it, has been given a moment to:
    // without waiting out the grace period, and the proxy is gone well
    // inside it.
    let closed = tokio::time::timeout(std::time::Duration::from_secs(6), conn.closed()).await;
    assert!(closed.is_ok(), "the connection stayed open");
    assert!(proxy.wait_exit(std::time::Duration::from_secs(12)));
}

/// What was asked before a shutdown is answered whole, on whichever worker
/// it was asked: a long answer to a client that takes its time with it,
/// which has megabytes of it yet to get when the proxy has passed on the
/// last.
///
/// Two things went wrong here. Each worker has a socket of its own on the
/// port, and the system finds the socket for a packet by how many there
/// are: a worker with nothing left to do that closed its socket took the
/// packets of the others' connections away from them, and an answer that
/// needs the client's word to go on, as any long one does, stopped where
/// it was (on Linux; where one socket gets all the packets, as on macOS,
/// there was nothing to see). And the proxy closed a connection as soon as
/// it had passed on the last of its answers, which threw away what had not
/// reached the client by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shutdown_lets_every_worker_finish_what_it_was_asked() {
    const LONG: usize = 6 * 1024 * 1024;
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("site")).unwrap();
    std::fs::write(dir.path().join("site/long.bin"), vec![b'x'; LONG]).unwrap();
    let (http, https) = (free_port(), free_port());
    let mut proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 20\n http3\n}}\n\
             internal.test {{\n tls internal\n file_server {{\n  root site\n }}\n}}\n"
        ),
        https,
        &[],
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    // Connections enough for several workers to have one, where there are
    // several, and for some to have none. On each an answer that has begun
    // and that the client does not read on yet: the proxy can send no more
    // of it than the client has said it takes.
    let mut asked = Vec::new();
    for _ in 0..12 {
        let conn = quic(https, "internal.test", &root).await;
        let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let url = format!("https://internal.test:{https}/long.bin");
        let request = http::Request::get(&url).body(()).unwrap();
        let mut stream = sender.send_request(request).await.unwrap();
        stream.finish().await.unwrap();
        let head = stream.recv_response().await.expect("an answer");
        assert_eq!(head.status(), 200);
        asked.push((sender, stream));
    }
    proxy.signal("TERM");
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    // All read at once, within the grace period of 20 s: on a slow machine,
    // such as a Raspberry Pi, one after another would take longer than that.
    let reading: Vec<_> = asked
        .into_iter()
        .map(|(sender, mut stream)| {
            tokio::spawn(async move {
                let _sender = sender;
                let rest = tokio::time::timeout(std::time::Duration::from_secs(15), async {
                    let mut bytes = 0;
                    loop {
                        match stream.recv_data().await {
                            Ok(Some(piece)) => bytes += piece.remaining(),
                            Ok(None) => break format!("{bytes} bytes"),
                            Err(e) => break format!("{bytes} bytes, and then: {e}"),
                        }
                    }
                });
                rest.await.unwrap_or_else(|_| "no end in 15 s".to_string())
            })
        })
        .collect();
    let mut got = Vec::new();
    for read in reading {
        got.push(read.await.unwrap());
    }
    let whole = got.iter().filter(|got| **got == format!("{LONG} bytes"));
    assert_eq!(whole.count(), 12, "{got:#?}\n{}", proxy.log());
    assert!(proxy.wait_exit(std::time::Duration::from_secs(25)));
}

/// A path between a client and the proxy that loses every packet from the
/// proxy while `lost` is set: a network that is gone for a while, as a
/// phone's is in a tunnel. Clients reach the proxy at the port it returns.
async fn lossy_path(to: u16, lost: Arc<std::sync::atomic::AtomicBool>) -> u16 {
    use std::sync::atomic::Ordering::Relaxed;
    let outside = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let inside = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    inside.connect(("127.0.0.1", to)).await.unwrap();
    let port = outside.local_addr().unwrap().port();
    let client = Arc::new(std::sync::Mutex::new(None));
    let (there, back, from) = (outside.clone(), inside.clone(), client.clone());
    tokio::spawn(async move {
        let mut packet = vec![0u8; 65536];
        while let Ok((length, sender)) = there.recv_from(&mut packet).await {
            *from.lock().unwrap() = Some(sender);
            let _ = back.send(&packet[..length]).await;
        }
    });
    tokio::spawn(async move {
        let mut packet = vec![0u8; 65536];
        while let Ok(length) = inside.recv(&mut packet).await {
            let to = *client.lock().unwrap();
            if let (false, Some(to)) = (lost.load(Relaxed), to) {
                let _ = outside.send_to(&packet[..length], to).await;
            }
        }
    });
    port
}

/// An answer that is still on its way when a shutdown begins arrives
/// whole. The proxy has handed all of it to the layer below, and the
/// network loses what is sent for two seconds, a moment before the
/// shutdown and a moment after: the layer below sends it again when it
/// is lost, less often each time. The connection was closed at once,
/// with nothing left being answered, and what was on its way was lost;
/// and three seconds after that layer last sent something. It stays now
/// until the client has acknowledged the whole answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_on_its_way_when_a_shutdown_begins_arrives_whole() {
    use std::sync::atomic::Ordering::Relaxed;
    // Less than the client takes before it has read any of it.
    const LONG: usize = 512 * 1024;
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("site")).unwrap();
    std::fs::write(dir.path().join("site/long.bin"), vec![b'x'; LONG]).unwrap();
    let (http, https) = (free_port(), free_port());
    let mut proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 30\n http3\n}}\n\
             internal.test {{\n tls internal\n file_server {{\n  root site\n }}\n}}\n"
        ),
        https,
        &[],
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    let lost = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let path = lossy_path(https, lost.clone()).await;
    let conn = quic(path, "internal.test", &root).await;
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    lost.store(true, Relaxed);
    let url = format!("https://internal.test:{https}/long.bin");
    let request = http::Request::get(&url).body(()).unwrap();
    let mut stream = sender.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    proxy.signal("TERM");
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    lost.store(false, Relaxed);

    let answer = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        let head = match stream.recv_response().await {
            Ok(head) => head,
            Err(e) => return format!("no answer: {e}"),
        };
        assert_eq!(head.status(), 200);
        let mut bytes = 0;
        loop {
            match stream.recv_data().await {
                Ok(Some(piece)) => bytes += piece.remaining(),
                Ok(None) => break format!("{bytes} bytes"),
                Err(e) => break format!("{bytes} bytes, and then: {e}"),
            }
        }
    });
    let got = answer
        .await
        .unwrap_or_else(|_| "no end in 15 s".to_string());
    assert_eq!(got, format!("{LONG} bytes"), "{}", proxy.log());
    drop((sender, stream));
    assert!(proxy.wait_exit(std::time::Duration::from_secs(35)));
}

/// A proxy that takes over from another serves HTTP/3 from that moment,
/// on the sockets the other one gave it, and says so over TCP: what the
/// old one was answering over HTTP/3 it answers to the end, its packets
/// passed on to it (see `relay`). A client that comes meanwhile is the new
/// one's, and so is every one after the old one has left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http3_is_served_at_once_by_a_proxy_that_takes_over() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("site")).unwrap();
    std::fs::write(dir.path().join("site/page.txt"), "hello over quic").unwrap();
    // An answer that takes long enough to be in progress over HTTP/3 for
    // all of what is looked at here.
    let (slow, seen) = counting(std::time::Duration::from_secs(8)).await;
    let (http, https) = (free_port(), free_port());
    let config = |who: &str| {
        format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 12\n http3\n}}\n\
             internal.test {{\n tls internal\n header X-Proxy {who}\n reverse_proxy /slow/* :{slow}\n file_server {{\n  root site\n }}\n}}\n"
        )
    };
    let mut old = Proxy::start_in(dir, &config("old"), https, &[]);
    let (ok, root) = old.cli(&["root-cert"]);
    assert!(ok, "{root}");
    // One request over a connection of its own: who answered it, if HTTP/3
    // is to be had.
    let get3 = |path: &'static str| {
        let root = root.clone();
        let url = format!("https://internal.test:{https}{path}");
        async move {
            let asked = tokio::spawn(async move {
                let reply = h3(https, "internal.test", &root, http::Request::get(url), None).await;
                let who = reply.headers.get("x-proxy");
                let who = who.map(|who| who.to_str().unwrap().to_string());
                (reply.status, who.unwrap_or_default())
            });
            let waited = tokio::time::timeout(std::time::Duration::from_secs(12), asked).await;
            waited.ok().and_then(|answered| answered.ok())
        }
    };
    // What an answer over TCP says about HTTP/3, on a connection of its own.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let said_over_tcp = || async {
        let tcp = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .resolve("internal.test", ([127, 0, 0, 1], https).into())
            .build()
            .unwrap();
        let page = format!("https://internal.test:{https}/page.txt");
        let answer = tcp.get(page).send().await.unwrap();
        assert_eq!(answer.status(), 200);
        let said = answer.headers().get("alt-svc");
        said.map(|said| said.to_str().unwrap().to_string())
    };
    let (old_one, new_one) = (
        Some((200, "old".to_string())),
        Some((200, "new".to_string())),
    );
    assert_eq!(get3("/page.txt").await, old_one);
    let offer = Some(format!("h3=\":{https}\"; ma=86400"));
    assert_eq!(said_over_tcp().await, offer);

    let in_progress = tokio::spawn(get3("/slow/x"));
    in_progress_at(&seen).await;
    let new = old.replacement(&config("new"));
    eventually("the new proxy to take over", || async {
        new.log().contains("took over")
    })
    .await;
    // The old proxy finishes on the port for seconds yet. The new one
    // answers over HTTP/3 all the same, and says so over TCP.
    let started = std::time::Instant::now();
    while get3("/page.txt").await != new_one {
        assert!(started.elapsed() < Duration::from_secs(2), "{}", new.log());
    }
    assert_eq!(said_over_tcp().await, offer, "{}", new.log());
    // What was in progress there is answered, by the old one.
    assert_eq!(in_progress.await.unwrap(), old_one, "{}", old.log());

    assert!(
        old.wait_exit(std::time::Duration::from_secs(60)),
        "{}",
        old.log()
    );
    assert_eq!(get3("/page.txt").await, new_one);
    // It never waited for the port.
    let opened = format!("listening for HTTP/3 on UDP port {https} now");
    assert!(!new.log().contains(&opened), "{}", new.log());
}

/// What is kept is served to a client of HTTP/3 as to any other, and
/// what such a client fetched is kept for the next one.
#[tokio::test]
async fn kept_responses_are_served_over_http3() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // An upstream whose pages may be kept for a minute, and say how many
    // it has served.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap().port();
    let served = Arc::new(AtomicUsize::new(0));
    let count = served.clone();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let count = count.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let page = format!("page {}", count.fetch_add(1, Ordering::SeqCst) + 1);
                // One page that is never kept.
                let kept = match String::from_utf8_lossy(&head).contains(" /none ") {
                    true => "no-store",
                    false => "max-age=60",
                };
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nCache-Control: {kept}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                    page.len()
                );
                let _ = conn.write_all(answer.as_bytes()).await;
            });
        }
    });
    let (http, https) = (free_port(), free_port());
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n http3\n}}\n\
             internal.test {{\n tls internal\n cache\n reverse_proxy :{upstream}\n}}\n"
        ),
        https,
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    let get = |path: &str| http::Request::get(format!("https://internal.test{path}"));

    let first = h3(https, "internal.test", &root, get("/a"), None).await;
    assert_eq!((first.status, first.body.as_slice()), (200, &b"page 1"[..]));
    for _ in 0..3 {
        let again = h3(https, "internal.test", &root, get("/a"), None).await;
        assert_eq!((again.status, again.body.as_slice()), (200, &b"page 1"[..]));
        assert!(again.headers.contains_key("age"), "{:?}", again.headers);
    }
    let other = h3(https, "internal.test", &root, get("/b"), None).await;
    assert_eq!(other.body, b"page 2");
    assert_eq!(served.load(Ordering::SeqCst), 2);
    eventually("the log", || async {
        proxy.log().matches(" cache=hit").count() == 3
    })
    .await;
    // An answer to HEAD has no body, where the page it is for is not kept,
    // though the cache fetched the page for it.
    let head = http::Request::head("https://internal.test/none");
    let none = h3(https, "internal.test", &root, head, None).await;
    assert_eq!((none.status, none.body.len()), (200, 0));
    assert_eq!(served.load(Ordering::SeqCst), 3);
}

/// A client that no longer wants an answer stops the request's stream and
/// keeps its connection (RFC 9114, 4.1.1). A request that waits for a place
/// on an upstream is gone then, and never reaches one.
#[tokio::test]
async fn a_request_that_is_stopped_while_it_waits_never_reaches_the_upstream() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = tempfile::tempdir().unwrap();
    // An upstream that notes the path of each request and takes its time.
    let paths = Arc::new(std::sync::Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap().port();
    let noted = paths.clone();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let noted = noted.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&head).to_string();
                noted
                    .lock()
                    .unwrap()
                    .push(head.split(' ').nth(1).unwrap_or("").to_string());
                tokio::time::sleep(Duration::from_millis(3000)).await;
                let _ = conn
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    let (http, https, admin) = (free_port(), free_port(), free_port());
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n admin :{admin}\n grace_period 1\n http3\n}}\n\
             internal.test {{\n tls internal\n reverse_proxy :{upstream} {{\n  max_requests 1\n }}\n}}\n"
        ),
        https,
        &[],
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    let conn = quic(https, "internal.test", &root).await;
    let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let waiting = || async {
        let metrics = get(admin, "x", "/metrics").await.body;
        let line = r#"porten_queue_waiting{site="internal.test",route="/*"} "#;
        let found = metrics.lines().find_map(|l| l.strip_prefix(line));
        found.map(|n| n.trim().to_string())
    };

    let first = tokio::spawn(asked(
        sender.clone(),
        format!("https://internal.test:{https}/first"),
    ));
    eventually("the first to reach the upstream", || async {
        !paths.lock().unwrap().is_empty()
    })
    .await;
    // The second waits for the place, and is then taken back.
    let mut impatient = sender.clone();
    let url = format!("https://internal.test:{https}/impatient");
    let request = http::Request::get(url).body(()).unwrap();
    let mut stream = impatient.send_request(request).await.unwrap();
    stream.finish().await.unwrap();
    eventually("the second to wait", || async {
        waiting().await.as_deref() == Some("1")
    })
    .await;
    stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    eventually("the second to be gone", || async {
        waiting().await.as_deref() == Some("0")
    })
    .await;
    // All of which was while the first still had the place.
    assert!(!first.is_finished());

    assert_eq!(first.await.unwrap(), 200);
    let third = asked(
        sender.clone(),
        format!("https://internal.test:{https}/third"),
    );
    assert_eq!(third.await, 200);
    assert_eq!(*paths.lock().unwrap(), ["/first", "/third"]);
    drop(proxy);
}

/// An upstream for answers without a body: it counts the connections that
/// carried a request, and answers by path. `/cut` promises ten bytes and
/// closes after four; `/long` comes in 2,000 chunks; anything else is the
/// request's number on its connection.
async fn by_path() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = connections.clone();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let counted = counted.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                let mut n = 0;
                loop {
                    let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") else {
                        match conn.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => got.extend_from_slice(&buf[..read]),
                        }
                        continue;
                    };
                    let head = String::from_utf8_lossy(&got[..end]).to_string();
                    got.drain(..end + 4);
                    if n == 0 {
                        counted.fetch_add(1, Ordering::SeqCst);
                    }
                    n += 1;
                    let path = head.split(' ').nth(1).unwrap_or("/").to_string();
                    let answer = match path.as_str() {
                        "/cut" => {
                            let _ = conn
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nfour")
                                .await;
                            return;
                        }
                        "/long" => {
                            let mut answer =
                                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
                            for i in 0..2000 {
                                let piece = format!("{i:04}");
                                answer.extend_from_slice(format!("4\r\n{piece}\r\n").as_bytes());
                            }
                            answer.extend_from_slice(b"0\r\n\r\n");
                            answer
                        }
                        _ => format!("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{n:02}").into(),
                    };
                    if conn.write_all(&answer).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, connections)
}

#[tokio::test]
async fn answers_without_a_body_come_whole_or_not_as_whole() {
    use std::sync::atomic::Ordering;
    let dir = tempfile::tempdir().unwrap();
    let (app, connections) = by_path().await;
    let (http, https) = (free_port(), free_port());
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n http3\n}}\n\
             internal.test {{\n tls internal\n reverse_proxy :{app}\n}}\n"
        ),
        https,
        &[],
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    let conn = quic(https, "internal.test", &root).await;
    let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    // The answer to a GET: its status and body, or the error it ended in.
    let get = |path: &str| {
        let mut sender = sender.clone();
        let url = format!("https://internal.test:{https}{path}");
        async move {
            let request = http::Request::get(url).body(()).unwrap();
            let mut stream = sender.send_request(request).await.unwrap();
            stream.finish().await.unwrap();
            let head = stream.recv_response().await.map_err(|e| e.to_string())?;
            let mut body = Vec::new();
            loop {
                match stream.recv_data().await {
                    Ok(Some(mut piece)) => {
                        body.extend_from_slice(&piece.copy_to_bytes(piece.remaining()))
                    }
                    Ok(None) => break,
                    Err(e) => return Err(format!("{e} after {} bytes", body.len())),
                }
            }
            Ok::<_, String>((head.status().as_u16(), String::from_utf8(body).unwrap()))
        }
    };

    // One after another, the requests share one upstream connection.
    for n in 1..=5 {
        assert_eq!(get("/").await, Ok((200, format!("{n:02}"))));
    }
    assert_eq!(connections.load(Ordering::SeqCst), 1);

    // An answer cut short ends in an error, not as a whole one.
    let cut = get("/cut").await;
    assert!(cut.is_err(), "{cut:?}");

    // A long answer in many chunks comes byte for byte.
    let whole: String = (0..2000).map(|i| format!("{i:04}")).collect();
    assert_eq!(get("/long").await, Ok((200, whole)));
    drop(proxy);
}

/// A gRPC upstream over h2c that answers each call's head, then goes away
/// without ending it.
async fn breaks_after_its_head() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut conn) = h2::server::handshake(socket).await else {
                    return;
                };
                let Some(Ok((_, mut respond))) = conn.accept().await else {
                    return;
                };
                let head = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap();
                let _sending = respond.send_response(head, false);
                // The head goes out as the connection is driven; then the
                // connection is dropped, and the call never ends.
                let driven = std::future::poll_fn(|cx| conn.poll_closed(cx));
                let _ = tokio::time::timeout(Duration::from_millis(300), driven).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn a_call_whose_upstream_goes_away_ends_with_its_status() {
    let dir = tempfile::tempdir().unwrap();
    let app = breaks_after_its_head().await;
    let (http, https) = (free_port(), free_port());
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n http3\n}}\n\
             internal.test {{\n tls internal\n reverse_proxy h2c://127.0.0.1:{app}\n}}\n"
        ),
        https,
        &[],
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    let conn = quic(https, "internal.test", &root).await;
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let request = http::Request::post(format!("https://internal.test:{https}/a.B/C"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .unwrap();
    let mut stream = sender.send_request(request).await.unwrap();
    // One message, empty.
    stream
        .send_data(Bytes::from_static(&[0, 0, 0, 0, 0]))
        .await
        .unwrap();
    stream.finish().await.unwrap();
    let head = stream.recv_response().await.unwrap();
    assert_eq!(head.status(), 200);
    while let Some(_piece) = stream.recv_data().await.unwrap() {}
    // The call ends as calls do: with its status in trailers.
    let trailers = stream.recv_trailers().await.unwrap().unwrap();
    assert_eq!(trailers["grpc-status"], "14", "{trailers:?}");
    drop(proxy);
}

#[tokio::test]
async fn a_body_other_than_its_length_says_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    // An upstream that reads a body whole before it answers.
    let (app, _) = counting(Duration::ZERO).await;
    let (http, https) = (free_port(), free_port());
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n http3\n}}\n\
             internal.test {{\n tls internal\n reverse_proxy :{app}\n}}\n"
        ),
        https,
        &[],
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    // A POST that says `said` bytes and sends `sent`: its status.
    let posted = |said: usize, sent: usize| {
        let root = root.clone();
        async move {
            let request = http::Request::post(format!("https://internal.test:{https}/"))
                .header("content-length", said);
            let body = Some(Bytes::from(vec![b'x'; sent]));
            h3(https, "internal.test", &root, request, body)
                .await
                .status
        }
    };
    assert_eq!(posted(10, 10).await, 200);
    // Shorter than it says: the upstream is not left waiting for the rest.
    assert_eq!(posted(100, 10).await, 400);
    // Longer than it says.
    assert_eq!(posted(5, 10).await, 400);
    drop(proxy);
}

/// A QUIC variable-length integer.
fn varint(n: usize) -> Vec<u8> {
    match n {
        0..64 => vec![n as u8],
        64..16384 => vec![0x40 | (n >> 8) as u8, n as u8],
        _ => panic!("{n} is more than these tests write"),
    }
}

/// An HTTP/3 frame as it goes on a stream.
fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    [&[kind][..], &varint(payload.len()), payload].concat()
}

/// The HEADERS frame of a POST over HTTPS to `authority` and `path`, its
/// fields from QPACK's static table or written out, as a client that keeps
/// no dynamic table may send them.
fn posted(authority: &str, path: &str) -> Vec<u8> {
    let mut fields = vec![0, 0, 0xc0 | 20, 0xc0 | 23];
    for (index, value) in [(0u8, authority), (1, path)] {
        fields.extend([0x50 | index, value.len() as u8]);
        fields.extend(value.as_bytes());
    }
    frame(0x01, &fields)
}

/// The body of what came back on a stream, its DATA frames joined, or what
/// went wrong reading it.
async fn answered(mut receive: quinn::RecvStream) -> Result<String, String> {
    let read = receive.read_to_end(1 << 20);
    let got = tokio::time::timeout(std::time::Duration::from_secs(10), read)
        .await
        .map_err(|_| "no answer".to_string())?
        .map_err(|e| e.to_string())?;
    let (mut at, mut body) = (0, Vec::new());
    let int = |at: &mut usize| {
        let first = got[*at];
        let len = 1 << (first >> 6);
        let mut n = (first & 0x3f) as usize;
        for b in &got[*at + 1..*at + len] {
            n = (n << 8) | *b as usize;
        }
        *at += len;
        n
    };
    while at < got.len() {
        let kind = int(&mut at);
        let len = int(&mut at);
        if kind == 0x00 {
            body.extend_from_slice(&got[at..at + len]);
        }
        at += len;
    }
    Ok(String::from_utf8_lossy(&body).to_string())
}

#[tokio::test]
async fn a_data_frame_of_nothing_does_not_end_a_body_and_one_cut_short_is_refused() {
    let (upstream, _) = counting(std::time::Duration::ZERO).await;
    let (http, https) = (free_port(), free_port());
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n http3\n}}\n\
             internal.test {{\n tls internal\n reverse_proxy :{upstream}\n}}\n"
        ),
        https,
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    let authority = format!("internal.test:{https}");

    // Allowed, and said by some clients between two pieces: a DATA frame
    // of no length. The body goes on after it, its length not said first,
    // and after thousands of them, read a few at a time.
    for nothing in [1, 5000] {
        let client = quic(https, "internal.test", &root).await;
        let (mut send, receive) = client.open_bi().await.unwrap();
        let sent = [
            posted(&authority, "/load"),
            frame(0x00, b"hello"),
            frame(0x00, b"").repeat(nothing),
            frame(0x00, b" world"),
        ]
        .concat();
        send.write_all(&sent).await.unwrap();
        send.finish().unwrap();
        assert_eq!(
            answered(receive).await.as_deref(),
            Ok("11 bytes in chunks\n"),
            "{nothing} empty frames"
        );
    }

    // A body whose last DATA frame ends before the length it said: cut
    // short, which is no body to pass on as whole. Its end comes after
    // what it had was read, as from a client that stopped.
    let client = quic(https, "internal.test", &root).await;
    let (mut send, receive) = client.open_bi().await.unwrap();
    let sent = [
        posted(&authority, "/load"),
        vec![0x00, 10],
        b"hello".to_vec(),
    ]
    .concat();
    send.write_all(&sent).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    send.finish().unwrap();
    let got = answered(receive).await;
    assert!(got.is_err(), "{got:?}");
    // The upstream is not told that the body is over: the proxy stopped
    // reading it, and says why.
    eventually("the cut-short body in the log", || async {
        proxy.log().lines().any(|l| {
            l.contains("path=/load") && l.contains("status=0") && l.contains("H3_FRAME_ERROR")
        })
    })
    .await;
}

/// A connection that asks nothing more is closed after the idle timeout,
/// though its client keeps it alive with a PING now and then, which to
/// QUIC is a connection in use. And a client is not told that it may send
/// datagrams: nothing here reads them, and no window holds them back.
#[tokio::test]
async fn a_connection_kept_alive_and_asking_nothing_is_closed() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("site")).unwrap();
    std::fs::write(dir.path().join("site/page.txt"), "hello over quic").unwrap();
    let (http, https) = (free_port(), free_port());
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n idle_timeout 2\n handshake_timeout 3\n http3\n}}\n\
             internal.test {{\n tls internal\n file_server {{\n  root site\n }}\n}}\n"
        ),
        https,
        &[],
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(root.as_bytes()).unwrap())
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap());
    let connected = async |streams: u8| {
        let mut config = quinn::ClientConfig::new(crypto.clone());
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_millis(500)));
        transport.max_concurrent_uni_streams(streams.into());
        config.transport_config(Arc::new(transport));
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(config);
        endpoint
            .connect(([127, 0, 0, 1], https).into(), "internal.test")
            .unwrap()
            .await
            .expect("a QUIC connection")
    };
    // A client that lets the proxy open none of the streams that HTTP/3
    // begins with has no HTTP/3, and keeps no place by it.
    let without = connected(0).await;
    let quic = connected(100).await;
    assert_eq!(quic.max_datagram_size(), None, "datagrams are taken");

    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(quic.clone()))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let request = http::Request::get("https://internal.test/page.txt");
    let mut stream = sender
        .send_request(request.body(()).unwrap())
        .await
        .unwrap();
    stream.finish().await.unwrap();
    assert_eq!(stream.recv_response().await.unwrap().status(), 200);
    while stream.recv_data().await.unwrap().is_some() {}

    // Not before the timeout, and not long after it.
    let asked = std::time::Instant::now();
    let closed = tokio::time::timeout(Duration::from_secs(12), quic.closed()).await;
    let after = asked.elapsed();
    assert!(closed.is_ok(), "still open after {after:?}");
    assert!(after >= Duration::from_secs(1), "closed after {after:?}");
    // The one without its streams: within the time a handshake has, which
    // has gone by or nearly.
    let closed = tokio::time::timeout(Duration::from_secs(20), without.closed()).await;
    assert!(
        closed.is_ok(),
        "one that HTTP/3 never began on is still open"
    );
}

/// A request that finds no file left for its upstream, and none given back
/// while it waits a moment, is refused in HTTP/3's words for one that
/// nothing was done with (H3_REQUEST_REJECTED): its client may ask again
/// as if it had never asked. It was broken off as by an error before. The
/// requests that found a file are answered, on the same connections.
#[tokio::test]
async fn a_request_without_room_for_its_upstream_is_rejected_for_another_try() {
    // The test's upstream holds some hundreds of connections.
    use nix::sys::resource::{Resource, getrlimit, setrlimit};
    let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
    if soft < 4096 {
        setrlimit(Resource::RLIMIT_NOFILE, hard.min(4096), hard).unwrap();
    }
    let slow = Upstream::start_slow("slow", Duration::from_secs(6)).await;
    let (http, https) = (free_port(), free_port());
    let proxy = Proxy::start_with_files(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n http3\n}}\n\
             internal.test {{\n tls internal\n reverse_proxy :{}\n}}\n",
            slow.port
        ),
        https,
        1024,
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    // The files that requests may hold, as the proxy said at its start, to
    // within one: how many depends on the number of workers. A connection
    // of QUIC is no file itself, so all of them are for requests.
    let log = proxy.log();
    let said = log.split("room for about ").nth(1).unwrap_or_default();
    let room: usize = said.split(' ').next().unwrap_or_default().parse().unwrap();
    let room = room * 2;
    assert!((100..=1000).contains(&room), "room for {room} files");
    // Forty requests more than that, all at once, a hundred to a
    // connection.
    let mut conns = Vec::new();
    let mut asking = Vec::new();
    let mut left = room + 40;
    while left > 0 {
        let conn = quic(https, "internal.test", &root).await;
        let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        for _ in 0..left.min(100) {
            let mut sender = sender.clone();
            let url = format!("https://internal.test:{https}/");
            asking.push(tokio::spawn(async move {
                let request = http::Request::get(url).body(()).unwrap();
                let mut stream = sender.send_request(request).await.unwrap();
                stream.finish().await.unwrap();
                match stream.recv_response().await {
                    Ok(head) => {
                        while let Ok(Some(_)) = stream.recv_data().await {}
                        Ok(head.status().as_u16())
                    }
                    Err(e) => Err(format!("{e:?}")),
                }
            }));
        }
        left -= left.min(100);
        conns.push(conn);
    }
    let (mut passed_on, mut rejected) = (0, 0);
    for asked in asking {
        match asked.await.unwrap() {
            Ok(200) => passed_on += 1,
            Err(e) if e.contains("H3_REQUEST_REJECTED") => rejected += 1,
            other => {
                let log = proxy.log();
                let said: Vec<&str> = (log.lines())
                    .filter(|l| l.contains("WARN") || l.contains("ERROR"))
                    .take(20)
                    .collect();
                panic!("{other:?}, with room for {room} files\n{}", said.join("\n"));
            }
        }
    }
    // As many are passed on as there are files, or nearly, and the rest
    // are rejected.
    assert!(
        passed_on >= room * 3 / 4 && passed_on <= room + 1 && rejected >= 39,
        "{passed_on} were passed on, {rejected} rejected, with room for {room} files"
    );
}
