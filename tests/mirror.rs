mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// What a service does with a request.
#[derive(Clone, Copy)]
enum Way {
    /// Reads all of it and answers with this status, its name and how
    /// long the body was.
    Answer(u16, &'static str),
    /// Reads its head, and nothing more.
    Stall,
    /// Reads all of it, and never answers.
    Hold,
    /// Reads all of it, and answers with a head and a byte of the body
    /// every half a second, of more than it ever comes to.
    Trickle,
}

/// The head (in lower case) and the body of each request a service was
/// sent.
type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// A service that notes what it is sent.
struct Service {
    port: u16,
    seen: Seen,
    /// The bytes it has read, of all requests, as they come.
    got: Arc<AtomicUsize>,
}

impl Service {
    async fn start(way: Way) -> Service {
        let listener = TcpListener::bind(("127.0.0.1", free_port())).await.unwrap();
        Service::on(listener, way)
    }

    /// One on the address that `localhost` is second, alone: where the
    /// machine has two, and that one is on it.
    async fn on_second_of_localhost(way: Way) -> Option<Service> {
        let port = free_port();
        let mut found = tokio::net::lookup_host(("localhost", port)).await.ok()?;
        let second = found.nth(1)?;
        let listener = TcpListener::bind(second).await.ok()?;
        Some(Service::on(listener, way))
    }

    fn on(listener: TcpListener, way: Way) -> Service {
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let got = Arc::new(AtomicUsize::new(0));
        let (noted, counted) = (seen.clone(), got.clone());
        tokio::spawn(async move {
            while let Ok((conn, _)) = listener.accept().await {
                tokio::spawn(serve(conn, way, noted.clone(), counted.clone()));
            }
        });
        Service { port, seen, got }
    }

    fn got(&self) -> usize {
        self.got.load(Ordering::Relaxed)
    }

    fn seen(&self) -> Vec<(String, Vec<u8>)> {
        self.seen.lock().unwrap().clone()
    }

    fn heads(&self) -> Vec<String> {
        self.seen().into_iter().map(|(head, _)| head).collect()
    }
}

/// Reads from `conn` into `buf` until it holds `needed` bytes; false if
/// the connection ends first.
async fn fill(conn: &mut TcpStream, buf: &mut Vec<u8>, needed: usize, got: &AtomicUsize) -> bool {
    let mut piece = [0u8; 65536];
    while buf.len() < needed {
        match conn.read(&mut piece).await {
            Ok(0) | Err(_) => return false,
            Ok(n) => {
                buf.extend_from_slice(&piece[..n]);
                got.fetch_add(n, Ordering::Relaxed);
            }
        }
    }
    true
}

/// Reads until `buf` has a line, and takes it off.
async fn line(conn: &mut TcpStream, buf: &mut Vec<u8>, got: &AtomicUsize) -> Option<String> {
    loop {
        if let Some(at) = buf.windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&buf[..at]).to_string();
            buf.drain(..at + 2);
            return Some(line);
        }
        let more = buf.len() + 1;
        if !fill(conn, buf, more, got).await {
            return None;
        }
    }
}

async fn serve(mut conn: TcpStream, way: Way, seen: Seen, got: Arc<AtomicUsize>) {
    let mut buf = Vec::new();
    loop {
        let end = loop {
            if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
            let more = buf.len() + 1;
            if !fill(&mut conn, &mut buf, more, &got).await {
                return;
            }
        };
        let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
        buf.drain(..end);
        if let Way::Stall = way {
            seen.lock().unwrap().push((head.clone(), Vec::new()));
            std::future::pending::<()>().await;
        }
        let length = head.lines().find_map(|line| {
            let value = line.strip_prefix("content-length:")?;
            value.trim().parse::<usize>().ok()
        });
        let mut body = Vec::new();
        if let Some(length) = length {
            if !fill(&mut conn, &mut buf, length, &got).await {
                seen.lock().unwrap().push((head, buf.clone()));
                return;
            }
            body = buf.drain(..length).collect();
        } else if head.contains("transfer-encoding: chunked") {
            loop {
                let Some(size) = line(&mut conn, &mut buf, &got).await else {
                    seen.lock().unwrap().push((head, body));
                    return;
                };
                let size = usize::from_str_radix(size.trim(), 16).unwrap();
                if size == 0 {
                    let _ = line(&mut conn, &mut buf, &got).await;
                    break;
                }
                if !fill(&mut conn, &mut buf, size + 2, &got).await {
                    seen.lock().unwrap().push((head, body));
                    return;
                }
                body.extend(buf.drain(..size));
                buf.drain(..2);
            }
        }
        let read = body.len();
        seen.lock().unwrap().push((head, body));
        match way {
            Way::Answer(status, name) => {
                let said = format!("{name} {read}");
                let answer = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{said}",
                    said.len()
                );
                if conn.write_all(answer.as_bytes()).await.is_err() {
                    return;
                }
            }
            Way::Trickle => {
                let head = b"HTTP/1.1 200 X\r\nContent-Length: 100000\r\n\r\n";
                if conn.write_all(head).await.is_err() {
                    return;
                }
                while conn.write_all(b"x").await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                return;
            }
            Way::Hold | Way::Stall => std::future::pending::<()>().await,
        }
    }
}

/// A proxy with an admin port, for the site `http://a.test` written in
/// `site`.
struct Bed {
    port: u16,
    admin: u16,
    _proxy: Proxy,
}

fn bed(site: &str) -> Bed {
    let (port, admin) = (free_port(), free_port());
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin 127.0.0.1:{admin}\n grace_period 1\n}}\n\
             http://a.test {{\n{site}}}\n"
        ),
        port,
    );
    Bed {
        port,
        admin,
        _proxy: proxy,
    }
}

impl Bed {
    /// How many copies had the outcome `result`.
    async fn copies(&self, result: &str) -> u64 {
        let metrics = get(self.admin, "127.0.0.1", "/metrics").await.body;
        let name = format!("porten_mirror_requests_total{{result=\"{result}\"}}");
        let line = metrics.lines().find(|line| line.starts_with(&name));
        let value = line.and_then(|line| line.rsplit(' ').next()?.parse().ok());
        value.unwrap_or_else(|| panic!("no {name} in\n{metrics}"))
    }

    /// Sends `raw` on a connection of its own, and reads the answer for a
    /// while.
    async fn raw(&self, raw: &[u8]) -> String {
        let mut conn = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        conn.write_all(raw).await.unwrap();
        heard(&mut conn, Duration::from_secs(5)).await
    }
}

/// A GET over HTTP/2 without TLS: its host is in its target, not in a
/// header.
async fn over_http2(port: u16, path: &str) -> u16 {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let mut client = client.ready().await.unwrap();
    let request = http::Request::builder()
        .uri(format!("http://a.test{path}"))
        .body(())
        .unwrap();
    let (response, _) = client.send_request(request, true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), response).await;
    let response = response.unwrap().unwrap();
    let status = response.status().as_u16();
    let mut body = response.into_body();
    while let Some(piece) = body.data().await {
        let piece = piece.unwrap();
        body.flow_control().release_capacity(piece.len()).unwrap();
    }
    status
}

/// A mirror is sent a copy of each request, as the upstream is sent it:
/// its host, its cookies and credentials, and its body, whatever way that
/// comes. The client gets the upstream's answer, and never the mirror's.
#[tokio::test]
async fn a_copy_of_each_request_goes_to_the_mirror_whose_answer_nobody_hears() {
    let app = Service::start(Way::Answer(200, "app")).await;
    let mirror = Service::start(Way::Answer(500, "mirror")).await;
    let bed = bed(&format!(
        " mirror :{}\n reverse_proxy :{}\n",
        mirror.port, app.port
    ));

    let asked = client()
        .get(format!("http://127.0.0.1:{}/page?x=1", bed.port))
        .header("Cookie", "session=s3cret")
        .header("Authorization", "Bearer t0ken");
    let reply = send(asked, "a.test").await;
    assert_eq!((reply.status, reply.body.as_str()), (200, "app 0"));
    eventually("the copy", || async { mirror.seen().len() == 1 }).await;
    let head = &mirror.heads()[0];
    for said in [
        "get /page?x=1 http/1.1\r\n",
        "\r\nhost: a.test\r\n",
        "\r\ncookie: session=s3cret\r\n",
        "\r\nauthorization: bearer t0ken\r\n",
        "\r\nx-forwarded-for: 127.0.0.1\r\n",
    ] {
        assert!(head.contains(said), "{said:?} in {head}");
    }

    // A body that says how long it is.
    let body: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let posted = client()
        .post(format!("http://127.0.0.1:{}/form", bed.port))
        .body(body.clone());
    let reply = send(posted, "a.test").await;
    assert_eq!((reply.status, reply.body.as_str()), (200, "app 300000"));
    eventually("the copy of the post", || async {
        mirror.seen().len() == 2
    })
    .await;
    let (head, copied) = &mirror.seen()[1];
    assert!(head.contains("\r\ncontent-length: 300000\r\n"), "{head}");
    assert!(copied == &body);

    // And one in chunks.
    let raw = b"POST /chunks HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let answer = bed.raw(raw).await;
    assert!(answer.ends_with("app 11"), "{answer}");
    eventually("the copy in chunks", || async { mirror.seen().len() == 3 }).await;
    let (head, copied) = &mirror.seen()[2];
    assert!(
        head.contains("\r\ntransfer-encoding: chunked\r\n"),
        "{head}"
    );
    assert_eq!(copied, b"hello world");

    // A client of HTTP/2 names the host in its target alone.
    assert_eq!(over_http2(bed.port, "/two").await, 200);
    eventually("the copy of HTTP/2", || async { mirror.seen().len() == 4 }).await;
    let head = &mirror.heads()[3];
    assert!(head.starts_with("get /two http/1.1\r\n"), "{head}");
    assert!(head.contains("\r\nhost: a.test\r\n"), "{head}");

    eventually("the copies counted", || async {
        bed.copies("answered").await == 4
    })
    .await;
    assert_eq!(app.seen().len(), 4);
}

/// A POST over HTTP/2 without TLS, its body sent at once: the status.
async fn posted_over_http2(port: u16, path: &str, body: &[u8]) -> u16 {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let mut client = client.ready().await.unwrap();
    let request = http::Request::post(format!("http://a.test{path}"))
        .header("content-length", body.len())
        .body(())
        .unwrap();
    let (response, mut sending) = client.send_request(request, false).unwrap();
    sending.reserve_capacity(body.len());
    let whole = bytes::Bytes::copy_from_slice(body);
    sending.send_data(whole, true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), response).await;
    let response = response.unwrap().unwrap();
    let status = response.status().as_u16();
    let mut body = response.into_body();
    while let Some(piece) = body.data().await {
        let piece = piece.unwrap();
        body.flow_control().release_capacity(piece.len()).unwrap();
    }
    status
}

/// A small body that has all come goes to the upstream with its head, in
/// the pieces it came in: over HTTP/2, a frame each. The copy is given
/// every piece, and is told of the end with the last: it reaches the
/// mirror whole, and is answered.
#[tokio::test]
async fn a_body_that_goes_with_its_head_in_pieces_is_copied_whole() {
    let app = Service::start(Way::Answer(200, "app")).await;
    let mirror = Service::start(Way::Answer(200, "mirror")).await;
    let bed = bed(&format!(
        " mirror :{}\n reverse_proxy :{}\n",
        mirror.port, app.port
    ));
    // Three frames, and less than is read before a request is passed on.
    let body: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    for n in 1..=3 {
        assert_eq!(posted_over_http2(bed.port, "/form", &body).await, 200);
        eventually("the copy", || async { mirror.seen().len() == n }).await;
        let (head, copied) = &mirror.seen()[n - 1];
        assert!(head.contains("\r\ncontent-length: 40000\r\n"), "{head}");
        assert!(copied == &body);
        eventually("the copy answered", || async {
            bed.copies("answered").await == n as u64
        })
        .await;
    }
    assert!(app.seen().iter().all(|(_, sent)| sent == &body));
    assert_eq!(app.seen().len(), 3);
}

/// A copy is made of what a mirror's path covers, with the headers it
/// takes away gone, and of the share of requests it says.
#[tokio::test]
async fn only_what_a_mirror_covers_is_copied() {
    let app = Service::start(Way::Answer(200, "app")).await;
    let mirror = Service::start(Way::Answer(200, "mirror")).await;
    let never = Service::start(Way::Answer(200, "never")).await;
    let bed = bed(&format!(
        " mirror /api/* :{} {{\n  header_up -Authorization\n }}\n mirror /none/* :{} {{\n  percent 0\n }}\n reverse_proxy :{}\n",
        mirror.port, never.port, app.port
    ));
    let asked = client()
        .get(format!("http://127.0.0.1:{}/api/users", bed.port))
        .header("Authorization", "Bearer t0ken");
    assert_eq!(send(asked, "a.test").await.status, 200);
    for path in ["/other", "/none/1", "/none/2", "/none/3"] {
        assert_eq!(get(bed.port, "a.test", path).await.status, 200);
    }
    eventually("the copy", || async { mirror.seen().len() == 1 }).await;
    let head = &mirror.heads()[0];
    assert!(head.starts_with("get /api/users http/1.1\r\n"), "{head}");
    assert!(!head.contains("authorization"), "{head}");
    // Nothing more comes.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(mirror.seen().len(), 1);
    assert!(never.seen().is_empty());
    assert_eq!(app.seen().len(), 5);
}

/// A mirror in a reverse_proxy is sent copies of what that route serves,
/// and of nothing that a route more specific serves.
#[tokio::test]
async fn a_route_s_mirror_is_sent_copies_of_what_the_route_serves() {
    let app = Service::start(Way::Answer(200, "app")).await;
    let api = Service::start(Way::Answer(200, "api")).await;
    let mirror = Service::start(Way::Answer(200, "mirror")).await;
    let bed = bed(&format!(
        " reverse_proxy /api/* :{}\n reverse_proxy :{} {{\n  mirror :{}\n }}\n",
        api.port, app.port, mirror.port
    ));
    for path in ["/api/users", "/shop", "/api/orders", "/"] {
        assert_eq!(get(bed.port, "a.test", path).await.status, 200);
    }
    eventually("the copies", || async { mirror.seen().len() == 2 }).await;
    let mut heads = mirror.heads();
    heads.sort();
    assert!(heads[0].starts_with("get / http/1.1\r\n"), "{}", heads[0]);
    assert!(
        heads[1].starts_with("get /shop http/1.1\r\n"),
        "{}",
        heads[1]
    );
    // Nothing more comes.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(mirror.seen().len(), 2);
    assert_eq!((api.seen().len(), app.seen().len()), (2, 2));
}

/// A request that is tried again, as where the connection to the upstream
/// that it was sent on turns out dead, is copied once: the body that the
/// try before had is given again for the new try, and the mirror has it.
#[tokio::test]
async fn a_request_tried_again_is_copied_once() {
    let mirror = Service::start(Way::Answer(200, "mirror")).await;
    // An upstream whose connection, kept from a request before, dies in
    // the middle of the body of the first PUT.
    let listener = TcpListener::bind(("127.0.0.1", free_port())).await.unwrap();
    let app = listener.local_addr().unwrap().port();
    // The PUTs that came, of which the first dies.
    let died = Arc::new(AtomicUsize::new(0));
    let dying = died.clone();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let dying = dying.clone();
            tokio::spawn(async move {
                let counted = AtomicUsize::new(0);
                let mut buf = Vec::new();
                loop {
                    // A head; or the end of a connection that only looked
                    // whether the port is open.
                    let end = loop {
                        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break at + 4;
                        }
                        let more = buf.len() + 1;
                        if !fill(&mut conn, &mut buf, more, &counted).await {
                            return;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                    buf.drain(..end);
                    let length = head.lines().find_map(|line| {
                        let value = line.strip_prefix("content-length:")?;
                        value.trim().parse::<usize>().ok()
                    });
                    let length = length.unwrap_or(0);
                    if head.starts_with("put") && dying.fetch_add(1, Ordering::Relaxed) == 0 {
                        let _ = fill(&mut conn, &mut buf, 10_000, &counted).await;
                        return;
                    }
                    if !fill(&mut conn, &mut buf, length, &counted).await {
                        return;
                    }
                    buf.drain(..length);
                    let said = format!("app {length}");
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{said}",
                        said.len()
                    );
                    if conn.write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    // Under the limit, which the body given again does not count to.
    let bed = bed(&format!(
        " mirror :{}\n reverse_proxy :{} {{\n  max_body 50KB\n }}\n",
        mirror.port, app
    ));
    // Both requests on one connection, as a worker of the proxy has the
    // connections to upstreams that it keeps to itself, and the
    // connections of clients are spread over the workers on Linux.
    let mut conn = TcpStream::connect(("127.0.0.1", bed.port)).await.unwrap();
    let first = "GET /first HTTP/1.1\r\nHost: a.test\r\n\r\n";
    conn.write_all(first.as_bytes()).await.unwrap();
    let (mut answer, counted) = (Vec::new(), AtomicUsize::new(0));
    while !answer.ends_with(b"\r\n\r\napp 0") {
        let more = answer.len() + 1;
        assert!(fill(&mut conn, &mut answer, more, &counted).await);
    }
    assert!(
        answer.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&answer)
    );
    // The body comes in two parts, of which the first is sent on the
    // connection that dies.
    let body: Vec<u8> = (0..40_000u32).map(|n| (n % 251) as u8).collect();
    let head = "PUT /again HTTP/1.1\r\nHost: a.test\r\nContent-Length: 40000\r\n\r\n";
    conn.write_all(head.as_bytes()).await.unwrap();
    conn.write_all(&body[..20_000]).await.unwrap();
    // The rest once the second try has begun: sent before, it could meet
    // the dead connection first, and a failed write is not tried again.
    eventually("the second try", || async {
        died.load(Ordering::Relaxed) >= 2
    })
    .await;
    conn.write_all(&body[20_000..]).await.unwrap();
    answer.clear();
    while !answer.ends_with(b"app 40000") {
        let more = answer.len() + 1;
        assert!(
            fill(&mut conn, &mut answer, more, &counted).await,
            "{}",
            String::from_utf8_lossy(&answer)
        );
    }
    eventually("the copies", || async { mirror.seen().len() == 2 }).await;
    let copied = mirror
        .seen()
        .into_iter()
        .find(|(head, _)| head.starts_with("put /again"));
    let (_, copied) = copied.unwrap();
    assert!(
        copied == body,
        "the copy's body is not the request's: {} bytes",
        copied.len()
    );
    assert_eq!(bed.copies("answered").await, 2);
}

/// A mirror that draws its answer out, a little at a time, is given up on
/// as one that says nothing is, and the place of its copy is free again.
#[tokio::test]
async fn a_mirror_that_draws_its_answer_out_is_given_up_on() {
    let app = Service::start(Way::Answer(200, "app")).await;
    let mirror = Service::start(Way::Trickle).await;
    let bed = bed(&format!(
        " mirror :{} {{\n  max_requests 1\n }}\n reverse_proxy :{}\n",
        mirror.port, app.port
    ));
    let started = Instant::now();
    assert_eq!(get(bed.port, "a.test", "/slow").await.status, 200);
    // Well past the time that a copy is given, and far short of the time
    // the answer would take.
    while bed.copies("failed").await == 0 {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the copy is still under way"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        started.elapsed() >= Duration::from_secs(9),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(get(bed.port, "a.test", "/next").await.status, 200);
    eventually("the next copy", || async { mirror.seen().len() == 2 }).await;
    assert_eq!(bed.copies("dropped").await, 0);
}

/// A mirror by a name is reached at whichever of the name's addresses it
/// listens on: `localhost` here, 127.0.0.1 and ::1, for a mirror on the
/// one that comes second.
#[tokio::test]
async fn a_mirror_is_reached_at_any_address_of_its_name() {
    let Some(mirror) = Service::on_second_of_localhost(Way::Answer(200, "mirror")).await else {
        eprintln!("localhost is one address here: nothing to test");
        return;
    };
    let app = Service::start(Way::Answer(200, "app")).await;
    let bed = bed(&format!(
        " mirror localhost:{}\n reverse_proxy :{}\n",
        mirror.port, app.port
    ));
    for _ in 0..3 {
        assert_eq!(get(bed.port, "a.test", "/").await.status, 200);
    }
    eventually("the copies", || async { mirror.seen().len() == 3 }).await;
    assert_eq!(bed.copies("failed").await, 0);
}

/// A route's mirror with a canary is one mirror, whoever answers: one
/// limit on its copies, not one for each.
#[tokio::test]
async fn a_route_s_mirror_is_one_with_a_canary() {
    let app = Service::start(Way::Answer(200, "app")).await;
    let canary = Service::start(Way::Answer(200, "canary")).await;
    let mirror = Service::start(Way::Hold).await;
    let bed = bed(&format!(
        " reverse_proxy :{} {{\n  canary :{} 0% header X-Canary yes\n  mirror :{} {{\n   max_requests 1\n  }}\n }}\n",
        app.port, canary.port, mirror.port
    ));
    // The place of the one copy is taken, while the mirror holds it.
    assert_eq!(get(bed.port, "a.test", "/").await.body, "app 0");
    eventually("the copy", || async { mirror.seen().len() == 1 }).await;
    let asked = client()
        .get(format!("http://127.0.0.1:{}/", bed.port))
        .header("X-Canary", "yes");
    assert_eq!(send(asked, "a.test").await.body, "canary 0");
    eventually("the copy dropped", || async {
        bed.copies("dropped").await == 1
    })
    .await;
    assert_eq!(mirror.seen().len(), 1);
}

/// A mirror that does not take the body as fast as the client sends it
/// holds nobody up: its copy is cut off once it is too far behind.
#[tokio::test]
async fn a_mirror_that_falls_behind_is_cut_off_and_holds_nobody_up() {
    let app = Service::start(Way::Answer(200, "app")).await;
    let mirror = Service::start(Way::Stall).await;
    let bed = bed(&format!(
        " mirror :{}\n reverse_proxy :{} {{\n  max_body 64MB\n }}\n",
        mirror.port, app.port
    ));
    // Far more than the connection to the mirror holds unread.
    let body = vec![7u8; 32 * 1024 * 1024];
    let started = Instant::now();
    let posted = client()
        .post(format!("http://127.0.0.1:{}/upload", bed.port))
        .body(body);
    let reply = send(posted, "a.test").await;
    assert_eq!((reply.status, reply.body.as_str()), (200, "app 33554432"));
    // Well within the time a write to the mirror is given.
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "{:?}",
        started.elapsed()
    );
    eventually("the copy cut off", || async {
        bed.copies("cut").await == 1
    })
    .await;
    assert_eq!(mirror.seen().len(), 1);
}

/// No more copies are under way to a mirror than it may have: one more is
/// not made, and counted, and its request goes on as ever.
#[tokio::test]
async fn no_more_copies_are_under_way_than_a_mirror_may_have() {
    let app = Service::start(Way::Answer(200, "app")).await;
    let mirror = Service::start(Way::Hold).await;
    let bed = bed(&format!(
        " mirror :{} {{\n  max_requests 1\n }}\n reverse_proxy :{}\n",
        mirror.port, app.port
    ));
    assert_eq!(get(bed.port, "a.test", "/1").await.status, 200);
    eventually("the first copy", || async { mirror.seen().len() == 1 }).await;
    for path in ["/2", "/3"] {
        assert_eq!(get(bed.port, "a.test", path).await.status, 200);
    }
    eventually("the copies not made", || async {
        bed.copies("dropped").await == 2
    })
    .await;
    assert_eq!(mirror.seen().len(), 1);
    assert_eq!(app.seen().len(), 3);
}

/// A copy whose request's body does not come whole is cut off: its
/// mirror is not sent a request that ends as if it were whole.
#[tokio::test]
async fn a_copy_is_cut_off_where_the_body_of_its_request_breaks_off() {
    let app = Service::start(Way::Answer(200, "app")).await;
    let mirror = Service::start(Way::Answer(200, "mirror")).await;
    let bed = bed(&format!(
        " mirror :{}\n reverse_proxy :{}\n",
        mirror.port, app.port
    ));
    let mut conn = TcpStream::connect(("127.0.0.1", bed.port)).await.unwrap();
    let head = b"POST /broken HTTP/1.1\r\nHost: a.test\r\nContent-Length: 1000000\r\n\r\n";
    conn.write_all(head).await.unwrap();
    conn.write_all(&vec![1u8; 100_000]).await.unwrap();
    eventually("part of the body at the mirror", || async {
        mirror.got() > head.len() + 10_000
    })
    .await;
    assert!(mirror.seen().is_empty());
    assert_eq!(bed.copies("cut").await, 0);
    drop(conn);
    eventually("the copy cut off", || async {
        bed.copies("cut").await == 1
    })
    .await;
    // What the mirror saw broke off before its end.
    eventually("the mirror to see it end", || async {
        mirror.seen().len() == 1
    })
    .await;
    let (_, copied) = &mirror.seen()[0];
    assert!(
        (10_000..1_000_000).contains(&copied.len()),
        "{}",
        copied.len()
    );
    assert_eq!(bed.copies("answered").await, 0);
}
