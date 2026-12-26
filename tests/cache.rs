//! The response cache: what is kept, for whom, for how long, and what
//! never is.

mod common;

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// An upstream whose answers say how many requests it has answered, so
/// that an answer from the cache is told from a new one. What it answers
/// goes by the first part of the path:
///
/// - `/aged/<seconds>/...`: good for so long (`max-age`);
/// - `/said/<Cache-Control>/...`: with that `Cache-Control`, `+` for a
///   space and `|` for a comma;
/// - `/plain/...`: says nothing about being kept;
/// - `/cookie/...`: good for a minute, and sets a cookie;
/// - `/status/<code>/...`: that status, good for a minute;
/// - `/vary/<header>/...`: good for a minute, `Vary: <header>`, and
///   compressed (by name only) if the request takes gzip;
/// - `/sized/<n>/...` and `/pieces/<n>/...`: `n` bytes, or as many as the
///   request's `X-Length` says, good for a minute, with their length said
///   or in pieces without, of 700 bytes or as many as `X-Piece` says;
/// - `/endless/...`: good for a minute, in pieces that never end, until
///   the connection is cut (`Pages::cut`);
/// - `/tagged/<Cache-Control>/...`: as `/said`, with an `ETag`, and `304`
///   to a request that names it;
/// - `/slow/...`: good for a minute, after 300 ms;
/// - `/late/...`: good for a minute, with an `ETag`, and its body comes
///   100 ms after its head;
/// - `/dragging/<Cache-Control>/...`: as `/said`, in pieces, and its body
///   comes two seconds after its head;
/// - `/coded/...`: good for a minute, with `Content-Encoding: gzip` and
///   no `Vary`;
/// - `/closing/...`: good for a minute, with a body that ends where the
///   connection does;
/// - `/heard/...`: good for a minute, and says which `Host` and
///   `X-Forwarded-Proto` it was sent.
#[derive(Clone)]
struct Pages {
    port: u16,
    answered: Arc<AtomicUsize>,
    /// The heads of the requests, as they came.
    asked: Arc<Mutex<Vec<String>>>,
    /// How many endless answers were cut off.
    cut: Arc<AtomicUsize>,
    task: Arc<tokio::task::JoinHandle<()>>,
}

impl Pages {
    async fn start() -> Pages {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let answered = Arc::new(AtomicUsize::new(0));
        let asked = Arc::new(Mutex::new(Vec::new()));
        let cut = Arc::new(AtomicUsize::new(0));
        let (count, heads, cuts) = (answered.clone(), asked.clone(), cut.clone());
        let task = tokio::spawn(async move {
            while let Ok((conn, _)) = listener.accept().await {
                tokio::spawn(answer(conn, count.clone(), heads.clone(), cuts.clone()));
            }
        });
        Pages {
            port,
            answered,
            asked,
            cut,
            task: Arc::new(task),
        }
    }

    fn cut(&self) -> usize {
        self.cut.load(Ordering::SeqCst)
    }

    fn answered(&self) -> usize {
        self.answered.load(Ordering::SeqCst)
    }

    fn last_asked(&self) -> String {
        self.asked
            .lock()
            .unwrap()
            .last()
            .cloned()
            .unwrap_or_default()
    }

    /// From now on nobody answers at its port.
    fn stop(&self) {
        self.task.abort();
    }
}

async fn answer(
    mut conn: tokio::net::TcpStream,
    answered: Arc<AtomicUsize>,
    asked: Arc<Mutex<Vec<String>>>,
    cut: Arc<AtomicUsize>,
) {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match conn.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    // What a request brings with it is read before it is answered.
    let ends = head.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let brought = String::from_utf8_lossy(&head[..ends]).to_ascii_lowercase();
    let brought = brought.split("\r\ncontent-length: ").nth(1);
    let brought: usize = brought
        .and_then(|rest| rest.split("\r\n").next()?.parse().ok())
        .unwrap_or(0);
    while head.len() < ends + brought {
        match conn.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    let head = String::from_utf8_lossy(&head[..ends]).to_string();
    asked.lock().unwrap().push(head.clone());
    let nth = answered.fetch_add(1, Ordering::SeqCst) + 1;
    let mut line = head.split(' ');
    let (method, target) = (line.next().unwrap_or(""), line.next().unwrap_or(""));
    let path = target.split('?').next().unwrap_or("");
    let mut parts = path.trim_start_matches('/').split('/');
    let (kind, what) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let said = |name: &str| {
        let name = format!("\r\n{}: ", name.to_ascii_lowercase());
        let lower = head.to_ascii_lowercase();
        let at = lower.find(&name)? + name.len();
        Some(head[at..].split("\r\n").next().unwrap_or("").to_string())
    };
    let control = |what: &str| what.replace('+', " ").replace('|', ",");
    let mut status = "200 OK".to_string();
    let mut more = String::new();
    let mut body = format!("answer {nth} to {method} {target}\n").into_bytes();
    let mut in_pieces = false;
    let mut until_closed = false;
    let mut late = false;
    let mut endless = false;
    let mut dragging = false;
    match kind {
        "aged" => more = format!("Cache-Control: max-age={what}\r\n"),
        "said" => more = format!("Cache-Control: {}\r\n", control(what)),
        "cookie" => more = "Cache-Control: max-age=60\r\nSet-Cookie: who=me\r\n".to_string(),
        "status" => {
            status = format!("{what} Whatever");
            more = "Cache-Control: max-age=60\r\n".to_string();
        }
        "vary" => {
            more = format!("Cache-Control: max-age=60\r\nVary: {what}\r\n");
            let takes = said("accept-encoding").unwrap_or_default();
            if takes.contains("gzip") {
                // Not gzip at all: the proxy passes it on as it is, and
                // the test asks with a client that does not look.
                more.push_str("Content-Encoding: gzip\r\n");
                body = format!("answer {nth} in gzip\n").into_bytes();
            }
        }
        "sized" | "pieces" => {
            more = "Cache-Control: max-age=60\r\n".to_string();
            let length = said("x-length").and_then(|length| length.parse().ok());
            let length: usize = length.unwrap_or_else(|| what.parse().unwrap_or(0));
            let first = format!("answer {nth}\n");
            body = first.clone().into_bytes();
            body.resize(length.max(first.len()), b'.');
            in_pieces = kind == "pieces";
        }
        "tagged" => {
            more = format!("Cache-Control: {}\r\nETag: \"v1\"\r\n", control(what));
            // Compared weakly, as `If-None-Match` is.
            let none_match = said("if-none-match");
            if none_match
                .as_deref()
                .map(|tag| tag.trim_start_matches("W/"))
                == Some("\"v1\"")
            {
                status = "304 Not Modified".to_string();
                body.clear();
            }
        }
        "slow" => {
            tokio::time::sleep(Duration::from_millis(300)).await;
            more = "Cache-Control: max-age=60\r\n".to_string();
        }
        // Good for a minute, with its body a moment after its head.
        "late" => {
            more = "Cache-Control: max-age=60\r\nETag: \"v1\"\r\n".to_string();
            late = true;
            if said("if-none-match").as_deref() == Some("\"v1\"") {
                status = "304 Not Modified".to_string();
                body.clear();
            }
        }
        "dragging" => {
            more = format!("Cache-Control: {}\r\n", control(what));
            in_pieces = true;
            dragging = true;
        }
        "endless" => {
            more = "Cache-Control: max-age=60\r\n".to_string();
            in_pieces = true;
            endless = true;
        }
        // Compressed, it says, without saying for whom.
        "coded" => {
            more = "Cache-Control: max-age=60\r\nContent-Encoding: gzip\r\n".to_string();
        }
        // Good for a minute, and as long as the connection is open.
        "closing" => {
            more = "Cache-Control: max-age=60\r\n".to_string();
            until_closed = true;
        }
        // Good for a minute, and says what host and which proxy it heard.
        "heard" => {
            more = "Cache-Control: max-age=60\r\n".to_string();
            let host = said("host").unwrap_or_default();
            let proto = said("x-forwarded-proto").unwrap_or_default();
            body = format!("answer {nth} for {host} over {proto}\n").into_bytes();
        }
        _ => {}
    }
    let no_body = method == "HEAD" || status.starts_with("304");
    let framing = match (in_pieces, until_closed) {
        (true, _) => "Transfer-Encoding: chunked\r\n".to_string(),
        (false, true) => String::new(),
        (false, false) => format!("Content-Length: {}\r\n", body.len()),
    };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nConnection: close\r\n{more}{framing}\r\n"
    );
    let _ = conn.write_all(head.as_bytes()).await;
    if no_body {
        return;
    }
    if late || dragging {
        let _ = conn.flush().await;
        let after = if dragging { 2000 } else { 100 };
        tokio::time::sleep(Duration::from_millis(after)).await;
    }
    if endless {
        let piece = format!("4000\r\n{}\r\n", ".".repeat(0x4000));
        // A bound, so that a proxy that reads it all ends one day.
        for _ in 0..1_000_000 {
            if conn.write_all(piece.as_bytes()).await.is_err() {
                cut.fetch_add(1, Ordering::SeqCst);
                return;
            }
        }
        return;
    }
    if in_pieces {
        let size = said("x-piece").and_then(|size| size.parse().ok());
        for piece in body.chunks(size.unwrap_or(700)) {
            let _ = conn
                .write_all(format!("{:x}\r\n", piece.len()).as_bytes())
                .await;
            let _ = conn.write_all(piece).await;
            let _ = conn.write_all(b"\r\n").await;
        }
        let _ = conn.write_all(b"0\r\n\r\n").await;
    } else {
        let _ = conn.write_all(&body).await;
    }
}

/// A proxy with one site, `a.test`, in front of `pages`, with `site` in
/// its block and an admin port.
struct Bed {
    port: u16,
    admin: u16,
    proxy: Proxy,
    pages: Pages,
}

async fn bed(global: &str, site: &str) -> Bed {
    let pages = Pages::start().await;
    let (port, admin) = (free_port(), free_port());
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {port}\n admin 127.0.0.1:{admin}\n grace_period 1\n{global}}}\n\
         http://a.test {{\n reverse_proxy :{}\n{site}}}\n",
        pages.port
    );
    let proxy = Proxy::start(&config, port);
    Bed {
        port,
        admin,
        proxy,
        pages,
    }
}

impl Bed {
    async fn get(&self, path: &str) -> Reply {
        get(self.port, "a.test", path).await
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        client().request(method, format!("http://127.0.0.1:{}{path}", self.port))
    }

    /// The value of a line of `/metrics` that begins with `name`.
    async fn metric(&self, name: &str) -> u64 {
        let metrics = get(self.admin, "127.0.0.1", "/metrics").await.body;
        let line = metrics.lines().find(|line| line.starts_with(name));
        let value = line.and_then(|line| line.rsplit(' ').next()?.parse().ok());
        value.unwrap_or_else(|| panic!("no {name} in\n{metrics}"))
    }

    async fn counted(&self, result: &str) -> u64 {
        let name = format!("porten_cache_requests_total{{result=\"{result}\"}}");
        self.metric(&name).await
    }

    /// Asserts that `times` requests had this result. A request is counted
    /// once its answer has gone, which can be after its client has it.
    async fn has_counted(&self, result: &str, times: u64) {
        eventually(&format!("{times} {result} counted"), || async {
            self.counted(result).await >= times
        })
        .await;
        assert_eq!(self.counted(result).await, times, "{result}");
    }
}

#[tokio::test]
async fn what_an_upstream_lets_be_kept_is_answered_from_the_cache() {
    let bed = bed("", " cache\n").await;
    let first = bed.get("/aged/60/page?x=1").await;
    assert_eq!(
        (first.status, first.body.as_str()),
        (200, "answer 1 to GET /aged/60/page?x=1\n")
    );
    // The same again is the same answer, and the upstream is not asked.
    for _ in 0..3 {
        let again = bed.get("/aged/60/page?x=1").await;
        assert_eq!(
            (again.status, again.body.as_str()),
            (200, first.body.as_str())
        );
        assert_eq!(again.header("content-type"), "text/plain");
        assert_eq!(again.header("cache-control"), "max-age=60");
    }
    assert_eq!(bed.pages.answered(), 1);
    // Another query is another page, and so is another path.
    assert_eq!(
        bed.get("/aged/60/page?x=2").await.body,
        "answer 2 to GET /aged/60/page?x=2\n"
    );
    assert_eq!(
        bed.get("/aged/60/page").await.body,
        "answer 3 to GET /aged/60/page\n"
    );
    assert_eq!(
        bed.get("/aged/60/Page?x=1").await.body,
        "answer 4 to GET /aged/60/Page?x=1\n"
    );
    // A HEAD is answered from what a GET left, without its body.
    let head = send(
        bed.request(reqwest::Method::HEAD, "/aged/60/page?x=1"),
        "a.test",
    )
    .await;
    assert_eq!((head.status, head.body.as_str()), (200, ""));
    assert_eq!(head.header("content-length"), first.body.len().to_string());
    assert_eq!(bed.pages.answered(), 4);
    // A HEAD that finds nothing has the page fetched, and kept for the
    // GETs after it.
    let head = send(
        bed.request(reqwest::Method::HEAD, "/aged/60/other"),
        "a.test",
    )
    .await;
    assert_eq!((head.status, head.body.as_str()), (200, ""));
    assert!(bed.pages.last_asked().starts_with("GET /aged/60/other "));
    for _ in 0..2 {
        assert_eq!(
            bed.get("/aged/60/other").await.body,
            "answer 5 to GET /aged/60/other\n"
        );
    }
    assert_eq!(bed.pages.answered(), 5);

    // A part of a page that is kept comes from the cache too.
    let part = bed.request(reqwest::Method::GET, "/aged/60/page?x=1");
    let part = send(part.header("Range", "bytes=7-8"), "a.test").await;
    assert_eq!((part.status, part.body.as_str()), (206, "1 "));
    assert_eq!(bed.pages.answered(), 5);

    // It is counted, and said in the log.
    bed.has_counted("miss", 5).await;
    bed.has_counted("hit", 7).await;
    assert_eq!(bed.metric("porten_cache_responses ").await, 5);
    assert!(bed.metric("porten_cache_bytes ").await > 5 * 30);
    assert_eq!(
        bed.metric("porten_cache_size_bytes ").await,
        128 * 1024 * 1024
    );
    eventually("the log", || async {
        let log = bed.proxy.log();
        log.contains(" cache=miss") && log.contains(" cache=hit")
    })
    .await;
}

#[tokio::test]
async fn what_says_nothing_or_is_for_one_client_is_not_kept() {
    let bed = bed("", " cache\n").await;
    let mut answers = 0;
    // Each of these is asked for twice, and fetched twice.
    for path in [
        // Nothing says for how long it is good.
        "/plain/page",
        "/said/public/page",
        // For one client, or for nobody to keep.
        "/said/private|+max-age=60/page",
        "/said/no-store|+max-age=60/page",
        "/cookie/page",
        // Other answers for other requests, and no telling how many.
        "/vary/User-Agent/page",
        "/vary/Accept-Encoding|+Cookie/page",
        "/vary/*/page",
        // Compressed for whoever asked first, and nothing says so.
        "/coded/page",
        // No telling whether all of it came.
        "/closing/page",
        // A bad moment of the upstream is not every client's answer.
        "/status/500/page",
        "/status/503/page",
        "/status/403/page",
        "/status/302/page",
    ] {
        for _ in 0..2 {
            answers += 1;
            let reply = bed.get(path).await;
            assert!(
                reply.body.starts_with(&format!("answer {answers} ")),
                "{path}: {reply:?}"
            );
        }
    }
    // What is not a question is not answered from the cache, and is not
    // kept as the answer to one.
    for _ in 0..2 {
        answers += 1;
        let posted = send(
            bed.request(reqwest::Method::POST, "/aged/60/form"),
            "a.test",
        )
        .await;
        assert_eq!(
            posted.body,
            format!("answer {answers} to POST /aged/60/form\n")
        );
    }
    answers += 1;
    assert_eq!(
        bed.get("/aged/60/form").await.body,
        format!("answer {answers} to GET /aged/60/form\n")
    );
    // A client that says who it is gets an answer of its own, unless the
    // upstream says that the answer is for everybody.
    for _ in 0..2 {
        answers += 1;
        let request = bed.request(reqwest::Method::GET, "/aged/60/mine");
        let mine = send(request.header("Authorization", "Bearer me"), "a.test").await;
        assert_eq!(
            mine.body,
            format!("answer {answers} to GET /aged/60/mine\n")
        );
    }
    answers += 1;
    let everybody = "/said/public|+max-age=60/ours";
    let request = bed.request(reqwest::Method::GET, everybody);
    let ours = send(request.header("Authorization", "Bearer me"), "a.test").await;
    assert_eq!(bed.get(everybody).await.body, ours.body);
    assert_eq!(bed.pages.answered(), answers);

    // What may be kept: that there is no such page, and where one has
    // moved to for good.
    for path in [
        "/status/404/page",
        "/status/410/page",
        "/status/301/page",
        "/status/308/page",
    ] {
        answers += 1;
        let first = bed.get(path).await;
        assert_eq!(bed.get(path).await.body, first.body, "{path}");
        assert_eq!(bed.pages.answered(), answers, "{path}");
    }
}

#[tokio::test]
async fn a_site_can_say_for_how_long_what_says_nothing_is_kept() {
    let bed = bed("", " cache /plain/* {\n  ttl 1s\n }\n").await;
    let first = bed.get("/plain/page").await;
    assert_eq!(bed.get("/plain/page").await.body, first.body);
    assert_eq!(bed.pages.answered(), 1);
    // For that long and no longer.
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_eq!(
        bed.get("/plain/page").await.body,
        "answer 2 to GET /plain/page\n"
    );
    // Only on the paths it names.
    bed.get("/aged/60/page").await;
    assert_eq!(
        bed.get("/aged/60/page").await.body,
        "answer 4 to GET /aged/60/page\n"
    );
    assert_eq!(bed.pages.answered(), 4);
}

#[tokio::test]
async fn the_time_of_a_site_does_not_keep_what_may_not_be_kept() {
    let bed = bed("", " cache {\n  ttl 1m\n }\n").await;
    let mut answers = 0;
    for path in [
        "/said/private/page",
        "/said/no-store/page",
        "/cookie/page",
        "/status/500/page",
        "/vary/User-Agent/page",
    ] {
        for _ in 0..2 {
            answers += 1;
            assert!(
                bed.get(path)
                    .await
                    .body
                    .starts_with(&format!("answer {answers} ")),
                "{path}"
            );
        }
    }
    // And what says for how long it is good is good for that long.
    bed.get("/aged/1/page").await;
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_eq!(
        bed.get("/aged/1/page").await.body,
        format!("answer {} to GET /aged/1/page\n", answers + 2)
    );
}

#[tokio::test]
async fn a_response_is_kept_for_each_coding_that_clients_take() {
    let bed = bed("", " cache\n").await;
    let asks = |takes: Option<&'static str>| {
        let request = bed.request(reqwest::Method::GET, "/vary/Accept-Encoding/page");
        let request = match takes {
            Some(takes) => request.header("Accept-Encoding", takes),
            None => request,
        };
        async move {
            let response = request.header("Host", "a.test").send().await.unwrap();
            let coding = response.headers().get("content-encoding").cloned();
            let coding = coding.map(|coding| coding.to_str().unwrap().to_string());
            (
                coding,
                String::from_utf8_lossy(&response.bytes().await.unwrap()).to_string(),
            )
        }
    };
    let plain = asks(None).await;
    assert_eq!(
        plain,
        (
            None,
            "answer 1 to GET /vary/Accept-Encoding/page\n".to_string()
        )
    );
    let gzip = asks(Some("gzip")).await;
    assert_eq!(
        gzip,
        (Some("gzip".to_string()), "answer 2 in gzip\n".to_string())
    );
    // Each client is answered what the upstream answered one like it.
    assert_eq!(asks(None).await, plain);
    assert_eq!(asks(Some("gzip")).await, gzip);
    assert_eq!(asks(Some("identity")).await, plain);
    assert_eq!(asks(Some("gzip;q=0")).await, plain);
    assert_eq!(bed.pages.answered(), 2);
    // A client is told apart by the one coding it is given, whatever else
    // it takes and however it writes it.
    assert_eq!(asks(Some("gzip, deflate")).await, gzip);
    assert_eq!(asks(Some("deflate,gzip, br, zstd")).await, gzip);
    assert_eq!(asks(Some("DEFLATE;q=0.5,  gzip;q=1.0")).await, gzip);
    assert_eq!(asks(Some("deflate")).await, plain);
    assert_eq!(bed.pages.answered(), 2);
    // One that takes Brotli and not gzip is another.
    let brotli = asks(Some("br")).await;
    assert_eq!(
        brotli,
        (
            None,
            "answer 3 to GET /vary/Accept-Encoding/page\n".to_string()
        )
    );
    assert_eq!(asks(Some("br, zstd")).await, brotli);
    assert_eq!(bed.pages.answered(), 3);
}

#[tokio::test]
async fn a_response_larger_than_a_site_keeps_is_passed_on_whole() {
    let bed = bed("", " cache {\n  max_size 2KB\n }\n").await;
    let mut answers = 0;
    for path in ["/sized/5000/page", "/pieces/5000/page"] {
        for _ in 0..3 {
            answers += 1;
            let reply = bed.get(path).await;
            assert_eq!(reply.status, 200);
            assert_eq!(reply.body.len(), 5000, "{path}");
            assert!(
                reply.body.starts_with(&format!("answer {answers}\n")),
                "{path}"
            );
        }
    }
    // What fits is kept, said or not how long it is.
    for path in ["/sized/2000/page", "/pieces/2000/page"] {
        answers += 1;
        let first = bed.get(path).await;
        assert_eq!(first.body.len(), 2000);
        assert_eq!(bed.get(path).await.body, first.body, "{path}");
        assert_eq!(bed.pages.answered(), answers, "{path}");
    }
    assert_eq!(bed.metric("porten_cache_responses ").await, 2);
    // A response from the cache says how long it has been there.
    let hit = bed.get("/sized/2000/page").await;
    assert!(
        hit.header("age").parse::<u64>().is_ok(),
        "{:?}",
        hit.headers
    );
    // That a response was too large to keep is no warning in the log:
    // the line of its request says that it was passed on.
    eventually("the log", || async {
        bed.proxy.log().contains("path=/pieces/2000/page")
    })
    .await;
    let log = bed.proxy.log();
    assert!(log.contains("path=/pieces/5000/page status=200") && log.contains(" cache=pass"));
    // Not "no warning at all": on macOS the proxy warns at its start,
    // when these tests are run with `PORTEN_TEST_HANDOVER=1`, that
    // WebSockets are handed over on Linux only.
    assert!(
        !log.contains("Fail to cache") && !log.contains("ERROR"),
        "{log}"
    );
}

#[tokio::test]
async fn the_cache_takes_no_more_room_than_it_is_given() {
    let bed = bed(" cache_size 1MB\n", " cache {\n  max_size 300KB\n }\n").await;
    for n in 0..12 {
        let reply = bed.get(&format!("/sized/200000/{n}")).await;
        assert_eq!(reply.body.len(), 200_000);
    }
    assert_eq!(bed.metric("porten_cache_size_bytes ").await, 1024 * 1024);
    // What had to go is dropped a moment after what took its place came.
    eventually("room to be made", || async {
        bed.metric("porten_cache_bytes ").await <= 1024 * 1024
    })
    .await;
    let kept = bed.metric("porten_cache_responses ").await;
    assert!((3..=5).contains(&kept), "{kept}");
    assert!(bed.metric("porten_cache_evicted_total ").await >= 7);
    // Which of them went is not for this test to say: those that were
    // not asked for in a while, roughly, as Pingora keeps count of that
    // in sixteen lists and takes from one or another. Every page is
    // still answered, kept or not.
    for n in 0..12 {
        assert_eq!(
            bed.get(&format!("/sized/200000/{n}")).await.body.len(),
            200_000
        );
    }
    assert!(bed.metric("porten_cache_bytes ").await <= 1024 * 1024 + 300 * 1024);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_who_ask_at_once_are_one_request_to_the_upstream() {
    let bed = bed("", " cache\n").await;
    let all = (0..40).map(|_| bed.get("/slow/page"));
    let all = futures_util::future::join_all(all).await;
    for reply in &all {
        assert_eq!(
            (reply.status, reply.body.as_str()),
            (200, "answer 1 to GET /slow/page\n")
        );
    }
    assert_eq!(bed.pages.answered(), 1);
    // Not so for what turns out not to be kept: nobody waits for an
    // answer that is another's alone, the second time.
    let all = (0..4).map(|_| bed.get("/plain/page"));
    futures_util::future::join_all(all).await;
    let began = std::time::Instant::now();
    let all = (0..10).map(|_| bed.get("/plain/page"));
    let all = futures_util::future::join_all(all).await;
    let mut bodies: Vec<&str> = all.iter().map(|reply| reply.body.as_str()).collect();
    bodies.sort_unstable();
    bodies.dedup();
    assert_eq!(bodies.len(), 10, "{bodies:?}");
    assert!(began.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn what_is_no_longer_good_is_asked_after_and_not_fetched_again() {
    let bed = bed("", " cache\n").await;
    let path = "/tagged/max-age=1/page";
    let first = bed.get(path).await;
    assert_eq!(first.body, "answer 1 to GET /tagged/max-age=1/page\n");
    assert_eq!(bed.get(path).await.body, first.body);
    assert_eq!(bed.pages.answered(), 1);
    tokio::time::sleep(Duration::from_millis(1300)).await;
    // The upstream is asked whether its page has changed, and says no:
    // the client gets the page that was kept, which is good again.
    let again = bed.get(path).await;
    assert_eq!(
        (again.status, again.body.as_str()),
        (200, first.body.as_str())
    );
    assert_eq!(bed.pages.answered(), 2);
    assert!(
        bed.pages
            .last_asked()
            .to_ascii_lowercase()
            .contains("if-none-match: \"v1\"")
    );
    assert_eq!(bed.get(path).await.body, first.body);
    assert_eq!(bed.pages.answered(), 2);
    bed.has_counted("revalidated", 1).await;

    // A client that has the page is told so from the cache.
    let request = bed.request(reqwest::Method::GET, path);
    let has_it = send(request.header("If-None-Match", "\"v1\""), "a.test").await;
    assert_eq!((has_it.status, has_it.body.as_str()), (304, ""));
    let request = bed.request(reqwest::Method::GET, path);
    let has_another = send(request.header("If-None-Match", "\"v0\""), "a.test").await;
    assert_eq!(
        (has_another.status, has_another.body.as_str()),
        (200, first.body.as_str())
    );
    assert_eq!(bed.pages.answered(), 2);

    // What is never good without asking is not kept: every request for
    // it goes to the upstream, and none waits for another.
    for path in ["/tagged/no-cache/page", "/tagged/max-age=0/page"] {
        let answers = bed.pages.answered();
        for n in 1..=3 {
            let reply = bed.get(path).await;
            assert!(
                reply.body.starts_with(&format!("answer {} ", answers + n)),
                "{path}"
            );
        }
    }
    bed.has_counted("revalidated", 1).await;
}

#[tokio::test]
async fn a_stale_answer_is_served_only_where_the_upstream_allows_it() {
    let bed = bed("", " cache\n").await;
    let allowed = "/said/max-age=1|+stale-if-error=60/page";
    let not_allowed = "/aged/1/page";
    let never = "/said/max-age=1|+stale-if-error=60|+must-revalidate/page";
    let kept = bed.get(allowed).await;
    bed.get(not_allowed).await;
    bed.get(never).await;
    bed.pages.stop();
    tokio::time::sleep(Duration::from_millis(1300)).await;
    // The upstream is gone. What it allowed to be served then, is.
    let stale = bed.get(allowed).await;
    assert_eq!(
        (stale.status, stale.body.as_str()),
        (200, kept.body.as_str())
    );
    assert_eq!(bed.get(not_allowed).await.status, 502);
    assert_eq!(bed.get(never).await.status, 502);
    bed.has_counted("stale", 1).await;
}

#[tokio::test]
async fn a_stale_answer_is_served_while_a_new_one_is_fetched() {
    let bed = bed("", " cache\n").await;
    let path = "/said/max-age=1|+stale-while-revalidate=60/page";
    let first = bed.get(path).await;
    tokio::time::sleep(Duration::from_millis(1300)).await;
    // The old answer at once, and the new one is fetched for whoever
    // asks next.
    assert_eq!(bed.get(path).await.body, first.body);
    eventually("the page to be fetched again", || async {
        bed.pages.answered() >= 2
    })
    .await;
    eventually("the new answer", || async {
        bed.get(path).await.body != first.body
    })
    .await;
    // Fetched once behind the client's back. Or twice: a client that is
    // served the old page in the moment the new one comes has it fetched
    // again.
    let fetched = bed.pages.answered();
    assert!((2..=3).contains(&fetched), "{fetched}");
}

/// A page past its time whose new one is coming, and does not say how long
/// it is, is served as it is to those who ask meanwhile, where the upstream
/// allows that, and not fetched again for each of them: as nginx has it
/// (`proxy_cache_use_stale updating`). To clients of HTTP/2 too, as no
/// request is made up from theirs for it.
#[tokio::test]
async fn a_stale_page_is_not_fetched_again_while_its_new_one_comes() {
    let bed = bed("", " cache\n").await;
    let path = "/dragging/max-age=1|+stale-while-revalidate=60/page";
    let first = bed.get(path).await;
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_eq!(bed.get(path).await.body, first.body);
    eventually("the page to be fetched again", || async {
        bed.pages.answered() == 2
    })
    .await;
    // Its head has come, and its body is still to come.
    tokio::time::sleep(Duration::from_millis(200)).await;
    bed.has_counted("stale", 1).await;
    bed.has_counted("hit", 0).await;
    for _ in 0..3 {
        assert_eq!(bed.get(path).await.body, first.body);
    }
    let (status, body) = over_http2(bed.port, "GET", path, &[]).await;
    assert_eq!((status, body), (200, first.body.clone().into_bytes()));
    assert_eq!(bed.pages.answered(), 2);
    // Said to be stale, as they are.
    bed.has_counted("stale", 5).await;
    bed.has_counted("hit", 0).await;
}

/// Many clients of a page that is past its time every second, and served
/// on while it is fetched again: all are answered, the upstream is asked
/// about once for each time the page runs out, and the proxy comes
/// through it (what happens to it otherwise is said where it is dropped).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_clients_of_a_page_that_is_renewed_behind_their_backs() {
    let bed = bed("", " cache\n").await;
    let path = "/said/max-age=1|+stale-while-revalidate=60/page";
    bed.get(path).await;
    let clients = (0..12).map(|_| async {
        for _ in 0..70 {
            let reply = bed.get(path).await;
            assert_eq!(reply.status, 200);
            assert!(reply.body.starts_with("answer "), "{}", reply.body);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let began = std::time::Instant::now();
    futures_util::future::join_all(clients).await;
    // 840 requests over some four seconds, and the page fetched a few
    // times in each of them at the most.
    let seconds = began.elapsed().as_secs() as usize + 1;
    let fetched = bed.pages.answered();
    assert!(
        (3..=3 * seconds + 3).contains(&fetched),
        "{fetched} in {seconds} s"
    );
    assert!(bed.counted("stale").await > 0);
}

#[tokio::test]
async fn what_is_for_who_the_client_is_never_comes_from_the_cache() {
    // The hash comes from the command users are told to run.
    let hashed = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            "echo 's3cret' | {} hash-password",
            env!("CARGO_BIN_EXE_porten")
        ))
        .output()
        .unwrap();
    let hash = String::from_utf8(hashed.stdout).unwrap().trim().to_string();
    assert!(hash.starts_with("$2"), "{hash}");
    let bed = bed("", &format!(" cache\n basic_auth /said/* ada {hash}\n")).await;
    // Kept without a login, on another path.
    bed.get("/aged/60/page").await;
    bed.get("/aged/60/page").await;
    assert_eq!(bed.pages.answered(), 1);
    // Behind the login nothing is kept, even what the upstream says is
    // for everybody: the proxy has asked who the client is, and its
    // upstream may answer each as it likes.
    let everybody = "/said/public|+max-age=60/page";
    assert_eq!(bed.get(everybody).await.status, 401);
    assert_eq!(bed.pages.answered(), 1);
    for answers in 2..=3 {
        let request = bed.request(reqwest::Method::GET, everybody);
        let reply = send(request.basic_auth("ada", Some("s3cret")), "a.test").await;
        assert_eq!(reply.status, 200);
        assert!(
            reply.body.starts_with(&format!("answer {answers} ")),
            "{}",
            reply.body
        );
    }
    assert_eq!(bed.get(everybody).await.status, 401);
    bed.has_counted("miss", 1).await;
}

#[tokio::test]
async fn a_request_cannot_name_another_page_than_the_one_kept() {
    let bed = bed("", " cache\n").await;
    let names = [
        "X-Original-URL",
        "X-Rewrite-URL",
        "X-HTTP-Method-Override",
        "X-HTTP-Method",
        "X-Method-Override",
        // The same header to an application that reads them as CGI does.
        "X_Original_URL",
        "X-HTTP_Method-Override",
    ];
    let with_all = |method: reqwest::Method| {
        let mut request = bed.request(method, "/aged/60/page");
        for name in names {
            request = request.header(name, "/admin");
        }
        request.header("X-Other", "stays")
    };
    send(with_all(reqwest::Method::GET), "a.test").await;
    let asked = bed.pages.last_asked().to_ascii_lowercase();
    for name in names {
        assert!(!asked.contains(&name.to_ascii_lowercase()), "{asked}");
    }
    assert!(asked.contains("x-other: stays"), "{asked}");
    // A request that is not answered from the cache keeps what it says:
    // an application may go by these, and nothing of it is kept.
    send(with_all(reqwest::Method::POST), "a.test").await;
    let asked = bed.pages.last_asked().to_ascii_lowercase();
    assert!(asked.contains("x-http-method-override: /admin"), "{asked}");
}

#[tokio::test]
async fn an_upstream_is_asked_for_what_its_answer_is_kept_for() {
    /// What the upstream heard in `Accept-Encoding` from a client that
    /// takes `takes`.
    async fn heard(bed: &Bed, takes: &str) -> Option<String> {
        let request = bed.request(reqwest::Method::GET, &format!("/aged/60/{}", takes.len()));
        send(request.header("Accept-Encoding", takes), "a.test").await;
        let asked = bed.pages.last_asked().to_ascii_lowercase();
        let line = asked
            .lines()
            .find(|line| line.starts_with("accept-encoding:"));
        line.map(|line| line["accept-encoding:".len()..].trim().to_string())
    }
    let bed = bed("", " cache\n").await;
    // The one coding the client is told apart by, and not its own words
    // for what it takes: gzip first, which upstreams speak.
    assert_eq!(
        heard(&bed, "gzip;q=1.0, identity; q=0.5").await.as_deref(),
        Some("gzip")
    );
    assert_eq!(
        heard(&bed, "zstd, br;q=0.9, GZIP, compress")
            .await
            .as_deref(),
        Some("gzip")
    );
    assert_eq!(heard(&bed, "zstd, br").await.as_deref(), Some("br"));
    assert_eq!(heard(&bed, "x-gzip, *;q=0.1").await, None);
    assert_eq!(heard(&bed, "gzip;q=0").await, None);
    // Where the site compresses, the one the proxy would compress with.
    let bed = self::bed("", " cache\n compress\n").await;
    assert_eq!(
        heard(&bed, "zstd, br;q=0.9, GZIP, compress")
            .await
            .as_deref(),
        Some("zstd")
    );
    assert_eq!(heard(&bed, "br, gzip").await.as_deref(), Some("gzip"));
}

#[tokio::test]
async fn sites_hosts_and_ports_have_their_own_pages() {
    let pages = Pages::start().await;
    let (port, other) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n}}\n\
             http://a.test, http://also.test {{\n reverse_proxy :{0}\n cache\n}}\n\
             http://b.test {{\n reverse_proxy :{0}\n cache\n}}\n\
             http://a.test:{other} {{\n reverse_proxy :{0}\n cache\n}}\n",
            pages.port
        ),
        port,
    );
    wait_for_port(other);
    let asks = |port: u16, host: &'static str| async move {
        let first = get(port, host, "/heard/page").await;
        assert_eq!(first.status, 200, "{host}");
        // Its own page, the second time from the cache.
        assert_eq!(
            get(port, host, "/heard/page").await.body,
            first.body,
            "{host}"
        );
        first.body
    };
    let mut seen = std::collections::HashSet::new();
    // Two sites, two hosts of one site, and one host at two ports.
    assert!(seen.insert(asks(port, "a.test").await));
    assert!(seen.insert(asks(port, "b.test").await));
    assert!(seen.insert(asks(port, "also.test").await));
    assert!(seen.insert(asks(other, "a.test").await));
    // The host as it is written, which is what the upstream reads.
    assert!(seen.insert(asks(port, "a.test:1234").await));
    assert!(seen.insert(asks(port, "A.test").await));
    assert!(seen.insert(asks(port, "a.test.").await));
    assert_eq!(pages.answered(), 7);
}

#[tokio::test]
async fn what_a_trusted_proxy_says_of_a_request_is_part_of_what_is_asked() {
    let said = |proto: Option<&'static str>, port: u16| async move {
        let request = client().get(format!("http://127.0.0.1:{port}/heard/page"));
        let request = match proto {
            Some(proto) => request.header("X-Forwarded-Proto", proto),
            None => request,
        };
        send(request, "a.test").await.body
    };
    // From a proxy that is trusted, the upstream hears it, and answers
    // each kind of request its own page.
    let bed = bed(" trusted_proxies 127.0.0.1\n", " cache\n").await;
    let over_tls = said(Some("https"), bed.port).await;
    assert!(over_tls.ends_with(" over https\n"), "{over_tls}");
    let in_clear = said(Some("http"), bed.port).await;
    assert!(in_clear.ends_with(" over http\n"), "{in_clear}");
    assert_eq!(said(Some("https"), bed.port).await, over_tls);
    assert_eq!(said(Some("http"), bed.port).await, in_clear);
    assert_eq!(bed.pages.answered(), 2);
    // From anyone else it is a claim that is not passed on, and all get
    // the one page.
    let bed = self::bed("", " cache\n").await;
    let first = said(Some("https"), bed.port).await;
    assert!(first.ends_with(" over http\n"), "{first}");
    assert_eq!(said(None, bed.port).await, first);
    assert_eq!(said(Some("gopher"), bed.port).await, first);
    assert_eq!(bed.pages.answered(), 1);
}

#[tokio::test]
async fn what_an_auth_service_let_through_never_comes_from_the_cache() {
    let auth = Upstream::start("auth").await;
    let bed = bed(
        "",
        &format!(" cache\n forward_auth /said/* :{}\n", auth.port),
    )
    .await;
    let everybody = "/said/public|+max-age=60/page";
    for answers in 1..=3 {
        let reply = bed.get(everybody).await;
        assert!(
            reply.body.starts_with(&format!("answer {answers} ")),
            "{}",
            reply.body
        );
    }
    // What the service is not asked about is kept as ever.
    let open = "/aged/60/page";
    bed.get(open).await;
    assert_eq!(bed.get(open).await.body, "answer 4 to GET /aged/60/page\n");
}

#[tokio::test]
async fn a_question_with_a_body_is_not_answered_from_the_cache() {
    let bed = bed("", " cache\n").await;
    let asks = |body: &'static str| {
        let request = bed.request(reqwest::Method::GET, "/aged/60/search");
        async move { send(request.body(body), "a.test").await.body }
    };
    assert_eq!(
        asks("{\"q\": 1}").await,
        "answer 1 to GET /aged/60/search\n"
    );
    assert_eq!(
        asks("{\"q\": 2}").await,
        "answer 2 to GET /aged/60/search\n"
    );
    // Nor kept as the answer to the question without one.
    assert_eq!(
        bed.get("/aged/60/search").await.body,
        "answer 3 to GET /aged/60/search\n"
    );
    assert_eq!(
        bed.get("/aged/60/search").await.body,
        "answer 3 to GET /aged/60/search\n"
    );
}

#[tokio::test]
async fn a_reload_keeps_what_is_kept_and_a_new_route_has_pages_of_its_own() {
    let bed = bed("", " cache\n").await;
    let other = Pages::start().await;
    bed.get("/aged/60/page").await;
    bed.get("/said/max-age=60/page").await;
    assert_eq!(bed.pages.answered(), 2);
    // A route for some of the paths is put before the one that had them
    // all, with another upstream.
    let config = std::fs::read_to_string(&bed.proxy.config).unwrap();
    let route = format!(" cache\n reverse_proxy /aged/* :{}\n", other.port);
    let changed = config.replace(" cache\n", &route);
    assert_ne!(changed, config);
    std::fs::write(&bed.proxy.config, changed).unwrap();
    let (ok, said) = bed.proxy.cli(&["reload"]);
    assert!(ok, "{said}");
    // What was kept for the old route is not what the new one answers:
    // its upstream is asked, and its answer is kept for it.
    bed.get("/aged/60/page").await;
    bed.get("/aged/60/page").await;
    assert_eq!((other.answered(), bed.pages.answered()), (1, 2));
    // And the old route still has what was kept for it.
    bed.get("/said/max-age=60/page").await;
    assert_eq!((other.answered(), bed.pages.answered()), (1, 2));
    assert_eq!(bed.metric("porten_cache_responses ").await, 3);
}

#[tokio::test]
async fn a_change_made_behind_a_login_drops_what_is_kept_for_everybody() {
    // The hash comes from the command users are told to run.
    let hashed = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            "echo 's3cret' | {} hash-password",
            env!("CARGO_BIN_EXE_porten")
        ))
        .output()
        .unwrap();
    let hash = String::from_utf8(hashed.stdout).unwrap().trim().to_string();
    // Anybody may read, and who writes has to say who they are.
    let rules =
        format!(" cache\n @writes method POST PUT DELETE\n basic_auth @writes ada {hash}\n");
    let bed = bed("", &rules).await;
    let path = "/aged/60/item";
    bed.get(path).await;
    assert_eq!(bed.get(path).await.body, "answer 1 to GET /aged/60/item\n");
    // A write that is refused changes nothing.
    let refused = send(bed.request(reqwest::Method::POST, path), "a.test").await;
    assert_eq!(refused.status, 401);
    assert_eq!(bed.get(path).await.body, "answer 1 to GET /aged/60/item\n");
    // One that is let through does: the page is fetched again.
    let request = bed.request(reqwest::Method::POST, path);
    let written = send(request.basic_auth("ada", Some("s3cret")), "a.test").await;
    assert_eq!(written.body, "answer 2 to POST /aged/60/item\n");
    assert_eq!(bed.get(path).await.body, "answer 3 to GET /aged/60/item\n");
    assert_eq!(bed.get(path).await.body, "answer 3 to GET /aged/60/item\n");
}

#[tokio::test]
async fn a_kept_page_is_compressed_for_each_client_that_takes_it() {
    let bed = bed("", " cache\n compress\n").await;
    let asks = |takes: &'static str| {
        let request = bed.request(reqwest::Method::GET, "/sized/20000/page");
        async move {
            let request = request
                .header("Accept-Encoding", takes)
                .header("Host", "a.test");
            let response = request.send().await.unwrap();
            let coding = response.headers().get("content-encoding").cloned();
            let coding = coding
                .map(|c| c.to_str().unwrap().to_string())
                .unwrap_or_default();
            let body = response.bytes().await.unwrap();
            let plain = match coding.as_str() {
                "" => body.to_vec(),
                coding => decoded(coding, &body).unwrap(),
            };
            (coding, plain)
        }
    };
    let (coding, plain) = asks("identity").await;
    assert_eq!((coding.as_str(), plain.len()), ("", 20_000));
    // The page is asked for once for each coding it is kept in, and kept
    // compressed in it: a client is given it as it is kept.
    let mut kept = std::collections::HashMap::new();
    for takes in ["gzip", "zstd", "br", "identity", "gzip", "zstd", "br"] {
        let (coding, body) = asks(takes).await;
        assert_eq!(coding, if takes == "identity" { "" } else { takes });
        assert_eq!(body.len(), 20_000, "{takes}");
        assert!(body.ends_with(&plain[100..]), "{takes}");
        let first = kept.entry(takes).or_insert_with(|| body.clone());
        assert_eq!(*first, body, "{takes}: what is kept, not another answer");
    }
    assert_eq!(bed.pages.answered(), 4);
    // Three of the four, compressed, take next to nothing: the room they
    // take is a little more than the one that is not.
    let bytes = bed.metric("porten_cache_bytes ").await;
    assert!(bytes < 20_000 + 3 * 2_000, "{bytes}");
    // A client that takes several is given the one the proxy would
    // compress with, the page as kept for it.
    let (coding, body) = asks("gzip, deflate, br, zstd").await;
    assert_eq!((coding.as_str(), &body), ("zstd", &kept["zstd"]));
    assert_eq!(bed.pages.answered(), 4);
    // A part of it is those bytes of the page, as they are.
    let part = bed.request(reqwest::Method::GET, "/sized/20000/page");
    let part = part
        .header("Range", "bytes=100-199")
        .header("Accept-Encoding", "gzip");
    let part = part.header("Host", "a.test").send().await.unwrap();
    assert_eq!(part.status().as_u16(), 206);
    assert!(
        part.headers().get("content-encoding").is_none(),
        "{:?}",
        part.headers()
    );
    assert_eq!(part.bytes().await.unwrap(), plain[100..200]);
    // One asked for first has the page fetched as it is, and kept so.
    let part = bed.request(reqwest::Method::GET, "/sized/20000/other");
    let part = part
        .header("Range", "bytes=100-199")
        .header("Accept-Encoding", "gzip");
    let part = part.header("Host", "a.test").send().await.unwrap();
    assert_eq!(part.status().as_u16(), 206);
    assert!(part.headers().get("content-encoding").is_none());
    assert_eq!(part.bytes().await.unwrap(), plain[100..200]);
    let whole = bed.request(reqwest::Method::GET, "/sized/20000/other");
    let whole = whole.header("Accept-Encoding", "identity");
    let whole = whole.header("Host", "a.test").send().await.unwrap();
    assert!(whole.headers().get("content-encoding").is_none());
    assert_eq!(whole.bytes().await.unwrap().len(), 20_000);
    assert_eq!(bed.pages.answered(), 5);
}

#[tokio::test]
async fn a_page_kept_before_the_site_compressed_is_compressed_on_its_way_out() {
    let bed = bed("", " cache\n").await;
    let plain = bed.get("/sized/20000/page").await.body;
    assert_eq!(plain.len(), 20_000);
    let config = std::fs::read_to_string(&bed.proxy.config).unwrap();
    std::fs::write(
        &bed.proxy.config,
        config.replace(" cache\n", " cache\n compress\n"),
    )
    .unwrap();
    let (ok, said) = bed.proxy.cli(&["reload"]);
    assert!(ok, "{said}");
    // Kept as the upstream sent it, which says nothing of codings: it is
    // served from the cache, and compressed for the client that takes it.
    let request = bed.request(reqwest::Method::GET, "/sized/20000/page");
    let request = request.header("Accept-Encoding", "gzip");
    let response = request.header("Host", "a.test").send().await.unwrap();
    assert_eq!(response.headers()["content-encoding"], "gzip");
    let body = decoded("gzip", &response.bytes().await.unwrap()).unwrap();
    assert_eq!(body, plain.as_bytes());
    assert_eq!(bed.pages.answered(), 1);
}

#[tokio::test]
async fn what_is_compressed_to_be_kept_is_held_to_how_the_upstream_sent_it() {
    let bed = bed("", " cache\n compress\n").await;
    // A body that ends where the upstream closes, which compressed comes
    // in chunks: there is still no telling whether all of it came.
    for answers in 1..=2 {
        let request = bed.request(reqwest::Method::GET, "/closing/page");
        let request = request.header("Accept-Encoding", "gzip");
        let response = request.header("Host", "a.test").send().await.unwrap();
        assert_eq!(response.headers()["content-encoding"], "gzip");
        let body = decoded("gzip", &response.bytes().await.unwrap()).unwrap();
        let body = String::from_utf8(body).unwrap();
        assert!(body.starts_with(&format!("answer {answers} ")), "{body}");
    }
}

#[tokio::test]
async fn a_page_kept_compressed_keeps_its_weak_tag_when_the_upstream_says_it_has_not_changed() {
    let bed = bed("", " cache\n compress\n").await;
    let asks = || async {
        let request = bed.request(reqwest::Method::GET, "/tagged/max-age=1/page");
        let request = request.header("Accept-Encoding", "gzip");
        let response = request.header("Host", "a.test").send().await.unwrap();
        let tag = response.headers().get("etag").cloned();
        let tag = tag.map(|tag| tag.to_str().unwrap().to_string());
        let coding = response.headers().get("content-encoding").cloned();
        assert_eq!(coding.unwrap(), "gzip");
        let body = response.bytes().await.unwrap();
        (tag, decoded("gzip", &body).unwrap())
    };
    let first = asks().await;
    // Not the upstream's bytes, and so only weakly its tag.
    assert_eq!(first.0.as_deref(), Some("W/\"v1\""));
    tokio::time::sleep(Duration::from_millis(1200)).await;
    // Asked after, the upstream says it has not changed, with its tag:
    // which is still not that of the bytes kept.
    assert_eq!(asks().await, first);
    assert_eq!(bed.pages.answered(), 2);
    assert!(bed.pages.last_asked().contains("W/\"v1\""));
    assert_eq!(asks().await, first);
    assert_eq!(bed.pages.answered(), 2);
}

#[tokio::test]
async fn a_request_that_may_change_a_page_drops_what_is_kept_of_it() {
    let bed = bed("", " cache\n").await;
    let path = "/aged/60/item";
    assert_eq!(bed.get(path).await.body, "answer 1 to GET /aged/60/item\n");
    assert_eq!(bed.get(path).await.body, "answer 1 to GET /aged/60/item\n");
    // One that the upstream refuses changes nothing.
    send(
        bed.request(reqwest::Method::POST, "/status/500/item"),
        "a.test",
    )
    .await;
    bed.get("/status/404/gone").await;
    send(
        bed.request(reqwest::Method::DELETE, "/status/404/gone"),
        "a.test",
    )
    .await;
    let answers = bed.pages.answered();
    bed.get("/status/404/gone").await;
    assert_eq!(bed.pages.answered(), answers);
    // One that it takes does: the page is fetched again.
    for method in [
        reqwest::Method::POST,
        reqwest::Method::PUT,
        reqwest::Method::DELETE,
    ] {
        send(bed.request(method, path), "a.test").await;
        let answers = bed.pages.answered();
        let fetched = format!("answer {} to GET /aged/60/item\n", answers + 1);
        assert_eq!(bed.get(path).await.body, fetched);
        assert_eq!(bed.get(path).await.body, fetched);
    }
    // A question is none of those.
    send(bed.request(reqwest::Method::OPTIONS, path), "a.test").await;
    let answers = bed.pages.answered();
    bed.get(path).await;
    assert_eq!(bed.pages.answered(), answers);
}

#[tokio::test]
async fn the_cache_is_emptied_when_told_and_resized_by_a_reload() {
    let bed = bed("", " cache\n").await;
    for n in 0..5 {
        bed.get(&format!("/aged/60/{n}")).await;
    }
    assert_eq!(bed.metric("porten_cache_responses ").await, 5);
    let (ok, said) = bed.proxy.cli(&["purge"]);
    assert!(ok && said.contains("5 responses were dropped"), "{said}");
    assert_eq!(bed.metric("porten_cache_responses ").await, 0);
    assert_eq!(bed.metric("porten_cache_bytes ").await, 0);
    assert_eq!(
        bed.get("/aged/60/0").await.body,
        "answer 6 to GET /aged/60/0\n"
    );
    assert_eq!(
        bed.get("/aged/60/0").await.body,
        "answer 6 to GET /aged/60/0\n"
    );

    // A reload gives it another size, and keeps what it has.
    let config = std::fs::read_to_string(&bed.proxy.config).unwrap();
    let resized = config.replace(" grace_period 1\n", " grace_period 1\n cache_size 64MB\n");
    assert_ne!(resized, config);
    std::fs::write(&bed.proxy.config, resized).unwrap();
    let (ok, said) = bed.proxy.cli(&["reload"]);
    assert!(ok, "{said}");
    assert_eq!(
        bed.metric("porten_cache_size_bytes ").await,
        64 * 1024 * 1024
    );
    assert_eq!(
        bed.get("/aged/60/0").await.body,
        "answer 6 to GET /aged/60/0\n"
    );
}

#[tokio::test]
async fn nothing_is_emptied_where_no_site_keeps_anything() {
    let bed = bed("", "").await;
    let (ok, said) = bed.proxy.cli(&["purge"]);
    assert!(
        !ok && said.contains("no site of the running config has a cache"),
        "{said}"
    );
    bed.get("/aged/60/page").await;
    assert_eq!(
        bed.get("/aged/60/page").await.body,
        "answer 2 to GET /aged/60/page\n"
    );
}

/// A request whose answer is over before the page has come: one for the
/// head alone, for a part of the page, or that has the page and asks
/// whether it changed. Where the page is not kept, such a request is
/// passed on as it is, and the page is fetched for the cache by the first
/// that asks for all of it.
#[tokio::test]
async fn a_request_that_wants_less_than_the_page_has_it_kept() {
    let bed = bed("", " cache\n").await;
    // One client for all of it: its connection has to be good for the next
    // request each time.
    let staying = client();
    let asks = |method: reqwest::Method, path: &str, with: Option<(&'static str, &'static str)>| {
        let url = format!("http://127.0.0.1:{}{path}", bed.port);
        let request = staying.request(method, url);
        let request = match with {
            Some((name, value)) => request.header(name, value),
            None => request,
        };
        async move { send(request, "a.test").await }
    };
    let (head, get) = (reqwest::Method::HEAD, reqwest::Method::GET);
    let asked = || bed.pages.last_asked().to_ascii_lowercase();

    // A request for the head, for a part, or from a client that has the
    // page has the whole page fetched, which is not what it asked, and is
    // answered as it asked. The page comes a moment after its head, and is
    // kept all the same.
    let reply = asks(head.clone(), "/late/a", None).await;
    assert_eq!((reply.status, reply.body.as_str()), (200, ""));
    assert!(asked().starts_with("get /late/a "));
    let reply = asks(get.clone(), "/late/b", Some(("Range", "bytes=0-5"))).await;
    assert_eq!((reply.status, reply.body.as_str()), (206, "answer"));
    assert!(asked().starts_with("get /late/b ") && !asked().contains("range:"));
    let reply = asks(get.clone(), "/late/c", Some(("If-None-Match", "\"v1\""))).await;
    assert_eq!(reply.status, 304);
    assert!(!asked().contains("if-none-match"));
    assert_eq!(bed.pages.answered(), 3);
    eventually("the pages kept", || async {
        bed.metric("porten_cache_responses ").await == 3
    })
    .await;
    for (n, path) in ["/late/a", "/late/b", "/late/c"].into_iter().enumerate() {
        let page = asks(get.clone(), path, None).await;
        assert_eq!(page.body, format!("answer {} to GET {path}\n", n + 1));
        assert_eq!(asks(head.clone(), path, None).await.status, 200);
        let part = asks(get.clone(), path, Some(("Range", "bytes=0-5"))).await;
        assert_eq!((part.status, part.body.as_str()), (206, "answer"));
        let has_it = asks(get.clone(), path, Some(("If-None-Match", "\"v1\""))).await;
        assert_eq!(has_it.status, 304);
    }
    assert_eq!(bed.pages.answered(), 3);

    // A page past its time is asked after for a client that has it, with
    // what the cache has of it, and the client told that it has not
    // changed (nginx's `proxy_cache_revalidate`); and for a HEAD.
    let path = "/tagged/max-age=1/page";
    let reply = asks(get.clone(), path, None).await;
    assert_eq!(reply.body, format!("answer 4 to GET {path}\n"));
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let reply = asks(get.clone(), path, Some(("If-None-Match", "\"v1\""))).await;
    assert_eq!(reply.status, 304);
    assert!(asked().starts_with("get ") && asked().contains("if-none-match: \"v1\""));
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let reply = asks(head.clone(), path, None).await;
    assert_eq!((reply.status, reply.body.as_str()), (200, ""));
    assert!(asked().starts_with("get ") && asked().contains("if-none-match: \"v1\""));
    assert_eq!(bed.pages.answered(), 6);
    let reply = asks(get.clone(), path, None).await;
    assert_eq!(reply.body, format!("answer 4 to GET {path}\n"));
    assert_eq!(bed.pages.answered(), 6);
}

#[tokio::test]
async fn a_page_is_kept_when_the_client_that_asked_for_it_leaves_before_its_end() {
    let bed = bed("", " cache\n").await;
    for (n, path) in ["/late/sized", "/pieces/200000/unsized"]
        .into_iter()
        .enumerate()
    {
        let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", bed.port))
            .await
            .unwrap();
        let ask = format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n");
        conn.write_all(ask.as_bytes()).await.unwrap();
        let mut head = [0; 12];
        conn.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"HTTP/1.1 200");
        drop(conn);
        eventually("the page kept", || async {
            bed.metric("porten_cache_responses ").await > 0
        })
        .await;
        let reply = bed.get(path).await;
        assert!(reply.body.starts_with("answer "), "{path}");
        bed.has_counted("hit", n as u64 + 1).await;
        assert_eq!(bed.pages.answered(), n + 1, "{path}");
        bed.proxy.cli(&["purge"]);
    }
}

#[tokio::test]
async fn a_part_beyond_the_largest_page_kept_is_asked_for_as_it_is() {
    let bed = bed("", " cache {\n  max_size 2KB\n }\n").await;
    let part = bed.request(reqwest::Method::GET, "/sized/5000/page");
    send(part.header("Range", "bytes=3000-3009"), "a.test").await;
    let asked = bed.pages.last_asked().to_ascii_lowercase();
    assert!(asked.contains("range: bytes=3000-3009"), "{asked}");
    // One that starts within it is not: the page may be one that is kept.
    let part = bed.request(reqwest::Method::GET, "/sized/1000/page");
    let part = send(part.header("Range", "bytes=10-19"), "a.test").await;
    assert_eq!((part.status, part.body.len()), (206, 10));
    assert!(
        !bed.pages
            .last_asked()
            .to_ascii_lowercase()
            .contains("range:")
    );
    assert_eq!(bed.get("/sized/1000/page").await.body.len(), 1000);
    assert_eq!(bed.pages.answered(), 2);
    // So is one for the end of a page, wherever that is, as nginx has it,
    // and the unit is written in any case.
    for (path, range) in [
        ("/sized/1000/end", "bytes=-10"),
        ("/sized/5000/other", "Bytes=3000-3009"),
    ] {
        let part = bed.request(reqwest::Method::GET, path);
        send(part.header("Range", range), "a.test").await;
        let asked = bed.pages.last_asked().to_ascii_lowercase();
        let range = range.to_ascii_lowercase();
        assert!(asked.contains(&format!("range: {range}")), "{asked}");
    }
    assert_eq!(bed.pages.answered(), 4);
}

/// A request over HTTP/2 without TLS: the status and the body, which ends.
async fn over_http2(port: u16, method: &str, path: &str, said: &[(&str, &str)]) -> (u16, Vec<u8>) {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let mut client = client.ready().await.unwrap();
    let mut request = http::Request::builder()
        .method(method)
        .uri(format!("http://a.test{path}"));
    for (name, value) in said {
        request = request.header(*name, *value);
    }
    let (response, _) = client
        .send_request(request.body(()).unwrap(), true)
        .unwrap();
    let wait = Duration::from_secs(5);
    let response = tokio::time::timeout(wait, response).await.unwrap().unwrap();
    let status = response.status().as_u16();
    let mut body = response.into_body();
    let mut all = Vec::new();
    let read = async {
        while let Some(piece) = body.data().await {
            let piece = piece.unwrap();
            body.flow_control().release_capacity(piece.len()).unwrap();
            all.extend_from_slice(&piece);
        }
    };
    tokio::time::timeout(wait, read).await.unwrap();
    (status, all)
}

/// An answer that can have no body has none over HTTP/2 either where the
/// page it is for is not kept, though the cache fetched the page for it.
#[tokio::test]
async fn an_answer_without_a_body_has_none_over_http2_where_its_page_is_not_kept() {
    let bed = bed("", " cache\n").await;
    let (status, body) = over_http2(bed.port, "HEAD", "/said/no-store/page", &[]).await;
    assert_eq!((status, body.len()), (200, 0));
    let asked = bed.pages.last_asked();
    assert!(asked.starts_with("GET /said/no-store/page "), "{asked}");
    let said = [("if-none-match", "\"v1\"")];
    let (status, body) = over_http2(bed.port, "GET", "/tagged/no-store/page", &said).await;
    assert_eq!((status, body.len()), (304, 0));
    let (status, body) = over_http2(bed.port, "GET", "/said/no-store/page", &[]).await;
    assert_eq!(status, 200);
    assert!(body.starts_with(b"answer 3 to GET"), "{body:?}");
}

/// A page that turns out larger than is kept, fetched for a client that
/// asked for its head alone, is fetched no further: nobody would read the
/// rest, which may never end.
#[tokio::test]
async fn a_page_too_large_to_keep_is_not_fetched_on_for_a_client_that_has_its_head() {
    let bed = bed("", " cache {\n  max_size 2KB\n }\n").await;
    let head = send(
        bed.request(reqwest::Method::HEAD, "/endless/page"),
        "a.test",
    )
    .await;
    assert_eq!((head.status, head.body.as_str()), (200, ""));
    let asked = bed.pages.last_asked();
    assert!(asked.starts_with("GET /endless/page "), "{asked}");
    eventually("the fetch to be cut off", || async { bed.pages.cut() == 1 }).await;
    // Not as a failure.
    let log = bed.proxy.log();
    assert!(!log.contains("nobody reads"), "{log}");
    // It is not kept, and the next one is passed on as it is.
    let head = send(
        bed.request(reqwest::Method::HEAD, "/endless/page"),
        "a.test",
    )
    .await;
    assert_eq!(head.status, 200);
    let asked = bed.pages.last_asked();
    assert!(asked.starts_with("HEAD /endless/page "), "{asked}");
}

/// The body of a chunked answer as it came, or `None` where it is cut
/// short.
fn dechunked(raw: &[u8]) -> Option<Vec<u8>> {
    let mut rest = &raw[raw.windows(4).position(|w| w == b"\r\n\r\n")? + 4..];
    let mut body = Vec::new();
    loop {
        let line = rest.windows(2).position(|w| w == b"\r\n")?;
        let size = std::str::from_utf8(&rest[..line]).ok()?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        rest = &rest[line + 2..];
        if size == 0 {
            return Some(body);
        }
        body.extend_from_slice(rest.get(..size)?);
        rest = rest.get(size + 2..)?;
    }
}

/// A client slower than the upstream has all of a page larger than is kept
/// that does not say how large it is, as it would without the cache:
/// what has come is held for it.
#[tokio::test]
async fn a_slow_client_has_all_of_a_page_larger_than_is_kept() {
    let bed = bed("", " cache {\n  max_size 64KB\n }\n").await;
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", bed.port))
        .await
        .unwrap();
    let asked = "GET /pieces/6000000/big HTTP/1.1\r\nHost: a.test\r\nX-Piece: 65536\r\n\
                 Connection: close\r\n\r\n";
    conn.write_all(asked.as_bytes()).await.unwrap();
    // 16 KB every 2 ms at most: 8 MB a second, slower than the upstream.
    let (mut raw, mut buf) = (Vec::new(), vec![0; 16 * 1024]);
    let read = async {
        loop {
            match conn.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => raw.extend_from_slice(&buf[..n]),
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), read)
        .await
        .unwrap();
    let head = String::from_utf8_lossy(&raw[..raw.len().min(200)]).to_string();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let body = dechunked(&raw).unwrap_or_else(|| panic!("cut short at {} bytes", raw.len()));
    assert_eq!(body.len(), 6_000_000);
}

/// A page that turned out larger than is kept, and does not say how large
/// it is, is not fetched for the cache again until it has been seen to fit,
/// as Pingora has it.
#[tokio::test]
async fn a_page_once_too_large_to_keep_is_kept_again_once_it_fits() {
    let bed = bed("", " cache {\n  max_size 2KB\n }\n").await;
    let asks = |length: &'static str| {
        let request = bed.request(reqwest::Method::GET, "/pieces/100/page");
        send(request.header("X-Length", length), "a.test")
    };
    assert_eq!(asks("5000").await.body.len(), 5000);
    eventually("a miss", || async { bed.counted("miss").await == 1 }).await;
    assert_eq!(asks("5000").await.body.len(), 5000);
    assert_eq!(asks("100").await.body.len(), 100);
    eventually("two passed on", || async { bed.counted("pass").await == 2 }).await;
    assert_eq!(bed.counted("miss").await, 1);
    // The last one fit: the next is kept.
    assert_eq!(asks("100").await.body.len(), 100);
    eventually("a miss", || async { bed.counted("miss").await == 2 }).await;
    assert_eq!(asks("100").await.body.len(), 100);
    assert_eq!(bed.pages.answered(), 4);
}
