//! Not a test: the traffic that the optimised build is trained with.
//!
//! The binary in the image is built twice (`tools/optimised-build.sh`).
//! The first build counts what it does while it runs: how often each
//! function is called and which way each branch goes. The second is built
//! with those counts in hand, so that the compiler lays out and inlines for
//! what the proxy really does, and not for what it can only guess. This is
//! what runs in between: every kind of traffic that a proxy in front of a
//! site sees, since only what is done here counts as worth being fast.
//!
//! ```sh
//! PORTEN_TRAIN=path/to/the/counting/porten cargo test --test train -- --ignored
//! ```
//!
//! Without `PORTEN_TRAIN` the same traffic goes through the build under
//! test, which says whether the training itself still works.
//!
//! The kinds are those of `bench/measure.py` and WebSockets over TLS, a
//! quarter of what passes in messages, with what a site commonly
//! has switched on: a log line per request, compression, files, a limit on
//! requests and `protect`. Measured against a build trained on one kind
//! alone, 2026-11-24: that one kept its whole gain there and half or less
//! of it everywhere else. So a kind of traffic that matters and is missing
//! here is traffic that the image is not built for.

mod common;

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use common::*;
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_tungstenite::tungstenite::Message;

/// What a browser sends along with every request.
const BROWSER: [(&str, &str); 5] = [
    (
        "accept",
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    ),
    ("accept-language", "en-US,en;q=0.9"),
    (
        "user-agent",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    ),
    ("referer", "https://tls.test/"),
    ("cookie", "session=3f9a1c57e2b84d06; theme=dark; seen=1"),
];
/// What it takes compressed: Chrome and Firefox, then Safari.
const MOST: &str = "gzip, deflate, br, zstd";
const SOME: &str = "gzip, deflate, br";

const WORDS: [&str; 48] = [
    "the", "of", "and", "to", "in", "is", "that", "for", "it", "as", "was", "with", "be", "by",
    "on", "not", "this", "are", "or", "from", "at", "which", "but", "have", "an", "they", "you",
    "were", "their", "one", "all", "we", "can", "has", "there", "been", "house", "water", "garden",
    "river", "morning", "window", "letter", "market", "village", "mountain", "harbour", "kitchen",
];

/// Words in an order that is the same every time, so that one training is
/// like the next.
struct Text(u64);

impl Text {
    fn word(&mut self) -> &'static str {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        WORDS[(self.0 >> 33) as usize % WORDS.len()]
    }

    fn sentence(&mut self) -> String {
        let words: Vec<&str> = (0..12).map(|_| self.word()).collect();
        format!("{}.", words.join(" "))
    }

    /// A page of text of about `size` bytes.
    fn page(&mut self, size: usize) -> String {
        let mut page = String::from(
            "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>A page of text</title>\n</head>\n<body>\n",
        );
        while page.len() < size {
            let heading = self.sentence();
            page.push_str(&format!("<section>\n<h2>{heading}</h2>\n"));
            for _ in 0..3 {
                let text: Vec<String> = (0..4).map(|_| self.sentence()).collect();
                let text = text.join(" ");
                page.push_str(&format!(
                    "<p class=\"text\">{text} <a href=\"/more\">More</a></p>\n"
                ));
            }
            page.push_str("</section>\n");
        }
        page + "</body>\n</html>\n"
    }

    /// What an application posts: records as JSON, about `size` bytes.
    fn records(&mut self, size: usize) -> String {
        let mut records = Vec::new();
        let mut length = 0;
        while length < size {
            let (id, name, note) = (self.0 >> 40, self.word(), self.sentence());
            let record = format!(
                "{{\"id\": {id}, \"name\": \"{name} {}\", \"email\": \"{name}.{}@example.com\", \
                 \"active\": true, \"tags\": [\"{}\", \"{}\"], \"note\": \"{note} {}\"}}",
                self.word(),
                self.word(),
                self.word(),
                self.word(),
                self.sentence()
            );
            length += record.len() + 2;
            records.push(record);
        }
        format!("{{\"records\": [{}]}}", records.join(", "))
    }
}

/// The application behind the proxy: it keeps its connections, as one
/// does, and answers with a few bytes, with `page` or to an upload.
async fn backend(page: Arc<String>) -> u16 {
    let port = free_port();
    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((connection, _)) = listener.accept().await else {
                return;
            };
            let _ = connection.set_nodelay(true);
            tokio::spawn(answer(connection, page.clone()));
        }
    });
    port
}

async fn answer(mut connection: TcpStream, page: Arc<String>) {
    let mut seen: Vec<u8> = Vec::with_capacity(32 * 1024);
    let mut buffer = vec![0u8; 32 * 1024];
    let position = |seen: &[u8], what: &[u8]| seen.windows(what.len()).position(|w| w == what);
    loop {
        let head = loop {
            if let Some(at) = position(&seen, b"\r\n\r\n") {
                break at + 4;
            }
            match connection.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(n) => seen.extend_from_slice(&buffer[..n]),
            }
        };
        let text = String::from_utf8_lossy(&seen[..head]).to_ascii_lowercase();
        let path = text.split(' ').nth(1).unwrap_or("/").to_string();
        let length = text
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .and_then(|value| value.trim().parse::<usize>().ok());
        let chunked = text.contains("transfer-encoding: chunked");
        // The body, by its length or to the chunk that ends it.
        let whole = loop {
            match length {
                Some(length) if seen.len() >= head + length => break head + length,
                None if !chunked => break head,
                None if seen[head..].ends_with(b"0\r\n\r\n") => break seen.len(),
                _ => {}
            }
            match connection.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(n) => seen.extend_from_slice(&buffer[..n]),
            }
        };
        seen.drain(..whole);
        let (kind, body) = match path.as_str() {
            "/page.html" => ("text/html; charset=utf-8", page.as_bytes()),
            "/upload" => ("text/plain", &b"ok\n"[..]),
            _ => ("text/plain", &b"hello\n"[..]),
        };
        let mut reply = format!(
            "HTTP/1.1 200 OK\r\nServer: app\r\nDate: Tue, 24 Nov 2026 10:00:00 GMT\r\n\
             Content-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-cache\r\n\r\n",
            body.len()
        )
        .into_bytes();
        reply.extend_from_slice(body);
        if connection.write_all(&reply).await.is_err() {
            return;
        }
    }
}

/// What an application says over a WebSocket: for every message of a
/// client it has three of its own, as one that passes on what others said
/// does. Two are short, and every eighth time one is a few kilobytes.
async fn socket_backend(mut text: Text) -> u16 {
    let port = free_port();
    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let news: Arc<[String; 3]> = Arc::new([
        format!(
            "{{\"event\":\"message\",\"from\":\"{}\",\"text\":\"{}\"}}",
            text.word(),
            text.sentence()
        ),
        format!(
            "{{\"event\":\"presence\",\"users\":[\"{}\",\"{}\",\"{}\"],\"note\":\"{} {}\"}}",
            text.word(),
            text.word(),
            text.word(),
            text.sentence(),
            text.sentence()
        ),
        text.records(3 * 1024),
    ]);
    tokio::spawn(async move {
        loop {
            let Ok((connection, _)) = listener.accept().await else {
                return;
            };
            let _ = connection.set_nodelay(true);
            let news = news.clone();
            tokio::spawn(async move {
                let Ok(socket) = tokio_tungstenite::accept_async(connection).await else {
                    return;
                };
                let (mut say, mut hear) = socket.split();
                let mut heard = 0usize;
                while let Some(Ok(message)) = hear.next().await {
                    if !message.is_text() {
                        continue;
                    }
                    heard += 1;
                    let third = if heard.is_multiple_of(8) {
                        &news[2]
                    } else {
                        &news[0]
                    };
                    for said in [&news[0], &news[1], third] {
                        if say.send(Message::text(said.clone())).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    port
}

/// A request, and what its answer has to be like.
#[derive(Clone)]
struct Ask {
    url: String,
    takes: &'static str,
    body: Option<Bytes>,
    /// The fewest bytes a right answer has.
    least: usize,
}

impl Ask {
    fn get(url: String, least: usize) -> Ask {
        let (takes, body) = (MOST, None);
        Ask {
            url,
            takes,
            body,
            least,
        }
    }

    fn post(url: String, body: &Bytes) -> Ask {
        let (takes, body) = (MOST, Some(body.clone()));
        Ask {
            url,
            takes,
            body,
            least: 3,
        }
    }

    fn taking(mut self, takes: &'static str) -> Ask {
        self.takes = takes;
        self
    }

    fn check(&self, status: u16, length: usize) {
        assert_eq!(status, 200, "{}", self.url);
        assert!(length >= self.least, "{}: {length} bytes", self.url);
    }

    /// Over HTTP/1.1 or HTTP/2, whichever `client` speaks.
    async fn send(&self, client: &reqwest::Client) {
        let mut request = match &self.body {
            Some(body) => client
                .post(&self.url)
                .header("content-type", "application/json")
                .body(body.clone()),
            None => client.get(&self.url),
        };
        for (name, value) in BROWSER {
            request = request.header(name, value);
        }
        let request = request.header("accept-encoding", self.takes);
        let reply = request.send().await.expect("an answer");
        let status = reply.status().as_u16();
        self.check(status, reply.bytes().await.expect("a whole answer").len());
    }

    /// Over HTTP/3.
    async fn send3(&self, connection: &mut Http3) {
        let mut request = match &self.body {
            Some(body) => http::Request::post(&self.url)
                .header("content-type", "application/json")
                .header("content-length", body.len()),
            None => http::Request::get(&self.url),
        };
        for (name, value) in BROWSER {
            request = request.header(name, value);
        }
        let request = request.header("accept-encoding", self.takes);
        let request = request.body(()).unwrap();
        let mut stream = connection.send_request(request).await.expect("a stream");
        if let Some(body) = &self.body {
            stream.send_data(body.clone()).await.expect("a body sent");
        }
        stream.finish().await.expect("a request sent");
        let head = stream.recv_response().await.expect("an answer");
        let mut length = 0;
        while let Some(chunk) = stream.recv_data().await.expect("a whole answer") {
            length += chunk.remaining();
        }
        self.check(head.status().as_u16(), length);
    }
}

type Http3 = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// Where the proxy is, and how a client comes to believe it.
#[derive(Clone)]
struct Proxied {
    http: u16,
    https: u16,
    root: Arc<String>,
}

impl Proxied {
    /// A client for HTTP/1.1 alone, or for HTTP/2 where the proxy offers
    /// it. Every client has connections of its own, and begins without any.
    fn client(&self, http1: bool) -> reqwest::Client {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(60));
        for host in ["tls.test", "guarded.test"] {
            client = client.resolve(host, ([127, 0, 0, 1], self.https).into());
        }
        client = client.resolve("plain.test", ([127, 0, 0, 1], self.http).into());
        if http1 {
            client = client.http1_only();
        }
        client.build().unwrap()
    }

    /// A new connection over QUIC, with a handshake.
    async fn http3(&self) -> Http3 {
        let mut roots = rustls::RootCertStore::empty();
        let root = CertificateDer::from_pem_slice(self.root.as_bytes()).unwrap();
        roots.add(root).unwrap();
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
        let to = ([127, 0, 0, 1], self.https).into();
        let connecting = endpoint.connect(to, "tls.test").unwrap();
        let quic = connecting.await.expect("a QUIC connection");
        let connection = h3_quinn::Connection::new(quic);
        let (mut driver, sender) = h3::client::new(connection).await.unwrap();
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        sender
    }

    /// `ask`, `times` over on each of `streams` requests at once on each of
    /// `connections`, over HTTP/1.1 (one request at once is all it has) or
    /// HTTP/2.
    async fn over_tcp(
        &self,
        http1: bool,
        connections: usize,
        streams: usize,
        times: usize,
        ask: &Ask,
    ) {
        // With HTTP/1.1 a client opens a connection for each request that
        // is under way; with HTTP/2 it puts them all on one.
        let clients = if http1 { 1 } else { connections };
        let streams = if http1 { connections } else { streams };
        let mut all = JoinSet::new();
        for _ in 0..clients {
            let client = self.client(http1);
            if !http1 {
                // So that the connection is there: a client asked for ten
                // things at once before it has one opens ten, and drops
                // nine when the first turns out to speak HTTP/2.
                ask.send(&client).await;
            }
            for _ in 0..streams {
                let (client, ask) = (client.clone(), ask.clone());
                all.spawn(async move {
                    for _ in 0..times {
                        ask.send(&client).await;
                    }
                });
            }
        }
        finish(all).await;
    }

    /// The same over HTTP/3.
    async fn over_quic(&self, connections: usize, streams: usize, times: usize, ask: &Ask) {
        let mut all = JoinSet::new();
        for _ in 0..connections {
            let connection = self.http3().await;
            for _ in 0..streams {
                let (mut connection, ask) = (connection.clone(), ask.clone());
                all.spawn(async move {
                    for _ in 0..times {
                        ask.send3(&mut connection).await;
                    }
                });
            }
        }
        finish(all).await;
    }

    /// A WebSocket over TLS, opened as a browser opens one.
    async fn socket(
        &self,
    ) -> tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>> {
        let mut roots = rustls::RootCertStore::empty();
        let root = CertificateDer::from_pem_slice(self.root.as_bytes()).unwrap();
        roots.add(root).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tcp = TcpStream::connect(("127.0.0.1", self.https)).await;
        let tcp = tcp.expect("a connection");
        let _ = tcp.set_nodelay(true);
        let name = rustls::pki_types::ServerName::try_from("tls.test").unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
        let stream = connector.connect(name, tcp).await.expect("a handshake");
        let mut request = http::Request::get(format!("wss://tls.test:{}/socket/feed", self.https));
        for (name, value) in BROWSER {
            request = request.header(name, value);
        }
        let request = request
            .header("host", "tls.test")
            .header("origin", "https://tls.test")
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .body(())
            .unwrap();
        let (socket, _) = tokio_tungstenite::client_async(request, stream)
            .await
            .expect("an upgrade");
        socket
    }

    /// WebSockets over TLS that stay open: on each of `sockets`, `times`
    /// over, the client says something short and hears three things back.
    async fn over_websockets(&self, sockets: usize, times: usize) {
        let mut all = JoinSet::new();
        for user in 0..sockets {
            let proxied = self.clone();
            all.spawn(async move {
                let mut socket = proxied.socket().await;
                for n in 0..times {
                    let said = format!(
                        "{{\"action\":\"send\",\"room\":\"lobby\",\"id\":{n},\"user\":{user},\"text\":\"on my way, back in ten\"}}"
                    );
                    socket.send(Message::text(said)).await.expect("sent");
                    let mut heard = 0;
                    while heard < 3 {
                        match socket.next().await.expect("an answer").expect("a message") {
                            Message::Text(text) => {
                                assert!(text.len() > 40, "{text}");
                                heard += 1;
                            }
                            other => assert!(!other.is_close(), "closed"),
                        }
                    }
                }
                let _ = socket.close(None).await;
            });
        }
        finish(all).await;
    }

    /// WebSockets that are opened, used once and closed, `times` over by
    /// each of `clients`: the handshake and the upgrade are most of it.
    async fn over_new_websockets(&self, clients: usize, times: usize) {
        let mut all = JoinSet::new();
        for _ in 0..clients {
            let proxied = self.clone();
            all.spawn(async move {
                for _ in 0..times {
                    let mut socket = proxied.socket().await;
                    socket
                        .send(Message::text("{\"action\":\"hello\"}"))
                        .await
                        .expect("sent");
                    let heard = socket.next().await.expect("an answer").expect("a message");
                    assert!(heard.is_text());
                    let _ = socket.close(None).await;
                }
            });
        }
        finish(all).await;
    }

    /// `ask` on a connection of its own every time, `times` over by each of
    /// `clients`: the handshake is most of the work.
    async fn over_new_connections(&self, quic: bool, clients: usize, times: usize, ask: &Ask) {
        let mut all = JoinSet::new();
        for _ in 0..clients {
            let (proxied, ask) = (self.clone(), ask.clone());
            all.spawn(async move {
                for _ in 0..times {
                    match quic {
                        true => ask.send3(&mut proxied.http3().await).await,
                        false => ask.send(&proxied.client(false)).await,
                    }
                }
            });
        }
        finish(all).await;
    }
}

async fn finish(mut all: JoinSet<()>) {
    while let Some(done) = all.join_next().await {
        done.expect("the requests answered");
    }
}

/// Says how long a kind of traffic took, for whoever reads the build's log.
async fn timed(what: &str, traffic: impl Future<Output = ()>) {
    let started = Instant::now();
    traffic.await;
    eprintln!("{:6.1} s  {what}", started.elapsed().as_secs_f32());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "the training of the optimised build, not a test"]
async fn train() {
    let mut text = Text(1);
    let page = Arc::new(text.page(32 * 1024));
    let upload = Bytes::from(text.records(16 * 1024));
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("site")).unwrap();
    std::fs::write(dir.path().join("site/page.html"), page.as_bytes()).unwrap();
    std::fs::write(dir.path().join("site/app.css"), text.sentence().repeat(40)).unwrap();

    let app = backend(page.clone()).await;
    let sockets = socket_backend(Text(7)).await;
    let (http, https) = (free_port(), free_port());
    let binary = std::env::var_os("PORTEN_TRAIN").map(PathBuf::from);
    let binary = binary.unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_porten")));
    let mut proxy = Proxy::start_binary(
        binary,
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n http3\n log json\n}}\n\
             http://plain.test {{\n reverse_proxy 127.0.0.1:{app}\n}}\n\
             tls.test {{\n tls internal\n compress\n reverse_proxy 127.0.0.1:{app}\n \
             reverse_proxy /socket/* 127.0.0.1:{sockets}\n \
             file_server /static/* {{\n  root site\n }}\n}}\n\
             guarded.test {{\n tls internal\n compress\n rate_limit 100000000/h\n \
             protect {{\n  body on\n }}\n reverse_proxy 127.0.0.1:{app}\n}}\n"
        ),
        https,
        &[],
    );
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(ok, "{root}");
    let root = Arc::new(root);
    let to = Proxied { http, https, root };

    let short = |site: &str, port: u16| Ask::get(format!("{site}:{port}/"), 6);
    let plain = short("http://plain.test", http);
    let tls = short("https://tls.test", https);
    let guarded = short("https://guarded.test", https);
    // Compressed, the page is a third of itself; anything near its whole
    // length was not compressed.
    let pages = Ask::get(format!("https://tls.test:{https}/page.html"), 2_000);
    let file = Ask::get(format!("https://tls.test:{https}/static/page.html"), 2_000);
    let style = Ask::get(format!("https://tls.test:{https}/static/app.css"), 20);
    let up = Ask::post(format!("https://tls.test:{https}/upload"), &upload);
    let looked = Ask::post(format!("https://guarded.test:{https}/upload"), &upload);

    let started = Instant::now();
    // Short answers, which is what most requests get: each protocol with
    // requests one after another on a connection and with many at once.
    timed(
        "HTTP/1.1 without TLS",
        to.over_tcp(true, 8, 1, 2_500, &plain),
    )
    .await;
    timed("HTTP/1.1 over TLS", to.over_tcp(true, 8, 1, 2_500, &tls)).await;
    timed(
        "HTTP/2, one at a time",
        to.over_tcp(false, 8, 1, 1_250, &tls),
    )
    .await;
    timed("HTTP/2, ten at once", to.over_tcp(false, 4, 10, 750, &tls)).await;
    timed("HTTP/3, one at a time", to.over_quic(8, 1, 1_250, &tls)).await;
    timed("HTTP/3, ten at once", to.over_quic(4, 10, 750, &tls)).await;
    // A connection for every request.
    timed(
        "new connections over TCP",
        to.over_new_connections(false, 4, 250, &tls),
    )
    .await;
    timed(
        "new connections over QUIC",
        to.over_new_connections(true, 4, 250, &tls),
    )
    .await;
    // Pages compressed on the way, as most browsers take them and as the
    // others do; files from the disk.
    timed("pages, HTTP/2", to.over_tcp(false, 2, 10, 150, &pages)).await;
    timed(
        "pages, HTTP/2, gzip",
        to.over_tcp(false, 1, 10, 100, &pages.clone().taking(SOME)),
    )
    .await;
    timed("pages, HTTP/3", to.over_quic(2, 10, 100, &pages)).await;
    timed("files, HTTP/2", to.over_tcp(false, 2, 10, 100, &file)).await;
    timed(
        "small files, HTTP/2",
        to.over_tcp(false, 2, 10, 250, &style),
    )
    .await;
    timed("small files, HTTP/3", to.over_quic(2, 10, 150, &style)).await;
    // Uploads, passed on as they are and looked through.
    timed("uploads, HTTP/2", to.over_tcp(false, 2, 10, 250, &up)).await;
    timed("uploads, HTTP/1.1", to.over_tcp(true, 8, 1, 250, &up)).await;
    timed("uploads, HTTP/3", to.over_quic(2, 10, 150, &up)).await;
    timed(
        "a guarded site, HTTP/2",
        to.over_tcp(false, 2, 10, 400, &guarded),
    )
    .await;
    timed(
        "uploads to it, HTTP/2",
        to.over_tcp(false, 2, 10, 250, &looked),
    )
    .await;
    // WebSockets over TLS: a site that has them has many messages for
    // every request, so here they are a quarter of everything that
    // passes: 8,000 messages from clients and 24,000 to them on sockets
    // that stay open, and 400 sockets that are opened for one exchange.
    timed("WebSockets, messages", to.over_websockets(8, 1_000)).await;
    timed(
        "WebSockets, opened and closed",
        to.over_new_websockets(4, 100),
    )
    .await;
    eprintln!("{:6.1} s  in all", started.elapsed().as_secs_f32());

    // The counts are written when the proxy ends by itself.
    proxy.signal("TERM");
    assert!(
        proxy.wait_exit(Duration::from_secs(30)),
        "the proxy did not stop"
    );
    // An error in the log is traffic that went wrong, and a build trained
    // on that is built for the wrong thing.
    let log = proxy.log();
    let errors: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("\"level\":\"error\""))
        .collect();
    assert!(
        errors.is_empty(),
        "the proxy logged errors:\n{}",
        errors[..errors.len().min(5)].join("\n")
    );
}
