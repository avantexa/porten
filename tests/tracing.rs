//! Spans of requests, as a collector receives them over OTLP/HTTP.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Proxy, client, eventually, free_port, send};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// What the collector reads: opentelemetry-proto's messages, as far as they
// are written.

#[derive(Clone, PartialEq, prost::Message)]
struct Export {
    #[prost(message, repeated, tag = "1")]
    resource_spans: Vec<ResourceSpans>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ResourceSpans {
    #[prost(message, optional, tag = "1")]
    resource: Option<Resource>,
    #[prost(message, repeated, tag = "2")]
    scope_spans: Vec<ScopeSpans>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Resource {
    #[prost(message, repeated, tag = "1")]
    attributes: Vec<KeyValue>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ScopeSpans {
    #[prost(message, optional, tag = "1")]
    scope: Option<Scope>,
    #[prost(message, repeated, tag = "2")]
    spans: Vec<Span>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Scope {
    #[prost(string, tag = "1")]
    name: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Span {
    #[prost(bytes = "vec", tag = "1")]
    trace_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    span_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    parent_span_id: Vec<u8>,
    #[prost(string, tag = "5")]
    name: String,
    #[prost(int32, tag = "6")]
    kind: i32,
    #[prost(fixed64, tag = "7")]
    start: u64,
    #[prost(fixed64, tag = "8")]
    end: u64,
    #[prost(message, repeated, tag = "9")]
    attributes: Vec<KeyValue>,
    #[prost(message, repeated, tag = "13")]
    links: Vec<Link>,
    #[prost(message, optional, tag = "15")]
    status: Option<Status>,
    #[prost(fixed32, tag = "16")]
    flags: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Link {
    #[prost(bytes = "vec", tag = "1")]
    trace_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    span_id: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Status {
    #[prost(int32, tag = "3")]
    code: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct KeyValue {
    #[prost(string, tag = "1")]
    key: String,
    #[prost(message, optional, tag = "2")]
    value: Option<AnyValue>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct AnyValue {
    #[prost(string, optional, tag = "1")]
    text: Option<String>,
    #[prost(bool, optional, tag = "2")]
    boolean: Option<bool>,
    #[prost(int64, optional, tag = "3")]
    int: Option<i64>,
    #[prost(double, optional, tag = "4")]
    double: Option<f64>,
}

impl Span {
    fn attribute(&self, name: &str) -> String {
        let value = (self.attributes.iter())
            .find(|kv| kv.key == name)
            .and_then(|kv| kv.value.clone());
        match value {
            Some(AnyValue {
                text: Some(text), ..
            }) => text,
            Some(AnyValue { int: Some(n), .. }) => n.to_string(),
            Some(AnyValue {
                boolean: Some(yes), ..
            }) => yes.to_string(),
            Some(AnyValue {
                double: Some(n), ..
            }) => n.to_string(),
            _ => String::new(),
        }
    }

    fn failed(&self) -> bool {
        self.status.as_ref().is_some_and(|status| status.code == 2)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A collector that keeps what it is sent, with what each export said in
/// its headers; the first `refuse` exports it answers 503.
#[derive(Clone, Default)]
struct Collector {
    spans: Arc<Mutex<Vec<Span>>>,
    service: Arc<Mutex<Vec<String>>>,
    keys: Arc<Mutex<Vec<String>>>,
    refused: Arc<Mutex<u32>>,
}

impl Collector {
    async fn start(refuse: u32) -> (Collector, u16) {
        let collector = Collector::default();
        *collector.refused.lock().unwrap() = refuse;
        let port = free_port();
        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let kept = collector.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else {
                    return;
                };
                let kept = kept.clone();
                tokio::spawn(async move {
                    loop {
                        let mut all = Vec::new();
                        let mut buf = [0u8; 65536];
                        let end = loop {
                            if let Some(end) = all.windows(4).position(|w| w == b"\r\n\r\n") {
                                break end + 4;
                            }
                            match conn.read(&mut buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => all.extend_from_slice(&buf[..n]),
                            }
                        };
                        let head = String::from_utf8_lossy(&all[..end]).to_lowercase();
                        let length: usize = (head.lines())
                            .find_map(|line| line.strip_prefix("content-length: "))
                            .and_then(|n| n.trim().parse().ok())
                            .unwrap_or(0);
                        while all.len() < end + length {
                            match conn.read(&mut buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => all.extend_from_slice(&buf[..n]),
                            }
                        }
                        let refuse = {
                            let mut left = kept.refused.lock().unwrap();
                            let refuse = *left > 0;
                            *left = left.saturating_sub(1);
                            refuse
                        };
                        if refuse {
                            let answer = "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n";
                            let _ = conn.write_all(answer.as_bytes()).await;
                            continue;
                        }
                        assert!(head.starts_with("post /v1/traces "), "{head}");
                        assert!(
                            head.contains("content-type: application/x-protobuf"),
                            "{head}"
                        );
                        let key = (head.lines()).find_map(|line| line.strip_prefix("x-key: "));
                        kept.keys
                            .lock()
                            .unwrap()
                            .push(key.unwrap_or_default().to_string());
                        let export: Export =
                            prost::Message::decode(&all[end..end + length]).unwrap();
                        for resource in export.resource_spans {
                            let attributes = resource.resource.unwrap().attributes;
                            let name = attributes.iter().find(|kv| kv.key == "service.name");
                            let name = name
                                .and_then(|kv| kv.value.clone()?.text)
                                .unwrap_or_default();
                            kept.service.lock().unwrap().push(name);
                            for scope in resource.scope_spans {
                                assert_eq!(scope.scope.unwrap().name, "porten");
                                kept.spans.lock().unwrap().extend(scope.spans);
                            }
                        }
                        let _ = conn
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                });
            }
        });
        (collector, port)
    }

    /// The spans of a request and its tries in a trace, once there are
    /// `count` of them: not those of how a try's connection was made.
    async fn trace(&self, trace: &str, count: usize) -> Vec<Span> {
        self.spans_of(trace, count, false).await
    }

    /// All the spans of a trace, once there are `count` of them.
    async fn spans_of(&self, trace: &str, count: usize, internal: bool) -> Vec<Span> {
        let of = || -> Vec<Span> {
            let spans = self.spans.lock().unwrap();
            spans
                .iter()
                .filter(|span| hex(&span.trace_id) == trace && (internal || span.kind != 1))
                .cloned()
                .collect()
        };
        eventually("the spans of a trace", || {
            let got = of().len();
            async move { got >= count }
        })
        .await;
        let mut spans = of();
        spans.sort_by_key(|span| (span.kind != 2, span.start));
        spans
    }
}

/// An upstream that answers 200, `/fail` with 500, and keeps the trace
/// headers it was sent.
async fn upstream() -> (u16, Arc<Mutex<Vec<(String, String)>>>) {
    let port = free_port();
    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let heard = Arc::new(Mutex::new(Vec::new()));
    let kept = heard.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                return;
            };
            let kept = kept.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&head).to_lowercase();
                let header = |name: &str| {
                    (head.lines())
                        .find_map(|line| line.strip_prefix(&format!("{name}: ")))
                        .unwrap_or_default()
                        .to_string()
                };
                kept.lock()
                    .unwrap()
                    .push((header("traceparent"), header("tracestate")));
                let path = head.split(' ').nth(1).unwrap_or_default().to_string();
                if path == "/ws" {
                    // A WebSocket, open until its client leaves.
                    let upgraded = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
                    let _ = conn.write_all(upgraded.as_bytes()).await;
                    while let Ok(1..) = conn.read(&mut buf).await {}
                    return;
                }
                if path == "/fail" {
                    let _ = conn
                        .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: 6\r\nConnection: close\r\n\r\nstack\n")
                        .await;
                    return;
                }
                if path == "/early" {
                    // A hint, and nothing after it.
                    let _ = conn
                        .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n")
                        .await;
                    return;
                }
                let _ = conn
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n",
                    )
                    .await;
            });
        }
    });
    (port, heard)
}

/// An upstream over TLS that keeps its connections, and answers every
/// request on one with 200; it keeps the `traceparent` it was sent.
async fn tls_upstream() -> (u16, tempfile::TempPath, Arc<Mutex<Vec<String>>>) {
    let (trusted, certificate, key) = common::upstream_identity();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let port = free_port();
    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let heard = Arc::new(Mutex::new(Vec::new()));
    let kept = heard.clone();
    tokio::spawn(async move {
        loop {
            let Ok((conn, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, kept) = (acceptor.clone(), kept.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(conn).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                loop {
                    let mut head = Vec::new();
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    let head = String::from_utf8_lossy(&head).to_lowercase();
                    let said = (head.lines()).find_map(|line| line.strip_prefix("traceparent: "));
                    kept.lock()
                        .unwrap()
                        .push(said.unwrap_or_default().to_string());
                    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n";
                    if tls.write_all(answer).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, trusted, heard)
}

const THEIRS: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

async fn ask(http: u16, host: &str, path: &str, traceparent: Option<&str>) -> common::Reply {
    let mut request = client().get(format!("http://127.0.0.1:{http}{path}"));
    if let Some(traceparent) = traceparent {
        request = request
            .header("traceparent", traceparent)
            .header("tracestate", "vendor=secret");
    }
    send(request, host).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_is_a_span_and_each_try_at_an_upstream_one_under_it() {
    let (collector, at) = Collector::start(1).await;
    let (up, heard) = upstream().await;
    let http = free_port();
    let (dead, dead2) = (free_port(), free_port());
    let proxy = Proxy::start(
        &format!(
            "{{\n    http_port {http}\n    https_port {}\n    tracing http://127.0.0.1:{at} {{\n        service_name edge\n        header x-key k1\n    }}\n}}\n\
             http://traced.test {{\n    reverse_proxy /api/* 127.0.0.1:{up}\n    reverse_proxy /gone 127.0.0.1:{dead} 127.0.0.1:{dead2}\n    reverse_proxy /ws 127.0.0.1:{up}\n    reverse_proxy /early 127.0.0.1:{up}\n}}\n\
             http://quiet.test {{\n    tracing {{\n        sample 0\n    }}\n    reverse_proxy 127.0.0.1:{up}\n}}\n\
             http://off.test {{\n    tracing off\n    reverse_proxy 127.0.0.1:{up}\n}}\n",
            free_port()
        ),
        http,
    );

    // A client's own trace is not taken up: the request starts one, which
    // links to it, and the upstream hears of nothing else.
    assert_eq!(
        ask(http, "traced.test", "/api/items?id=7", Some(THEIRS))
            .await
            .status,
        200
    );
    let (traceparent, tracestate) = heard.lock().unwrap().pop().unwrap();
    assert_eq!(tracestate, "");
    let words: Vec<&str> = traceparent.split('-').collect();
    assert_eq!(
        (words.len(), words[0], words[3]),
        (4, "00", "01"),
        "{traceparent}"
    );
    assert_ne!(words[1], "4bf92f3577b34da6a3ce929d0e0e4736");
    let spans = collector.trace(words[1], 2).await;
    assert_eq!(spans.len(), 2);
    let (server, client) = (&spans[0], &spans[1]);
    assert_eq!((server.kind, server.name.as_str()), (2, "GET /api/*"));
    assert!(server.parent_span_id.is_empty());
    assert_eq!(server.links.len(), 1);
    assert_eq!(
        hex(&server.links[0].trace_id),
        "4bf92f3577b34da6a3ce929d0e0e4736"
    );
    assert_eq!(hex(&server.links[0].span_id), "00f067aa0ba902b7");
    assert_eq!(server.attribute("http.request.method"), "GET");
    assert_eq!(server.attribute("http.route"), "/api/*");
    assert_eq!(server.attribute("url.path"), "/api/items");
    assert_eq!(server.attribute("url.scheme"), "http");
    assert_eq!(server.attribute("server.address"), "traced.test");
    assert_eq!(server.attribute("client.address"), "127.0.0.1");
    assert_eq!(server.attribute("http.response.status_code"), "200");
    assert_eq!(server.attribute("network.protocol.version"), "1.1");
    assert!(!server.failed());
    // No query is sent anywhere.
    assert!(
        server
            .attributes
            .iter()
            .all(|kv| !format!("{kv:?}").contains("id=7"))
    );
    assert!(server.end >= server.start && server.start > 0);
    assert_eq!((client.kind, client.name.as_str()), (3, "GET"));
    assert_eq!(client.parent_span_id, server.span_id);
    // The upstream was told of the try, which is under the request.
    assert_eq!(hex(&client.span_id), words[2]);
    assert_eq!(client.attribute("server.address"), "127.0.0.1");
    assert_eq!(client.attribute("server.port"), up.to_string());
    assert_eq!(client.attribute("http.response.status_code"), "200");
    assert!(client.start >= server.start && client.end <= server.end);
    assert_eq!(*collector.service.lock().unwrap().first().unwrap(), "edge");
    assert!(collector.keys.lock().unwrap().iter().all(|key| key == "k1"));
    // The log says which trace a request was.
    let log = proxy.log();
    assert!(log.contains(&format!("trace_id={}", words[1])), "{log}");

    // Each try at an upstream is a span of its own.
    assert_eq!(ask(http, "traced.test", "/gone", None).await.status, 502);
    let server = {
        let mut found = None;
        eventually("the span of a failed request", || {
            let spans = collector.spans.lock().unwrap();
            found = spans.iter().find(|span| span.name == "GET /gone").cloned();
            let got = found.is_some();
            async move { got }
        })
        .await;
        found.unwrap()
    };
    let spans = collector.trace(&hex(&server.trace_id), 3).await;
    assert_eq!(spans.len(), 3);
    assert!(spans[0].failed());
    assert_eq!(spans[0].attribute("error.type"), "502");
    let ports: Vec<String> = spans[1..]
        .iter()
        .map(|span| span.attribute("server.port"))
        .collect();
    assert!(
        ports.contains(&dead.to_string()) && ports.contains(&dead2.to_string()),
        "{ports:?}"
    );
    assert!(
        spans[1..]
            .iter()
            .all(|span| span.failed() && !span.attribute("error.type").is_empty())
    );
    assert_eq!(spans[1].attribute("http.request.resend_count"), "");
    assert_eq!(spans[2].attribute("http.request.resend_count"), "1");

    // A WebSocket is traced to its handshake.
    let mut ws = tokio::net::TcpStream::connect(("127.0.0.1", http))
        .await
        .unwrap();
    let upgrade = "GET /ws HTTP/1.1\r\nHost: traced.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    ws.write_all(upgrade.as_bytes()).await.unwrap();
    let mut begun = [0u8; 12];
    ws.read_exact(&mut begun).await.unwrap();
    assert_eq!(&begun, b"HTTP/1.1 101");
    drop(ws);
    let named = |name: &'static str| {
        let collector = collector.clone();
        async move {
            let mut found = None;
            eventually(name, || {
                let spans = collector.spans.lock().unwrap();
                found = spans.iter().find(|span| span.name == name).cloned();
                let got = found.is_some();
                async move { got }
            })
            .await;
            found.unwrap()
        }
    };
    let server = named("GET /ws").await;
    assert_eq!(server.attribute("http.response.status_code"), "101");
    assert!(!server.failed());
    let spans = collector.trace(&hex(&server.trace_id), 2).await;
    assert_eq!(spans.len(), 2, "{spans:?}");
    assert_eq!(spans[1].attribute("http.response.status_code"), "101");
    assert!(!spans[1].failed());
    // Its line in the log, when it is over, says which trace it was.
    let ws_trace = format!("trace_id={}", hex(&server.trace_id));
    eventually("the line of the WebSocket", || {
        let found = proxy.log().contains(&ws_trace);
        async move { found }
    })
    .await;

    // A hint is not an answer: the try that said nothing after it failed.
    // The client hears the hint, and then of the failure as it can.
    let mut early = tokio::net::TcpStream::connect(("127.0.0.1", http))
        .await
        .unwrap();
    early
        .write_all(b"GET /early HTTP/1.1\r\nHost: traced.test\r\n\r\n")
        .await
        .unwrap();
    let heard_early = common::heard(&mut early, Duration::from_secs(5)).await;
    assert!(heard_early.starts_with("HTTP/1.1 103"), "{heard_early}");
    let server = named("GET /early").await;
    let spans = collector.trace(&hex(&server.trace_id), 2).await;
    assert_eq!(spans[1].attribute("http.response.status_code"), "");
    assert!(spans[1].failed());

    // What a client sends is kept short.
    let long = format!("/api/{}", "a".repeat(3000));
    assert_eq!(ask(http, "traced.test", &long, None).await.status, 200);
    let (traceparent, _) = heard.lock().unwrap().pop().unwrap();
    let words: Vec<&str> = traceparent.split('-').collect();
    let spans = collector.trace(words[1], 2).await;
    assert_eq!(spans[0].attribute("url.path"), long[..1024]);

    // A site that keeps none still tells its upstream of the trace.
    let before = collector.spans.lock().unwrap().len();
    assert_eq!(ask(http, "quiet.test", "/", None).await.status, 200);
    let (traceparent, _) = heard.lock().unwrap().pop().unwrap();
    assert!(
        traceparent.starts_with("00-") && traceparent.ends_with("-00"),
        "{traceparent}"
    );
    // And a site that is not traced passes on what it was told.
    assert_eq!(ask(http, "off.test", "/", Some(THEIRS)).await.status, 200);
    let (traceparent, tracestate) = heard.lock().unwrap().pop().unwrap();
    assert_eq!(
        (traceparent.as_str(), tracestate.as_str()),
        (THEIRS, "vendor=secret")
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(collector.spans.lock().unwrap().len(), before);
    drop(proxy);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_error_page_shows_the_trace_its_request_is_part_of() {
    let (collector, at) = Collector::start(0).await;
    let (up, heard) = upstream().await;
    let http = free_port();
    let dead = free_port();
    let dir = tempfile::tempdir().unwrap();
    let page = dir.path().join("error.html");
    std::fs::write(&page, "<p>{status}, reference {trace}.</p>\n").unwrap();
    let page = page.display();
    let files = dir.path().join("www");
    std::fs::create_dir(&files).unwrap();
    let files = files.display();
    let proxy = Proxy::start(
        &format!(
            "{{\n    http_port {http}\n    https_port {}\n    tracing http://127.0.0.1:{at}\n}}\n\
             http://traced.test {{\n    errors 404 5xx {page} {{\n        upstream\n    }}\n    \
             reverse_proxy /gone 127.0.0.1:{dead}\n    reverse_proxy /fail 127.0.0.1:{up}\n}}\n\
             http://down.test {{\n    maintenance {page}\n    reverse_proxy 127.0.0.1:{up}\n}}\n\
             http://files.test {{\n    errors 404 {page}\n    file_server {{\n        root {files}\n    }}\n}}\n\
             http://quiet.test {{\n    tracing {{\n        sample 0\n    }}\n    errors 5xx {page}\n    reverse_proxy 127.0.0.1:{dead}\n}}\n\
             http://off.test {{\n    tracing off\n    errors 5xx {page}\n    reverse_proxy 127.0.0.1:{dead}\n}}\n",
            free_port()
        ),
        http,
    );
    // What a page says its reference is.
    let reference = |reply: &common::Reply, status: u16| -> String {
        assert_eq!(reply.status, status, "{}", reply.body);
        let said = (reply.body.strip_prefix(&format!("<p>{status}, reference ")))
            .and_then(|rest| rest.strip_suffix(".</p>\n"));
        said.unwrap_or_else(|| panic!("{}", reply.body)).to_string()
    };
    let is_an_id = |id: &str| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit());

    // The proxy's own error: the trace whose spans the collector is sent.
    let gone = reference(&ask(http, "traced.test", "/gone", None).await, 502);
    assert!(is_an_id(&gone), "{gone}");
    let spans = collector.trace(&gone, 1).await;
    let server = &spans[0];
    assert_eq!(server.kind, 2);
    assert_eq!(server.attribute("http.response.status_code"), "502");
    // A request of its own has a trace of its own; a page for a path
    // there is nothing at shows it too.
    let nothing = reference(&ask(http, "traced.test", "/nothing", None).await, 404);
    assert!(is_an_id(&nothing) && nothing != gone, "{nothing}");
    collector.trace(&nothing, 1).await;
    // An upstream's error, answered with the page for a browser: the trace
    // the upstream was told it is part of.
    let browser = client()
        .get(format!("http://127.0.0.1:{http}/fail"))
        .header("Accept", "text/html");
    let failed = reference(&send(browser, "traced.test").await, 500);
    let (traceparent, _) = heard.lock().unwrap().pop().unwrap();
    assert_eq!(traceparent.split('-').nth(1), Some(failed.as_str()));
    collector.trace(&failed, 2).await;
    // A site down for maintenance, and a file that is not there.
    let (ok, said) = proxy.cli(&["maintenance", "on", "down.test"]);
    assert!(ok, "{said}");
    let down = reference(&ask(http, "down.test", "/", None).await, 503);
    collector.trace(&down, 1).await;
    let missing = reference(&ask(http, "files.test", "/missing.html", None).await, 404);
    collector.trace(&missing, 1).await;
    let all = [&gone, &nothing, &failed, &down, &missing];
    assert!(all.iter().all(|id| is_an_id(id)), "{all:?}");

    // A request whose trace is not kept is part of one all the same.
    let quiet = reference(&ask(http, "quiet.test", "/", None).await, 502);
    assert!(is_an_id(&quiet), "{quiet}");
    // Where the site is not traced, there is none to show.
    assert_eq!(reference(&ask(http, "off.test", "/", None).await, 502), "");
    // Nor is the trace that is not kept sent, later than the others.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let spans = collector.spans.lock().unwrap();
    assert!(!spans.iter().any(|span| hex(&span.trace_id) == quiet));
    drop(spans);
    drop(proxy);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_try_over_a_new_connection_says_how_it_was_made() {
    let (collector, at) = Collector::start(0).await;
    let (up, trusted, heard) = tls_upstream().await;
    let http = free_port();
    let trusted = trusted.to_str().unwrap().to_string();
    let proxy = Proxy::start_as_program(
        std::path::PathBuf::from(env!("CARGO_BIN_EXE_porten")),
        tempfile::tempdir().unwrap(),
        &format!(
            "{{\n    http_port {http}\n    https_port {}\n    tracing http://127.0.0.1:{at}\n}}\n\
             http://secure.test {{\n    reverse_proxy https://127.0.0.1:{up}\n}}\n",
            free_port()
        ),
        http,
        &[("SSL_CERT_FILE", &trusted)],
    );
    // The spans of the request the upstream heard last.
    let spans_of_last = async |count: usize| {
        let said = heard.lock().unwrap().last().cloned().unwrap();
        let trace = said.split('-').nth(1).unwrap().to_string();
        collector.spans_of(&trace, count, true).await
    };

    // The first request: a connection is made for it, and its TLS.
    assert_eq!(ask(http, "secure.test", "/", None).await.status, 200);
    let spans = spans_of_last(4).await;
    assert_eq!(spans.len(), 4);
    let try_at = spans.iter().find(|span| span.kind == 3).unwrap();
    assert_eq!(try_at.attribute("porten.connection.reused"), "false");
    assert_eq!(try_at.attribute("tls.protocol.version"), "1.3");
    assert_eq!(try_at.attribute("tls.cipher").get(..4), Some("TLS_"));
    let took = |name: &str| try_at.attribute(name).parse::<f64>().unwrap_or(-1.0);
    let (connect, handshake) = (
        took("porten.connect.duration"),
        took("porten.tls.handshake.duration"),
    );
    assert!(connect > 0.0 && connect < 1.0, "{connect}");
    assert!(handshake > 0.0 && handshake < 1.0, "{handshake}");
    let mut made: Vec<&Span> = spans.iter().filter(|span| span.kind == 1).collect();
    made.sort_by_key(|span| span.start);
    let names: Vec<&str> = made.iter().map(|span| span.name.as_str()).collect();
    assert_eq!(names, ["connect", "TLS handshake"]);
    for span in &made {
        assert_eq!(span.parent_span_id, try_at.span_id, "{}", span.name);
        assert!(
            span.start >= try_at.start && span.end <= try_at.end,
            "{}",
            span.name
        );
        assert!(
            span.attributes.is_empty() && !span.failed(),
            "{}",
            span.name
        );
    }
    // The handshake is after the connection was made, and as long as said.
    assert!(made[1].start >= made[0].end);
    let long = |span: &Span| (span.end - span.start) as f64 / 1e9;
    assert!((long(made[0]) - connect).abs() < 1e-6, "{}", long(made[0]));
    assert!(
        (long(made[1]) - handshake).abs() < 1e-6,
        "{}",
        long(made[1])
    );

    // A request later goes over the connection the first was given, which
    // has nothing more to say of how it was made.
    let mut reused = None;
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(ask(http, "secure.test", "/", None).await.status, 200);
        let spans = spans_of_last(2).await;
        let try_at = spans.iter().find(|span| span.kind == 3).unwrap();
        if try_at.attribute("porten.connection.reused") == "true" {
            reused = Some(spans);
            break;
        }
    }
    let spans = reused.expect("a request that went over a connection made before");
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let trace = hex(&spans[0].trace_id);
    let spans = collector.spans_of(&trace, 2, true).await;
    assert_eq!(spans.len(), 2);
    let try_at = spans.iter().find(|span| span.kind == 3).unwrap();
    assert_eq!(try_at.attribute("tls.protocol.version"), "1.3");
    assert_eq!(try_at.attribute("porten.connect.duration"), "");
    assert_eq!(try_at.attribute("porten.tls.handshake.duration"), "");
    drop(proxy);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_trusted_proxys_trace_is_taken_up_and_its_choice_kept() {
    let (collector, at) = Collector::start(0).await;
    let (up, heard) = upstream().await;
    let http = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n    http_port {http}\n    https_port {}\n    tracing http://127.0.0.1:{at} {{\n        sample 0\n        trust 127.0.0.1\n    }}\n}}\n\
             http://traced.test {{\n    reverse_proxy 127.0.0.1:{up}\n}}\n",
            free_port()
        ),
        http,
    );
    // Kept, as the proxy in front says, whatever the share here.
    assert_eq!(
        ask(http, "traced.test", "/a", Some(THEIRS)).await.status,
        200
    );
    let (traceparent, tracestate) = heard.lock().unwrap().pop().unwrap();
    assert_eq!(tracestate, "vendor=secret");
    assert!(
        traceparent.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"),
        "{traceparent}"
    );
    assert!(traceparent.ends_with("-01"), "{traceparent}");
    let spans = collector.trace("4bf92f3577b34da6a3ce929d0e0e4736", 2).await;
    let server = &spans[0];
    assert_eq!(hex(&server.parent_span_id), "00f067aa0ba902b7");
    assert!(server.links.is_empty());
    // Its parent is another process's.
    assert_eq!(server.flags & 0x300, 0x300);
    assert_eq!(spans[1].flags & 0x300, 0x100);

    // Not kept, as it says.
    let unsampled = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00";
    assert_eq!(
        ask(http, "traced.test", "/b", Some(unsampled)).await.status,
        200
    );
    let (traceparent, _) = heard.lock().unwrap().pop().unwrap();
    assert!(
        traceparent.starts_with("00-0af7651916cd43dd8448eb211c80319c-"),
        "{traceparent}"
    );
    assert!(traceparent.ends_with("-00"), "{traceparent}");
    tokio::time::sleep(Duration::from_secs(3)).await;
    let spans = collector.spans.lock().unwrap();
    assert!(
        spans
            .iter()
            .all(|span| hex(&span.trace_id) != "0af7651916cd43dd8448eb211c80319c")
    );
    drop(proxy);
}

#[tokio::test(flavor = "multi_thread")]
async fn spans_go_to_a_plain_collector_from_a_machine_without_root_certificates() {
    let (collector, at) = Collector::start(0).await;
    let (up, heard) = upstream().await;
    let (http, secure) = (free_port(), free_port());
    let roots = common::NoRoots::new();
    let proxyfile = |http: u16, endpoint: &str| {
        format!(
            "{{\n    http_port {http}\n    https_port {}\n    tracing {endpoint}\n}}\n\
             http://traced.test {{\n    reverse_proxy 127.0.0.1:{up}\n}}\n",
            free_port()
        )
    };
    let dir = tempfile::tempdir().unwrap();
    let program = std::path::PathBuf::from(env!("CARGO_BIN_EXE_porten"));
    let proxy = Proxy::start_as_program(
        program.clone(),
        dir,
        &proxyfile(http, &format!("http://127.0.0.1:{at}")),
        http,
        &roots.environment(),
    );
    assert_eq!(ask(http, "traced.test", "/", None).await.status, 200);
    let (traceparent, _) = heard.lock().unwrap().pop().unwrap();
    let spans = collector.trace(&traceparent[3..35], 2).await;
    assert_eq!(spans.len(), 2);
    drop(proxy);

    // A collector named by `https://` cannot be sent to, and the log says
    // why, once.
    let dir = tempfile::tempdir().unwrap();
    let http = free_port();
    let proxy = Proxy::start_as_program(
        program,
        dir,
        &proxyfile(http, &format!("https://127.0.0.1:{secure}")),
        http,
        &roots.environment(),
    );
    for _ in 0..2 {
        assert_eq!(ask(http, "traced.test", "/", None).await.status, 200);
        tokio::time::sleep(Duration::from_millis(2500)).await;
    }
    let log = proxy.log();
    if cfg!(target_os = "linux") {
        let said = "cannot set up the client for https://127.0.0.1";
        assert_eq!(log.matches(said).count(), 1, "{log}");
        assert!(log.contains("no root certificates"), "{log}");
    }
    drop(proxy);
}
