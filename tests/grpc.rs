//! gRPC through the proxy, with a client and a server that speak it for
//! real (tonic): calls of every kind, what the proxy answers a call
//! itself, and what a call counts as.

mod common;

use std::task::{Context, Poll};
use std::time::Duration;

use common::*;
use tokio::sync::mpsc;
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Response, Status, Streaming};

fn global(http: u16) -> String {
    format!("{{\n bind 127.0.0.1\n http_port {http}\n grace_period 1\n log json\n}}\n")
}

/// The one message of these calls.
#[derive(Clone, PartialEq, prost::Message)]
struct Said {
    #[prost(string, tag = "1")]
    text: String,
    #[prost(bytes = "vec", tag = "2")]
    data: Vec<u8>,
}

fn said(text: &str) -> Said {
    Said {
        text: text.to_string(),
        data: Vec::new(),
    }
}

fn codec() -> tonic_prost::ProstCodec<Said, Said> {
    tonic_prost::ProstCodec::default()
}

type Many = ReceiverStream<Result<Said, Status>>;

/// A function as the service of one call, which is how tonic takes them.
struct Does<F>(F);

impl<F, Doing, Asked, Answered> tonic::codegen::Service<Request<Asked>> for Does<F>
where
    F: FnMut(Request<Asked>) -> Doing,
    Doing: Future<Output = Result<Response<Answered>, Status>>,
{
    type Response = Response<Answered>;
    type Error = Status;
    type Future = Doing;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Status>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<Asked>) -> Doing {
        (self.0)(request)
    }
}

/// A gRPC service with a call of each kind, written out as what tonic's
/// generated code would be.
#[derive(Clone)]
struct Echo {
    name: &'static str,
}

impl tonic::server::NamedService for Echo {
    const NAME: &'static str = "test.Echo";
}

impl tonic::codegen::Service<http::Request<tonic::body::Body>> for Echo {
    type Response = http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = tonic::codegen::BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        let name = self.name;
        Box::pin(async move {
            let mut grpc = tonic::server::Grpc::new(codec());
            let path = request.uri().path().to_string();
            Ok(match path.as_str() {
                "/test.Echo/Say" => {
                    let say = move |request: Request<Said>| say(name, request);
                    grpc.unary(Does(say), request).await
                }
                "/test.Echo/Count" => grpc.server_streaming(Does(count), request).await,
                "/test.Echo/Sum" => grpc.client_streaming(Does(sum), request).await,
                "/test.Echo/Chat" => grpc.streaming(Does(chat), request).await,
                _ => Status::unimplemented("no such call").into_http(),
            })
        })
    }
}

/// One message, answered with one.
async fn say(name: &'static str, request: Request<Said>) -> Result<Response<Said>, Status> {
    let heard: Vec<String> = (request.metadata().clone().into_headers().iter())
        .map(|(name, value)| format!("{name}: {}\n", value.to_str().unwrap_or("?")))
        .collect();
    let asked = request.into_inner();
    match asked.text.as_str() {
        "who" => Err(Status::unauthenticated("who are you")),
        "missing" => Err(Status::not_found("no such thing")),
        "slow" => {
            tokio::time::sleep(Duration::from_secs(4)).await;
            Ok(Response::new(said("at last")))
        }
        "heard" => Ok(Response::new(said(&heard.concat()))),
        text => Ok(Response::new(Said {
            text: format!("{name}: {text}"),
            data: asked.data,
        })),
    }
}

/// One message, answered with as many as it says, a little apart. Asked
/// to stall, it answers once and then says nothing more.
async fn count(request: Request<Said>) -> Result<Response<Many>, Status> {
    let asked = request.into_inner().text;
    let many: usize = asked.parse().unwrap_or(0);
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        if asked == "stall" {
            let _ = tx.send(Ok(said("first"))).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            return;
        }
        for n in 0..many {
            if tx.send(Ok(said(&n.to_string()))).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    });
    Ok(Response::new(ReceiverStream::new(rx)))
}

/// Many messages, answered with one that says how many and how large.
async fn sum(request: Request<Streaming<Said>>) -> Result<Response<Said>, Status> {
    let mut asked = request.into_inner();
    let (mut messages, mut bytes) = (0, 0);
    while let Some(one) = asked.message().await? {
        messages += 1;
        bytes += one.data.len();
    }
    let all = format!("{messages} messages, {bytes} bytes");
    Ok(Response::new(said(&all)))
}

/// Each message answered as it comes, for as long as they come.
async fn chat(request: Request<Streaming<Said>>) -> Result<Response<Many>, Status> {
    let mut asked = request.into_inner();
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        while let Ok(Some(one)) = asked.message().await {
            let back = said(&format!("back: {}", one.text));
            if tx.send(Ok(back)).await.is_err() {
                return;
            }
        }
    });
    Ok(Response::new(ReceiverStream::new(rx)))
}

/// What gRPC's health check asks, and is answered.
#[derive(Clone, PartialEq, prost::Message)]
struct HowIs {
    #[prost(string, tag = "1")]
    service: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct Is {
    /// 1 is serving, 2 is not.
    #[prost(int32, tag = "1")]
    status: i32,
}

/// The health service that every gRPC library comes with: says whether
/// the server is serving, which a test can turn off, and keeps what it
/// was asked about.
#[derive(Clone, Default)]
struct Health {
    down: std::sync::Arc<std::sync::atomic::AtomicBool>,
    asked: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl tonic::server::NamedService for Health {
    const NAME: &'static str = "grpc.health.v1.Health";
}

impl tonic::codegen::Service<http::Request<tonic::body::Body>> for Health {
    type Response = http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = tonic::codegen::BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        let health = self.clone();
        Box::pin(async move {
            if request.uri().path() != "/grpc.health.v1.Health/Check" {
                return Ok(Status::unimplemented("no such call").into_http());
            }
            let check = move |request: Request<HowIs>| {
                let health = health.clone();
                async move {
                    let service = request.into_inner().service;
                    health.asked.lock().unwrap().push(service.clone());
                    if service == "no.Such" {
                        return Err(Status::not_found("unknown service"));
                    }
                    let down = health.down.load(std::sync::atomic::Ordering::Relaxed);
                    Ok(Response::new(Is {
                        status: if down { 2 } else { 1 },
                    }))
                }
            };
            let codec = tonic_prost::ProstCodec::<Is, HowIs>::default();
            Ok(tonic::server::Grpc::new(codec)
                .unary(Does(check), request)
                .await)
        })
    }
}

/// Starts the service without TLS, as most gRPC servers behind a proxy run.
async fn server(name: &'static str) -> u16 {
    server_with(name, Health::default()).await
}

async fn server_with(name: &'static str, health: Health) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let incoming = tonic::transport::server::TcpIncoming::from(listener);
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(Echo { name })
            .add_service(health)
            .serve_with_incoming(incoming),
    );
    port
}

type Client = tonic::client::Grpc<Channel>;

/// A client for the site `host`, which reaches the proxy without TLS and
/// so begins with HTTP/2 and nothing before it.
async fn client(port: u16, host: &str) -> Client {
    let channel = Endpoint::from_shared(format!("http://127.0.0.1:{port}"))
        .unwrap()
        .origin(format!("http://{host}").parse().unwrap())
        .connect()
        .await
        .unwrap();
    tonic::client::Grpc::new(channel)
}

fn call(name: &'static str) -> http::uri::PathAndQuery {
    http::uri::PathAndQuery::from_static(name)
}

async fn asked(client: &mut Client, message: Said) -> Result<Said, Status> {
    client.ready().await.unwrap();
    let answer = client
        .unary(Request::new(message), call("/test.Echo/Say"), codec())
        .await?;
    Ok(answer.into_inner())
}

async fn told(client: &mut Client, text: &str) -> Result<String, (Code, String)> {
    match asked(client, said(text)).await {
        Ok(answer) => Ok(answer.text),
        Err(status) => Err((status.code(), status.message().to_string())),
    }
}

/// The lines the proxy logged for requests, as JSON.
fn lines(proxy: &Proxy) -> Vec<serde_json::Value> {
    proxy
        .log()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|line| line["msg"] == "request")
        .collect()
}

/// Calls of each kind go through as they are made: one message and many,
/// either way and both at once, with each message passed on as it comes.
/// What a route may be sent holds for each message of a call, which may be
/// a stream with no end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calls_of_every_kind_go_through() {
    let upstream = server("one").await;
    let http = free_port();
    let proxy = Proxy::start(
        &format!(
            "{}http://grpc.test {{\n compress\n reverse_proxy h2c://127.0.0.1:{upstream} {{\n  max_body 1MB\n }}\n}}\n",
            global(http)
        ),
        http,
    );
    let mut client = client(http, "grpc.test").await;

    // One message and its answer, and what the upstream is told with it.
    assert_eq!(told(&mut client, "hello").await.unwrap(), "one: hello");
    let heard = told(&mut client, "heard").await.unwrap();
    assert!(heard.contains("x-forwarded-for: 127.0.0.1\n"), "{heard}");
    assert!(heard.contains("x-forwarded-proto: http\n"), "{heard}");
    assert!(heard.contains("te: trailers\n"), "{heard}");
    assert!(
        heard.contains("content-type: application/grpc\n"),
        "{heard}"
    );

    // Many answers to one message, in their order.
    client.ready().await.unwrap();
    let answers = client
        .server_streaming(Request::new(said("50")), call("/test.Echo/Count"), codec())
        .await
        .unwrap();
    let mut answers: Streaming<Said> = answers.into_inner();
    let mut got = Vec::new();
    while let Some(one) = answers.message().await.unwrap() {
        got.push(one.text);
    }
    let expected: Vec<String> = (0..50).map(|n| n.to_string()).collect();
    assert_eq!(got, expected);

    // Many messages and one answer: four megabytes in all, where one
    // message may be one megabyte.
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        for _ in 0..40 {
            let one = Said {
                text: String::new(),
                data: vec![7; 100 * 1024],
            };
            if tx.send(one).await.is_err() {
                return;
            }
        }
    });
    client.ready().await.unwrap();
    let answer: Response<Said> = client
        .client_streaming(
            Request::new(ReceiverStream::new(rx)),
            call("/test.Echo/Sum"),
            codec(),
        )
        .await
        .unwrap();
    assert_eq!(answer.into_inner().text, "40 messages, 4096000 bytes");

    // Both at once: each message is answered before the next is sent, so
    // nothing waits in the proxy for more to come.
    let (tx, rx) = mpsc::channel(1);
    client.ready().await.unwrap();
    let answers = client
        .streaming(
            Request::new(ReceiverStream::new(rx)),
            call("/test.Echo/Chat"),
            codec(),
        )
        .await
        .unwrap();
    let mut answers: Streaming<Said> = answers.into_inner();
    for word in ["a", "b", "c"] {
        tx.send(said(word)).await.unwrap();
        let back = tokio::time::timeout(Duration::from_secs(5), answers.message())
            .await
            .expect("no answer while the call is open")
            .unwrap()
            .unwrap();
        assert_eq!(back.text, format!("back: {word}"));
    }
    drop(tx);
    assert_eq!(answers.message().await.unwrap(), None);

    // A message within the limit, and one over it.
    let fits = Said {
        text: "fits".to_string(),
        data: megabytes_of(600),
    };
    let answer = asked(&mut client, fits.clone()).await.unwrap();
    assert!(answer.data == fits.data);
    let large = Said {
        text: "large".to_string(),
        data: megabytes_of(2048),
    };
    let refused = asked(&mut client, large).await.unwrap_err();
    assert_eq!(refused.code(), Code::ResourceExhausted, "{refused:?}");

    // A client that takes compressed answers gets the call's as they are:
    // the site compresses, and a call is not what that is for.
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", http))
        .await
        .unwrap();
    let (raw, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let mut raw = raw.ready().await.unwrap();
    let request = http::Request::post("http://grpc.test/test.Echo/Say")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("accept-encoding", "gzip, zstd, br")
        .body(())
        .unwrap();
    let message = prost::Message::encode_to_vec(&said(&"a".repeat(4000)));
    let mut body = vec![0u8];
    body.extend((message.len() as u32).to_be_bytes());
    body.extend(&message);
    let (response, mut send) = raw.send_request(request, false).unwrap();
    send.send_data(body.into(), true).unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.headers().get("content-encoding"), None);
    let mut answer = response.into_body();
    let mut all = Vec::new();
    while let Some(piece) = answer.data().await {
        all.extend_from_slice(&piece.unwrap());
    }
    let back: Said = prost::Message::decode(&all[5..]).unwrap();
    assert_eq!(back.text, format!("one: {}", "a".repeat(4000)));
    let trailers = answer.trailers().await.unwrap().unwrap();
    assert_eq!(trailers.get("grpc-status").unwrap(), "0");

    // A call that its upstream fails is passed on as it failed, and is
    // logged as what its status stands for.
    assert_eq!(
        told(&mut client, "who").await,
        Err((Code::Unauthenticated, "who are you".to_string()))
    );
    assert_eq!(
        told(&mut client, "missing").await,
        Err((Code::NotFound, "no such thing".to_string()))
    );
    eventually("the calls are logged", || async {
        lines(&proxy).len() >= 10
    })
    .await;
    let logged: Vec<(u64, u64)> = lines(&proxy)
        .iter()
        .filter(|line| line["path"] == "/test.Echo/Say")
        .map(|line| {
            (
                line["status"].as_u64().unwrap(),
                line["grpc_status"].as_u64().unwrap_or(99),
            )
        })
        .collect();
    assert_eq!(
        logged,
        [
            (200, 0),
            (200, 0),
            (200, 0),
            (413, 8),
            (200, 0),
            (401, 16),
            (404, 5)
        ]
    );
}

/// So many kilobytes that are not all the same.
fn megabytes_of(kilobytes: usize) -> Vec<u8> {
    (0..kilobytes * 1024).map(|i| (i % 251) as u8).collect()
}

/// What the proxy answers a call itself, it answers as a call is answered:
/// with a status of gRPC's that says the same, which a client then names.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_proxy_answers_a_call_itself_is_a_status_of_grpc() {
    let upstream = server("one").await;
    let gone = free_port();
    let http = free_port();
    let proxy = Proxy::start(
        &format!(
            "{}http://down.test {{\n reverse_proxy h2c://127.0.0.1:{gone}\n}}\n\
             http://limited.test {{\n rate_limit 2/min\n reverse_proxy h2c://127.0.0.1:{upstream}\n}}\n\
             http://denied.test {{\n deny 127.0.0.0/8\n reverse_proxy h2c://127.0.0.1:{upstream}\n}}\n\
             http://slow.test {{\n reverse_proxy h2c://127.0.0.1:{upstream} {{\n  timeout 1\n }}\n}}\n\
             http://watched.test {{\n ban for 10m after 3 failures\n reverse_proxy h2c://127.0.0.1:{upstream}\n}}\n",
            global(http)
        ),
        http,
    );
    let code = |answer: Result<String, (Code, String)>| answer.map_err(|(code, _)| code);

    // No upstream to be reached.
    let mut down = client(http, "down.test").await;
    let answer = told(&mut down, "hello").await;
    assert_eq!(answer, Err((Code::Unavailable, "Bad Gateway".to_string())));
    // No site of that name.
    let mut nowhere = client(http, "nowhere.test").await;
    assert_eq!(
        told(&mut nowhere, "hello").await,
        Err((
            Code::Unimplemented,
            "No site is configured for this host".to_string()
        ))
    );
    // A limit used up.
    let mut limited = client(http, "limited.test").await;
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(5)).await;
    assert_eq!(told(&mut limited, "1").await.unwrap(), "one: 1");
    assert_eq!(told(&mut limited, "2").await.unwrap(), "one: 2");
    assert_eq!(
        told(&mut limited, "3").await,
        Err((Code::ResourceExhausted, "Too many requests".to_string()))
    );
    // An address that is not let in.
    let mut denied = client(http, "denied.test").await;
    assert_eq!(
        told(&mut denied, "hello").await,
        Err((Code::PermissionDenied, "Forbidden".to_string()))
    );
    // An upstream that takes too long.
    let mut slow = client(http, "slow.test").await;
    assert_eq!(
        code(told(&mut slow, "slow").await),
        Err(Code::DeadlineExceeded)
    );
    assert_eq!(told(&mut slow, "quick").await.unwrap(), "one: quick");
    // One that goes silent in the middle of its answer: the call ends
    // after what it has had, as a call ends, and says why.
    slow.ready().await.unwrap();
    let answers = slow
        .server_streaming(
            Request::new(said("stall")),
            call("/test.Echo/Count"),
            codec(),
        )
        .await
        .unwrap();
    let mut answers: Streaming<Said> = answers.into_inner();
    assert_eq!(answers.message().await.unwrap().unwrap().text, "first");
    let ended = answers.message().await.unwrap_err();
    assert_eq!(ended.code(), Code::DeadlineExceeded, "{ended:?}");

    // Calls that an upstream refuses count against their client like
    // requests that it refuses: after three of them it is banned.
    let mut watched = client(http, "watched.test").await;
    for _ in 0..3 {
        assert_eq!(
            code(told(&mut watched, "who").await),
            Err(Code::Unauthenticated)
        );
    }
    let began = std::time::Instant::now();
    while code(told(&mut watched, "hello").await) != Err(Code::PermissionDenied) {
        assert!(
            began.elapsed() < Duration::from_secs(5),
            "the client is not banned"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    eventually("the calls are logged", || async {
        lines(&proxy).len() >= 13
    })
    .await;
    let logged = |host: &str| -> Vec<(u64, u64)> {
        lines(&proxy)
            .iter()
            .filter(|line| line["host"] == host)
            .map(|line| {
                (
                    line["status"].as_u64().unwrap(),
                    line["grpc_status"].as_u64().unwrap_or(99),
                )
            })
            .collect()
    };
    assert_eq!(logged("down.test"), [(502, 14)]);
    assert_eq!(logged("nowhere.test"), [(404, 12)]);
    assert_eq!(logged("limited.test"), [(200, 0), (200, 0), (429, 8)]);
    assert_eq!(logged("denied.test"), [(403, 7)]);
    assert_eq!(logged("slow.test"), [(504, 4), (200, 0), (504, 4)]);
}

/// `health_check grpc` asks an upstream how it is the way gRPC servers are
/// asked: one that says it is not serving gets no calls until it says that
/// it is again, and so does one that does not know the service asked about.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstreams_are_asked_how_they_are_as_grpc_servers_are() {
    let (one, two, other) = (Health::default(), Health::default(), Health::default());
    let first = server_with("one", one.clone()).await;
    let second = server_with("two", two.clone()).await;
    let third = server_with("three", other.clone()).await;
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://checked.test {{\n reverse_proxy h2c://127.0.0.1:{first} h2c://127.0.0.1:{second} {{\n  health_check grpc\n }}\n}}\n\
             http://named.test {{\n reverse_proxy h2c://127.0.0.1:{third} {{\n  health_check grpc test.Echo\n }}\n}}\n\
             http://unknown.test {{\n reverse_proxy h2c://127.0.0.1:{third} {{\n  health_check grpc no.Such\n }}\n}}\n",
            global(http)
        ),
        http,
    );
    let client = client(http, "checked.test").await;
    // Who answers so many calls: the upstreams by name, or how a call failed.
    let answers = |n: usize| {
        let mut client = client.clone();
        async move {
            let mut from = std::collections::BTreeSet::new();
            for _ in 0..n {
                from.insert(match told(&mut client, "x").await {
                    Ok(answer) => answer,
                    Err((code, said)) => format!("{code:?}: {said}"),
                });
            }
            from.into_iter().collect::<Vec<_>>()
        }
    };
    let both = ["one: x".to_string(), "two: x".to_string()];
    assert_eq!(answers(6).await, both);

    // Two checks that fail, five seconds apart, take an upstream out.
    two.down.store(true, std::sync::atomic::Ordering::Relaxed);
    let began = std::time::Instant::now();
    while answers(4).await != both[..1] {
        assert!(
            began.elapsed() < Duration::from_secs(20),
            "the upstream that says it is not serving is still called"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    // And one that passes brings it back.
    two.down.store(false, std::sync::atomic::Ordering::Relaxed);
    let began = std::time::Instant::now();
    while answers(6).await != both {
        assert!(
            began.elapsed() < Duration::from_secs(15),
            "the upstream that serves again is not called"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(one.asked.lock().unwrap().iter().all(String::is_empty));

    // A service by name, and one the upstream does not have.
    let asked = other.asked.lock().unwrap().clone();
    assert!(asked.contains(&"test.Echo".to_string()), "{asked:?}");
    let mut named = self::client(http, "named.test").await;
    assert_eq!(told(&mut named, "x").await.unwrap(), "three: x");
    let mut unknown = self::client(http, "unknown.test").await;
    let began = std::time::Instant::now();
    while told(&mut unknown, "x").await.map_err(|(code, _)| code) != Err(Code::Unavailable) {
        assert!(
            began.elapsed() < Duration::from_secs(20),
            "the upstream without the service is still called"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// The service over TLS, with a certificate for 127.0.0.1 from an
/// authority of the test's own. Returns its port and the authority's file.
async fn server_over_tls(name: &'static str) -> (u16, tempfile::TempPath) {
    use std::io::Write;
    let mut authority = rcgen::CertificateParams::default();
    authority.distinguished_name = rcgen::DistinguishedName::new();
    (authority.distinguished_name).push(rcgen::DnType::CommonName, "upstreams of the tests");
    authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    authority.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let key = rcgen::KeyPair::generate().unwrap();
    let trusted = authority.self_signed(&key).unwrap().pem();
    let issuer = rcgen::Issuer::new(authority, key);
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(trusted.as_bytes()).unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = leaf.signed_by(&key, &issuer).unwrap();
    let identity = tonic::transport::Identity::from_pem(certificate.pem(), key.serialize_pem());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let incoming = tonic::transport::server::TcpIncoming::from(listener);
    let _ = rustls::crypto::ring::default_provider().install_default();
    tokio::spawn(
        tonic::transport::Server::builder()
            .tls_config(tonic::transport::ServerTlsConfig::new().identity(identity))
            .unwrap()
            .add_service(Echo { name })
            .add_service(Health::default())
            .serve_with_incoming(incoming),
    );
    (port, file.into_temp_path())
}

/// A gRPC server with TLS is written `https://`, and its calls go over
/// HTTP/2 with nothing more said: no other version carries a call. It is
/// checked the way gRPC servers are, over TLS too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calls_go_over_http2_to_an_upstream_with_tls() {
    let (upstream, trusted) = server_over_tls("secure").await;
    let http = free_port();
    let trusted = trusted.to_str().unwrap().to_string();
    let _proxy = Proxy::start_as_program(
        std::path::PathBuf::from(env!("CARGO_BIN_EXE_porten")),
        tempfile::tempdir().unwrap(),
        &format!(
            "{}http://grpc.test {{\n reverse_proxy https://127.0.0.1:{upstream} {{\n  health_check grpc\n }}\n}}\n",
            global(http)
        ),
        http,
        &[("SSL_CERT_FILE", &trusted)],
    );
    let mut client = client(http, "grpc.test").await;
    for n in 0..5 {
        let word = format!("hello {n}");
        assert_eq!(
            told(&mut client, &word).await.unwrap(),
            format!("secure: {word}")
        );
    }
    // And still after the upstream has been checked a few times: a check
    // that failed would have taken it out.
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert_eq!(told(&mut client, "later").await.unwrap(), "secure: later");
}

/// The same with the authority of the server named in a `tls` block, and
/// not by the system: the calls and the checks go by it. A check that did
/// not would take the server out within ten seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calls_and_checks_go_by_the_tls_block() {
    let (upstream, trusted) = server_over_tls("secure").await;
    let http = free_port();
    let proxy = Proxy::start(
        &format!(
            "{}http://grpc.test {{\n reverse_proxy https://127.0.0.1:{upstream} {{\n  health_check grpc\n  max_body 1MB\n  tls {{\n   ca {}\n  }}\n }}\n}}\n",
            global(http),
            trusted.to_str().unwrap()
        ),
        http,
    );
    let mut client = client(http, "grpc.test").await;
    assert_eq!(told(&mut client, "now").await.unwrap(), "secure: now");
    // An upstream with TLS is one that calls go to: what a call sends is
    // held to `max_body` by the message here too, and not as a whole.
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        for _ in 0..40 {
            let one = Said {
                text: String::new(),
                data: vec![7; 100 * 1024],
            };
            if tx.send(one).await.is_err() {
                return;
            }
        }
    });
    client.ready().await.unwrap();
    let answer: Response<Said> = client
        .client_streaming(
            Request::new(ReceiverStream::new(rx)),
            call("/test.Echo/Sum"),
            codec(),
        )
        .await
        .unwrap();
    assert_eq!(answer.into_inner().text, "40 messages, 4096000 bytes");
    tokio::time::sleep(Duration::from_secs(11)).await;
    let later = told(&mut client, "later").await;
    assert_eq!(later.unwrap(), "secure: later", "{}", proxy.log());
    assert!(!proxy.log().contains("unhealthy"), "{}", proxy.log());
}

/// When the proxy stops, calls that have been open for a while are taken
/// for streams and ended a few at a time over the grace period, as
/// WebSockets are, so that their clients do not all come back at once. A
/// call that has just begun is left to end by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streams_are_ended_a_few_at_a_time_when_the_proxy_stops() {
    let upstream = server("one").await;
    let http = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n grace_period 8\n}}\n\
             http://grpc.test {{\n reverse_proxy h2c://127.0.0.1:{upstream} {{\n  timeout 300\n }}\n}}\n"
        ),
        http,
    );
    // Streams that stay open and say nothing.
    let mut open = Vec::new();
    for _ in 0..12 {
        let mut client = client(http, "grpc.test").await;
        let (tx, rx) = mpsc::channel(1);
        client.ready().await.unwrap();
        let answers = client
            .streaming(
                Request::new(ReceiverStream::new(rx)),
                call("/test.Echo/Chat"),
                codec(),
            )
            .await
            .unwrap();
        let mut answers: Streaming<Said> = answers.into_inner();
        tx.send(said("here")).await.unwrap();
        assert_eq!(answers.message().await.unwrap().unwrap().text, "back: here");
        open.push((tx, answers));
    }
    // Longer than a call is taken to last.
    tokio::time::sleep(Duration::from_secs(31)).await;
    // And a call that has only just begun, which takes four seconds.
    let mut young = client(http, "grpc.test").await;
    let young = tokio::spawn(async move { told(&mut young, "slow").await });
    tokio::time::sleep(Duration::from_millis(300)).await;

    proxy.signal("TERM");
    let stopped = std::time::Instant::now();
    let mut ends = Vec::new();
    for (tx, mut answers) in open {
        ends.push(tokio::spawn(async move {
            let ended = tokio::time::timeout(Duration::from_secs(12), answers.message()).await;
            drop(tx);
            assert!(!matches!(ended, Ok(Ok(Some(_)))), "an answer: {ended:?}");
            assert!(ended.is_ok(), "a stream was still open 12 s after the stop");
            stopped.elapsed()
        }));
    }
    let mut after = Vec::new();
    for end in ends {
        after.push(end.await.unwrap());
    }
    after.sort();
    // Over the grace period, and not all in one moment of it.
    assert!(after[11] < Duration::from_secs(10), "{after:?}");
    assert!(after[0] < Duration::from_secs(6), "{after:?}");
    assert!(after[11] - after[0] > Duration::from_secs(1), "{after:?}");
    assert_eq!(young.await.unwrap().unwrap(), "at last");
}
