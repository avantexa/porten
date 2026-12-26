//! Placeholders in `header`, `header_up`, `header_down`, `redirect` and
//! `rewrite`, and the request ID.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn global(port: u16) -> String {
    format!("{{\n bind 127.0.0.1\n http_port {port}\n}}\n")
}

/// The value of header `name` in what the test upstream says it was sent.
fn sent(body: &str, name: &str) -> Option<String> {
    let start = format!("{}: ", name.to_ascii_lowercase());
    body.lines().find_map(|line| {
        line.to_ascii_lowercase()
            .starts_with(&start)
            .then(|| line[start.len()..].trim().to_string())
    })
}

fn is_uuid(id: &str) -> bool {
    let parts: Vec<&str> = id.split('-').collect();
    parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12]) && parts[2].starts_with('4')
}

/// What the request and its connection are, its ID, and the groups of a
/// named matcher's pattern go to the upstream, and the ID back to the
/// client as well, the same one, which the log line has. A client's own
/// `X-Request-Id` is not taken for it. A capture of a matcher that does not
/// match leaves its header out, and one that is no header's value is
/// refused.
#[tokio::test]
async fn what_the_request_is_goes_to_the_upstream() {
    let upstream = Upstream::start("app").await;
    let port = free_port();
    let config = format!(
        "{}http://a.test {{\n @user path_regexp ^/users/(?P<id>[0-9]+)\n @q query_regexp q ^(.*)$\n\
         reverse_proxy :{} {{\n  header_up X-Request-Id {{request_id}}\n\
           header_up X-Seen \"{{method}} {{scheme}}://{{host}}:{{server_port}}{{uri}} path={{path}} query={{query}} from={{remote_host}} client={{client_ip}}\"\n\
           header_up X-User {{re.user.id}}\n  header_up X-Q {{re.q.1}}\n  header_up X-Brace \\{{host}}\n\
           header_down X-Request-Id {{request_id}}\n }}\n}}\n",
        global(port),
        upstream.port
    );
    let proxy = Proxy::start(&config, port);
    let client = client();
    let asked = client
        .get(format!("http://127.0.0.1:{port}/users/42/x?q=hello&z=1"))
        .header("X-Request-Id", "mine");
    let reply = send(asked, "a.test").await;
    assert_eq!(reply.status, 200, "{}", proxy.log());
    let id = sent(&reply.body, "x-request-id").unwrap();
    assert!(is_uuid(&id), "{}", reply.body);
    assert_eq!(reply.headers["x-request-id"], id.as_str());
    assert_eq!(
        sent(&reply.body, "x-seen").unwrap(),
        format!(
            "GET http://a.test:{port}/users/42/x?q=hello&z=1 path=/users/42/x query=q=hello&z=1 from=127.0.0.1 client=127.0.0.1"
        )
    );
    assert_eq!(sent(&reply.body, "x-user").as_deref(), Some("42"));
    assert_eq!(sent(&reply.body, "x-q").as_deref(), Some("hello"));
    assert_eq!(sent(&reply.body, "x-brace").as_deref(), Some("{host}"));
    eventually("the ID in the log", || async {
        proxy.log().contains(&format!("request_id={id}"))
    })
    .await;

    // Another request, another ID; no group of @user, no header.
    let reply = get(port, "a.test", "/other").await;
    let other = sent(&reply.body, "x-request-id").unwrap();
    assert!(is_uuid(&other) && other != id, "{other}");
    assert_eq!(sent(&reply.body, "x-user"), None, "{}", reply.body);

    // A decoded parameter with a line break in it is no header's value.
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let asked = "GET /?q=a%0D%0Ab HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n";
    conn.write_all(asked.as_bytes()).await.unwrap();
    let said = heard(&mut conn, Duration::from_secs(5)).await;
    assert!(said.starts_with("HTTP/1.1 400"), "{said}");
}

/// A capture of the host is of the host as the matcher takes it, in lower
/// case and without its port: a request that the matcher takes has what
/// the pattern captures, however it writes the host. A capture that came
/// out empty for such a request would make `/tenants//x` of the path.
#[tokio::test]
async fn a_capture_of_the_host_is_of_the_host_the_matcher_took() {
    let upstream = Upstream::start("app").await;
    let port = free_port();
    let config = format!(
        "{}http://*.example.test {{\n @tenant header_regexp Host ^([a-z0-9-]+)\\.example\\.test$\n\
         rewrite @tenant /tenants/{{re.tenant.1}}{{path}}\n\
         reverse_proxy :{} {{\n  header_up X-Tenant {{re.tenant.1}}\n }}\n}}\n",
        global(port),
        upstream.port
    );
    let proxy = Proxy::start(&config, port);
    for host in [
        "acme.example.test".to_string(),
        "Acme.Example.TEST".to_string(),
        format!("acme.example.test:{port}"),
        format!("ACME.example.test.:{port}"),
    ] {
        let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let asked = format!("GET /x HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        conn.write_all(asked.as_bytes()).await.unwrap();
        let said = heard(&mut conn, Duration::from_secs(5)).await;
        assert!(
            said.starts_with("HTTP/1.1 200"),
            "{host}: {said}\n{}",
            proxy.log()
        );
        assert!(said.contains("GET /tenants/acme/x "), "{host}: {said}");
        assert_eq!(
            sent(&said, "x-tenant").as_deref(),
            Some("acme"),
            "{host}: {said}"
        );
    }
}

/// An upstream that keeps its connections open, answers a request with the
/// request's head, and counts the connections that asked it something, what
/// they asked, and those that the proxy then closed.
struct Keeping {
    port: u16,
    connections: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
}

impl Keeping {
    async fn start() -> Keeping {
        let port = free_port();
        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let keeping = Keeping {
            port,
            connections: Arc::default(),
            requests: Arc::default(),
            closed: Arc::default(),
        };
        let (connections, requests, closed) = (
            keeping.connections.clone(),
            keeping.requests.clone(),
            keeping.closed.clone(),
        );
        tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else {
                    return;
                };
                let (connections, requests, closed) =
                    (connections.clone(), requests.clone(), closed.clone());
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut buf = [0u8; 4096];
                    let mut asked = false;
                    loop {
                        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                            match conn.read(&mut buf).await {
                                // A health check connects and says nothing.
                                Ok(0) | Err(_) => {
                                    if asked {
                                        closed.fetch_add(1, Relaxed);
                                    }
                                    return;
                                }
                                Ok(n) => head.extend_from_slice(&buf[..n]),
                            }
                        }
                        if !asked {
                            connections.fetch_add(1, Relaxed);
                            asked = true;
                        }
                        requests.fetch_add(1, Relaxed);
                        // What it was asked is its answer.
                        let said =
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", head.len());
                        let answer = [said.as_bytes(), &head].concat();
                        head.clear();
                        if conn.write_all(&answer).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        keeping
    }

    /// Connections that asked something, requests, and connections closed.
    fn counts(&self) -> [usize; 3] {
        [&self.connections, &self.requests, &self.closed].map(|count| count.load(Relaxed))
    }
}

/// A request whose placeholder comes to what no header can have is refused
/// before an upstream is asked for: found once a connection is taken, each
/// such request would cost the upstream the connection, which the proxy
/// does not keep after it. So the one connection that the upstream has is
/// still there after them, and serves the next request.
///
/// Each worker keeps its own connections to upstreams, and on Linux two
/// connections of a client's may be two workers': all of it is asked on
/// one connection, over HTTP/2, which a refused request does not end.
#[tokio::test]
async fn a_value_that_is_no_header_costs_the_upstream_nothing() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let upstream = Keeping::start().await;
    let (http, https) = (free_port(), free_port());
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n}}\n\
         internal.test {{\n tls internal\n @q query_regexp q ^(.*)$\n\
         reverse_proxy :{} {{\n  header_up X-Q {{re.q.1}}\n  header_up X-Port {{remote_port}}\n }}\n}}\n",
        upstream.port
    );
    let proxy = Proxy::start_in(tempfile::tempdir().unwrap(), &config, https, &[]);
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve("internal.test", ([127, 0, 0, 1], https).into())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let ask = async |query: &str| {
        let asked = client.get(format!("https://internal.test:{https}/?q={query}"));
        let response = asked.send().await.unwrap();
        assert_eq!(response.version(), reqwest::Version::HTTP_2);
        // The port that the client's connection came from, as the
        // upstream was told it.
        match response.status().as_u16() {
            200 => (200, sent(&response.text().await.unwrap(), "x-port")),
            other => (other, None),
        }
    };
    let (status, first) = ask("hello").await;
    assert_eq!(status, 200, "{}", proxy.log());
    assert_eq!(upstream.counts(), [1, 1, 0]);
    for _ in 0..3 {
        assert_eq!(ask("a%0D%0Ab").await.0, 400, "{}", proxy.log());
    }
    // Long enough for the upstream to have seen its connection closed.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(upstream.counts(), [1, 1, 0], "{}", proxy.log());
    let (status, last) = ask("again").await;
    assert_eq!(status, 200, "{}", proxy.log());
    // All of it was asked on the client's one connection, so of one worker.
    assert!(first.is_some() && first == last, "{first:?} {last:?}");
    assert_eq!(upstream.counts(), [1, 2, 0], "{}", proxy.log());
}

/// A site's `header`, a `redirect` and a `rewrite` fill them in as well,
/// for a file server too; a request whose ID nothing asks for has none.
#[tokio::test]
async fn headers_redirects_and_rewrites_fill_them_in() {
    let upstream = Upstream::start("app").await;
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("index.html"), "hi").unwrap();
    let config = format!(
        "{}http://a.test {{\n header X-Host {{host}}\n rewrite /old/* /new/{{host}}/{{rest}}\n\
         @q query_regexp q ^(.+)$\n rewrite /search /find?term={{re.q.1}}\n rewrite /again/* /new{{uri}}\n\
         @p path_regexp ^/jump/(.*)$\n redirect @p /{{re.p.1}}\n @to query_regexp to ^(.*)$\n redirect /hop /{{re.to.1}}\n redirect /cdn //cdn.test{{uri}}\n\
         redirect /go https://{{host}}{{uri}} 301\n redirect /back {{scheme}}://{{host}}/\n reverse_proxy :{}\n}}\n\
         http://b.test {{\n header X-Id {{request_id}}\n file_server {{\n  root {}\n }}\n}}\n",
        global(port),
        upstream.port,
        dir.path().display()
    );
    let proxy = Proxy::start(&config, port);
    let reply = get(port, "a.test", "/old/x?y=1").await;
    assert_eq!(reply.status, 200, "{}", proxy.log());
    assert!(
        reply.body.contains("GET /new/a.test/x?y=1 "),
        "{}",
        reply.body
    );
    assert_eq!(reply.headers["x-host"], "a.test");
    // What a capture holds is encoded in a target, and the query is the
    // target's where it has one.
    for (asked, served) in [
        ("/search?q=a%26role%3Dadmin", "/find?term=a%26role%3Dadmin"),
        ("/search?q=hello+world", "/find?term=hello%20world"),
        ("/again/a?b=1", "/new/again/a?b=1"),
    ] {
        let reply = get(port, "a.test", asked).await;
        assert!(
            reply.body.contains(&format!("GET {served} ")),
            "{asked}: {}",
            reply.body
        );
    }
    // A redirect that would go to another site is refused.
    assert_eq!(
        get(port, "a.test", "/jump/x/y").await.headers["location"],
        "/x/y"
    );
    assert_eq!(get(port, "a.test", "/jump//evil.test").await.status, 400);
    // One written so is the config's.
    assert_eq!(
        get(port, "a.test", "/cdn").await.headers["location"],
        "//cdn.test/cdn"
    );
    let reply = get(port, "a.test", "/hop?to=/evil.test").await;
    assert_eq!(reply.headers["location"], "/%2Fevil.test");
    let reply = get(port, "a.test", "/go?to=1").await;
    assert_eq!(reply.status, 301);
    assert_eq!(reply.headers["location"], "https://a.test/go?to=1");
    let reply = get(port, "a.test", "/back").await;
    assert_eq!(reply.headers["location"], "http://a.test/");
    assert!(!proxy.log().contains("request_id="), "{}", proxy.log());

    let reply = get(port, "b.test", "/index.html").await;
    assert_eq!(
        (reply.status, reply.body.as_str()),
        (200, "hi"),
        "{}",
        proxy.log()
    );
    let id = reply.headers["x-id"].to_str().unwrap().to_string();
    assert!(is_uuid(&id), "{id}");
    eventually("the ID in the log", || async {
        proxy.log().contains(&format!("request_id={id}"))
    })
    .await;
}

/// What the TLS of the client's connection is: its version, cipher suite,
/// the name it asked for, and no certificate.
#[tokio::test]
async fn what_the_tls_is_goes_to_the_upstream() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let upstream = Upstream::start("app").await;
    let (http, https) = (free_port(), free_port());
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n}}\n\
         internal.test {{\n tls internal\n reverse_proxy :{} {{\n  header_up X-Tls \"{{tls_version}} {{tls_cipher}} {{tls_server_name}} subject={{tls_client_subject}}\"\n }}\n}}\n",
        upstream.port
    );
    let _proxy = Proxy::start_in(tempfile::tempdir().unwrap(), &config, https, &[]);
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve("internal.test", ([127, 0, 0, 1], https).into())
        .build()
        .unwrap();
    let response = client
        .get(format!("https://internal.test:{https}/"))
        .send()
        .await
        .unwrap();
    let body = response.text().await.unwrap();
    let tls = sent(&body, "x-tls").unwrap();
    let words: Vec<&str> = tls.split(' ').collect();
    assert_eq!(words[0], "TLSv1.3", "{tls}");
    assert!(
        words[1].starts_with("TLS_A") || words[1].starts_with("TLS_CHACHA"),
        "{tls}"
    );
    assert_eq!(&words[2..], ["internal.test", "subject="], "{tls}");
}

/// `{tls_client_subject}` is whose certificate a `client_cert` line took,
/// and nothing for one that no line held to its authorities: a client may
/// show any certificate it likes.
#[tokio::test]
async fn only_a_certificate_that_was_taken_is_passed_on() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let key = rcgen::KeyPair::generate().unwrap();
    let authority = params.self_signed(&key).unwrap();
    std::fs::write(dir.path().join("staff.pem"), authority.pem()).unwrap();
    let issuer = rcgen::Issuer::new(params, key);
    let identity = |name: &str, signed: bool| {
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = match signed {
            true => params.signed_by(&key, &issuer).unwrap(),
            false => params.self_signed(&key).unwrap(),
        };
        reqwest::Identity::from_pem(
            format!("{}{}", certificate.pem(), key.serialize_pem()).as_bytes(),
        )
        .unwrap()
    };
    let upstream = Upstream::start("app").await;
    let (http, https) = (free_port(), free_port());
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n}}\n\
         internal.test {{\n tls internal\n client_cert /staff/* signed by staff.pem\n\
         reverse_proxy :{} {{\n  header_up X-Subject {{tls_client_subject}}\n }}\n}}\n",
        upstream.port
    );
    let proxy = Proxy::start_in(dir, &config, https, &[]);
    let ask = |identity: reqwest::Identity, path: &'static str| async move {
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .identity(identity)
            .resolve("internal.test", ([127, 0, 0, 1], https).into())
            .build()
            .unwrap();
        let url = format!("https://internal.test:{https}{path}");
        let response = client.get(url).send().await.unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    };
    // Shown where no line asks: nobody held it to anything.
    let (status, body) = ask(identity("admin", false), "/app").await;
    assert_eq!(status, 200, "{}", proxy.log());
    assert_eq!(sent(&body, "x-subject"), None, "{body}");
    // Taken by the line for /staff/.
    let (status, body) = ask(identity("ada", true), "/staff/x").await;
    assert_eq!(status, 200, "{}", proxy.log());
    let subject = sent(&body, "x-subject").unwrap_or_default();
    assert!(subject.contains("ada"), "{body}");
}
