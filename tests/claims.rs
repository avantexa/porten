//! What an upstream is told about a request, and by whom. Who the client is
//! and how it came is for the proxy to say, and a client can neither say it
//! in the proxy's place nor take what the proxy says away.

mod common;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Sends a request as written and returns the status and the body, which
/// from an upstream is its name and the request it was sent.
async fn raw(port: u16, request: &str) -> (u16, String) {
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    conn.read_to_end(&mut answer).await.unwrap();
    let answer = String::from_utf8_lossy(&answer).to_string();
    let status = answer.split(' ').nth(1).and_then(|s| s.parse().ok());
    let body = answer.split_once("\r\n\r\n").map_or("", |(_, body)| body);
    (status.unwrap_or(0), body.to_string())
}

/// The headers an upstream was sent, in lower case, without the ones every
/// request has.
fn told(body: &str) -> Vec<String> {
    let mut headers: Vec<String> = body
        .lines()
        .skip(2)
        .filter(|line| !line.is_empty())
        .map(str::to_lowercase)
        .filter(|line| !line.starts_with("host:") && !line.starts_with("connection:"))
        .collect();
    headers.sort();
    headers
}

/// An auth service that lets everyone through as "ada", after first saying
/// "go on" where it is asked to wait for a body.
async fn auth_service() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                loop {
                    let mut head = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match conn.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    let head = String::from_utf8_lossy(&head).to_lowercase();
                    let go_on = match head.contains("expect:") || head.contains("/early") {
                        true => "HTTP/1.1 100 Continue\r\n\r\n",
                        false => "",
                    };
                    // What it was asked comes back, for the test to see.
                    let asked: Vec<&str> = head
                        .lines()
                        .filter(|line| {
                            line.starts_with("x-")
                                || line.starts_with("x_")
                                || line.starts_with("forwarded")
                        })
                        .collect();
                    let reply = format!(
                        "{go_on}HTTP/1.1 200 OK\r\nRemote-User: ada\r\nX-Asked: {}\r\nContent-Length: 0\r\n\r\n",
                        asked.join(" | ")
                    );
                    if conn.write_all(reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn a_client_does_not_say_what_only_a_proxy_knows() {
    let app = Upstream::start("app").await;
    let (http, behind) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\nhttp://a.test {{\n reverse_proxy :{app}\n}}\n",
            app = app.port
        ),
        http,
    );
    let claims = "X-Forwarded-For: 10.9.9.9\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: evil.test\r\n\
                  X-Forwarded-Port: 443\r\nX-Forwarded-Prefix: /evil\r\nX-Forwarded-User: admin\r\n\
                  Forwarded: for=10.9.9.9\r\nX-Real-IP: 10.9.9.9\r\n\
                  X_Forwarded_For: 10.9.9.9\r\nX-Forwarded_Proto: https\r\nX_Real_IP: 10.9.9.9\r\n\
                  Client_Cert: :Zm9yZ2Vk:\r\nContent_Length: 99\r\n\
                  X-Api_Key: mine\r\nCookie: a=b\r\n";
    let request = |port: u16| {
        format!("GET / HTTP/1.1\r\nHost: a.test\r\n{claims}Connection: close\r\n\r\n")
            .replace("{port}", &port.to_string())
    };
    let (status, body) = raw(http, &request(http)).await;
    assert_eq!(status, 200);
    // The proxy says what it saw, and the client's own word on it is gone,
    // however it was spelled. What is the application's business stays.
    assert_eq!(
        told(&body),
        [
            "cookie: a=b",
            "x-api_key: mine",
            "x-forwarded-for: 127.0.0.1",
            "x-forwarded-host: a.test",
            "x-forwarded-proto: http",
        ]
    );

    // Behind a proxy that is trusted, what that proxy says is kept and
    // added to. The twins with underscores are nobody's.
    let _behind = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {behind}\n trusted_proxies 127.0.0.1\n}}\n\
             http://a.test {{\n deny /private/* 203.0.113.9\n reverse_proxy :{app}\n}}\n",
            app = app.port
        ),
        behind,
    );
    let (status, body) = raw(behind, &request(behind)).await;
    assert_eq!(status, 200);
    assert_eq!(
        told(&body),
        [
            "cookie: a=b",
            "forwarded: for=10.9.9.9",
            "x-api_key: mine",
            "x-forwarded-for: 10.9.9.9, 127.0.0.1",
            "x-forwarded-host: evil.test",
            "x-forwarded-port: 443",
            "x-forwarded-prefix: /evil",
            "x-forwarded-proto: https",
            "x-forwarded-user: admin",
            "x-real-ip: 10.9.9.9",
        ]
    );

    // The client is who the trusted proxy says, also when the client put
    // something in front of that which is no text at all: that used to
    // have the whole line left out, and the proxy taken for the client.
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", behind))
        .await
        .unwrap();
    let mut request = b"GET /private/x HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-For: ".to_vec();
    request.extend_from_slice(b"\xff, 203.0.113.9\r\nConnection: close\r\n\r\n");
    conn.write_all(&request).await.unwrap();
    let mut answer = Vec::new();
    conn.read_to_end(&mut answer).await.unwrap();
    assert!(
        answer.starts_with(b"HTTP/1.1 403 "),
        "{}",
        String::from_utf8_lossy(&answer)
    );
}

#[tokio::test]
async fn requests_are_passed_on_in_one_spelling() {
    let app = Upstream::start("app").await;
    let gone = free_port();
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\nhttp://a.test {{\n reverse_proxy :{app}\n}}\n\
             http://gone.test {{\n reverse_proxy :{gone}\n}}\n",
            app = app.port
        ),
        http,
    );
    // The length of a body, however the client wrote it.
    for (written, lines) in [
        ("3, 3", 1),
        ("03", 1),
        ("3\r\nContent-Length: 3", 1),
        ("3", 1),
    ] {
        let request = format!(
            "POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: {written}\r\nConnection: close\r\n\r\nabc"
        );
        let (status, body) = raw(http, &request).await;
        assert_eq!(status, 200, "{written}");
        let lengths: Vec<String> = told(&body)
            .into_iter()
            .filter(|line| line.starts_with("content-length"))
            .collect();
        assert_eq!(lengths.len(), lines, "{written}");
        assert_eq!(lengths[0], "content-length: 3", "{written}");
    }
    // A method is a word in capitals, and TRACE is not passed on.
    for (method, status) in [("get", 400), ("Get", 400), ("G3T", 400), ("TRACE", 405)] {
        let request = format!("{method} / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n");
        assert_eq!(raw(http, &request).await.0, status, "{method}");
    }
    for method in ["GET", "PROPFIND", "VERSION-CONTROL"] {
        let request = format!("{method} / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n");
        assert_eq!(raw(http, &request).await.0, 200, "{method}");
    }
    // An answer of the proxy's own does not say what it is built on.
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", http))
        .await
        .unwrap();
    conn.write_all(b"GET / HTTP/1.1\r\nHost: gone.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut answer = Vec::new();
    conn.read_to_end(&mut answer).await.unwrap();
    let answer = String::from_utf8_lossy(&answer).to_lowercase();
    assert!(answer.starts_with("http/1.1 502 "), "{answer}");
    assert!(
        !answer.contains("server:") && !answer.contains("pingora"),
        "{answer}"
    );
}

#[tokio::test]
async fn what_an_auth_service_says_is_not_the_clients_to_say_or_take_away() {
    let app = Upstream::start("app").await;
    let auth = auth_service().await;
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             http://a.test {{\n forward_auth /app/* :{auth} {{\n  copy_headers Remote-User X-Asked\n }}\n reverse_proxy :{app}\n}}\n",
            app = app.port
        ),
        http,
    );
    let ask = |path: &'static str, headers: &'static str| async move {
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n{headers}Connection: close\r\n\r\n");
        let (status, body) = raw(http, &request).await;
        assert_eq!(status, 200, "{path} {headers}");
        told(&body)
    };
    let has = |told: &[String], header: &str| told.iter().any(|line| line == header);

    // Where the service is asked, the upstream hears the service.
    let heard = ask("/app/x", "Remote-User: admin\r\n").await;
    assert!(has(&heard, "remote-user: ada"), "{heard:?}");
    assert!(!has(&heard, "remote-user: admin"), "{heard:?}");
    // Where it is not asked, the upstream hears nothing under those names:
    // the same application is behind every path.
    let heard = ask("/static/x", "Remote-User: admin\r\nRemote_User: admin\r\n").await;
    assert!(
        !heard.iter().any(|line| line.contains("admin")),
        "{heard:?}"
    );
    // The client cannot have the proxy drop what the service said, and put
    // its own in under a name that many applications read as the same.
    let heard = ask("/app/x", "Remote_User: admin\r\n").await;
    assert!(
        !heard.iter().any(|line| line.contains("admin")),
        "{heard:?}"
    );

    // The service is told what was asked for by the proxy, and not by the
    // client in the headers that say so behind other proxies.
    let heard = ask(
        "/app/x",
        "X-Original-URL: /public\r\nX-Original-Method: GET\r\nX-Rewrite-URL: /public\r\nX-Real-IP: 10.9.9.9\r\nForwarded: for=10.9.9.9\r\nX_Forwarded_Uri: /public\r\nX_Original_URL: /public\r\nX_Rewrite_URL: /public\r\n",
    )
    .await;
    let asked = heard
        .iter()
        .find(|line| line.starts_with("x-asked:"))
        .unwrap();
    for claim in [
        "x-original",
        "x-rewrite",
        "x-real-ip",
        "forwarded:",
        "x_forwarded",
        "x_original",
        "x_rewrite",
        "/public",
        "10.9.9.9",
    ] {
        assert!(!asked.contains(claim), "{claim}: {asked}");
    }
    assert!(asked.contains("x-forwarded-uri: /app/x"), "{asked}");

    // A service that first says "go on" has not answered yet. A client that
    // asks to be told to go on, as curl does with a larger upload, used to
    // end with no answer at all here.
    let request = "POST /app/early HTTP/1.1\r\nHost: a.test\r\nExpect: 100-continue\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc";
    let (first, rest) = raw(http, request).await;
    // It is the proxy that tells the client to go on, once the service has
    // let the request through, and then comes the answer.
    assert_eq!(first, 100, "{rest}");
    let (head, body) = rest.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 "), "{rest}");
    assert!(has(&told(body), "remote-user: ada"));
}

#[tokio::test]
async fn naming_a_header_in_connection_does_not_remove_what_the_proxy_says() {
    let app = Upstream::start("app").await;
    let auth = auth_service().await;
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             http://a.test {{\n forward_auth :{auth} {{\n  copy_headers Remote-User\n }}\n reverse_proxy :{app}\n}}\n",
            app = app.port
        ),
        http,
    );
    for connection in [
        "close, Remote-User",
        "Remote-User, close",
        "close, remote-user, Cookie",
    ] {
        let request = format!(
            "GET / HTTP/1.1\r\nHost: a.test\r\nCookie: a=b\r\nConnection: {connection}\r\n\r\n"
        );
        let (status, body) = raw(http, &request).await;
        assert_eq!(status, 200, "{connection}");
        let heard = told(&body);
        assert!(
            heard.iter().any(|line| line == "remote-user: ada"),
            "{connection}: {heard:?}"
        );
    }
}
