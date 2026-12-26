//! `query` of a `cache`: what of a request's query a page is asked for and
//! kept with.

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// An upstream whose every answer is good for a minute and says what it
/// was asked: the how-manieth request it is, and the path and query.
struct Pages {
    port: u16,
    /// Method and target of each request, as they came.
    asked: Arc<Mutex<Vec<String>>>,
}

impl Pages {
    async fn start() -> Pages {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let heard = asked.clone();
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                let heard = heard.clone();
                tokio::spawn(async move {
                    loop {
                        // No request here brings a body.
                        let (mut head, mut buf) = (Vec::new(), [0u8; 4096]);
                        while !head.ends_with(b"\r\n\r\n") {
                            match conn.read(&mut buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => head.extend_from_slice(&buf[..n]),
                            }
                        }
                        let head = String::from_utf8_lossy(&head).to_string();
                        let mut line = head.split(' ');
                        let (Some(method), Some(target)) = (line.next(), line.next()) else {
                            return;
                        };
                        let nth = {
                            let mut heard = heard.lock().unwrap();
                            heard.push(format!("{method} {target}"));
                            heard.len()
                        };
                        // What a `header_up` made of the query, if any.
                        let made = head
                            .lines()
                            .find_map(|line| {
                                line.strip_prefix("X-Q: ").or(line.strip_prefix("x-q: "))
                            })
                            .map(|made| format!(" q={made}"))
                            .unwrap_or_default();
                        let body = format!("{nth} {target}{made}");
                        let answer = format!(
                            "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        if conn.write_all(answer.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Pages { port, asked }
    }

    /// The requests that came, each as its method and target.
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

/// The body of the answer to a request with the target as it is written
/// here: no client between that would write a query its own way.
async fn asked_for(port: u16, method: &str, target: &str) -> String {
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let request = format!(
        "{method} {target} HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    conn.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 200 "), "{target}: {answer}");
    answer.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
}

/// A page is asked for with the parameters that its `cache` names and no
/// others, and kept by those: a flood that adds a new parameter to each
/// request asks the upstream once. What the upstream is sent and what its
/// answer is kept under are one thing, however a query is written.
#[tokio::test]
async fn a_page_is_asked_for_and_kept_with_the_named_parameters_only() {
    let pages = Pages::start().await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n}}\n\
             http://a.test {{\n cache /only/* {{\n  query only id lang\n }}\n cache /none/* {{\n  query none\n }}\n \
             cache /all/* {{\n  query all\n }}\n cache /plain/*\n reverse_proxy :{}\n}}\n",
            pages.port
        ),
        port,
    );
    let get = |target: String| async move { asked_for(port, "GET", &target).await };

    // A parameter that is not named, new each time.
    for n in 0..40 {
        assert_eq!(get(format!("/only/flood?x={n}")).await, "1 /only/flood");
    }
    assert_eq!(get("/only/flood".into()).await, "1 /only/flood");
    assert_eq!(pages.asked(), ["GET /only/flood"]);
    // One that is named makes two pages of two values.
    assert_eq!(
        get("/only/flood?id=1&x=1".into()).await,
        "2 /only/flood?id=1"
    );
    assert_eq!(
        get("/only/flood?id=2&x=2".into()).await,
        "3 /only/flood?id=2"
    );
    assert_eq!(
        get("/only/flood?x=3&id=1".into()).await,
        "2 /only/flood?id=1"
    );

    // However a query is written, the upstream is asked for what is left
    // of it as the proxy takes it apart, and the answer is kept under
    // that: asked for directly, it is the one that is kept.
    let mut nth = 3;
    for (sent, left) in [
        // What an upstream may read as a second parameter is part of the
        // one that stays, and of what the page is kept under.
        ("/only/a?id=1;x=2", "/only/a?id=1;x=2"),
        ("/only/b?id=1&id=2&x=3", "/only/b?id=1&id=2"),
        // No name is read with another case, or decoded.
        ("/only/c?ID=1", "/only/c"),
        ("/only/d?%69d=1", "/only/d"),
        ("/only/e?i%64=1&lang=en", "/only/e?lang=en"),
        ("/only/f?&&id=1&", "/only/f?id=1"),
        ("/only/g?id", "/only/g?id"),
        ("/only/h?", "/only/h"),
        ("/only/i?lang=en&x=1&id=7", "/only/i?lang=en&id=7"),
        ("/only/j?idx=1&=2&x", "/only/j"),
        ("/none/k?id=1&x=2", "/none/k"),
        ("/none/l?", "/none/l"),
    ] {
        nth += 1;
        assert_eq!(get(sent.into()).await, format!("{nth} {left}"), "{sent}");
        assert_eq!(get(left.into()).await, format!("{nth} {left}"), "{sent}");
        assert_eq!(pages.asked().len(), nth, "{sent}");
        assert_eq!(pages.asked()[nth - 1], format!("GET {left}"), "{sent}");
    }

    // Without the word, or with `all`, a query is passed on and kept by as
    // it is sent, as ever.
    for (sent, again) in [
        ("/all/m?x=1", false),
        ("/all/m?x=2", false),
        ("/all/m?x=1", true),
        ("/plain/n?x=1&id=1", false),
        ("/plain/n?id=1&x=1", false),
        ("/plain/n?", false),
        ("/plain/n", false),
    ] {
        let before = pages.asked().len();
        let body = get(sent.into()).await;
        assert!(body.ends_with(&format!(" {sent}")), "{sent}: {body}");
        assert_eq!(pages.asked().len() == before, again, "{sent}");
    }

    // A request that may change a page is passed on as it is, and the
    // page is forgotten as it is kept: without the parameter that it is
    // not kept by.
    let before = pages.asked().len();
    let written = asked_for(port, "POST", "/only/flood?x=9&id=1").await;
    assert_eq!(written, format!("{} /only/flood?x=9&id=1", before + 1));
    assert_eq!(pages.asked()[before], "POST /only/flood?x=9&id=1");
    let anew = get("/only/flood?id=1".into()).await;
    assert_eq!(anew, format!("{} /only/flood?id=1", before + 2));
    // The page with another value of it is not.
    assert_eq!(get("/only/flood?id=2".into()).await, "3 /only/flood?id=2");
}

/// A log line of Apache's formats says what the client asked for: a
/// flood's parameters are there to be seen.
#[tokio::test]
async fn the_log_has_the_query_as_it_was_asked() {
    let pages = Pages::start().await;
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let access = dir.path().join("access.log");
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n log common\n access_log {}\n}}\n\
             http://a.test {{\n cache {{\n  query none\n }}\n reverse_proxy :{}\n}}\n",
            access.display(),
            pages.port
        ),
        port,
    );
    assert_eq!(asked_for(port, "GET", "/page?x=1").await, "1 /page");
    assert_eq!(asked_for(port, "GET", "/page?x=2").await, "1 /page");
    eventually("the lines of both requests", || async {
        let written = std::fs::read_to_string(&access).unwrap_or_default();
        written.contains("\"GET /page?x=1 HTTP/1.1\" 200 ")
            && written.contains("\"GET /page?x=2 HTTP/1.1\" 200 ")
    })
    .await;
}

/// What is made of a request after its `cache` sees what is left of the
/// query, and not what was sent: a header for the upstream cannot carry a
/// parameter that the page is not kept by. So for a client of HTTP/2, a
/// `HEAD` and a request that a `rewrite` gave its query. A request that
/// the cache does not answer keeps its query.
#[tokio::test]
async fn what_follows_the_cache_has_what_is_left_of_the_query() {
    let pages = Pages::start().await;
    let port = free_port();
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
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n}}\n\
             http://a.test {{\n cache {{\n  query only id\n }}\n basic_auth /private/* ada {hash}\n \
             rewrite /short/* /long/{{rest}}?id=5&x=1\n \
             reverse_proxy :{} {{\n  header_up X-Q {{query}}\n }}\n}}\n",
            pages.port
        ),
        port,
    );
    // The header is made of what is left, not of what was sent.
    assert_eq!(
        asked_for(port, "GET", "/made?id=1&x=secret").await,
        "1 /made?id=1 q=id=1"
    );
    // The one that is kept, for a request with another parameter.
    assert_eq!(
        asked_for(port, "GET", "/made?x=other&id=1").await,
        "1 /made?id=1 q=id=1"
    );

    // A client of HTTP/2.
    let client = client();
    let over_h2 = reqwest::Client::builder()
        .http2_prior_knowledge()
        .resolve("a.test", ([127, 0, 0, 1], port).into())
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();
    let url = format!("http://a.test:{port}/h2?id=2&x=1");
    let answer = over_h2.get(url).send().await;
    let answer = answer.unwrap();
    assert_eq!(answer.version(), reqwest::Version::HTTP_2);
    assert_eq!(answer.text().await.unwrap(), "2 /h2?id=2 q=id=2");

    // A `HEAD`.
    asked_for(port, "HEAD", "/head?x=1&id=3").await;
    let asked = pages.asked();
    assert_eq!(asked.len(), 3);
    assert!(asked[2].ends_with(" /head?id=3"), "{asked:?}");

    // A query that a `rewrite` wrote is held to the names as any other.
    assert_eq!(
        asked_for(port, "GET", "/short/a").await,
        "4 /long/a?id=5 q=id=5"
    );

    // A client that is asked who it is has its request passed on as it
    // is: nothing is kept for it.
    for nth in [5, 6] {
        let url = format!("http://127.0.0.1:{port}/private/a?x=1&id=1");
        let request = client.get(url).header("host", "a.test");
        let answer = request.basic_auth("ada", Some("s3cret")).send().await;
        assert_eq!(
            answer.unwrap().text().await.unwrap(),
            format!("{nth} /private/a?x=1&id=1 q=x=1&id=1")
        );
    }
}
