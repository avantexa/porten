//! PHP sites, against a stand-in for php-fpm that reports what it was
//! asked to run.

mod common;

use std::collections::HashMap;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn record(kind: u8, content: &[u8]) -> Vec<u8> {
    let len = (content.len() as u16).to_be_bytes();
    let mut out = vec![1, kind, 0, 1, len[0], len[1], 0, 0];
    out.extend_from_slice(content);
    out
}

fn params(mut data: &[u8]) -> HashMap<String, String> {
    fn length(data: &mut &[u8]) -> usize {
        if data[0] < 128 {
            let n = data[0] as usize;
            *data = &data[1..];
            n
        } else {
            let n = u32::from_be_bytes([data[0] & 0x7f, data[1], data[2], data[3]]) as usize;
            *data = &data[4..];
            n
        }
    }
    let mut out = HashMap::new();
    while !data.is_empty() {
        let (name, value) = (length(&mut data), length(&mut data));
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).to_string();
        out.insert(text(&data[..name]), text(&data[name..name + value]));
        data = &data[name + value..];
    }
    out
}

/// A FastCGI server whose every "script" prints the variables it was given.
async fn fake_php() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut vars, mut body) = (Vec::new(), Vec::new());
                loop {
                    let mut header = [0u8; 8];
                    if conn.read_exact(&mut header).await.is_err() {
                        return;
                    }
                    let len = u16::from_be_bytes([header[4], header[5]]) as usize;
                    let mut content = vec![0u8; len + header[6] as usize];
                    conn.read_exact(&mut content).await.unwrap();
                    match header[1] {
                        4 => vars.extend_from_slice(&content[..len]),
                        5 if len == 0 => break,
                        5 => body.extend_from_slice(&content[..len]),
                        _ => {}
                    }
                }
                let vars = params(&vars);
                let var = |name: &str| vars.get(name).cloned().unwrap_or_default();
                let query = var("QUERY_STRING");
                let mut out = String::new();
                if query.contains("slow") {
                    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                }
                if query.contains("wrong") {
                    out.push_str("Status: 401 Unauthorized\r\n");
                }
                if query.contains("status=404") {
                    out.push_str("Status: 404 Not Found\r\n");
                }
                if query.contains("login") {
                    out.push_str("Location: /login\r\n");
                }
                if query.contains("said=100") {
                    out.push_str("Content-Length: 100\r\n");
                }
                out.push_str("Content-Type: text/html; charset=UTF-8\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n");
                if query.contains("said=100") {
                    // More than it said, by far.
                    out.push_str(&"0123456789".repeat(50_000));
                } else if query.contains("big") {
                    out.push_str(&"x".repeat(200_000));
                } else {
                    let file = var("SCRIPT_FILENAME");
                    let root = var("DOCUMENT_ROOT");
                    out.push_str(&format!(
                        "file={} name={} info={} uri={} method={} len={} body={} https={} env={} remote={} test={} proxy={}",
                        file.strip_prefix(&root).unwrap_or(&file),
                        var("SCRIPT_NAME"),
                        var("PATH_INFO"),
                        var("REQUEST_URI"),
                        var("REQUEST_METHOD"),
                        var("CONTENT_LENGTH"),
                        String::from_utf8_lossy(&body),
                        var("HTTPS"),
                        var("APP_ENV"),
                        var("REMOTE_ADDR"),
                        var("HTTP_X_TEST"),
                        var("HTTP_PROXY"),
                    ));
                }
                let mut reply = Vec::new();
                for chunk in out.as_bytes().chunks(60_000) {
                    reply.extend(record(6, chunk));
                }
                reply.extend(record(7, b"PHP Warning: something to say"));
                reply.extend(record(6, b""));
                reply.extend(record(3, &[0; 8]));
                let _ = conn.write_all(&reply).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn runs_scripts_and_serves_files() {
    let dir = tempfile::tempdir().unwrap();
    let site = dir.path().join("site");
    std::fs::create_dir_all(site.join("blog")).unwrap();
    std::fs::create_dir_all(site.join("uploads")).unwrap();
    std::fs::create_dir_all(site.join("docs")).unwrap();
    for script in ["index.php", "info.php", "blog/index.php"] {
        std::fs::write(site.join(script), "<?php").unwrap();
    }
    std::fs::write(site.join("style.css"), "body{}").unwrap();
    std::fs::write(site.join("uploads/evil.jpg"), "<?php evil").unwrap();
    std::fs::write(site.join("docs/index.html"), "docs").unwrap();
    std::fs::write(site.join(".env"), "SECRET=1").unwrap();

    let php = fake_php().await;
    let upstream = Upstream::start("other").await;
    let port = free_port();
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n}}\n\
             http://php.test {{\n header X-Site yes\n php_fastcgi :{php} {{\n  root site\n  env APP_ENV test\n  max_body 1KB\n }}\n}}\n\
             http://mounted.test {{\n php_fastcgi /app/* :{php} {{\n  root site\n }}\n reverse_proxy :{}\n}}\n\
             http://down.test {{\n php_fastcgi :{} {{\n  root site\n }}\n}}\n",
            upstream.port,
            free_port()
        ),
        port,
        &[],
    );
    let page = |host: &'static str, path: &'static str| async move {
        let reply = get(port, host, path).await;
        (reply.status, reply.body)
    };
    let ran = |body: &str, what: &str| body.split(' ').any(|part| part == what);

    // Files that are not scripts are served as they are.
    let css = get(port, "php.test", "/style.css").await;
    assert_eq!((css.status, css.body.as_str()), (200, "body{}"));
    assert_eq!(css.header("content-type"), "text/css; charset=utf-8");
    assert_eq!(page("php.test", "/docs/").await, (200, "docs".into()));
    assert_eq!(page("php.test", "/.env").await.0, 404);

    // A script that exists is run, with what follows it in the path.
    let info = get(port, "php.test", "/info.php?x=1").await;
    assert_eq!(info.status, 200);
    for expected in [
        "file=/info.php",
        "name=/info.php",
        "info=",
        "uri=/info.php?x=1",
        "method=GET",
        "len=0",
        "env=test",
        "remote=127.0.0.1",
        "https=",
    ] {
        assert!(ran(&info.body, expected), "{expected} in {}", info.body);
    }
    assert_eq!(info.header("content-type"), "text/html; charset=UTF-8");
    assert_eq!(info.header("x-site"), "yes");
    assert_eq!(info.headers.get_all("set-cookie").iter().count(), 2);
    let (_, body) = page("php.test", "/blog/index.php/2024/first").await;
    assert!(
        ran(&body, "name=/blog/index.php") && ran(&body, "info=/2024/first"),
        "{body}"
    );

    // A directory runs its index, after a redirect to the slash.
    let (_, body) = page("php.test", "/blog/").await;
    assert!(ran(&body, "name=/blog/index.php"), "{body}");
    let bare = get(port, "php.test", "/blog?p=1").await;
    assert_eq!((bare.status, bare.header("location")), (308, "/blog/?p=1"));

    // Anything else is for the application's front controller.
    let (status, body) = page("php.test", "/some/pretty/url?p=1").await;
    assert_eq!(status, 200);
    assert!(
        ran(&body, "name=/index.php") && ran(&body, "uri=/some/pretty/url?p=1"),
        "{body}"
    );
    // Including a path that only looks like a script: an upload is never run.
    let (_, body) = page("php.test", "/uploads/evil.jpg/x.php").await;
    assert!(ran(&body, "file=/index.php"), "{body}");
    let (status, body) = page("php.test", "/uploads/evil.jpg").await;
    assert_eq!((status, body.as_str()), (200, "<?php evil"));

    // The request body and headers reach the script.
    let post = client()
        .post(format!("http://127.0.0.1:{port}/info.php"))
        .header("X-Test", "hello")
        .header("Proxy", "http://evil.example")
        .body("a=1&b=2");
    let posted = send(post, "php.test").await;
    for expected in [
        "method=POST",
        "len=7",
        "body=a=1&b=2",
        "test=hello",
        "proxy=",
    ] {
        assert!(ran(&posted.body, expected), "{expected} in {}", posted.body);
    }
    let large = client()
        .post(format!("http://127.0.0.1:{port}/info.php"))
        .body("x".repeat(2000));
    assert_eq!(send(large, "php.test").await.status, 413);

    // What the script says about the response is passed on.
    assert_eq!(page("php.test", "/info.php?status=404").await.0, 404);
    let login = get(port, "php.test", "/info.php?login").await;
    assert_eq!((login.status, login.header("location")), (302, "/login"));
    let big = get(port, "php.test", "/info.php?big").await;
    assert_eq!((big.status, big.body.len()), (200, 200_000));
    let head = send(
        client().head(format!("http://127.0.0.1:{port}/info.php")),
        "php.test",
    )
    .await;
    assert_eq!((head.status, head.body.as_str()), (200, ""));

    // A client that waits to be told to send its body is told, and one
    // whose body is longer than a script may have is refused instead.
    let wait = std::time::Duration::from_millis(600);
    let ask = |length: usize| {
        format!(
            "POST /info.php HTTP/1.1\r\nHost: php.test\r\nContent-Length: {length}\r\nExpect: 100-continue\r\n\r\n"
        )
    };
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    conn.write_all(ask(5).as_bytes()).await.unwrap();
    assert_eq!(
        heard(&mut conn, wait).await,
        "HTTP/1.1 100 Continue\r\n\r\n"
    );
    conn.write_all(b"hello").await.unwrap();
    let answer = heard(&mut conn, wait).await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    conn.write_all(ask(5000).as_bytes()).await.unwrap();
    let answer = heard(&mut conn, wait).await;
    assert!(answer.starts_with("HTTP/1.1 413 "), "{answer}");
    assert!(!answer.contains("100 Continue"), "{answer}");

    // Mounted under a path, next to other routes.
    let (_, body) = page("mounted.test", "/app/info.php/extra").await;
    assert!(
        ran(&body, "name=/app/info.php") && ran(&body, "info=/extra"),
        "{body}"
    );
    let (_, body) = page("mounted.test", "/app/anything").await;
    assert!(ran(&body, "name=/app/index.php"), "{body}");
    assert_eq!(
        get(port, "mounted.test", "/elsewhere").await.upstream(),
        "other"
    );

    // A server that is not there is a bad gateway, and scripts' complaints
    // are logged.
    assert_eq!(page("down.test", "/info.php").await.0, 502);
    assert!(
        proxy
            .log()
            .contains("/info.php wrote to its error output: PHP Warning: something to say"),
        "{}",
        proxy.log()
    );
}

#[tokio::test]
async fn bodies_that_were_looked_at_reach_the_script() {
    let dir = tempfile::tempdir().unwrap();
    let site = dir.path().join("site");
    std::fs::create_dir_all(&site).unwrap();
    std::fs::write(site.join("index.php"), "<?php").unwrap();
    let php = fake_php().await;
    let port = free_port();
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n log json\n}}\n\
             http://php.test {{\n protect {{\n  body on\n }}\n php_fastcgi :{php} {{\n  root site\n }}\n}}\n\
             http://strict.test {{\n protect strict {{\n  body on\n }}\n php_fastcgi :{php} {{\n  root site\n  max_body 1KB\n }}\n}}\n"
        ),
        port,
        &[],
    );
    let post = |body: &'static str| async move {
        let request = client()
            .post(format!("http://127.0.0.1:{port}/index.php"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body);
        send(request, "php.test").await
    };
    // The body is read by the proxy first, and the script still gets all
    // of it, whether something was found in it or not.
    let plain = post("user=ada&note=hello").await;
    assert!(
        plain.body.contains(" len=19 body=user=ada&note=hello "),
        "{}",
        plain.body
    );
    let attack = post("user=ada&password=%27+or+1%3D1--").await;
    assert_eq!(attack.status, 200);
    assert!(
        attack
            .body
            .contains(" len=32 body=user=ada&password=%27+or+1%3D1-- "),
        "{}",
        attack.body
    );
    eventually("the log", || async {
        proxy.log().contains("\"rule\":\"sql_injection\"")
    })
    .await;
    let log = proxy.log();
    let line = log.lines().find(|l| l.contains("sql_injection")).unwrap();
    assert!(
        line.contains("\"security\":\"struck\"")
            && line.contains("\"param\":\"password\"")
            && line.contains("\"where\":\"body\""),
        "{line}"
    );

    // A body without a length that was read first to be looked at is
    // still held to what a script may have.
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let chunk = "x".repeat(1000);
    let request = format!(
        "POST /index.php HTTP/1.1\r\nHost: strict.test\r\nContent-Type: text/plain\r\n\
         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
         3e8\r\n{chunk}\r\n3e8\r\n{chunk}\r\n0\r\n\r\n"
    );
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = conn.read_to_end(&mut answer).await;
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.starts_with("HTTP/1.1 413 "), "{answer}");
}

/// A body for a script that does not say how long it is, and whose client
/// stops for a while before the rest of it, is read whole for the script
/// after the proxy stopped waiting for it: it is looked at then, before
/// the script runs. What is in it counts, and where that is refused the
/// script is not run (the second look at the review of 2026-12-13).
#[tokio::test]
async fn a_body_that_comes_late_is_looked_at_before_the_script_runs() {
    let dir = tempfile::tempdir().unwrap();
    let site = dir.path().join("site");
    std::fs::create_dir_all(&site).unwrap();
    std::fs::write(site.join("index.php"), "<?php").unwrap();
    let php = fake_php().await;
    let port = free_port();
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n log json\n}}\n\
             http://php.test {{\n protect {{\n  body on\n }}\n php_fastcgi :{php} {{\n  root site\n }}\n}}\n\
             http://refusing.test {{\n protect {{\n  body on\n  sql_injection refuse\n }}\n \
             php_fastcgi :{php} {{\n  root site\n }}\n}}\n"
        ),
        port,
        &[],
    );
    let late = |host: &'static str, first: &'static str, rest: &'static str| async move {
        let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let head = format!(
            "POST /index.php HTTP/1.1\r\nHost: {host}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\n\
             Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
             {:x}\r\n{first}\r\n",
            first.len()
        );
        conn.write_all(head.as_bytes()).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        let rest = format!("{:x}\r\n{rest}\r\n0\r\n\r\n", rest.len());
        conn.write_all(rest.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        let _ = conn.read_to_end(&mut answer).await;
        String::from_utf8_lossy(&answer).to_string()
    };
    // Nothing in it: the script has all of it, and nothing is noted.
    let answer = late("php.test", "user=ada&note=", "hello").await;
    assert!(
        answer.starts_with("HTTP/1.1 200 ") && answer.contains(" len=19 body=user=ada&note=hello "),
        "{answer}"
    );
    // An attack: the script has it, as it has one that came at once, and
    // it strikes.
    let answer = late("php.test", "user=ada&password=", "%27+or+1%3D1--").await;
    assert!(
        answer.starts_with("HTTP/1.1 200 ")
            && answer.contains(" len=32 body=user=ada&password=%27+or+1%3D1-- "),
        "{answer}"
    );
    eventually("the log", || async {
        proxy.log().contains("\"rule\":\"sql_injection\"")
    })
    .await;
    let log = proxy.log();
    let lines: Vec<_> = log
        .lines()
        .filter(|l| l.contains("\"msg\":\"request\""))
        .collect();
    assert!(!lines[0].contains("\"security\""), "{}", lines[0]);
    assert!(
        lines[1].contains("\"security\":\"struck\",\"rule\":\"sql_injection\""),
        "{}",
        lines[1]
    );
    // Where it is refused, the script is not run.
    let answer = late("refusing.test", "user=ada&password=", "%27+or+1%3D1--").await;
    assert!(
        answer.starts_with("HTTP/1.1 403 ") && !answer.contains("body="),
        "{answer}"
    );
}

/// A script that says how long its output is and writes more: the client
/// is given what was said and no more, on a site that compresses as on
/// one that does not. What is compressed in one go is kept until it is
/// whole, and all that such a script writes was kept.
#[tokio::test]
async fn a_script_that_writes_more_than_it_said() {
    let dir = tempfile::tempdir().unwrap();
    let site = dir.path().join("site");
    std::fs::create_dir_all(&site).unwrap();
    std::fs::write(site.join("index.php"), "<?php").unwrap();
    let php = fake_php().await;
    let port = free_port();
    let _proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n}}\n\
             http://php.test {{\n php_fastcgi :{php} {{\n  root site\n }}\n}}\n\
             http://zip.test {{\n compress\n php_fastcgi :{php} {{\n  root site\n }}\n}}\n"
        ),
        port,
        &[],
    );
    let said = "0123456789".repeat(10);
    for (host, coding) in [
        ("php.test", "identity"),
        ("zip.test", "identity"),
        ("zip.test", "zstd"),
        ("zip.test", "gzip"),
        ("zip.test", "br"),
    ] {
        let response = client()
            .get(format!("http://127.0.0.1:{port}/index.php?said=100"))
            .header("Host", host)
            .header("Accept-Encoding", coding)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{host} {coding}");
        let compressed = response.headers().get("content-encoding").cloned();
        let body = response.bytes().await.unwrap().to_vec();
        let body = match coding {
            "identity" => {
                assert_eq!(compressed, None, "{host}");
                body
            }
            _ => {
                assert_eq!(compressed.unwrap(), coding, "{host}");
                decoded(coding, &body).unwrap()
            }
        };
        // Not printed where it differs: it was half a megabyte.
        assert!(
            body == said.as_bytes(),
            "{host} {coding}: {} bytes",
            body.len()
        );
    }
}

/// A FastCGI server with workers to count. A script prints as many bytes as
/// `bytes=` in the query says, the alphabet over and over; with `grumble`
/// it prints nothing and writes to its error output without end. A worker
/// is busy from when a request arrives until all of its answer has been
/// taken and the connection closed, which is when php-fpm's is free.
async fn workers(busy: std::sync::Arc<std::sync::atomic::AtomicUsize>) -> u16 {
    use std::sync::atomic::Ordering::Relaxed;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            let busy = busy.clone();
            tokio::spawn(async move {
                let mut vars = Vec::new();
                loop {
                    let mut header = [0u8; 8];
                    if conn.read_exact(&mut header).await.is_err() {
                        return;
                    }
                    let len = u16::from_be_bytes([header[4], header[5]]) as usize;
                    let mut content = vec![0u8; len + header[6] as usize];
                    conn.read_exact(&mut content).await.unwrap();
                    match header[1] {
                        4 => vars.extend_from_slice(&content[..len]),
                        5 if len == 0 => break,
                        _ => {}
                    }
                }
                busy.fetch_add(1, Relaxed);
                let query = params(&vars).remove("QUERY_STRING").unwrap_or_default();
                if query.contains("grumble") {
                    let complaint = record(7, b"PHP Warning: still at it\n");
                    while conn.write_all(&complaint).await.is_ok() {
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    }
                    busy.fetch_sub(1, Relaxed);
                    return;
                }
                let bytes: usize = (query.split('&'))
                    .find_map(|pair| pair.strip_prefix("bytes="))
                    .map_or(0, |n| n.parse().unwrap());
                let out: Vec<u8> = (0..bytes).map(|i| b'a' + (i % 26) as u8).collect();
                let mut reply = record(6, b"Content-Type: text/plain\r\n\r\n");
                for chunk in out.chunks(60_000) {
                    reply.extend(record(6, chunk));
                }
                reply.extend(record(6, b""));
                reply.extend(record(3, &[0; 8]));
                if conn.write_all(&reply).await.is_ok() {
                    // Until the other end has closed.
                    let _ = conn.read(&mut [0u8; 1]).await;
                }
                busy.fetch_sub(1, Relaxed);
            });
        }
    });
    port
}

/// Asks for `path` on a connection that takes in little at a time, and
/// returns it with the answer's head read and its body still to come.
async fn slow_reader(port: u16, path: &str) -> tokio::net::TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(16 * 1024).unwrap();
    // And in small segments, which is what keeps the sender's own buffer
    // small: on Linux that one is sized by the segments of the connection,
    // and over loopback, where they are 64 KiB, takes megabytes for a
    // client that reads nothing.
    // macOS has its own mind about the size, and a small buffer anyway.
    let small = socket2::SockRef::from(&socket).set_tcp_mss(500);
    assert!(small.is_ok() || !cfg!(target_os = "linux"), "{small:?}");
    let mut conn = socket.connect(([127, 0, 0, 1], port).into()).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: php.test\r\nConnection: close\r\n\r\n");
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut first = [0u8; 12];
    conn.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"HTTP/1.1 200");
    conn
}

/// What is left of an answer in chunks, from somewhere in its head on:
/// the body, put together again.
async fn rest_of(mut conn: tokio::net::TcpStream) -> Vec<u8> {
    let mut all = Vec::new();
    conn.read_to_end(&mut all).await.unwrap();
    let at = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let mut left = &all[at..];
    let mut body = Vec::new();
    loop {
        let line = left.windows(2).position(|w| w == b"\r\n").unwrap();
        let size = usize::from_str_radix(std::str::from_utf8(&left[..line]).unwrap(), 16).unwrap();
        if size == 0 {
            return body;
        }
        body.extend_from_slice(&left[line + 2..line + 2 + size]);
        left = &left[line + 2 + size + 2..];
    }
}

/// A FastCGI server has a few workers, and one is busy until all of its
/// answer has been taken off it. An answer of up to a megabyte is taken at
/// once, whatever its client does: a client that reads slowly keeps a
/// connection of the proxy's, and no worker. A larger answer is taken as
/// its client reads it.
#[tokio::test]
async fn a_client_that_reads_slowly_keeps_no_worker() {
    use std::sync::atomic::Ordering::Relaxed;
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    let site = dir.path().join("site");
    std::fs::create_dir_all(&site).unwrap();
    std::fs::write(site.join("index.php"), "<?php").unwrap();
    let busy = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let php = workers(busy.clone()).await;
    let port = free_port();
    let _proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n}}\n\
             http://php.test {{\n php_fastcgi :{php} {{\n  root site\n }}\n}}\n"
        ),
        port,
        &[],
    );
    let expected =
        |bytes: usize| -> Vec<u8> { (0..bytes).map(|i| b'a' + (i % 26) as u8).collect() };

    // Five clients, as many as php-fpm has workers as it comes, that ask
    // for most of a megabyte and read nothing of it.
    let mut slow = Vec::new();
    for _ in 0..5 {
        slow.push(slow_reader(port, "/index.php?bytes=900000").await);
    }
    eventually("the workers to be free", || async {
        busy.load(Relaxed) == 0
    })
    .await;
    // What they read later is all there.
    for conn in slow {
        assert!(rest_of(conn).await == expected(900_000));
    }

    // Sixteen megabytes are not taken ahead of their client: the worker
    // is at it for as long as the client is.
    let large = slow_reader(port, "/index.php?bytes=16000000").await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(busy.load(Relaxed), 1);
    assert!(rest_of(large).await == expected(16_000_000));
    eventually("the worker to be free", || async {
        busy.load(Relaxed) == 0
    })
    .await;
}

/// The server has `timeout` to print something. What a script writes to its
/// error output is not that: one that prints nothing and complains without
/// end is answered for as one that said nothing.
#[tokio::test]
async fn error_output_is_no_answer() {
    use std::sync::atomic::Ordering::Relaxed;
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir().unwrap();
    let site = dir.path().join("site");
    std::fs::create_dir_all(&site).unwrap();
    std::fs::write(site.join("index.php"), "<?php").unwrap();
    let busy = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let php = workers(busy.clone()).await;
    let port = free_port();
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n}}\n\
             http://php.test {{\n php_fastcgi :{php} {{\n  root site\n  timeout 2\n }}\n}}\n"
        ),
        port,
        &[],
    );
    let began = Instant::now();
    assert_eq!(
        get(port, "php.test", "/index.php?grumble").await.status,
        504
    );
    // What it complained of meanwhile is in the log, which is written
    // beside the requests and not by them.
    eventually("the complaint in the log", || async {
        proxy.log().contains("still at it")
    })
    .await;
    let after = began.elapsed();
    assert!(
        (Duration::from_millis(1900)..Duration::from_secs(6)).contains(&after),
        "{after:?}"
    );
    // And the server's connection is closed, which frees its worker.
    eventually("the worker to be free", || async {
        busy.load(Relaxed) == 0
    })
    .await;
}

/// A body for a script keeps the pace of any body, and a large one reaches
/// the script whole.
#[tokio::test]
async fn bodies_for_scripts() {
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir().unwrap();
    let site = dir.path().join("site");
    std::fs::create_dir_all(&site).unwrap();
    std::fs::write(site.join("index.php"), "<?php").unwrap();
    let php = fake_php().await;
    let port = free_port();
    let _proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n}}\n\
             http://php.test {{\n php_fastcgi :{php} {{\n  root site\n }}\n}}\n"
        ),
        port,
        &[],
    );
    // One that comes a byte a second is let go after twenty seconds and
    // what its bytes have earned it.
    let began = Instant::now();
    let trickled = tokio::spawn(async move {
        let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let head = b"POST /index.php HTTP/1.1\r\nHost: php.test\r\nContent-Length: 100000\r\n\r\n";
        conn.write_all(head).await.unwrap();
        let (mut reading, mut writing) = conn.into_split();
        let trickle = tokio::spawn(async move {
            while writing.write_all(b"x").await.is_ok() {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        let mut answer = vec![0u8; 12];
        let read = tokio::time::timeout(Duration::from_secs(40), reading.read_exact(&mut answer));
        read.await.expect("an answer to the trickle").unwrap();
        trickle.abort();
        String::from_utf8_lossy(&answer).to_string()
    });

    // 200,000 bytes are four records to the server, and arrive as sent.
    let body: String = (0..200_000)
        .map(|i| (b'a' + (i % 26) as u8) as char)
        .collect();
    let request = client()
        .post(format!("http://127.0.0.1:{port}/index.php"))
        .body(body.clone());
    let reply = send(request, "php.test").await;
    assert_eq!(reply.status, 200);
    assert!(reply.body.contains("len=200000 "), "{}", &reply.body[..200]);
    assert!(reply.body.contains(&format!("body={body} https=")));

    assert_eq!(trickled.await.unwrap(), "HTTP/1.1 408");
    let after = began.elapsed();
    assert!(
        (Duration::from_secs(19)..Duration::from_secs(27)).contains(&after),
        "{after:?}"
    );
}

/// A script's answer to a client that other requests of its had banned
/// while the script ran is not passed on, nor the cookies it sets: as the
/// upstream's is not, a right password among many sent at once.
#[tokio::test]
async fn a_ban_holds_for_scripts_under_way() {
    let dir = tempfile::tempdir().unwrap();
    let site = dir.path().join("site");
    std::fs::create_dir_all(&site).unwrap();
    std::fs::write(site.join("index.php"), "<?php").unwrap();
    let php = fake_php().await;
    let port = free_port();
    let _proxy = Proxy::start_in(
        dir,
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n trusted_proxies 127.0.0.1\n}}\n\
             http://php.test {{\n ban for 10m after 3 failures\n php_fastcgi :{php} {{\n  root site\n }}\n}}\n"
        ),
        port,
        &[],
    );
    let ask = |query: &'static str| async move {
        let request = client()
            .get(format!("http://127.0.0.1:{port}/index.php?{query}"))
            .header("X-Forwarded-For", "198.51.100.30");
        send(request, "php.test").await
    };
    let slow = tokio::spawn(ask("slow"));
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    for _ in 0..3 {
        assert_eq!(ask("wrong").await.status, 401);
    }
    eventually("the ban", || async { ask("x").await.status == 403 }).await;
    let slow = slow.await.unwrap();
    assert_eq!(
        (slow.status, slow.body.as_str(), slow.header("set-cookie")),
        (403, "Forbidden\n", "")
    );
}
