mod common;

use std::collections::HashMap;
use std::time::Duration;

use common::*;

fn global(http_port: u16) -> String {
    format!("{{\n bind 127.0.0.1\n http_port {http_port}\n grace_period 1\n}}\n")
}

#[tokio::test]
async fn routes_by_host_and_path() {
    let (a, b, api) = (
        Upstream::start("a").await,
        Upstream::start("b").await,
        Upstream::start("api").await,
    );
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n reverse_proxy :{}\n reverse_proxy /api/* :{}\n}}\n\
             http://b.test, http://*.b.test {{\n reverse_proxy /only/* 127.0.0.1:{}\n}}\n",
            global(port),
            a.port,
            api.port,
            b.port
        ),
        port,
    );

    assert_eq!(get(port, "a.test", "/").await.upstream(), "a");
    assert_eq!(get(port, "A.TEST", "/anything?x=1").await.upstream(), "a");
    assert_eq!(get(port, "a.test", "/api/users").await.upstream(), "api");
    assert_eq!(get(port, "a.test", "/api").await.upstream(), "api");
    assert_eq!(get(port, "a.test", "/apix").await.upstream(), "a");
    assert_eq!(get(port, "b.test", "/only/x").await.upstream(), "b");
    assert_eq!(
        get(port, "deep.sub.b.test", "/only/x").await.upstream(),
        "b"
    );

    let unknown = get(port, "nope.test", "/").await;
    assert_eq!(unknown.status, 404);
    assert_eq!(unknown.body, "No site is configured for this host\n");
    assert_eq!(get(port, "b.test", "/elsewhere").await.status, 404);
}

#[tokio::test]
async fn forwards_request_details() {
    let a = Upstream::start("a").await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n reverse_proxy :{}\n}}\n",
            global(port),
            a.port
        ),
        port,
    );

    let reply = send(
        client()
            .post(format!("http://127.0.0.1:{port}/submit?q=1"))
            .header("X-Forwarded-For", "203.0.113.9")
            .header("X-Forwarded-Proto", "https")
            .header("X-Forwarded-Host", "evil.test")
            .body("payload"),
        "a.test",
    )
    .await;
    let head = reply.body.to_lowercase();
    assert!(head.contains("post /submit?q=1 http/1.1"), "{head}");
    assert!(head.contains("host: a.test"), "{head}");
    // The client is not a trusted proxy, so its claims are replaced.
    assert!(head.contains("x-forwarded-for: 127.0.0.1\r\n"), "{head}");
    assert!(!head.contains("203.0.113.9"), "{head}");
    assert!(!head.contains("evil.test"), "{head}");
    assert!(head.contains("x-forwarded-proto: http"), "{head}");
    assert!(head.contains("x-forwarded-host: a.test"), "{head}");
}

#[tokio::test]
async fn balances_and_fails_over() {
    let (one, two) = (Upstream::start("one").await, Upstream::start("two").await);
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}:{port} {{\n reverse_proxy :{} :{}\n}}\n",
            global(free_port()),
            one.port,
            two.port
        ),
        port,
    );

    let mut seen: HashMap<String, u32> = HashMap::new();
    for _ in 0..10 {
        *seen
            .entry(get(port, "x", "/").await.upstream().to_string())
            .or_default() += 1;
    }
    assert_eq!(seen, HashMap::from([("one".into(), 5), ("two".into(), 5)]));

    // With one upstream gone, refused connections are retried on the other,
    // so no request fails even before the health check notices.
    two.stop().await;
    for _ in 0..10 {
        let reply = get(port, "x", "/").await;
        assert_eq!((reply.status, reply.upstream()), (200, "one"));
    }

    // With both gone the client gets a 502.
    one.stop().await;
    assert_eq!(get(port, "x", "/").await.status, 502);
}

#[tokio::test]
async fn health_check_removes_and_restores_upstream() {
    let (one, two) = (Upstream::start("one").await, Upstream::start("two").await);
    let two_port = two.port;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}:{port} {{\n reverse_proxy :{} :{two_port} {{\n  health_check /up\n }}\n}}\n",
            global(free_port()),
            one.port
        ),
        port,
    );
    two.stop().await;

    // Health checks run every 5 seconds and two failures remove a backend.
    tokio::time::sleep(Duration::from_secs(12)).await;
    // Once it is out of rotation, nothing is sent its way: start a server
    // there that would be visible if it were still selected.
    let _two = Upstream::start_on("two-back", two_port).await;
    let first = get(port, "x", "/").await.upstream().to_string();
    assert_eq!(first, "one");

    // One successful check brings it back.
    tokio::time::sleep(Duration::from_secs(7)).await;
    let mut names: Vec<String> = Vec::new();
    for _ in 0..4 {
        names.push(get(port, "x", "/").await.upstream().to_string());
    }
    names.sort();
    assert_eq!(names, ["one", "one", "two-back", "two-back"]);
}

#[tokio::test]
async fn serves_static_files() {
    let dir = tempfile::tempdir().unwrap();
    let site = dir.path().join("site");
    std::fs::create_dir_all(site.join("docs/guide")).unwrap();
    std::fs::write(site.join("index.html"), "<h1>home</h1>").unwrap();
    std::fs::write(site.join("app.js"), "let x;").unwrap();
    std::fs::write(site.join("empty.txt"), "").unwrap();
    std::fs::write(site.join(".env"), "SECRET=1").unwrap();
    std::fs::write(site.join("docs/guide/index.html"), "guide").unwrap();
    std::fs::write(dir.path().join("outside.txt"), "outside").unwrap();
    let big = "0123456789".repeat(30_000);
    std::fs::write(site.join("big.txt"), &big).unwrap();

    let port = free_port();
    let _proxy = Proxy::start_in(
        dir,
        &format!(
            "{}:{port} {{\n file_server {{\n  root site\n }}\n file_server /manual/* {{\n  root site/docs\n  browse\n }}\n}}\n",
            global(free_port())
        ),
        port,
        &[],
    );

    let home = get(port, "x", "/").await;
    assert_eq!((home.status, home.body.as_str()), (200, "<h1>home</h1>"));
    assert_eq!(home.header("content-type"), "text/html; charset=utf-8");
    assert!(!home.header("last-modified").is_empty());

    let js = get(port, "x", "/app.js?v=2").await;
    assert_eq!(js.body, "let x;");
    assert_eq!(js.header("content-type"), "text/javascript; charset=utf-8");

    assert_eq!(get(port, "x", "/big.txt").await.body, big);
    assert_eq!(home.header("accept-ranges"), "bytes");

    // Parts of a file, as a video player or a resumed download asks for.
    let part = |range: &'static str| async move {
        let request = client()
            .get(format!("http://127.0.0.1:{port}/big.txt"))
            .header("Range", range);
        send(request, "x").await
    };
    let middle = part("bytes=100005-100014").await;
    assert_eq!((middle.status, middle.body.as_str()), (206, "5678901234"));
    assert_eq!(middle.header("content-range"), "bytes 100005-100014/300000");
    assert_eq!(middle.header("content-length"), "10");
    let tail = part("bytes=-4").await;
    assert_eq!((tail.status, tail.body.as_str()), (206, "6789"));
    let rest = part("bytes=299990-").await;
    assert_eq!(rest.header("content-range"), "bytes 299990-299999/300000");
    assert_eq!(rest.body, "0123456789");
    let beyond = part("bytes=300000-").await;
    assert_eq!(
        (beyond.status, beyond.header("content-range")),
        (416, "bytes */300000")
    );
    // Several ranges at once are not supported: the whole file is sent.
    let several = part("bytes=0-1,5-6").await;
    assert_eq!((several.status, several.body.len()), (200, 300_000));
    let empty = get(port, "x", "/empty.txt").await;
    assert_eq!((empty.status, empty.body.as_str()), (200, ""));

    // A directory without an index is listed only where browsing is on.
    assert_eq!(get(port, "x", "/docs/").await.status, 404);
    let listed = get(port, "x", "/manual/").await;
    assert_eq!(listed.status, 200);
    assert_eq!(listed.header("content-type"), "text/html; charset=utf-8");
    assert!(
        listed.body.contains("<h1>Index of /manual/</h1>"),
        "{}",
        listed.body
    );
    assert!(
        listed.body.contains("<a href=\"guide/\">guide/</a>"),
        "{}",
        listed.body
    );
    // One with an index still serves the index.
    assert_eq!(get(port, "x", "/manual/guide/").await.body, "guide");

    // Directories: index.html with a trailing slash, a redirect without.
    assert_eq!(get(port, "x", "/docs/guide/").await.body, "guide");
    let redirect = get(port, "x", "/docs/guide?a=b").await;
    assert_eq!(
        (redirect.status, redirect.header("location")),
        (308, "/docs/guide/?a=b")
    );
    assert_eq!(get(port, "x", "/docs/").await.status, 404);

    // A mounted directory: the matched prefix is removed.
    assert_eq!(get(port, "x", "/manual/guide/").await.body, "guide");
    let mount = get(port, "x", "/manual").await;
    assert_eq!((mount.status, mount.header("location")), (308, "/manual/"));

    // Things that must not be served.
    assert_eq!(get(port, "x", "/missing.txt").await.status, 404);
    assert_eq!(get(port, "x", "/.env").await.status, 404);
    assert_eq!(
        get(port, "x", "/docs/..%2f..%2foutside.txt").await.status,
        400
    );

    // Conditional and non-GET requests.
    let url = format!("http://127.0.0.1:{port}/app.js");
    let cached = send(
        client()
            .get(&url)
            .header("If-Modified-Since", js.header("last-modified")),
        "x",
    )
    .await;
    assert_eq!((cached.status, cached.body.as_str()), (304, ""));
    let head = send(client().head(&url), "x").await;
    assert_eq!(
        (
            head.status,
            head.header("content-length"),
            head.body.as_str()
        ),
        (200, "6", "")
    );
    let post = send(client().post(&url), "x").await;
    assert_eq!((post.status, post.header("allow")), (405, "GET, HEAD"));
}

#[tokio::test]
async fn slow_upstream_times_out() {
    let slow = Upstream::start_slow("slow", Duration::from_secs(4)).await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://short.test {{\n reverse_proxy :{} {{\n  timeout 1\n }}\n}}\n\
             http://long.test {{\n reverse_proxy :{}\n}}\n",
            global(port),
            slow.port,
            slow.port
        ),
        port,
    );

    // Answered once the timeout passes, without trying the upstream again.
    let asked = std::time::Instant::now();
    assert_eq!(get(port, "short.test", "/").await.status, 504);
    let waited = asked.elapsed();
    assert!(
        waited >= Duration::from_secs(1) && waited < Duration::from_millis(2500),
        "{waited:?}"
    );

    // The default leaves a slow answer alone.
    let reply = get(port, "long.test", "/").await;
    assert_eq!((reply.status, reply.upstream()), (200, "slow"));
}

#[tokio::test]
async fn idle_client_connection_is_closed() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let a = Upstream::start("a").await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n idle_timeout 2\n}}\n\
             http://a.test {{\n reverse_proxy :{}\n}}\n",
            a.port
        ),
        port,
    );

    let connect = || tokio::net::TcpStream::connect(("127.0.0.1", port));
    let mut conn = connect().await.unwrap();
    // One that never asks for anything, and one that begins to and stops.
    let (mut silent, mut begun) = (connect().await.unwrap(), connect().await.unwrap());
    begun.write_all(b"GET / HT").await.unwrap();
    let mut buf = vec![0u8; 8192];
    // Two requests, a second apart, share the connection.
    for _ in 0..2 {
        conn.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
            .await
            .unwrap();
        let n = conn.read(&mut buf).await.unwrap();
        assert!(buf[..n].starts_with(b"HTTP/1.1 200"), "{n} bytes");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    // With nothing more to say, the proxy hangs up.
    let closed = tokio::time::timeout(Duration::from_secs(4), conn.read(&mut buf)).await;
    assert!(matches!(closed, Ok(Ok(0))), "{closed:?}");
    // The others have been open for longer than that by now, to no more
    // use, and are gone as well.
    for (idle, name) in [(&mut silent, "silent"), (&mut begun, "begun")] {
        let closed = tokio::time::timeout(Duration::from_secs(1), idle.read(&mut buf)).await;
        assert!(matches!(closed, Ok(Ok(0))), "{name}: {closed:?}");
    }
}

/// What a connection gets that is written to: the head and body of the
/// answer, up to the proxy closing the connection or a moment of nothing.
async fn answer_on(conn: &mut tokio::net::TcpStream, request: &str) -> (String, bool) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut all = Vec::new();
    let mut some = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(2), conn.read(&mut some)).await {
            Ok(Ok(0)) => return (String::from_utf8_lossy(&all).to_string(), true),
            Ok(Ok(n)) => all.extend_from_slice(&some[..n]),
            _ => return (String::from_utf8_lossy(&all).to_string(), false),
        }
    }
}

/// A connection that is open with nothing asked on it when a shutdown
/// begins is not closed under its client: one that had been used and one
/// that was only just made are each answered once more, and told with the
/// answer that it was the last. A client cannot be told any other way over
/// HTTP/1.1, and its next request may be on its way.
#[tokio::test]
async fn in_a_shutdown_an_idle_connection_is_answered_once_more() {
    let a = Upstream::start("a").await;
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 10\n}}\n\
             http://a.test {{\n reverse_proxy :{}\n}}\n",
            a.port
        ),
        port,
    );
    let request = "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let connect = || tokio::net::TcpStream::connect(("127.0.0.1", port));
    let (mut used, mut made) = (connect().await.unwrap(), connect().await.unwrap());
    let (first, closed) = answer_on(&mut used, request).await;
    assert!(first.starts_with("HTTP/1.1 200") && !closed, "{first}");
    assert!(!first.to_ascii_lowercase().contains("connection: close"));

    proxy.signal("TERM");
    // Well past the moment at which they used to be closed.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(connect().await.is_err(), "the port is still open");
    for (conn, which) in [(&mut used, "used"), (&mut made, "only just made")] {
        let (answer, closed) = answer_on(conn, request).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{which}: {answer:?}");
        assert!(
            answer.to_ascii_lowercase().contains("connection: close") && closed,
            "{which}: {answer}"
        );
    }
}

/// Left open in a shutdown, an idle connection has its idle time and no
/// more, however long the grace period is.
#[tokio::test]
async fn in_a_shutdown_an_idle_connection_has_its_time_and_no_more() {
    use tokio::io::AsyncReadExt;
    let a = Upstream::start("a").await;
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 60\n idle_timeout 5\n}}\n\
             http://a.test {{\n reverse_proxy :{}\n}}\n",
            a.port
        ),
        port,
    );
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (first, closed) = answer_on(&mut conn, "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").await;
    assert!(first.starts_with("HTTP/1.1 200") && !closed, "{first}");
    // `answer_on` waited two seconds for more: the connection has been
    // idle that long.
    let idle = std::time::Instant::now() - Duration::from_secs(2);
    proxy.signal("TERM");
    let mut some = [0u8; 16];
    let closed = tokio::time::timeout(Duration::from_secs(12), conn.read(&mut some)).await;
    assert!(matches!(closed, Ok(Ok(0))), "{closed:?}");
    // Not a second into the shutdown, as it used to be, which here is the
    // moment the connection has been idle for three; and not at the end
    // of the grace period.
    let after = idle.elapsed();
    assert!(after > Duration::from_millis(4500), "{after:?}");
    assert!(after < Duration::from_secs(10), "{after:?}");
}

#[tokio::test]
async fn large_request_body_is_refused() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Slow enough for the proxy to see the whole body before the answer.
    let a = Upstream::start_slow("a", Duration::from_millis(300)).await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n max_body 1KB\n}}\n\
             http://a.test {{\n reverse_proxy :{}\n reverse_proxy /upload/* :{} {{\n  max_body 1MB\n }}\n}}\n",
            a.port, a.port
        ),
        port,
    );
    let post = |path: &'static str, len: usize| async move {
        let request = client()
            .post(format!("http://127.0.0.1:{port}{path}"))
            .body(vec![b'x'; len]);
        send(request, "a.test").await
    };

    assert_eq!(post("/", 1024).await.status, 200);
    let refused = post("/", 1025).await;
    assert_eq!(
        (refused.status, refused.body.as_str()),
        (413, "Request body too large\n")
    );
    // The route's own limit wins over the global one.
    assert_eq!(post("/upload/x", 100_000).await.status, 200);

    // A body that does not declare its length is counted as it arrives.
    let chunked = |len: usize| async move {
        let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let request = format!(
            "POST / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n{len:x}\r\n{}\r\n0\r\n\r\n",
            "x".repeat(len)
        );
        conn.write_all(request.as_bytes()).await.unwrap();
        let mut reply = String::new();
        let _ = conn.read_to_string(&mut reply).await;
        reply.lines().next().unwrap_or("").to_string()
    };
    assert_eq!(chunked(1024).await, "HTTP/1.1 200 OK");
    assert_eq!(chunked(1025).await, "HTTP/1.1 413 Payload Too Large");
}

#[tokio::test]
async fn ip_hash_keeps_a_client_on_one_upstream() {
    let mut upstreams = HashMap::from([
        ("one", Upstream::start("one").await),
        ("two", Upstream::start("two").await),
        ("three", Upstream::start("three").await),
    ]);
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}:{port} {{\n reverse_proxy :{} :{} :{} {{\n  balance ip_hash\n }}\n}}\n",
            global(free_port()),
            upstreams["one"].port,
            upstreams["two"].port,
            upstreams["three"].port
        ),
        port,
    );

    let home = get(port, "x", "/").await.upstream().to_string();
    for _ in 0..10 {
        assert_eq!(get(port, "x", "/").await.upstream(), home);
    }

    // When that upstream goes away the client moves to one other upstream,
    // without a failed request in between.
    upstreams.remove(home.as_str()).unwrap().stop().await;
    let reply = get(port, "x", "/").await;
    let fallback = reply.upstream().to_string();
    assert_eq!(reply.status, 200);
    assert_ne!(fallback, home);
    for _ in 0..10 {
        assert_eq!(get(port, "x", "/").await.upstream(), fallback);
    }
}

/// With `balance hash header`, requests with the same value go to the
/// same upstream, from whatever address, and the values are spread over
/// the upstreams; requests without it take turns.
#[tokio::test]
async fn hash_keeps_a_key_on_one_upstream() {
    let upstreams = [
        Upstream::start("one").await,
        Upstream::start("two").await,
        Upstream::start("three").await,
    ];
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}:{port} {{\n reverse_proxy :{} :{} :{} {{\n  balance hash header X-Tenant cookie tenant\n }}\n}}\n",
            global(free_port()),
            upstreams[0].port,
            upstreams[1].port,
            upstreams[2].port
        ),
        port,
    );
    let as_tenant = |tenant: String, how: &'static str| async move {
        let request = client().get(format!("http://127.0.0.1:{port}/"));
        let request = match how {
            "header" => request.header("X-Tenant", tenant),
            _ => request.header("Cookie", format!("a=1; tenant={tenant}")),
        };
        send(request, "x").await.upstream().to_string()
    };
    let mut seen = std::collections::HashSet::new();
    for n in 0..30 {
        let tenant = format!("tenant-{n}");
        let home = as_tenant(tenant.clone(), "header").await;
        for _ in 0..3 {
            assert_eq!(as_tenant(tenant.clone(), "header").await, home, "{tenant}");
        }
        seen.insert(home);
    }
    assert_eq!(seen.len(), 3, "{seen:?}");
    // A cookie, where the header is not there.
    let by_header = as_tenant("acme".into(), "header").await;
    assert_eq!(as_tenant("acme".into(), "cookie").await, by_header);
    // Nothing to hash by: in turn.
    let mut turns = std::collections::HashSet::new();
    for _ in 0..3 {
        turns.insert(get(port, "x", "/").await.upstream().to_string());
    }
    assert_eq!(turns.len(), 3, "{turns:?}");
}

#[tokio::test]
async fn changes_headers() {
    let a = Upstream::start("a").await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("page.html"), "<p>hi</p>").unwrap();
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n header X-Site \"from the site\"\n header X-Both site\n \
             reverse_proxy :{} {{\n  header_up X-Api-Key secret\n  header_up -Cookie\n  header_up Host backend.internal\n  \
             header_up -X-Forwarded-Host\n  header_down X-Both route\n  header_down -X-Powered-By\n }}\n \
             reverse_proxy /plain/* :{}\n file_server /static/* {{\n  root {}\n }}\n}}\n",
            global(port),
            a.port,
            a.port,
            dir.path().display()
        ),
        port,
    );

    let reply = send(
        client()
            .get(format!("http://127.0.0.1:{port}/"))
            .header("Cookie", "session=1")
            .header("X-Api-Key", "from the client"),
        "a.test",
    )
    .await;
    // What the upstream received.
    let head = reply.body.to_lowercase();
    assert!(head.contains("x-api-key: secret"), "{head}");
    assert!(!head.contains("from the client"), "{head}");
    assert!(!head.contains("cookie"), "{head}");
    assert!(head.contains("host: backend.internal"), "{head}");
    assert!(!head.contains("x-forwarded-host"), "{head}");
    assert!(head.contains("x-forwarded-proto: http"), "{head}");
    // What the client received: the route's change wins over the site's.
    assert_eq!(reply.header("x-site"), "from the site");
    assert_eq!(reply.header("x-both"), "route");
    assert_eq!(reply.header("x-powered-by"), "");

    // Another route of the site gets the site's headers only.
    let plain = get(port, "a.test", "/plain/x").await;
    assert_eq!(
        (plain.header("x-both"), plain.header("x-powered-by")),
        ("site", "test")
    );
    assert!(
        plain
            .body
            .to_lowercase()
            .contains("x-forwarded-host: a.test")
    );

    // So do static files.
    let file = get(port, "a.test", "/static/page.html").await;
    assert_eq!(
        (file.status, file.header("x-site"), file.header("x-both")),
        (200, "from the site", "site")
    );
}

#[tokio::test]
async fn trusted_proxy_names_the_client() {
    let upstreams = [
        Upstream::start("one").await,
        Upstream::start("two").await,
        Upstream::start("three").await,
    ];
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n trusted_proxies 127.0.0.1\n}}\n\
             http://a.test {{\n reverse_proxy :{} :{} :{} {{\n  balance ip_hash\n }}\n}}\n",
            upstreams[0].port, upstreams[1].port, upstreams[2].port
        ),
        port,
    );
    let from = |forwarded_for: String| async move {
        let request = client()
            .get(format!("http://127.0.0.1:{port}/"))
            .header("X-Forwarded-For", forwarded_for)
            .header("X-Forwarded-Proto", "https")
            .header("X-Forwarded-Host", "public.test");
        send(request, "a.test").await
    };

    // What the load balancer in front said about the request is passed on.
    let reply = from("1.1.1.1, 203.0.113.9".into()).await;
    let head = reply.body.to_lowercase();
    assert!(
        head.contains("x-forwarded-for: 1.1.1.1, 203.0.113.9, 127.0.0.1\r\n"),
        "{head}"
    );
    assert!(head.contains("x-forwarded-proto: https"), "{head}");
    assert!(head.contains("x-forwarded-host: public.test"), "{head}");

    // ip_hash follows the client behind the load balancer: one client
    // stays on one upstream, and different clients spread out.
    let mut used = std::collections::HashSet::new();
    for n in 1..=30 {
        let first = from(format!("203.0.113.{n}")).await.upstream().to_string();
        let again = from(format!("203.0.113.{n}")).await.upstream().to_string();
        assert_eq!(first, again, "client {n} moved");
        used.insert(first);
    }
    assert_eq!(used.len(), 3, "{used:?}");
}

#[tokio::test]
async fn failures_are_logged_once_and_by_severity() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let slow = Upstream::start_slow("slow", Duration::from_millis(300)).await;
    let (gone, also_gone) = (Upstream::start("gone").await, Upstream::start("too").await);
    let (gone_port, also_gone_port) = (gone.port, also_gone.port);
    gone.stop().await;
    also_gone.stop().await;
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n log json\n max_body 1KB\n}}\n\
             http://ok.test {{\n reverse_proxy :{}\n}}\n\
             http://down.test {{\n reverse_proxy :{gone_port} :{also_gone_port}\n}}\n",
            slow.port
        ),
        port,
    );

    assert_eq!(get(port, "ok.test", "/fine").await.status, 200);
    assert_eq!(get(port, "down.test", "/refused").await.status, 502);
    // A chunked body over the limit, which is only noticed as it arrives.
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let request = format!(
        "POST /big HTTP/1.1\r\nHost: ok.test\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n\
         800\r\n{}\r\n0\r\n\r\n",
        "x".repeat(0x800)
    );
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut reply = String::new();
    let _ = conn.read_to_string(&mut reply).await;
    assert!(reply.starts_with("HTTP/1.1 413"), "{reply}");

    // Request lines are written in batches, so give the last one a moment.
    let line_for = |path: &'static str| {
        let proxy = &proxy;
        async move {
            let wanted = format!("\"path\":\"{path}\"");
            for _ in 0..50 {
                if let Some(line) = proxy.log().lines().find(|l| l.contains(&wanted)) {
                    return serde_json::from_str::<serde_json::Value>(line).unwrap();
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("no log line for {path}");
        }
    };

    let fine = line_for("/fine").await;
    assert_eq!(
        (&fine["level"], &fine["status"]),
        (&"info".into(), &200.into())
    );
    assert!(fine.get("error").is_none(), "{fine}");

    // The client's mistake is not the proxy's problem.
    let big = line_for("/big").await;
    assert_eq!(
        (&big["level"], &big["status"]),
        (&"info".into(), &413.into())
    );
    assert_eq!(big["error"], "request body over the route's max_body");

    // A dead upstream is worth a warning, with the reason on the same line.
    let refused = line_for("/refused").await;
    assert_eq!(
        (&refused["level"], &refused["status"]),
        (&"warn".into(), &502.into())
    );
    let why = refused["error"].as_str().unwrap();
    assert!(why.starts_with("ConnectRefused"), "{why}");

    // The first upstream's failure is announced when the second is tried;
    // the second's is the request's own.
    let log = proxy.log();
    let retries = log.lines().filter(|l| l.contains("trying again")).count();
    assert_eq!(retries, 1, "{log}");
    assert!(!log.contains("Fail to proxy"), "{log}");
}

#[tokio::test]
async fn compresses_responses_on_request() {
    let a = Upstream::start("a").await;
    let dir = tempfile::tempdir().unwrap();
    let page = "<p>the same words again and again</p>\n".repeat(200);
    std::fs::write(dir.path().join("page.html"), &page).unwrap();
    std::fs::write(dir.path().join("photo.jpg"), vec![7u8; 4000]).unwrap();
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://zip.test {{\n compress\n reverse_proxy :{}\n file_server /static/* {{\n  root {}\n }}\n}}\n\
             http://plain.test {{\n reverse_proxy :{}\n}}\n",
            global(port),
            a.port,
            dir.path().display(),
            a.port
        ),
        port,
    );
    // The encoding the response came in and the bytes on the wire.
    let fetch = |host: &'static str, path: &'static str, accept: Option<&'static str>| async move {
        let mut request = client()
            .get(format!("http://127.0.0.1:{port}{path}"))
            .header("Host", host);
        if let Some(accept) = accept {
            request = request.header("Accept-Encoding", accept);
        }
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), 200);
        let header = |name: &str| {
            let value = response.headers().get(name);
            value.map_or(String::new(), |v| v.to_str().unwrap().to_string())
        };
        let (encoding, vary) = (header("content-encoding"), header("vary"));
        (encoding, vary, response.bytes().await.unwrap())
    };

    // A static file, with each algorithm a client may ask for.
    let (encoding, _, plain) = fetch("zip.test", "/static/page.html", None).await;
    assert_eq!((encoding.as_str(), plain.len()), ("", page.len()));
    for (accept, magic) in [
        ("gzip", &[0x1f, 0x8b][..]),
        ("zstd", &[0x28, 0xb5]),
        ("br", &[]),
    ] {
        let (encoding, vary, body) = fetch("zip.test", "/static/page.html", Some(accept)).await;
        assert_eq!(encoding, accept);
        assert!(vary.to_lowercase().contains("accept-encoding"), "{vary}");
        assert!(
            body.len() < page.len() / 10,
            "{accept}: {} bytes",
            body.len()
        );
        assert!(body.starts_with(magic), "{accept}");
    }
    // Of several, the one that costs least is used, wherever the client
    // lists it, and never one that it refuses.
    for (accept, used) in [
        ("zstd, gzip", "zstd"),
        ("gzip, deflate, br, zstd", "zstd"),
        ("br, gzip", "gzip"),
        ("zstd;q=0, br, gzip;q=0.0", "br"),
        ("gzip;q=0", ""),
        ("identity", ""),
    ] {
        let (encoding, _, _) = fetch("zip.test", "/static/page.html", Some(accept)).await;
        assert_eq!(encoding, used, "{accept}");
    }

    // Proxied responses are compressed too; images are left alone.
    let (encoding, _, _) = fetch("zip.test", "/", Some("gzip")).await;
    assert_eq!(encoding, "gzip");
    let (encoding, _, body) = fetch("zip.test", "/static/photo.jpg", Some("gzip")).await;
    assert_eq!((encoding.as_str(), body.len()), ("", 4000));

    // A site that did not ask for compression does not get it.
    let (encoding, _, _) = fetch("plain.test", "/", Some("gzip")).await;
    assert_eq!(encoding, "");
}

#[tokio::test]
async fn redirects_and_strips_prefixes() {
    let a = Upstream::start("a").await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n redirect /old /new\n redirect /docs/* https://docs.example.com{{uri}} 301\n \
             reverse_proxy /api/* :{} {{\n  strip_prefix\n }}\n reverse_proxy :{}\n}}\n\
             http://www.a.test {{\n redirect http://a.test{{uri}} 308\n}}\n",
            global(port),
            a.port,
            a.port
        ),
        port,
    );
    let location = |host: &'static str, path: &'static str| async move {
        let reply = get(port, host, path).await;
        (reply.status, reply.header("location").to_string())
    };
    assert_eq!(location("a.test", "/old").await, (302, "/new".into()));
    assert_eq!(
        location("a.test", "/docs/guide?page=2").await,
        (301, "https://docs.example.com/docs/guide?page=2".into())
    );
    assert_eq!(
        location("www.a.test", "/any/path?q=1").await,
        (308, "http://a.test/any/path?q=1".into())
    );

    // The request line the upstream received.
    let seen = |path: &'static str| async move {
        let reply = get(port, "a.test", path).await;
        reply.body.lines().nth(1).unwrap_or("").to_string()
    };
    assert_eq!(seen("/api/users?id=7").await, "GET /users?id=7 HTTP/1.1");
    assert_eq!(seen("/api/").await, "GET / HTTP/1.1");
    assert_eq!(seen("/api").await, "GET / HTTP/1.1");
    assert_eq!(seen("/api?x=1").await, "GET /?x=1 HTTP/1.1");
    // Other routes keep their path.
    assert_eq!(seen("/apix/users").await, "GET /apix/users HTTP/1.1");
}

#[tokio::test]
async fn reports_metrics() {
    let a = Upstream::start("a").await;
    let gone = Upstream::start("gone").await;
    let gone_port = gone.port;
    gone.stop().await;
    let (port, admin) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n admin :{admin}\n grace_period 1\n}}\n\
             http://a.test, http://alias.test {{\n reverse_proxy :{} {{\n  health_check /\n }}\n redirect /old /new\n}}\n\
             http://down.test {{\n reverse_proxy :{gone_port}\n}}\n",
            a.port
        ),
        admin,
    );
    wait_for_port(port);

    for _ in 0..3 {
        assert_eq!(get(port, "a.test", "/").await.status, 200);
    }
    assert_eq!(get(port, "alias.test", "/old").await.status, 302);
    assert_eq!(get(port, "down.test", "/").await.status, 502);
    assert_eq!(get(port, "nope.test", "/").await.status, 404);

    // A request is counted when its answer has gone out, which is a moment
    // after its client has it: the last one may not be in the count yet.
    let last = r#"porten_requests_total{site="-",code="4xx"} 1"#;
    let asked = std::time::Instant::now();
    let metrics = loop {
        let metrics = get(admin, "x", "/metrics").await;
        let counted = |line: &str| metrics.body.lines().any(|l| l == line);
        let settled = counted(last) && counted("porten_requests_in_flight 0");
        if settled || asked.elapsed() > Duration::from_secs(5) {
            break metrics;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(metrics.status, 200);
    assert!(metrics.header("content-type").starts_with("text/plain"));
    let has = |line: &str| {
        assert!(
            metrics.body.lines().any(|l| l == line),
            "missing {line:?} in:\n{}",
            metrics.body
        )
    };
    // A site is named after its first address, whichever one was asked for.
    has(r#"porten_requests_total{site="a.test",code="2xx"} 3"#);
    has(r#"porten_requests_total{site="a.test",code="3xx"} 1"#);
    has(r#"porten_requests_total{site="down.test",code="5xx"} 1"#);
    has(r#"porten_requests_total{site="-",code="4xx"} 1"#);
    has(r#"porten_request_duration_seconds_bucket{site="a.test",le="+Inf"} 4"#);
    has(r#"porten_request_duration_seconds_count{site="a.test"} 4"#);
    has("porten_requests_in_flight 0");
    has(&format!(
        r#"porten_upstream_healthy{{upstream="127.0.0.1:{}"}} 1"#,
        a.port
    ));
    has(r#"porten_config_reloads_total{result="ok"} 0"#);
    assert!(metrics.body.contains("porten_build_info{version=\""));
    assert!(
        metrics
            .body
            .contains("# TYPE porten_certificate_ready gauge")
    );

    // The dead upstream is reported once its health check has failed twice.
    eventually("the upstream to be marked unhealthy", || async {
        let body = get(admin, "x", "/metrics").await.body;
        body.contains(&format!(
            r#"porten_upstream_healthy{{upstream="127.0.0.1:{gone_port}"}} 0"#
        ))
    })
    .await;
}

#[tokio::test]
async fn restricts_access() {
    let a = Upstream::start("a").await;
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

    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n basic_auth /private/* ada {hash}\n allow /office/* 192.0.2.0/24\n \
             reverse_proxy :{}\n}}\n\
             http://closed.test {{\n deny 127.0.0.1\n reverse_proxy :{}\n}}\n",
            global(port),
            a.port,
            a.port
        ),
        port,
    );
    let login = |user: Option<(&'static str, &'static str)>| async move {
        let mut request = client().get(format!("http://127.0.0.1:{port}/private/notes"));
        if let Some((name, password)) = user {
            request = request.basic_auth(name, Some(password));
        }
        send(request, "a.test").await
    };

    assert_eq!(get(port, "a.test", "/").await.status, 200);
    let anonymous = login(None).await;
    assert_eq!(anonymous.status, 401);
    assert_eq!(
        anonymous.header("www-authenticate"),
        "Basic realm=\"restricted\""
    );
    assert_eq!(login(Some(("ada", "wrong"))).await.status, 401);
    assert_eq!(login(Some(("eve", "s3cret"))).await.status, 401);
    for _ in 0..3 {
        let reply = login(Some(("ada", "s3cret"))).await;
        assert_eq!((reply.status, reply.upstream()), (200, "a"));
    }

    // This client's address is on no allow list, and on one deny list.
    assert_eq!(get(port, "a.test", "/office/printer").await.status, 403);
    let closed = get(port, "closed.test", "/").await;
    assert_eq!((closed.status, closed.body.as_str()), (403, "Forbidden\n"));
}

#[tokio::test]
async fn least_conn_avoids_the_busy_upstream() {
    let slow = Upstream::start_slow("slow", Duration::from_millis(1500)).await;
    let fast = Upstream::start("fast").await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n reverse_proxy :{} :{} {{\n  balance least_conn\n }}\n}}\n",
            global(port),
            slow.port,
            fast.port
        ),
        port,
    );

    // Two requests at once take one upstream each; the slow one stays busy.
    let first = tokio::spawn(async move { get(port, "a.test", "/").await });
    let second = tokio::spawn(async move { get(port, "a.test", "/").await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Meanwhile everything else goes to the upstream that is free.
    for _ in 0..6 {
        assert_eq!(get(port, "a.test", "/").await.upstream(), "fast");
    }
    let mut both = [
        first.await.unwrap().upstream().to_string(),
        second.await.unwrap().upstream().to_string(),
    ];
    both.sort();
    assert_eq!(both, ["fast", "slow"]);
}

#[tokio::test]
async fn rewrites_paths_and_falls_back() {
    let dir = tempfile::tempdir().unwrap();
    let site = dir.path().join("site");
    std::fs::create_dir_all(site.join("assets")).unwrap();
    std::fs::write(site.join("index.html"), "app").unwrap();
    std::fs::write(site.join("about.html"), "about").unwrap();
    std::fs::write(site.join("assets/app.js"), "js").unwrap();
    let a = Upstream::start("a").await;
    let port = free_port();
    let proxy = Proxy::start_in(
        dir,
        &format!(
            "{}http://files.test {{\n rewrite /about /about.html\n file_server {{\n  root site\n  fallback /index.html\n }}\n}}\n\
             http://a.test {{\n rewrite /v1/* /api/{{rest}}\n rewrite /find/* /search?q={{rest}}\n rewrite /hidden/* /admin/{{rest}}\n \
             deny /admin/* 127.0.0.1\n reverse_proxy :{}\n}}\n",
            global(port),
            a.port
        ),
        port,
        &[],
    );
    let page = |path: &'static str| async move {
        let reply = get(port, "files.test", path).await;
        (reply.status, reply.body)
    };
    assert_eq!(page("/about").await, (200, "about".into()));
    assert_eq!(page("/assets/app.js").await, (200, "js".into()));
    // Paths that only exist inside the app get the app.
    assert_eq!(page("/users/7").await, (200, "app".into()));
    assert_eq!(page("/assets/missing.js").await, (200, "app".into()));
    // Dotfiles stay hidden.
    assert_eq!(page("/.env").await.0, 404);

    let seen = |path: &'static str| async move {
        let reply = get(port, "a.test", path).await;
        reply.body.lines().nth(1).unwrap_or("").to_string()
    };
    assert_eq!(seen("/v1/users?id=7").await, "GET /api/users?id=7 HTTP/1.1");
    assert_eq!(
        seen("/find/cats?page=2").await,
        "GET /search?q=cats HTTP/1.1"
    );
    assert_eq!(seen("/other").await, "GET /other HTTP/1.1");
    // Access rules apply to the path that is served.
    assert_eq!(get(port, "a.test", "/hidden/x").await.status, 403);
    // The access log names the path the client asked for.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(proxy.log().contains("/v1/users"), "{}", proxy.log());
}

#[tokio::test]
async fn routes_by_method_header_and_query() {
    let (a, b, c) = (
        Upstream::start("default").await,
        Upstream::start("writes").await,
        Upstream::start("beta").await,
    );
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://a.test {{\n @writes method POST PUT\n @beta {{\n  path /app/*\n  header X-Beta\n  query v=2\n }}\n \
             @delete method DELETE\n deny @delete 127.0.0.1\n \
             reverse_proxy @writes :{}\n reverse_proxy @beta :{}\n reverse_proxy :{}\n}}\n",
            global(port),
            b.port,
            c.port,
            a.port
        ),
        port,
    );
    let who = |request: reqwest::RequestBuilder| async move {
        let reply = send(request, "a.test").await;
        (
            reply.status,
            reply.body.lines().next().unwrap_or("").to_string(),
        )
    };
    let url = |path: &str| format!("http://127.0.0.1:{port}{path}");
    assert_eq!(who(client().get(url("/"))).await, (200, "default".into()));
    assert_eq!(who(client().post(url("/"))).await, (200, "writes".into()));
    assert_eq!(who(client().put(url("/x"))).await, (200, "writes".into()));
    let beta = |path: &str| client().get(url(path)).header("X-Beta", "1");
    assert_eq!(who(beta("/app/home?v=2")).await, (200, "beta".into()));
    // Every condition has to hold.
    assert_eq!(who(beta("/app/home")).await, (200, "default".into()));
    assert_eq!(who(beta("/other?v=2")).await, (200, "default".into()));
    assert_eq!(
        who(client().get(url("/app/home?v=2"))).await,
        (200, "default".into())
    );
    // The longer path wins over the method.
    assert_eq!(
        who(client().post(url("/app/home?v=2")).header("X-Beta", "1")).await,
        (200, "beta".into())
    );
    // Access rules take named matchers too.
    assert_eq!(who(client().delete(url("/"))).await.0, 403);
}

#[tokio::test]
async fn serves_precompressed_files() {
    let dir = tempfile::tempdir().unwrap();
    let site = dir.path().join("site");
    std::fs::create_dir_all(&site).unwrap();
    let plain = "let x = 1;\n".repeat(200);
    std::fs::write(site.join("app.js"), &plain).unwrap();
    // Not really compressed: the proxy must send the stored bytes as they are.
    std::fs::write(site.join("app.js.br"), "BR-BYTES").unwrap();
    std::fs::write(site.join("app.js.gz"), "GZ-BYTES").unwrap();
    std::fs::write(site.join("other.js"), &plain).unwrap();
    std::fs::write(site.join("other.js.gz"), "GZ-BYTES").unwrap();
    let port = free_port();
    let _proxy = Proxy::start_in(
        dir,
        &format!(
            "{}http://pre.test {{\n compress\n file_server {{\n  root site\n  precompressed\n }}\n}}\n\
             http://quiet.test {{\n file_server {{\n  root site\n  precompressed\n }}\n}}\n\
             http://plain.test {{\n file_server {{\n  root site\n }}\n}}\n",
            global(port)
        ),
        port,
        &[],
    );
    let fetch = |host: &'static str, path: &'static str, accept: &'static str| async move {
        let mut request = client().get(format!("http://127.0.0.1:{port}{path}"));
        if !accept.is_empty() {
            request = request.header("Accept-Encoding", accept);
        }
        let reply = send(request, host).await;
        (
            reply.header("content-encoding").to_string(),
            reply.body.clone(),
            reply,
        )
    };

    let (encoding, body, reply) = fetch("pre.test", "/app.js", "gzip, br").await;
    assert_eq!((encoding.as_str(), body.as_str()), ("br", "BR-BYTES"));
    assert_eq!(
        reply.header("content-type"),
        "text/javascript; charset=utf-8"
    );
    assert_eq!(reply.header("content-length"), "8");
    assert_eq!(reply.header("vary"), "Accept-Encoding");

    let (encoding, body, _) = fetch("pre.test", "/app.js", "gzip").await;
    assert_eq!((encoding.as_str(), body.as_str()), ("gzip", "GZ-BYTES"));
    let (encoding, body, _) = fetch("pre.test", "/other.js", "br, gzip;q=0.5").await;
    assert_eq!((encoding.as_str(), body.as_str()), ("gzip", "GZ-BYTES"));

    // A client that accepts nothing gets the file itself.
    let (encoding, body, reply) = fetch("pre.test", "/app.js", "").await;
    assert_eq!((encoding.as_str(), body), ("", plain.clone()));
    assert_eq!(reply.header("vary"), "Accept-Encoding");
    // So does one that refuses them, with `compress` and without.
    for site in ["quiet.test", "pre.test"] {
        let (encoding, body, _) = fetch(site, "/app.js", "gzip;q=0, br;q=0").await;
        assert_eq!((encoding.as_str(), body), ("", plain.clone()), "{site}");
    }

    // Without the option the stored forms are just files.
    let (encoding, body, _) = fetch("plain.test", "/app.js", "br").await;
    assert_eq!((encoding.as_str(), body), ("", plain));
    let (_, body, _) = fetch("plain.test", "/app.js.br", "").await;
    assert_eq!(body, "BR-BYTES");
}

/// An upstream that breaks off in the middle of a response, on a site that
/// compresses: the client gets what there was and its connection ends, and
/// the proxy goes on. The answer the proxy would give for a failed upstream
/// has nowhere to go once another one has begun.
#[tokio::test]
async fn an_upstream_that_breaks_off_mid_answer_on_a_site_that_compresses() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                // A page that says it is 200,000 bytes and ends after 20,000.
                let said =
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 200000\r\n\r\n";
                let _ = conn.write_all(said.as_bytes()).await;
                let _ = conn.write_all(&[b'a'; 20_000]).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            });
        }
    });
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{}http://c.test {{\n compress\n reverse_proxy :{up}\n}}\n",
            global(port)
        ),
        port,
    );
    for coding in ["gzip", "zstd", "br", "identity"] {
        let answer = client()
            .get(format!("http://127.0.0.1:{port}/"))
            .header("Host", "c.test")
            .header("Accept-Encoding", coding)
            .send()
            .await;
        // The head may have arrived; the whole body cannot have.
        if let Ok(answer) = answer {
            assert!(answer.bytes().await.is_err(), "{coding}: a whole answer");
        }
    }
    // The proxy is there for the next request, and has not panicked on the
    // way: that is looked for when it is dropped.
    assert_eq!(get(port, "nope.test", "/").await.status, 404);
    drop(proxy);
}

/// What a client gets back of a compressed response is the response,
/// whatever it was compressed with and however: a body of a known length
/// up to 256 KiB in one go when it is whole, a longer one and one that
/// does not say its length as it comes. Brotli did not: Pingora never
/// writes the end of its stream, and what came out was no Brotli to the
/// decoder Brotli comes with.
#[tokio::test]
async fn what_is_compressed_comes_back_as_it_was() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Text that is not the same line over and over.
    fn text(length: usize) -> Vec<u8> {
        let mut all = Vec::with_capacity(length + 64);
        let mut n = 0u32;
        while all.len() < length {
            n = n.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            all.extend_from_slice(
                format!("<p>line {} of the page, {}</p>\n", all.len(), n >> 16).as_bytes(),
            );
        }
        all.truncate(length);
        all
    }
    // An upstream that sends so many bytes of it: `/sized/<n>` saying how
    // many, `/pieces/<n>` in pieces without saying, `/early/<n>` as
    // `/sized` after a head that says what the page will want.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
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
                let mut line = head.split(' ');
                let (method, path) = (line.next().unwrap_or(""), line.next().unwrap_or(""));
                let mut parts = path.trim_start_matches('/').split('/');
                let (how, length) = (parts.next().unwrap_or(""), parts.next().unwrap_or("0"));
                let body = text(length.parse().unwrap_or(0));
                let kind = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n";
                if how == "early" {
                    let hint = "HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n";
                    let _ = conn.write_all(hint.as_bytes()).await;
                }
                if how == "sized" || how == "early" {
                    let said = format!("{kind}Content-Length: {}\r\n\r\n", body.len());
                    let _ = conn.write_all(said.as_bytes()).await;
                    if method != "HEAD" {
                        let _ = conn.write_all(&body).await;
                    }
                } else {
                    let said = format!("{kind}Transfer-Encoding: chunked\r\n\r\n");
                    let _ = conn.write_all(said.as_bytes()).await;
                    for piece in body.chunks(7000) {
                        let _ = conn
                            .write_all(format!("{:x}\r\n", piece.len()).as_bytes())
                            .await;
                        let _ = conn.write_all(piece).await;
                        let _ = conn.write_all(b"\r\n").await;
                    }
                    let _ = conn.write_all(b"0\r\n\r\n").await;
                }
                let _ = conn.shutdown().await;
            });
        }
    });
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{}http://zip.test {{\n compress\n reverse_proxy :{up}\n}}\n",
            global(port)
        ),
        port,
    );
    for coding in ["zstd", "gzip", "br"] {
        for path in [
            // Too short to be worth it, and left as it is.
            "/sized/10",
            "/sized/20",
            "/sized/33000",
            "/sized/262144",
            // One byte more than is kept whole.
            "/sized/262145",
            "/sized/900000",
            "/pieces/33000",
            "/pieces/500000",
            "/pieces/0",
            // The head before the answer's own is not the answer, which
            // was left as it is after one.
            "/early/33000",
        ] {
            let response = client()
                .get(format!("http://127.0.0.1:{port}{path}"))
                .header("Host", "zip.test")
                .header("Accept-Encoding", coding)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 200, "{coding} {path}");
            let said = response.headers().get("content-encoding").cloned();
            let length = response.headers().get("content-length").cloned();
            let body = response.bytes().await.unwrap();
            let expected = text(path.rsplit('/').next().unwrap().parse().unwrap());
            if path == "/sized/10" {
                assert_eq!(said, None, "{coding} {path}");
                assert!(body == expected, "{coding} {path}");
                continue;
            }
            assert_eq!(said.unwrap(), coding, "{coding} {path}");
            // The length it had is not the length it has.
            assert_eq!(length, None, "{coding} {path}");
            let back = decoded(coding, &body);
            assert!(
                back.as_ref().is_ok_and(|back| *back == expected),
                "{coding} {path}: not what was sent, {} bytes: {:?}",
                body.len(),
                back.map(|back| back.len())
            );
            if expected.len() > 1000 {
                assert!(
                    body.len() < expected.len() / 2,
                    "{coding} {path}: {}",
                    body.len()
                );
            }
        }
        // What a HEAD is answered has no body, compressed or otherwise.
        let response = client()
            .head(format!("http://127.0.0.1:{port}/sized/33000"))
            .header("Host", "zip.test")
            .header("Accept-Encoding", coding)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert!(response.bytes().await.unwrap().is_empty());
    }
}
