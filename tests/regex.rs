//! Patterns in named matchers: `path_regexp`, `header_regexp` and
//! `query_regexp`.

mod common;

use std::time::Duration;

use bytes::Bytes;
use common::*;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// The status of a request for `target`, sent as it is written, for `host`.
async fn status_of(port: u16, host: &str, target: &str) -> u16 {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let asked = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    conn.write_all(asked.as_bytes()).await.unwrap();
    let said = heard(&mut conn, Duration::from_secs(5)).await;
    let status = said.split(' ').nth(1).and_then(|s| s.parse().ok());
    status.unwrap_or_else(|| panic!("{target}: {said}"))
}

fn global(port: u16) -> String {
    format!("{{\n bind 127.0.0.1\n http_port {port}\n}}\n")
}

/// The lines of `protect` and `rate_limit` take patterns as routes do: one
/// is held to both readings of the path, and ranks above every prefix.
#[tokio::test]
async fn protect_and_rate_limit_take_patterns() {
    let upstream = Upstream::start("app").await;
    let port = free_port();
    let config = format!(
        "{}http://a.test {{\n @admin path_regexp ^/admin/\n @php path_regexp \\.php$\n @login path_regexp ^/login/?$\n\
         @t path_regexp ^/t/.\n @js path_regexp \\.js$\n protect @t strict\n protect @js off\n protect /u/* strict\n\
         ban for 10m after 100 failures\n protect\n protect @admin strict\n protect /files/* strict\n protect @php off\n\
         rate_limit @login 2/min\n reverse_proxy :{}\n}}\n",
        global(port),
        upstream.port
    );
    let proxy = Proxy::start(&config, port);
    let attack = "?id=1+or+1=1";
    for (target, status) in [
        // A strike only, where the site's line holds; refused under the
        // pattern's.
        (format!("/other{attack}"), 200),
        (format!("/admin/x{attack}"), 403),
        (format!("/admin//x{attack}"), 403),
        ("/admin/x".to_string(), 200),
        // Spelled so that only the loose reading is the pattern's: which
        // line holds cannot be told.
        ("/ADMIN/x".to_string(), 400),
        ("/%61dmin/x".to_string(), 400),
        // The pattern's line has the last word over the prefix's.
        (format!("/files/a.php{attack}"), 200),
        (format!("/files/a.txt{attack}"), 403),
        // And only for the loose reading, the line that is off: which holds
        // cannot be told, so an attack does not slip through.
        (format!("/files/a.PHP{attack}"), 400),
        // Of two patterns of the same length, the one written first has the
        // last word, as among routes; over a prefix, the pattern.
        (format!("/t/x.js{attack}"), 403),
        (format!("/u/x.js{attack}"), 200),
    ] {
        let got = status_of(port, "a.test", &target).await;
        assert_eq!(got, status, "{target}\n{}", proxy.log());
    }
    // Each spelling of the login counts against its limit, all in one
    // minute: one that ends weighs less in the next.
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(5)).await;
    for (target, status) in [
        ("/login", 200),
        ("/login/", 200),
        ("/%6Cogin", 429),
        ("/LOGIN", 429),
    ] {
        let got = status_of(port, "a.test", target).await;
        assert_eq!(got, status, "{target}\n{}", proxy.log());
    }
}

/// Exact paths, then patterns, the longer first, then prefixes, the longer
/// first, then the rest, whatever order they are written in.
#[tokio::test]
async fn a_pattern_ranks_after_exact_paths_and_before_prefixes() {
    let names = ["exact", "users", "long", "json", "prefix", "rest"];
    let mut ports = Vec::new();
    let mut upstreams = Vec::new();
    for name in names {
        let upstream = Upstream::start(name).await;
        ports.push(upstream.port);
        upstreams.push(upstream);
    }
    let [exact, users, long, json, prefix, rest] = ports[..] else {
        unreachable!()
    };
    let port = free_port();
    let config = format!(
        "{}http://a.test {{\n @users path_regexp ^/users/[0-9]{{1,6}}$\n @json path_regexp \\.json$\n @long path_regexp ^/users/.*\\.json$\n\
         reverse_proxy :{rest}\n reverse_proxy /users/* :{prefix}\n reverse_proxy @json :{json}\n reverse_proxy @long :{long}\n\
         reverse_proxy @users :{users}\n reverse_proxy /users/7 :{exact}\n}}\n",
        global(port)
    );
    let proxy = Proxy::start(&config, port);
    for (path, wanted) in [
        ("/users/7", "exact"),
        ("/users/42", "users"),
        ("/users/1234567", "prefix"),
        // Both patterns match, and the longer is the one.
        ("/users/42.json", "long"),
        ("/a.json", "json"),
        ("/users/x", "prefix"),
        ("/", "rest"),
    ] {
        let reply = get(port, "a.test", path).await;
        assert_eq!(reply.upstream(), wanted, "{path}\n{}", proxy.log());
    }
}

/// A path's pattern is held to the path as it stands and as loosely as a
/// server might read it, as a prefix is: a rule that restricts holds for
/// both, and where a request goes has to be the same for both.
#[tokio::test]
async fn a_pattern_holds_for_both_readings_of_a_path() {
    let (php, rest) = (Upstream::start("php").await, Upstream::start("rest").await);
    let port = free_port();
    let config = format!(
        "{}http://a.test {{\n @admin path_regexp ^/admin/\n @php path_regexp \\.php$\n @docs path_regexp ^/Docs/\n\
         @secret path_regexp ^/secret/.*$\n deny @admin 0.0.0.0/0\n deny @secret 0.0.0.0/0\n\
         @files path_regexp ^/my(%20|\\x20)files$\n reverse_proxy @files :{php}\n reverse_proxy @php :{php}\n reverse_proxy @docs :{php}\n reverse_proxy :{rest}\n}}\n",
        global(port),
        php = php.port,
        rest = rest.port
    );
    let proxy = Proxy::start(&config, port);
    for (target, wanted) in [
        ("/admin/x", 403),
        ("/%61dmin/x", 403),
        ("/ADMIN/x", 403),
        ("//admin/x", 403),
        ("/admin%2Fx", 403),
        // The loose reading has no slash at its end, and the pattern asks
        // for one.
        ("/%61dmin/", 403),
        ("/ADMIN/", 403),
        ("/admin//", 403),
        // A decoded path holds bytes that are no text, and line breaks.
        ("/secret/x", 403),
        ("/%73ecret/x%FF", 403),
        ("/%73ecret/x%0A", 403),
        ("/%73ecret/x%0Ay", 403),
        ("/public", 200),
        ("/index.php", 200),
        // A pattern with capitals holds for the loose reading, which is in
        // lower case, without case.
        ("/Docs/x", 200),
        ("/Docs/", 200),
        // The two readings go to two places.
        ("/index.php;.jpg", 400),
        ("/index.PHP", 400),
    ] {
        let status = status_of(port, "a.test", target).await;
        assert_eq!(status, wanted, "{target}\n{}", proxy.log());
    }
    assert_eq!(get(port, "a.test", "/index.php").await.upstream(), "php");
    // A pattern for a route that spells what is encoded both ways.
    assert_eq!(get(port, "a.test", "/my%20files").await.upstream(), "php");
    // A slash at the end is the pattern's, as both readings have it.
    assert_eq!(get(port, "a.test", "/Docs/").await.upstream(), "php");
}

/// `header_regexp` holds a header to a pattern, and the host to one over
/// HTTP/2 as well, where it is the request's authority; `query_regexp` a
/// parameter of the query, decoded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn headers_and_the_query_are_held_to_patterns() {
    let names = ["mobile", "b", "page", "rest"];
    let mut ports = Vec::new();
    let mut upstreams = Vec::new();
    for name in names {
        let upstream = Upstream::start(name).await;
        ports.push(upstream.port);
        upstreams.push(upstream);
    }
    let [mobile, b, page, rest] = ports[..] else {
        unreachable!()
    };
    let port = free_port();
    let config = format!(
        "{}http://a.test, http://b.test {{\n @mobile header_regexp User-Agent (?i)iphone|android\n\
         @b header_regexp Host ^b\\.test(:[0-9]+)?$\n @page query_regexp page ^[0-9]{{1,3}}$\n\
         reverse_proxy @mobile :{mobile}\n reverse_proxy @b :{b}\n reverse_proxy @page :{page}\n reverse_proxy :{rest}\n}}\n",
        global(port)
    );
    let proxy = Proxy::start(&config, port);
    let client = client();
    let asked = |agent: &str| {
        client
            .get(format!("http://127.0.0.1:{port}/"))
            .header("User-Agent", agent.to_string())
    };
    let phone = send(asked("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0)"), "a.test").await;
    assert_eq!(phone.upstream(), "mobile", "{}", proxy.log());
    assert_eq!(send(asked("curl/8"), "a.test").await.upstream(), "rest");
    assert_eq!(send(asked("curl/8"), "b.test").await.upstream(), "b");
    // The host as the proxy reads it to pick the site.
    for host in ["B.TEST", "b.test.", "b.test:80"] {
        assert_eq!(send(asked("curl/8"), host).await.upstream(), "b", "{host}");
    }
    // A host that is not written as one is refused before any pattern is
    // asked (`tests/host_named.rs`); it was read as `b.test` once.
    assert_eq!(send(asked("curl/8"), "[b.test").await.status, 400);
    for (target, wanted) in [
        ("/list?page=12", "page"),
        ("/list?x=1&page=%31%32", "page"),
        ("/list?page=1234", "rest"),
        ("/list?page=x", "rest"),
    ] {
        assert_eq!(
            get(port, "a.test", target).await.upstream(),
            wanted,
            "{target}"
        );
    }

    // Over HTTP/2, without TLS, by the authority.
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (h2, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    for (host, wanted) in [("b.test", "b"), ("a.test", "rest")] {
        let mut h2 = h2.clone().ready().await.unwrap();
        let request = http::Request::get(format!("http://{host}/"))
            .body(())
            .unwrap();
        let (response, _) = h2.send_request(request, true).unwrap();
        let mut body = response.await.unwrap().into_body();
        let mut all = Vec::new();
        while let Some(piece) = body.data().await {
            let piece: Bytes = piece.unwrap();
            body.flow_control().release_capacity(piece.len()).unwrap();
            all.extend_from_slice(&piece);
        }
        let said = String::from_utf8_lossy(&all).to_string();
        assert_eq!(said.lines().next(), Some(wanted), "{host}\n{said}");
    }
}
