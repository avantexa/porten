//! How the path of a request is read. A rule for a path holds however the
//! path is spelled, what picks where a request goes picks the same however
//! it is read, and what is passed on is what was read.

mod common;

use base64::Engine;
use common::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// What came of a request: the status, and what the upstream was asked for
/// where one answered.
#[derive(Debug, PartialEq)]
struct Answer {
    status: u16,
    upstream: String,
    asked: String,
}

/// Sends a request whose first line names `target` exactly as given, which
/// no client library would do for most of these.
async fn ask(port: u16, host: &str, target: &str, headers: &str) -> Answer {
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let request =
        format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n{headers}Connection: close\r\n\r\n");
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    conn.read_to_end(&mut answer).await.unwrap();
    let answer = String::from_utf8_lossy(&answer);
    let status = answer
        .split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok())
        .unwrap_or(0);
    // An upstream answers with its name and the request it was sent.
    let body = answer.split_once("\r\n\r\n").map_or("", |(_, body)| body);
    let mut lines = body.lines();
    let (upstream, asked) = match status {
        200 => (lines.next().unwrap_or(""), lines.next().unwrap_or("")),
        _ => ("", ""),
    };
    Answer {
        status,
        upstream: upstream.to_string(),
        asked: asked.trim_end_matches(" HTTP/1.1").to_string(),
    }
}

fn refused(status: u16) -> Answer {
    Answer {
        status,
        upstream: String::new(),
        asked: String::new(),
    }
}

fn passed(upstream: &str, asked: &str) -> Answer {
    Answer {
        status: 200,
        upstream: upstream.to_string(),
        asked: asked.to_string(),
    }
}

/// The spellings that some server reads as `/<name>/x`, with `name` given
/// in lower case.
fn spellings(name: &str) -> Vec<String> {
    let first = &name[..1];
    let encoded = format!("%{:02x}{}", first.as_bytes()[0], &name[1..]);
    vec![
        format!("//{name}/x"),
        format!("/{name}//x"),
        format!("/./{name}/x"),
        format!("/y/../{name}/x"),
        format!("/{name}/y/../x"),
        format!("/{encoded}/x"),
        format!("/%25{}/x", &encoded[1..]),
        format!("/{}/x", name.to_uppercase()),
        format!("/{}{}/x", first.to_uppercase(), &name[1..]),
        format!("/{name}%2fx"),
        format!("/{name}%2Fx"),
        format!("/{name};a=b/x"),
        format!("/;/{name}/x"),
        format!("/{name}\\x"),
        format!("/{name}%5cx"),
        format!("/{name}./x"),
        format!("/{name}%20/x"),
        format!("/%2e/{name}/x"),
        format!("/y/%2e%2e/{name}/x"),
    ]
}

#[tokio::test]
async fn a_rule_for_a_path_holds_however_the_path_is_spelled() {
    let app = Upstream::start("app").await;
    let http = free_port();
    let hash = bcrypt::hash("s3cret", 4).unwrap();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             http://guard.test {{\n basic_auth /admin/* ada {hash}\n allow /internal/* 10.99.0.0/16\n \
             rate_limit /login 2/min\n reverse_proxy :{app}\n}}\n",
            app = app.port
        ),
        http,
    );
    let password = format!(
        "Authorization: Basic {}\r\n",
        base64::engine::general_purpose::STANDARD.encode("ada:s3cret")
    );

    // As it is written in the config.
    assert_eq!(ask(http, "guard.test", "/admin/x", "").await, refused(401));
    assert_eq!(
        ask(http, "guard.test", "/admin/x", &password).await,
        passed("app", "GET /admin/x")
    );
    assert_eq!(
        ask(http, "guard.test", "/internal/x", "").await,
        refused(403)
    );
    assert_eq!(
        ask(http, "guard.test", "/other", "").await,
        passed("app", "GET /other")
    );

    // And as some server or other would read it as that. Nobody gets in
    // without the password, or from another address.
    // One of them is nobody's: where only some servers find a second slash
    // at the start, some of those read a host after it.
    let nobodys = |spelling: &str, status: u16| match spelling.starts_with("/;/") {
        true => refused(400),
        false => refused(status),
    };
    for spelling in spellings("admin") {
        let answer = ask(http, "guard.test", &spelling, "").await;
        assert_eq!(answer, nobodys(&spelling, 401), "{spelling}");
    }
    for spelling in spellings("internal") {
        let answer = ask(http, "guard.test", &spelling, "").await;
        assert_eq!(answer, nobodys(&spelling, 403), "{spelling}");
    }
    // With the password, the upstream gets what the client sent: nothing is
    // changed but `.` and `..`, which every client is to resolve itself, and
    // slashes at the start, of which one is left.
    for (sent, passed_on) in [
        ("//admin/x", "/admin/x"),
        ("/admin//x", "/admin//x"),
        ("/%61dmin/x", "/%61dmin/x"),
        ("/ADMIN/x", "/ADMIN/x"),
        ("/admin%2Fx", "/admin%2Fx"),
        ("/admin;a=b/x?q=1", "/admin;a=b/x?q=1"),
        ("/./admin/x", "/admin/x"),
        ("/y/../admin/x?q=/../", "/admin/x?q=/../"),
        ("/admin/y/%2e%2e/x", "/admin/x"),
    ] {
        assert_eq!(
            ask(http, "guard.test", sent, &password).await,
            passed("app", &format!("GET {passed_on}")),
            "{sent}"
        );
    }

    // Two slashes at the start make the first name a host to a server that
    // reads what it was asked for as a URL, as Node, PHP and Python do:
    // `//a/admin/x` is `/admin/x` on the host `a` to them. So a path is
    // passed on with one slash at its start, and one that only some servers
    // find a second slash in is nobody's.
    for (sent, passed_on) in [
        ("//a/admin/x", "/a/admin/x"),
        ("///a/admin/x?q=//", "/a/admin/x?q=//"),
        ("/y/..//a/admin/x", "/a/admin/x"),
        ("//", "/"),
    ] {
        assert_eq!(
            ask(http, "guard.test", sent, "").await,
            passed("app", &format!("GET {passed_on}")),
            "{sent}"
        );
    }
    for start in [
        "/\\a/admin/x",
        "/%2Fa/admin/x",
        "/%5ca/admin/x",
        "/%252fa/admin/x",
    ] {
        assert_eq!(
            ask(http, "guard.test", start, "").await,
            refused(400),
            "{start}"
        );
    }

    // A limit for one page counts every spelling of it.
    let login = [
        "/login",
        "/login/",
        "/Login",
        "/%6Cogin",
        "//login",
        "/login;x=y",
    ];
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(5)).await;
    let mut answered = 0;
    for spelling in login {
        answered += usize::from(ask(http, "guard.test", spelling, "").await.status == 200);
    }
    assert_eq!(answered, 2);
    assert_eq!(ask(http, "guard.test", "/login", "").await, refused(429));

    // A path that hides its dots from the proxy and not from every server,
    // or that leads out of the site, is nobody's.
    for hidden in [
        "/y/..%2Fadmin/x",
        "/y/..%5cadmin/x",
        "/y/..;/admin/x",
        "/y/%252e%252e/admin/x",
        "/y/.. /admin/x",
        "/../admin/x",
        "/admin/x%00",
        "/admin;a%2Fb/x",
    ] {
        let answer = ask(http, "guard.test", &hidden.replace(' ', "%20"), "").await;
        assert_eq!(answer, refused(400), "{hidden}");
    }
}

#[tokio::test]
async fn a_rule_holds_however_its_own_path_is_written() {
    let app = Upstream::start("app").await;
    let docs = Upstream::start("docs").await;
    let http = free_port();
    let hash = bcrypt::hash("s3cret", 4).unwrap();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             http://written.test {{\n deny /Admin/* 0.0.0.0/0\n basic_auth /Private/* ada {hash}\n \
             deny /wp-login* 0.0.0.0/0\n deny /old/ 0.0.0.0/0\n deny /file.* 0.0.0.0/0\n \
             reverse_proxy /Docs/* :{docs}\n reverse_proxy /im* :{docs}\n reverse_proxy :{app}\n}}\n",
            app = app.port,
            docs = docs.port
        ),
        http,
    );
    // A rule written with a capital is for the path in lower case too,
    // which is its own loosest reading; one that ends in a slash is for the
    // path without it; and one for what begins some way, with no slash
    // where it ends, is for the rest of a name however that is spelled.
    for (path, status) in [
        ("/Admin/x", 403),
        ("/admin/x", 403),
        ("/ADMIN/x", 403),
        ("/admin", 403),
        ("/Private/x", 401),
        ("/private/x", 401),
        ("/PRIVATE/x", 401),
        ("/wp-login.php", 403),
        ("/wp-%6cogin.php", 403),
        ("/WP-login.php", 403),
        ("/wp-login", 403),
        ("/old/", 403),
        ("/old", 403),
        ("/file.txt", 403),
        ("/FILE.TXT", 403),
    ] {
        let answer = ask(http, "written.test", path, "").await;
        assert_eq!(answer, refused(status), "{path}");
    }
    // What the rules are not for is left alone: also what only begins like
    // a rule's path once the dot at its end is dropped.
    for path in [
        "/administrator",
        "/privateer",
        "/wp-content/x",
        "/older",
        "/files/x",
    ] {
        let answer = ask(http, "written.test", path, "").await;
        assert_eq!(answer, passed("app", &format!("GET {path}")), "{path}");
    }

    // Where a request goes is another matter. A route is for its path as
    // it is written: the path in lower case is not the route's, and what
    // only some server would take for the route's path is nobody's.
    for (path, answer) in [
        ("/Docs/x", passed("docs", "GET /Docs/x")),
        ("/docs/x", passed("app", "GET /docs/x")),
        ("/DOCS/x", refused(400)),
        // A route for what begins some way takes it however the rest of
        // the name is spelled, and not where the beginning is in doubt:
        // there the path as it stands is not the route's, and its loose
        // reading is.
        ("/images/a.png", passed("docs", "GET /images/a.png")),
        ("/images/a%20b.png", passed("docs", "GET /images/a%20b.png")),
        ("/images/A.png", passed("docs", "GET /images/A.png")),
        ("/IMAGES/a.png", refused(400)),
        ("/%69mages/a.png", refused(400)),
    ] {
        assert_eq!(ask(http, "written.test", path, "").await, answer, "{path}");
    }
}

#[tokio::test]
async fn a_request_has_to_ask_for_a_path() {
    let app = Upstream::start("app").await;
    let http = free_port();
    let hash = bcrypt::hash("s3cret", 4).unwrap();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             http://guard.test {{\n basic_auth /admin/* ada {hash}\n reverse_proxy :{app}\n}}\n\
             http://open.test {{\n reverse_proxy :{app}\n}}\n",
            app = app.port
        ),
        http,
    );
    // Pingora reads these as `/` and passes them on as written, and a Go
    // server then serves `/admin/x` for the first of them.
    for target in [
        "x:/admin/x",
        "foo:bar/admin/x",
        "admin/x",
        "?/admin/x",
        "*",
        "x://y/admin",
    ] {
        for host in ["guard.test", "open.test"] {
            assert_eq!(ask(http, host, target, "").await, refused(400), "{target}");
        }
    }
    // A whole URL is a way of asking for a path, and is passed on as one.
    assert_eq!(
        ask(http, "guard.test", "http://guard.test/admin/x", "").await,
        refused(401)
    );
    assert_eq!(
        ask(http, "open.test", "http://open.test/a/b?c=d", "").await,
        passed("app", "GET /a/b?c=d")
    );
    assert_eq!(
        ask(http, "open.test", "HTTP://open.test", "").await,
        passed("app", "GET /")
    );
    // Where nothing goes by the path, a path is passed on as it was sent,
    // but for its dots.
    for (sent, passed_on) in [
        ("/A//b%2Fc;d=e/?f=g", "/A//b%2Fc;d=e/?f=g"),
        ("/a/./b/../c", "/a/c"),
        ("/a/..%2Fb", "/a/..%2Fb"),
        ("/", "/"),
        ("/a/..", "/"),
    ] {
        assert_eq!(
            ask(http, "open.test", sent, "").await,
            passed("app", &format!("GET {passed_on}")),
            "{sent}"
        );
    }
    assert_eq!(ask(http, "open.test", "/../a", "").await, refused(400));
    assert_eq!(ask(http, "open.test", "/a%00", "").await, refused(400));
}

#[tokio::test]
async fn where_a_request_goes_is_the_same_however_its_path_is_read() {
    let (app, api) = (Upstream::start("app").await, Upstream::start("api").await);
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             http://routes.test {{\n reverse_proxy /api/* :{api} {{\n  strip_prefix\n }}\n \
             redirect /old /new\n rewrite /v1/* /api/{{rest}}\n reverse_proxy :{app}\n}}\n",
            app = app.port,
            api = api.port
        ),
        http,
    );
    let at = |target: &'static str| ask(http, "routes.test", target, "");
    assert_eq!(at("/api/users").await, passed("api", "GET /users"));
    assert_eq!(at("/v1/users").await, passed("api", "GET /users"));
    assert_eq!(at("/users").await, passed("app", "GET /users"));
    assert_eq!(at("/old").await.status, 302);

    // What some servers read as a page of the other upstream is neither's:
    // the one it is sent to might be the one that reads it so.
    for spelling in spellings("api") {
        let expected = match spelling.as_str() {
            // Dots are resolved before anything is picked.
            "/./api/x" | "/y/../api/x" | "/api/y/../x" | "/%2e/api/x" | "/y/%2e%2e/api/x" => {
                passed("api", "GET /x")
            }
            // Under /api/ however it is read: what follows is passed on.
            "/api//x" => passed("api", "GET //x"),
            // More than one slash at the start are one.
            "//api/x" => passed("api", "GET /x"),
            _ => refused(400),
        };
        assert_eq!(
            ask(http, "routes.test", &spelling, "").await,
            expected,
            "{spelling}"
        );
    }
    assert_eq!(at("//v1/users").await, passed("api", "GET /users"));
    assert_eq!(at("//users").await, passed("app", "GET /users"));
    assert_eq!(at("///old").await.status, 302);
    for spelling in ["/V1/users", "/old/", "/OLD", "/%6fld"] {
        assert_eq!(
            ask(http, "routes.test", spelling, "").await,
            refused(400),
            "{spelling}"
        );
    }
    // What follows the part that picks is the application's to read, and is
    // passed on as it came.
    assert_eq!(
        at("/api/Users//a%2Fb;c=d/").await,
        passed("api", "GET /Users//a%2Fb;c=d/")
    );
    assert_eq!(
        at("/Users//a%2Fb;c=d/").await,
        passed("app", "GET /Users//a%2Fb;c=d/")
    );
}

#[tokio::test]
async fn rules_hold_for_files_however_their_path_is_spelled() {
    let http = free_port();
    let hash = bcrypt::hash("s3cret", 4).unwrap();
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("private")).unwrap();
    std::fs::write(root.path().join("private/a.txt"), "private").unwrap();
    std::fs::write(root.path().join("hello.txt"), "hello").unwrap();
    std::fs::write(root.path().join("open.txt"), "open").unwrap();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             http://files.test {{\n basic_auth /private/* ada {hash}\n allow /hello.txt 10.99.0.0/16\n \
             file_server {{\n  root {}\n }}\n}}\n",
            root.path().display()
        ),
        http,
    );
    let status =
        |target: &'static str| async move { ask(http, "files.test", target, "").await.status };
    assert_eq!(status("/open.txt").await, 200);
    assert_eq!(status("//open.txt").await, 200);
    assert_eq!(status("/private/a.txt").await, 401);
    assert_eq!(status("/hello.txt").await, 403);
    // The file server takes these for the same files, so the rules do too.
    for spelling in [
        "//private/a.txt",
        "/./private/a.txt",
        "/%70rivate/a.txt",
        "/private//a.txt",
    ] {
        assert_eq!(status(spelling).await, 401, "{spelling}");
    }
    for spelling in [
        "/hello.txt/",
        "//hello.txt",
        "/./hello.txt",
        "/hello%2etxt",
        "/hello%2Etxt",
    ] {
        assert_eq!(status(spelling).await, 403, "{spelling}");
    }
}

#[tokio::test]
async fn a_line_that_lets_requests_off_is_for_its_own_paths_only() {
    let app = Upstream::start("app").await;
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             http://shop.test {{\n protect strict\n protect /hooks/* off\n reverse_proxy :{app}\n}}\n",
            app = app.port
        ),
        http,
    );
    let attack = "q=%27%20or%201=1--";
    let at = |path: &str| {
        let target = format!("{path}?{attack}");
        async move { ask(http, "shop.test", &target, "").await.status }
    };
    // Looked for everywhere but under /hooks/.
    assert_eq!(at("/search").await, 403);
    assert_eq!(at("/hooks/payment").await, 200);
    // A path that only begins there is not let off, where it ends up
    // elsewhere, or where some server takes it for another page.
    assert_eq!(at("/hooks/../search").await, 403);
    assert_eq!(at("/hooks/%2e%2e/search").await, 403);
    // With more than one slash at the start it is the same page, and is
    // passed on as that.
    assert_eq!(at("//hooks/payment").await, 200);
    for spelling in [
        "/HOOKS/payment",
        "/\\hooks/payment",
        "/hooks%2Fpayment",
        "/hooks;x/payment",
    ] {
        let status = at(spelling).await;
        assert!(matches!(status, 400 | 403), "{spelling}: {status}");
    }
}

/// Where `protect` only counts, a path that its lines read two ways is
/// still refused nothing: neither way refuses.
#[tokio::test]
async fn a_path_read_two_ways_is_let_through_where_protect_only_counts() {
    let app = Upstream::start("app").await;
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             http://shop.test {{\n protect count\n protect /hooks/* off\n reverse_proxy :{app}\n}}\n",
            app = app.port
        ),
        http,
    );
    for spelling in [
        "/HOOKS/payment",
        "/hooks%2Fpayment",
        "/hooks;x/payment",
        "/search",
    ] {
        let target = format!("{spelling}?q=%27%20or%201=1--");
        let status = ask(http, "shop.test", &target, "").await.status;
        assert_eq!(status, 200, "{spelling}");
    }
}

#[tokio::test]
async fn a_host_is_a_name_and_what_is_hidden_stays_hidden() {
    let app = Upstream::start("app").await;
    let http = free_port();
    let empty = tempfile::tempdir().unwrap();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             http://*.shop.test {{\n reverse_proxy :{app}\n}}\n\
             http://named.test {{\n protect\n ban for 10m after 3 failures\n file_server {{\n  root {}\n }}\n}}\n\
             http://lenient.test {{\n protect {{\n  path_traversal off\n }}\n reverse_proxy :{app}\n}}\n\
             :{http} {{\n reverse_proxy :{app}\n}}\n",
            empty.path().display(),
            app = app.port
        ),
        http,
    );
    let status = |host: &'static str, target: &'static str| async move {
        ask(http, host, target, "").await.status
    };
    // A site for every name under one takes names, and not whatever ends
    // like one: an application would build its links from this.
    assert_eq!(status("a.shop.test", "/").await, 200);
    assert_eq!(status("A.Shop.Test", "/").await, 200);
    for host in [
        "evil.example/.shop.test",
        "evil.example?.shop.test",
        "evil.example#.shop.test",
        "a b.shop.test",
    ] {
        assert_eq!(status(host, "/").await, 400, "{host}");
    }
    // A name written out in full, with its dot at the end, is the same
    // site with the same rules, and not the one for every other name.
    assert_eq!(status("named.test", "/.env").await, 403);
    assert_eq!(status("named.test.", "/.env").await, 403);
    assert_eq!(status("other.test.", "/.env").await, 200);

    // And behind dots that lead around it, where a site lets those pass:
    // they are resolved before the request goes on, and what it then asks
    // for is looked at too.
    assert_eq!(status("lenient.test", "/x/../y").await, 200);
    for target in ["/x/../.env", "/a/b/../../.git/config", "/x/%2e%2e/.env"] {
        assert_eq!(status("lenient.test", target).await, 403, "{target}");
    }

    // What is hidden stays so behind a `.`, which is no level of a path.
    for target in [
        "/././.env",
        "/./.git/config",
        "/%2e/.env",
        "/api/./.env",
        "/.env;x",
    ] {
        assert_eq!(status("named.test", target).await, 403, "{target}");
    }
}

#[tokio::test]
async fn a_probe_is_a_probe_whatever_else_is_odd_about_it() {
    let http = free_port();
    let empty = tempfile::tempdir().unwrap();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\n\
             http://a.test {{\n protect\n ban for 10m after 3 failures\n file_server {{\n  root {}\n }}\n}}\n",
            empty.path().display()
        ),
        http,
    );
    // A scanner's requests for scripts that are not there, each with an
    // escape cut short in its query, which by itself is only noted, and
    // with a letter of the telling part encoded.
    for target in [
        "/wp-login.php?x=%",
        "/xmlrpc.ph%70?x=%",
        "/admin/config.php?x=%",
    ] {
        assert_eq!(
            ask(http, "a.test", target, "").await.status,
            404,
            "{target}"
        );
    }
    // Three of them, and the client is shut out.
    let mut shut_out = false;
    for _ in 0..50 {
        shut_out = ask(http, "a.test", "/", "").await.status == 403;
        if shut_out {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(shut_out, "the probes did not count");
}
