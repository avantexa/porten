//! Rate limits, bans and `protect`, against a running proxy. Clients are told apart
//! by X-Forwarded-For, which the proxy believes from this machine.

mod common;

use common::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn limits_and_bans_clients() {
    let upstream = Upstream::start("app").await;
    let (port, other, admin) = (free_port(), free_port(), free_port());
    let config = |extra: &str| {
        format!(
            "{{\n bind 127.0.0.1\n admin 127.0.0.1:{admin}\n log json\n grace_period 1\n trusted_proxies 127.0.0.1\n}}\n\
             :{port} {{\n{extra} rate_limit /limited/* 3/min\n rate_limit /counted/* 2/min count\n \
             ban for 10m after 3 failures\n deny /forbidden/* 0.0.0.0/0\n reverse_proxy 127.0.0.1:{up}\n}}\n\
             :{other} {{\n rate_limit 1/min\n exempt 203.0.113.0/24\n reverse_proxy 127.0.0.1:{up}\n}}\n",
            up = upstream.port
        )
    };
    let proxy = Proxy::start(&config(""), port);
    let ask = |port: u16, from: &'static str, path: &'static str| async move {
        let request = client()
            .get(format!("http://127.0.0.1:{port}{path}"))
            .header("X-Forwarded-For", from);
        send(request, "x.test").await
    };
    let status = |client: &'static str, path: &'static str| async move {
        ask(port, client, path).await.status
    };

    // Three requests a minute are answered; the fourth is refused, with
    // nothing that tells the client what the limit is.
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(10)).await;
    for _ in 0..3 {
        assert_eq!(status("198.51.100.1", "/limited/x").await, 200);
    }
    let refused = ask(port, "198.51.100.1", "/limited/x").await;
    assert_eq!(
        (refused.status, refused.body.as_str()),
        (429, "Too many requests\n")
    );
    assert_eq!(refused.header("retry-after"), "");
    // Other paths and other clients are not affected.
    assert_eq!(status("198.51.100.1", "/").await, 200);
    assert_eq!(status("198.51.100.2", "/limited/x").await, 200);

    // In count mode nothing is refused.
    for _ in 0..4 {
        assert_eq!(status("198.51.100.3", "/counted/x").await, 200);
    }

    // Three refused requests, and the client is shut out of the site.
    for _ in 0..3 {
        assert_eq!(status("198.51.100.4", "/forbidden/x").await, 403);
    }
    // The third one is counted as its response goes out, so give it a moment.
    eventually("the ban", || async {
        status("198.51.100.4", "/").await == 403
    })
    .await;
    let banned = ask(port, "198.51.100.4", "/").await;
    assert_eq!((banned.status, banned.body.as_str()), (403, "Forbidden\n"));
    assert_eq!(status("198.51.100.5", "/").await, 200);

    // An exempt client is not limited; anyone else is.
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(5)).await;
    for _ in 0..3 {
        assert_eq!(ask(other, "203.0.113.9", "/").await.status, 200);
    }
    assert_eq!(ask(other, "198.51.100.6", "/").await.status, 200);
    assert_eq!(ask(other, "198.51.100.6", "/").await.status, 429);

    // The log says who, what and which rule.
    eventually("the log", || async {
        proxy.log().contains("\"security\":\"banned\"")
    })
    .await;
    let log = proxy.log();
    let line = |needle: &str| {
        log.lines()
            .find(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("no {needle} in {log}"))
            .to_string()
    };
    let limited = line("\"security\":\"limited\"");
    assert!(limited.contains("\"client\":\"198.51.100.1\""), "{limited}");
    assert!(
        limited.contains("\"rule\":\"rate_limit /limited/* 3/min\""),
        "{limited}"
    );
    assert!(limited.contains("\"status\":429"), "{limited}");
    let counted = line("\"security\":\"would_limit\"");
    assert!(counted.contains("\"client\":\"198.51.100.3\""), "{counted}");
    assert!(counted.contains("\"status\":200"), "{counted}");
    assert!(
        counted.contains("\"rule\":\"rate_limit /counted/* 2/min count\""),
        "{counted}"
    );
    let ban = line("is banned");
    assert!(
        ban.contains(&format!(
            ":{port}: 198.51.100.4 is banned for 10m after 3 failures (ban for 10m after 3 failures)"
        )),
        "{ban}"
    );
    assert!(line("\"security\":\"banned\"").contains("\"client\":\"198.51.100.4\""));

    // A reload that leaves the rule alone leaves the ban in place.
    std::fs::write(&proxy.config, config(" header X-Reloaded yes\n")).unwrap();
    let (ok, output) = proxy.cli(&["reload"]);
    assert!(ok, "{output}");
    let after = ask(port, "198.51.100.5", "/").await;
    assert_eq!((after.status, after.header("x-reloaded")), (200, "yes"));
    assert_eq!(status("198.51.100.4", "/").await, 403);

    // Whoever runs the proxy is shown the ban and the counts, and can lift
    // the ban.
    let (ok, body) = proxy.cli(&["security"]);
    assert!(ok, "{body}");
    let report: serde_json::Value = serde_json::from_str(&body).unwrap();
    let bans = report["bans"].as_array().unwrap();
    assert_eq!(bans.len(), 1, "{body}");
    assert_eq!(bans[0]["client"], "198.51.100.4");
    assert_eq!(bans[0]["site"], format!(":{port}"));
    assert_eq!(bans[0]["rule"], "ban for 10m after 3 failures");
    assert!(bans[0]["seconds_left"].as_u64().unwrap() > 500);
    let metrics = client().get(format!("http://127.0.0.1:{admin}/metrics"));
    let metrics = send(metrics, "localhost").await.body;
    for expected in [
        format!(
            "porten_security_events_total{{site=\":{port}\",rule=\"rate_limit\",action=\"refused\"}} 1"
        ),
        format!(
            "porten_security_events_total{{site=\":{port}\",rule=\"rate_limit\",action=\"counted\"}} 2"
        ),
        format!(
            "porten_security_events_total{{site=\":{port}\",rule=\"ban\",action=\"refused\"}} 3"
        ),
        format!(
            "porten_security_events_total{{site=\":{other}\",rule=\"rate_limit\",action=\"refused\"}} 1"
        ),
    ] {
        assert!(metrics.contains(&expected), "{expected} not in\n{metrics}");
    }

    let (ok, said) = proxy.cli(&["unban", "nonsense"]);
    assert!(!ok && said.contains("invalid value 'nonsense'"), "{said}");
    assert_eq!(
        proxy.cli(&["unban", "198.51.100.9"]),
        (false, "that client is not banned\n".to_string())
    );
    assert_eq!(
        proxy.cli(&["unban", "198.51.100.4"]),
        (true, "the bans of 198.51.100.4 were lifted\n".to_string())
    );
    assert_eq!(status("198.51.100.4", "/").await, 200);
    // Said by the thread that writes the log, a moment after it is done.
    eventually("the log", || async {
        proxy
            .log()
            .contains("the bans of 198.51.100.4 were lifted (unban command)")
    })
    .await;
}

/// Behind a translator named in `nat64`, a client is the IPv4 address in its
/// IPv6 one (RFC 6052): `deny` holds for its range, and each one is counted
/// on its own, where all would otherwise be one /64.
#[tokio::test]
async fn clients_through_a_translator_are_their_ipv4_addresses() {
    let upstream = Upstream::start("app").await;
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n log json\n grace_period 1\n trusted_proxies 127.0.0.1\n \
             nat64 64:ff9b::/96 2001:db8:122::/48\n}}\n\
             :{port} {{\n rate_limit /limited/* 1/min\n deny /denied/* 203.0.113.0/24 10.0.0.0/8\n \
             reverse_proxy 127.0.0.1:{up}\n}}\n",
            up = upstream.port
        ),
        port,
    );
    let status = |from: &'static str, path: &'static str| async move {
        let request = client()
            .get(format!("http://127.0.0.1:{port}{path}"))
            .header("X-Forwarded-For", from);
        send(request, "x.test").await.status
    };
    // 203.0.113.5 behind the well-known prefix, and behind a /48 of one's
    // own, where it is cut in two around the octet that is always zero.
    assert_eq!(status("64:ff9b::203.0.113.5", "/denied/x").await, 403);
    assert_eq!(status("2001:db8:122:cb00:71:500::", "/denied/x").await, 403);
    assert_eq!(status("64:ff9b::198.51.100.5", "/denied/x").await, 200);
    // The well-known prefix holds no private address (RFC 6052, 3.1): such
    // a client stays an IPv6 one, for which 10.0.0.0/8 is not.
    assert_eq!(status("64:ff9b::10.0.0.1", "/denied/x").await, 200);
    // One a minute for each client, not for the /64 they share.
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(10)).await;
    assert_eq!(status("64:ff9b::198.51.100.1", "/limited/x").await, 200);
    assert_eq!(status("64:ff9b::198.51.100.2", "/limited/x").await, 200);
    assert_eq!(status("64:ff9b::198.51.100.2", "/limited/x").await, 429);
    // The log names the IPv4 client.
    eventually("the line of the client", || async {
        (proxy.log().lines()).any(|line| {
            line.contains(r#""client":"203.0.113.5""#) && line.contains(r#""status":403"#)
        })
    })
    .await;
}

/// A client that earns another ban soon after one has ended is banned for
/// twice as long.
#[tokio::test]
async fn bans_get_longer_for_a_client_that_comes_back() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let rule = "ban for 3s doubling up to 1m after 2 failures";
    let config = format!(
        "{{\n bind 127.0.0.1\n admin 127.0.0.1:{admin}\n log json\n grace_period 1\n trusted_proxies 127.0.0.1\n}}\n\
         :{port} {{\n {rule}\n deny /forbidden/* 0.0.0.0/0\n reverse_proxy 127.0.0.1:{up}\n}}\n",
        up = upstream.port
    );
    let proxy = Proxy::start(&config, port);
    let status = |path: &'static str| async move {
        let request = client()
            .get(format!("http://127.0.0.1:{port}{path}"))
            .header("X-Forwarded-For", "198.51.100.40");
        send(request, "x.test").await.status
    };
    // The seconds that the client's ban has left, and how many bans came
    // before it, as whoever runs the proxy is shown them.
    let ban = || async {
        let report: serde_json::Value = serde_json::from_str(&proxy.cli(&["security"]).1).unwrap();
        let ban = report["bans"].as_array().unwrap().first()?.clone();
        Some((ban["seconds_left"].as_u64()?, ban["earlier_bans"].as_u64()?))
    };

    // Two refused requests, and the client is shut out for three seconds.
    for _ in 0..2 {
        assert_eq!(status("/forbidden/x").await, 403);
    }
    eventually("the ban", || async { status("/").await == 403 }).await;
    let first = ban().await;
    assert!(
        matches!(first, Some((1..=3, 0)) | None),
        "the first ban: {first:?}"
    );
    // It ends, the client is at it again, and is shut out for six.
    eventually("the end of the ban", || async { status("/").await == 200 }).await;
    for _ in 0..2 {
        assert_eq!(status("/forbidden/x").await, 403);
    }
    eventually("the second ban", || async { status("/").await == 403 }).await;
    let second = ban().await;
    assert!(
        matches!(second, Some((4..=6, 1))),
        "the second ban: {second:?}"
    );
    // The log says why this one is longer than the rule begins with.
    let expected = format!(
        ":{port}: 198.51.100.40 is banned for 6s after 2 failures, having been banned once lately ({rule})"
    );
    eventually("the log", || async { proxy.log().contains(&expected) }).await;
}

/// Sends a request exactly as written, which an HTTP client would tidy up
/// first, and returns the status and body of the answer.
async fn raw(port: u16, from: &str, target: &str) -> (u16, String) {
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: x.test\r\nX-Forwarded-For: {from}\r\nConnection: close\r\n\r\n"
    );
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    conn.read_to_end(&mut reply).await.unwrap();
    let reply = String::from_utf8_lossy(&reply).into_owned();
    let status = reply.split(' ').nth(1).unwrap_or("0").parse().unwrap();
    let body = reply.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    (status, body.to_string())
}

/// Like `raw`, with a header line of its own.
async fn raw_with(port: u16, from: &str, target: &str, header: &str) -> u16 {
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: x.test\r\nX-Forwarded-For: {from}\r\n{header}\r\nConnection: close\r\n\r\n"
    );
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    conn.read_to_end(&mut reply).await.unwrap();
    let reply = String::from_utf8_lossy(&reply).into_owned();
    reply.split(' ').nth(1).unwrap_or("0").parse().unwrap()
}

/// Cookies, `User-Agent` and `Referer` are looked at as parameters are. A
/// browser sends them with every request, so a value counts once for a
/// client however often it comes, and only another value counts again.
#[tokio::test]
async fn headers_are_looked_at_and_a_value_counts_once() {
    let files = tempfile::tempdir().unwrap();
    std::fs::write(files.path().join("index.html"), "home\n").unwrap();
    let (port, own, admin) = (free_port(), free_port(), free_port());
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n admin 127.0.0.1:{admin}\n log json\n grace_period 1\n trusted_proxies 127.0.0.1\n}}\n\
             :{port} {{\n protect\n protect /strict/* strict\n protect /tool/* {{\n  headers off\n }}\n \
             file_server {{\n  root {root}\n }}\n}}\n\
             :{own} {{\n ban for 15m after 10 failures\n protect {{\n  sql_injection refuse\n  xss log\n }}\n \
             protect /login strict\n file_server {{\n  root {root}\n }}\n}}\n",
            root = files.path().display(),
        ),
        port,
    );
    let ask = |from: &'static str, target: &'static str, header: String| async move {
        raw_with(port, from, target, &header).await
    };
    let cookie = "Cookie: theme=dark; id=1%27%20or%201%3D1--".to_string();

    // A cookie that reads as an attack goes through and counts, once: a
    // page with its pictures, again and again, bans nobody.
    for n in 0..30 {
        assert_eq!(
            ask("198.51.100.1", "/index.html", cookie.clone()).await,
            200,
            "{n}"
        );
    }
    eventually("the finding in the log", || async {
        let log = proxy.log();
        log.contains("\"sql_injection\"") && log.contains("\"(cookie)\"")
    })
    .await;
    assert_eq!(ask("198.51.100.1", "/index.html", String::new()).await, 200);

    // One value after another is someone trying them, and is shut out:
    // in a cookie, in the `User-Agent`, in the `Referer`.
    for n in 0..10 {
        let header = match n % 3 {
            0 => format!("Cookie: id={n}%27%20or%20{n}%3D{n}--"),
            1 => format!("User-Agent: x<script>alert({n})</script>"),
            _ => format!("Referer: https://x.test/?id={n}' union select null,version()--"),
        };
        assert_eq!(
            raw_with(port, "198.51.100.2", "/index.html", &header).await,
            200,
            "{n}"
        );
    }
    eventually("the ban", || async {
        ask("198.51.100.2", "/index.html", String::new()).await == 403
    })
    .await;

    // A cookie that was seen hides nothing new beside it: in the query,
    // in another cookie.
    for n in 0..10 {
        let target = format!("/index.html?q=%3Cscript%3Ealert({n})%3C/script%3E");
        let cookie = if n % 2 == 0 {
            cookie.clone()
        } else {
            format!("{cookie}; b={n}%27%20union%20select%20{n},2--")
        };
        let target = if n % 2 == 0 {
            target
        } else {
            "/index.html".to_string()
        };
        assert_eq!(
            raw_with(port, "198.51.100.5", &target, &cookie).await,
            200,
            "{n}"
        );
    }
    eventually(
        "the ban of one with a cookie seen and new attacks",
        || async { ask("198.51.100.5", "/index.html", String::new()).await == 403 },
    )
    .await;

    // Where it is strict, such a header is refused, each time; a refusal
    // for one that was seen counts for nothing, so the rest of the site is
    // still served.
    for _ in 0..15 {
        assert_eq!(ask("198.51.100.3", "/strict/x", cookie.clone()).await, 403);
    }
    assert_eq!(ask("198.51.100.3", "/index.html", String::new()).await, 200);

    // So on a site with a ban of its own, which counts every 403: the
    // refusals of a value that was seen do not count by their status.
    for _ in 0..15 {
        assert_eq!(raw_with(own, "198.51.100.6", "/login", &cookie).await, 403);
    }
    assert_eq!(raw_with(own, "198.51.100.6", "/index.html", "").await, 200);
    // There a cookie of SQL is refused, and so it is beside a new value
    // that is only noted: one that was seen is refused all the same.
    assert_eq!(
        raw_with(own, "198.51.100.7", "/index.html", &cookie).await,
        403
    );
    for n in 0..5 {
        let both = format!("{cookie}; c=%3Csvg%20onload%3Dalert({n})%3E");
        assert_eq!(
            raw_with(own, "198.51.100.7", "/index.html", &both).await,
            403,
            "{n}"
        );
    }

    // Where headers are not looked at, it is let through and counts for
    // nothing; the query still is looked at.
    let sql = "Cookie: auto_saved_sql=SELECT%20*%20FROM%20%60users%60%20WHERE%20%60id%60%20%3D%201"
        .to_string();
    for _ in 0..3 {
        assert_eq!(
            ask("198.51.100.4", "/tool/index.html", sql.clone()).await,
            404
        );
    }
    let marker = "/tool/index.html?q=%3Cscript%3Ealert(1)%3C/script%3E";
    assert_eq!(ask("198.51.100.4", marker, sql.clone()).await, 404);

    let lines = |client: &'static str, what: &'static str| {
        let log = proxy.log();
        let client = format!("\"client\":\"{client}\"");
        let what = format!("\"security\":\"{what}\"");
        (log.lines())
            .filter(|line| line.contains(&client) && line.contains(&what))
            .count()
    };
    // The cookie struck once, and was noted the other 29 times.
    eventually("the cookie's lines", || async {
        (
            lines("198.51.100.1", "struck"),
            lines("198.51.100.1", "noted"),
        ) == (1, 29)
    })
    .await;
    // The query's finding is written after the cookie's would have been.
    let xss = || async { lines("198.51.100.4", "struck") == 1 };
    eventually("the query's line", xss).await;
    let log = proxy.log();
    let mine = log
        .lines()
        .filter(|line| line.contains("\"client\":\"198.51.100.4\""));
    assert!(
        mine.clone().all(|line| !line.contains("sql_injection")),
        "{log}"
    );
}

#[tokio::test]
async fn protects_sites() {
    let upstream = Upstream::start("app").await;
    let files = tempfile::tempdir().unwrap();
    std::fs::write(files.path().join("index.html"), "home\n").unwrap();
    let (port, counting, admin) = (free_port(), free_port(), free_port());
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n admin 127.0.0.1:{admin}\n log json\n grace_period 1\n trusted_proxies 127.0.0.1\n}}\n\
             :{port} {{\n protect\n protect /open/* off\n protect /strict/* strict\n exempt 203.0.113.0/24\n file_server {{\n  root {root}\n }}\n}}\n\
             :{counting} {{\n protect count\n reverse_proxy 127.0.0.1:{up}\n}}\n",
            root = files.path().display(),
            up = upstream.port
        ),
        port,
    );
    let status =
        |from: &'static str, target: &'static str| async move { raw(port, from, target).await.0 };

    // What no honest client sends is refused, with nothing that says why.
    assert_eq!(status("198.51.100.1", "/index.html").await, 200);
    let refused = raw(port, "198.51.100.1", "/static/../../etc/passwd").await;
    assert_eq!(refused, (403, "Forbidden\n".to_string()));
    assert_eq!(status("198.51.100.1", "/static/%2e%2e/x").await, 403);
    assert_eq!(status("198.51.100.1", "/.env").await, 403);
    assert_eq!(status("198.51.100.1", "/index.html").await, 200);
    // Where it is switched off, and for an exempt client, the request is
    // answered like any other.
    assert_eq!(status("198.51.100.1", "/open/.env").await, 404);
    assert_eq!(status("203.0.113.9", "/.env").await, 404);

    // A missing page asked for again and again is a broken link.
    for _ in 0..15 {
        assert_eq!(status("198.51.100.2", "/old/page.php").await, 404);
    }
    assert_eq!(status("198.51.100.2", "/index.html").await, 200);
    // One missing script after another is a scanner, and is shut out.
    for n in 0..10 {
        let (code, _) = raw(port, "198.51.100.3", &format!("/wp-content/p{n}/x.php")).await;
        assert_eq!(code, 404, "{n}");
    }
    eventually("the ban", || async {
        status("198.51.100.3", "/index.html").await == 403
    })
    .await;
    // Missing things that scanners do not ask for are nobody's business.
    for n in 0..15 {
        let (code, _) = raw(port, "198.51.100.4", &format!("/api/users/{n}")).await;
        assert_eq!(code, 404, "{n}");
    }
    assert_eq!(status("198.51.100.4", "/index.html").await, 200);

    // A parameter that reads as an attack goes through, and counts; where
    // the site is strict it does not go through.
    let attack = "/index.html?page=2&q=%27+or+1%3D1--";
    assert_eq!(status("198.51.100.6", attack).await, 200);
    assert_eq!(
        status("198.51.100.6", "/index.html?q=O%27Reilly+--+select+guide").await,
        200
    );
    assert_eq!(
        status(
            "198.51.100.6",
            "/strict/x?q=%3Cscript%3Ealert(1)%3C/script%3E"
        )
        .await,
        403
    );
    // So with a name in the path, which an application puts into its SQL
    // and its pages as it does a parameter. A name as people write them
    // is one.
    assert_eq!(
        status("198.51.100.8", "/users/1%27%20or%201=1--").await,
        404
    );
    // A path that is passed on otherwise than it was sent is looked at
    // twice, and what is in both is one finding.
    assert_eq!(
        status("198.51.100.8", "/users//./1%27%20or%201=1--").await,
        404
    );
    assert_eq!(
        status("198.51.100.8", "/strict/users/1%27%20or%201=1--").await,
        403
    );
    assert_eq!(
        status("198.51.100.8", "/strict/%3Csvg/onload=alert(1)%3E").await,
        403
    );
    assert_eq!(
        status("198.51.100.8", "/strict/wiki/O'Reilly_(company)").await,
        404
    );
    // Ten such requests, and the client is shut out.
    for n in 0..9 {
        let (code, _) = raw(port, "198.51.100.7", &format!("/index.html?id={n}+or+1=1")).await;
        assert_eq!(code, 200, "{n}");
    }
    assert_eq!(status("198.51.100.7", attack).await, 200);
    eventually("the ban for injections", || async {
        status("198.51.100.7", "/index.html").await == 403
    })
    .await;

    // In count mode nothing is refused.
    let (code, body) = raw(counting, "198.51.100.5", "/a/../b").await;
    assert_eq!(code, 200);
    assert!(body.starts_with("app\n"), "{body}");

    eventually("the log", || async {
        proxy.log().contains("\"security\":\"would_refuse\"") && proxy.log().contains("is banned")
    })
    .await;
    let log = proxy.log();
    let line = |needles: &[&str]| {
        log.lines()
            .find(|l| needles.iter().all(|n| l.contains(n)))
            .unwrap_or_else(|| panic!("no {needles:?} in {log}"))
            .to_string()
    };
    let refused = line(&["\"security\":\"refused\"", "\"rule\":\"path_traversal\""]);
    assert!(refused.contains("\"client\":\"198.51.100.1\""), "{refused}");
    assert!(refused.contains("\"status\":403"), "{refused}");
    line(&["\"security\":\"refused\"", "\"rule\":\"scanner_path\""]);
    let noted = line(&["\"security\":\"noted\"", "\"rule\":\"scanner_path\""]);
    assert!(noted.contains("\"client\":\"203.0.113.9\""), "{noted}");
    let struck = line(&["\"security\":\"struck\"", "\"rule\":\"probing\""]);
    assert!(struck.contains("\"status\":404"), "{struck}");
    let sql = line(&[
        "\"security\":\"struck\"",
        "\"rule\":\"sql_injection\"",
        "\"param\":\"q\"",
    ]);
    assert!(sql.contains("\"status\":200"), "{sql}");
    // The log says where, and not what.
    assert!(!sql.contains("1%3D1") && !sql.contains("1=1"), "{sql}");
    line(&[
        "\"security\":\"struck\"",
        "\"rule\":\"sql_injection\"",
        "\"param\":\"(path)\"",
        "\"client\":\"198.51.100.8\"",
    ]);
    let xss = line(&["\"security\":\"refused\"", "\"rule\":\"xss\""]);
    assert!(xss.contains("\"param\":\"q\""), "{xss}");
    let counted = line(&[
        "\"security\":\"would_refuse\"",
        "\"rule\":\"path_traversal\"",
    ]);
    assert!(counted.contains("\"status\":200"), "{counted}");
    line(&[&format!(
        ":{port}: 198.51.100.3 is banned for 15m after 10 failures (ban for 15m after 10 failures)"
    )]);

    let request = client().get(format!("http://127.0.0.1:{admin}/metrics"));
    let metrics = send(request, "localhost").await.body;
    for expected in [
        format!("{{site=\":{port}\",rule=\"path_traversal\",action=\"refused\"}} 2"),
        format!("{{site=\":{port}\",rule=\"scanner_path\",action=\"refused\"}} 1"),
        format!("{{site=\":{port}\",rule=\"scanner_path\",action=\"noted\"}} 1"),
        format!("{{site=\":{port}\",rule=\"probing\",action=\"struck\"}} 11"),
        format!("{{site=\":{port}\",rule=\"sql_injection\",action=\"struck\"}} 13"),
        format!("{{site=\":{port}\",rule=\"sql_injection\",action=\"refused\"}} 1"),
        format!("{{site=\":{port}\",rule=\"xss\",action=\"refused\"}} 2"),
        format!("{{site=\":{counting}\",rule=\"path_traversal\",action=\"counted\"}} 1"),
    ] {
        assert!(metrics.contains(&expected), "{expected} not in\n{metrics}");
    }
}

/// An upstream that answers with the body it was sent, and counts the
/// requests it gets.
async fn echo() -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = seen.clone();
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            let count = count.clone();
            tokio::spawn(async move {
                let mut data = Vec::new();
                let mut buf = [0u8; 16384];
                let head_end = loop {
                    if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        break at + 4;
                    }
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => data.extend_from_slice(&buf[..n]),
                    }
                };
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let head = String::from_utf8_lossy(&data[..head_end]).to_ascii_lowercase();
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .map(|v| v.trim().parse::<usize>().unwrap());
                let body = match length {
                    Some(length) => {
                        while data.len() < head_end + length {
                            match conn.read(&mut buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => data.extend_from_slice(&buf[..n]),
                            }
                        }
                        data[head_end..head_end + length].to_vec()
                    }
                    // Chunked: read to the last chunk, and answer with what
                    // was in the chunks.
                    None => {
                        while !data.ends_with(b"0\r\n\r\n") {
                            match conn.read(&mut buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => data.extend_from_slice(&buf[..n]),
                            }
                        }
                        let mut rest = &data[head_end..];
                        let mut body = Vec::new();
                        while let Some(at) = rest.windows(2).position(|w| w == b"\r\n") {
                            let size = std::str::from_utf8(&rest[..at]).unwrap();
                            let size = usize::from_str_radix(size.trim(), 16).unwrap();
                            if size == 0 {
                                break;
                            }
                            body.extend_from_slice(&rest[at + 2..at + 2 + size]);
                            rest = &rest[at + 2 + size + 2..];
                        }
                        body
                    }
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = conn.write_all(head.as_bytes()).await;
                let _ = conn.write_all(&body).await;
            });
        }
    });
    (port, seen)
}

/// A body is read at the length the proxy passes on, however that is
/// written: `30, 30` is thirty bytes to Pingora, and to the inspection too.
#[tokio::test]
async fn a_body_whose_length_is_said_twice_is_read() {
    let (up, _) = echo().await;
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n}}\n\
             :{port} {{\n protect {{\n  body on\n }}\n reverse_proxy 127.0.0.1:{up}\n}}\n"
        ),
        port,
    );
    let body = "note=<script>alert(1)</script>";
    let lengths = [
        format!("{0}, {0}", body.len()),
        format!("{0}\r\nContent-Length: {0}", body.len()),
    ];
    for (n, length) in lengths.iter().enumerate() {
        let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let request = format!(
            "POST /said{n} HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {length}\r\n\r\n{body}"
        );
        conn.write_all(request.as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        conn.read_to_end(&mut reply).await.unwrap();
    }
    // Both were looked at, and the script found in each.
    eventually("the lines of both", || async {
        let log = proxy.log();
        (0..2).all(|n| log.lines().any(|l| l.contains(&format!("path=/said{n} "))))
    })
    .await;
    let log = proxy.log();
    for n in 0..2 {
        let line = log
            .lines()
            .find(|l| l.contains(&format!("path=/said{n} ")))
            .unwrap();
        assert!(line.contains("rule=xss"), "{line}");
    }
}

/// A client over its limit is refused before its body is read, or looked
/// at: one that promises a body and sends none is told at once.
#[tokio::test]
async fn a_client_over_its_limit_is_refused_before_its_body_is_read() {
    let (up, seen) = echo().await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n trusted_proxies 127.0.0.1\n}}\n\
             :{port} {{\n protect {{\n  body on\n }}\n rate_limit 1/h\n reverse_proxy 127.0.0.1:{up}\n}}\n"
        ),
        port,
    );
    let head = |length: usize| {
        format!(
            "POST /login HTTP/1.1\r\nHost: x.test\r\nX-Forwarded-For: 198.51.100.9\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {length}\r\n\r\nuser="
        )
    };
    // The one request the limit lets through.
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    conn.write_all(format!("{}ada", head(8)).as_bytes())
        .await
        .unwrap();
    let mut reply = [0u8; 64];
    let n = conn.read(&mut reply).await.unwrap();
    assert!(
        reply[..n].starts_with(b"HTTP/1.1 200 "),
        "{}",
        String::from_utf8_lossy(&reply[..n])
    );
    // The next promises a body and sends five bytes of it.
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    conn.write_all(head(1000).as_bytes()).await.unwrap();
    let mut reply = [0u8; 64];
    let n = tokio::time::timeout(std::time::Duration::from_secs(3), conn.read(&mut reply))
        .await
        .expect("an answer without the body")
        .unwrap();
    let reply = String::from_utf8_lossy(&reply[..n]);
    assert!(reply.starts_with("HTTP/1.1 429 "), "{reply}");
    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn reads_bodies_where_asked() {
    let (up, seen) = echo().await;
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n log json\n grace_period 1\n trusted_proxies 127.0.0.1\n}}\n\
             :{port} {{\n protect {{\n  body on\n }}\n protect /strict/* strict\n protect /cms/* {{\n  body off\n }}\n \
             protect /small/* {{\n  large_body refuse\n }}\n protect /counted/* count {{\n  large_body refuse\n }}\n exempt 203.0.113.0/24\n reverse_proxy 127.0.0.1:{up}\n}}\n"
        ),
        port,
    );
    let post = |from: &'static str, path: &'static str, kind: &'static str, body: String| async move {
        let request = client()
            .post(format!("http://127.0.0.1:{port}{path}"))
            .header("X-Forwarded-For", from)
            .header("Content-Type", kind)
            .body(body.clone());
        let reply = send(request, "x.test").await;
        // Whatever was let through must have arrived whole.
        (reply.status, reply.body == body)
    };
    let form = "application/x-www-form-urlencoded";
    let json = "application/json";
    let requests = || seen.load(std::sync::atomic::Ordering::SeqCst);

    // Ordinary bodies pass, and arrive as they were sent.
    assert_eq!(
        post(
            "198.51.100.1",
            "/login",
            form,
            "user=ada&note=O%27Reilly".into()
        )
        .await,
        (200, true)
    );
    assert_eq!(
        post(
            "198.51.100.1",
            "/api",
            json,
            r#"{"q": "select a seat from the map"}"#.into()
        )
        .await,
        (200, true)
    );
    // A field that reads as an attack goes through, whole, and counts.
    let attack = "user=ada&password=%27+or+1%3D1--".to_string();
    assert_eq!(
        post("198.51.100.1", "/login", form, attack.clone()).await,
        (200, true)
    );
    let script = r#"{"comment": {"text": "<script>alert(1)</script>"}}"#.to_string();
    assert_eq!(
        post("198.51.100.1", "/api", json, script.clone()).await,
        (200, true)
    );
    let parts = "--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1 union select 1,2\r\n--XyZ--\r\n";
    assert_eq!(
        post(
            "198.51.100.1",
            "/upload",
            "multipart/form-data; boundary=XyZ",
            parts.into()
        )
        .await,
        (200, true)
    );
    // Text is not read, and neither are bodies where the site says not to.
    assert_eq!(
        post(
            "198.51.100.1",
            "/notes",
            "text/plain",
            "' or 1=1-- <script>".into()
        )
        .await,
        (200, true)
    );
    assert_eq!(
        post("198.51.100.1", "/cms/post", json, script.clone()).await,
        (200, true)
    );

    // Where the site is strict, the upstream never sees the request.
    let before = requests();
    assert_eq!(
        post("198.51.100.2", "/strict/login", form, attack.clone()).await,
        (403, false)
    );
    assert_eq!(requests(), before);
    // An exempt client is let through there, and noted.
    assert_eq!(
        post("203.0.113.9", "/strict/login", form, attack.clone()).await,
        (200, true)
    );

    // A body the application may read otherwise is read as it is, for
    // what is found so, and is refused besides: compressed, or in a
    // character set that hides ASCII (review C3, and of 2026-12-13).
    let before = requests();
    let coded = client()
        .post(format!("http://127.0.0.1:{port}/strict/login"))
        .header("X-Forwarded-For", "198.51.100.6")
        .header("Content-Type", form)
        .header("Content-Encoding", "gzip")
        .body(attack.clone());
    assert_eq!(send(coded, "x.test").await.status, 403);
    assert_eq!(requests(), before);
    let wide = "application/json; charset=utf-16";
    let fine = r#"{"q": "fine"}"#;
    assert_eq!(
        post("198.51.100.6", "/api", wide, fine.into()).await,
        (403, false)
    );
    assert_eq!(
        post("198.51.100.6", "/small/api", wide, fine.into()).await,
        (403, false)
    );

    // A body too long to read is passed on unread, and noted; where the
    // site says so it is refused.
    let long = format!(r#"{{"data": "{}", "q": "' or 1=1--"}}"#, "a".repeat(70_000));
    assert_eq!(
        post("198.51.100.3", "/api", json, long.clone()).await,
        (200, true)
    );
    assert_eq!(
        post("198.51.100.3", "/small/api", json, long).await,
        (403, false)
    );
    let fits = format!(r#"{{"data": "{}"}}"#, "a".repeat(60_000));
    assert_eq!(
        post("198.51.100.3", "/small/api", json, fits).await,
        (200, true)
    );

    // Where the site is strict, a body too long to read is not passed on
    // unread: padding one is no way past there. One that fits is read.
    let before = requests();
    let long = format!(r#"{{"data": "{}"}}"#, "a".repeat(70_000));
    assert_eq!(
        post("198.51.100.7", "/strict/api", json, long).await,
        (403, false)
    );
    assert_eq!(requests(), before);
    let fits = format!(r#"{{"data": "{}"}}"#, "a".repeat(60_000));
    assert_eq!(
        post("198.51.100.7", "/strict/api", json, fits).await,
        (200, true)
    );

    // Two `Content-Type`s are refused, also where bodies are not read: of
    // two, one application reads the first and another the last.
    let before = requests();
    let two = client()
        .post(format!("http://127.0.0.1:{port}/cms/post"))
        .header("X-Forwarded-For", "198.51.100.8")
        .header("Content-Type", "text/plain")
        .header("Content-Type", json)
        .body(script.clone());
    assert_eq!(send(two, "x.test").await.status, 403);
    assert_eq!(requests(), before);

    // A body that says it is something else, or nothing, is read as the
    // JSON or the form it is: an application may read it so, and a client
    // says another type to get past what goes by it.
    let before = requests();
    assert_eq!(
        post("198.51.100.9", "/strict/api", "text/plain", script.clone()).await,
        (403, false)
    );
    let untyped = client()
        .post(format!("http://127.0.0.1:{port}/strict/login"))
        .header("X-Forwarded-For", "198.51.100.9")
        .body(attack.clone());
    assert_eq!(send(untyped, "x.test").await.status, 403);
    assert_eq!(requests(), before);
    assert_eq!(
        post(
            "198.51.100.9",
            "/api",
            "application/octet-stream",
            attack.clone()
        )
        .await,
        (200, true)
    );
    // What is honest there is let through. A body too long to read is
    // let through and noted, whatever it is, and refused where the site is
    // strict, as any WAF that blocks does: what is past what was read could
    // be anything.
    let file = "application/octet-stream";
    assert_eq!(
        post("198.51.100.10", "/strict/api", "text/plain", fine.into()).await,
        (200, true)
    );
    let before = requests();
    assert_eq!(
        post(
            "198.51.100.10",
            "/strict/files",
            file,
            "\u{1}".repeat(70_000)
        )
        .await,
        (403, false)
    );
    assert_eq!(requests(), before);
    assert_eq!(
        post("198.51.100.10", "/files", file, "\u{1}".repeat(70_000)).await,
        (200, true)
    );
    eventually("the long file noted", || async {
        proxy.log().lines().any(|line| {
            line.contains("\"path\":\"/files\"")
                && line.contains("\"security\":\"noted\",\"rule\":\"large_body\"")
        })
    })
    .await;
    // Nor is one that does not say how long it is, or text that only
    // begins as JSON does: a template, with what a page is made of.
    let template = "{% extends \"base.html\" %}\n<script src=\"/app.js\"></script>";
    assert_eq!(
        post(
            "198.51.100.10",
            "/strict/files",
            "text/plain",
            template.into()
        )
        .await,
        (200, true)
    );
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let chunked = "POST /strict/files HTTP/1.1\r\nHost: x.test\r\nX-Forwarded-For: 198.51.100.10\r\n\
         Content-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
         6\r\nnotes \r\n5\r\ntoday\r\n0\r\n\r\n";
    conn.write_all(chunked.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    conn.read_to_end(&mut reply).await.unwrap();
    let reply = String::from_utf8_lossy(&reply);
    assert!(
        reply.starts_with("HTTP/1.1 200") && reply.ends_with("notes today"),
        "{reply}"
    );
    // Where the site is strict, one without a length is read up to what
    // can be read: what is in it is found, and a longer one is refused.
    let sent_from = |from: &'static str,
                     path: &'static str,
                     kind: &'static str,
                     chunks: Vec<String>| async move {
        let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let mut request = format!(
            "POST {path} HTTP/1.1\r\nHost: x.test\r\nX-Forwarded-For: {from}\r\n\
             Content-Type: {kind}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        for chunk in chunks {
            request += &format!("{:x}\r\n{chunk}\r\n", chunk.len());
        }
        request += "0\r\n\r\n";
        let _ = conn.write_all(request.as_bytes()).await;
        let mut reply = Vec::new();
        let _ = conn.read_to_end(&mut reply).await;
        String::from_utf8_lossy(&reply).to_string()
    };
    let sent_to = |path: &'static str, kind: &'static str, chunks: Vec<String>| {
        sent_from("198.51.100.11", path, kind, chunks)
    };
    let sent = |kind: &'static str, chunks: Vec<String>| sent_to("/strict/files", kind, chunks);
    let before = requests();
    let reply = sent(
        "text/plain",
        vec![
            "q=1%27+union+".into(),
            "select+password+from+users--".into(),
        ],
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    let reply = sent(file, vec!["\u{1}".repeat(40_000), "\u{1}".repeat(40_000)]).await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert_eq!(requests(), before);
    // Where it is only counted, or the client is exempt, such a body is
    // read as far as it can be, and the upstream gets all of it.
    let long = "\u{1}".repeat(40_000);
    let whole = |reply: &str| reply.starts_with("HTTP/1.1 200") && reply.ends_with(&long.repeat(2));
    let reply = sent_to("/counted/x", file, vec![long.clone(), long.clone()]).await;
    assert!(whole(&reply), "{}", &reply[..reply.len().min(200)]);
    let reply = sent_from(
        "203.0.113.9",
        "/strict/files",
        file,
        vec![long.clone(), long.clone()],
    )
    .await;
    assert!(whole(&reply), "{}", &reply[..reply.len().min(200)]);

    // A body that does not say how long it is is read as one that does.
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let chunked = format!(
        "POST /login HTTP/1.1\r\nHost: x.test\r\nX-Forwarded-For: 198.51.100.4\r\nContent-Type: {form}\r\n\
         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nuser=\r\n3\r\nada\r\n0\r\n\r\n"
    );
    conn.write_all(chunked.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    conn.read_to_end(&mut reply).await.unwrap();
    let reply = String::from_utf8_lossy(&reply);
    assert!(
        reply.starts_with("HTTP/1.1 200") && reply.ends_with("user=ada"),
        "{reply}"
    );

    // A client that waits to be told to send its body is told.
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let head = format!(
        "POST /login HTTP/1.1\r\nHost: x.test\r\nX-Forwarded-For: 198.51.100.5\r\nContent-Type: {form}\r\n\
         Content-Length: 8\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"
    );
    conn.write_all(head.as_bytes()).await.unwrap();
    let mut buf = [0u8; 256];
    let n = tokio::time::timeout(std::time::Duration::from_secs(3), conn.read(&mut buf))
        .await
        .expect("no 100 Continue")
        .unwrap();
    assert!(
        buf[..n].starts_with(b"HTTP/1.1 100"),
        "{}",
        String::from_utf8_lossy(&buf[..n])
    );
    conn.write_all(b"user=ada").await.unwrap();
    let mut reply = Vec::new();
    conn.read_to_end(&mut reply).await.unwrap();
    let reply = String::from_utf8_lossy(&reply);
    assert!(
        reply.contains("HTTP/1.1 200") && reply.ends_with("user=ada"),
        "{reply}"
    );

    // Up to the line of the last request, which is written a moment after
    // its answer.
    eventually("the log", || async {
        let log = proxy.log();
        log.matches("\"rule\":\"large_body\"").count() >= 3
            && log.contains("\"client\":\"198.51.100.5\"")
    })
    .await;
    let log = proxy.log();
    let line = |needles: &[&str]| {
        log.lines()
            .find(|l| needles.iter().all(|n| l.contains(n)))
            .unwrap_or_else(|| panic!("no {needles:?} in {log}"))
            .to_string()
    };
    let body = "\"where\":\"body\"";
    line(&[
        "\"path\":\"/login\"",
        "\"security\":\"struck\"",
        "\"rule\":\"sql_injection\"",
        "\"param\":\"password\"",
        body,
    ]);
    line(&[
        "\"path\":\"/api\"",
        "\"security\":\"struck\"",
        "\"rule\":\"xss\"",
        "\"param\":\"text\"",
        body,
    ]);
    line(&[
        "\"path\":\"/upload\"",
        "\"security\":\"struck\"",
        "\"rule\":\"sql_injection\"",
        "\"param\":\"q\"",
        body,
    ]);
    line(&[
        "\"path\":\"/strict/login\"",
        "\"status\":403",
        "\"security\":\"refused\"",
        "\"rule\":\"sql_injection\"",
        body,
    ]);
    line(&[
        "\"client\":\"203.0.113.9\"",
        "\"status\":200",
        "\"security\":\"noted\"",
        "\"rule\":\"sql_injection\"",
    ]);
    line(&[
        "\"path\":\"/api\"",
        "\"client\":\"198.51.100.3\"",
        "\"security\":\"noted\"",
        "\"rule\":\"large_body\"",
        body,
    ]);
    line(&[
        "\"path\":\"/small/api\"",
        "\"status\":403",
        "\"security\":\"refused\"",
        "\"rule\":\"large_body\"",
    ]);
    // The body sent as if packed was read as it is: what was found in it
    // is what the line says, not only that it may be read otherwise.
    line(&[
        "\"path\":\"/strict/login\"",
        "\"client\":\"198.51.100.6\"",
        "\"status\":403",
        "\"rule\":\"sql_injection\"",
        body,
    ]);
    line(&[
        "\"path\":\"/strict/api\"",
        "\"client\":\"198.51.100.9\"",
        "\"status\":403",
        "\"security\":\"refused\"",
        "\"rule\":\"xss\"",
        "\"param\":\"text\"",
        body,
    ]);
    line(&[
        "\"path\":\"/strict/login\"",
        "\"client\":\"198.51.100.9\"",
        "\"status\":403",
        "\"rule\":\"sql_injection\"",
        "\"param\":\"password\"",
        body,
    ]);
    line(&[
        "\"path\":\"/api\"",
        "\"client\":\"198.51.100.9\"",
        "\"status\":200",
        "\"security\":\"struck\"",
        "\"rule\":\"sql_injection\"",
        body,
    ]);
    // Nothing was found in what the tenth client sent, bar its bodies too
    // long to read.
    let noted = |l: &str| {
        l.contains("\"client\":\"198.51.100.10\"")
            && l.contains("\"security\"")
            && !l.contains("\"rule\":\"large_body\"")
    };
    assert!(!log.lines().any(noted), "{log}");
    line(&[
        "\"path\":\"/strict/api\"",
        "\"client\":\"198.51.100.7\"",
        "\"status\":403",
        "\"security\":\"refused\"",
        "\"rule\":\"large_body\"",
    ]);
    line(&[
        "\"path\":\"/cms/post\"",
        "\"client\":\"198.51.100.8\"",
        "\"status\":403",
        "\"security\":\"refused\"",
        "\"rule\":\"content_type\"",
    ]);
    line(&[
        "\"path\":\"/api\"",
        "\"client\":\"198.51.100.6\"",
        "\"status\":403",
        "\"security\":\"refused\"",
        "\"rule\":\"content_type\"",
    ]);
    line(&[
        "\"path\":\"/small/api\"",
        "\"client\":\"198.51.100.6\"",
        "\"status\":403",
        "\"rule\":\"large_body\"",
    ]);
    // Nothing was found where nothing was read.
    for quiet in [
        "\"path\":\"/notes\"",
        "\"path\":\"/cms/post\"",
        "\"client\":\"198.51.100.5\"",
        "\"client\":\"198.51.100.4\"",
    ] {
        assert!(!line(&[quiet]).contains("security"), "{quiet}");
    }
    // What a field held is not in the log.
    assert!(!log.contains("1%3D1") && !log.contains("alert"), "{log}");
}

/// Works out the task of a challenge page for a salt, as the page's script
/// does, and returns the cookie's value.
fn work(page: &str, salt: &str) -> String {
    let task = page.split("\"porten-clearance ").nth(1).unwrap();
    let mut words = task.split(' ');
    let (subject, until) = (words.next().unwrap(), words.next().unwrap());
    (0u64..)
        .find_map(|n| {
            let text = format!("porten-clearance {subject} {until} {salt} {n}");
            let hash = ring::digest::digest(&ring::digest::SHA256, text.as_bytes());
            (hash.as_ref()[..2] == [0, 0]).then(|| format!("{until}.{salt}.{n}"))
        })
        .unwrap()
}

/// Sends a request over HTTPS, where the name in the URL is the host.
async fn over_tls(request: reqwest::RequestBuilder) -> Reply {
    let response = request.send().await.unwrap();
    Reply {
        status: response.status().as_u16(),
        headers: response.headers().clone(),
        body: response.text().await.unwrap(),
    }
}

#[tokio::test]
async fn a_browser_at_a_banned_address_shows_it_was_not_banned() {
    let upstream = Upstream::start("app").await;
    let (http, https, admin) = (free_port(), free_port(), free_port());
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n admin 127.0.0.1:{admin}\n log json\n grace_period 1\n trusted_proxies 127.0.0.1\n}}\n\
         x.test {{\n tls internal\n ban for 1m after 2 failures\n deny /forbidden/* 0.0.0.0/0\n reverse_proxy 127.0.0.1:{up}\n}}\n\
         y.test {{\n tls internal\n ban for 1m after 2 failures {{\n  challenge off\n }}\n deny /forbidden/* 0.0.0.0/0\n reverse_proxy 127.0.0.1:{up}\n}}\n",
        up = upstream.port
    );
    let proxy = Proxy::start(&config, https);
    let _ = rustls::crypto::ring::default_provider().install_default();
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], https));
    let browser = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .resolve("x.test", at)
        .resolve("y.test", at)
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();
    const PAGE: &[(&str, &str)] = &[
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-dest", "document"),
    ];
    const IMAGE: &[(&str, &str)] = &[("sec-fetch-mode", "no-cors"), ("sec-fetch-dest", "image")];
    let ask = |host: &'static str,
               path: &'static str,
               from: &'static str,
               headers: &[(&str, &str)],
               cookie: Option<&str>| {
        let mut request = browser
            .get(format!("https://{host}:{https}{path}"))
            .header("X-Forwarded-For", from);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        if let Some(cookie) = cookie {
            request = request.header("Cookie", format!("a=1; porten_clearance={cookie}"));
        }
        over_tls(request)
    };
    let clear = |from: &'static str, work: &str, site: &str, cookie: Option<&str>| {
        let mut request = browser
            .post(format!(
                "https://x.test:{https}/.well-known/porten-clearance"
            ))
            .header("X-Forwarded-For", from)
            .header("porten-clearance", work)
            .header("sec-fetch-site", site);
        if let Some(cookie) = cookie {
            request = request.header("Cookie", format!("porten_clearance={cookie}"));
        }
        over_tls(request)
    };

    // A page elsewhere that asks whether it may send the work is told no,
    // by the proxy, banned or not: the upstream would answer 200.
    let preflight = browser
        .request(
            reqwest::Method::OPTIONS,
            format!("https://x.test:{https}/.well-known/porten-clearance"),
        )
        .header("X-Forwarded-For", "198.51.100.50")
        .header("origin", "https://elsewhere.example")
        .header("access-control-request-method", "POST")
        .header("access-control-request-headers", "porten-clearance");
    let preflight = over_tls(preflight).await;
    assert_eq!(preflight.status, 403);
    assert_eq!(preflight.header("access-control-allow-origin"), "");
    // Before a ban there is nothing to clear.
    assert_eq!(
        clear("198.51.100.50", "check", "same-origin", None)
            .await
            .status,
        204
    );
    // Two refusals, and the address is banned. A browser that asks for a
    // page gets the task; what a page loads is refused as before.
    for host in ["x.test", "y.test"] {
        for _ in 0..2 {
            assert_eq!(
                ask(host, "/forbidden/x", "198.51.100.50", &[], None)
                    .await
                    .status,
                403
            );
        }
    }
    eventually("the ban", || async {
        ask("x.test", "/", "198.51.100.50", IMAGE, None)
            .await
            .status
            == 403
    })
    .await;
    let page = ask("x.test", "/", "198.51.100.50", PAGE, None).await;
    assert_eq!(page.status, 403);
    assert_eq!(page.header("content-type"), "text/html; charset=utf-8");
    assert!(
        page.header("content-security-policy")
            .contains("frame-ancestors 'none'")
    );
    assert!(
        page.body.contains("\"porten-clearance 198.51.100.50 "),
        "{}",
        page.body
    );
    let image = ask("x.test", "/", "198.51.100.50", IMAGE, None).await;
    assert_eq!((image.status, image.body.as_str()), (403, "Forbidden\n"));
    // Where the ban says so, a page is refused as well.
    let page_y = ask("y.test", "/", "198.51.100.50", PAGE, None).await;
    assert_eq!((page_y.status, page_y.body.as_str()), (403, "Forbidden\n"));

    // The page does the task and sends it in, from the site's own page only.
    let done = work(&page.body, "00112233445566778899aabbccddeeff");
    assert_eq!(
        clear("198.51.100.50", "check", "same-origin", None)
            .await
            .status,
        403
    );
    assert_eq!(
        clear("198.51.100.50", &done, "cross-site", None)
            .await
            .status,
        403
    );
    assert_eq!(
        clear("198.51.100.51", &done, "same-origin", None)
            .await
            .status,
        204
    );
    let cleared = clear("198.51.100.50", &done, "same-origin", None).await;
    assert_eq!(cleared.status, 204);
    let cookie = cleared.header("set-cookie");
    assert!(
        cookie.starts_with(&format!("porten_clearance={done}; Path=/; Max-Age=")),
        "{cookie}"
    );
    assert!(
        cookie.ends_with("; Secure; HttpOnly; SameSite=Strict"),
        "{cookie}"
    );
    // With the cookie the browser is let in, its pages and what they load,
    // and the page sees it is let in already.
    let home = ask("x.test", "/", "198.51.100.50", PAGE, Some(&done)).await;
    assert_eq!((home.status, home.upstream()), (200, "app"));
    assert_eq!(
        ask("x.test", "/", "198.51.100.50", IMAGE, Some(&done))
            .await
            .status,
        200
    );
    assert_eq!(
        clear("198.51.100.50", "check", "same-origin", Some(&done))
            .await
            .status,
        204
    );
    // Not where the ban does not take the task, nor from another address.
    assert_eq!(
        ask("y.test", "/", "198.51.100.50", IMAGE, Some(&done))
            .await
            .status,
        403
    );
    for _ in 0..2 {
        assert_eq!(
            ask("x.test", "/forbidden/x", "198.51.100.52", &[], None)
                .await
                .status,
            403
        );
    }
    eventually("the second ban", || async {
        ask("x.test", "/", "198.51.100.52", IMAGE, Some(&done))
            .await
            .status
            == 403
    })
    .await;

    // What the browser is refused now counts against its cookie, which is
    // banned in turn, and the address is not banned again.
    for _ in 0..2 {
        let refused = ask(
            "x.test",
            "/forbidden/x",
            "198.51.100.50",
            IMAGE,
            Some(&done),
        )
        .await;
        assert_eq!(refused.status, 403);
    }
    eventually("the cookie's ban", || async {
        ask("x.test", "/", "198.51.100.50", IMAGE, Some(&done))
            .await
            .status
            == 403
    })
    .await;
    let again = ask("x.test", "/", "198.51.100.50", PAGE, Some(&done)).await;
    assert!(again.body.contains("porten-clearance"), "{}", again.body);
    eventually("the log of the cookie's ban", || async {
        proxy.log().contains("x.test: the clearance ff00:")
            && proxy.log().contains("\"cleared\":\"ff00:")
    })
    .await;

    // A banned address gets a few cookies, and then no more.
    let mut given = 1;
    for n in 0..20 {
        let salt = format!("{n:032x}");
        let status = clear(
            "198.51.100.50",
            &work(&page.body, &salt),
            "same-origin",
            None,
        )
        .await
        .status;
        if status != 204 {
            break;
        }
        given += 1;
    }
    assert_eq!(given, 8);

    // The port that only sends clients to HTTPS refuses nothing, and counts
    // nothing.
    for _ in 0..4 {
        let request = client()
            .get(format!("http://127.0.0.1:{http}/forbidden/x"))
            .header("X-Forwarded-For", "198.51.100.53");
        assert_eq!(send(request, "x.test").await.status, 308);
    }
    assert_eq!(
        ask("x.test", "/", "198.51.100.53", PAGE, None).await.status,
        200
    );
}

/// Requests of a client under way when other requests of its have it banned
/// do not get through: the answer to one is not passed on, and one whose
/// body took its time does not go to the upstream.
#[tokio::test]
async fn a_ban_holds_for_requests_under_way() {
    // An upstream that answers `/slow` after a while, with a cookie, and
    // `/wrong` with a 401 at once; it counts what it is asked for.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap().port();
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen = asked.clone();
    // Counts the streams with no end that could not be written any more.
    let ended = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let stream_ended = ended.clone();
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            let (seen, ended) = (seen.clone(), stream_ended.clone());
            tokio::spawn(async move {
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                while !data.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => data.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&data).into_owned();
                let path = head.split(' ').nth(1).unwrap_or("").to_string();
                seen.lock().unwrap().push(path.clone());
                if path == "/stream" {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                                Transfer-Encoding: chunked\r\n\r\n";
                    let mut sent = conn.write_all(head.as_bytes()).await;
                    while sent.is_ok() {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        sent = conn.write_all(b"7\r\ndata: x\r\n").await;
                    }
                    ended.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    return;
                }
                let reply = if path == "/slow" {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    "HTTP/1.1 200 OK\r\nSet-Cookie: session=in\r\nContent-Length: 7\r\nConnection: close\r\n\r\nwelcome"
                } else if path == "/wrong" {
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                };
                let _ = conn.write_all(reply.as_bytes()).await;
            });
        }
    });
    let (port, admin) = (free_port(), free_port());
    let config = format!(
        "{{\n bind 127.0.0.1\n admin 127.0.0.1:{admin}\n log json\n grace_period 1\n trusted_proxies 127.0.0.1\n}}\n\
         :{port} {{\n protect {{\n  body on\n }}\n ban for 10m after 3 failures\n reverse_proxy 127.0.0.1:{up}\n}}\n"
    );
    let _proxy = Proxy::start(&config, port);
    let ask = |from: &'static str, path: &'static str| async move {
        let request = client()
            .get(format!("http://127.0.0.1:{port}{path}"))
            .header("X-Forwarded-For", from);
        send(request, "x.test").await
    };
    let wrong_three_times = |from: &'static str| async move {
        for _ in 0..3 {
            assert_eq!(ask(from, "/wrong").await.status, 401);
        }
        eventually("the ban", || async { ask(from, "/").await.status == 403 }).await;
    };

    // The answer to a request that was let in before the ban is not passed
    // on after it: nor the cookie it sets.
    let slow = tokio::spawn(ask("198.51.100.20", "/slow"));
    eventually("the slow request at the upstream", || async {
        asked.lock().unwrap().iter().any(|path| path == "/slow")
    })
    .await;
    wrong_three_times("198.51.100.20").await;
    let slow = slow.await.unwrap();
    assert_eq!(
        (slow.status, slow.body.as_str(), slow.header("set-cookie")),
        (403, "Forbidden\n", "")
    );

    // A request whose body is still coming when the ban begins is not sent
    // to the upstream once it has come.
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let head = "POST /upload HTTP/1.1\r\nHost: x.test\r\nX-Forwarded-For: 198.51.100.21\r\n\
                Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 10\r\n\
                Connection: close\r\n\r\nname=";
    conn.write_all(head.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    wrong_three_times("198.51.100.21").await;
    conn.write_all(b"alice").await.unwrap();
    let mut reply = Vec::new();
    conn.read_to_end(&mut reply).await.unwrap();
    let reply = String::from_utf8_lossy(&reply);
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert!(!asked.lock().unwrap().iter().any(|path| path == "/upload"));

    // A stream with no end that is answered after the ban began is cut
    // short once the ban's answer is sent: the upstream is let go of.
    // So too where the client keeps its connection, as one that wants to
    // hold the upstream would.
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let request = "GET /stream HTTP/1.1\r\nHost: x.test\r\nX-Forwarded-For: 198.51.100.22\r\n\r\n";
    conn.write_all(request.as_bytes()).await.unwrap();
    eventually("the stream at the upstream", || async {
        asked.lock().unwrap().iter().any(|path| path == "/stream")
    })
    .await;
    wrong_three_times("198.51.100.22").await;
    let mut reply = Vec::new();
    while !reply.windows(9).any(|w| w == b"Forbidden") {
        let mut piece = [0u8; 1024];
        let read = tokio::time::timeout(Duration::from_secs(10), conn.read(&mut piece)).await;
        let n = read.expect("the ban's answer").unwrap();
        assert!(n > 0, "{}", String::from_utf8_lossy(&reply));
        reply.extend_from_slice(&piece[..n]);
    }
    assert!(reply.starts_with(b"HTTP/1.1 403"));
    eventually("the upstream let go of", || async {
        ended.load(std::sync::atomic::Ordering::SeqCst) == 1
    })
    .await;
    drop(conn);

    // And over HTTP/2, where an answer ends with its last frame, not its
    // length: the client's stream ends after the page.
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (h2, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let mut h2 = h2.ready().await.unwrap();
    let request = http::Request::get("http://x.test/stream")
        .header("x-forwarded-for", "198.51.100.23")
        .body(())
        .unwrap();
    let (response, _) = h2.send_request(request, true).unwrap();
    eventually("the second stream at the upstream", || async {
        asked
            .lock()
            .unwrap()
            .iter()
            .filter(|path| *path == "/stream")
            .count()
            == 2
    })
    .await;
    wrong_three_times("198.51.100.23").await;
    let response = response.await.unwrap();
    assert_eq!(response.status(), 403);
    let mut body = response.into_body();
    let mut all = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(piece) = body.data().await {
            let Ok(piece) = piece else { break };
            let _ = body.flow_control().release_capacity(piece.len());
            all.extend_from_slice(&piece);
        }
    });
    read.await.expect("the stream to end");
    assert_eq!(all, b"Forbidden\n");
    eventually("the upstream let go of again", || async {
        ended.load(std::sync::atomic::Ordering::SeqCst) == 2
    })
    .await;
}

/// A body that does not say how long it is, as a chunked one, is read as
/// one that does wherever bodies are read: what is in it counts towards a
/// ban. One that goes on past what is read goes on whole, unread; one
/// whose client stops sending it for a while goes on too, and is looked at
/// as it passes (review of 2026-12-13, P1, and the second look at it).
#[tokio::test]
async fn a_body_without_a_length_is_read_and_counts() {
    let (up, seen) = echo().await;
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n log json\n trusted_proxies 127.0.0.1\n}}\n\
             :{port} {{\n protect {{\n  body on\n }}\n reverse_proxy 127.0.0.1:{up}\n}}\n"
        ),
        port,
    );
    let requests = || seen.load(std::sync::atomic::Ordering::SeqCst);
    // Sends the chunks, waiting `pause` before the last, and gives the answer.
    let sent = |from: &'static str, chunks: Vec<String>, pause: u64| async move {
        let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let head = format!(
            "POST /login HTTP/1.1\r\nHost: x.test\r\nX-Forwarded-For: {from}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\
             Connection: close\r\n\r\n"
        );
        conn.write_all(head.as_bytes()).await.unwrap();
        let last = chunks.len() - 1;
        for (n, chunk) in chunks.into_iter().enumerate() {
            if n == last && pause > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(pause)).await;
            }
            let piece = format!("{:x}\r\n{chunk}\r\n", chunk.len());
            let _ = conn.write_all(piece.as_bytes()).await;
        }
        let _ = conn.write_all(b"0\r\n\r\n").await;
        let mut reply = Vec::new();
        let _ = conn.read_to_end(&mut reply).await;
        String::from_utf8_lossy(&reply).to_string()
    };

    // A short one is read: an attack in it strikes, and ten strikes ban,
    // as they do in a body that says its length.
    let attack = || {
        vec![
            "user=ada&password=".to_string(),
            "%27+or+1%3D1--".to_string(),
        ]
    };
    let mut answers = Vec::new();
    for _ in 0..12 {
        answers.push(sent("198.51.100.20", attack(), 0).await);
    }
    assert!(
        answers[0].starts_with("HTTP/1.1 200")
            && answers[0].ends_with("user=ada&password=%27+or+1%3D1--"),
        "{}",
        answers[0]
    );
    assert!(
        answers[11].starts_with("HTTP/1.1 403"),
        "never banned: {}",
        answers[11]
    );

    // A client that stops in the middle is not waited for: what it sent
    // goes on, and the rest after it.
    let reply = sent(
        "198.51.100.21",
        vec!["user=ada&note=".into(), "hello".into()],
        2500,
    )
    .await;
    assert!(
        reply.starts_with("HTTP/1.1 200") && reply.ends_with("user=ada&note=hello"),
        "{reply}"
    );
    // One that goes on past what is read arrives whole, and is noted.
    let before = requests();
    let long = "a".repeat(40_000);
    let chunks = vec![
        "q=".to_string(),
        long.clone(),
        long.clone(),
        "&end=1".into(),
    ];
    let reply = sent("198.51.100.22", chunks, 0).await;
    let whole = format!("q={long}{long}&end=1");
    assert!(
        reply.starts_with("HTTP/1.1 200") && reply.ends_with(&whole),
        "{}",
        &reply[..reply.len().min(200)]
    );
    assert_eq!(requests(), before + 1);
    // Also where it runs past in its last piece.
    let chunks = vec!["q=".to_string(), long.clone(), long.clone()];
    let reply = sent("198.51.100.22", chunks, 0).await;
    assert!(
        reply.starts_with("HTTP/1.1 200") && reply.ends_with(&format!("q={long}{long}")),
        "{}",
        &reply[..reply.len().min(200)]
    );
    eventually("the long body noted", || async {
        proxy.log().lines().any(|line| {
            line.contains("\"client\":\"198.51.100.22\"")
                && line.contains("\"security\":\"noted\",\"rule\":\"large_body\"")
        })
    })
    .await;
    // A stream that comes in small pieces is not held back for long: it
    // goes on whole.
    let started = std::time::Instant::now();
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let head = "POST /login HTTP/1.1\r\nHost: x.test\r\nX-Forwarded-For: 198.51.100.26\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n";
    conn.write_all(head.as_bytes()).await.unwrap();
    for _ in 0..12 {
        conn.write_all(b"2\r\nab\r\n").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    }
    conn.write_all(b"0\r\n\r\n").await.unwrap();
    let mut reply = Vec::new();
    conn.read_to_end(&mut reply).await.unwrap();
    let reply = String::from_utf8_lossy(&reply);
    assert!(
        reply.starts_with("HTTP/1.1 200") && reply.ends_with(&"ab".repeat(12)),
        "{reply}"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    // The client that paused, and the stream, were not waited for, and
    // read as they passed: nothing was in them, and nothing is noted.
    eventually("the stream logged", || async {
        proxy
            .log()
            .lines()
            .any(|line| line.contains("\"client\":\"198.51.100.26\""))
    })
    .await;
    let log = proxy.log();
    for client in ["198.51.100.21", "198.51.100.26"] {
        let line = (log.lines())
            .find(|line| line.contains(&format!("\"client\":\"{client}\"")))
            .unwrap_or_else(|| panic!("{client} is not in {log}"));
        assert!(!line.contains("\"security\""), "{line}");
    }
}

/// Sends a chunked form to `/login`, waiting `pause` milliseconds before
/// the last chunk, and gives the answer. Without `end`, the body is never
/// ended: the connection is closed a moment after the last chunk.
async fn chunked(port: u16, from: &str, chunks: Vec<String>, pause: u64, end: bool) -> String {
    chunked_to(port, "/login", "", from, chunks, pause, end).await
}

/// The same to `path`, with more `headers`, each with its line's end.
async fn chunked_to(
    port: u16,
    path: &str,
    headers: &str,
    from: &str,
    chunks: Vec<String>,
    pause: u64,
    end: bool,
) -> String {
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: x.test\r\nX-Forwarded-For: {from}\r\n{headers}\
         Content-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n"
    );
    conn.write_all(head.as_bytes()).await.unwrap();
    let last = chunks.len() - 1;
    for (n, chunk) in chunks.into_iter().enumerate() {
        if n == last {
            tokio::time::sleep(std::time::Duration::from_millis(pause)).await;
        }
        let piece = format!("{:x}\r\n{chunk}\r\n", chunk.len());
        let _ = conn.write_all(piece.as_bytes()).await;
    }
    if !end {
        // Longer than a body is waited for after its last piece, so that
        // it has gone on by the time the client leaves, however late the
        // proxy began to read it.
        tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
        return String::new();
    }
    let _ = conn.write_all(b"0\r\n\r\n").await;
    let mut reply = Vec::new();
    let _ = conn.read_to_end(&mut reply).await;
    String::from_utf8_lossy(&reply).to_string()
}

/// A body that does not say how long it is, and whose client stops for a
/// while before the rest of it, is not waited for where nothing is refused
/// for being unread, and is looked at as it passes: what is in it counts
/// towards a ban, or is refused, as in one that came at once. Before, such
/// a body went on unread and counted for nothing: a client had only to
/// wait a second before its body to try for as long as it liked (the
/// second look at the review of 2026-12-13).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_that_comes_late_is_looked_at_as_it_passes() {
    let (up, seen) = echo().await;
    let (port, refusing) = (free_port(), free_port());
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n log json\n trusted_proxies 127.0.0.1\n}}\n\
             :{port} {{\n protect {{\n  body on\n }}\n protect /files/* {{\n  content_type log\n }}\n \
             reverse_proxy 127.0.0.1:{up}\n}}\n\
             :{refusing} {{\n protect {{\n  body on\n  sql_injection refuse\n }}\n \
             reverse_proxy 127.0.0.1:{up}\n}}\n"
        ),
        port,
    );
    wait_for_port(refusing);
    let attack = || {
        vec![
            "user=ada&password=".to_string(),
            "%27+or+1%3D1--".to_string(),
        ]
    };
    let logged = |client: &'static str, what: &'static str| {
        let proxy = &proxy;
        async move {
            eventually(what, || async {
                (proxy.log().lines()).any(|line| {
                    line.contains(&format!("\"client\":\"{client}\"")) && line.contains(what)
                })
            })
            .await
        }
    };
    const STRUCK: &str = "\"security\":\"struck\",\"rule\":\"sql_injection\"";

    // The attack comes a second and a half after the head: it goes on
    // whole, and strikes.
    let reply = chunked(port, "198.51.100.30", attack(), 1500, true).await;
    assert!(
        reply.starts_with("HTTP/1.1 200") && reply.ends_with("user=ada&password=%27+or+1%3D1--"),
        "{reply}"
    );
    logged("198.51.100.30", STRUCK).await;
    // Ten of them ban, as ten that came at once.
    let more: Vec<_> = (0..10)
        .map(|_| tokio::spawn(chunked(port, "198.51.100.30", attack(), 1500, true)))
        .collect();
    for one in more {
        one.await.unwrap();
    }
    // Asked with nothing that strikes, which would ban by itself.
    eventually("the ban", || async {
        chunked(port, "198.51.100.30", vec!["user=ada".to_string()], 0, true)
            .await
            .starts_with("HTTP/1.1 403")
    })
    .await;

    // So does one that comes a few bytes at a time for longer than a body
    // is waited for.
    let all = "user=ada&password=%27+or+1%3D1--";
    let pieces: Vec<String> = (all.as_bytes().chunks(3))
        .map(|piece| String::from_utf8_lossy(piece).to_string())
        .collect();
    let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let head = "POST /login HTTP/1.1\r\nHost: x.test\r\nX-Forwarded-For: 198.51.100.31\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n";
    conn.write_all(head.as_bytes()).await.unwrap();
    for piece in pieces {
        let piece = format!("{:x}\r\n{piece}\r\n", piece.len());
        conn.write_all(piece.as_bytes()).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    }
    conn.write_all(b"0\r\n\r\n").await.unwrap();
    let mut reply = Vec::new();
    conn.read_to_end(&mut reply).await.unwrap();
    let reply = String::from_utf8_lossy(&reply);
    assert!(
        reply.starts_with("HTTP/1.1 200") && reply.ends_with(all),
        "{reply}"
    );
    logged("198.51.100.31", STRUCK).await;

    // And one that never ends: what passed of it is found when the
    // request is over.
    chunked(port, "198.51.100.32", attack(), 1500, false).await;
    logged("198.51.100.32", STRUCK).await;

    // Where such an attack is refused, it is: at the end of the body,
    // before the upstream has the whole of it, so that it answers nothing.
    let reply = chunked(refusing, "198.51.100.33", attack(), 1500, true).await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert!(!reply.contains("password="), "{reply}");
    logged(
        "198.51.100.33",
        "\"security\":\"refused\",\"rule\":\"sql_injection\"",
    )
    .await;

    // One that says it is compressed, where that is not refused, is
    // looked at as it is all the same, as one that came at once is: an
    // application that does not unpack it reads what is there.
    let coded = "Content-Encoding: gzip\r\n";
    let reply = chunked_to(
        port,
        "/files/x",
        coded,
        "198.51.100.36",
        attack(),
        1500,
        true,
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    logged("198.51.100.36", STRUCK).await;
    // And where it is refused, it is at once, whatever is in it: the
    // upstream has nothing of it.
    let before = seen.load(std::sync::atomic::Ordering::SeqCst);
    let reply = chunked_to(port, "/login", coded, "198.51.100.37", attack(), 1500, true).await;
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert!(!reply.contains("password="), "{reply}");
    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), before);

    // One that comes late and is longer than is read goes on whole, and
    // is noted as one that was not read.
    let long = "a".repeat(40_000);
    let chunks = vec!["q=".to_string(), long.clone(), long.clone()];
    let reply = chunked(port, "198.51.100.34", chunks, 1500, true).await;
    assert!(
        reply.starts_with("HTTP/1.1 200") && reply.ends_with(&format!("q={long}{long}")),
        "{}",
        &reply[..reply.len().min(200)]
    );
    logged(
        "198.51.100.34",
        "\"security\":\"noted\",\"rule\":\"large_body\"",
    )
    .await;
}

/// The same over HTTP/2, where a body without a length is one without a
/// `Content-Length`: one that runs past what is read in the frame that ends
/// it goes on whole all the same.
#[tokio::test]
async fn a_body_without_a_length_over_http2_is_read_and_goes_on_whole() {
    let (up, _) = echo().await;
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n log json\n trusted_proxies 127.0.0.1\n}}\n\
             :{port} {{\n protect {{\n  body on\n }}\n reverse_proxy 127.0.0.1:{up}\n}}\n"
        ),
        port,
    );
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let sent_as = |kind: &'static str, from: &'static str, pieces: Vec<Vec<u8>>| {
        let client = client.clone();
        async move {
            let mut client = client.ready().await.unwrap();
            let request = http::Request::post("http://x.test/login")
                .header("x-forwarded-for", from)
                .header("content-type", kind)
                .body(())
                .unwrap();
            let (response, mut stream) = client.send_request(request, false).unwrap();
            let last = pieces.len() - 1;
            for (n, piece) in pieces.into_iter().enumerate() {
                stream.send_data(piece.into(), n == last).unwrap();
            }
            let wait = std::time::Duration::from_secs(10);
            let response = tokio::time::timeout(wait, response).await.unwrap().unwrap();
            let status = response.status().as_u16();
            let mut body = response.into_body();
            let mut all = Vec::new();
            while let Some(piece) = body.data().await {
                let piece = piece.unwrap();
                body.flow_control().release_capacity(piece.len()).unwrap();
                all.extend_from_slice(&piece);
            }
            (status, all)
        }
    };
    let sent = |from, pieces| sent_as("application/x-www-form-urlencoded", from, pieces);
    let attack = || vec![b"user=ada&password=".to_vec(), b"%27+or+1%3D1--".to_vec()];
    let (status, body) = sent("198.51.100.27", attack()).await;
    assert_eq!(
        (status, body.as_slice()),
        (200, &b"user=ada&password=%27+or+1%3D1--"[..])
    );
    let mut last = 0;
    for _ in 0..11 {
        last = sent("198.51.100.27", attack()).await.0;
    }
    assert_eq!(last, 403, "never banned");
    // 64 KiB in frames of 16, then a last one past it that ends the stream.
    let mut whole = b"q=".to_vec();
    whole.extend(std::iter::repeat_n(b'a', 64 * 1024 - 2));
    let pieces = vec![whole.clone(), b"&end=1".to_vec()];
    whole.extend_from_slice(b"&end=1");
    let (status, body) = sent("198.51.100.28", pieces).await;
    assert_eq!(status, 200);
    assert!(body == whole, "{} of {} bytes", body.len(), whole.len());

    // A body that says it is a gRPC call is not waited for, as a call may
    // wait for its answer: but that is the client's word, to an
    // application that reads the body as JSON by the rest of the type
    // (Laravel) or whatever the type (Go's `json.NewDecoder`). It was
    // looked at by nobody, and counted towards no ban: it is read as it
    // passes (the review of the fix for late bodies, 2026-12-14).
    let call = || vec![br#"{"user":"ada","password":"' or 1=1--"}"#.to_vec()];
    // A call is answered in gRPC's terms, a 200 whatever it says: the
    // log tells.
    for (kind, from) in [
        ("application/grpc+json", "198.51.100.38"),
        ("application/grpc", "198.51.100.39"),
    ] {
        for _ in 0..12 {
            sent_as(kind, from, call()).await;
        }
        let about = |what: &str| {
            (proxy.log().lines())
                .filter(|line| line.contains(&format!("\"client\":\"{from}\"")))
                .filter(|line| line.contains(what))
                .count()
        };
        eventually("the ban", || async { about("\"security\":\"banned\"") > 0 }).await;
        // Ten of them struck: the log is written by a thread of its own.
        eventually("ten struck", || async {
            about("\"security\":\"struck\",\"rule\":\"sql_injection\"") >= 10
        })
        .await;
    }
}

/// A body that an application may unpack or decode first is refused where
/// bodies are read, as OWASP's Core Rule Set does: no WAF that reads bodies
/// unpacks them, and Express does by itself (review of 2026-12-13).
#[tokio::test]
async fn a_body_packed_or_in_a_charset_that_hides_ascii_is_refused() {
    let (up, seen) = echo().await;
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n log json\n trusted_proxies 127.0.0.1\n}}\n\
             :{port} {{\n protect {{\n  body on\n }}\n protect /files/* {{\n  content_type log\n }}\n \
             protect /plain/* {{\n  body off\n }}\n reverse_proxy 127.0.0.1:{up}\n}}\n"
        ),
        port,
    );
    let requests = || seen.load(std::sync::atomic::Ordering::SeqCst);
    let post = |path: &'static str, kind: &'static str, coding: Option<&'static str>| async move {
        let mut request = client()
            .post(format!("http://127.0.0.1:{port}{path}"))
            .header("X-Forwarded-For", "198.51.100.30")
            .header("Content-Type", kind)
            .body("q=hello");
        if let Some(coding) = coding {
            request = request.header("Content-Encoding", coding);
        }
        send(request, "x.test").await.status
    };
    let form = "application/x-www-form-urlencoded";
    let before = requests();
    assert_eq!(post("/login", form, Some("gzip")).await, 403);
    assert_eq!(post("/login", "text/plain", Some("deflate")).await, 403);
    assert_eq!(
        post("/login", "application/json; charset=utf-16", None).await,
        403
    );
    assert_eq!(
        post("/login", "application/json; charset=ibm037", None).await,
        403
    );
    assert_eq!(post("/login", "text/plain; charset=UTF-7", None).await, 403);
    assert_eq!(requests(), before);
    // Character sets that write ASCII as ASCII are read, as is a body that
    // is not packed.
    assert_eq!(post("/login", form, Some("identity")).await, 200);
    assert_eq!(
        post(
            "/login",
            "application/x-www-form-urlencoded; charset=Shift_JIS",
            None
        )
        .await,
        200
    );
    assert_eq!(
        post("/login", "application/json; charset=utf-8", None).await,
        200
    );
    // Where the site says so, or does not read bodies, it goes on.
    assert_eq!(post("/files/up", form, Some("gzip")).await, 200);
    assert_eq!(post("/plain/up", form, Some("gzip")).await, 200);
    // From another client, under its own count: a character set that is
    // hidden from how options are split, and JSON in UTF-16 or UTF-32 that
    // no type says, which an application decodes all the same.
    let sent = |kind: Option<&'static str>, coding: Option<&'static str>, body: Vec<u8>| async move {
        let mut request = client()
            .post(format!("http://127.0.0.1:{port}/login"))
            .header("X-Forwarded-For", "198.51.100.31")
            .body(body);
        if let Some(kind) = kind {
            request = request.header("Content-Type", kind);
        }
        if let Some(coding) = coding {
            request = request.header("Content-Encoding", coding);
        }
        send(request, "x.test").await.status
    };
    let utf16 = |text: &str, high: bool| -> Vec<u8> {
        (text.encode_utf16())
            .flat_map(|unit| match high {
                true => unit.to_be_bytes(),
                false => unit.to_le_bytes(),
            })
            .collect()
    };
    let attack = r#"{"q":"' or 1=1--"}"#;
    let before = requests();
    for kind in [
        "application/x-www-form-urlencoded; charset*=utf-16",
        "application/x-www-form-urlencoded; x=a\\\"; charset=utf-16",
    ] {
        assert_eq!(
            sent(Some(kind), None, b"q=hello".to_vec()).await,
            403,
            "{kind}"
        );
    }
    let marked = [&[0xFF, 0xFE][..], &utf16(attack, false)].concat();
    assert_eq!(sent(Some("application/json"), None, marked).await, 403);
    assert_eq!(sent(None, None, utf16(attack, true)).await, 403);
    assert_eq!(
        sent(Some("text/plain"), None, utf16(attack, false)).await,
        403
    );
    assert_eq!(
        sent(
            Some("application/x-anything"),
            Some("gzip"),
            b"q=hello".to_vec()
        )
        .await,
        403
    );
    assert_eq!(requests(), before);
    // Compressed bodies of types that are no text go on, as they always
    // did: Prometheus's `remote_write` is compressed with snappy. And bytes
    // that say they are bytes.
    let pass = [
        (
            Some("application/x-protobuf"),
            Some("snappy"),
            vec![0x0a, 0x00, 0xff],
        ),
        (
            Some("application/octet-stream; charset=binary"),
            None,
            vec![0, 1, 2, 3],
        ),
        (
            Some("application/octet-stream"),
            Some("gzip"),
            vec![0x1f, 0x8b, 0],
        ),
        (
            Some("application/x-www-form-urlencoded"),
            Some("aws-chunked"),
            b"q=hello".to_vec(),
        ),
        // What begins as JSON in UTF-16 would, in a type known to be none.
        (
            Some("application/octet-stream"),
            None,
            vec![0x7B, 0, 0x22, 0, 0x71, 0],
        ),
    ];
    for (kind, coding, body) in pass {
        assert_eq!(sent(kind, coding, body).await, 200, "{kind:?} {coding:?}");
    }
    eventually("the refusal logged", || async {
        proxy.log().lines().any(|line| {
            line.contains("\"path\":\"/login\"")
                && line.contains("\"security\":\"refused\",\"rule\":\"content_type\"")
        })
    })
    .await;
}

/// A limit `per subnet` counts every address of a /24 together, so that a
/// client with a range of addresses to send from has one share and not one
/// for each.
#[tokio::test]
async fn a_limit_per_subnet_holds_for_a_client_that_changes_its_address() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let config = format!(
        "{{\n bind 127.0.0.1\n admin 127.0.0.1:{admin}\n log json\n grace_period 1\n trusted_proxies 127.0.0.1\n}}\n\
         :{port} {{\n rate_limit 2/min\n rate_limit 4/min per subnet\n reverse_proxy 127.0.0.1:{up}\n}}\n",
        up = upstream.port
    );
    let proxy = Proxy::start(&config, port);
    let status = |from: String| async move {
        let request = client()
            .get(format!("http://127.0.0.1:{port}/"))
            .header("X-Forwarded-For", from);
        send(request, "x.test").await.status
    };
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(10)).await;
    // Four requests, each from another address of one /24, and the fifth is
    // refused whatever address it comes from.
    for last in 1..=4 {
        assert_eq!(status(format!("198.51.100.{last}")).await, 200);
    }
    assert_eq!(status("198.51.100.5".to_string()).await, 429);
    assert_eq!(status("198.51.100.1".to_string()).await, 429);
    // The /24 beside it is somebody else, and a client in it has its own
    // limit as before.
    assert_eq!(status("198.51.101.1".to_string()).await, 200);
    assert_eq!(status("198.51.101.1".to_string()).await, 200);
    assert_eq!(status("198.51.101.1".to_string()).await, 429);
    assert_eq!(status("198.51.101.2".to_string()).await, 200);
    // The log names the rule that refused. It is written a moment after
    // the answer.
    eventually("the log", || async {
        proxy.log().matches("\"security\":\"limited\"").count() >= 3
    })
    .await;
    let log = proxy.log();
    let refused = |rule: &str| {
        (log.lines())
            .filter(|line| line.contains(&format!("\"rule\":\"{rule}\"")))
            .count()
    };
    assert_eq!(refused("rate_limit 4/min per subnet"), 2, "{log}");
    assert_eq!(refused("rate_limit 2/min"), 1, "{log}");
}

/// What a limit refuses that counts more than one client together is not
/// held against the client: with `status 429` among a ban's failures, a
/// client refused because its neighbours used the limit up is not banned,
/// and one that used up a limit of its own is.
#[tokio::test]
async fn a_shared_limit_that_refuses_is_not_held_against_the_client() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let config = format!(
        "{{\n bind 127.0.0.1\n admin 127.0.0.1:{admin}\n log json\n grace_period 1\n trusted_proxies 127.0.0.1\n}}\n\
         :{port} {{\n rate_limit /shared/* 2/min per subnet\n rate_limit /own/* 1/min\n ban for 1m after 2 failures {{\n  status 429\n }}\n reverse_proxy 127.0.0.1:{up}\n}}\n",
        up = upstream.port
    );
    let proxy = Proxy::start(&config, port);
    let status = |from: &'static str, path: &'static str| async move {
        let request = client()
            .get(format!("http://127.0.0.1:{port}{path}"))
            .header("X-Forwarded-For", from);
        send(request, "x.test").await.status
    };
    let refused = |proxy: &Proxy| proxy.log().matches("\"security\":\"limited\"").count();
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(15)).await;
    // Two neighbours use the subnet's limit up, and a third is refused
    // three times: more than the ban takes.
    assert_eq!(status("198.51.100.1", "/shared/").await, 200);
    assert_eq!(status("198.51.100.2", "/shared/").await, 200);
    for _ in 0..3 {
        assert_eq!(status("198.51.100.3", "/shared/").await, 429);
    }
    // Refusals are counted a moment after their answers.
    eventually("the log", || async { refused(&proxy) >= 3 }).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(status("198.51.100.3", "/").await, 200);
    let (ok, report) = proxy.cli(&["security"]);
    assert!(ok && report.starts_with("{\"bans\":[]"), "{report}");

    // Its own limit is its own doing.
    assert_eq!(status("198.51.100.3", "/own/").await, 200);
    for _ in 0..2 {
        assert_eq!(status("198.51.100.3", "/own/").await, 429);
    }
    eventually("the ban", || async {
        status("198.51.100.3", "/").await == 403
    })
    .await;
    assert_eq!(status("198.51.100.1", "/").await, 200);
}
