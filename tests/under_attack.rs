mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// `quick` at bcrypt cost 4, checked at once.
const QUICK: &str = "$2y$04$gpQdXNW2Zxi67ZWSwvGw1uVN6YMBC9INNyKEbCqbBeuL0A66CRggy";

type Paths = Arc<Mutex<Vec<String>>>;

/// An upstream that notes the paths in the order it was given them, and
/// answers each at once, or when it is let go if it is told to hold. What
/// it answers may be kept for a minute.
async fn upstream(paths: Paths, hold: watch::Receiver<bool>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let (paths, mut hold) = (paths.clone(), hold.clone());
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
                let path = head.split(' ').nth(1).unwrap_or("").to_string();
                paths.lock().unwrap().push(path);
                while *hold.borrow_and_update() {
                    if hold.changed().await.is_err() {
                        return;
                    }
                }
                let _ = conn
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nCache-Control: max-age=60\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    port
}

/// Works out the task of a page for a salt, as the page's script does, and
/// returns the cookie's value.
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

const SALT: &str = "00112233445566778899aabbccddeeff";
const PAGE: &[(&str, &str)] = &[
    ("sec-fetch-mode", "navigate"),
    ("sec-fetch-dest", "document"),
];
const SCRIPT: &[(&str, &str)] = &[("sec-fetch-mode", "cors"), ("sec-fetch-dest", "empty")];

/// A browser that takes the proxy's own certificate, and finds the test's
/// names at the proxy.
fn browser(https: u16, hosts: &[&str]) -> reqwest::Client {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let at = std::net::SocketAddr::from(([127, 0, 0, 1], https));
    let mut browser = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(40));
    for host in hosts {
        browser = browser.resolve(host, at);
    }
    browser.build().unwrap()
}

async fn sent(request: reqwest::RequestBuilder) -> Reply {
    let response = request.send().await.unwrap();
    Reply {
        status: response.status().as_u16(),
        headers: response.headers().clone(),
        body: response.text().await.unwrap(),
    }
}

/// A request for `url` as from the address `from`, with what a browser
/// says of it and the pass it holds.
fn ask(
    browser: &reqwest::Client,
    url: String,
    from: &str,
    headers: &[(&str, &str)],
    pass: Option<&str>,
) -> reqwest::RequestBuilder {
    let mut request = browser.get(url).header("X-Forwarded-For", from);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    if let Some(pass) = pass {
        request = request.header("Cookie", format!("a=1; __Host-porten_pass={pass}"));
    }
    request
}

async fn metric(admin: u16, line: &str) -> Option<f64> {
    let metrics = get(admin, "x", "/metrics").await.body;
    let found = metrics.lines().find_map(|l| l.strip_prefix(line));
    found.map(|value| value.trim().parse().unwrap())
}

/// The queue of `max_requests` overflows, and from then on a browser that
/// asks for a page does a task first. Its pass lets it by, ahead of what
/// has none, which waits as before and is given no page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_site_whose_queue_overflows_gives_browsers_a_task() {
    let paths = Paths::default();
    let (hold, held) = watch::channel(true);
    let up = upstream(paths.clone(), held).await;
    let (http, https, admin) = (free_port(), free_port(), free_port());
    let site = format!(
        "tls internal\n reverse_proxy 127.0.0.1:{up} {{\n  max_requests 1\n  queue 30s 4\n }}\n"
    );
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n admin 127.0.0.1:{admin}\n log json\n grace_period 1\n trusted_proxies 127.0.0.1\n}}\n\
         x.test {{\n {site}}}\n\
         never.test {{\n under_attack off\n {site}}}\n\
         calm.test {{\n tls internal\n reverse_proxy 127.0.0.1:{up}\n}}\n\
         http://plain.test {{\n reverse_proxy 127.0.0.1:{up} {{\n  max_requests 1\n }}\n}}\n"
    );
    let proxy = Proxy::start(&config, https);
    let browser = browser(https, &["x.test", "never.test"]);
    let url = |host: &str, path: &str| format!("https://{host}:{https}{path}");
    let send_work = |from: &'static str, work: &str, site: &'static str, pass: Option<&str>| {
        let mut request = browser
            .post(url("x.test", "/.well-known/porten-clearance"))
            .header("X-Forwarded-For", from)
            .header("porten-pass", work)
            .header("sec-fetch-site", site);
        if let Some(pass) = pass {
            request = request.header("Cookie", format!("__Host-porten_pass={pass}"));
        }
        sent(request)
    };
    let under_attack = |host: &'static str| async move {
        metric(admin, &format!("porten_under_attack{{site=\"{host}\"}}")).await
    };
    assert_eq!(under_attack("x.test").await, Some(0.0));
    // A site that says never has no count of it, nor has one without a
    // queue to tell it by, nor one without TLS to keep a pass by.
    for never in ["never.test", "calm.test", "plain.test"] {
        assert_eq!(under_attack(never).await, None, "{never}");
    }

    // One request has each site's upstream, which is in no hurry, and a
    // browser that asks for a page is passed on as any request is.
    let mut first = Vec::new();
    for host in ["x.test", "never.test"] {
        let page = ask(&browser, url(host, "/first"), "198.51.100.1", PAGE, None);
        first.push(tokio::spawn(sent(page)));
        eventually("the first request at its upstream", || async {
            paths
                .lock()
                .unwrap()
                .iter()
                .filter(|path| *path == "/first")
                .count()
                == first.len()
        })
        .await;
    }
    // Then forty addresses ask each site once: four wait, and the others
    // are told that too many do.
    let mut flood = Vec::new();
    for host in ["x.test", "never.test"] {
        for n in 0..40 {
            let from = format!("198.51.100.{}", 100 + n);
            let path = if host == "x.test" { "/flood" } else { "/other" };
            let request = ask(&browser, url(host, path), &from, &[], None);
            flood.push(tokio::spawn(sent(request)));
        }
    }
    eventually("the site to find itself under attack", || async {
        under_attack("x.test").await == Some(1.0)
    })
    .await;
    let log = proxy.log();
    assert!(
        log.contains("x.test is under attack: 20 clients were refused"),
        "{log}"
    );
    assert!(!log.contains("never.test is under attack"), "{log}");

    // A browser that asks for a page now gets the task, and is to come
    // back: the site is not down, and it is not refused.
    let page = sent(ask(
        &browser,
        url("x.test", "/"),
        "198.51.100.9",
        PAGE,
        None,
    ))
    .await;
    assert_eq!(page.status, 503, "{}", page.body);
    assert_eq!(page.header("content-type"), "text/html; charset=utf-8");
    assert_eq!(page.header("cache-control"), "no-store");
    assert!(
        page.body.contains("\"porten-clearance 198.51.100.9 "),
        "{}",
        page.body
    );
    assert!(
        page.body.contains("headers: {\"porten-pass\": value}"),
        "{}",
        page.body
    );
    assert!(
        page.body.contains("more than it can answer"),
        "{}",
        page.body
    );
    // What a page's script asks for is not: it is told that too many are
    // waiting, as before. Nor is anything at the site that is never under
    // attack.
    let script = sent(ask(
        &browser,
        url("x.test", "/"),
        "198.51.100.9",
        SCRIPT,
        None,
    ))
    .await;
    assert_eq!(script.status, 503);
    assert!(!script.body.contains("porten-clearance"), "{}", script.body);
    let never = sent(ask(
        &browser,
        url("never.test", "/"),
        "198.51.100.9",
        PAGE,
        None,
    ))
    .await;
    assert_eq!(never.status, 503);
    assert!(!never.body.contains("porten-clearance"), "{}", never.body);

    // The work is taken from the page that did it, for the address it was
    // done for, and the pass is the cookie for an hour.
    let done = work(&page.body, SALT);
    assert_eq!(
        send_work("198.51.100.9", "check", "same-origin", None)
            .await
            .status,
        403
    );
    assert_eq!(
        send_work("198.51.100.9", &done, "cross-site", None)
            .await
            .status,
        403
    );
    assert_eq!(
        send_work("198.51.100.10", &done, "same-origin", None)
            .await
            .status,
        403
    );
    let wrong = done.replace(SALT, &SALT.replace('0', "1"));
    assert_eq!(
        send_work("198.51.100.9", &wrong, "same-origin", None)
            .await
            .status,
        403
    );
    let given = send_work("198.51.100.9", &done, "same-origin", None).await;
    assert_eq!(given.status, 204);
    let cookie = given.header("set-cookie");
    assert!(
        cookie.starts_with(&format!("__Host-porten_pass={done}; Path=/; Max-Age=3")),
        "{cookie}"
    );
    assert!(
        cookie.ends_with("; Secure; HttpOnly; SameSite=Lax"),
        "{cookie}"
    );
    let held = send_work("198.51.100.9", "check", "same-origin", Some(&done)).await;
    assert_eq!((held.status, held.header("set-cookie")), (204, ""));
    // A page elsewhere that asks whether it may send work is told no.
    let preflight = browser
        .request(
            reqwest::Method::OPTIONS,
            url("x.test", "/.well-known/porten-clearance"),
        )
        .header("origin", "https://elsewhere.example")
        .header("access-control-request-method", "POST")
        .header("access-control-request-headers", "porten-pass");
    assert_eq!(sent(preflight).await.status, 403);

    // With the pass, what the browser's page asks for is passed on: it
    // waits, ahead of the four that were there before it, and one of those
    // makes way for it.
    let before = paths.lock().unwrap().len();
    let known = ask(
        &browser,
        url("x.test", "/known"),
        "198.51.100.9",
        SCRIPT,
        Some(&done),
    );
    let known = tokio::spawn(sent(known));
    eventually("the one with a pass to wait", || async {
        metric(admin, "porten_queue_waiting{site=\"x.test\",route=\"/*\"}").await == Some(4.0)
            && metric(
                admin,
                "porten_queue_refused_total{site=\"x.test\",route=\"/*\",reason=\"made_way\"}",
            )
            .await
                >= Some(1.0)
    })
    .await;
    assert_eq!(paths.lock().unwrap().len(), before);
    hold.send(false).unwrap();
    let known = known.await.unwrap();
    assert_eq!((known.status, known.body.as_str()), (200, "ok"));
    for first in first {
        assert_eq!(first.await.unwrap().status, 200);
    }
    let mut served = [0, 0];
    for request in flood {
        let reply = request.await.unwrap();
        assert!(!reply.body.contains("porten-clearance"), "{}", reply.body);
        served[usize::from(reply.status != 200)] += 1;
        assert!([200, 503].contains(&reply.status), "{}", reply.status);
    }
    // Of each site's forty, four waited; of this site's four, one made way.
    assert_eq!(served, [7, 73]);
    // The one with a pass was the first of this site's to be passed on.
    let order = paths.lock().unwrap().clone();
    let here: Vec<_> = (order.iter())
        .filter(|path| *path == "/known" || *path == "/flood")
        .collect();
    assert_eq!(here, ["/known", "/flood", "/flood", "/flood"], "{order:?}");

    // The path the work is sent to is the upstream's at a site that is
    // never under attack.
    let theirs = browser
        .post(url("never.test", "/.well-known/porten-clearance"))
        .header("X-Forwarded-For", "198.51.100.9")
        .header("porten-pass", "check")
        .header("sec-fetch-site", "same-origin");
    let theirs = sent(theirs).await;
    assert_eq!((theirs.status, theirs.body.as_str()), (200, "ok"));

    // The site is under attack for a while yet: another browser gets the
    // task, and the one with a pass does not, whatever site it comes from.
    let other = sent(ask(
        &browser,
        url("x.test", "/"),
        "198.51.100.11",
        PAGE,
        None,
    ))
    .await;
    assert_eq!(other.status, 503);
    assert!(
        other.body.contains("\"porten-clearance 198.51.100.11 "),
        "{}",
        other.body
    );
    let from_elsewhere: Vec<_> = PAGE
        .iter()
        .copied()
        .chain([("sec-fetch-site", "cross-site")])
        .collect();
    let again = ask(
        &browser,
        url("x.test", "/"),
        "198.51.100.9",
        &from_elsewhere,
        Some(&done),
    );
    assert_eq!(sent(again).await.status, 200);
    // A pass is for its address.
    let stolen = sent(ask(
        &browser,
        url("x.test", "/"),
        "198.51.100.12",
        PAGE,
        Some(&done),
    ))
    .await;
    assert_eq!(stolen.status, 503);
    assert_eq!(
        metric(admin, "porten_attack_tasks_total{site=\"x.test\"}").await,
        Some(3.0)
    );
    assert_eq!(
        metric(admin, "porten_attack_passes_total{site=\"x.test\"}").await,
        Some(1.0)
    );
    // The log says what was done about each: its lines are written a
    // moment after their requests.
    eventually(
        "the log to say who was given a task and who a pass",
        || async {
            let log = proxy.log();
            let line = |path: &str, status: u16, what: &str| {
                log.lines().any(|line| {
                    line.contains(&format!("\"path\":\"{path}\",\"status\":{status},"))
                        && line.contains(&format!(
                            "\"security\":\"{what}\",\"rule\":\"under_attack\""
                        ))
                })
            };
            line("/", 503, "challenged")
                && line("/.well-known/porten-clearance", 204, "passed")
                && line("/.well-known/porten-clearance", 403, "challenged")
        },
    )
    .await;
}

/// A person who knows better says that the site is under attack, and then
/// it is, without a queue to tell it by. Not for those the site knows, nor
/// for what the cache holds, nor where the pass could not be kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_says_that_the_site_is_under_attack() {
    let paths = Paths::default();
    let (_hold, held) = watch::channel(false);
    let up = upstream(paths.clone(), held).await;
    let (http, https, admin) = (free_port(), free_port(), free_port());
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n admin 127.0.0.1:{admin}\n log json\n grace_period 1\n trusted_proxies 127.0.0.1\n}}\n\
         https://on.test, http://on.test {{\n tls internal\n under_attack on\n exempt 203.0.113.0/24\n basic_auth /members/* bob {QUICK}\n forward_auth /guarded/* 127.0.0.1:{up} {{\n  uri /auth\n }}\n cache /kept/*\n \
         protect {{\n  xss strike\n  sql_injection log\n }}\n ban for 10m after 2 failures {{\n  status 403 503\n }}\n reverse_proxy 127.0.0.1:{up}\n}}\n\
         http://other.test {{\n reverse_proxy 127.0.0.1:{up}\n}}\n"
    );
    let _proxy = Proxy::start(&config, https);
    let browser = browser(https, &["on.test"]);
    let url = |path: &str| format!("https://on.test:{https}{path}");
    assert_eq!(
        metric(admin, "porten_under_attack{site=\"on.test\"}").await,
        Some(1.0)
    );

    let page = sent(ask(&browser, url("/"), "198.51.100.9", PAGE, None)).await;
    assert_eq!(page.status, 503);
    assert!(
        page.body.contains("\"porten-clearance 198.51.100.9 "),
        "{}",
        page.body
    );
    // A browser that says nothing of itself but that it takes a page.
    let old = sent(ask(
        &browser,
        url("/"),
        "198.51.100.9",
        &[("accept", "text/html,*/*")],
        None,
    ))
    .await;
    assert_eq!(old.status, 503);
    // A program, a reader of feeds that would take a page for want of
    // one, and what a page loads.
    let program = sent(ask(&browser, url("/"), "198.51.100.9", &[], None)).await;
    assert_eq!((program.status, program.body.as_str()), (200, "ok"));
    let feeds = [("accept", "application/atom+xml, text/html;q=0.5")];
    let reader = sent(ask(&browser, url("/feed"), "198.51.100.9", &feeds, None)).await;
    assert_eq!(reader.status, 200);
    let script = sent(ask(&browser, url("/"), "198.51.100.9", SCRIPT, None)).await;
    assert_eq!(script.status, 200);
    // One the site exempts from its limits, and one that logged in.
    let own = sent(ask(&browser, url("/"), "203.0.113.5", PAGE, None)).await;
    assert_eq!(own.status, 200);
    let member = ask(&browser, url("/members/x"), "198.51.100.9", PAGE, None);
    assert_eq!(
        sent(member.basic_auth("bob", Some("quick"))).await.status,
        200
    );
    let stranger = sent(ask(&browser, url("/members/x"), "198.51.100.9", PAGE, None)).await;
    assert_eq!(stranger.status, 401);
    // What the cache holds is given as it is: the first to ask for it does
    // the task, the next finds it there.
    let first = sent(ask(&browser, url("/kept/page"), "198.51.100.9", PAGE, None)).await;
    assert_eq!(first.status, 503);
    let done = work(&first.body, SALT);
    let kept = sent(ask(
        &browser,
        url("/kept/page"),
        "198.51.100.9",
        PAGE,
        Some(&done),
    ))
    .await;
    assert_eq!(kept.status, 200);
    let next = sent(ask(
        &browser,
        url("/kept/page"),
        "198.51.100.20",
        PAGE,
        None,
    ))
    .await;
    assert_eq!((next.status, next.body.as_str()), (200, "ok"));
    let asked = |path: &str| paths.lock().unwrap().iter().filter(|p| *p == path).count();
    assert_eq!(asked("/kept/page"), 1);
    // The auth service of the site is asked as an upstream is: after the
    // task.
    let guarded = sent(ask(&browser, url("/guarded/x"), "198.51.100.9", PAGE, None)).await;
    assert_eq!(guarded.status, 503);
    assert_eq!((asked("/auth"), asked("/guarded/x")), (0, 0));
    let guarded = ask(
        &browser,
        url("/guarded/x"),
        "198.51.100.9",
        PAGE,
        Some(&done),
    );
    assert_eq!(sent(guarded).await.status, 200);
    assert_eq!((asked("/auth"), asked("/guarded/x")), (1, 1));
    // Without TLS there is no keeping the pass from other sites, and no
    // task, at the same site.
    let plain = client()
        .get(format!("http://127.0.0.1:{http}/"))
        .header("X-Forwarded-For", "198.51.100.9")
        .header("sec-fetch-mode", "navigate");
    assert_eq!(send(plain, "on.test").await.status, 200);
    assert_eq!(
        metric(admin, "porten_attack_tasks_total{site=\"on.test\"}").await,
        Some(4.0)
    );
    // Being given the task is held against nobody, and what was found in
    // the request is, as ever: twice, and the address is banned.
    for _ in 0..2 {
        let probe = url("/?q=%3Cscript%3Ealert(1)%3C/script%3E");
        let probe = sent(ask(&browser, probe, "198.51.100.77", PAGE, None)).await;
        assert_eq!(probe.status, 503);
    }
    eventually("the one that probed to be banned", || async {
        sent(ask(&browser, url("/"), "198.51.100.77", &[], None))
            .await
            .status
            == 403
    })
    .await;
    // And the task alone bans nobody, whose answer the ban would count:
    // not with nothing found in the request, and not with something that
    // is only noted.
    for path in ["/", "/", "/?q=%27+or+1%3D1--", "/?q=%27+or+1%3D1--"] {
        let page = sent(ask(&browser, url(path), "198.51.100.78", PAGE, None)).await;
        assert_eq!(page.status, 503);
    }
    let program = sent(ask(&browser, url("/"), "198.51.100.78", &[], None)).await;
    assert_eq!(program.status, 200);
}

/// What is given no task is held to the limits that a site has for the
/// time of an attack: every request without a pass, but a browser's for a
/// page over HTTPS. They count nothing at a site that is not under attack.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_site_under_attack_holds_what_has_no_pass_to_its_limits() {
    let paths = Paths::default();
    let (_hold, held) = watch::channel(false);
    let up = upstream(paths.clone(), held).await;
    let (http, https, admin) = (free_port(), free_port(), free_port());
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n admin 127.0.0.1:{admin}\n log json\n grace_period 1\n trusted_proxies 127.0.0.1\n}}\n\
         https://held.test, http://held.test {{\n tls internal\n under_attack on\n rate_limit 12/min\n rate_limit 2/min under_attack\n basic_auth /members/* bob {QUICK}\n forward_auth /old/guarded/* 127.0.0.1:{up}\n redirect /old/* /new\n reverse_proxy 127.0.0.1:{up}\n}}\n\
         http://plain.test {{\n under_attack on\n rate_limit 2/min under_attack\n reverse_proxy 127.0.0.1:{up}\n}}\n\
         https://staff.test {{\n tls internal\n under_attack on\n rate_limit 2/min under_attack\n client_cert /staff/* signed by staff.pem\n reverse_proxy 127.0.0.1:{up}\n}}\n\
         https://calm.test {{\n tls internal\n rate_limit 2/min under_attack\n reverse_proxy 127.0.0.1:{up} {{\n  max_requests 4\n }}\n}}\n"
    );
    // An authority for the certificates that one path asks for.
    let dir = tempfile::tempdir().unwrap();
    let mut staff = rcgen::CertificateParams::default();
    staff.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    staff.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let key = rcgen::KeyPair::generate().unwrap();
    let staff = staff.self_signed(&key).unwrap().pem();
    std::fs::write(dir.path().join("staff.pem"), staff).unwrap();
    let proxy = Proxy::start_in(dir, &config, https, &[]);
    let browser = browser(https, &["held.test", "calm.test", "staff.test"]);
    let url = |path: &str| format!("https://held.test:{https}{path}");
    let status = |from: &'static str, headers: &'static [(&str, &str)], pass: Option<String>| {
        let request = ask(&browser, url("/"), from, headers, pass.as_deref());
        async move { sent(request).await.status }
    };

    // The limits count by the clock's minutes: all of this within one.
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(20)).await;

    // A program: two a minute while the site is under attack, where
    // twelve are its limit of every day.
    assert_eq!(status("198.51.100.1", &[], None).await, 200);
    assert_eq!(status("198.51.100.1", &[], None).await, 200);
    assert_eq!(status("198.51.100.1", &[], None).await, 429);
    // What a page loads, from a browser that did no task, likewise.
    assert_eq!(status("198.51.100.2", SCRIPT, None).await, 200);
    assert_eq!(status("198.51.100.2", SCRIPT, None).await, 200);
    assert_eq!(status("198.51.100.2", SCRIPT, None).await, 429);
    // A browser that asks for a page is given the task, however often,
    // and that counts for no limit of that time.
    let mut page = String::new();
    for _ in 0..4 {
        let task = sent(ask(&browser, url("/"), "198.51.100.3", PAGE, None)).await;
        assert_eq!(task.status, 503);
        page = task.body;
    }
    // With its pass it is counted by the limit of every day alone, a page
    // and what the page loads: four requests, which with the four above
    // and the two below are ten of its twelve.
    let pass = work(&page, SALT);
    for headers in [PAGE, SCRIPT, SCRIPT, SCRIPT] {
        assert_eq!(
            status("198.51.100.3", headers, Some(pass.clone())).await,
            200
        );
    }
    // Without the pass, what the page loads is counted from then on.
    assert_eq!(status("198.51.100.3", SCRIPT, None).await, 200);
    assert_eq!(status("198.51.100.3", SCRIPT, None).await, 200);
    assert_eq!(status("198.51.100.3", SCRIPT, None).await, 429);
    // The limit of every day has two left for it, with its pass.
    for now in [200, 200, 429] {
        assert_eq!(
            status("198.51.100.3", SCRIPT, Some(pass.clone())).await,
            now
        );
    }

    // A browser whose page came from the cache did no task, and what the
    // page loaded has used up its two. It is given the task with its next
    // page, and can send the work in: that is not refused for the limit.
    let task = sent(ask(&browser, url("/"), "198.51.100.2", PAGE, None)).await;
    assert_eq!(task.status, 503);
    let late = work(&task.body, SALT);
    let sends = browser
        .post(url("/.well-known/porten-clearance"))
        .header("X-Forwarded-For", "198.51.100.2")
        .header("porten-pass", late.as_str())
        .header("sec-fetch-site", "same-origin");
    assert_eq!(sent(sends).await.status, 204);
    assert_eq!(status("198.51.100.2", SCRIPT, Some(late)).await, 200);

    // What asks to be upgraded is no page whatever it says of itself: no
    // task is given on its way, so it is counted.
    let old = reqwest::Client::builder()
        .http1_only()
        .danger_accept_invalid_certs(true)
        .resolve("held.test", ([127, 0, 0, 1], https).into())
        .build()
        .unwrap();
    for now in [200, 200, 429] {
        let upgrade = ask(&old, url("/"), "198.51.100.7", PAGE, None)
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket");
        assert_eq!(sent(upgrade).await.status, now);
    }

    // Where the site asks for a password, it knows the client or answers
    // itself: one that logs in is given no task, can hold no pass, and is
    // not counted either.
    for _ in 0..4 {
        let member = ask(&browser, url("/members/x"), "198.51.100.8", SCRIPT, None);
        let member = member.basic_auth("bob", Some("quick"));
        assert_eq!(sent(member).await.status, 200);
    }
    let stranger = ask(&browser, url("/members/x"), "198.51.100.8", SCRIPT, None);
    assert_eq!(sent(stranger).await.status, 401);
    // And where it asks for a certificate: one that shows none is told
    // so, however often, and counted where the site asks for none.
    let mut seen = Vec::new();
    for path in ["/staff/x", "/staff/x", "/staff/x", "/", "/", "/"] {
        let staff = format!("https://staff.test:{https}{path}");
        let shows_none = ask(&browser, staff, "198.51.100.12", SCRIPT, None);
        let told = sent(shows_none).await.status;
        seen.push(told);
    }
    assert_eq!(seen, [403, 403, 403, 200, 200, 429]);
    // A password where none is asked for says nothing.
    for now in [200, 200, 429] {
        let claims = ask(&browser, url("/"), "198.51.100.8", SCRIPT, None);
        assert_eq!(
            sent(claims.basic_auth("bob", Some("quick"))).await.status,
            now
        );
    }

    // A page that no upstream is asked for comes with no task, and is
    // counted as what a program asks is.
    let old = || async {
        let request = ask(&browser, url("/old/page"), "198.51.100.6", PAGE, None);
        sent(request).await.status
    };
    assert_eq!(old().await, 302);
    assert_eq!(old().await, 302);
    assert_eq!(old().await, 429);
    // Where an auth service is asked about it, the task comes first, as
    // for a page of an upstream: nothing is counted.
    for _ in 0..3 {
        let request = ask(&browser, url("/old/guarded/x"), "198.51.100.11", PAGE, None);
        assert_eq!(sent(request).await.status, 503);
    }

    // Without TLS nobody is given a task or has a pass: every request is
    // counted, a browser's for a page too, at the same site and at one
    // that is served without TLS altogether.
    for host in ["held.test", "plain.test"] {
        let page = || {
            let request = client()
                .get(format!("http://127.0.0.1:{http}/"))
                .header("X-Forwarded-For", "198.51.100.4")
                .header("sec-fetch-mode", "navigate");
            async move { send(request, host).await.status }
        };
        assert_eq!(page().await, 200, "{host}");
        assert_eq!(page().await, 200, "{host}");
        assert_eq!(page().await, 429, "{host}");
    }
    assert_eq!(
        metric(admin, "porten_under_attack{site=\"plain.test\"}").await,
        Some(1.0)
    );
    // Such a site has no pass to give: what is sent to that path is the
    // upstream's to answer.
    let sends = client()
        .post(format!(
            "http://127.0.0.1:{http}/.well-known/porten-clearance"
        ))
        .header("X-Forwarded-For", "198.51.100.10")
        .header("porten-pass", "check");
    let reply = send(sends, "plain.test").await;
    assert_eq!((reply.status, reply.body.as_str()), (200, "ok"));

    // A site that is not under attack counts nothing for that time.
    assert_eq!(
        metric(admin, "porten_under_attack{site=\"calm.test\"}").await,
        Some(0.0)
    );
    for _ in 0..5 {
        let calm = format!("https://calm.test:{https}/");
        let reply = sent(ask(&browser, calm, "198.51.100.1", &[], None)).await;
        assert_eq!(reply.status, 200);
    }

    // The log says which rule refused.
    eventually("the log to name the rule", || async {
        proxy.log().lines().any(|line| {
            line.contains("\"security\":\"limited\"")
                && line.contains("\"rule\":\"rate_limit 2/min under_attack\"")
        })
    })
    .await;
}
