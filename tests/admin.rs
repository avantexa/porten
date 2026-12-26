//! The admin endpoint, which says how the proxy is doing to whoever can
//! reach it, and the commands for whoever runs the proxy, which go through
//! a socket that only the proxy's own user can open.

mod common;

use common::*;

#[tokio::test]
async fn shows_and_reloads_the_config_and_says_how_the_proxy_is_doing() {
    let (one, two) = (Upstream::start("one").await, Upstream::start("two").await);
    let gone = free_port();
    let (http, https, admin) = (free_port(), free_port(), free_port());
    let config = |http: u16, upstream: u16| {
        format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n admin 127.0.0.1:{admin}\n grace_period 1\n}}\n\
             http://a.test {{\n reverse_proxy :{upstream} :{gone} {{\n  health_check /\n }}\n}}\n\
             internal.test {{\n tls internal\n file_server\n}}\n"
        )
    };
    let proxy = Proxy::start(&config(http, one.port), http);
    let api = |method: reqwest::Method, path: &'static str| async move {
        let request = client().request(method, format!("http://127.0.0.1:{admin}{path}"));
        let reply = send(request, "localhost").await;
        (reply.status, reply.body)
    };
    let get_api = |path: &'static str| api(reqwest::Method::GET, path);
    let serves =
        |name: &'static str| async move { get(http, "a.test", "/").await.upstream() == name };

    // The config that is running, as text.
    let shown = as_run(&config(http, one.port)).into_owned();
    assert_eq!(proxy.cli(&["show-config"]), (true, shown));
    assert!(serves("one").await);

    // A reload picks up what is in the file.
    let new = config(http, two.port);
    std::fs::write(&proxy.config, &new).unwrap();
    let shown = as_run(&config(http, one.port)).into_owned();
    assert_eq!(proxy.cli(&["show-config"]), (true, shown));
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(ok, "{said}");
    assert!(serves("two").await);
    assert_eq!(proxy.cli(&["show-config"]), (true, new.clone()));

    // A config with a mistake changes nothing, and the mistake is named.
    std::fs::write(&proxy.config, new.replace("reverse_proxy", "revers_proxy")).unwrap();
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(!ok, "{said}");
    assert!(
        said.starts_with("Proxyfile:9:2: unknown directive \"revers_proxy\""),
        "{said}"
    );
    assert!(serves("two").await);

    // Nor does one that needs a restart, and the reason is given.
    std::fs::write(&proxy.config, config(free_port(), two.port)).unwrap();
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(!ok, "{said}");
    assert!(
        said.starts_with("the listening addresses changed"),
        "{said}"
    );
    assert_eq!(proxy.cli(&["show-config"]), (true, new.clone()));
    std::fs::write(&proxy.config, &new).unwrap();

    // How the upstreams and certificates are doing.
    let expected = serde_json::json!([
        {"address": format!("127.0.0.1:{}", two.port), "healthy": true},
        {"address": format!("127.0.0.1:{gone}"), "healthy": false},
    ]);
    let started = std::time::Instant::now();
    loop {
        let (status, body) = get_api("/upstreams").await;
        assert_eq!(status, 200);
        let mut upstreams: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        // Health checks take a moment to notice the one that is not there.
        upstreams.sort_by_key(|u| u["healthy"] != true);
        if serde_json::Value::Array(upstreams.clone()) == expected {
            break;
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "upstreams: {upstreams:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    let (_, body) = get_api("/certificates").await;
    let certificates: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(certificates[0]["host"], "internal.test");
    assert_eq!(certificates[0]["ready"], true);
    assert!(
        certificates[0]["expires"]
            .as_str()
            .unwrap()
            .starts_with("20")
    );

    assert_eq!(api(reqwest::Method::POST, "/healthz").await.0, 405);
    assert_eq!(get_api("/nope").await.0, 404);
    assert_eq!(api(reqwest::Method::POST, "/nope").await.0, 404);
    assert_eq!(get_api("/healthz").await, (200, "ok\n".into()));
}

/// A site for nothing, with the admin endpoint next to it.
fn with_admin(http: u16, admin: u16, more: &str) -> String {
    format!(
        "{{\n bind 127.0.0.1\n http_port {http}\n admin 127.0.0.1:{admin}\n grace_period 1\n}}\n\
         http://a.test {{\n file_server\n}}\n{more}"
    )
}

#[tokio::test]
async fn a_connection_that_says_nothing_keeps_no_probe_waiting() {
    let (http, admin) = (free_port(), free_port());
    let _proxy = Proxy::start(&with_admin(http, admin, ""), http);
    // More connections than are served at once, none of them saying a word.
    let mut silent = Vec::new();
    for _ in 0..40 {
        silent.push(
            tokio::net::TcpStream::connect(("127.0.0.1", admin))
                .await
                .unwrap(),
        );
    }
    // A probe has a second, as the kubelet gives it.
    for _ in 0..5 {
        let probe = get(admin, "x", "/healthz");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(1), probe)
            .await
            .expect("the probe waited behind connections that say nothing");
        assert_eq!((reply.status, reply.body.as_str()), (200, "ok\n"));
    }
    // And so is a monitoring system.
    assert_eq!(get(admin, "localhost", "/metrics").await.status, 200);
    drop(silent);
}

#[tokio::test]
async fn the_address_does_not_make_an_operator() {
    let (http, admin) = (free_port(), free_port());
    // A site that passes requests on to the admin port: what a careless
    // config does, or a Service in a cluster that names this machine.
    let through = format!("http://through.test {{\n reverse_proxy 127.0.0.1:{admin}\n}}\n");
    let config = with_admin(http, admin, &through);
    let proxy = Proxy::start(&config, http);
    let ask = |method: reqwest::Method, path: &'static str, headers: &'static [(&str, &str)]| async move {
        let mut request = client().request(method, format!("http://127.0.0.1:{admin}{path}"));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let host = headers.iter().find(|(name, _)| *name == "Host");
        send(request, host.map_or("127.0.0.1", |(_, host)| host)).await
    };
    use reqwest::Method;
    let operator: [(Method, &str, &str); 5] = [
        (Method::GET, "/config", "show-config"),
        (Method::PUT, "/config", "show-config"),
        (Method::GET, "/security", "security"),
        (Method::POST, "/reload", "reload"),
        (
            Method::DELETE,
            "/security/bans/203.0.113.1",
            "unban <address>",
        ),
    ];

    // What is for whoever runs the proxy is not answered on the port, from
    // this machine no more than from another: every user of the machine
    // can ask there, and every container that shares its network. The
    // answer says where to ask.
    std::fs::write(&proxy.config, "nonsense {").unwrap();
    for (method, path, command) in operator.clone() {
        for headers in [&[][..], &[("Host", "localhost")][..]] {
            let reply = ask(method.clone(), path, headers).await;
            assert_eq!(reply.status, 404, "{method} {path}");
            assert!(
                reply.body.contains(&format!("run `porten {command}`")),
                "{method} {path}: {}",
                reply.body
            );
        }
    }
    // And nothing came of asking: the config is neither shown nor loaded.
    assert!(!proxy.log().contains("config not reloaded"));
    std::fs::write(&proxy.config, &config).unwrap();

    // The socket that the commands go through is for the proxy's own user.
    // It is kept on this machine, in a directory that is that user's too,
    // and not with what the proxy stores: other machines may share that.
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let socket = proxy.socket();
    let is = std::fs::metadata(&socket).unwrap();
    assert!(is.file_type().is_socket());
    assert_eq!(is.permissions().mode() & 0o777, 0o600);
    for directory in [proxy.sockets(), proxy.sockets().join("..")] {
        let mode = std::fs::metadata(&directory).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "{}", directory.display());
    }
    let stored: Vec<_> = std::fs::read_dir(proxy.dir.path().join("data/porten"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(
        !stored.iter().any(|name| name.ends_with(".sock")),
        "{stored:?}"
    );
    let shown = as_run(&config).into_owned();
    assert_eq!(proxy.cli(&["show-config"]), (true, shown));
    let (ok, report) = proxy.cli(&["security"]);
    assert!(ok && report.starts_with("{\"bans\":[]"), "{report}");
    // It takes a word and answers, and what it does not know it says so.
    let said = |command: &str| {
        use std::io::{Read, Write};
        let mut control = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        control.write_all(command.as_bytes()).unwrap();
        let mut answer = String::new();
        control.read_to_string(&mut answer).unwrap();
        answer
    };
    assert_eq!(said("replace\n"), "unknown command \"replace\"\n");
    assert_eq!(said("unban x y\n"), "\"x y\" is not an address\n");
    assert_eq!(said("config now\n"), "unknown command \"config now\"\n");

    // What says how the proxy is doing is open to whoever reaches the port,
    // under whatever name and through whatever proxy.
    let from_elsewhere: [&[(&str, &str)]; 3] = [
        &[("Host", "porten.shop.svc:9180")],
        &[("X-Forwarded-For", "203.0.113.9")],
        &[("Via", "1.1 front")],
    ];
    for headers in from_elsewhere {
        for path in [
            "/healthz",
            "/readyz",
            "/metrics",
            "/upstreams",
            "/certificates",
        ] {
            let reply = ask(Method::GET, path, headers).await;
            assert_eq!(reply.status, 200, "{path} {headers:?}");
        }
    }
    assert_eq!(get(http, "through.test", "/healthz").await.status, 200);
    assert_eq!(get(http, "through.test", "/config").await.status, 404);

    // But not to a page in a browser, which asks what pages from anywhere
    // tell it to.
    let pages: [&[(&str, &str)]; 3] = [
        &[("Origin", "https://evil.example")],
        &[("Origin", "null")],
        &[("Sec-Fetch-Site", "cross-site")],
    ];
    for headers in pages {
        for path in ["/healthz", "/metrics", "/upstreams", "/config"] {
            let reply = ask(Method::GET, path, headers).await;
            assert_eq!(reply.status, 403, "{path} {headers:?}");
        }
    }
}
