use super::*;

fn ok(src: &str) -> Config {
    Config::parse(src).unwrap_or_else(|e| panic!("{e}"))
}

fn err(src: &str) -> String {
    Config::parse(src).unwrap_err().to_string()
}

fn site(addr: &str) -> String {
    format!("{addr} {{\n reverse_proxy :3000\n}}\n")
}

fn addr(src: &str) -> Address {
    ok(&site(src)).sites[0].addresses[0].clone()
}

#[test]
fn defaults() {
    let c = ok("");
    assert_eq!(c.global.http_port, 80);
    assert_eq!(c.global.https_port, 443);
    assert_eq!(c.global.acme_ca, AcmeCa::Production);
    assert_eq!(c.global.log, LogFormat::Text);
    assert_eq!(c.global.log_color, LogColor::Auto);
    assert!(c.sites.is_empty());
    assert!(c.listeners().is_empty());
}

#[test]
fn tracing() {
    let config = |global: &str, own: &str| {
        format!(
            "{{\n {global}\n}}\na.test {{\n {own}\n reverse_proxy :3000\n}}\nb.test {{\n reverse_proxy :3001\n}}\n"
        )
    };
    let c = ok(&config(
        "tracing https://otel.example:4318 {\n sample 25%\n service_name edge\n header x-key k1\n trust 10.0.0.0/8\n }",
        "tracing {\n sample 0.001\n }",
    ));
    let t = c.global.tracing.clone().unwrap();
    assert_eq!(t.endpoint, "https://otel.example:4318/v1/traces");
    assert_eq!(t.sample, Sample(250_000));
    assert_eq!(t.service_name, "edge");
    assert_eq!(t.headers, vec![("x-key".to_string(), "k1".to_string())]);
    assert_eq!(t.trust.as_ref().map(Vec::len), Some(1));
    assert_eq!(c.sites[0].tracing, Some(Sample(1_000)));
    assert_eq!(c.sites[1].tracing, Some(Sample(250_000)));
    let c = ok(&config("tracing http://c:4318/otlp/traces", "tracing off"));
    let t = c.global.tracing.clone().unwrap();
    assert_eq!(
        (t.endpoint.as_str(), t.sample),
        ("http://c:4318/otlp/traces", Sample::ALL)
    );
    assert_eq!(t.service_name, "porten");
    assert_eq!(c.sites[0].tracing, None);
    assert_eq!(c.sites[1].tracing, Some(Sample::ALL));
    // Without the global option, nothing is traced.
    assert_eq!(ok(&config("", "")).sites[0].tracing, None);

    let bad = |global: &str, own: &str| err(&config(global, own));
    assert!(bad("tracing", "").contains("usage: tracing"));
    assert!(bad("tracing ftp://c", "").contains("is not the URL of a collector"));
    assert!(bad("tracing http://c:4318?x=1", "").contains("is not the URL of a collector"));
    assert!(bad("tracing http://c {\n sample 2\n }", "").contains("usage: sample"));
    assert!(bad("tracing http://c {\n sample 101%\n }", "").contains("usage: sample"));
    assert!(bad("tracing http://c {\n sample NaN\n }", "").contains("usage: sample"));
    assert!(bad("tracing http://c {\n color red\n }", "").contains("unknown tracing option"));
    assert!(bad("tracing http://c {\n header x\n }", "").contains("usage: header"));
    assert!(bad("", "tracing off").contains("needs the global option"));
    assert!(bad("tracing http://c", "tracing on").contains("usage: tracing off"));
    assert!(bad("tracing http://c", "tracing {\n }").contains("usage: tracing off"));
}

#[test]
fn errors_and_maintenance() {
    let site = |lines: &str| format!("a.test {{\n {lines}\n reverse_proxy :3000\n}}\n");
    let c = ok(&site(
        "errors 502 503 5xx down.html {\n upstream\n }\n errors 404 gone.html",
    ));
    assert_eq!(
        c.sites[0].errors,
        vec![
            ErrorPage {
                statuses: vec![Statuses::One(502), Statuses::One(503), Statuses::Class(5)],
                file: "down.html".into(),
                upstream: true,
            },
            ErrorPage {
                statuses: vec![Statuses::One(404)],
                file: "gone.html".into(),
                upstream: false,
            },
        ]
    );
    let c = ok(&site(
        "maintenance away.html {\n retry_after 30m\n allow 10.0.0.0/8 192.0.2.1\n }",
    ));
    let m = c.sites[0].maintenance.clone().unwrap();
    assert_eq!(m.file, Some("away.html".into()));
    assert_eq!(m.retry_after, Some(1800));
    assert_eq!(m.allow.len(), 2);
    assert_eq!(
        ok(&site("maintenance")).sites[0]
            .maintenance
            .as_ref()
            .unwrap()
            .file,
        None
    );

    let bad = |lines: &str| err(&site(lines));
    assert!(bad("errors page.html").contains("usage: errors"));
    assert!(bad("errors 302 page.html").contains("not a status of an error"));
    assert!(bad("errors 6xx page.html").contains("not a status of an error"));
    assert!(bad("errors 0502 page.html").contains("not a status of an error"));
    assert!(bad("errors 502 502 page.html").contains("given twice"));
    assert!(bad("errors 502 a.html\n errors 502 b.html").contains("a status has a page twice"));
    assert!(bad("errors 502 a.html {\n upstream x\n }").contains("takes no arguments"));
    assert!(bad("errors 502 a.html {\n tls internal\n }").contains("unknown errors option"));
    assert!(bad("maintenance a.html b.html").contains("usage: maintenance"));
    assert!(bad("maintenance {\n retry_after soon\n }").contains("invalid time"));
    assert!(bad("maintenance\n maintenance").contains("set twice"));
}

#[test]
fn docker_option() {
    let site = "\n:8080 {\n file_server\n}";
    assert_eq!(ok(site).global.docker, None);
    let on = |block: &str| {
        ok(&format!("{{\n {block}\n}}{site}"))
            .global
            .docker
            .unwrap()
    };
    assert_eq!(
        on("docker {\n hosts *.home.example.com app.example.com\n }"),
        Docker {
            endpoint: DockerEndpoint::Unix("/var/run/docker.sock".into()),
            hosts: vec![
                HostPattern::Wildcard(".home.example.com".into()),
                HostPattern::Exact("app.example.com".into()),
            ],
            network: None,
            import: None,
        }
    );
    assert_eq!(
        on("docker {\n hosts a.test\n snippet local 8080\n }")
            .import
            .as_deref(),
        Some("import local 8080")
    );
    let gate = on("docker unix:///run/gate/docker.sock {\n hosts a.test\n network front\n }");
    assert_eq!(
        gate.endpoint,
        DockerEndpoint::Unix("/run/gate/docker.sock".into())
    );
    assert_eq!(gate.network.as_deref(), Some("front"));
    assert_eq!(
        on("docker tcp://gate:2375 {\n hosts a.test\n }").endpoint,
        DockerEndpoint::Tcp("gate:2375".into())
    );
    assert_eq!(
        on("docker /var/run/docker.sock {\n hosts a.test\n }").endpoint,
        DockerEndpoint::Unix("/var/run/docker.sock".into())
    );
    let bad = |block: &str| err(&format!("{{\n {block}\n}}{site}"));
    assert!(
        bad("docker").contains("docker needs the names"),
        "{}",
        bad("docker")
    );
    assert!(bad("docker {\n network front\n }").contains("docker needs the names"));
    assert!(bad("docker http://x {\n hosts a.test\n }").contains("usage: docker"));
    assert!(bad("docker tcp://gate {\n hosts a.test\n }").contains("usage: docker"));
    assert!(bad("docker {\n hosts a.test\n tls internal\n }").contains("unknown docker option"));
    assert!(bad("docker {\n hosts a..test\n }").contains("invalid hostname"));
    assert!(bad("docker {\n hosts a.test\n snippet \"a b\"\n }").contains("cannot be written"));
    assert!(
        bad("docker {\n hosts a.test\n network -x\n }")
            .contains("not the name of a Docker network")
    );
}

#[test]
fn ingress_option() {
    let site = "\n:8080 {\n file_server\n}";
    assert_eq!(ok(site).global.ingress, None);
    let on = |line: &str| {
        ok(&format!("{{\n {line}\n}}{site}"))
            .global
            .ingress
            .unwrap()
    };
    assert_eq!(
        on("ingress"),
        Ingress {
            class: "porten".into(),
            namespaces: vec![],
            ..Ingress::default()
        }
    );
    assert_eq!(
        on("ingress nginx"),
        Ingress {
            class: "nginx".into(),
            namespaces: vec![],
            ..Ingress::default()
        }
    );
    assert_eq!(
        on("ingress in shop blog"),
        Ingress {
            class: "porten".into(),
            namespaces: vec!["shop".into(), "blog".into()],
            ..Ingress::default()
        }
    );
    assert_eq!(
        on("ingress public in shop"),
        Ingress {
            class: "public".into(),
            namespaces: vec!["shop".into()],
            ..Ingress::default()
        }
    );
    assert_eq!(on("ingress").max_timeout, 300);
    assert_eq!(on("ingress {\n max_timeout 3600\n }").max_timeout, 3600);
    assert_eq!(
        on("ingress nginx in shop {\n max_timeout 30\n }").max_timeout,
        30
    );
    // Snippets for every site from an Ingress, and to choose from.
    let snippets = "(floor) {\n rate_limit 600/min\n}\n(public) {\n protect\n}\n(strict) {\n protect strict\n}\n(limit) {\n rate_limit {args[0]}\n}\n";
    let with = |block: &str| format!("{{\n ingress {{\n{block}\n }}\n}}\n{snippets}{site}");
    let ingress = ok(&with(" snippet floor\n offer public strict public"))
        .global
        .ingress
        .unwrap();
    assert_eq!(ingress.snippet.as_deref(), Some("import floor"));
    assert_eq!(ingress.offer, ["public", "strict"]);
    let ingress = ok(&with(" snippet limit 10/min\n offer public\n offer strict"))
        .global
        .ingress
        .unwrap();
    assert_eq!(ingress.snippet.as_deref(), Some("import limit 10/min"));
    assert_eq!(ingress.offer, ["public", "strict"]);
    assert_eq!(on("ingress").snippet, None);
    assert!(on("ingress").offer.is_empty());
    for (block, error) in [
        (" snippet nothing", "no snippet named \"nothing\""),
        (" offer public nothing", "no snippet named \"nothing\""),
        (
            " offer ../etc/passwd",
            "\"../etc/passwd\" is not the name of a snippet",
        ),
        (" snippet", "usage: snippet <name> [args]..."),
        (" offer", "usage: offer <snippet>..."),
        (
            " snippet floor\n snippet public",
            "\"snippet\" is set twice",
        ),
        (
            " snippet limit \"1/min }\"",
            "cannot be written into the Ingresses",
        ),
        (
            " snippet floor.v2",
            "\"floor.v2\" is not the name of a snippet",
        ),
        (" snippet ../x", "\"../x\" is not the name of a snippet"),
        (
            " snippet limit",
            "snippet \"limit\" takes 1 argument(s), but 0 given",
        ),
        (
            " snippet floor 10/min",
            "snippet \"floor\" takes 0 argument(s), but 1 given",
        ),
        (
            " offer public limit",
            "snippet \"limit\" takes 1 argument(s), but 0 given: an offered one is given none",
        ),
    ] {
        assert!(
            err(&with(block)).contains(error),
            "{block}: {}",
            err(&with(block))
        );
    }
    for (line, error) in [
        ("ingress { max_timeout 0 }", "invalid timeout \"0\""),
        ("ingress { max_timeout }", "usage: max_timeout <seconds>"),
        (
            "ingress {\n max_timeout 60\n max_timeout 90\n }",
            "\"max_timeout\" is set twice",
        ),
        (
            "ingress { timeout 60 }",
            "unknown ingress option \"timeout\"",
        ),
        (
            "ingress { max_timeout 60 { } }",
            "\"max_timeout\" does not take a block",
        ),
        ("ingress in", "usage: ingress [class] [in <namespace>...]"),
        ("ingress a b", "usage: ingress [class] [in <namespace>...]"),
        (
            "ingress Not_A_Class",
            "\"Not_A_Class\" is not the name of an ingress class",
        ),
        (
            "ingress in shop/web",
            "\"shop/web\" is not the name of a namespace",
        ),
    ] {
        assert!(
            err(&format!("{{\n {line}\n}}{site}")).contains(error),
            "{line}"
        );
    }

    let addressed = ok(&format!(
        "{{\n ingress\n ingress_address 203.0.113.5 2001:db8::1 edge.example.com\n}}{site}"
    ));
    assert_eq!(
        addressed.global.ingress_address,
        ["203.0.113.5", "2001:db8::1", "edge.example.com"]
    );
    assert!(
        err(&format!("{{\n ingress_address\n}}{site}"))
            .contains("usage: ingress_address <ip address or host name>...")
    );
    assert!(
        err(&format!("{{\n ingress_address http://x\n}}{site}"))
            .contains("\"http://x\" is not an IP address or a host name")
    );

    assert_eq!(ok(site).global.gateway, None);
    let gateway = |line: &str| {
        ok(&format!("{{\n {line}\n}}{site}"))
            .global
            .gateway
            .unwrap()
    };
    assert_eq!(gateway("gateway"), Vec::<String>::new());
    assert_eq!(gateway("gateway in shop blog"), ["shop", "blog"]);
    assert!(
        err(&format!("{{\n gateway shop\n}}{site}")).contains("usage: gateway [in <namespace>...]")
    );
    assert!(
        err(&format!("{{\n gateway in\n}}{site}")).contains("usage: gateway [in <namespace>...]")
    );
    assert!(
        err(&format!("{{\n gateway in Shop\n}}{site}"))
            .contains("\"Shop\" is not the name of a namespace")
    );
    let alone = ok("{\n gateway\n http_port 8080\n https_port 8443\n}");
    assert_eq!(
        alone.listeners().into_iter().collect::<Vec<_>>(),
        [(8080, false), (8443, true)]
    );

    // An Ingress may bring a site for either port, so both are open from
    // the start, even with no site in the file at all.
    let alone = ok("{\n ingress\n http_port 8080\n https_port 8443\n}");
    assert_eq!(
        alone.listeners().into_iter().collect::<Vec<_>>(),
        [(8080, false), (8443, true)]
    );
}

#[test]
fn global_options() {
    let c = ok(
        "{\n email a@b.c\n acme_ca staging\n storage /data\n bind 127.0.0.1\n http_port 8080\n https_port 8443\n admin :9180\n log json\n}",
    );
    assert_eq!(c.global.email.as_deref(), Some("a@b.c"));
    assert_eq!(c.global.acme_ca, AcmeCa::Staging);
    assert_eq!(c.global.storage, PathBuf::from("/data"));
    assert_eq!(c.global.storage_kind, StorageKind::Directory);
    // Secrets instead of files; the directory keeps its default, for the
    // proxy's own sockets.
    let k = ok("{\n storage kubernetes\n}\n:8080 {\n file_server\n}");
    assert_eq!(k.global.storage_kind, StorageKind::Kubernetes);
    assert_eq!(
        k.global.storage,
        ok(":8080 {\n file_server\n}").global.storage
    );
    assert_eq!(
        ok("{\n storage ./kubernetes\n}\n:8080 {\n file_server\n}")
            .global
            .storage,
        PathBuf::from("./kubernetes")
    );
    assert_eq!(c.global.admin, Some("127.0.0.1:9180".parse().unwrap()));
    assert_eq!(c.global.log, LogFormat::Json);
    assert_eq!((c.global.http_port, c.global.https_port), (8080, 8443));
    // Redirects follow https_port unless told otherwise.
    assert_eq!(c.global.https_redirect_port, 8443);
    let c = ok("{\n https_redirect_port 443\n https_port 8443\n}");
    assert_eq!(c.global.https_redirect_port, 443);
}

#[test]
fn global_errors() {
    assert!(err("{\n emial a@b.c\n}").starts_with("2:2: unknown global option \"emial\""));
    assert_eq!(err("{\n email\n}"), "2:2: usage: email <address>");
    assert_eq!(
        err("{\n log xml\n}"),
        "2:6: invalid log format \"xml\" (expected text, json, common or combined)"
    );
    assert_eq!(
        err("{\n http_port 0\n}"),
        "2:12: invalid port \"0\" (expected 1-65535)"
    );
    assert_eq!(
        err("{\n log json\n log text\n}"),
        "3:2: global option \"log\" is set twice"
    );
    for (word, color) in [
        ("auto", LogColor::Auto),
        ("always", LogColor::Always),
        ("never", LogColor::Never),
    ] {
        let c = ok(&format!("{{\n log_color {word}\n}}"));
        assert_eq!(c.global.log_color, color);
    }
    assert_eq!(
        err("{\n log_color yes\n}"),
        "2:12: invalid log_color \"yes\" (expected auto, always or never)"
    );
    assert_eq!(
        err("{\n http_port 443\n}"),
        "http_port and https_port are both 443"
    );
    assert_eq!(
        err(&format!("{{\n admin :8080\n}}\n{}", site(":8080"))),
        "admin port 8080 is also used by a site"
    );
}

#[test]
fn address_protocol_rules() {
    // Public hostname: HTTPS with an automatic certificate.
    assert_eq!(addr("example.com").tls, Some(TlsMode::Auto));
    assert_eq!(addr("example.com").port, 443);
    assert_eq!(
        addr("Example.COM").host,
        HostPattern::Exact("example.com".into())
    );
    assert_eq!(addr("example.com:8443").port, 8443);
    // Explicit http://, bare ports and local names: plain HTTP.
    assert_eq!(
        addr("http://example.com"),
        Address {
            host: HostPattern::Exact("example.com".into()),
            port: 80,
            tls: None
        }
    );
    assert_eq!(
        addr(":8080"),
        Address {
            host: HostPattern::Any,
            port: 8080,
            tls: None
        }
    );
    for local in [
        "localhost",
        "127.0.0.1",
        "app.den.home.arpa",
        "printer.local",
        "intranet",
        "[::1]",
    ] {
        assert_eq!(addr(local).tls, None, "{local}");
        assert_eq!(addr(local).port, 80, "{local}");
    }
    assert_eq!(addr("localhost:3000").port, 3000);
    // https:// on a local name falls back to a self-signed certificate.
    assert_eq!(addr("https://localhost").tls, Some(TlsMode::Internal));
    assert_eq!(
        addr("*.den.home.arpa").host,
        HostPattern::Wildcard(".den.home.arpa".into())
    );
}

#[test]
fn tls_directive() {
    let c = ok("example.com {\n tls off\n reverse_proxy :1\n}");
    assert_eq!(
        c.sites[0].addresses[0],
        Address {
            host: HostPattern::Exact("example.com".into()),
            port: 80,
            tls: None
        }
    );

    let c = ok("localhost, *.example.com, :8443 {\n tls c.pem k.pem\n reverse_proxy :1\n}");
    let manual = Some(TlsMode::Manual {
        cert: "c.pem".into(),
        key: "k.pem".into(),
    });
    assert!(c.sites[0].addresses.iter().all(|a| a.tls == manual));
    assert_eq!(c.sites[0].addresses[0].port, 443);
    assert_eq!(c.sites[0].addresses[2].port, 8443);

    let c = ok("app.den.home.arpa {\n tls internal\n reverse_proxy :1\n}");
    assert_eq!(c.sites[0].addresses[0].tls, Some(TlsMode::Internal));

    assert_eq!(
        err("a.com {\n tls\n reverse_proxy :1\n}"),
        "2:2: usage: tls off | internal | on_demand <URL to ask> | <cert file> <key file>"
    );
    assert_eq!(
        err("https://a.com {\n tls off\n reverse_proxy :1\n}"),
        "1:1: \"https://a.com\" is https:// but the site says \"tls off\""
    );
    assert_eq!(
        err("http://a.com {\n tls internal\n reverse_proxy :1\n}"),
        "2:2: \"tls\" has no effect: every address of this site is http://"
    );
}

#[test]
fn address_errors() {
    assert!(
        err(&site("*.example.com"))
            .starts_with("1:1: wildcard \"*.example.com\" cannot get an automatic certificate")
    );
    assert!(err(&site("https://:8443")).starts_with("1:1: \"https://:8443\" needs a certificate"));
    assert_eq!(
        err(&site("ftp://a.com")),
        "1:1: unsupported scheme \"ftp://\" in site address (use http://, https://, or tcp:// and udp:// for a port that is passed on)"
    );
    assert!(
        err(&site("a.com/api"))
            .starts_with("1:1: site address \"a.com/api\" must not contain a path")
    );
    assert_eq!(err(&site("a..com")), "1:1: invalid hostname \"a..com\"");
    assert_eq!(
        err(&site("a.com:99999")),
        "1:1: invalid port \"99999\" (expected 1-65535)"
    );
    assert_eq!(
        err(&site("http://")),
        "1:1: site address \"http://\" needs a host or a port"
    );
    assert_eq!(
        err(&format!("{}{}", site("a.com"), site("b.com, a.com"))),
        "4:8: address \"a.com\" is already defined on line 1"
    );
    assert_eq!(
        err(&format!("{}{}", site("a.com"), site("http://b.com:443"))),
        "4:1: port 443 cannot serve both HTTP and HTTPS (see line 1)"
    );
}

#[test]
fn comma_separated_addresses() {
    let c = ok(&site("a.com, b.com,c.com d.com"));
    assert_eq!(c.sites[0].addresses.len(), 4);
    assert_eq!(c.acme_hosts(), ["a.com", "b.com", "c.com", "d.com"]);
}

#[test]
fn listeners() {
    let c = ok(&format!("{}{}", site("a.com"), site(":8080")));
    assert_eq!(
        c.listeners().into_iter().collect::<Vec<_>>(),
        [(80, false), (443, true), (8080, false)]
    );
    // A TLS site on a custom port does not need the redirect listener.
    let c = ok(&site("a.com:8443"));
    assert_eq!(
        c.listeners().into_iter().collect::<Vec<_>>(),
        [(8443, true)]
    );
}

#[test]
fn routes_sorted_by_specificity() {
    let c = ok(
        ":80 {\n reverse_proxy :1\n reverse_proxy /api/* :2\n reverse_proxy /api/v2/* :3\n reverse_proxy /health :4\n file_server /static/* {\n  root /srv\n }\n}",
    );
    let m: Vec<_> = c.sites[0]
        .routes
        .iter()
        .map(|r| r.matcher.clone())
        .collect();
    assert_eq!(
        m,
        [
            Matcher::Exact("/health".into()),
            Matcher::Prefix("/api/v2/".into()),
            Matcher::Prefix("/static/".into()),
            Matcher::Prefix("/api/".into()),
            Matcher::Any,
        ]
    );
    assert_eq!(
        c.sites[0].routes[2].handler,
        Handler::Files(FileRoute {
            root: "/srv".into(),
            browse: false,
            fallback: None,
            precompressed: false,
        })
    );
}

#[test]
fn matcher_semantics() {
    let p = Matcher::Prefix("/v1/".into());
    assert!(p.matches("/v1/users") && p.matches("/v1/") && p.matches("/v1"));
    assert!(!p.matches("/v10") && !p.matches("/"));
    assert!(Matcher::Prefix("/im".into()).matches("/images"));
    assert!(
        Matcher::Exact("/a".into()).matches("/a") && !Matcher::Exact("/a".into()).matches("/a/")
    );
    assert!(Matcher::Any.matches("/anything"));
}

#[test]
fn upstreams() {
    let c = ok(
        ":80 {\n reverse_proxy :3000 app:8080 https://api.example.com http://[::1]:9000 10.0.0.1 {\n  health_check /up\n }\n}",
    );
    let Handler::Proxy(p) = &c.sites[0].routes[0].handler else {
        panic!()
    };
    let shown: Vec<String> = p.upstreams.iter().map(|u| u.to_string()).collect();
    assert_eq!(
        shown,
        [
            "127.0.0.1:3000",
            "app:8080",
            "https://api.example.com:443",
            "[::1]:9000",
            "10.0.0.1:80"
        ]
    );
    assert_eq!(p.health_check.as_deref(), Some("/up"));
}

#[test]
fn unix_upstreams() {
    let c = ok(
        ":80 {\n reverse_proxy unix//run/app.sock unix+h2c//run/grpc.sock :3000 {\n  weight unix//run/app.sock 3\n }\n \
         mirror unix//run/shadow.sock\n forward_auth /private/* unix//run/auth.sock\n}",
    );
    let Handler::Proxy(p) = &c.sites[0].routes[0].handler else {
        panic!()
    };
    let shown: Vec<String> = p.upstreams.iter().map(|u| u.to_string()).collect();
    assert_eq!(
        shown,
        [
            "unix//run/app.sock",
            "unix+h2c//run/grpc.sock",
            "127.0.0.1:3000"
        ]
    );
    assert_eq!(p.upstreams[0].unix.as_deref(), Some("/run/app.sock"));
    assert_eq!(
        (p.upstreams[0].host.as_str(), p.upstreams[0].h2c),
        ("localhost", false)
    );
    assert!(p.upstreams[1].h2c && !p.upstreams[1].tls);
    assert_eq!(p.weights, [3, 1, 1]);
    assert_eq!(
        c.sites[0].mirrors[0].upstreams[0].unix.as_deref(),
        Some("/run/shadow.sock")
    );
    // The longest path a socket has room for, and one more.
    let most = crate::config::UNIX_PATH_MOST;
    let longest = format!("/{}", "s".repeat(most - 1));
    ok(&format!(":80 {{\n reverse_proxy unix/{longest}\n}}"));
    assert_eq!(
        err(&format!(":80 {{\n reverse_proxy unix/{longest}s\n}}")),
        format!(
            "2:16: invalid upstream \"unix/{longest}s\": the path is {} bytes, and a socket's has room for {most} (expected unix//path/to/socket)",
            most + 1
        )
    );
    for (written, why) in [
        (
            "unix/run/app.sock",
            "the path of a socket is written from the root",
        ),
        (
            "unix///run/app.sock",
            "the path of a socket is written from the root",
        ),
        ("unix/@porten", "a socket of an abstract name is not taken"),
        ("unix//run/", "that is no path of a socket"),
    ] {
        assert_eq!(
            err(&format!(":80 {{\n reverse_proxy {written}\n}}")),
            format!("2:16: invalid upstream \"{written}\": {why} (expected unix//path/to/socket)"),
        );
    }
    // No TLS over a socket, and none on a port that passes connections on.
    assert!(err(":80 {\n reverse_proxy unix+https//run/a.sock\n}").contains("without TLS"));
    assert_eq!(
        err("tcp://:5432 {\n reverse_proxy unix//run/pg.sock\n}"),
        "2:16: \"unix//run/pg.sock\" is a Unix socket, which a port does not pass on to: write host:port, or put the socket behind a site"
    );
    assert!(err("udp://:53 {\n reverse_proxy unix//run/dns.sock\n}").contains("is a Unix socket"));
    assert!(
        err(":80 {\n mirror unix+h2c//run/shadow.sock\n reverse_proxy :1\n}")
            .contains("cannot be h2c")
    );
    // A path that begins with @ is a path all the same.
    ok(":80 {\n reverse_proxy unix//@run/app.sock\n}");
    // Clients are hashed onto sockets as onto any upstream.
    ok(":80 {\n reverse_proxy unix//run/a.sock :1 {\n  balance ip_hash\n }\n}");
    ok(":80 {\n reverse_proxy :1 {\n  balance ip_hash\n  canary unix//run/b.sock 10%\n }\n}");
}

#[test]
fn timeouts() {
    let proxy = |c: &Config| match &c.sites[0].routes[0].handler {
        Handler::Proxy(p) => p.clone(),
        _ => panic!(),
    };
    let c = ok(&site(":80"));
    assert_eq!((c.global.idle_timeout, proxy(&c).timeout), (60, 60));
    assert_eq!(c.global.handshake_timeout, None);
    let c = ok("{\n handshake_timeout 3\n}\n:80 {\n reverse_proxy :1\n}");
    assert_eq!(c.global.handshake_timeout, Some(3));
    assert!(err("{\n handshake_timeout 61\n}").contains("60 seconds at the most"));
    assert!(err("{\n handshake_timeout 0\n}").contains("invalid timeout"));

    let c = ok("{\n idle_timeout 650\n}\n:80 {\n reverse_proxy :1 {\n  timeout 900\n }\n}");
    assert_eq!((c.global.idle_timeout, proxy(&c).timeout), (650, 900));

    assert_eq!(
        err("{\n idle_timeout 0\n}"),
        "2:15: invalid timeout \"0\" (expected a number of seconds, at least 1)"
    );
    assert_eq!(
        err(":80 {\n reverse_proxy :1 {\n  timeout 5m\n }\n}"),
        "3:11: invalid timeout \"5m\" (expected a number of seconds, at least 1)"
    );
    assert_eq!(
        err(":80 {\n reverse_proxy :1 {\n  timeout 5\n  timeout 6\n }\n}"),
        "4:3: \"timeout\" is set twice"
    );
}

#[test]
fn body_limits() {
    let limits = |c: &Config| -> Vec<u64> {
        c.sites[0]
            .routes
            .iter()
            .map(|r| match &r.handler {
                Handler::Proxy(p) => p.max_body,
                _ => panic!(),
            })
            .collect()
    };
    assert_eq!(limits(&ok(&site(":80"))), [10 * 1024 * 1024]);

    // A route without its own limit takes the global one.
    let c = ok(
        "{\n max_body 2gb\n}\n:80 {\n reverse_proxy /a/* :1 {\n  max_body 512KB\n }\n reverse_proxy :2\n}",
    );
    let mut got = limits(&c);
    got.sort();
    assert_eq!(got, [512 * 1024, 2 * 1024 * 1024 * 1024]);
    assert_eq!(ok("{\n max_body 1500\n}").global.max_body, 1500);
    assert_eq!(ok("{\n max_body 0\n}").global.max_body, 0);

    for bad in ["10M", "1.5MB", "MB", "-1", "99999999999GB"] {
        assert_eq!(
            err(&format!("{{\n max_body {bad}\n}}")),
            format!(
                "2:11: invalid size \"{bad}\" (expected a number of bytes, or a number followed by KB, MB or GB)"
            )
        );
    }
    assert_eq!(
        err(":80 {\n reverse_proxy :1 {\n  max_body 1\n  max_body 2\n }\n}"),
        "4:3: \"max_body\" is set twice"
    );
}

#[test]
fn balance_methods() {
    let balance = |body: &str| {
        let c = ok(&format!(":80 {{\n reverse_proxy :1 :2{body}\n}}"));
        match &c.sites[0].routes[0].handler {
            Handler::Proxy(p) => p.balance.clone(),
            _ => panic!(),
        }
    };
    assert_eq!(balance(""), Balance::RoundRobin);
    assert_eq!(
        balance(" {\n  balance round_robin\n }"),
        Balance::RoundRobin
    );
    let hash = |by: Vec<HashBy>, fallback: Fallback| Balance::Hash { by, fallback };
    assert_eq!(
        balance(" {\n  balance ip_hash\n }"),
        hash(vec![HashBy::Ip], Fallback::RoundRobin)
    );
    assert_eq!(
        balance(" {\n  balance hash uri\n }"),
        hash(vec![HashBy::Uri], Fallback::RoundRobin)
    );
    assert_eq!(
        balance(
            " {\n  balance hash cookie sid header X-User query tenant path ip fallback least_conn\n }"
        ),
        hash(
            vec![
                HashBy::Cookie("sid".into()),
                HashBy::Header("X-User".into()),
                HashBy::Query("tenant".into()),
                HashBy::Path,
                HashBy::Ip,
            ],
            Fallback::LeastConn
        )
    );
    assert_eq!(
        balance(" {\n  balance hash header x-user fallback random\n }"),
        hash(vec![HashBy::Header("x-user".into())], Fallback::Random)
    );
    let usage = "3:3: usage: balance <round_robin | ip_hash | least_conn | random [draws] | hash <uri | path | ip | header <name> | cookie <name> | query <name>>... [fallback <round_robin | least_conn | random>]>";
    for wrong in [
        "hash",
        "hash header",
        "hash cookie",
        "hash fallback random",
        "hash ip fallback",
        "hash ip fallback random uri",
        "hash ip fallback random fallback least_conn",
    ] {
        assert_eq!(
            err(&format!(
                ":80 {{\n reverse_proxy :1 {{\n  balance {wrong}\n }}\n}}"
            )),
            usage,
            "{wrong}"
        );
    }
    assert_eq!(
        err(":80 {\n reverse_proxy :1 {\n  balance hash body\n }\n}"),
        "3:16: invalid thing to hash by \"body\" (expected uri, path, ip, header, cookie or query)"
    );
    assert_eq!(
        err(":80 {\n reverse_proxy :1 {\n  balance hash header a:b\n }\n}"),
        "3:16: invalid header name \"a:b\""
    );
    assert_eq!(
        err(":80 {\n reverse_proxy :1 {\n  balance hash ip fallback ip_hash\n }\n}"),
        "3:28: invalid fallback \"ip_hash\" (expected round_robin, least_conn or random)"
    );
    // A port has no request to hash by: only its client.
    ok("tcp://:5432 {\n reverse_proxy 10.0.0.1:5432 {\n  balance hash ip\n }\n}");
    assert_eq!(
        err("udp://:53 {\n reverse_proxy 10.0.0.1:53 {\n  balance hash uri\n }\n}"),
        "3:3: a port has no request to hash by, only its client: \"balance hash ip\" or \"balance ip_hash\""
    );
    assert_eq!(balance(" {\n  balance least_conn\n }"), Balance::LeastConn);
    assert_eq!(balance(" {\n  balance random\n }"), Balance::Random(2));
    assert_eq!(balance(" {\n  balance random 1\n }"), Balance::Random(1));
    assert_eq!(balance(" {\n  balance random 5\n }"), Balance::Random(5));
    assert_eq!(
        err(":80 {\n reverse_proxy :1 {\n  balance fair\n }\n}"),
        "3:11: invalid balance method \"fair\" (expected round_robin, ip_hash, least_conn, random or hash)"
    );
    for draws in ["0", "6", "two", "-1", "+2", "02"] {
        assert_eq!(
            err(&format!(
                ":80 {{\n reverse_proxy :1 {{\n  balance random {draws}\n }}\n}}"
            )),
            format!("3:18: invalid number of upstreams to draw \"{draws}\" (expected 1 to 5)")
        );
    }
    assert_eq!(
        err(":80 {\n reverse_proxy :1 {\n  balance least_conn 2\n }\n}"),
        usage
    );
    assert_eq!(err(":80 {\n reverse_proxy :1 {\n  balance\n }\n}"), usage);
    // On a port as on a site.
    let c = ok(
        "tcp://:5432 {\n reverse_proxy 10.0.0.1:5432 10.0.0.2:5432 {\n  balance random 3\n }\n}",
    );
    assert_eq!(c.ports[0].proxy.balance, Balance::Random(3));
    assert_eq!(
        err(":80 {\n reverse_proxy :1 {\n  balance ip_hash\n  balance ip_hash\n }\n}"),
        "4:3: \"balance\" is set twice"
    );
}

#[test]
fn header_directives() {
    let set = |name: &str, value: &str| HeaderOp {
        name: name.into(),
        value: Some(Template::text(value)),
    };
    let remove = |name: &str| HeaderOp {
        name: name.into(),
        value: None,
    };
    let c = ok(
        ":80 {\n header Strict-Transport-Security \"max-age=31536000; preload\"\n header -Server\n \
         reverse_proxy :1 {\n  header_up Host api.internal\n  header_up -Cookie\n  header_down X-Via porten\n }\n}",
    );
    assert_eq!(
        c.sites[0].headers,
        [
            set("Strict-Transport-Security", "max-age=31536000; preload"),
            remove("Server")
        ]
    );
    let Handler::Proxy(p) = &c.sites[0].routes[0].handler else {
        panic!()
    };
    assert_eq!(p.header_up, [set("Host", "api.internal"), remove("Cookie")]);
    assert_eq!(p.header_down, [set("X-Via", "porten")]);

    let s = |body: &str| err(&format!(":80 {{\n{body}\n}}"));
    let usage = "usage: header <Name> <value> to set a header (quote a value with spaces), or header -<Name> to remove one";
    assert_eq!(s(" header X-A"), format!("2:2: {usage}"));
    assert_eq!(s(" header X-A b c"), format!("2:2: {usage}"));
    assert_eq!(s(" header -X-A b"), format!("2:2: {usage}"));
    assert_eq!(s(" header \"X A\" b"), "2:9: invalid header name \"X A\"");
    assert_eq!(
        s(" header -Content-Length"),
        "2:9: the \"Content-Length\" header is managed by the proxy and cannot be changed"
    );
    assert_eq!(
        s(" reverse_proxy :1 {\n  header_up connection close\n }"),
        "3:13: the \"connection\" header is managed by the proxy and cannot be changed"
    );
    assert!(s(" reverse_proxy :1 {\n  header_up\n }").starts_with("3:3: usage: header_up <Name>"));
    // The date of a response is the proxy's; a request may carry any.
    assert_eq!(
        s(" header -Date"),
        "2:9: the \"Date\" header is set by the proxy on every response and cannot be changed"
    );
    assert_eq!(
        s(" reverse_proxy :1 {\n  header_down date now\n }"),
        "3:15: the \"date\" header is set by the proxy on every response and cannot be changed"
    );
    ok(":80 {\n reverse_proxy :1 {\n  header_up -Date\n }\n}");
}

#[test]
fn trusted_proxies() {
    assert!(ok("").global.trusted_proxies.is_empty());
    let c = ok("{\n trusted_proxies 10.0.0.0/8 192.0.2.7 private_ranges\n}");
    let nets = &c.global.trusted_proxies;
    assert_eq!(nets.len(), 2 + 6);
    let trusts = |ip: &str| nets.iter().any(|n| n.contains(ip.parse().unwrap()));
    assert!(trusts("10.9.8.7") && trusts("192.0.2.7") && trusts("172.20.0.1") && trusts("::1"));
    assert!(!trusts("192.0.2.8") && !trusts("203.0.113.1"));

    assert_eq!(
        err("{\n trusted_proxies\n}"),
        "2:2: usage: trusted_proxies <address | range | private_ranges>..."
    );
    assert_eq!(
        err("{\n trusted_proxies 10.0.0.0/8 lb.example.com\n}"),
        "2:29: invalid proxy \"lb.example.com\" (expected an address, a range such as 10.0.0.0/8, or private_ranges)"
    );
}

#[test]
fn nat64() {
    assert!(ok("").global.nat64.is_empty());
    let c = ok("{\n nat64 64:ff9b::/96 2001:db8:122::/48\n}");
    assert_eq!(c.global.nat64.len(), 2);
    assert_eq!(
        err("{\n nat64\n}"),
        "2:2: usage: nat64 <prefix>... (a translator's IPv6 prefix, such as 64:ff9b::/96)"
    );
    assert_eq!(
        err("{\n nat64 64:ff9b::/95\n}"),
        "2:8: a translator's prefix is 32, 40, 48, 56, 64 or 96 bits long (RFC 6052), not 95: 64:ff9b::/95"
    );
    assert_eq!(
        err("{\n nat64 10.0.0.0/8\n}"),
        "2:8: \"10.0.0.0/8\" is not the IPv6 prefix of a translator, such as 64:ff9b::/96"
    );
    assert_eq!(
        err("{\n nat64 64:ff9b::1/96\n}"),
        "2:8: 64:ff9b::1/96 has bits set past its length"
    );
}

#[test]
fn compress_directive() {
    assert!(!ok(&site(":80")).sites[0].compress);
    assert!(ok(":80 {\n compress\n reverse_proxy :1\n}").sites[0].compress);
    assert_eq!(
        err(":80 {\n compress gzip\n}"),
        "2:11: \"compress\" takes no arguments"
    );
    assert_eq!(
        err(":80 {\n compress\n compress\n}"),
        "3:2: \"compress\" is set twice"
    );
}

#[test]
fn cache_directive() {
    assert!(ok(&site(":80")).sites[0].caches.is_empty());
    assert_eq!(ok(&site(":80")).global.cache_size, 128 * 1024 * 1024);
    // For the whole site, with what is kept unless something else is said.
    let config = ok(":80 {\n cache\n reverse_proxy :1\n}");
    let [cache] = &config.sites[0].caches[..] else {
        panic!("{:?}", config.sites[0].caches);
    };
    assert_eq!(cache.matcher, Matcher::Any);
    assert_eq!((cache.ttl, cache.max_size), (None, 4 * 1024 * 1024));

    // For some paths, the most specific first, each with its own.
    let config = ok(
        "{\n cache_size 1GB\n}\n:80 {\n reverse_proxy :1\n cache {\n  ttl 5m\n }\n \
         cache /static/* {\n  ttl 1h\n  max_size 64MB\n }\n}",
    );
    assert_eq!(config.global.cache_size, 1024 * 1024 * 1024);
    let caches = &config.sites[0].caches;
    assert_eq!(caches.len(), 2);
    assert!(caches[0].matcher.matches("/static/a.css") && !caches[0].matcher.matches("/a"));
    assert_eq!(
        (caches[0].ttl, caches[0].max_size),
        (Some(3600), 64 * 1024 * 1024)
    );
    assert_eq!(
        (caches[1].ttl, caches[1].max_size),
        (Some(300), 4 * 1024 * 1024)
    );

    // A small cache keeps nothing larger than half of itself.
    let config = ok("{\n cache_size 2MB\n}\n:80 {\n reverse_proxy :1\n cache\n}");
    assert_eq!(config.sites[0].caches[0].max_size, 1024 * 1024);

    let site = |cache: &str| format!(":80 {{\n reverse_proxy :1\n{cache}\n}}");
    assert_eq!(
        err(&site(" cache /a/* extra")),
        "3:13: usage: cache [path matcher]"
    );
    assert_eq!(
        err(&site(" cache {\n  ttl 0s\n }")),
        "4:7: invalid time \"0s\" (expected a length such as 30s, 15m or 1h)"
    );
    assert_eq!(err(&site(" cache {\n  ttl\n }")), "4:3: usage: ttl <time>");
    assert_eq!(
        err(&site(" cache {\n  ttl 1m\n  ttl 2m\n }")),
        "5:3: \"ttl\" is set twice"
    );
    assert_eq!(
        err(&site(" cache {\n  max_size 1MB\n  max_size 1MB\n }")),
        "5:3: \"max_size\" is set twice"
    );
    assert_eq!(
        err(&site(" cache {\n  size 1MB\n }")),
        "4:3: unknown cache option \"size\" (expected one of: ttl, max_size, query, stale)"
    );

    // What of the query stays: all of it unless something else is said.
    let kept = |cache: &str| ok(&site(cache)).sites[0].caches[0].query.clone();
    assert_eq!(kept(" cache"), Query::All);
    assert_eq!(kept(" cache {\n  query all\n }"), Query::All);
    assert_eq!(kept(" cache {\n  query none\n }"), Query::None);
    assert_eq!(
        kept(" cache {\n  query only id lang\n }"),
        Query::Only(["id".into(), "lang".into()].into())
    );
    for wrong in [
        "query",
        "query some",
        "query only",
        "query all id",
        "query none id",
    ] {
        assert_eq!(
            err(&site(&format!(" cache {{\n  {wrong}\n }}"))),
            "4:3: usage: query all | none | only <parameter>...",
            "{wrong}"
        );
    }
    assert_eq!(
        err(&site(" cache {\n  query only id lang=en\n }")),
        "4:17: \"lang=en\" is not the name of a parameter (it is written as in the query, without \"=\" and what follows)"
    );
    for wrong in ["a&b", "a#b", "\"a b\"", "\"\""] {
        let said = err(&site(&format!(" cache {{\n  query only id {wrong}\n }}")));
        assert!(
            said.starts_with("4:17: \"") && said.contains("is not the name of a parameter"),
            "{wrong}: {said}"
        );
    }
    // What a browser writes for a name with brackets is a name.
    let odd = kept(" cache {\n  query only filter%5Bname%5D id[] a;b a+b\n }");
    assert!(matches!(odd, Query::Only(names) if names.len() == 4));
    assert_eq!(
        err(&site(" cache {\n  query none\n  query all\n }")),
        "5:3: \"query\" is set twice"
    );
    // For how long a page that does not say is served past its time.
    let stale = |cache: &str| ok(&site(cache)).sites[0].caches[0].stale;
    assert_eq!(stale(" cache"), None);
    assert_eq!(stale(" cache {\n  stale 1h\n }"), Some(3600));
    assert_eq!(
        err(&site(" cache {\n  stale\n }")),
        "4:3: usage: stale <time>"
    );
    assert_eq!(
        err(&site(" cache {\n  stale 0s\n }")),
        "4:9: invalid time \"0s\" (expected a length such as 30s, 15m or 1h)"
    );
    assert_eq!(
        err(&site(" cache {\n  stale 1m\n  stale 2m\n }")),
        "5:3: \"stale\" is set twice"
    );
}

/// What a query is left as: taken apart at `&` only, by the bytes of a
/// name, in the order and as often as sent.
#[test]
fn what_a_cache_leaves_of_a_query() {
    let only = Query::Only(["id".into(), "lang".into()].into());
    for (query, left) in [
        // Nothing to leave out: the request stays as it is.
        (None, None),
        (Some("id=1"), None),
        (Some("lang=en&id=1&id=2"), None),
        (Some("id"), None),
        (Some("id="), None),
        (Some("id=1;x=2"), None),
        (Some("id=a=b"), None),
        // An empty query goes with its question mark.
        (Some(""), Some("")),
        (Some("x=1"), Some("")),
        (Some("x=1&id=1&y=2&lang=en"), Some("id=1&lang=en")),
        (Some("&&id=1&"), Some("id=1")),
        (Some("ID=1&Id=2&iD=3"), Some("")),
        (Some("%69d=1&i%64=2&id%3D1"), Some("")),
        (Some("idx=1&i=2&=3&id=4"), Some("id=4")),
        (Some("x=1;id=2"), Some("")),
        (Some("x=id&y=lang"), Some("")),
        (Some(" id=1&id =2&id\t=3"), Some("")),
    ] {
        assert_eq!(only.leaves(query).as_deref(), left, "{query:?}");
        // What is left is left as it is: a request is not changed twice.
        if let Some(left) = left.filter(|left| !left.is_empty()) {
            assert_eq!(only.leaves(Some(left)), None, "{query:?}");
        }
        assert_eq!(Query::All.leaves(query), None, "{query:?}");
        assert_eq!(Query::None.leaves(query), query.map(|_| String::new()));
    }
}

#[test]
fn cache_directive_rest() {
    let site = |cache: &str| format!(":80 {{\n reverse_proxy :1\n{cache}\n}}");
    assert_eq!(
        err(&site(" cache {\n  max_size 100MB\n }")),
        "4:12: \"max_size\" is more than half of the cache (see \"cache_size\" in the global options)"
    );
    assert_eq!(
        err(&site(" cache /a/*\n cache /a/*")),
        "4:2: another cache in this site already covers the same path"
    );
    assert_eq!(
        err(":80 {\n file_server {\n  root /srv\n }\n cache\n}"),
        "5:2: \"cache\" keeps what upstreams answer, and this site has no reverse_proxy"
    );
    assert_eq!(
        err("{\n cache_size 100KB\n}\n:80 {\n reverse_proxy :1\n}"),
        "2:13: a cache of less than 1MB keeps next to nothing"
    );
    assert_eq!(
        err("{\n cache_size\n}\n:80 {\n reverse_proxy :1\n}"),
        "2:2: usage: cache_size <size>"
    );
}

#[test]
fn weight_option() {
    let weights = |options: &str| {
        let config = ok(&format!(
            ":80 {{\n reverse_proxy a:1 b:2 https://c {{\n{options}\n }}\n}}"
        ));
        match &config.sites[0].routes[0].handler {
            Handler::Proxy(proxy) => proxy.weights.clone(),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(weights("  timeout 5"), [1, 1, 1]);
    assert_eq!(weights("  weight b:2 5"), [1, 5, 1]);
    assert_eq!(
        weights("  weight https://c 100\n  weight a:1 0"),
        [0, 1, 100]
    );
    assert_eq!(
        weights("  weight https://c:443 2\n  weight A:1 3"),
        [3, 1, 2]
    );
    let wrong = |options: &str| {
        err(&format!(
            ":80 {{\n reverse_proxy a:1 b:2 {{\n{options}\n }}\n}}"
        ))
    };
    assert_eq!(
        wrong("  weight a:1"),
        "3:3: usage: weight <upstream> <0 to 100>"
    );
    assert_eq!(
        wrong("  weight 5"),
        "3:3: usage: weight <upstream> <0 to 100>"
    );
    assert_eq!(
        wrong("  weight c:1 5"),
        "3:10: \"c:1\" is not an upstream of this reverse_proxy"
    );
    assert_eq!(
        wrong("  weight a:1 101"),
        "3:14: invalid weight \"101\" (expected a number from 0 to 100)"
    );
    assert_eq!(
        wrong("  weight a:1 +5"),
        "3:14: invalid weight \"+5\" (expected a number from 0 to 100)"
    );
    assert_eq!(
        wrong("  weight a:1 -1"),
        "3:14: invalid weight \"-1\" (expected a number from 0 to 100)"
    );
    assert_eq!(
        wrong("  weight a:1 2\n  weight a:1 3"),
        "4:10: the weight of \"a:1\" is set twice"
    );
    assert_eq!(
        wrong("  weight a:1 0\n  weight b:2 0"),
        "2:2: every upstream of this reverse_proxy has a weight of 0, which leaves nobody to give requests to"
    );
}

#[test]
fn canary_option() {
    let canary = |options: &str| {
        let config = ok(&format!(
            ":80 {{\n reverse_proxy a:1 b:2 {{\n{options}\n }}\n}}"
        ));
        match &config.sites[0].routes[0].handler {
            Handler::Proxy(proxy) => proxy.canary.clone(),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(canary("  timeout 5"), None);
    let one = canary("  canary c:3 10%").unwrap();
    assert_eq!(
        (one.upstreams.len(), one.percent, one.header),
        (1, 10, None)
    );
    assert_eq!(one.upstreams[0].to_string(), "c:3");
    let two = canary("  canary c:3 https://d 100% header X-Canary yes").unwrap();
    assert_eq!((two.upstreams.len(), two.percent), (2, 100));
    let (name, value) = two.header.unwrap();
    assert_eq!((name.as_str(), value.as_str()), ("x-canary", "yes"));
    assert_eq!(
        canary("  canary c:3 0% header X-Canary yes")
            .unwrap()
            .percent,
        0
    );

    let wrong = |options: &str| {
        err(&format!(
            ":80 {{\n reverse_proxy a:1 b:2 {{\n{options}\n }}\n}}"
        ))
    };
    let usage = "usage: canary <upstream>... <percent>% [header <name> <value>], for example: canary app-v2:8080 10%";
    assert_eq!(wrong("  canary c:3"), format!("3:3: {usage}"));
    assert_eq!(wrong("  canary 10%"), format!("3:3: {usage}"));
    assert_eq!(
        wrong("  canary c:3 10% X-Canary yes"),
        format!("3:3: {usage}")
    );
    assert_eq!(
        wrong("  canary c:3 10% header X-Canary"),
        format!("3:3: {usage}")
    );
    assert_eq!(
        wrong("  canary c:3 101%"),
        "3:14: invalid share \"101%\" (expected 0% to 100%)"
    );
    assert_eq!(
        wrong("  canary c:3 ten%"),
        "3:14: invalid share \"ten%\" (expected 0% to 100%)"
    );
    assert_eq!(
        wrong("  canary c:3 5%%"),
        "3:14: invalid share \"5%%\" (expected 0% to 100%)"
    );
    assert_eq!(
        wrong("  canary c:3 0%"),
        "3:14: a canary of 0% that no header asks for is given nobody"
    );
    assert_eq!(
        wrong("  canary a:1 10%"),
        "3:10: upstream \"a:1\" is listed twice"
    );
    assert_eq!(
        wrong("  canary c:3 c:3 10%"),
        "3:14: upstream \"c:3\" is listed twice"
    );
    assert_eq!(
        wrong("  canary c:3 10% header X(Canary yes"),
        "3:25: invalid header name \"X(Canary\""
    );
    assert_eq!(
        wrong("  canary c:3 +10%"),
        "3:14: invalid share \"+10%\" (expected 0% to 100%)"
    );
    // What holds for the route's upstreams holds for the canary's.
    assert!(
        wrong("  http2 off\n  canary h2c://c:3 10%")
            .contains("\"h2c://c:3\" speaks HTTP/2 and nothing else"),
    );
    assert!(
        err(":80 {\n reverse_proxy h2c://a:1 {\n  health_check grpc\n  canary c:3 10%\n }\n}")
            .contains(
                "\"health_check grpc\" asks over HTTP/2, which \"c:3\" is not spoken to over"
            ),
    );
    assert_eq!(
        wrong("  canary c:3 10%\n  canary d:4 10%"),
        "4:3: \"canary\" is set twice"
    );
}

#[test]
fn sticky_option() {
    let sticky = |option: &str| {
        let config = ok(&format!(
            ":80 {{\n reverse_proxy :1 :2 {{\n{option}\n }}\n}}"
        ));
        match &config.sites[0].routes[0].handler {
            Handler::Proxy(proxy) => proxy.sticky.clone(),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(sticky("  timeout 5"), None);
    assert_eq!(sticky("  sticky").as_deref(), Some("sticky"));
    assert_eq!(sticky("  sticky SERVERID").as_deref(), Some("SERVERID"));
    assert_eq!(
        sticky("  balance least_conn\n  sticky lb").as_deref(),
        Some("lb")
    );
    let wrong = |option: &str| err(&format!(":80 {{\n reverse_proxy :1 {{\n{option}\n }}\n}}"));
    assert_eq!(wrong("  sticky a b"), "3:3: usage: sticky [cookie name]");
    assert_eq!(
        wrong("  sticky a=b"),
        "3:10: \"a=b\" cannot be the name of a cookie"
    );
    assert_eq!(wrong("  sticky\n  sticky"), "4:3: \"sticky\" is set twice");
    assert_eq!(
        wrong("  sticky {\n  }"),
        "3:3: \"sticky\" does not take a block"
    );
    // Not where no requests are read.
    assert!(
        err("tcp://:5432 {\n reverse_proxy :1 {\n  sticky\n }\n}")
            .contains("\"sticky\" is not a reverse_proxy option of a port"),
    );
}

#[test]
fn redirects_and_prefix_stripping() {
    let c = ok(
        ":80 {\n redirect /old /new\n redirect /blog/* https://blog.example.com{uri} 301\n \
         redirect https://example.com{uri} 308\n}",
    );
    let found: Vec<_> = c.sites[0]
        .routes
        .iter()
        .map(|r| match &r.handler {
            Handler::Redirect(to) => (r.matcher.clone(), to.to.source(), to.code),
            _ => panic!(),
        })
        .collect();
    assert_eq!(
        found,
        [
            (Matcher::Exact("/old".into()), "/new", 302),
            (
                Matcher::Prefix("/blog/".into()),
                "https://blog.example.com{uri}",
                301
            ),
            (Matcher::Any, "https://example.com{uri}", 308),
        ]
    );

    let s = |body: &str| err(&format!(":80 {{\n{body}\n}}"));
    assert_eq!(
        s(" redirect"),
        "2:2: usage: redirect [path matcher] <target> [301 | 302 | 303 | 307 | 308]"
    );
    assert_eq!(
        s(" redirect /a /b 200"),
        "2:17: invalid redirect status \"200\" (expected 301, 302, 303, 307 or 308)"
    );
    assert_eq!(
        s(" redirect example.com"),
        "2:11: invalid redirect target \"example.com\" (expected a path or an http:// or https:// URL)"
    );
    assert_eq!(
        s(" redirect old /new"),
        "2:11: invalid path matcher \"old\" (expected a path such as /old or /old/*, or a named matcher)"
    );

    let strip = |body: &str| {
        let c = Config::parse(&format!(":80 {{\n reverse_proxy {body}\n}}"));
        c.map(|c| match &c.sites[0].routes[0].handler {
            Handler::Proxy(p) => p.strip_prefix.clone(),
            _ => panic!(),
        })
        .map_err(|e| e.to_string())
    };
    assert_eq!(strip("/api/* :1"), Ok(None));
    assert_eq!(
        strip("/api/* :1 {\n  strip_prefix\n }"),
        Ok(Some("/api".into()))
    );
    assert_eq!(
        strip("/a/b/* :1 {\n  strip_prefix\n }"),
        Ok(Some("/a/b".into()))
    );
    for needs_prefix in [":1", "/exact :1", "/im* :1"] {
        assert_eq!(
            strip(&format!("{needs_prefix} {{\n  strip_prefix\n }}")),
            Err("3:3: \"strip_prefix\" needs a reverse_proxy with a path such as /api/*".into())
        );
    }
    assert!(
        strip("/api/* :1 {\n  strip_prefix /api\n }")
            .unwrap_err()
            .starts_with("3:16: \"strip_prefix\" takes no arguments")
    );
}

#[test]
fn access_directives() {
    let hash = bcrypt::hash("x", 4).unwrap();
    let c = ok(&format!(
        ":80 {{\n allow /admin/* 10.0.0.0/8 private_ranges\n deny 203.0.113.9\n \
         basic_auth ada {hash}\n basic_auth /team/* bob {hash}\n reverse_proxy :1\n}}"
    ));
    let site = &c.sites[0];
    let rules: Vec<_> = site
        .address_rules
        .iter()
        .map(|r| (r.matcher.clone(), r.allow, r.nets.len()))
        .collect();
    assert_eq!(
        rules,
        [
            (Matcher::Prefix("/admin/".into()), true, 7),
            (Matcher::Any, false, 1)
        ]
    );
    let users: Vec<_> = site
        .users
        .iter()
        .map(|u| (u.matcher.clone(), u.name.as_str()))
        .collect();
    assert_eq!(
        users,
        [
            (Matcher::Any, "ada"),
            (Matcher::Prefix("/team/".into()), "bob")
        ]
    );

    let s = |body: &str| err(&format!(":80 {{\n{body}\n}}"));
    assert_eq!(
        s(" allow /admin/*"),
        "2:2: usage: allow [path matcher] <address | range | private_ranges>..."
    );
    assert_eq!(
        s(" deny office"),
        "2:7: invalid address \"office\" (expected an address, a range such as 10.0.0.0/8, or private_ranges)"
    );
    assert_eq!(
        s(" basic_auth ada"),
        "2:2: usage: basic_auth [path matcher] <user> <password hash>"
    );
    assert_eq!(
        s(" basic_auth ada hunter2"),
        "2:17: this is not a password hash; create one with: porten hash-password"
    );
    assert_eq!(
        s(&format!(" basic_auth a:b {hash}")),
        "2:13: invalid user name \"a:b\" (it must not be empty or contain ':')"
    );
}

#[test]
fn environment_variables() {
    let env = |name: &str| match name {
        "APP_PORT" => Some("3000".to_string()),
        "ADMIN_EMAIL" => Some("ops@example.com".to_string()),
        "HSTS" => Some("max-age=600; preload".to_string()),
        _ => None,
    };
    let c = Config::parse_with_env(
        "{\n email {$ADMIN_EMAIL}\n http_port {$HTTP_PORT:8080}\n}\n\
         # {$NOT_SET} in a comment is not looked at\n\
         :80 {\n header Strict-Transport-Security \"{$HSTS}\"\n reverse_proxy app:{$APP_PORT}\n}",
        env,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(c.global.email.as_deref(), Some("ops@example.com"));
    assert_eq!(c.global.http_port, 8080);
    assert_eq!(
        c.sites[0].headers[0].value.as_ref().map(Template::source),
        Some("max-age=600; preload")
    );
    let Handler::Proxy(p) = &c.sites[0].routes[0].handler else {
        panic!()
    };
    assert_eq!(p.upstreams[0].to_string(), "app:3000");

    let fails = |src: &str| Config::parse_with_env(src, env).unwrap_err().to_string();
    assert_eq!(
        fails(":80 {\n reverse_proxy app:{$PORT}\n}"),
        "2:20: environment variable PORT is not set (use {$PORT:fallback} to make it optional)"
    );
    assert_eq!(
        fails("{\n email {$ADMIN_EMAIL\n}"),
        "2:8: unclosed environment variable: expected {$NAME}"
    );
    assert_eq!(
        fails("{\n email {$bad-name}\n}"),
        "2:8: invalid environment variable name \"bad-name\""
    );
    // An empty fallback is a value like any other.
    assert_eq!(
        Config::parse_with_env("{\n log {$LOG:}text\n}", env)
            .unwrap()
            .global
            .log,
        LogFormat::Text
    );
}

#[test]
fn mirror_directive() {
    let c = ok(
        ":80 {\n mirror /api/* :9000 https://shadow.example.com:8443 {\n  percent 12.5\n  max_requests 7\n  header_up -Authorization\n }\n \
         mirror :9001\n reverse_proxy :1\n}",
    );
    let mirrors = &c.sites[0].mirrors;
    assert_eq!(mirrors[0].matcher, Matcher::Prefix("/api/".into()));
    let upstreams: Vec<String> = mirrors[0].upstreams.iter().map(|u| u.to_string()).collect();
    assert_eq!(
        upstreams,
        ["127.0.0.1:9000", "https://shadow.example.com:8443"]
    );
    assert_eq!(
        (mirrors[0].per_million, mirrors[0].max_requests),
        (125_000, 7)
    );
    assert_eq!(mirrors[0].header_up.len(), 1);
    assert_eq!(mirrors[1].matcher, Matcher::Any);
    assert_eq!(
        (mirrors[1].per_million, mirrors[1].max_requests),
        (1_000_000, crate::config::MIRROR_REQUESTS)
    );
    // A share of a request in a million at the least.
    let tiny = ok(":80 {\n mirror :9000 {\n  percent 0.0001\n }\n reverse_proxy :1\n}");
    assert_eq!(tiny.sites[0].mirrors[0].per_million, 1);

    let s = |body: &str| err(&format!(":80 {{\n{body}\n reverse_proxy :1\n}}"));
    assert_eq!(
        s(" mirror"),
        "2:2: usage: mirror [path matcher] <upstream>..."
    );
    assert_eq!(
        s(" mirror h2c://:9000"),
        "2:9: a mirror is sent requests over HTTP/1.1, and cannot be h2c://"
    );
    for (option, said) in [
        (
            "percent 101",
            "invalid percent \"101\" (expected a number from 0 to 100)",
        ),
        ("percent -1", "invalid percent \"-1\""),
        ("percent NaN", "invalid percent \"NaN\""),
        ("percent 5\n  percent 6", "\"percent\" is set twice"),
        (
            "max_requests 0",
            "invalid max_requests \"0\" (expected a number from 1 to 1000000)",
        ),
        ("max_requests 1000001", "invalid max_requests \"1000001\""),
        ("max_requests 2305843009213693952", "invalid max_requests"),
        (
            "max_requests 1\n  max_requests 2",
            "\"max_requests\" is set twice",
        ),
        ("header_up", "usage"),
        (
            "timeout 5s",
            "unknown mirror option \"timeout\" (expected one of: percent, max_requests, header_up)",
        ),
    ] {
        let e = s(&format!(" mirror :9000 {{\n  {option}\n }}"));
        assert!(e.contains(said), "{option}: {e}");
    }

    // In a reverse_proxy: copies of what the route serves.
    let c = ok(
        ":80 {\n reverse_proxy /api/* :1\n reverse_proxy :2 {\n  mirror :9000 :9001 {\n   percent 50\n  }\n  mirror :9002\n }\n}",
    );
    let mirrors = |route: usize| match &c.sites[0].routes[route].handler {
        Handler::Proxy(p) => p.mirrors.clone(),
        _ => panic!(),
    };
    let api = mirrors(0);
    assert!(api.is_empty());
    let rest = mirrors(1);
    assert_eq!((rest.len(), rest[0].upstreams.len()), (2, 2));
    assert_eq!(
        (rest[0].matcher.clone(), rest[0].when.is_empty()),
        (Matcher::Any, true)
    );
    assert_eq!(
        (rest[0].per_million, rest[1].per_million),
        (500_000, 1_000_000)
    );
    assert!(c.sites[0].mirrors.is_empty());
    let e = err(":80 {\n reverse_proxy :1 {\n  mirror\n }\n}");
    assert_eq!(e, "3:3: usage: mirror <upstream>...");
    let e = err(":80 {\n reverse_proxy :1 {\n  mirror :2 {\n   weight 3\n  }\n }\n}");
    assert!(e.contains("unknown mirror option \"weight\""), "{e}");
    // Another option of a reverse_proxy still has no block.
    let e = err(":80 {\n reverse_proxy :1 {\n  timeout 5s {\n   x\n  }\n }\n}");
    assert!(e.contains("timeout"), "{e}");
}

#[test]
fn forward_auth_directive() {
    let c = ok(
        ":80 {\n forward_auth /app/* authelia:9091 {\n  uri /api/authz/forward-auth\n  copy_headers Remote-User Remote-Email\n }\n \
         forward_auth https://sso.example.com\n reverse_proxy :1\n}",
    );
    let rules = &c.sites[0].forward_auth;
    assert_eq!(rules[0].matcher, Matcher::Prefix("/app/".into()));
    assert_eq!(rules[0].upstream.to_string(), "authelia:9091");
    assert_eq!(rules[0].uri, "/api/authz/forward-auth");
    assert_eq!(rules[0].copy_headers, ["Remote-User", "Remote-Email"]);
    assert_eq!(
        (rules[1].upstream.to_string(), rules[1].uri.as_str()),
        ("https://sso.example.com:443".to_string(), "/")
    );

    let s = |body: &str| err(&format!(":80 {{\n{body}\n}}"));
    assert_eq!(
        s(" forward_auth"),
        "2:2: usage: forward_auth [path matcher] <upstream>"
    );
    assert_eq!(
        s(" forward_auth :1 {\n  uri verify\n }"),
        "3:7: invalid uri \"verify\" (expected a path such as /api/verify)"
    );
    assert_eq!(
        s(" forward_auth :1 {\n  copy_headers\n }"),
        "3:3: usage: copy_headers <Name>..."
    );
    assert!(
        s(" forward_auth :1 {\n  realm x\n }")
            .starts_with("3:3: unknown forward_auth option \"realm\"")
    );
}

#[test]
fn file_server_browse() {
    let browse = |block: &str| {
        let c = ok(&format!(":80 {{\n file_server{block}\n}}"));
        match &c.sites[0].routes[0].handler {
            Handler::Files(f) => f.browse,
            _ => panic!(),
        }
    };
    assert!(!browse(""));
    assert!(!browse(" {\n  root /srv\n }"));
    assert!(browse(" {\n  root /srv\n  browse\n }"));
    assert_eq!(
        err(":80 {\n file_server {\n  browse on\n }\n}"),
        "3:10: \"browse\" takes no arguments"
    );
}

#[test]
fn directive_errors() {
    let s = |body: &str| err(&format!(":80 {{\n{body}\n}}"));
    assert!(s(" revers_proxy :1").starts_with("2:2: unknown directive \"revers_proxy\""));
    assert_eq!(
        s(" reverse_proxy"),
        "2:2: usage: reverse_proxy [path matcher] <upstream>..."
    );
    assert_eq!(
        s(" reverse_proxy /api/*"),
        "2:2: usage: reverse_proxy [path matcher] <upstream>..."
    );
    assert_eq!(
        s(" reverse_proxy :1 :1"),
        "2:19: upstream \":1\" is listed twice"
    );
    assert_eq!(
        s(" reverse_proxy a:1/path"),
        "2:16: upstream \"a:1/path\" must not contain a path"
    );
    assert_eq!(
        s(" reverse_proxy /a/*/b :1"),
        "2:16: a path matcher may only use '*' at the end"
    );
    assert_eq!(
        s(" reverse_proxy :1 {\n  health_check up\n }"),
        "3:16: health_check path must start with '/'"
    );
    assert!(
        s(" reverse_proxy :1 {\n  retries 3\n }")
            .starts_with("3:3: unknown reverse_proxy option \"retries\"")
    );
    assert_eq!(
        s(" reverse_proxy :1\n reverse_proxy :2"),
        "3:2: another directive in this site already handles the same requests"
    );
    assert_eq!(
        s(" file_server /x"),
        "2:14: file_server serves a directory: use \"/x/*\" to serve everything under that path"
    );
    assert_eq!(
        s(" file_server ./public"),
        "2:14: usage: file_server [path matcher] { root <directory> }"
    );
    assert_eq!(
        s(" tls off {\n }\n reverse_proxy :1"),
        "2:2: \"tls\" does not take a block"
    );
    assert_eq!(
        err(":80 {\n}"),
        "1:1: site \":80\" has nothing to serve (add reverse_proxy, file_server or php_fastcgi)"
    );
}

#[test]
fn plan_example_parses() {
    let c = ok(r#"
{
    email admin@example.com
    acme_ca staging
}

example.com, www.example.com {
    reverse_proxy localhost:3000
}

api.example.com {
    reverse_proxy /v1/* 10.0.0.1:8080 10.0.0.2:8080 {
        health_check /healthz
    }
    file_server /docs/* {
        root /var/www/docs
    }
}

:8080 {
    file_server {
        root ./public
    }
}
"#);
    assert_eq!(c.sites.len(), 3);
    assert_eq!(
        c.acme_hosts(),
        ["api.example.com", "example.com", "www.example.com"]
    );
}

#[test]
fn rewrites_and_fallback() {
    let c = Config::parse(
        "http://a.test {\n rewrite /about /about.html\n rewrite /old/* /new/{rest}\n rewrite /find/* /search?q={rest}&{query}\n \
         file_server {\n  fallback /index.html\n }\n}\n",
    )
    .unwrap();
    let site = &c.sites[0];
    let to = |path: &str, query: Option<&str>| {
        let uri = match query {
            Some(q) => format!("{path}?{q}"),
            None => path.to_string(),
        };
        let req = http::Request::get(uri).body(()).unwrap().into_parts().0;
        site.rewrites.iter().find_map(|r| r.apply(&req, &()))
    };
    assert_eq!(to("/about", None).as_deref(), Some("/about.html"));
    assert_eq!(
        to("/about", Some("x=1")).as_deref(),
        Some("/about.html?x=1")
    );
    assert_eq!(to("/old/a/b", Some("x=1")).as_deref(), Some("/new/a/b?x=1"));
    assert_eq!(to("/old", None).as_deref(), Some("/new/"));
    assert_eq!(
        to("/find/cats", Some("page=2")).as_deref(),
        Some("/search?q=cats&page=2")
    );
    assert_eq!(to("/other", None), None);
    let Handler::Files(files) = &site.routes[0].handler else {
        panic!("expected a file server")
    };
    assert_eq!(
        files.fallback.as_deref(),
        Some(std::path::Path::new("index.html"))
    );

    let err = |directives: &str| {
        Config::parse(&format!(
            "http://a.test {{\n{directives}\n file_server\n}}\n"
        ))
        .unwrap_err()
        .to_string()
    };
    assert!(err(" rewrite").contains("usage: rewrite"));
    assert!(err(" rewrite /a b").contains("invalid rewrite target"));
    assert!(err(" rewrite /a /b{url}").contains("unknown placeholder {url}"));
    assert!(err(" rewrite /a /b/{rest}").contains("no such matcher"));
    assert!(err(" rewrite /a /b\n rewrite /a /c").contains("already covers the same path"));
    let fallback = |value: &str| {
        Config::parse(&format!(
            "http://a.test {{\n file_server {{\n  fallback {value}\n }}\n}}\n"
        ))
        .unwrap_err()
        .to_string()
    };
    assert!(fallback("index.html").contains("invalid fallback"));
    assert!(fallback("/../x").contains("invalid fallback"));
    assert!(fallback("/").contains("invalid fallback"));
}

#[test]
fn dns_challenge_allows_wildcards() {
    let c = Config::parse(
        "{\n acme_dns cloudflare tok-123\n}\n*.example.com, example.com {\n file_server\n}\n",
    )
    .unwrap();
    assert_eq!(c.acme_hosts(), ["*.example.com", "example.com"]);
    assert!(
        c.sites[0]
            .addresses
            .iter()
            .all(|a| a.tls == Some(TlsMode::Auto))
    );
    // The token stays out of anything that prints the config.
    assert!(!format!("{c:?}").contains("tok-123"));

    let err = |global: &str| {
        Config::parse(&format!("{{\n{global}\n}}\n:8080 {{\n file_server\n}}\n"))
            .unwrap_err()
            .to_string()
    };
    assert!(err(" acme_dns").starts_with("2:2: usage: acme_dns <provider> <its settings>"));
    let unknown = err(" acme_dns nosuch x");
    assert!(
        unknown.starts_with("2:11: unknown DNS provider \"nosuch\" (this build has: ")
            && unknown.contains("cloudflare")
            && unknown.contains("rfc2136"),
        "{unknown}"
    );
    assert!(err(" acme_dns cloudflare").contains("usage: acme_dns cloudflare <API token>"));
    assert!(err(" acme_dns cloudflare \"\"").contains("not an API token"));
}

#[test]
fn where_the_dns_challenge_is_delegated_and_who_is_asked() {
    let config = |global: &str| format!("{{\n{global}\n}}\n*.example.com {{\n file_server\n}}\n");
    let c = ok(&config(
        " acme_dns cloudflare tok {\n  delegated_to _ACME.Validation.example.NET.\n  resolvers 192.0.2.1 [2001:db8::1]:5353\n }",
    ));
    let dns = c.global.acme_dns.as_ref().unwrap();
    // Every name's record goes where the challenge is delegated to.
    assert_eq!(
        dns.record_name("*.example.com"),
        "_acme.validation.example.net"
    );
    assert_eq!(dns.record_name("other.org"), "_acme.validation.example.net");
    assert_eq!(
        dns.resolvers,
        [
            "192.0.2.1:53".parse().unwrap(),
            "[2001:db8::1]:5353".parse().unwrap()
        ] as [std::net::SocketAddr; 2]
    );
    // Without a block, the challenge's own name and no resolvers named.
    let plain = ok(&config(" acme_dns cloudflare tok"));
    let dns = plain.global.acme_dns.as_ref().unwrap();
    assert_eq!(
        dns.record_name("*.example.com"),
        "_acme-challenge.example.com"
    );
    assert!(dns.resolvers.is_empty());
    // A change in the block is a new config.
    assert_ne!(c, plain);

    for (block, said) in [
        ("delegated_to", "usage: delegated_to <name>, once"),
        (
            "delegated_to a.example b.example",
            "usage: delegated_to <name>, once",
        ),
        ("delegated_to a..b", ""),
        ("resolvers", "usage: resolvers <ip address[:port]>..., once"),
        (
            "resolvers dns.example",
            "\"dns.example\" is not an IP address",
        ),
        (
            "resolvers 192.0.2.1\n  resolvers 192.0.2.2",
            "usage: resolvers",
        ),
        (
            "nameservers 192.0.2.1",
            "unknown acme_dns option \"nameservers\"",
        ),
        ("resolvers 192.0.2.1 {\n  }", ""),
    ] {
        let text = config(&format!(" acme_dns cloudflare tok {{\n  {block}\n }}"));
        let e = Config::parse(&text).unwrap_err().to_string();
        assert!(e.contains(said), "{block}: {e}");
    }
}

#[test]
fn dns_providers_from_plugins() {
    use crate::plugin::DnsProvider;

    struct Fake;
    #[async_trait::async_trait]
    impl DnsProvider for Fake {
        async fn publish(&self, _: &str, _: &str) -> std::result::Result<String, String> {
            Ok("record".into())
        }
        async fn remove(&self, _: &str) -> std::result::Result<(), String> {
            Ok(())
        }
    }
    crate::plugin::dns_provider("fake_dns", |settings| match settings {
        [_key, _secret] => Ok(Arc::new(Fake) as Arc<dyn DnsProvider>),
        _ => Err("usage: acme_dns fake_dns <key> <secret>".into()),
    });

    let config = |global: &str| format!("{{\n{global}\n}}\n*.example.com {{\n file_server\n}}\n");
    let c = ok(&config(" acme_dns fake_dns key s3cret"));
    assert_eq!(c.global.acme_dns.as_ref().unwrap().name, "fake_dns");
    assert_eq!(c.acme_hosts(), ["*.example.com"]);
    assert!(!format!("{c:?}").contains("s3cret"));
    // What the provider says about its settings points at the line.
    assert_eq!(
        err(&config(" acme_dns fake_dns key")),
        "2:11: usage: acme_dns fake_dns <key> <secret>"
    );
    // New settings are a new config, so a reload takes them up.
    assert_eq!(c, ok(&config(" acme_dns fake_dns key s3cret")));
    assert_ne!(c, ok(&config(" acme_dns fake_dns key other")));
}

#[test]
fn directives_from_plugins() {
    use crate::plugin::{Action, Directive, Handler, Request};
    use std::sync::Mutex;

    struct Nothing;
    #[async_trait::async_trait]
    impl Handler for Nothing {
        async fn request(&self, _: &mut Request<'_>) -> Action {
            Action::Continue
        }
    }
    // What the plugin was shown, to compare with what was written.
    static SEEN: Mutex<Vec<Directive>> = Mutex::new(Vec::new());
    crate::plugin::directive("test_plugin", |d| {
        if d.args.first().is_some_and(|a| a == "bad") {
            return Err("test_plugin does not like this".into());
        }
        SEEN.lock().unwrap().push(d.clone());
        Ok(Arc::new(Nothing) as Arc<dyn Handler>)
    });

    let src = ":8080 {\n @posts method POST\n test_plugin /api/* one \"two words\" {\n  option a b\n  nested {\n   deep\n  }\n }\n test_plugin @posts\n test_plugin\n file_server\n}\n";
    let c = ok(src);
    let plugins = &c.sites[0].plugins;
    // In the order written, each with the matcher it was given.
    assert_eq!(plugins.len(), 3);
    assert_eq!(plugins[0].matcher, Matcher::Prefix("/api/".into()));
    assert_eq!(plugins[1].when.methods, ["POST"]);
    assert_eq!(plugins[2].matcher, Matcher::Any);
    assert!(plugins[2].when.is_empty());
    // The plugin gets its arguments without the matcher, and its block.
    let seen = SEEN.lock().unwrap().clone();
    let first = seen.iter().find(|d| !d.args.is_empty()).unwrap();
    assert_eq!(first.name, "test_plugin");
    assert_eq!(first.args, ["one", "two words"]);
    assert_eq!(first.block.len(), 2);
    assert_eq!(first.block[0].name, "option");
    assert_eq!(first.block[0].args, ["a", "b"]);
    assert_eq!(first.block[1].block[0].name, "deep");

    // The same text is the same config; a changed argument is not.
    assert_eq!(c, ok(src));
    assert_ne!(c, ok(&src.replace("one", "uno")));

    // Enough for a site, and listed among the directives.
    ok(":8080 {\n test_plugin\n}\n");
    assert_eq!(
        err(":8080 {\n file_server\n test_plugin bad\n}\n"),
        "3:2: test_plugin does not like this"
    );
    assert!(err(":8080 {\n nonsense\n}\n").ends_with(
        "rate_limit, ban, protect, exempt, errors, maintenance, tracing, log, test_plugin)"
    ));
    assert_eq!(
        err(":8080 {\n test_plugin @nope\n}\n"),
        "2:14: matcher \"@nope\" is not defined in this site"
    );
}

#[test]
fn named_matchers() {
    let c = Config::parse(
        "http://a.test {\n reverse_proxy @write :9000\n @write {\n  path /api/*\n  method post PUT\n  header X-Version 2\n  query debug token=abc\n }\n \
         @beta header X-Beta\n reverse_proxy @beta :9001\n reverse_proxy /api/* :9002\n reverse_proxy :9003\n deny @write 10.0.0.0/8\n}\n",
    )
    .unwrap();
    let site = &c.sites[0];
    // Longest path first; with the same path, conditions first.
    let order: Vec<(Matcher, bool)> = site
        .routes
        .iter()
        .map(|r| (r.matcher.clone(), r.when.is_empty()))
        .collect();
    assert_eq!(
        order,
        [
            (Matcher::Prefix("/api/".into()), false),
            (Matcher::Prefix("/api/".into()), true),
            (Matcher::Any, false),
            (Matcher::Any, true),
        ]
    );
    let when = &site.routes[0].when;
    assert_eq!(site.address_rules[0].when, *when);
    let req = |method: &str, uri: &str, headers: &[(&str, &str)]| {
        let mut b = http::Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(()).unwrap().into_parts().0
    };
    let v2 = [("x-version", "2")];
    assert!(when.matches(&req("POST", "/api/x?debug&token=abc", &v2)));
    assert!(when.matches(&req("PUT", "/api/x?token=abc&debug=1", &v2)));
    assert!(!when.matches(&req("GET", "/api/x?debug&token=abc", &v2)));
    assert!(!when.matches(&req(
        "POST",
        "/api/x?debug&token=abc",
        &[("x-version", "3")]
    )));
    assert!(!when.matches(&req("POST", "/api/x?debug&token=abc", &[])));
    assert!(!when.matches(&req("POST", "/api/x?token=abc", &v2)));
    assert!(!when.matches(&req("POST", "/api/x?debug&token=abcd", &v2)));
    assert!(When::default().matches(&req("GET", "/", &[])));

    let err = |directives: &str| {
        Config::parse(&format!(
            "http://a.test {{\n{directives}\n reverse_proxy :1\n}}\n"
        ))
        .unwrap_err()
        .to_string()
    };
    assert!(err(" reverse_proxy @x :2").contains("matcher \"@x\" is not defined in this site"));
    assert!(err(" @x method POST").contains("matcher \"@x\" is never used"));
    assert!(err(" @x method POST\n @x method PUT").contains("defined twice"));
    assert!(err(" @x method FETCH").contains("unknown method \"FETCH\""));
    assert!(err(" @x").contains("usage: @x"));
    assert!(err(" @x host a.com").contains("unknown condition \"host\""));
    assert!(err(" @x header \"bad name\"").contains("invalid header name"));
    assert!(err(" @x query a=1&b").contains("invalid query condition"));
    assert!(err(" @x path api").contains("usage: path"));
    assert!(err(" @ method POST").contains("invalid matcher name"));
    assert!(
        err(" @x method POST\n reverse_proxy @x :2\n reverse_proxy @x :3")
            .contains("already handles the same requests")
    );
}

#[test]
fn regex_conditions() {
    let c = Config::parse(
        "http://a.test {\n @short path_regexp ^/u/[0-9]+$\n @long path_regexp ^/users/[0-9]+$\n \
         @agent header_regexp User-Agent (?i)bot\n @page query_regexp page ^[0-9]{1,3}$\n \
         reverse_proxy :1\n reverse_proxy /users/* :2\n reverse_proxy @short :3\n reverse_proxy /users/7 :4\n \
         reverse_proxy @long :5\n reverse_proxy @agent :6\n reverse_proxy @page :7\n}\n",
    )
    .unwrap();
    // Exact paths, then patterns, the longer first, then prefixes, then the
    // rest, those with conditions first.
    let order: Vec<String> = (c.sites[0].routes.iter())
        .map(|r| {
            format!(
                "{}{}",
                r.matcher.named(),
                if r.when.is_empty() { "" } else { "+" }
            )
        })
        .collect();
    assert_eq!(
        order,
        [
            "/users/7",
            "~^/users/[0-9]+$",
            "~^/u/[0-9]+$",
            "/users/*",
            "/*+",
            "/*+",
            "/*"
        ]
    );
    let req = |uri: &str, agent: &str| {
        let request = http::Request::get(uri).header("user-agent", agent);
        request.body(()).unwrap().into_parts().0
    };
    let when = |n: usize| &c.sites[0].routes[n].when;
    let (agent, page) = match c.sites[0].routes[4].when.headers.is_empty() {
        true => (when(5), when(4)),
        false => (when(4), when(5)),
    };
    assert!(agent.matches(&req("/", "Googlebot/2.1")));
    assert!(!agent.matches(&req("/", "curl/8")));
    assert!(!agent.matches(&http::Request::get("/").body(()).unwrap().into_parts().0));
    assert!(page.matches(&req("/?page=12", "")));
    assert!(page.matches(&req("/?page=%31", "")));
    assert!(!page.matches(&req("/?page=1234", "")));
    assert!(!page.matches(&req("/?other=1", "")));

    let err = |directives: &str| {
        Config::parse(&format!(
            "http://a.test {{\n{directives}\n reverse_proxy @x :2\n reverse_proxy :1\n}}\n"
        ))
        .unwrap_err()
        .to_string()
    };
    assert!(err(" @x path_regexp (").contains("invalid pattern \"(\""));
    assert!(err(" @x path_regexp").contains("path_regexp <pattern>"));
    assert!(err(" @x path_regexp a b").contains("path_regexp <pattern>"));
    assert!(err(" @x {\n  path /a/*\n  path_regexp ^/a\n }").contains("a matcher has one path"));
    assert!(err(" @x {\n  path_regexp ^/a\n  path /a/*\n }").contains("a matcher has one path"));
    assert!(
        err(" @x {\n  path_regexp ^/a\n  path_regexp ^/b\n }")
            .contains("\"path_regexp\" is set twice")
    );
    assert!(err(" @x header_regexp X-A").contains("usage: header_regexp <Name> <pattern>"));
    assert!(err(" @x header_regexp \"bad name\" a").contains("invalid header name"));
    assert!(err(" @x header_regexp X-A [a-z]{100000}").contains("more than the 256 KiB"));
    assert!(err(" @x query_regexp a=b c").contains("invalid query parameter name"));
    assert!(err(" @x query_regexp a").contains("usage: query_regexp <name> <pattern>"));
    let long = "a".repeat(4097);
    assert!(err(&format!(" @x path_regexp {long}")).contains("may be 4096 at most"));
    assert!(err(" @x paths ^/a").contains("path_regexp, method, header, header_regexp"));
    // The host as the proxy reads it, also one that is no host.
    let host = |said: &str| {
        let request = http::Request::get("/").header("host", said);
        crate::config::request_host(&request.body(()).unwrap().into_parts().0)
    };
    for (said, read) in [
        ("B.Test.:8080", "b.test"),
        ("[::1]:8080", "::1"),
        ("[b.test", "b.test"),
        ("[", ""),
        ("", ""),
    ] {
        assert_eq!(host(said), read, "{said}");
    }
    // The names that routes are kept by are written as before patterns.
    let named = Config::parse(
        "http://a.test {\n @v header X-V 2\n reverse_proxy @v :1\n reverse_proxy :2\n}\n",
    )
    .unwrap();
    let when = format!("{:?}", named.sites[0].routes[0].when);
    assert!(when.contains(r#"("x-v", Some("2"))"#), "{when}");
}

#[test]
fn placeholders() {
    let err = |directives: &str| {
        Config::parse(&format!(
            "http://a.test {{\n{directives}\n reverse_proxy :1\n}}\n"
        ))
        .unwrap_err()
        .to_string()
    };
    assert!(err(" header X-A {hots}").contains("unknown placeholder {hots}"));
    assert!(err(" header X-A {rest}").contains("only for a rewrite"));
    assert!(err(" header X-A {re.nope.1}").contains("matcher \"@nope\" is not defined"));
    assert!(err(" header X-A {re.m}").contains("{re.<matcher>.<group>}"));
    assert!(err(" @m method GET\n header X-A {re.m.1}").contains("has no pattern"));
    assert!(
        err(" @m {\n  path_regexp ^/a\n  header_regexp X-B b\n }\n header X-A {re.m.1}")
            .contains("more than one pattern")
    );
    assert!(err(" @m path_regexp ^/(a)\n header X-A {re.m.2}").contains("no such group"));
    assert!(err(" @m path_regexp ^/(a)\n header X-A {re.m.b}").contains("no such group"));
    assert!(err(" redirect /a https://{hots}/").contains("unknown placeholder {hots}"));
    assert!(err(" rewrite /a /b{nope}").contains("unknown placeholder {nope}"));
    // A matcher that only a capture names is used, by number or name.
    for group in ["1", "x", "0"] {
        let config = format!(
            "http://a.test {{\n @m path_regexp ^/(?P<x>a)\n header X-A {{re.m.{group}}}\n reverse_proxy :1\n}}\n"
        );
        Config::parse(&config).unwrap();
    }
    // Braces that are no placeholder are themselves.
    let c =
        Config::parse("http://a.test {\n header X-A \"{\\\"a\\\": 1}\"\n reverse_proxy :1\n}\n")
            .unwrap();
    let value = c.sites[0].headers[0].value.as_ref().unwrap();
    assert_eq!(value.fixed().as_deref(), Some("{\"a\": 1}"));
}

#[test]
fn file_server_precompressed() {
    let parse = |option: &str| {
        Config::parse(&format!(
            "http://a.test {{\n file_server {{\n  {option}\n }}\n}}\n"
        ))
    };
    let c = parse("precompressed").unwrap();
    let Handler::Files(files) = &c.sites[0].routes[0].handler else {
        panic!("expected a file server")
    };
    assert!(files.precompressed);
    assert_eq!(
        parse("precompressed gzip").unwrap_err().to_string(),
        "3:17: \"precompressed\" takes no arguments"
    );
}

#[test]
fn log_fields_and_access_log() {
    let global = |lines: &str| ok(&format!("{{\n{lines}\n}}\n{}", site("a.test"))).global;
    let g = global(
        " log json {\n  fields client status bytes uri tls_version\n  request_header User-Agent referer\n  response_header Content-Type\n }",
    );
    assert_eq!(g.log, LogFormat::Json);
    assert_eq!(
        g.log_fields,
        Some(LogFields {
            fields: Some(vec![
                LogField::Own("client"),
                LogField::Own("status"),
                LogField::Own("bytes"),
                LogField::Var("uri", Var::Uri),
                LogField::Var("tls_version", Var::TlsVersion),
            ]),
            request_headers: vec![http::header::USER_AGENT, http::header::REFERER],
            response_headers: vec![http::header::CONTENT_TYPE],
        })
    );
    // Headers alone are added to the fields a line has anyway.
    let g = global(" log text {\n  request_header X-Id\n }");
    let fields = g.log_fields.unwrap();
    assert_eq!((fields.fields, fields.request_headers.len()), (None, 1));
    for (word, format) in [
        ("common", LogFormat::Common),
        ("combined", LogFormat::Combined),
    ] {
        let g = global(&format!(
            " log {word}\n access_log /var/log/porten/access.log 5MB 3"
        ));
        assert_eq!(g.log, format);
        assert_eq!(
            g.access_log,
            Some(LogFile {
                path: "/var/log/porten/access.log".into(),
                max_size: 5 * 1024 * 1024,
                keep: 3,
            })
        );
    }

    let err_in = |lines: &str| err(&format!("{{\n{lines}\n}}\n{}", site("a.test")));
    assert_eq!(
        err_in(" log common {\n  fields status\n }"),
        "2:2: \"log common\" is Apache's format as it is: fields are picked for text or json"
    );
    assert!(
        err_in(" log json {\n  fields status rest\n }")
            .starts_with("3:17: unknown log field \"rest\" (expected one of: client, method,")
    );
    assert_eq!(
        err_in(" log json {\n  fields status status\n }"),
        "3:17: the field \"status\" is named twice"
    );
    assert_eq!(
        err_in(" log json {\n  request_header a:b\n }"),
        "3:18: invalid header name \"a:b\""
    );
    assert_eq!(
        err_in(" log json {\n  format x\n }"),
        "3:3: unknown log option \"format\" (expected one of: fields, request_header, response_header)"
    );
    assert_eq!(
        err_in(" log json {\n  fields\n }"),
        "3:3: usage: fields <name>..."
    );
    assert_eq!(
        err_in(" log_file /tmp/a.log\n access_log /tmp/a.log"),
        "3:2: \"access_log\" and \"log_file\" name the same file: leave out access_log to have every line there"
    );
    assert!(err_in(" access_log").contains("usage: access_log <path>"));
}

#[test]
fn log_off_in_a_site() {
    let c = ok(
        "a.test {\n @probe path /healthz\n log off @probe\n log off /metrics/*\n reverse_proxy :3000\n}\n",
    );
    let quiet = &c.sites[0].quiet;
    assert_eq!(quiet.len(), 2);
    assert_eq!(quiet[1].matcher, Matcher::Prefix("/metrics/".into()));
    let c = ok("a.test {\n log off\n reverse_proxy :3000\n}\n");
    assert_eq!(c.sites[0].quiet[0].matcher, Matcher::Any);
    assert_eq!(
        err("a.test {\n log json\n reverse_proxy :3000\n}\n"),
        "2:6: \"log\" in a site turns the lines of requests off: log off [path matcher]; how lines are written is a global option"
    );
    assert_eq!(
        err("a.test {\n log off /a /b\n reverse_proxy :3000\n}\n"),
        "2:2: usage: log off [path matcher]"
    );
}

#[test]
fn log_file_option() {
    let parse = |option: &str| {
        Config::parse(&format!("{{\n {option}\n}}\n:8080 {{\n file_server\n}}\n"))
            .map(|c| c.global.log_file)
    };
    assert_eq!(parse("log json").unwrap(), None);
    assert_eq!(
        parse("log_file /var/log/proxy.log").unwrap(),
        Some(LogFile {
            path: "/var/log/proxy.log".into(),
            max_size: 100 * 1024 * 1024,
            keep: 10,
        })
    );
    assert_eq!(
        parse("log_file logs/proxy.log 5MB 3").unwrap(),
        Some(LogFile {
            path: "logs/proxy.log".into(),
            max_size: 5 * 1024 * 1024,
            keep: 3,
        })
    );
    let err = |option: &str| parse(option).unwrap_err().to_string();
    assert!(err("log_file").contains("usage: log_file <path>"));
    assert!(err("log_file a 1MB 2 x").contains("usage: log_file <path>"));
    assert!(err("log_file a big").contains("invalid size"));
    assert!(err("log_file a 0").contains("must not be 0"));
    assert!(err("log_file a 1MB 0").contains("invalid number of files"));
}

#[test]
fn snippets() {
    let c = Config::parse(
        "(secure) {\n header X-Frame-Options DENY\n compress\n}\n\
         (app) {\n import secure\n reverse_proxy /api/* :{args[0]} {\n  import limits {args[1]}\n }\n}\n\
         (limits) {\n timeout {args[0]}\n max_body 1MB\n}\n\
         http://a.test {\n import app 3000 5\n file_server\n}\n\
         http://b.test {\n import app 4000 9\n}\n",
    )
    .unwrap();
    assert_eq!(c.sites.len(), 2);
    let api = |site: &Site| match &site.routes[0].handler {
        Handler::Proxy(p) => (p.upstreams[0].to_string(), p.timeout, p.max_body),
        _ => panic!("expected a proxy route first"),
    };
    assert_eq!(api(&c.sites[0]), ("127.0.0.1:3000".into(), 5, 1024 * 1024));
    assert!(c.sites[0].compress && c.sites[0].headers.len() == 1);
    assert_eq!(c.sites[0].routes.len(), 2);

    let err = |src: &str| Config::parse(src).unwrap_err().to_string();
    let site = |directives: &str| format!("http://a.test {{\n{directives}\n file_server\n}}\n");
    assert_eq!(
        err(&site(" import nope")),
        "2:9: no snippet named \"nope\" (define it as (nope) { ... } outside the sites)"
    );
    assert_eq!(
        err(&site(" import")),
        "2:2: usage: import <snippet> [arguments]"
    );
    let with = |snippet: &str, directives: &str| format!("{snippet}\n{}", site(directives));
    assert_eq!(
        err(&with("(a) {\n compress\n}", " import a 1")),
        "5:2: snippet \"a\" takes 0 argument(s), but 1 given"
    );
    assert_eq!(
        err(&with(
            "(a) {\n reverse_proxy /x/* :{args[1]}\n}",
            " import a 1"
        )),
        "5:2: snippet \"a\" takes 2 argument(s), but 1 given"
    );
    // A mistake inside a snippet is reported where it is written.
    assert!(err(&with("(a) {\n compres\n}", " import a")).starts_with("2:2: unknown directive"));
    assert!(err(&with("(a) {\n import a\n}", " import a")).contains("does \"a\" import itself?"));
    assert!(err("(a) {\n}\n(a) {\n}\n").contains("snippet \"a\" is defined twice"));
    assert!(err("(a b) {\n}\n").contains("a snippet is defined as (name) { ... }"));
    assert!(err("(a) (b) {\n}\n").contains("a snippet is defined as (name) { ... }"));
    assert!(err("() {\n}\n").contains("a snippet is defined as (name) { ... }"));
}

#[test]
fn on_demand_certificates() {
    let c = Config::parse(
        "{\n http_port 8080\n https_port 8443\n}\n:9443 {\n tls on_demand http://localhost:5555/check\n file_server\n}\n\
         *.example.com {\n tls on_demand https://auth.example.net/ok?kind=sub\n file_server\n}\n",
    )
    .unwrap();
    let modes: Vec<_> = c
        .sites
        .iter()
        .map(|s| (s.addresses[0].port, s.addresses[0].tls.clone()))
        .collect();
    assert_eq!(
        modes,
        [
            (
                9443,
                Some(TlsMode::OnDemand {
                    ask: "http://localhost:5555/check".into()
                })
            ),
            (
                8443,
                Some(TlsMode::OnDemand {
                    ask: "https://auth.example.net/ok?kind=sub".into()
                })
            ),
        ]
    );
    // Nothing is obtained at startup, and the HTTP port is open for the
    // authority's checks.
    assert!(c.acme_hosts().is_empty());
    assert_eq!(c.listeners().get(&8080), Some(&false));

    let err = |address: &str, tls: &str| {
        Config::parse(&format!("{address} {{\n tls {tls}\n file_server\n}}\n"))
            .unwrap_err()
            .to_string()
    };
    assert!(err(":443", "on_demand").contains("on_demand needs the URL of a service"));
    assert!(err(":443", "on_demand localhost:5555").contains("invalid URL \"localhost:5555\""));
    assert!(err(":443", "on_demand /check").contains("invalid URL"));
    assert!(
        err("shop.example.com", "on_demand http://localhost:1/")
            .contains("is for sites that answer for names not known in advance")
    );
    assert!(
        err("*.lab.internal", "on_demand http://localhost:1/")
            .contains("is for sites that answer for names not known in advance")
    );
}

#[test]
fn php_fastcgi_directive() {
    let c = Config::parse(
        "{\n max_body 2MB\n}\nhttp://a.test {\n php_fastcgi unix//run/php/php-fpm.sock {\n  root /var/www/html\n  timeout 120\n  env APP_ENV production\n }\n}\n\
         http://b.test {\n php_fastcgi /app/* php:9000\n file_server\n}\n",
    )
    .unwrap();
    let php = |site: usize| match &c.sites[site].routes[0].handler {
        Handler::Php(p) => p.clone(),
        _ => panic!("expected php_fastcgi first"),
    };
    assert_eq!(
        php(0),
        PhpRoute {
            address: FastCgiAddress::Unix("/run/php/php-fpm.sock".into()),
            root: "/var/www/html".into(),
            timeout: 120,
            max_body: 2 * 1024 * 1024,
            env: vec![("APP_ENV".into(), "production".into())],
        }
    );
    assert_eq!(php(1).address, FastCgiAddress::Tcp("php".into(), 9000));
    assert_eq!(php(1).address.to_string(), "php:9000");

    let err = |directive: &str| {
        Config::parse(&format!("http://a.test {{\n {directive}\n}}\n"))
            .unwrap_err()
            .to_string()
    };
    assert!(err("php_fastcgi").contains("usage: php_fastcgi"));
    assert!(err("php_fastcgi php").contains("invalid FastCGI address \"php\""));
    assert!(err("php_fastcgi unix/run/php.sock").contains("invalid socket"));
    assert!(err("php_fastcgi /index.php :9000").contains("php_fastcgi serves an application"));
    assert!(
        err("php_fastcgi :9000 {\n  index home.php\n }").contains("unknown php_fastcgi option")
    );
    assert!(err("php_fastcgi :9000 {\n  env app_env x\n }").contains("invalid variable name"));
}

#[test]
fn websocket_handover_option() {
    let parse = |option: &str| {
        Config::parse(&format!("{{\n {option}\n}}\n:8080 {{\n file_server\n}}\n"))
            .map(|c| c.global.websocket_handover)
    };
    assert_eq!(parse("websocket_handover"), Ok(true));
    assert_eq!(parse("log text"), Ok(false));
    assert!(
        parse("websocket_handover on")
            .unwrap_err()
            .to_string()
            .contains("\"websocket_handover\" takes no arguments")
    );
}

#[test]
fn header_case_option() {
    let parse = |option: &str| {
        Config::parse(&format!("{{\n {option}\n}}\n:8080 {{\n file_server\n}}\n"))
            .map(|c| c.global.keep_header_case)
    };
    assert_eq!(parse("header_case preserve"), Ok(true));
    assert_eq!(parse("log text"), Ok(false));
    for wrong in [
        "header_case",
        "header_case lower",
        "header_case preserve preserve",
    ] {
        let said = parse(wrong).unwrap_err().to_string();
        assert!(
            said.contains("usage: header_case preserve"),
            "{wrong}: {said}"
        );
    }
}

#[test]
fn http3_option() {
    let parse = |option: &str| {
        Config::parse(&format!("{{\n {option}\n}}\n:8080 {{\n file_server\n}}\n"))
            .map(|c| c.global.http3)
    };
    assert_eq!(parse("http3"), Ok(true));
    assert_eq!(parse("log text"), Ok(false));
    assert!(
        parse("http3 on")
            .unwrap_err()
            .to_string()
            .contains("\"http3\" takes no arguments")
    );
}

#[test]
fn rate_limits() {
    let c = ok(
        ":80 {\n @writes method POST\n rate_limit 100/min\n rate_limit /login 5/s count\n rate_limit @writes 1000/h\n exempt private_ranges 203.0.113.7\n file_server\n}\n",
    );
    let site = &c.sites[0];
    // Most specific first, like routes.
    let rules: Vec<_> = site
        .rate_limits
        .iter()
        .map(|r| (r.text.as_str(), r.limit, r.window, r.count))
        .collect();
    assert_eq!(
        rules,
        [
            ("rate_limit /login 5/s count", 5, 1, true),
            ("rate_limit @writes 1000/h", 1000, 3600, false),
            ("rate_limit 100/min", 100, 60, false),
        ]
    );
    assert_eq!(site.rate_limits[1].when.methods, ["POST"]);
    assert_eq!(site.exempt.len(), 7);
    assert!(site.ban.is_none());

    let site = |directives: &str| err(&format!(":80 {{\n{directives}\n file_server\n}}\n"));
    assert!(site(" rate_limit").starts_with(
        "2:2: usage: rate_limit [matcher] <number>/<s | min | h> [per <client | subnet | fingerprint | asn | country>...] [under_attack] [delay <time> | count]"
    ));
    assert!(site(" rate_limit 5/min 6/min").starts_with("2:2: usage: rate_limit"));
    // What it refuses can be held for a while first: at the end, after
    // what the limit is for, and for a tenth of a second to ten.
    for (wrong, said) in [
        (
            " rate_limit 5/min delay 50ms",
            "2:25: \"50ms\" is no time to hold a request for (expected 100ms to 10s, such as 2s)",
        ),
        (
            " rate_limit 5/min delay 11s",
            "2:25: \"11s\" is no time to hold a request for (expected 100ms to 10s, such as 2s)",
        ),
        (
            " rate_limit 5/min delay soon",
            "2:25: \"soon\" is no time to hold a request for (expected 100ms to 10s, such as 2s)",
        ),
        (
            " rate_limit 5/min delay 2s count",
            "2:19: a limit that only counts refuses nothing, and holds nothing: leave out \"delay\" or \"count\"",
        ),
    ] {
        assert_eq!(site(wrong), said, "{wrong}");
    }
    let held = |rule: &str| {
        let c = ok(&format!(
            ":80 {{\n{rule}\n reverse_proxy :3000 {{\n  max_requests 8\n }}\n}}\n"
        ));
        let rule = &c.sites[0].rate_limits[0];
        (rule.delay.map(|held| held.as_millis()), rule.attack)
    };
    assert_eq!(held(" rate_limit 5/min"), (None, false));
    assert_eq!(
        held(" rate_limit /login 5/min delay 500ms"),
        (Some(500), false)
    );
    assert_eq!(held(" rate_limit 5/min delay 100ms"), (Some(100), false));
    assert_eq!(held(" rate_limit 5/min delay 10s"), (Some(10_000), false));
    assert_eq!(
        held(" rate_limit 20/s per fingerprint under_attack delay 2s"),
        (Some(2000), true)
    );
    for wrong in [
        " rate_limit 5/min delay",
        " rate_limit delay 2s 5/min",
        " rate_limit 5/min delay 2s under_attack",
        " rate_limit 5/min delay 2s per subnet",
    ] {
        assert!(site(wrong).starts_with("2:2: usage: rate_limit"), "{wrong}");
    }
    // What it counts by: the client, unless it says otherwise.
    let per = |directive: &str| {
        let config = ok(&format!(":80 {{\n{directive}\n file_server\n}}\n"));
        let rule = &config.sites[0].rate_limits[0];
        (rule.per.clone(), rule.count, rule.text.clone())
    };
    assert_eq!(per(" rate_limit 5/min").0, []);
    assert_eq!(per(" rate_limit 5/min per client").0, []);
    assert_eq!(
        per(" rate_limit /login 300/min per subnet count"),
        (
            vec![Per::Subnet],
            true,
            "rate_limit /login 300/min per subnet count".to_string()
        )
    );
    assert!(site(" rate_limit 5/min per").starts_with("2:2: usage: rate_limit"));
    assert!(site(" rate_limit 5/min by subnet").starts_with("2:2: usage: rate_limit"));
    assert_eq!(
        site(" rate_limit 5/min per site"),
        "2:23: \"site\" is nothing a rate limit counts by (expected client, subnet, fingerprint, asn or country)"
    );
    assert_eq!(
        site(" rate_limit 5/min per subnet subnet"),
        "2:30: \"subnet\" is said twice"
    );
    assert!(
        site(" rate_limit 5/min per subnet client")
            .starts_with("2:19: \"client\" tells requests apart further than \"subnet\"")
    );
    // The kind of program a client is, by itself or at an address or a
    // part of the net, in whatever order it is said.
    assert_eq!(
        per(" rate_limit 5/min per fingerprint").0,
        [Per::Fingerprint]
    );
    assert_eq!(
        per(" rate_limit 5/min per fingerprint subnet").0,
        [Per::Subnet, Per::Fingerprint]
    );
    assert_eq!(
        per(" rate_limit 5/min per subnet fingerprint").0,
        [Per::Subnet, Per::Fingerprint]
    );
    assert_eq!(
        per(" rate_limit 5/min per fingerprint client").0,
        [Per::Client, Per::Fingerprint]
    );
    assert_eq!(
        site(" rate_limit 5/min per fingerprint fingerprint"),
        "2:35: \"fingerprint\" is said twice"
    );
    assert!(
        site(" rate_limit 5/min per client fingerprint subnet")
            .starts_with("2:19: \"client\" tells requests apart further than \"subnet\"")
    );
    // Where the address is from, with the rest in the order they are kept
    // in.
    assert_eq!(
        per(" rate_limit 5/min per country asn fingerprint").0,
        [Per::Fingerprint, Per::Asn, Per::Country]
    );
    assert_eq!(per(" rate_limit 5/min per asn").0, [Per::Asn]);
    let named = ok(
        "{\n geoip /var/lib/geo/asn.mmdb \"/var/lib/geo/the country.mmdb\"\n}\n:80 {\n file_server\n}\n",
    );
    assert_eq!(
        named.global.geoip,
        [
            PathBuf::from("/var/lib/geo/asn.mmdb"),
            PathBuf::from("/var/lib/geo/the country.mmdb")
        ]
    );
    assert_eq!(
        err("{\n geoip\n}\n:80 {\n file_server\n}\n"),
        "2:2: usage: geoip <file>..."
    );
    assert_eq!(
        err("{\n geoip a.mmdb b.mmdb a.mmdb\n}\n:80 {\n file_server\n}\n"),
        "2:22: \"a.mmdb\" is named twice"
    );
    // A client and a subnet are in one network and one country.
    for narrow in ["client", "subnet"] {
        for wide in ["asn", "country"] {
            assert!(
                site(&format!(" rate_limit 5/min per {wide} {narrow}")).starts_with(
                    "2:19: a client or a subnet is in one network and one country: \"asn\" and \"country\" tell nothing more apart, leave them out"
                ),
                "{narrow} {wide}"
            );
        }
    }
    // What a limit counts by is one way to say it: these two are the same
    // rule.
    assert_eq!(
        site(" rate_limit 5/min per subnet fingerprint\n rate_limit 6/min per fingerprint subnet"),
        "3:2: another rate_limit in this site already covers the same requests"
    );
    // Two limits for the same requests count by different things, or one
    // of them is in the way.
    let two = ok(":80 {\n rate_limit 5/min\n rate_limit 300/min per subnet\n file_server\n}\n");
    assert_eq!(two.sites[0].rate_limits.len(), 2);
    assert_eq!(
        site(" rate_limit 5/min\n rate_limit 6/min per client"),
        "3:2: another rate_limit in this site already covers the same requests"
    );
    for bad in ["100", "0/min", "x/min", "5/day", "-5/min", "+5/min", "5/"] {
        assert!(
            site(&format!(" rate_limit {bad}"))
                .starts_with(&format!("2:13: invalid rate \"{bad}\"")),
            "{bad}"
        );
    }
    assert_eq!(
        site(" rate_limit 5/min\n rate_limit * 6/min"),
        "3:2: another rate_limit in this site already covers the same requests"
    );
    assert!(site(" rate_limit 5/min {\n }").contains("block"));
    assert_eq!(
        site(" exempt 10.0.0.0/8"),
        "2:2: \"exempt\" has no effect: this site has no rate_limit, no ban, no protect, no max_requests and no \"under_attack on\""
    );
    // With a queue it has one: an exempt client waits ahead of the others.
    ok(":80 {\n exempt 10.0.0.0/8\n reverse_proxy :9000 {\n  max_requests 4\n }\n}\n");
    // And where the site is said to be under attack: it is given no task.
    ok("https://a.test {\n exempt 10.0.0.0/8\n under_attack on\n reverse_proxy :3000\n}\n");
    assert!(site(" exempt 10.0.0.0/8\n under_attack auto").contains("has no effect"));
    assert!(site(" rate_limit 5/min\n exempt").starts_with("3:2: usage: exempt"));
    assert!(
        site(" rate_limit 5/min\n exempt nowhere").starts_with("3:9: invalid address \"nowhere\"")
    );
}

/// A limit for the time of an attack: the word at its end, before
/// `count`, at a site that can be under attack.
#[test]
fn rate_limits_under_attack() {
    let c = ok(
        ":80 {\n rate_limit 100/min\n rate_limit 20/s per fingerprint under_attack\n rate_limit /search 5/s under_attack count\n reverse_proxy :3000 {\n  max_requests 8\n }\n}\n",
    );
    let rules: Vec<_> = (c.sites[0].rate_limits.iter())
        .map(|r| (r.text.as_str(), r.limit, r.attack, r.count))
        .collect();
    assert_eq!(
        rules,
        [
            ("rate_limit /search 5/s under_attack count", 5, true, true),
            ("rate_limit 100/min", 100, false, false),
            (
                "rate_limit 20/s per fingerprint under_attack",
                20,
                true,
                false
            ),
        ]
    );
    assert_eq!(c.sites[0].rate_limits[2].per, [Per::Fingerprint]);
    // The same requests may have a limit for every day and one for that
    // time.
    ok(
        ":80 {\n under_attack on\n rate_limit 100/min\n rate_limit 10/min under_attack\n file_server\n}\n",
    );
    assert_eq!(
        err(
            ":80 {\n under_attack on\n rate_limit 20/min under_attack\n rate_limit 10/min under_attack\n file_server\n}\n"
        ),
        "4:2: another rate_limit in this site already covers the same requests"
    );
    // The word has its place, and is no part of what a limit counts by.
    for (bad, at) in [
        (
            " rate_limit 10/s count under_attack",
            "2:2: usage: rate_limit",
        ),
        (" rate_limit under_attack 10/s", "2:2: usage: rate_limit"),
        (
            " rate_limit 10/s per under_attack",
            "2:2: usage: rate_limit",
        ),
        (
            " rate_limit 10/s under_attack per subnet",
            "2:2: usage: rate_limit",
        ),
    ] {
        let error = err(&format!(
            ":80 {{\n{bad}\n reverse_proxy :3000 {{\n  max_requests 8\n }}\n}}\n"
        ));
        assert!(error.starts_with(at), "{bad}: {error}");
    }
    // A site that is never under attack has no use for one.
    assert_eq!(
        err(":80 {\n rate_limit 10/s under_attack\n reverse_proxy :3000\n}\n"),
        "2:2: a rate_limit for \"under_attack\" has no effect: this site is never under attack, since it has no max_requests to tell an attack by, and does not say \"under_attack on\""
    );
    assert_eq!(
        err(
            ":80 {\n under_attack off\n rate_limit 10/s under_attack\n reverse_proxy :3000 {\n  max_requests 8\n }\n}\n"
        ),
        "3:2: a rate_limit for \"under_attack\" has no effect: this site is never under attack, since it says \"under_attack off\""
    );
}

#[test]
fn under_attack() {
    let said = |directive: &str| {
        ok(&format!(
            "https://a.test {{\n{directive} reverse_proxy :3000\n}}\n"
        ))
        .sites[0]
            .under_attack
    };
    assert_eq!(said(""), UnderAttack::Auto);
    assert_eq!(said(" under_attack\n"), UnderAttack::Auto);
    assert_eq!(said(" under_attack auto\n"), UnderAttack::Auto);
    assert_eq!(said(" under_attack on\n"), UnderAttack::On);
    assert_eq!(said(" under_attack off\n"), UnderAttack::Off);
    let site = |body: &str| {
        err(&format!(
            "https://a.test {{\n{body}\n reverse_proxy :3000\n}}\n"
        ))
    };
    for (bad, at) in [
        (" under_attack yes", "2:15"),
        (" under_attack on off", "2:18"),
        (" under_attack on {\n }", "2:"),
    ] {
        let error = site(bad);
        assert!(error.starts_with(at), "{bad}: {error}");
    }
    assert_eq!(
        site(" under_attack on\n under_attack off"),
        "3:2: \"under_attack\" is set twice"
    );
    // A person says so of a site that can give the task: one over HTTPS,
    // with something to keep requests from. Left to the queue or said
    // never, it is said of any site.
    assert_eq!(
        err("http://a.test {\n under_attack on\n reverse_proxy :3000\n}\n"),
        "2:2: \"under_attack on\" needs HTTPS, and every address of this site is http://"
    );
    assert_eq!(
        err("https://a.test {\n under_attack on\n file_server\n}\n"),
        "2:2: \"under_attack on\" has no effect: this site has no reverse_proxy"
    );
    // Or of one that has limits for that time, which need neither.
    for site in ["http://a.test", "https://a.test"] {
        let c = ok(&format!(
            "{site} {{\n under_attack on\n rate_limit 10/s under_attack\n file_server\n}}\n"
        ));
        assert_eq!(c.sites[0].under_attack, UnderAttack::On);
    }
    ok("https://a.test, http://a.test {\n under_attack on\n reverse_proxy :3000\n}\n");
    ok("http://a.test {\n under_attack off\n file_server\n}\n");
    ok(":80 {\n under_attack auto\n file_server\n}\n");
}

#[test]
fn bans() {
    let ban = |directive: &str| {
        ok(&format!(":80 {{\n{directive}\n file_server\n}}\n")).sites[0]
            .ban
            .clone()
            .unwrap()
    };
    let b = ban(" ban for 15m after 10 failures");
    assert_eq!(
        (b.failures, b.window, b.duration, b.count),
        (10, 600, 900, false)
    );
    // Every ban is as long as the first, unless the rule says otherwise.
    assert_eq!(b.longest, 900);
    assert_eq!(b.statuses, [401, 403]);
    assert_eq!(b.text, "ban for 15m after 10 failures");
    let b = ban(" ban for 1h after 3 failures in 5m count {\n  status 401 403 404\n }");
    assert_eq!(
        (b.failures, b.window, b.duration, b.count),
        (3, 300, 3600, true)
    );
    assert_eq!(b.statuses, [401, 403, 404]);
    // A browser at a banned address may show it is not the one banned,
    // unless the rule says it may not.
    assert!(ban(" ban for 15m after 10 failures").challenge);
    assert!(!ban(" ban for 15m after 10 failures {\n  challenge off\n }").challenge);
    assert!(ban(" ban for 15m after 10 failures {\n  challenge on\n }").challenge);
    let b = ban(" ban for 10m doubling up to 1d after 3 failures");
    assert_eq!(
        (b.failures, b.window, b.duration, b.longest, b.count),
        (3, 600, 600, 86400, false)
    );
    assert_eq!(b.text, "ban for 10m doubling up to 1d after 3 failures");
    let b = ban(" ban for 30s doubling up to 1h after 5 failures in 2m count");
    assert_eq!(
        (b.failures, b.window, b.duration, b.longest, b.count),
        (5, 120, 30, 3600, true)
    );

    let site = |directives: &str| err(&format!(":80 {{\n{directives}\n file_server\n}}\n"));
    for bad in [
        " ban",
        " ban 10 failures 15m",
        " ban after 10 failures",
        " ban after 10 failures for 15m",
        " ban for 15m",
        " ban for 15m after 10 failures in",
        " ban for 15m after 10 failures for 5m",
        " ban for 15m after 10 errors",
        " ban /login for 15m after 10 failures",
        " ban for 15m doubling after 10 failures",
        " ban for 15m doubling up to after 10 failures",
        " ban for 15m up to 1d after 10 failures",
        " ban for 15m after 10 failures doubling up to 1d",
    ] {
        assert!(
            site(bad).starts_with(
                "2:2: usage: ban for <time> [doubling up to <time>] after <number> failures [in <time>] [count]"
            ),
            "{bad}"
        );
    }
    // The longest ban is longer than the first.
    for (bad, column) in [
        (" ban for 15m doubling up to 15m after 10 failures", 29),
        (" ban for 1h doubling up to 30m after 10 failures", 28),
    ] {
        assert!(
            site(bad).starts_with(&format!("2:{column}: \"doubling up to ")),
            "{bad}: {}",
            site(bad)
        );
    }
    assert_eq!(
        site(" ban for 15m doubling up to 10m after 10 failures"),
        "2:29: \"doubling up to 10m\" has to name a longer time than the ban itself, 15m"
    );
    assert!(
        site(" ban for 15m doubling up to never after 10 failures")
            .starts_with("2:29: invalid time \"never\"")
    );
    assert!(
        site(" ban for 15m after 0 failures").starts_with("2:20: invalid number of failures \"0\"")
    );
    assert!(site(" ban for soon after 10 failures").starts_with("2:10: invalid time \"soon\""));
    assert!(site(" ban for 0s after 10 failures").starts_with("2:10: invalid time \"0s\""));
    assert!(site(" ban for 15m after 10 failures in 1").starts_with("2:35: invalid time \"1\""));
    // A year at the most, each of the three, as any time: it is counted in
    // milliseconds, which have to fit, and for longer there is `deny`.
    let ok_site = |directives: &str| ok(&format!(":80 {{\n{directives}\n file_server\n}}\n"));
    let b = ok_site(" ban for 30d doubling up to 8760h after 3 failures in 365d");
    let b = b.sites[0].ban.as_ref().unwrap();
    assert_eq!(
        (b.duration, b.longest, b.window),
        (2_592_000, 31_536_000, 31_536_000)
    );
    for (bad, column) in [
        (" ban for 366d after 3 failures", 10),
        (
            " ban for 1h doubling up to 2305843009213693952s after 3 failures",
            28,
        ),
        (" ban for 15m after 3 failures in 2305843009213693952s", 34),
    ] {
        assert!(
            site(bad).starts_with(&format!("2:{column}: a time is a year at the most")),
            "{bad}: {}",
            site(bad)
        );
    }
    assert_eq!(
        site(" ban for 15m after 10 failures\n ban for 1h after 5 failures"),
        "3:2: \"ban\" is set twice"
    );
    assert!(
        site(" ban for 15m after 10 failures {\n  status 200\n }")
            .starts_with("3:10: invalid status \"200\"")
    );
    assert!(
        site(" ban for 15m after 10 failures {\n  status\n }")
            .starts_with("3:3: usage: status <code>...")
    );
    assert!(
        site(" ban for 15m after 10 failures {\n  codes 404\n }")
            .starts_with("3:3: unknown ban option \"codes\" (expected: status, challenge)")
    );
    for bad in ["challenge", "challenge yes", "challenge off on"] {
        assert!(
            site(&format!(" ban for 15m after 10 failures {{\n  {bad}\n }}"))
                .starts_with("3:3: usage: challenge on | off"),
            "{bad}"
        );
    }
}

#[test]
fn client_certs() {
    let certs = |directives: &str| {
        let text = format!("secure.test {{\n tls internal\n{directives}\n file_server\n}}\n");
        ok(&text).sites[0].client_certs.clone()
    };
    let files = |names: &[&str]| -> Vec<PathBuf> { names.iter().map(PathBuf::from).collect() };
    let rules = certs(" client_cert signed by /etc/porten/staff.pem");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].matcher, Matcher::Any);
    assert_eq!(rules[0].authorities, files(&["/etc/porten/staff.pem"]));
    assert!(rules[0].revoked.is_empty() && !rules[0].tell);
    // A path, several authorities, and lists of what they took back.
    let rules = certs(
        " client_cert /admin/* signed by staff.pem partners.pem {\n  revoked staff.crl\n  revoked a.crl b.crl\n  tell_upstream\n }\n client_cert /api/* signed by partners.pem",
    );
    assert_eq!(rules.len(), 2);
    assert!(rules[0].tell && !rules[1].tell);
    assert_eq!(rules[0].matcher, Matcher::Prefix("/admin/".into()));
    assert_eq!(rules[0].authorities, files(&["staff.pem", "partners.pem"]));
    assert_eq!(rules[0].revoked, files(&["staff.crl", "a.crl", "b.crl"]));
    assert_eq!(rules[1].matcher, Matcher::Prefix("/api/".into()));

    let site = |directives: &str| {
        err(&format!(
            "secure.test {{\n tls internal\n{directives}\n file_server\n}}\n"
        ))
    };
    // The file of an authority begins with a slash as often as a path
    // does: `signed by` is what tells the two apart.
    for bad in [
        " client_cert",
        " client_cert /etc/porten/staff.pem",
        " client_cert staff.pem",
        " client_cert signed by",
        " client_cert /admin/* signed by",
        " client_cert signed staff.pem",
    ] {
        assert!(
            site(bad).starts_with(
                "3:2: usage: client_cert [path matcher] signed by <authority file>..."
            ),
            "{bad}: {}",
            site(bad)
        );
    }
    assert!(
        site(" client_cert signed by staff.pem {\n  revoked\n }")
            .starts_with("4:3: usage: revoked <file>...")
    );
    assert!(
        site(" client_cert signed by staff.pem {\n  crl staff.crl\n }")
            .starts_with("4:3: unknown client_cert option \"crl\"")
    );
    assert_eq!(
        site(" client_cert signed by staff.pem {\n  tell_upstream always\n }"),
        "4:17: \"tell_upstream\" takes no arguments"
    );
    // A certificate is shown in a TLS handshake: a site that is served
    // without one cannot ask.
    assert_eq!(
        err("http://plain.test {\n client_cert signed by staff.pem\n file_server\n}\n"),
        "2:2: \"client_cert\" needs HTTPS, and this site is served over plain HTTP at plain.test:80"
    );
    assert!(
        err("secure.test, http://plain.test {\n tls internal\n client_cert signed by staff.pem\n file_server\n}\n")
            .starts_with("3:2: \"client_cert\" needs HTTPS")
    );
    assert!(
        err(":8080 {\n client_cert signed by staff.pem\n file_server\n}\n").starts_with(
            "2:2: \"client_cert\" needs HTTPS, and this site is served over plain HTTP at :8080"
        )
    );
}

#[test]
fn protects() {
    use crate::protect::{Action, Finding};
    let parsed = |directives: &str| {
        ok(&format!(":80 {{\n{directives}\n file_server\n}}\n")).sites[0].clone()
    };
    // On its own it needs nothing, and brings a ban that only counts what
    // it finds.
    let site = parsed(" protect");
    assert_eq!(
        site.protect,
        [Protect {
            matcher: Matcher::Any,
            when: When::default(),
            mode: None,
            findings: vec![],
            body: None,
            headers: None,
        }]
    );
    let ban = site.ban.unwrap();
    assert_eq!(
        (ban.failures, ban.window, ban.duration, ban.count),
        (10, 600, 900, false)
    );
    assert_eq!(ban.text, "ban for 15m after 10 failures");
    assert!(ban.statuses.is_empty());
    // A ban of the site's own is left as it is.
    let site = parsed(" protect count\n ban for 1h after 3 failures");
    assert_eq!(site.protect[0].mode, Some(ProtectMode::Count));
    assert_eq!(site.ban.unwrap().statuses, [401, 403]);
    assert!(parsed(" protect off").ban.is_none());
    // Bodies are read where a line says so.
    let site =
        parsed(" protect {\n  body on\n  large_body refuse\n }\n protect /cms/* {\n  body off\n }");
    assert_eq!(
        (site.protect[0].body, site.protect[1].body),
        (Some(true), Some(false))
    );
    assert_eq!(
        site.protect[0].findings,
        [(Finding::LargeBody, Action::Refuse)]
    );
    // Headers are looked at unless a line says otherwise.
    let site = parsed(" protect\n protect /pma/* {\n  headers off\n }");
    assert_eq!(
        (site.protect[0].headers, site.protect[1].headers),
        (None, Some(false))
    );
    assert_eq!(
        parsed(" protect /login strict").protect[0].mode,
        Some(ProtectMode::Strict)
    );
    // exempt has something to apply to.
    assert_eq!(parsed(" protect\n exempt 10.0.0.0/8").exempt.len(), 1);

    // Lines are kept least specific first, whatever the order they are in.
    let site = parsed(
        " @posts method POST\n protect /uploads/* off\n protect /login on\n protect @posts {\n  long_uri refuse\n  probing off\n }\n protect count {\n  scanner_path strike\n }",
    );
    let lines: Vec<_> = site
        .protect
        .iter()
        .map(|p| (p.matcher.clone(), p.when.is_empty(), p.mode))
        .collect();
    assert_eq!(
        lines,
        [
            (Matcher::Any, true, Some(ProtectMode::Count)),
            (Matcher::Any, false, None),
            (
                Matcher::Prefix("/uploads/".into()),
                true,
                Some(ProtectMode::Off)
            ),
            (Matcher::Exact("/login".into()), true, Some(ProtectMode::On)),
        ]
    );
    assert_eq!(
        site.protect[0].findings,
        [(Finding::ScannerPath, Action::Strike)]
    );
    assert_eq!(
        site.protect[1].findings,
        [
            (Finding::LongUri, Action::Refuse),
            (Finding::Probing, Action::Off)
        ]
    );

    let site = |directives: &str| err(&format!(":80 {{\n{directives}\n file_server\n}}\n"));
    for bad in [" protect hard", " protect count off", " protect /x on now"] {
        assert!(
            site(bad).starts_with(
                "2:2: usage: protect [matcher] [on | strict | count | off], and in a block"
            ),
            "{bad}"
        );
    }
    assert_eq!(
        site(" protect\n protect * count"),
        "3:2: another protect in this site already covers the same requests"
    );
    assert_eq!(
        site(" protect {\n  sql refuse\n }"),
        "3:3: unknown finding \"sql\" (known: path_traversal, null_byte, scanner_path, sql_injection, xss, probing, long_uri, large_body, odd_encoding, content_type, file_inclusion, command_injection, exploit)"
    );
    assert_eq!(
        site(" protect {\n  long_uri\n }"),
        "3:3: usage: long_uri <refuse | strike | log | off>"
    );
    assert_eq!(
        site(" protect {\n  long_uri block\n }"),
        "3:12: invalid action \"block\" (expected refuse, strike, log or off)"
    );
    assert!(
        site(" protect {\n  probing refuse\n }")
            .starts_with("3:11: \"probing\" is known only once the request is answered")
    );
    assert_eq!(
        site(" protect {\n  long_uri off\n  long_uri log\n }"),
        "4:3: \"long_uri\" is set twice"
    );
    assert!(
        site(" protect off {\n  long_uri off\n }")
            .starts_with("3:3: \"protect off\" looks for nothing")
    );
    assert!(site(" protect {\n  long_uri off {\n  }\n }").contains("block"));
    for bad in ["body", "body yes", "body on off"] {
        assert!(
            site(&format!(" protect {{\n  {bad}\n }}")).starts_with("3:3: usage: body <on | off>"),
            "{bad}"
        );
    }
    assert_eq!(
        site(" protect {\n  body on\n  body off\n }"),
        "4:3: \"body\" is set twice"
    );
    for bad in ["headers", "headers yes", "headers on off"] {
        assert!(
            site(&format!(" protect {{\n  {bad}\n }}"))
                .starts_with("3:3: usage: headers <on | off>"),
            "{bad}"
        );
    }
    assert_eq!(
        site(" protect {\n  headers on\n  headers off\n }"),
        "4:3: \"headers\" is set twice"
    );
}

#[test]
fn request_limits() {
    let limit = |options: &str| {
        let c = ok(&format!(
            ":80 {{\n reverse_proxy :1 :2 {{\n{options} }}\n}}"
        ));
        match &c.sites[0].routes[0].handler {
            Handler::Proxy(p) => p.limit,
            _ => panic!(),
        }
    };
    assert_eq!(limit(""), None);
    // The rest wait: for half a minute, and a hundred for every request
    // that can be in progress, unless the route says.
    // And an upstream that is new takes ten seconds to get its full share.
    let of = |each, wait, waiting| {
        Some(Limit {
            each,
            wait,
            waiting,
            slow_start: 10,
        })
    };
    assert_eq!(limit("  max_requests 50\n"), of(50, 30, 10_000));
    assert_eq!(
        limit("  max_requests 50\n  queue 2m\n"),
        of(50, 120, 10_000)
    );
    assert_eq!(limit("  queue 10s 200\n  max_requests 5\n"), of(5, 10, 200));
    assert_eq!(limit("  max_requests 5\n  queue off\n"), of(5, 0, 0));
    let slow = |options: &str| limit(options).unwrap().slow_start;
    assert_eq!(slow("  max_requests 5\n  slow_start 1m\n"), 60);
    assert_eq!(slow("  slow_start off\n  max_requests 5\n"), 0);

    let bad = |options: &str| err(&format!(":80 {{\n reverse_proxy :1 {{\n{options} }}\n}}"));
    assert_eq!(
        bad("  max_requests 0\n"),
        "3:16: invalid max_requests \"0\" (expected a number above 0)"
    );
    assert_eq!(
        bad("  max_requests many\n"),
        "3:16: invalid max_requests \"many\" (expected a number above 0)"
    );
    assert_eq!(
        bad("  max_requests 5\n  max_requests 6\n"),
        "4:3: \"max_requests\" is set twice"
    );
    assert_eq!(
        bad("  queue 30s\n"),
        "2:2: \"queue\" needs \"max_requests\": without a limit nothing ever waits"
    );
    assert_eq!(
        bad("  slow_start 30s\n"),
        "2:2: \"slow_start\" needs \"max_requests\": it is that limit an upstream grows into"
    );
    assert_eq!(
        bad("  max_requests 5\n  slow_start fast\n"),
        "4:14: invalid time \"fast\" (expected a length such as 30s, 15m or 1h)"
    );
    assert_eq!(
        bad("  max_requests 5\n  slow_start 5s\n  slow_start 6s\n"),
        "5:3: \"slow_start\" is set twice"
    );
    assert_eq!(
        bad("  max_requests 5\n  queue\n"),
        "4:3: usage: queue <time> [<most waiting>], or queue off"
    );
    assert_eq!(
        bad("  max_requests 5\n  queue soon\n"),
        "4:9: invalid time \"soon\" (expected a length such as 30s, 15m or 1h)"
    );
    assert_eq!(
        bad("  max_requests 5\n  queue 30s lots\n"),
        "4:13: invalid number of waiting requests \"lots\""
    );
    // Times are counted in milliseconds, which have to fit.
    assert_eq!(
        bad("  max_requests 5\n  queue 2305843009213693952s\n"),
        "4:9: a time is a year at the most, not 2305843009213693952s"
    );
    assert_eq!(
        bad("  max_requests 5\n  slow_start 366d\n"),
        "4:14: a time is a year at the most, not 366d"
    );
    assert_eq!(
        slow("  max_requests 5\n  slow_start 365d\n"),
        365 * 24 * 3600
    );
}

#[test]
fn replicas() {
    let global = |line: &str| format!("{{\n{line}\n}}\n:80 {{\n file_server\n}}\n");
    let c = ok(&global(
        " replicas 9181 porten-replicas 10.0.0.7:9000 [::1]",
    ));
    let found = c.global.replicas.clone().unwrap();
    assert_eq!((found.listen, found.port), (None, 9181));
    assert_eq!(
        found.peers,
        [
            ("porten-replicas".to_string(), 9181),
            ("10.0.0.7".to_string(), 9000),
            ("::1".to_string(), 9181)
        ]
    );
    // Each replica makes its own certificate unless they are given theirs.
    assert_eq!(found.given, None);
    assert!(ok(&global("")).global.replicas.is_none());
    // On a machine with several addresses, the one to listen on.
    let on = |listen: &str| {
        let c = ok(&global(&format!(" replicas {listen} others")));
        let found = c.global.replicas.unwrap();
        (found.listen.map(|ip| ip.to_string()), found.port)
    };
    assert_eq!(on("10.0.0.5:9181"), (Some("10.0.0.5".to_string()), 9181));
    assert_eq!(on("[fd00::5]:9000"), (Some("fd00::5".to_string()), 9000));

    let given = |block: &str| global(&format!(" replicas 9181 others {{\n{block} }}"));
    let files = "  cert /pki/replica.pem\n  key /pki/replica-key.pem\n  ca /pki/ca.pem\n";
    let found = ok(&given(files)).global.replicas.unwrap().given.unwrap();
    assert_eq!(found.cert, PathBuf::from("/pki/replica.pem"));
    assert_eq!(found.key, PathBuf::from("/pki/replica-key.pem"));
    assert_eq!(found.ca, PathBuf::from("/pki/ca.pem"));
    // The name their certificates are for, unless another is given.
    assert_eq!(found.name, "porten-replica");
    let named = ok(&given(&format!("{files}  name Edge-Replica.internal\n")));
    let named = named.global.replicas.unwrap().given.unwrap();
    assert_eq!(named.name, "edge-replica.internal");

    assert!(
        err(&global(" replicas"))
            .starts_with("2:2: usage: replicas <[address:]port> <name or address")
    );
    assert!(err(&global(" replicas 9181")).starts_with("2:2: usage: replicas"));
    assert!(err(&global(" replicas others 9181")).starts_with("2:11: invalid port \"others\""));
    assert!(err(&global(" replicas 9181 :9182")).starts_with("2:16: invalid replica \":9182\""));
    assert!(err(&global(" replicas 9181 others:0")).starts_with("2:16: invalid port \"0\""));
    // All of the files or none: there is no half of proving who one is.
    for some in [
        "",
        "  cert a.pem\n",
        "  cert a.pem\n  key a-key.pem\n",
        "  ca ca.pem\n",
    ] {
        assert!(
            err(&given(some)).starts_with(
                "2:2: replicas that are given certificates need all of: cert <file>, key <file> and ca <file>"
            ),
            "{some}"
        );
    }
    assert!(err(&given("  cert\n")).starts_with("3:3: usage: cert <file>"));
    assert!(err(&given("  name\n")).starts_with("3:3: usage: name <the name"));
    assert!(
        err(&given(&format!("{files}  cert again.pem\n")))
            .starts_with("6:3: \"cert\" is set twice")
    );
    assert!(
        err(&given(&format!("{files}  name under_score\n")))
            .starts_with("6:8: invalid name \"under_score\"")
    );
    // A key that all replicas share is what this does without.
    assert!(err(&given("  key\n  secret x\n")).starts_with("3:3: usage: key <file>"));
    assert!(
        err(&given("  secret x\n"))
            .starts_with("3:3: unknown replicas option \"secret\" (expected: cert, key, ca, name)")
    );
    // Changing any of it needs a restart, like the other ports.
    assert_ne!(
        ok(&global(" replicas 9181 others")).global.replicas,
        ok(&global(" replicas 9182 others")).global.replicas
    );
}

#[test]
fn a_config_cannot_take_the_proxy_down() {
    // Blocks inside blocks: a mistake to report, however many there are.
    let nested = |depth: usize| format!("a.test {{\n{}", " x {\n".repeat(depth));
    assert!(err(&nested(3)).contains("is never closed"));
    assert!(err(&nested(40)).contains("blocks are nested more than 16 deep"));
    assert!(err(&nested(200_000)).contains("blocks are nested more than 16 deep"));
    // An argument of a snippet whose number is beyond counting.
    // The largest number there is, on 32 and on 64 bits, and one beyond it.
    let most = usize::MAX;
    for number in [most.to_string(), "18446744073709551616".into()] {
        let snippet = format!(
            "(s) {{\n header X {{args[{number}]}}\n}}\na.test {{\n import s\n reverse_proxy :1\n}}\n"
        );
        let said = err(&snippet);
        assert!(
            said.contains(&format!("takes {most} argument(s), but 0 given")),
            "{said}"
        );
    }
}

#[test]
fn a_token_in_the_place_of_a_name_is_not_repeated() {
    // The provider's name was forgotten: what stands first is the token.
    let token = "dQw4w9WgXcQ_r7T-0123456789abcdefABCDEF";
    let said = err(&format!("{{\n acme_dns {token}\n}}\n{}", site("a.test")));
    assert!(!said.contains(token) && !said.contains("dQw4"), "{said}");
    assert!(said.contains("is not a DNS provider"), "{said}");
}

#[test]
fn a_port_that_passes_on_what_connects_to_it() {
    let c = ok("tcp://:5432 {\n reverse_proxy 10.0.0.1:5432 db.internal:5433\n}\n");
    assert!(c.sites.is_empty() && c.listeners().is_empty());
    assert_eq!(c.tcp_ports().into_iter().collect::<Vec<_>>(), [5432]);
    let site = &c.ports[0];
    assert_eq!(site.name(), "tcp://:5432");
    let upstreams: Vec<String> = (site.proxy.upstreams.iter())
        .map(ToString::to_string)
        .collect();
    assert_eq!(upstreams, ["10.0.0.1:5432", "db.internal:5433"]);
    // Ten minutes of nothing said, each upstream in turn, anyone admitted.
    assert_eq!(site.proxy.timeout, 600);
    assert_eq!(site.proxy.balance, Balance::RoundRobin);
    assert!(site.admits("203.0.113.9".parse().ok()) && site.admits(None));

    let c = ok(
        "tcp://:5432, tcp://*:5433 {\n reverse_proxy :9000 {\n  timeout 30\n  balance least_conn\n }\n \
         allow 10.0.0.0/8 192.0.2.7\n deny 10.6.6.6\n}\n\
         :8080 {\n file_server\n}\n",
    );
    assert_eq!(c.tcp_ports().into_iter().collect::<Vec<_>>(), [5432, 5433]);
    assert_eq!(c.listeners().into_keys().collect::<Vec<_>>(), [8080]);
    let site = &c.ports[0];
    assert_eq!(site.proxy.upstreams[0].to_string(), "127.0.0.1:9000");
    assert_eq!(
        (site.proxy.timeout, site.proxy.balance.clone()),
        (30, Balance::LeastConn)
    );
    let admits = |ip: &str| site.admits(ip.parse().ok());
    assert!(admits("10.1.2.3") && admits("192.0.2.7"));
    assert!(!admits("10.6.6.6") && !admits("203.0.113.9") && !site.admits(None));
    // One with no address, its connection reset before it was asked, may
    // be the one denied.
    let c = ok("tcp://:5432 {\n reverse_proxy :9000\n deny 10.6.6.6\n}\n");
    assert!(c.ports[0].admits("10.1.2.3".parse().ok()) && !c.ports[0].admits(None));
}

#[test]
fn what_a_port_cannot_be_or_say() {
    let port = |inside: &str| format!("tcp://:5432 {{\n{inside}\n}}\n");
    for (src, expect) in [
        // An address is a port and nothing else.
        (
            "tcp://:0 {\n reverse_proxy :1\n}".to_string(),
            "invalid port",
        ),
        (
            "tcp://localhost {\n reverse_proxy :1\n}".to_string(),
            "is not a port to pass on",
        ),
        (
            "sctp://:53 {\n reverse_proxy :1\n}".to_string(),
            "unsupported scheme \"sctp://\"",
        ),
        // It shares a block with no site that speaks HTTP, and a port with
        // nothing.
        (
            "tcp://:5432, example.com {\n reverse_proxy :1\n}".to_string(),
            "\"example.com\" speaks HTTP and cannot share a block",
        ),
        (
            "example.com, tcp://:5432 {\n reverse_proxy :1\n}".to_string(),
            "\"example.com\" speaks HTTP and cannot share a block",
        ),
        (
            "tcp://:5432, tcp://:5432 {\n reverse_proxy :1\n}".to_string(),
            "is listed twice",
        ),
        (
            format!(
                "{}tcp://:5432 {{\n reverse_proxy :2\n}}",
                port(" reverse_proxy :1")
            ),
            "address \"tcp://:5432\" is already defined on line 1",
        ),
        (
            format!("{}:5432 {{\n file_server\n}}", port(" reverse_proxy :1")),
            "port 5432 is also where sites are served over HTTP",
        ),
        (
            format!("{{\n admin :5432\n}}\n{}", port(" reverse_proxy :1")),
            "admin port 5432 is also used by a site",
        ),
        // It has upstreams, each with a port, and nothing about requests.
        (port(""), "has no upstream: add reverse_proxy <host:port>"),
        (port(" reverse_proxy"), "usage: reverse_proxy <host:port>"),
        (
            port(" reverse_proxy db.internal"),
            "needs a port: host:port",
        ),
        (
            port(" reverse_proxy https://db.internal:5432"),
            "is not an upstream of a port: write host:port",
        ),
        (
            port(" reverse_proxy /api/* :1"),
            "is not an upstream of a port",
        ),
        (port(" reverse_proxy :1 :1"), "is listed twice"),
        (
            port(" reverse_proxy :1\n reverse_proxy :2"),
            "\"reverse_proxy\" is set twice",
        ),
        (
            port(" reverse_proxy :1 {\n  health_check /up\n }"),
            "\"health_check\" is not a reverse_proxy option of a port",
        ),
        (
            port(" reverse_proxy :1 {\n  balance fastest\n }"),
            "invalid balance method \"fastest\"",
        ),
        (
            port(" reverse_proxy :1 {\n  timeout 0\n }"),
            "invalid timeout",
        ),
        (
            port(" reverse_proxy :1\n compress"),
            "\"compress\" is not for a port that passes on what connects to it",
        ),
        (
            port(" reverse_proxy :1\n tls internal"),
            "\"tls\" is for a port with a name",
        ),
        (port(" reverse_proxy :1\n allow"), "usage: allow <address"),
        (port(" reverse_proxy :1\n deny nobody"), "nobody"),
    ] {
        let said = err(&src);
        assert!(
            said.contains(expect),
            "{src}\n  said: {said}\n  expected: {expect}"
        );
    }
}

#[test]
fn who_sends_a_proxy_header_and_who_is_sent_one() {
    let c = ok("{\n proxy_protocol 10.0.0.0/8 192.0.2.7\n}\n:8080 {\n file_server\n}\n");
    let listed = |ip: &str| {
        let ip = ip.parse().unwrap();
        c.global.proxy_protocol.iter().any(|net| net.contains(ip))
    };
    assert!(listed("10.1.2.3") && listed("192.0.2.7") && !listed("203.0.113.9"));
    assert!(
        ok(":8080 {\n file_server\n}\n")
            .global
            .proxy_protocol
            .is_empty()
    );

    use crate::proxy_protocol::Version;
    let port = |inside: &str| format!("tcp://:5432 {{\n{inside}\n}}\n");
    let c = ok(&port(" reverse_proxy :1"));
    assert!(c.ports[0].proxy_from.is_empty());
    assert_eq!(c.ports[0].proxy.proxy_protocol, None);
    let c = ok(&port(
        " proxy_protocol private_ranges\n reverse_proxy :1 {\n  proxy_protocol\n }",
    ));
    assert!(
        c.ports[0]
            .proxy_from
            .iter()
            .any(|net| net.contains("10.1.2.3".parse().unwrap()))
    );
    assert_eq!(c.ports[0].proxy.proxy_protocol, Some(Version::V2));
    for (word, version) in [("v1", Version::V1), ("v2", Version::V2)] {
        let c = ok(&port(&format!(
            " reverse_proxy :1 {{\n  proxy_protocol {word}\n }}"
        )));
        assert_eq!(c.ports[0].proxy.proxy_protocol, Some(version));
    }

    for (src, expect) in [
        (
            "{\n proxy_protocol\n}\n".to_string(),
            "usage: proxy_protocol <address | range | private_ranges>",
        ),
        ("{\n proxy_protocol on\n}\n".to_string(), "on"),
        (
            port(" reverse_proxy :1\n proxy_protocol"),
            "usage: proxy_protocol <address",
        ),
        (
            port(" reverse_proxy :1\n proxy_protocol 10.0.0.1\n proxy_protocol 10.0.0.2"),
            "\"proxy_protocol\" is set twice",
        ),
        (
            port(" reverse_proxy :1 {\n  proxy_protocol v3\n }"),
            "usage: proxy_protocol [v1 | v2]",
        ),
        (
            port(" reverse_proxy :1 {\n  proxy_protocol v1 v2\n }"),
            "usage: proxy_protocol [v1 | v2]",
        ),
        (
            port(" reverse_proxy :1 {\n  proxy_protocol\n  proxy_protocol v1\n }"),
            "\"proxy_protocol\" is set twice",
        ),
        // To a site's upstreams it is not sent: their connections are
        // used for one client after the other.
        (
            ":8080 {\n reverse_proxy :1 {\n  proxy_protocol\n }\n}\n".to_string(),
            "unknown reverse_proxy option \"proxy_protocol\"",
        ),
        (
            ":8080 {\n proxy_protocol 10.0.0.1\n file_server\n}\n".to_string(),
            "unknown directive \"proxy_protocol\"",
        ),
    ] {
        let said = err(&src);
        assert!(
            said.contains(expect),
            "{src}\n  said: {said}\n  expected: {expect}"
        );
    }
}

#[test]
fn a_port_that_passes_on_datagrams() {
    let c = ok("udp://:53 {\n reverse_proxy 10.0.0.9:53\n}\n");
    assert!(c.tcp_ports().is_empty() && c.listeners().is_empty());
    assert_eq!(c.udp_ports().into_iter().collect::<Vec<_>>(), [53]);
    let site = &c.ports[0];
    assert_eq!(site.name(), "udp://:53");
    // A minute of nothing sent, no count of answers, upstreams unchecked.
    assert_eq!((site.udp_quiet, site.responses), (60, None));
    assert!(site.proxy.unchecked);

    // Both ways on one port, and a UDP port beside it.
    let c = ok(
        "tcp://:53, udp://:53 udp://:5353 {\n reverse_proxy 10.0.0.9:53 {\n  timeout 5\n  responses 1\n  proxy_protocol\n }\n \
         proxy_protocol 10.0.0.1\n}\n",
    );
    let site = &c.ports[0];
    assert_eq!(site.name(), "tcp://:53");
    assert_eq!(
        site.listens,
        [(false, 53, None), (true, 53, None), (true, 5353, None)]
    );
    assert_eq!(
        (site.ports.as_slice(), site.udp_ports.as_slice()),
        (&[53][..], &[53, 5353][..])
    );
    // `timeout` is for both, and what takes connections is checked by one.
    assert_eq!(
        (site.proxy.timeout, site.udp_quiet, site.responses),
        (5, 5, Some(1))
    );
    assert!(!site.proxy.unchecked);
    // Without it, each has its own: ten minutes and one.
    let c = ok("tcp://:53, udp://:53 {\n reverse_proxy 10.0.0.9:53\n}\n");
    assert_eq!((c.ports[0].proxy.timeout, c.ports[0].udp_quiet), (600, 60));
    // The same number is two ports, one of each kind.
    ok(
        "tcp://:53 {\n reverse_proxy :1\n}\nudp://:53 {\n reverse_proxy :2\n}\n:8053 {\n file_server\n}\n",
    );
    ok(
        "{\n http_port 8053\n admin :53\n}\nudp://:53 {\n reverse_proxy :2\n}\nudp://:8053 {\n reverse_proxy :2\n}\n",
    );

    let port = |inside: &str| format!("udp://:53 {{\n{inside}\n}}\n");
    for (src, expect) in [
        (
            "udp://ns.example.com:53 {\n reverse_proxy :1\n}".to_string(),
            "names a host, and a udp:// address is a port: write udp://:53",
        ),
        (
            "udp://:53, udp://:53 {\n reverse_proxy :1\n}".to_string(),
            "is listed twice",
        ),
        (
            format!("{}udp://:53 {{\n reverse_proxy :2\n}}", port(" reverse_proxy :1")),
            "address \"udp://:53\" is already defined on line 1",
        ),
        (
            "{\n https_port 8443\n http3\n}\nhttps://localhost:8443 {\n file_server\n}\nudp://:8443 {\n reverse_proxy :1\n}\n"
                .to_string(),
            "UDP port 8443 is where the sites are served over HTTP/3",
        ),
        (
            port(" reverse_proxy :1 {\n  responses 0\n }"),
            "invalid responses \"0\"",
        ),
        (
            port(" reverse_proxy :1 {\n  responses 1\n  responses 2\n }"),
            "\"responses\" is set twice",
        ),
        (
            "tcp://:53 {\n reverse_proxy :1 {\n  responses 1\n }\n}".to_string(),
            "this site has no udp:// address",
        ),
        (
            port(" reverse_proxy :1 {\n  proxy_protocol v1\n }"),
            "version 1 of the PROXY protocol cannot say that a datagram is one",
        ),
        (
            port(" reverse_proxy :1\n proxy_protocol 10.0.0.1"),
            "this site has no tcp:// address: over UDP none is read",
        ),
    ] {
        let said = err(&src);
        assert!(said.contains(expect), "{src}\n  said: {said}\n  expected: {expect}");
    }
}

#[test]
fn a_port_shared_by_names() {
    // A public name gets a certificate by itself, like a site's, and the
    // HTTP port is opened for proving it.
    let c = ok("tcp://mqtt.example.com:8883 {\n reverse_proxy 10.0.0.5:1883\n}\n");
    let site = &c.ports[0];
    assert_eq!(site.name(), "tcp://mqtt.example.com:8883");
    assert_eq!(site.tls, Some(PortTls::Ended(TlsMode::Auto)));
    assert_eq!(c.acme_hosts(), ["mqtt.example.com"]);
    assert_eq!(c.tcp_ports().into_iter().collect::<Vec<_>>(), [8883]);
    assert_eq!(c.listeners().into_iter().collect::<Vec<_>>(), [(80, false)]);

    // Names share a port, each block with what it does with TLS. The
    // names of the blocks that end it are the ones with certificates.
    let c = ok(
        "tcp://A.internal:8883, tcp://*.b.internal:8883 {\n tls internal\n reverse_proxy :1\n}\n\
         tcp://c.internal:8883 {\n tls passthrough\n reverse_proxy :2\n}\n\
         tcp://d.internal:8883 {\n tls cert.pem key.pem\n reverse_proxy tls://up.internal:8883\n}\n",
    );
    assert_eq!(c.tcp_ports().into_iter().collect::<Vec<_>>(), [8883]);
    assert!(c.listeners().is_empty() && c.acme_hosts().is_empty());
    assert_eq!(c.ports[0].tls, Some(PortTls::Ended(TlsMode::Internal)));
    assert_eq!(c.ports[0].ports, [8883]);
    assert_eq!(c.ports[1].tls, Some(PortTls::Passthrough));
    assert!(matches!(
        c.ports[2].tls,
        Some(PortTls::Ended(TlsMode::Manual { .. }))
    ));
    let upstream = &c.ports[2].proxy.upstreams[0];
    assert_eq!(
        (upstream.host.as_str(), upstream.port, upstream.tls),
        ("up.internal", 8883, true)
    );
    let names: Vec<String> = c.tls_names().map(|(host, _)| host.to_string()).collect();
    assert_eq!(names, ["a.internal", "*.b.internal", "d.internal"]);
    // A port without names reaches its upstream over TLS too.
    let c = ok("tcp://:5432 {\n reverse_proxy tls://10.0.0.7:5432\n}\n");
    assert!(c.ports[0].tls.is_none() && c.ports[0].proxy.upstreams[0].tls);

    let named = |inside: &str| format!("tcp://a.internal:8883 {{\n{inside}\n}}\n");
    for (src, expect) in [
        (
            named(" reverse_proxy :1"),
            "cannot get an automatic certificate for every name of its block",
        ),
        (
            "tcp://*.example.com:8883 {\n reverse_proxy :1\n}".to_string(),
            "cannot get an automatic certificate",
        ),
        (
            "tcp://a.internal:8883, tcp://:8884 {\n tls internal\n reverse_proxy :1\n}".to_string(),
            "\"tcp://:8884\" has no name in a block whose other addresses have one",
        ),
        (
            "tcp://a.internal:8883, udp://:8883 {\n tls internal\n reverse_proxy :1\n}".to_string(),
            "\"udp://:8883\" has no name",
        ),
        (
            format!(
                "{}tcp://:8883 {{\n reverse_proxy :2\n}}",
                named(" tls internal\n reverse_proxy :1")
            ),
            "port 8883 is passed on whole on line 1 or shared by names, not both",
        ),
        (
            format!(
                "tcp://:8883 {{\n reverse_proxy :2\n}}\n{}",
                named(" tls internal\n reverse_proxy :1")
            ),
            "port 8883 is passed on whole on line 1 or shared by names, not both",
        ),
        (
            format!("{0}{0}", named(" tls internal\n reverse_proxy :1")),
            "address \"tcp://a.internal:8883\" is already defined on line 1",
        ),
        (
            named(" tls passthrough\n reverse_proxy tls://10.0.0.1:1"),
            "write its upstreams as host:port, without tls://",
        ),
        (
            named(" tls\n reverse_proxy :1"),
            "usage: tls passthrough | internal | <cert file> <key file>",
        ),
        (
            named(" tls off\n reverse_proxy :1"),
            "usage: tls passthrough",
        ),
        (
            named(" tls internal\n tls passthrough\n reverse_proxy :1"),
            "\"tls\" is set twice",
        ),
        (
            "tcp://bad..name:8883 {\n tls internal\n reverse_proxy :1\n}".to_string(),
            "invalid hostname \"bad..name\"",
        ),
        (
            "udp://:53 {\n reverse_proxy tls://10.0.0.9:853\n}".to_string(),
            "is reached over TLS, which datagrams are not sent in",
        ),
        (
            "tcp://:5432 {\n reverse_proxy tls://10.0.0.7\n}".to_string(),
            "needs a port: host:port",
        ),
    ] {
        let said = err(&src);
        assert!(
            said.contains(expect),
            "{src}\n  said: {said}\n  expected: {expect}"
        );
    }
}

#[test]
fn ports_kept_for_gateways() {
    let c = ok("{\n gateway\n gateway_ports 5432 53/udp 53/TCP\n}\n");
    assert_eq!(
        c.global.gateway_ports,
        [(false, 5432), (true, 53), (false, 53)]
    );
    // They are listened on with nothing behind them yet.
    assert_eq!(c.tcp_ports().into_iter().collect::<Vec<_>>(), [53, 5432]);
    assert_eq!(c.udp_ports().into_iter().collect::<Vec<_>>(), [53]);
    assert!(c.ports.is_empty());
    assert!(
        ok(":8080 {\n file_server\n}\n")
            .global
            .gateway_ports
            .is_empty()
    );
    for (src, expect) in [
        (
            "{\n gateway_ports\n}\n",
            "usage: gateway_ports <port>[/udp]...",
        ),
        (
            "{\n gateway_ports 53/sctp\n}\n",
            "is not a port of the Gateways",
        ),
        ("{\n gateway_ports 0\n}\n", "invalid port"),
        ("{\n gateway_ports 53 53\n}\n", "is listed twice"),
        (
            "{\n gateway\n http_port 8080\n gateway_ports 8080\n}\n",
            "port 8080 of gateway_ports is where sites are served over HTTP",
        ),
        (
            "{\n admin :9000\n gateway_ports 9000\n}\n:8080 {\n file_server\n}\n",
            "port 9000 of gateway_ports is the admin port",
        ),
    ] {
        let said = err(src);
        assert!(
            said.contains(expect),
            "{src}\n  said: {said}\n  expected: {expect}"
        );
    }
}

#[test]
fn protocols_by_alpn_on_a_port() {
    let c =
        ok("tcp://a.internal:8883 {\n tls internal\n alpn mqtt postgresql\n reverse_proxy :1\n}\n");
    assert_eq!(c.ports[0].alpn, ["mqtt", "postgresql"]);
    let c = ok("tcp://:5432 {\n alpn postgresql\n reverse_proxy tls://10.0.0.7:5432\n}\n");
    assert_eq!(c.ports[0].alpn, ["postgresql"]);
    assert!(
        ok("tcp://:5432 {\n reverse_proxy :1\n}\n").ports[0]
            .alpn
            .is_empty()
    );
    for (src, expect) in [
        (
            "tcp://:5432 {\n alpn postgresql\n reverse_proxy :1\n}\n",
            "\"alpn\" is for TLS that the proxy speaks, and here it speaks none",
        ),
        (
            "tcp://a.internal:8883 {\n tls passthrough\n alpn mqtt\n reverse_proxy :1\n}\n",
            "\"alpn\" is for TLS that the proxy speaks",
        ),
        (
            "udp://:53 {\n alpn dot\n reverse_proxy :1\n}\n",
            "\"alpn\" is for TLS that the proxy speaks",
        ),
        (
            "tcp://a.internal:8883 {\n tls internal\n alpn\n reverse_proxy :1\n}\n",
            "usage: alpn <protocol>...",
        ),
        (
            "tcp://a.internal:8883 {\n tls internal\n alpn a\n alpn b\n reverse_proxy :1\n}\n",
            "\"alpn\" is set twice",
        ),
    ] {
        let said = err(src);
        assert!(
            said.contains(expect),
            "{src}\n  said: {said}\n  expected: {expect}"
        );
    }
}

#[test]
fn a_port_refuses_whom_the_sites_have_banned() {
    let port = |inside: &str| format!("tcp://:5432 {{\n reverse_proxy :1\n{inside}\n}}\n");
    assert!(!ok(&port("")).ports[0].deny_banned);
    let c = ok(&port(" deny banned"));
    assert!(c.ports[0].deny_banned && c.ports[0].rules.is_empty());
    // With addresses on the same line, and on a port for datagrams.
    let c = ok(&port(" deny 10.6.6.6 banned\n allow 10.0.0.0/8"));
    assert!(c.ports[0].deny_banned);
    assert_eq!(c.ports[0].rules.len(), 2);
    assert!(!c.ports[0].admits("10.6.6.6".parse().ok()));
    assert!(ok("udp://:53 {\n reverse_proxy :1\n deny banned\n}\n").ports[0].deny_banned);
    let said = err(&port(" allow banned"));
    assert!(
        said.contains("\"banned\" is whom the sites of the proxy have banned"),
        "{said}"
    );
    // On a site that speaks HTTP it is no address: such a site has `ban`.
    let said = err(":8080 {\n deny banned\n file_server\n}\n");
    assert!(said.contains("banned"), "{said}");
}

#[test]
fn http2_towards_an_upstream() {
    let route = |src: &str| match &ok(src).sites[0].routes[0].handler {
        Handler::Proxy(p) => p.clone(),
        _ => panic!("no proxy route"),
    };
    // Written h2c://, an upstream speaks HTTP/2 without TLS; over TLS it
    // is offered unless the block says not to.
    let p =
        route(":8080 {\n reverse_proxy h2c://10.0.0.7:50051 h2c://grpc.internal 10.0.0.8:80\n}\n");
    let said: Vec<(bool, bool, u16)> = p.upstreams.iter().map(|u| (u.tls, u.h2c, u.port)).collect();
    assert_eq!(
        said,
        [(false, true, 50051), (false, true, 80), (false, false, 80)]
    );
    assert_eq!(p.upstreams[0].to_string(), "h2c://10.0.0.7:50051");
    assert!(!p.http2);
    let p = route(":8080 {\n reverse_proxy https://a.internal {\n  http2 on\n }\n}\n");
    assert!(p.http2 && p.upstreams[0].tls && !p.upstreams[0].h2c);
    assert!(!route(":8080 {\n reverse_proxy https://a.internal {\n  http2 off\n }\n}\n").http2);
    assert!(!route(":8080 {\n reverse_proxy https://a.internal\n}\n").http2);
    for (src, expect) in [
        (
            ":8080 {\n reverse_proxy h2c://10.0.0.7:50051 {\n  http2 off\n }\n}\n",
            "\"h2c://10.0.0.7:50051\" speaks HTTP/2 and nothing else",
        ),
        (
            ":8080 {\n reverse_proxy :1 {\n  http2 maybe\n }\n}\n",
            "invalid http2 \"maybe\" (expected on or off)",
        ),
        (
            ":8080 {\n reverse_proxy :1 {\n  http2\n }\n}\n",
            "usage: http2 <on | off>",
        ),
        (
            ":8080 {\n reverse_proxy :1 {\n  http2 on\n  http2 off\n }\n}\n",
            "\"http2\" is set twice",
        ),
        (
            ":8080 {\n reverse_proxy h2://10.0.0.7:50051\n}\n",
            "unsupported scheme \"h2://\" in upstream (use http://, https://, or h2c:// for HTTP/2 without TLS)",
        ),
        (
            "tcp://:5432 {\n reverse_proxy h2c://10.0.0.7:5432\n}\n",
            "is not an upstream of a port",
        ),
    ] {
        let said = err(src);
        assert!(
            said.contains(expect),
            "{src}\n  said: {said}\n  expected: {expect}"
        );
    }
}

#[test]
fn health_check_as_grpc_servers_are_asked() {
    let route = |src: &str| match &ok(src).sites[0].routes[0].handler {
        Handler::Proxy(p) => p.clone(),
        _ => panic!("no proxy route"),
    };
    let p = route(":8080 {\n reverse_proxy h2c://10.0.0.7:50051 {\n  health_check grpc\n }\n}\n");
    assert_eq!((p.health_grpc.as_deref(), p.health_check), (Some(""), None));
    let p = route(
        ":8080 {\n reverse_proxy https://grpc.internal {\n  health_check grpc my.package.Service\n }\n}\n",
    );
    assert_eq!(p.health_grpc.as_deref(), Some("my.package.Service"));
    let p = route(":8080 {\n reverse_proxy :1 {\n  health_check /grpc\n }\n}\n");
    assert_eq!(
        (p.health_grpc, p.health_check.as_deref()),
        (None, Some("/grpc"))
    );
    for (src, expect) in [
        (
            ":8080 {\n reverse_proxy 10.0.0.7:50051 {\n  health_check grpc\n }\n}\n",
            "\"health_check grpc\" asks over HTTP/2, which \"10.0.0.7:50051\" is not spoken to over: write it h2c://10.0.0.7:50051",
        ),
        (
            ":8080 {\n reverse_proxy h2c://a:1 {\n  health_check grpc a b\n }\n}\n",
            "usage: health_check grpc [<service>]",
        ),
        (
            ":8080 {\n reverse_proxy h2c://a:1 {\n  health_check grpc /a.B\n }\n}\n",
            "invalid service \"/a.B\"",
        ),
        (
            ":8080 {\n reverse_proxy h2c://a:1 {\n  health_check grpc\n  health_check /up\n }\n}\n",
            "\"health_check\" is set twice",
        ),
        (
            ":8080 {\n reverse_proxy h2c://a:1 {\n  health_check /up\n  health_check grpc\n }\n}\n",
            "\"health_check\" is set twice",
        ),
    ] {
        let said = err(src);
        assert!(
            said.contains(expect),
            "{src}\n  said: {said}\n  expected: {expect}"
        );
    }
}

fn proxy_of(src: &str) -> ProxyRoute {
    match &ok(src).sites[0].routes[0].handler {
        Handler::Proxy(proxy) => (**proxy).clone(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn tls_towards_the_upstreams_of_a_route() {
    let proxy = proxy_of(
        "a.internal {\n reverse_proxy https://10.0.0.5:8006 {\n  tls {\n   ca /etc/pve-root-ca.pem /etc/other.pem\n   client_cert /c.pem /k.pem\n   server_name PVE.home.arpa\n  }\n }\n}\n",
    );
    let tls = proxy.tls.unwrap();
    assert_eq!(
        tls.ca,
        [
            PathBuf::from("/etc/pve-root-ca.pem"),
            PathBuf::from("/etc/other.pem")
        ]
    );
    assert_eq!(
        tls.client_cert,
        Some((PathBuf::from("/c.pem"), PathBuf::from("/k.pem")))
    );
    assert_eq!(tls.server_name.as_deref(), Some("pve.home.arpa"));
    assert!(tls.verify);

    let proxy = proxy_of(
        "a.internal {\n reverse_proxy https://10.0.0.5 {\n  tls {\n   verify off\n   server_name 10.0.0.9\n  }\n }\n}\n",
    );
    let tls = proxy.tls.unwrap();
    assert!(!tls.verify);
    assert_eq!(tls.server_name.as_deref(), Some("10.0.0.9"));
    assert!(proxy_of(&site("a.internal")).tls.is_none());
    // A canary over TLS is spoken to with them as well.
    let proxy = proxy_of(
        "a.internal {\n reverse_proxy :3000 {\n  canary https://10.0.0.6 10%\n  tls {\n   verify off\n  }\n }\n}\n",
    );
    assert!(proxy.tls.is_some());
}

#[test]
fn tls_towards_upstreams_that_cannot_be() {
    let block = |inner: &str| {
        err(&format!(
            "a.internal {{\n reverse_proxy https://10.0.0.5 {{\n  tls {{\n{inner}\n  }}\n }}\n}}\n"
        ))
    };
    for (inner, says) in [
        (
            "   verify off\n   ca /ca.pem",
            "\"verify off\" takes any certificate",
        ),
        ("   verify on", "invalid verify \"on\""),
        ("   ca", "usage: ca <file>"),
        ("   ca /a.pem\n   ca /b.pem", "\"ca\" is set twice"),
        (
            "   client_cert /c.pem",
            "usage: client_cert <cert file> <key file>",
        ),
        ("   server_name", "usage"),
        ("   server_name a_b.internal", "invalid server_name"),
        ("   server_name ..", "invalid server_name"),
        ("   pin sha256//x", "unknown tls option \"pin\""),
        ("   verify off\n   verify off", "\"verify\" is set twice"),
    ] {
        let e = block(inner);
        assert!(e.contains(says), "{inner}: {e}");
    }
    let e = err("a.internal {\n reverse_proxy https://10.0.0.5 {\n  tls\n }\n}\n");
    assert!(e.contains("usage: tls {"), "{e}");
    let e = err("a.internal {\n reverse_proxy https://10.0.0.5 {\n  tls {\n  }\n }\n}\n");
    assert!(e.contains("usage: tls {"), "{e}");
    let e = err(
        "a.internal {\n reverse_proxy https://10.0.0.5 {\n  tls {\n   verify off\n  }\n  tls {\n   verify off\n  }\n }\n}\n",
    );
    assert!(e.contains("\"tls\" is set twice"), "{e}");
    // Nothing would be spoken to with them.
    let e = err(
        "a.internal {\n reverse_proxy :3000 h2c://10.0.0.5 {\n  tls {\n   verify off\n  }\n }\n}\n",
    );
    assert!(
        e.contains("this reverse_proxy has none: write them https://"),
        "{e}"
    );
}

#[test]
fn a_line_says_whether_its_path_has_a_capital_or_a_slash_at_its_end() {
    let config = Config::parse(
        ":80 {\n reverse_proxy /api/* :1\n reverse_proxy /Admin/* :2\n reverse_proxy /app/ :3\n \
         reverse_proxy /im* :4\n reverse_proxy /my%2Ffiles/* :6\n rewrite /Old /new\n rewrite /%41b /c\n \
         rewrite /file.* /b\n cache /Static/*\n protect /Hooks/* off\n \
         deny /Private/* 10.0.0.0/8\n rate_limit /Login 5/min\n reverse_proxy :5\n}",
    )
    .unwrap();
    // Not the rules that restrict: those hold however they are written.
    // Nor a path with an escape in it, whose digits are no capitals, or a
    // prefix that ends in a dot.
    assert_eq!(
        config.sites[0].written_otherwise(),
        [
            // Routes in their order: the one path before the prefix.
            ("a route", "/app/".to_string()),
            ("a route", "/Admin/*".to_string()),
            ("rewrite", "/Old".to_string()),
            // A capital written as an escape is one.
            ("rewrite", "/%41b".to_string()),
            ("cache", "/Static/*".to_string()),
            ("protect", "/Hooks/*".to_string()),
        ]
    );
}

/// The path of a gRPC call is written with its capitals by every client,
/// `/package.Service/Method`, and a route for one says nothing that needs
/// a warning. What speaks HTTP/2 and nothing else is taken for a server of
/// calls, as a GRPCRoute's pods are.
#[test]
fn a_route_for_calls_is_written_with_capitals_as_a_matter_of_course() {
    let config = Config::parse(
        ":80 {\n reverse_proxy /grpc.health.v1.Health/Check h2c://10.0.0.1:50051\n \
         reverse_proxy /etcdserverpb.KV/* h2c://10.0.0.1:50051 unix+h2c//run/grpc.sock\n \
         reverse_proxy /Mixed/* h2c://10.0.0.1:50051 10.0.0.2:80\n \
         reverse_proxy /Tls.Service/* https://10.0.0.3\n \
         reverse_proxy /shop.Orders/ h2c://10.0.0.1:50051\n \
         reverse_proxy /Shop/* h2c://10.0.0.1:50051 {\n  canary 10.0.0.4:80 10%\n }\n reverse_proxy :5\n}",
    )
    .unwrap();
    assert_eq!(
        config.sites[0].written_otherwise(),
        [
            // One path with a slash at its end is no call's, whatever its
            // capitals: the `*` was forgotten.
            ("a route", "/shop.Orders/".to_string()),
            // One upstream of two that is spoken to over HTTP/1.1, and an
            // upstream with TLS, which any server may be.
            ("a route", "/Tls.Service/*".to_string()),
            ("a route", "/Mixed/*".to_string()),
            // Nor is a canary that is spoken to over HTTP/1.1 left out of
            // the reckoning.
            ("a route", "/Shop/*".to_string()),
        ]
    );
}

#[test]
fn upstreams_named_by_srv_records() {
    let proxy = proxy_of(
        ":80 {\n reverse_proxy _http._tcp.App.Example.com https://_api._tcp.example.com 10.0.0.1:80\n}",
    );
    let srv: Vec<(Option<&str>, &str, u16, bool)> = (proxy.upstreams.iter())
        .map(|u| (u.srv.as_deref(), u.host.as_str(), u.port, u.tls))
        .collect();
    assert_eq!(
        srv,
        [
            (
                Some("_http._tcp.app.example.com"),
                "app.example.com",
                0,
                false
            ),
            (Some("_api._tcp.example.com"), "example.com", 0, true),
            (None, "10.0.0.1", 80, false),
        ]
    );
    assert_eq!(
        proxy.upstreams[1].to_string(),
        "https://_api._tcp.example.com"
    );
    assert!(proxy.resolvers.is_empty());
    let proxy = proxy_of(
        ":80 {\n reverse_proxy _http._tcp.app.test {\n  resolvers 10.0.0.53 [fd00::53]:5353\n }\n}",
    );
    assert_eq!(
        proxy.resolvers,
        [
            "10.0.0.53:53".parse().unwrap(),
            "[fd00::53]:5353".parse().unwrap()
        ]
    );
    // On a port too, and as a canary.
    ok("tcp://:5432 {\n reverse_proxy _postgresql._tcp.db.test\n}");
    ok(":80 {\n reverse_proxy :1 {\n  canary _http._tcp.v2.test 10%\n  resolvers 10.0.0.53\n }\n}");

    for (upstream, error) in [
        (
            "_http._tcp.app.test:8080",
            "2:16: upstream \"_http._tcp.app.test:8080\" is a name of SRV records, whose records say the ports: write it without one",
        ),
        (
            "_http.app.test",
            "2:16: invalid upstream \"_http.app.test\": a name of SRV records is _service._proto.name, as _http._tcp.app.example.com",
        ),
        (
            "_http._tcp",
            "2:16: invalid upstream \"_http._tcp\": a name of SRV records is _service._proto.name, as _http._tcp.app.example.com",
        ),
        (
            "_._tcp.app.test",
            "2:16: invalid upstream \"_._tcp.app.test\": a name of SRV records is _service._proto.name, as _http._tcp.app.example.com",
        ),
    ] {
        assert_eq!(
            err(&format!(":80 {{\n reverse_proxy {upstream}\n}}")),
            error
        );
    }
    assert_eq!(
        err(":80 {\n reverse_proxy _http._tcp.a.test :1 {\n  weight _http._tcp.a.test 5\n }\n}"),
        "3:10: \"_http._tcp.a.test\" is a name of SRV records, whose records say the weights"
    );
    assert_eq!(
        err(":80 {\n reverse_proxy :1 {\n  resolvers 10.0.0.53\n }\n}"),
        "2:2: \"resolvers\" are asked for SRV records, and no upstream of this reverse_proxy is named by them (_service._proto.name)"
    );
    assert_eq!(
        err(":80 {\n reverse_proxy _http._tcp.a.test {\n  resolvers dns.example.com\n }\n}"),
        "3:13: \"dns.example.com\" is not an IP address"
    );
    assert_eq!(
        err(":80 {\n reverse_proxy _http._tcp.a.test {\n  resolvers\n }\n}"),
        "3:3: usage: resolvers <ip address[:port]>..."
    );
    // What sends to one address that it looks up does not look up SRV
    // records.
    assert_eq!(
        err(":80 {\n forward_auth _http._tcp.auth.test {\n  uri /check\n }\n reverse_proxy :1\n}"),
        "2:15: \"_http._tcp.auth.test\" is a name of SRV records, which forward_auth does not look up: write host:port"
    );
    assert_eq!(
        err(":80 {\n mirror _http._tcp.copy.test\n reverse_proxy :1\n}"),
        "2:9: \"_http._tcp.copy.test\" is a name of SRV records, which mirror does not look up: write host:port"
    );
}

#[test]
fn tls_versions_ciphers_and_curves() {
    let g = ok(":80 {\n reverse_proxy :1\n}").global;
    assert!(g.tls12 && g.tls13 && g.tls_ciphers.is_empty() && g.tls_curves.is_empty());
    let g = ok("{\n tls_protocols tls1.3\n tls_ciphers tls_aes_256_gcm_sha384 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256\n tls_curves X25519 secp384r1\n}\n:80 {\n reverse_proxy :1\n}").global;
    assert!(!g.tls12 && g.tls13);
    assert_eq!(
        g.tls_ciphers,
        ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"]
    );
    // Kept in order, whatever order they are written in.
    assert_eq!(g.tls_curves, ["secp384r1", "x25519"]);

    let global = |options: &str| {
        err(&format!(
            "{{\n {options}\n}}\n:80 {{\n reverse_proxy :1\n}}"
        ))
    };
    assert_eq!(
        global("tls_protocols"),
        "2:2: usage: tls_protocols <tls1.2 | tls1.3>..."
    );
    assert_eq!(
        global("tls_protocols tls1.1 tls1.2"),
        "2:16: unknown TLS version \"tls1.1\" (TLS 1.0 and 1.1 are broken, and the proxy does not speak them) (expected tls1.2 or tls1.3)"
    );
    assert_eq!(
        global("tls_ciphers ECDHE-RSA-AES128-GCM-SHA256"),
        format!(
            "2:14: unknown cipher suite \"ECDHE-RSA-AES128-GCM-SHA256\" (expected one of: {})",
            crate::tls::crypto::SUITES.join(", ")
        )
    );
    assert_eq!(
        global("tls_curves secp521r1"),
        "2:13: unknown key exchange \"secp521r1\" (expected one of: x25519, secp256r1, secp384r1)"
    );
    assert_eq!(
        global("tls_ciphers TLS_AES_128_GCM_SHA256"),
        "tls_ciphers names no cipher suite of TLS 1.2, which is offered: name one, or leave TLS 1.2 out with tls_protocols"
    );
    ok(
        "{\n tls_protocols tls1.3\n tls_ciphers TLS_AES_128_GCM_SHA256\n}\n:80 {\n reverse_proxy :1\n}",
    );
    assert_eq!(
        global("tls_protocols tls1.2\n http3"),
        "http3 is spoken over TLS 1.3 alone, which tls_protocols leaves out"
    );
    assert_eq!(
        global("tls_curves x25519\n tls_curves x25519"),
        "3:2: global option \"tls_curves\" is set twice"
    );

    // A site.
    let site = ok(
        "a.test {\n tls internal\n tls_protocols tls1.3\n reverse_proxy :1\n}\nb.test {\n tls internal\n tls_protocols tls1.2 tls1.3\n reverse_proxy :1\n}",
    );
    assert!(site.sites[0].tls13_only);
    assert!(!site.sites[1].tls13_only);
    assert_eq!(
        err("a.test {\n tls_protocols tls1.2\n reverse_proxy :1\n}"),
        "2:2: a site can leave TLS 1.2 out, not TLS 1.3: what is offered to all is the global tls_protocols"
    );
    assert_eq!(
        err("{\n tls_protocols tls1.2\n}\na.test {\n tls_protocols tls1.3\n reverse_proxy :1\n}"),
        "5:2: TLS 1.3 is left out by the global tls_protocols"
    );
    assert_eq!(
        err("a.test, http://a.test {\n tls_protocols tls1.3\n reverse_proxy :1\n}"),
        "2:2: \"tls_protocols tls1.3\" serves this site over TLS 1.3 alone, and it is served over plain HTTP at a.test:80"
    );
    // The proxy's own certificates have ECDSA keys: a suite of TLS 1.2 for
    // them, where TLS 1.2 is offered.
    let ecdsa = "tls_ciphers names no suite of TLS 1.2 for ECDSA keys, which the certificates the proxy makes and obtains have: name one (TLS_ECDHE_ECDSA_WITH_...), or leave TLS 1.2 out with tls_protocols";
    let rsa_only =
        "{\n tls_ciphers TLS_AES_128_GCM_SHA256 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n}\n";
    assert_eq!(
        err(&format!(
            "{rsa_only}https://a.test {{\n reverse_proxy :1\n}}"
        )),
        ecdsa
    );
    ok(&format!(
        "{rsa_only}https://a.test {{\n tls cert.pem key.pem\n reverse_proxy :1\n}}"
    ));
    ok(
        "{\n tls_ciphers TLS_AES_128_GCM_SHA256 TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256\n}\nhttps://a.test {\n reverse_proxy :1\n}",
    );
}
