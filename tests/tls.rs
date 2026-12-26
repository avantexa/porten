mod common;

use common::*;

fn global(http: u16, https: u16) -> String {
    format!("{{\n bind 127.0.0.1\n http_port {http}\n https_port {https}\n grace_period 1\n}}\n")
}

/// GET over HTTPS, connecting to the proxy on localhost but asking for `host`.
async fn https_get(port: u16, host: &str, path: &str) -> (reqwest::Version, Reply) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .resolve(host, ([127, 0, 0, 1], port).into())
        .build()
        .unwrap();
    let response = client
        .get(format!("https://{host}:{port}{path}"))
        .send()
        .await
        .unwrap();
    let version = response.version();
    let reply = Reply {
        status: response.status().as_u16(),
        headers: response.headers().clone(),
        body: response.text().await.unwrap(),
    };
    (version, reply)
}

/// The DNS names in the certificate the proxy presents for `sni`.
fn presented_names(port: u16, sni: &str) -> String {
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            "openssl s_client -connect 127.0.0.1:{port} -servername {sni} </dev/null 2>/dev/null \
             | openssl x509 -noout -ext subjectAltName"
        ))
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}

/// An answer of the proxy's own to a request that failed is whole over
/// HTTP/2 as well: its head and the end of its stream, and no reset of the
/// stream, which a client takes for an error of the connection (curl ends
/// with 92, and what reads the body has an error in place of nothing).
#[tokio::test]
async fn an_error_of_the_proxys_own_ends_its_stream() {
    let (http, https) = (free_port(), free_port());
    // Nobody listens where the upstream is said to be.
    let nobody = free_port();
    let _proxy = Proxy::start_in(
        tempfile::tempdir().unwrap(),
        &format!(
            "{}internal.test {{\n tls internal\n reverse_proxy 127.0.0.1:{nobody}\n}}\n",
            global(http, https)
        ),
        https,
        &[],
    );
    // `https_get` reads the body to its end, and fails on a stream that
    // is reset.
    let (version, reply) = https_get(https, "internal.test", "/").await;
    assert_eq!(version, reqwest::Version::HTTP_2);
    assert_eq!((reply.status, reply.body.as_str()), (502, ""));
    assert_eq!(reply.headers["content-length"], "0");
}

#[tokio::test]
async fn https_with_internal_and_manual_certificates() {
    let upstream = Upstream::start("app").await;
    let (http, https) = (free_port(), free_port());

    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["manual.test".to_string()]).unwrap();
    std::fs::write(dir.path().join("cert.pem"), cert.cert.pem()).unwrap();
    std::fs::write(dir.path().join("key.pem"), cert.signing_key.serialize_pem()).unwrap();

    let _proxy = Proxy::start_in(
        dir,
        &format!(
            "{}internal.test {{\n tls internal\n reverse_proxy :{}\n}}\n\
             manual.test {{\n tls cert.pem key.pem\n reverse_proxy :{}\n}}\n\
             http://plain.test {{\n reverse_proxy :{}\n}}\n",
            global(http, https),
            upstream.port,
            upstream.port,
            upstream.port
        ),
        https,
        &[],
    );

    // HTTPS reaches the upstream, over HTTP/2, and says so in the headers.
    let (version, reply) = https_get(https, "internal.test", "/hello?a=1").await;
    assert_eq!(version, reqwest::Version::HTTP_2);
    assert_eq!((reply.status, reply.upstream()), (200, "app"));
    let head = reply.body.to_lowercase();
    assert!(head.contains("get /hello?a=1 http/1.1"), "{head}");
    assert!(head.contains("host: internal.test"), "{head}");
    assert!(head.contains("x-forwarded-proto: https"), "{head}");

    assert_eq!(
        https_get(https, "manual.test", "/").await.1.upstream(),
        "app"
    );

    // Each name gets its own certificate.
    assert!(presented_names(https, "internal.test").contains("DNS:internal.test"));
    assert!(presented_names(https, "manual.test").contains("DNS:manual.test"));
    assert_eq!(presented_names(https, "unknown.test"), "");

    // HTTP requests for HTTPS sites are redirected; plain sites are served.
    let redirect = get(http, "internal.test", "/hello?a=1").await;
    assert_eq!(redirect.status, 308);
    assert_eq!(
        redirect.header("location"),
        format!("https://internal.test:{https}/hello?a=1")
    );
    assert_eq!(get(http, "plain.test", "/").await.upstream(), "app");
    assert_eq!(get(http, "unknown.test", "/").await.status, 404);
}

#[test]
fn refuses_to_start_with_a_broken_certificate() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cert.pem"), "not a certificate").unwrap();
    std::fs::write(dir.path().join("key.pem"), "not a key").unwrap();
    std::fs::write(
        dir.path().join("Proxyfile"),
        format!(
            "{}manual.test {{\n tls cert.pem key.pem\n file_server\n}}\n",
            global(free_port(), free_port())
        ),
    )
    .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_porten"))
        .arg("run")
        .current_dir(dir.path())
        .env("XDG_DATA_HOME", dir.path().join("data"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "cert.pem: no certificate found\n"
    );
}

#[tokio::test]
async fn internal_certificates_come_from_a_trustable_root() {
    let upstream = Upstream::start("app").await;
    let (http, https) = (free_port(), free_port());
    let proxyfile = format!(
        "{}internal.test, *.lab.test {{\n tls internal\n reverse_proxy :{}\n}}\n",
        global(http, https),
        upstream.port
    );
    let mut proxy = Proxy::start(&proxyfile, https);
    let (ok, root) = proxy.cli(&["root-cert"]);
    assert!(
        ok && root.starts_with("-----BEGIN CERTIFICATE-----"),
        "{root}"
    );

    // A client that trusts nothing but that root.
    let fetch = |root: String, host: &'static str| async move {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let root = reqwest::Certificate::from_pem(root.as_bytes()).unwrap();
        let client = reqwest::Client::builder()
            .tls_certs_only([root])
            .resolve(host, ([127, 0, 0, 1], https).into())
            .build()
            .unwrap();
        let response = client.get(format!("https://{host}:{https}/")).send().await;
        response
            .map(|r| r.status().as_u16())
            .map_err(|e| format!("{e:?}"))
    };
    assert_eq!(fetch(root.clone(), "internal.test").await, Ok(200));
    assert_eq!(fetch(root.clone(), "x.lab.test").await, Ok(200));

    // The root, and with it the clients' trust, survives a restart.
    proxy.restart(https);
    assert_eq!(fetch(root.clone(), "internal.test").await, Ok(200));
    assert_eq!(proxy.cli(&["root-cert"]), (true, root));
}

/// Over HTTP/2 a client is told how much it may have under way that the
/// proxy has not taken yet, and sends no faster than that much for every
/// round trip: with the 64 KiB that HTTP/2 starts with, an upload from far
/// away crawls. It is 1 MiB, for one request and for the connection.
#[tokio::test]
async fn http2_lets_a_megabyte_be_under_way() {
    let upstream = Upstream::start("app").await;
    let (http, https) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["upload.test".to_string()]).unwrap();
    std::fs::write(dir.path().join("cert.pem"), cert.cert.pem()).unwrap();
    std::fs::write(dir.path().join("key.pem"), cert.signing_key.serialize_pem()).unwrap();
    let _proxy = Proxy::start_in(
        dir,
        &format!(
            "{}upload.test {{\n tls cert.pem key.pem\n reverse_proxy :{}\n}}\n",
            global(http, https),
            upstream.port
        ),
        https,
        &[],
    );

    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", https))
        .await
        .unwrap();
    let stream = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls))
        .connect("upload.test".try_into().unwrap(), tcp)
        .await
        .unwrap();
    // The client would hold itself to less than a megabyte otherwise.
    let (mut client, connection) = h2::client::Builder::new()
        .max_send_buffer_size(8 * 1024 * 1024)
        .handshake::<_, bytes::Bytes>(stream)
        .await
        .unwrap();
    tokio::spawn(connection);

    // A request that asks to send more than it will be let.
    let megabyte = 1024 * 1024;
    let request = http::Request::post("https://upload.test/")
        .body(())
        .unwrap();
    let (_response, mut body) = client.send_request(request, false).unwrap();
    body.reserve_capacity(4 * megabyte);
    let told = async {
        while body.capacity() < megabyte {
            std::future::poll_fn(|cx| body.poll_capacity(cx)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), told)
        .await
        .expect("the client was never let send a megabyte");
    // And no more than that, however long it waits.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(body.capacity(), megabyte);
}
