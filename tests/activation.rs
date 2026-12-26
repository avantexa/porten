//! A proxy that systemd starts with sockets for it (socket activation)
//! listens on those, for what the config listens at, and opens no socket
//! of its own there.
//!
//! Only on Linux, where systemd is.
#![cfg(target_os = "linux")]

mod common;

use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Buf;
use common::*;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

/// A listening socket at a port of its own on 127.0.0.1, as systemd opens
/// one. Not one that another may share the port with: a proxy that opened
/// its own there could not start.
fn opened() -> socket2::Socket {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    let at: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    socket.bind(&at.into()).unwrap();
    socket.listen(128).unwrap();
    socket
}

fn port_of(socket: &socket2::Socket) -> u16 {
    socket.local_addr().unwrap().as_socket().unwrap().port()
}

/// Starts the proxy in `dir` as systemd starts it with `sockets`: as
/// numbers 3 and on, and says so in `LISTEN_FDS` and in `LISTEN_PID`,
/// which is the process they are for. The shell becomes the proxy, so its
/// own number is the proxy's, unless `meant_for` says another. bash, which
/// moves a file to a number above 9, where dash does not.
fn activated(
    dir: &Path,
    config: &str,
    sockets: &[&socket2::Socket],
    meant_for: Option<u32>,
) -> Child {
    std::fs::write(dir.join("Proxyfile"), as_run(config).as_ref()).unwrap();
    // Each to a number out of the way first, then to its place, so that one
    // that is at the place of another already is not lost.
    let mut away = String::from("exec");
    let mut placed = String::from("exec");
    for (n, socket) in sockets.iter().enumerate() {
        socket.set_cloexec(false).unwrap();
        away += &format!(" {}<&{}", 100 + n, socket.as_raw_fd());
        placed += &format!(" {}<&{} {}<&-", 3 + n, 100 + n, 100 + n);
    }
    let pid = meant_for.map_or("$$".to_string(), |pid| pid.to_string());
    let script = format!(
        "{away}; {placed}; LISTEN_PID={pid} LISTEN_FDS={} exec \"$0\" run --config Proxyfile",
        sockets.len()
    );
    let child = Command::new("bash")
        .arg("-c")
        .arg(script)
        .arg(env!("CARGO_BIN_EXE_porten"))
        .current_dir(dir)
        .env("XDG_DATA_HOME", dir.join("data"))
        .env_remove("POD_NAME")
        .stdout(std::fs::File::create(dir.join("stdout.log")).unwrap())
        .spawn()
        .unwrap();
    for socket in sockets {
        socket.set_cloexec(true).unwrap();
    }
    child
}

fn log(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("stdout.log")).unwrap_or_default()
}

/// What `root-cert` says for the proxy in `dir`: the root its sites with
/// `tls internal` have their certificates from.
fn root(dir: &Path) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_porten"))
        .args(["root-cert", "--config", "Proxyfile"])
        .current_dir(dir)
        .env("XDG_DATA_HOME", dir.join("data"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// One request over HTTP/3, and what it was answered with.
async fn over_http3(port: u16, root_pem: &str) -> Result<(u16, String), String> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(root_pem.as_bytes()).unwrap())
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let connecting = endpoint
        .connect(([127, 0, 0, 1], port).into(), "internal.test")
        .map_err(|e| e.to_string())?;
    let conn = connecting.await.map_err(|e| e.to_string())?;
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let url = format!("https://internal.test:{port}/");
    let request = http::Request::get(&url).body(()).unwrap();
    let mut stream = sender
        .send_request(request)
        .await
        .map_err(|e| e.to_string())?;
    stream.finish().await.map_err(|e| e.to_string())?;
    let head = stream.recv_response().await.map_err(|e| e.to_string())?;
    let mut body = Vec::new();
    while let Some(mut piece) = stream.recv_data().await.map_err(|e| e.to_string())? {
        body.extend_from_slice(&piece.copy_to_bytes(piece.remaining()));
    }
    let body = String::from_utf8_lossy(&body);
    Ok((
        head.status().as_u16(),
        body.lines().next().unwrap_or("").to_string(),
    ))
}

/// The proxy listens on the sockets systemd passed, for its sites, its
/// admin port and HTTP/3, and every worker takes connections from them. A
/// socket for an address that the config does not listen at is said in the
/// log and not used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_listens_on_the_sockets_that_systemd_passed() {
    let upstream = Upstream::start("up").await;
    let (http, https, admin, other) = (opened(), opened(), opened(), opened());
    let https_port = port_of(&https);
    // For HTTP/3: over UDP, at the port of the one for HTTPS.
    let quic = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
    let at: std::net::SocketAddr = format!("127.0.0.1:{https_port}").parse().unwrap();
    quic.bind(&at.into()).unwrap();
    let (http_port, admin_port) = (port_of(&http), port_of(&admin));
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http_port}\n https_port {https_port}\n admin 127.0.0.1:{admin_port}\n http3\n grace_period 1\n}}\n\
         http://x.test {{\n reverse_proxy :{}\n}}\n\
         internal.test {{\n tls internal\n reverse_proxy :{}\n}}\n",
        upstream.port, upstream.port
    );
    let dir = tempfile::tempdir().unwrap();
    let mut proxy = activated(
        dir.path(),
        &config,
        &[&http, &https, &admin, &quic, &other],
        None,
    );
    let started = Instant::now();
    while get(http_port, "x.test", "/").await.status != 200 {
        if let Ok(Some(ended)) = proxy.try_wait() {
            panic!("the proxy ended ({ended}):\n{}", log(dir.path()));
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "{}",
            log(dir.path())
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Many, so that most workers take some.
    for _ in 0..50 {
        let reply = get(http_port, "x.test", "/").await;
        assert_eq!((reply.status, reply.upstream()), (200, "up"));
    }
    assert_eq!(get(admin_port, "localhost", "/healthz").await.status, 200);
    let root = root(dir.path());
    for _ in 0..10 {
        let answered = over_http3(https_port, &root).await;
        assert_eq!(answered, Ok((200, "up".to_string())), "{}", log(dir.path()));
    }
    let said = log(dir.path());
    for (what, port) in [
        ("TCP", http_port),
        ("TCP", https_port),
        ("TCP", admin_port),
        ("UDP", https_port),
    ] {
        let line = format!("systemd passed a {what} socket at 127.0.0.1:{port}: it is listened on");
        assert!(said.contains(&line), "{line}\n{said}");
    }
    let unused = format!(
        "systemd passed a TCP socket at 127.0.0.1:{}, which the config does not listen at",
        port_of(&other)
    );
    assert!(said.contains(&unused), "{said}");
    let _ = proxy.kill();
    let _ = proxy.wait();
}

/// Sockets passed for another process are not taken: the proxy opens its
/// own, which it cannot here, as the port is taken by them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sockets_meant_for_another_process_are_not_taken() {
    let upstream = Upstream::start("up").await;
    let http = opened();
    let http_port = port_of(&http);
    let config = format!(
        "{{\n bind 127.0.0.1\n http_port {http_port}\n}}\nhttp://x.test {{\n reverse_proxy :{}\n}}\n",
        upstream.port
    );
    let dir = tempfile::tempdir().unwrap();
    let mut proxy = activated(dir.path(), &config, &[&http], Some(1));
    let started = Instant::now();
    let ended = loop {
        if let Some(ended) = proxy.try_wait().unwrap() {
            break ended;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "{}",
            log(dir.path())
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(!ended.success());
    assert!(
        !log(dir.path()).contains("systemd passed"),
        "{}",
        log(dir.path())
    );
}
