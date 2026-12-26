//! Helpers shared by the integration tests: throwaway upstream servers and
//! a real proxy process started from a generated Proxyfile.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

/// A port that is free and that no other test of this run was given, from
/// below the ports that the system hands out by itself. Those it gives to
/// whoever listens on "any port" and to every connection that is made, so a
/// port from among them, free a moment ago, may be somebody else's by the
/// time a proxy is started on it: the test then talks to a stranger, or to
/// nobody. The ports here stay free until the test uses them.
pub fn free_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let process = std::process::id();
    // Under cargo-nextest every test is a process of its own and several
    // run at once, each in a slot that no other running test has. A slot
    // has five hundred ports to itself, and a test begins among them where
    // the one before it in the slot most likely did not.
    let slot = std::env::var("NEXTEST_TEST_GLOBAL_SLOT");
    let slot = slot.ok().and_then(|slot| slot.parse::<u32>().ok());
    loop {
        let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let port = match slot {
            Some(slot) => slot % 20 * 500 + (process % 400 + next) % 500,
            // Tests of other programs running at the same time begin
            // elsewhere.
            None => (process % 100 * 100 + next) % 10_000,
        };
        let port = 20_000 + port as u16;
        // Free if nobody answers there. Listening on it for a moment to
        // find out would not do: on Linux a port stays taken for a
        // millisecond or so after its listener is gone, and whoever is
        // given the port may be quicker than that.
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            return port;
        }
    }
}

/// An HTTP server that answers every request with its name followed by the
/// request head it received.
pub struct Upstream {
    pub port: u16,
    task: JoinHandle<()>,
}

impl Upstream {
    pub async fn start(name: &'static str) -> Upstream {
        Self::start_on(name, 0).await
    }

    pub async fn start_on(name: &'static str, port: u16) -> Upstream {
        Self::spawn(name, port, Duration::ZERO).await
    }

    /// Like `start`, but waits before answering each request.
    pub async fn start_slow(name: &'static str, delay: Duration) -> Upstream {
        Self::spawn(name, 0, delay).await
    }

    async fn spawn(name: &'static str, port: u16, delay: Duration) -> Upstream {
        // A port of this test's own, so that nobody else is at it once
        // the upstream has stopped.
        let port = if port == 0 { free_port() } else { port };
        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match conn.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    tokio::time::sleep(delay).await;
                    let body = format!("{name}\n{}", String::from_utf8_lossy(&head));
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nX-Powered-By: test\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = conn.write_all(response.as_bytes()).await;
                });
            }
        });
        Upstream { port, task }
    }

    /// Stops accepting connections; later connects are refused.
    pub async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

pub struct Proxy {
    child: Child,
    binary: PathBuf,
    /// How many files the proxy may have open, if fewer than this process.
    files: Option<u32>,
    pub dir: tempfile::TempDir,
    pub config: PathBuf,
}

impl Proxy {
    /// Writes the Proxyfile into a fresh directory, starts the proxy there
    /// and waits until `ready_port` accepts connections.
    pub fn start(proxyfile: &str, ready_port: u16) -> Proxy {
        let dir = tempfile::tempdir().unwrap();
        Self::start_in(dir, proxyfile, ready_port, &[])
    }

    /// Like `start`, with the proxy allowed only `files` open files.
    pub fn start_with_files(proxyfile: &str, ready_port: u16, files: u32) -> Proxy {
        let dir = tempfile::tempdir().unwrap();
        let binary = PathBuf::from(env!("CARGO_BIN_EXE_porten"));
        Self::start_as(binary, Some(files), dir, proxyfile, ready_port, &[])
    }

    pub fn start_in(
        dir: tempfile::TempDir,
        proxyfile: &str,
        ready_port: u16,
        args: &[&str],
    ) -> Proxy {
        let binary = PathBuf::from(env!("CARGO_BIN_EXE_porten"));
        Self::start_binary(binary, dir, proxyfile, ready_port, args)
    }

    /// Like `start_in`, with another build of the proxy.
    pub fn start_binary(
        binary: PathBuf,
        dir: tempfile::TempDir,
        proxyfile: &str,
        ready_port: u16,
        args: &[&str],
    ) -> Proxy {
        Self::start_as(binary, None, dir, proxyfile, ready_port, args)
    }

    fn start_as(
        binary: PathBuf,
        files: Option<u32>,
        dir: tempfile::TempDir,
        proxyfile: &str,
        ready_port: u16,
        args: &[&str],
    ) -> Proxy {
        let config = dir.path().join("Proxyfile");
        std::fs::write(&config, as_run(proxyfile).as_ref()).unwrap();
        let child = Self::spawn(&binary, files, dir.path(), args);
        let proxy = Proxy {
            child,
            binary,
            files,
            dir,
            config,
        };
        wait_for_port(ready_port);
        proxy
    }

    fn spawn(
        binary: &std::path::Path,
        files: Option<u32>,
        dir: &std::path::Path,
        args: &[&str],
    ) -> Child {
        let mut command = match files {
            None => Command::new(binary),
            // The limit is the shell's to set, which then becomes the
            // proxy. The script is handed to the shell and not written to a
            // file to be run: while a file is being written here, another
            // test may start a process, which holds the file open until it
            // has become its program, and a file that anyone has open for
            // writing cannot be run ("Text file busy").
            Some(files) => {
                let script = format!("ulimit -n {files} || exit 1; exec \"$0\" \"$@\"");
                let mut shell = Command::new("sh");
                shell.arg("-c").arg(script).arg(binary);
                shell
            }
        };
        command
            .arg("run")
            .args(args)
            .current_dir(dir)
            .env("XDG_DATA_HOME", dir.join("data"))
            // Which pod the tests themselves run in is not the proxy's to
            // go by: a test that wants a pod's name gives one.
            .env_remove("POD_NAME")
            .stdout(std::fs::File::create(dir.join("stdout.log")).unwrap())
            // What it says of its own failures is kept, and looked at when
            // the test is over: see `Drop`.
            .stderr(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(dir.join("stderr.log"))
                    .unwrap(),
            )
            .spawn()
            .unwrap()
    }

    /// Starts this program as the proxy, with these things in its
    /// environment besides.
    pub fn start_as_program(
        program: PathBuf,
        dir: tempfile::TempDir,
        proxyfile: &str,
        ready_port: u16,
        environment: &[(&str, &str)],
    ) -> Proxy {
        let config = dir.path().join("Proxyfile");
        std::fs::write(&config, as_run(proxyfile).as_ref()).unwrap();
        let child = Command::new(&program)
            .arg("run")
            .current_dir(dir.path())
            .env("XDG_DATA_HOME", dir.path().join("data"))
            .env_remove("POD_NAME")
            .envs(environment.iter().copied())
            .stdout(std::fs::File::create(dir.path().join("stdout.log")).unwrap())
            .spawn()
            .unwrap();
        let proxy = Proxy {
            child,
            binary: program,
            files: None,
            dir,
            config,
        };
        wait_for_port(ready_port);
        proxy
    }

    /// Stops the proxy and starts it again in the same directory, with the
    /// config and stored data as they are.
    pub fn restart(&mut self, ready_port: u16) {
        self.signal("TERM");
        assert!(self.wait_exit(Duration::from_secs(15)));
        self.child = Self::spawn(&self.binary, self.files, self.dir.path(), &[]);
        wait_for_port(ready_port);
    }

    /// Runs another command of the binary (such as `reload`) in the proxy's
    /// directory. Returns whether it succeeded and everything it printed.
    pub fn cli(&self, args: &[&str]) -> (bool, String) {
        let out = Command::new(&self.binary)
            .args(args)
            .current_dir(self.dir.path())
            .env("XDG_DATA_HOME", self.dir.path().join("data"))
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    }

    /// Where the proxy keeps its own sockets: on this machine, in a
    /// directory for its storage that is its user's alone.
    pub fn sockets(&self) -> PathBuf {
        sockets_of(self.dir.path())
    }

    /// The socket that commands reach the proxy through.
    pub fn socket(&self) -> PathBuf {
        self.sockets().join("porten.sock")
    }

    /// Everything the proxy has logged so far.
    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("stdout.log")).unwrap()
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn signal(&self, signal: &str) {
        let ok = Command::new("kill")
            .args([&format!("-{signal}"), &self.pid().to_string()])
            .status()
            .unwrap()
            .success();
        assert!(ok, "kill -{signal} failed");
    }

    /// Waits for the process to exit by itself.
    pub fn wait_exit(&mut self, timeout: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if self.child.try_wait().unwrap().is_some() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // Whatever a test was about, the proxy is to have come through it
        // without a panic: one ends the request it happens in and little
        // else, so nothing but this would say.
        let said = std::fs::read_to_string(self.dir.path().join("stderr.log"));
        let said = said.unwrap_or_default();
        if said.contains("panicked") && !std::thread::panicking() {
            panic!("the proxy panicked:\n{said}");
        }
    }
}

/// Where a proxy started in `dir` keeps its own sockets, once its storage
/// is there.
pub fn sockets_of(dir: &std::path::Path) -> PathBuf {
    use std::os::unix::fs::MetadataExt;
    let storage = dir.join("data/porten");
    let storage = std::fs::canonicalize(&storage).unwrap_or(storage);
    let digest = ring::digest::digest(
        &ring::digest::SHA256,
        storage.as_os_str().as_encoded_bytes(),
    );
    let name: String = digest.as_ref()[..6]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let uid = std::fs::metadata(dir).unwrap().uid();
    PathBuf::from(format!("/tmp/porten-{uid}")).join(name)
}

/// The config as the proxy is started with it. With `PORTEN_TEST_HANDOVER`
/// set, every proxy of the suite hands its WebSockets over
/// (`websocket_handover`): the whole suite is run once without and once
/// with it, and has to pass both ways.
pub fn as_run(proxyfile: &str) -> std::borrow::Cow<'_, str> {
    let on = std::env::var("PORTEN_TEST_HANDOVER").is_ok_and(|set| !set.is_empty());
    if !on || proxyfile.contains("websocket_handover") {
        return proxyfile.into();
    }
    match proxyfile.trim_start().strip_prefix('{') {
        Some(rest) => format!("{{\n websocket_handover{rest}").into(),
        None => format!("{{\n websocket_handover\n}}\n{proxyfile}").into(),
    }
}

/// A second proxy in the directory of another, started to take over from
/// it, with a config and a log of its own.
pub struct Replacement {
    child: Child,
    log: PathBuf,
}

impl Proxy {
    /// Starts a proxy with this config that replaces this one while it
    /// runs. This one is left to finish and leave by itself.
    pub fn replacement(&self, proxyfile: &str) -> Replacement {
        Replacement::start_in(self.dir.path(), proxyfile)
    }
}

impl Replacement {
    /// Starts a proxy in `dir` that is to replace whatever proxy runs
    /// there. What it logs and what it says as it fails are kept together.
    pub fn start_in(dir: &std::path::Path, proxyfile: &str) -> Replacement {
        Self::start_as(dir, proxyfile, "next", &[])
    }

    /// Like `start_in`, with these things in its environment besides, and
    /// a log named `name` of its own: for more than one in a directory.
    pub fn start_as(
        dir: &std::path::Path,
        proxyfile: &str,
        name: &str,
        environment: &[(&str, &str)],
    ) -> Replacement {
        let program = std::path::Path::new(env!("CARGO_BIN_EXE_porten"));
        Self::start_program(program, dir, proxyfile, name, environment)
    }

    /// Like `start_as`, with another build of the proxy.
    pub fn start_program(
        program: &std::path::Path,
        dir: &std::path::Path,
        proxyfile: &str,
        name: &str,
        environment: &[(&str, &str)],
    ) -> Replacement {
        std::fs::write(dir.join("Proxyfile.next"), as_run(proxyfile).as_ref()).unwrap();
        let log = dir.join(format!("{name}.log"));
        let said = std::fs::File::create(&log).unwrap();
        let child = Command::new(program)
            .args(["run", "--config", "Proxyfile.next", "--replace"])
            .current_dir(dir)
            .env("XDG_DATA_HOME", dir.join("data"))
            .env_remove("POD_NAME")
            .envs(environment.iter().copied())
            .stderr(said.try_clone().unwrap())
            .stdout(said)
            .spawn()
            .unwrap();
        Replacement { child, log }
    }

    /// Everything it has logged so far.
    pub fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap()
    }

    /// Tells it to stop, as whatever runs a container does.
    pub fn stop(&self) {
        let ok = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap()
            .success();
        assert!(ok, "kill -TERM failed");
    }

    /// Waits for it to exit by itself, and says whether it did and with
    /// success.
    pub fn wait_exit(&mut self, timeout: Duration) -> Option<bool> {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Some(status.success());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }
}

impl Drop for Replacement {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn wait_for_port(port: u16) {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let start = Instant::now();
    while std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "proxy did not start listening on port {port}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Waits, if need be, until at least `needed` is left of the present
/// window of a rate limit that counts per `window`, for a test that counts
/// requests against one.
///
/// A limit counts in the clock's minutes or hours, and weighs the one
/// before by how much of it is still within a window's length of now. A
/// window that ends between a test's requests leaves those before it
/// weighing a little less, and lets one more through than the test says.
/// Each request is counted as it should be; it is the test that has to
/// stay within one window.
pub async fn room_in_the_window(window: Duration, needed: Duration) {
    let length = window.as_millis();
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let into = since.unwrap_or_default().as_millis() % length;
    let left = Duration::from_millis((length - into) as u64);
    if left < needed {
        tokio::time::sleep(left + Duration::from_millis(200)).await;
    }
}

/// Polls until `check` passes, for things that happen shortly after a
/// trigger (a reload, a file change).
pub async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = Instant::now();
    while !check().await {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub fn client() -> reqwest::Client {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub headers: reqwest::header::HeaderMap,
    pub body: String,
}

impl Reply {
    pub fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", |v| v.to_str().unwrap())
    }

    /// The first body line, which is the name of the upstream that answered.
    pub fn upstream(&self) -> &str {
        self.body.lines().next().unwrap_or("")
    }
}

/// GET `path` from the proxy on `port`, asking for `host`.
pub async fn get(port: u16, host: &str, path: &str) -> Reply {
    send(client().get(format!("http://127.0.0.1:{port}{path}")), host).await
}

pub async fn send(request: reqwest::RequestBuilder, host: &str) -> Reply {
    let response = request.header("Host", host).send().await.unwrap();
    Reply {
        status: response.status().as_u16(),
        headers: response.headers().clone(),
        body: response.text().await.unwrap(),
    }
}

/// What arrives on `conn` within `wait`, or until its other end closes it.
pub async fn heard(conn: &mut tokio::net::TcpStream, wait: Duration) -> String {
    let mut all = Vec::new();
    let mut buf = [0u8; 4096];
    let until = tokio::time::Instant::now() + wait;
    while let Ok(Ok(n)) = tokio::time::timeout_at(until, conn.read(&mut buf)).await {
        if n == 0 {
            break;
        }
        all.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&all).to_string()
}

/// An authority of the tests' own for upstreams over TLS, and a certificate
/// from it for 127.0.0.1 with its key. The authority is written to a file,
/// which a proxy is told to trust by `SSL_CERT_FILE`, as the system would
/// tell it.
pub fn upstream_identity() -> (
    tempfile::TempPath,
    rustls::pki_types::CertificateDer<'static>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    use std::io::Write;
    let mut authority = rcgen::CertificateParams::default();
    authority.distinguished_name = rcgen::DistinguishedName::new();
    (authority.distinguished_name).push(rcgen::DnType::CommonName, "upstreams of the tests");
    authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    authority.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let key = rcgen::KeyPair::generate().unwrap();
    let pem = authority.self_signed(&key).unwrap().pem();
    let issuer = rcgen::Issuer::new(authority, key);
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(pem.as_bytes()).unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let certificate = leaf.signed_by(&key, &issuer).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
    (file.into_temp_path(), certificate.der().clone(), key.into())
}

/// What an upstream over TLS speaks with such a certificate: this version
/// of TLS, with this cipher, and HTTP/1.1. With the file of its authority.
pub fn upstream_tls_config(
    version: &'static rustls::SupportedProtocolVersion,
    suite: rustls::SupportedCipherSuite,
) -> (std::sync::Arc<rustls::ServerConfig>, tempfile::TempPath) {
    let (trusted, certificate, key) = upstream_identity();
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![suite];
    let mut config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(provider))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    (std::sync::Arc::new(config), trusted)
}

/// A body as it was before it was compressed with `coding`, by what each
/// coding comes with: an error where that takes it for cut short or for
/// something else.
pub fn decoded(coding: &str, body: &[u8]) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    match coding {
        "zstd" => out = zstd::decode_all(body)?,
        "gzip" => drop(flate2::read::GzDecoder::new(body).read_to_end(&mut out)?),
        "br" => drop(brotli::Decompressor::new(body, 4096).read_to_end(&mut out)?),
        other => panic!("no coding of these tests: {other}"),
    }
    Ok(out)
}

/// A machine without root certificates, as a small container is: the
/// environment that tells a proxy these are all it has (`SSL_CERT_FILE`, a
/// file with none in it, and `SSL_CERT_DIR`, an empty directory). Linux
/// looks there; macOS asks its keychain, so a test of this shows only on
/// Linux.
pub struct NoRoots {
    _dir: tempfile::TempDir,
    file: String,
    at: String,
}

impl NoRoots {
    pub fn new() -> NoRoots {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("none.pem");
        std::fs::write(&file, "").unwrap();
        let empty = dir.path().join("none");
        std::fs::create_dir(&empty).unwrap();
        NoRoots {
            file: file.to_str().unwrap().to_string(),
            at: empty.to_str().unwrap().to_string(),
            _dir: dir,
        }
    }

    pub fn environment(&self) -> [(&str, &str); 2] {
        [("SSL_CERT_FILE", &self.file), ("SSL_CERT_DIR", &self.at)]
    }
}
