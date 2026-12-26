//! The WebSocket side of the benchmark (bench/README.md): a load that speaks
//! to a proxy over TLS, and an echo that stands behind it.
//!
//!   ws echo <port>
//!       agrees to every upgrade, and sends back whatever it is sent
//!   ws once <address> <name> <path> <size>
//!       one WebSocket, one message: says `ok` and ends well if it came back
//!   ws load <address> <name> <path> <connections> <seconds> <rate> <size>
//!       opens the WebSockets and says `open`; at the next line on standard
//!       input sends messages for `seconds`, `rate` a second in all, spread
//!       evenly over the connections, or with a rate of 0 each connection's
//!       next as soon as the last came back; then says
//!       `done messages=.. failed=.. p50=.. p99=.. bytes=..`, times in ms
//!   ws hold <address> <name> <path> <connections>
//!       opens the WebSockets, says `open opened=.. failed=..`, and keeps
//!       them, saying nothing, until a line or the end of standard input
//!
//! A message is a binary frame of `size` bytes, masked as a client's must be.
//! What comes back has to be the same bytes: the echo sends a frame back as
//! it came, which no proxy looks at. TLS 1.3 only, a full handshake for every
//! connection (no resumption), the server's certificate not checked: the
//! load is what it costs the proxy, as with h2load for the other kinds.

use std::io::Error as IoError;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval_at, timeout};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// The key the RFC's own example uses, so that the answer can be the
/// RFC's too (section 1.3). Nobody on the way checks either.
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const AGREED: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
/// Connections opened at the same time, so that the proxy's queue of new
/// ones is not what is measured.
const OPENING: usize = 64;
/// What one step may take before the connection counts as failed.
const PATIENCE: Duration = Duration::from_secs(10);

type Result<T> = std::result::Result<T, IoError>;

fn failed(what: impl Into<String>) -> IoError {
    IoError::other(what.into())
}

fn position(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Accepts whatever certificate the proxy shows, but checks that the
/// handshake was signed with it, so that the client does the work a
/// browser does.
#[derive(Debug)]
struct Unchecked(Arc<CryptoProvider>);

impl ServerCertVerifier for Unchecked {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Where the WebSockets go, and how they are asked for.
struct Target {
    address: String,
    name: ServerName<'static>,
    request: Vec<u8>,
    connector: TlsConnector,
}

impl Target {
    fn new(address: &str, name: &str, path: &str) -> Target {
        // Only the cipher and key exchange that h2load settles on with every
        // proxy, so that the WebSockets cost each of them the same: some
        // follow the client's order and Caddy its own, and ring's order puts
        // AES-256 first.
        let provider = Arc::new(CryptoProvider {
            cipher_suites: vec![rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256],
            kx_groups: vec![rustls::crypto::ring::kx_group::X25519],
            ..rustls::crypto::ring::default_provider()
        });
        let mut config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 with ring")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Unchecked(provider)))
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.resumption = Resumption::disabled();
        // What a browser sends with an upgrade, give or take.
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {name}\r\nConnection: Upgrade\r\nPragma: no-cache\r\n\
             Cache-Control: no-cache\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 \
             (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36\r\nUpgrade: websocket\r\n\
             Origin: https://{name}\r\nSec-WebSocket-Version: 13\r\nAccept-Encoding: gzip, deflate, br, zstd\r\n\
             Accept-Language: en-US,en;q=0.9\r\nSec-WebSocket-Key: {KEY}\r\n\r\n"
        );
        Target {
            address: address.to_string(),
            name: ServerName::try_from(name.to_string()).expect("a server name"),
            request: request.into_bytes(),
            connector: TlsConnector::from(Arc::new(config)),
        }
    }

    /// One WebSocket, upgraded and ready for messages.
    async fn open(&self) -> Result<TlsStream<TcpStream>> {
        let tcp = TcpStream::connect(&self.address).await?;
        tcp.set_nodelay(true)?;
        let mut tls = self.connector.connect(self.name.clone(), tcp).await?;
        tls.write_all(&self.request).await?;
        tls.flush().await?;
        let mut head = Vec::with_capacity(512);
        let mut some = [0u8; 512];
        loop {
            let n = tls.read(&mut some).await?;
            if n == 0 {
                return Err(failed("the proxy closed before it answered the upgrade"));
            }
            head.extend_from_slice(&some[..n]);
            if let Some(end) = position(&head, b"\r\n\r\n") {
                if !head.starts_with(b"HTTP/1.1 101") {
                    let line = head.split(|&b| b == b'\r').next().unwrap_or_default();
                    return Err(failed(format!(
                        "upgrade answered with {}",
                        String::from_utf8_lossy(line)
                    )));
                }
                if head.len() > end + 4 {
                    return Err(failed("bytes after the answer to the upgrade"));
                }
                return Ok(tls);
            }
            if head.len() > 8192 {
                return Err(failed("an answer to the upgrade without an end"));
            }
        }
    }

    /// As many as asked for, `OPENING` at a time; those that failed are
    /// counted and left out.
    async fn open_many(self: &Arc<Self>, count: usize) -> (Vec<TlsStream<TcpStream>>, usize) {
        let opening = Arc::new(Semaphore::new(OPENING));
        let mut tasks = JoinSet::new();
        for _ in 0..count {
            let target = self.clone();
            let opening = opening.clone();
            tasks.spawn(async move {
                let _turn = opening.acquire_owned().await;
                match timeout(PATIENCE, target.open()).await {
                    Ok(Ok(tls)) => Some(tls),
                    Ok(Err(e)) => {
                        eprintln!("a WebSocket did not open: {e}");
                        None
                    }
                    Err(_) => {
                        eprintln!("a WebSocket did not open in {PATIENCE:?}");
                        None
                    }
                }
            });
        }
        let mut open = Vec::with_capacity(count);
        while let Some(done) = tasks.join_next().await {
            if let Ok(Some(tls)) = done {
                open.push(tls);
            }
        }
        let failed = count - open.len();
        (open, failed)
    }
}

/// A client's binary frame of `size` bytes, masked with `mask`. The same
/// frame goes every time: a proxy does not look into one.
fn frame(size: usize, mask: [u8; 4]) -> Vec<u8> {
    let mut frame = vec![0x82];
    match size {
        0..126 => frame.push(0x80 | size as u8),
        126..65536 => {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(size as u16).to_be_bytes());
        }
        _ => {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(size as u64).to_be_bytes());
        }
    }
    frame.extend_from_slice(&mask);
    let text = b"the quick brown fox jumps over the lazy dog ";
    frame.extend((0..size).map(|i| text[i % text.len()] ^ mask[i % 4]));
    frame
}

/// What one connection did in the time measured.
#[derive(Default)]
struct Talked {
    messages: u64,
    micros: Vec<u32>,
    failed: bool,
}

/// Sends a message, waits for it to come back, and so on until `end`: as
/// fast as that goes, or once every `period`, the first at `first`.
async fn talk(
    mut tls: TlsStream<TcpStream>,
    frame: Arc<Vec<u8>>,
    end: Instant,
    pace: Option<(Instant, Duration)>,
) -> Talked {
    let mut talked = Talked::default();
    let mut back = vec![0u8; frame.len()];
    let mut ticks = pace.map(|(first, period)| {
        let mut ticks = interval_at(first.into(), period);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        ticks
    });
    loop {
        if let Some(ticks) = &mut ticks {
            ticks.tick().await;
        }
        let sent = Instant::now();
        if sent >= end {
            break;
        }
        let exchange = async {
            tls.write_all(&frame).await?;
            tls.flush().await?;
            tls.read_exact(&mut back).await?;
            Ok::<_, IoError>(())
        };
        match timeout(PATIENCE, exchange).await {
            Ok(Ok(())) if back == *frame => {}
            Ok(Ok(())) => {
                eprintln!("a message came back changed");
                talked.failed = true;
                break;
            }
            Ok(Err(e)) => {
                eprintln!("a WebSocket failed: {e}");
                talked.failed = true;
                break;
            }
            Err(_) => {
                eprintln!("a message did not come back in {PATIENCE:?}");
                talked.failed = true;
                break;
            }
        }
        let came = Instant::now();
        if came <= end {
            talked.messages += 1;
            talked
                .micros
                .push((came - sent).as_micros().min(u32::MAX as u128) as u32);
        }
    }
    talked
}

/// Waits for a line on standard input, or for its end.
async fn go() {
    let mut line = String::new();
    let _ = BufReader::new(tokio::io::stdin())
        .read_line(&mut line)
        .await;
}

async fn load(target: Arc<Target>, connections: usize, seconds: u64, rate: u64, size: usize) {
    let (open, mut failed) = target.open_many(connections).await;
    println!("open opened={} failed={failed}", open.len());
    go().await;
    let start = Instant::now();
    let end = start + Duration::from_secs(seconds);
    // Each connection sends once a period, the connections a fraction of
    // a period apart, so that the rate is even over the whole time.
    let period = (rate > 0).then(|| Duration::from_secs_f64(open.len() as f64 / rate as f64));
    let count = open.len().max(1) as u32;
    let mut tasks = JoinSet::new();
    for (i, tls) in open.into_iter().enumerate() {
        let mask = (i as u32).wrapping_mul(2_654_435_761).to_be_bytes();
        let frame = Arc::new(frame(size, mask));
        let pace = period.map(|period| (start + period * i as u32 / count, period));
        tasks.spawn(talk(tls, frame, end, pace));
    }
    let mut messages = 0;
    let mut micros = Vec::new();
    while let Some(done) = tasks.join_next().await {
        let talked = done.unwrap_or_else(|_| Talked {
            failed: true,
            ..Talked::default()
        });
        messages += talked.messages;
        micros.extend(talked.micros);
        failed += talked.failed as usize;
    }
    micros.sort_unstable();
    let at = |share: f64| {
        micros.get(((micros.len() as f64 * share) as usize).min(micros.len().saturating_sub(1)))
    };
    let ms = |m: Option<&u32>| m.map_or(0.0, |&m| m as f64 / 1000.0);
    println!(
        "done messages={messages} failed={failed} p50={:.3} p99={:.3} bytes={}",
        ms(at(0.5)),
        ms(at(0.99)),
        frame(size, [0; 4]).len()
    );
    // The connections close when the process ends, after what was measured.
}

async fn hold(target: Arc<Target>, connections: usize) {
    let (open, failed) = target.open_many(connections).await;
    println!("open opened={} failed={failed}", open.len());
    go().await;
    drop(open);
}

async fn once(target: Arc<Target>, size: usize) -> Result<()> {
    let tls = timeout(PATIENCE, target.open())
        .await
        .map_err(|_| failed("no answer to the upgrade"))??;
    let end = Instant::now() + PATIENCE;
    let talked = talk(tls, Arc::new(frame(size, [1, 2, 3, 4])), end, None).await;
    match talked.messages {
        0 => Err(failed("the message did not come back")),
        _ => Ok(()),
    }
}

/// One WebSocket behind the proxy: the answer to its upgrade, and then
/// everything it is sent, back as it came.
async fn serve(mut conn: TcpStream) -> Result<()> {
    conn.set_nodelay(true)?;
    let mut head = vec![0u8; 16384];
    let mut have = 0;
    let end = loop {
        let n = conn.read(&mut head[have..]).await?;
        if n == 0 {
            return Ok(());
        }
        have += n;
        if let Some(end) = position(&head[..have], b"\r\n\r\n") {
            break end + 4;
        }
        if have == head.len() {
            return Err(failed("a head that does not end"));
        }
    };
    conn.write_all(AGREED).await?;
    conn.write_all(&head[end..have]).await?;
    let (mut from, mut to) = conn.split();
    tokio::io::copy(&mut from, &mut to).await?;
    Ok(())
}

async fn echo(port: u16) {
    let listener = TcpListener::bind(("0.0.0.0", port))
        .await
        .expect("to listen");
    loop {
        match listener.accept().await {
            Ok((conn, _)) => {
                tokio::spawn(serve(conn));
            }
            Err(e) => {
                eprintln!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or_default();
    let number = |i: usize| {
        arg(i)
            .parse::<u64>()
            .unwrap_or_else(|_| panic!("argument {i} is a number"))
    };
    let target = || Arc::new(Target::new(arg(1), arg(2), arg(3)));
    match arg(0) {
        "echo" => echo(number(1) as u16).await,
        "once" => {
            if let Err(e) = once(target(), number(4) as usize).await {
                println!("failed: {e}");
                std::process::exit(1);
            }
            println!("ok");
        }
        "load" => {
            load(
                target(),
                number(4) as usize,
                number(5),
                number(6),
                number(7) as usize,
            )
            .await
        }
        "hold" => hold(target(), number(4) as usize).await,
        _ => {
            eprintln!("usage: ws echo|once|load|hold ... (see the top of src/main.rs)");
            std::process::exit(2);
        }
    }
}
