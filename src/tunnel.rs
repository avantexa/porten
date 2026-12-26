//! WebSockets carried outside Pingora, and those that go on when the proxy
//! is replaced (`websocket_handover`).
//!
//! An upgrade on a proxied route is answered here instead of by Pingora's
//! upstream side: the exchange with the upstream is done over a socket of
//! our own, and when the upstream agrees, the client's connection is taken
//! out of Pingora and carried by a loop of ours, which reads a socket only
//! when there is something in it, into the thread's piece. An idle
//! WebSocket so holds no buffer, where Pingora held some 70 KiB for one.
//!
//! A WebSocket is two sockets and the bytes between them, and sockets can
//! be given to another process. What stands in the way is that one of them
//! speaks TLS, which is state in this process. So with the setting on, the
//! client's TLS is moved into the kernel as the connection is taken. What
//! is left is two sockets that carry plain bytes, and those go to the proxy
//! that takes over, with what is known of the request. Without the setting,
//! or where the kernel does not do a client's cipher, its TLS stays with
//! rustls and the connection is carried here to its end (`stays_here`).
//!
//! Pingora does the TLS handshake, as it always did. Two additions to it
//! (in crates/porten-core, see FORK.md) let the connection's TLS state out.
//!
//! What has to be true for a connection to be handed over exactly, and how
//! it is made sure of:
//!
//! - Pingora holds none of the client's bytes but the head of the request:
//!   the stream it was lent counts what passed up after a head (`head`).
//!   If there is any, the connection stays with Pingora.
//! - Nothing that the client sent before it was answered is left in user
//!   space unseen. Just before the answer is written, the stream is read
//!   until it has nothing more: that empties Pingora's read buffer and has
//!   rustls make plain every whole record that has arrived. Those bytes go
//!   to the upstream first. From the answer on nothing is read here until
//!   the kernel has the keys, so what a client sends on being answered
//!   stays in its socket.
//! - Everything that was written has gone out: flushed before the switch.
//! - Of the upstream's bytes Pingora never has any: its stream is one of
//!   ours that keeps what was read, so what followed the answer's head is
//!   known. Over TLS, that stream is read a record at a time (`Records`),
//!   and its TLS goes into the kernel at the end of a record, with what
//!   rustls made plain and nobody read.
//!
//! One thing cannot be seen: part of a TLS record that rustls has read
//! while the rest was still on its way. That takes a client that sends
//! before its upgrade is answered, and a record in flight at that instant.
//! The kernel then gets the rest as if a record began there and refuses
//! it: the connection is closed, and nothing wrong is ever passed on.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::sync::atomic::{
    AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering::Relaxed, Ordering::SeqCst,
};
use std::sync::{Arc, LazyLock, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use porten_base::protocols::http::authority::validate_request_authority;
use porten_base::protocols::http::v1::client::HttpSession;
use porten_base::protocols::l4::stream::Stream as Socket;
use porten_base::protocols::raw_connect::ProxyDigest;
use porten_base::protocols::tls::SslDigest;
use porten_base::protocols::{
    ALPN, GetProxyDigest, GetSocketDigest, GetTimingDigest, Peek, Shutdown, SocketDigest, Ssl,
    Stream, UniqueID, UniqueIDType,
};
use porten_base::proxy::{ProxyHttp, Session};
use porten_base::upstreams::peer::Peer;
use porten_base::{Error, ErrorType, Result};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, Interest, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::goodbye::Frames;
use crate::limits::ROOM;
use crate::metrics::{self, SiteStats};
use crate::takeover::Passed;
use crate::upstream::InFlight;

/// Pingora's stream over TLS, as it comes back from being lent.
type OverTls = porten_base::protocols::tls::TlsStream<Socket>;
/// The rustls stream inside it.
type Tls = tokio_rustls::server::TlsStream<Socket>;

/// The ciphers that the kernel is asked to do.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Cipher {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl Cipher {
    const ALL: [Cipher; 3] = [
        Cipher::Aes128Gcm,
        Cipher::Aes256Gcm,
        Cipher::Chacha20Poly1305,
    ];

    /// The cipher in the name of a cipher suite, as rustls writes it.
    fn named(suite: &str) -> Option<Cipher> {
        [
            ("AES_128_GCM", Cipher::Aes128Gcm),
            ("AES_256_GCM", Cipher::Aes256Gcm),
            ("CHACHA20_POLY1305", Cipher::Chacha20Poly1305),
        ]
        .into_iter()
        .find_map(|(name, cipher)| suite.contains(name).then_some(cipher))
    }

    fn name(self) -> &'static str {
        match self {
            Cipher::Aes128Gcm => "AES-128-GCM",
            Cipher::Aes256Gcm => "AES-256-GCM",
            Cipher::Chacha20Poly1305 => "ChaCha20-Poly1305",
        }
    }
}

/// What the kernel of this machine does of TLS: which ciphers, for TLS 1.3
/// and for TLS 1.2. Found out once, at the start.
#[derive(Default, Debug, PartialEq)]
struct Able {
    tls13: Vec<Cipher>,
    tls12: Vec<Cipher>,
}

impl Able {
    /// Whether the kernel does the TLS of a connection, by the names that
    /// its handshake left: of the version and of the cipher suite.
    fn does(&self, version: &str, suite: &str) -> bool {
        let ciphers = match version {
            "TLSv1_3" => &self.tls13,
            "TLSv1_2" => &self.tls12,
            _ => return false,
        };
        Cipher::named(suite).is_some_and(|cipher| ciphers.contains(&cipher))
    }

    /// Whether the kernel does the TLS that rustls agreed on.
    fn takes(&self, suite: rustls::SupportedCipherSuite) -> bool {
        let version = match suite {
            rustls::SupportedCipherSuite::Tls12(_) => "TLSv1_2",
            rustls::SupportedCipherSuite::Tls13(_) => "TLSv1_3",
        };
        self.does(version, suite.suite().as_str().unwrap_or(""))
    }
}

/// Set once, at the start, where the setting is on and the system is one
/// that this is done on. Unset, nothing of this module runs.
static ABLE: OnceLock<Able> = OnceLock::new();

/// How an upstream is spoken to over TLS when its connection is carried
/// here. Made at the start, where the kernel does TLS; unset, a WebSocket
/// whose upstream is reached over TLS stays with Pingora.
static UPSTREAM_TLS: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();

/// The authorities of `UPSTREAM_TLS`, for upstreams with a `tls` block that
/// shows a certificate of the proxy's own but names none.
static UPSTREAM_ROOTS: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();

/// What Pingora's connector makes of the upstreams this proxy gives it
/// (`connectors/tls/rustls` in `porten-core`): TLS 1.2 and 1.3, the roots
/// that the system trusts or that `SSL_CERT_FILE` and `SSL_CERT_DIR` name,
/// read in the same way, and no certificate of the proxy's own. The name
/// that the certificate is held to is given with each connection. Unlike
/// Pingora's, it asks for HTTP/1.1 alone, which is all an upgrade is asked
/// over, and lets the secrets out of rustls, for the kernel.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn upstream_config() -> Result<(rustls::ClientConfig, Arc<rustls::RootCertStore>)> {
    let mut roots = rustls::RootCertStore::empty();
    porten_base::tls::load_platform_certs_incl_env_into_store(&mut roots)?;
    let roots = Arc::new(roots);
    let config = upstream_config_with(&roots, true, None)?;
    Ok((config, roots))
}

/// What Pingora makes for an upstream with settings of its own (the
/// `tls` block of a `reverse_proxy`): the authorities that it names in
/// place of the system's, the certificate the proxy shows, and no check of
/// the upstream's certificate with `verify off`, but for the signature
/// that proves the upstream has its key.
fn upstream_config_with(
    roots: &Arc<rustls::RootCertStore>,
    verify: bool,
    client: Option<&porten_base::utils::tls::CertKey>,
) -> Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13]);
    let builder =
        builder.map_err(|e| Error::because(ErrorType::InternalError, "the versions of TLS", e))?;
    let builder = match verify {
        true => builder.with_root_certificates(roots.clone()),
        false => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Unchecked(provider))),
    };
    let mut config = match client {
        None => builder.with_no_client_auth(),
        Some(client) => {
            let chain = std::iter::once(client.leaf())
                .chain(client.intermediates())
                .map(|c| rustls::pki_types::CertificateDer::from(c.borrow_raw_cert().clone()))
                .collect();
            let key = rustls::pki_types::PrivateKeyDer::try_from(client.key().clone())
                .map_err(|e| Error::explain(ErrorType::InvalidCert, e))?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| Error::because(ErrorType::InvalidCert, "the proxy's certificate", e))?
        }
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.enable_secret_extraction = true;
    Ok(config)
}

/// Takes the upstream's certificate unchecked, as `verify off` says, and
/// still checks that the upstream signed the handshake with its key, as
/// Pingora's verifier does.
#[derive(Debug)]
struct Unchecked(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for Unchecked {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The word by which a proxy that takes over says that it takes WebSockets
/// whose upstream is reached over TLS. One from before says nothing of
/// the kind, and is not given them.
pub const UPSTREAM_TLS_WORD: &str = "upstream-tls";

/// Whether WebSockets are handed over by this proxy.
pub fn on() -> bool {
    ABLE.get().is_some()
}

/// Turns the hand-over of WebSockets on, as the proxy starts. Looks at what
/// the kernel does of TLS and says so. Returns whether connections over
/// TLS may be handed over, for which their secrets have to be let out of
/// rustls.
pub fn begin() -> bool {
    #[cfg(not(target_os = "linux"))]
    {
        log::warn!(
            "websocket_handover does nothing on this system: it is done on Linux only, and WebSockets are closed over the grace period at a replacement as without it"
        );
        false
    }
    #[cfg(target_os = "linux")]
    {
        let able = match kernel::probe() {
            Ok(able) => able,
            Err(e) => {
                log::warn!(
                    "websocket_handover: this kernel does not do TLS ({e}; is the module `tls` loaded?), so WebSockets over TLS are closed over the grace period at a replacement, as without the setting; those without TLS are handed over"
                );
                Able::default()
            }
        };
        let names = |ciphers: &[Cipher]| {
            let names: Vec<&str> = ciphers.iter().map(|cipher| cipher.name()).collect();
            names.join(", ")
        };
        let missing: Vec<String> = [("TLS 1.3", &able.tls13), ("TLS 1.2", &able.tls12)]
            .into_iter()
            .flat_map(|(version, does)| {
                (Cipher::ALL.into_iter())
                    .filter(|cipher| !does.contains(cipher))
                    .map(move |cipher| format!("{} with {version}", cipher.name()))
            })
            .collect();
        let over_tls = !able.tls13.is_empty() || !able.tls12.is_empty();
        if over_tls {
            log::info!(
                "websocket_handover: WebSockets go to a proxy that takes over; the kernel does TLS 1.3 with {} and TLS 1.2 with {}",
                names(&able.tls13),
                names(&able.tls12)
            );
            if !missing.is_empty() {
                log::warn!(
                    "websocket_handover: the kernel does not do {}: WebSockets of clients that choose it are closed over the grace period at a replacement",
                    missing.join(", ")
                );
            }
            match upstream_config() {
                Ok((config, roots)) => {
                    let _ = UPSTREAM_TLS.set(Arc::new(config));
                    let _ = UPSTREAM_ROOTS.set(roots);
                }
                Err(e) => log::warn!(
                    "websocket_handover: WebSockets whose upstream is reached over TLS are closed over the grace period at a replacement, as without the setting: {}",
                    crate::proxy::reason(&e)
                ),
            }
        }
        let _ = ABLE.set(able);
        over_tls
    }
}

/// Why a WebSocket stays with Pingora although the setting is on: it is
/// then served as without the setting, and closed over the grace period
/// when the proxy is replaced.
#[derive(Clone, Copy)]
enum Stays {
    /// Its client sent more than the request before that was dealt with.
    SentEarly,
    /// The kernel does not do the cipher that its client chose.
    Cipher,
    /// Its upstream is spoken to over TLS that cannot be moved into the
    /// kernel: the kernel does not do the cipher that the upstream chose,
    /// or the upstream is not one of those reached as the proxy reaches
    /// them, with its certificate checked against the system's roots.
    UpstreamTls,
    /// Its request is not the plain upgrade that is answered here.
    Request,
    /// One of its ends had closed its side by the time its client's TLS
    /// was to be moved: the kernel takes TLS only on a connection open both
    /// ways, and one whose upstream has finished ends within a moment.
    Closing,
}

/// Why a connection that was carried here is closed where one that
/// Pingora serves would not have been.
#[derive(Clone, Copy)]
enum Cut {
    /// The first TLS record that the kernel was given was refused: the
    /// client had sent part of one before its upgrade was answered.
    EarlyRecord,
    /// The kernel refused a record later in the connection's life.
    Record,
    /// The client renewed its keys.
    KeyUpdate,
    /// The key has encrypted as much as the cipher allows.
    KeyLimit,
    /// The connection could not be taken, or its TLS not moved.
    Failed,
}

static STAYED: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];
static CUTS: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];
/// Connections given to a proxy that took over, and taken from one.
static GIVEN: AtomicU64 = AtomicU64::new(0);
static TAKEN: AtomicU64 = AtomicU64::new(0);
/// Those among them that came through a port and were never WebSockets.
static RAW_GIVEN: AtomicU64 = AtomicU64::new(0);
static RAW_TAKEN: AtomicU64 = AtomicU64::new(0);

/// How `all` connections that went to another proxy (`given`) or came from
/// one are called in the log: WebSockets, and those through ports among
/// them by their own name.
pub fn called(all: usize, given: bool) -> String {
    let raw = match given {
        true => RAW_GIVEN.load(Relaxed),
        false => RAW_TAKEN.load(Relaxed),
    };
    let raw = (raw as usize).min(all);
    match raw {
        0 => format!("{all} WebSockets"),
        _ => format!(
            "{} WebSockets and {raw} connections through ports",
            all - raw
        ),
    }
}
/// Connections carried here now.
static CARRIED: AtomicI64 = AtomicI64::new(0);

fn stays(why: Stays) {
    if on() {
        STAYED[why as usize].fetch_add(1, Relaxed);
    }
}

/// Said the first time a connection stays here because the proxy that took
/// over does not take it.
fn staying() {
    static SAID: AtomicBool = AtomicBool::new(false);
    if !SAID.swap(true, Relaxed) {
        log::warn!(
            "the proxy that took over is of a version that does not take WebSockets whose upstream is reached over TLS: those stay with this proxy, and are closed over its grace period"
        );
    }
}

/// The metrics of the hand-over, where it is on.
pub fn render(out: &mut String) {
    use std::fmt::Write;
    if !on() {
        return;
    }
    let mut line = |text: std::fmt::Arguments| {
        let _ = writeln!(out, "{text}");
    };
    line(format_args!(
        "# HELP porten_handover_websockets WebSockets that this proxy carries so that it can hand them to one that takes over."
    ));
    line(format_args!("# TYPE porten_handover_websockets gauge"));
    line(format_args!(
        "porten_handover_websockets {}",
        CARRIED.load(Relaxed).max(0)
    ));
    line(format_args!(
        "# HELP porten_handover_total WebSockets handed to a proxy that took over (given), and taken from the proxy before this one (taken)."
    ));
    line(format_args!("# TYPE porten_handover_total counter"));
    line(format_args!(
        "porten_handover_total{{direction=\"given\"}} {}",
        GIVEN.load(Relaxed)
    ));
    line(format_args!(
        "porten_handover_total{{direction=\"taken\"}} {}",
        TAKEN.load(Relaxed)
    ));
    line(format_args!(
        "# HELP porten_handover_stayed_total WebSockets that are served as without websocket_handover, and closed at a replacement: their client sent before it was answered (sent_early), the kernel does not do their cipher (cipher), or that of their upstream (upstream_tls), or their request is not a plain WebSocket upgrade (request), or their client or upstream had closed its side when the client's TLS was to move into the kernel (closing)."
    ));
    line(format_args!("# TYPE porten_handover_stayed_total counter"));
    for (reason, why) in [
        ("sent_early", Stays::SentEarly),
        ("cipher", Stays::Cipher),
        ("upstream_tls", Stays::UpstreamTls),
        ("request", Stays::Request),
        ("closing", Stays::Closing),
    ] {
        line(format_args!(
            "porten_handover_stayed_total{{reason=\"{reason}\"}} {}",
            STAYED[why as usize].load(Relaxed)
        ));
    }
    line(format_args!(
        "# HELP porten_handover_closed_total WebSockets closed because of websocket_handover: the kernel refused the first TLS record, of a client that sent before its upgrade was answered (early_record); it refused a later one (record); the client or the upstream renewed its TLS keys (key_update); a key had encrypted what the cipher allows (key_limit); the connection could not be taken (failed)."
    ));
    line(format_args!("# TYPE porten_handover_closed_total counter"));
    for (reason, why) in [
        ("early_record", Cut::EarlyRecord),
        ("record", Cut::Record),
        ("key_update", Cut::KeyUpdate),
        ("key_limit", Cut::KeyLimit),
        ("failed", Cut::Failed),
    ] {
        line(format_args!(
            "porten_handover_closed_total{{reason=\"{reason}\"}} {}",
            CUTS[why as usize].load(Relaxed)
        ));
    }
}

/// What the proxy says of a request whose connection is carried here.
pub struct Request {
    /// Who it is from, looking past trusted proxies.
    pub client: Option<IpAddr>,
    pub method: String,
    pub host: String,
    pub path: String,
    /// The name its site is counted by.
    pub site: String,
    pub upstream: String,
    pub began: Instant,
    /// How long either end may say nothing.
    pub timeout: Duration,
    pub stats: Option<Arc<SiteStats>>,
    pub in_flight: Option<InFlight>,
    /// What else the line of its request says: how long it waited for a
    /// place, whose certificate the client showed, and the rule that
    /// applied to it with what that did.
    pub queued: Option<Duration>,
    pub client_cert: Option<String>,
    pub security: Option<(String, String)>,
    /// What its refusals counted under, for a cookie that let it in.
    pub cleared: Option<String>,
    /// The trace it was part of, for its line.
    pub trace_id: Option<String>,
    /// What else its line says, by what the config picks: Apache's request
    /// line and who logged in, and the fields that are known when it is
    /// answered.
    pub lined: Lined,
}

/// What the line of a carried connection's request says that is known only
/// as it is answered.
#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct Lined {
    /// Whether it has no line, as its site says for its path.
    pub quiet: bool,
    pub user: Option<String>,
    /// The path and query as asked for, and the version of HTTP.
    pub target: String,
    pub version: String,
    pub referer: Option<String>,
    pub agent: Option<String>,
    /// Fields picked by the config, with their values.
    pub fields: Vec<(String, String)>,
}

/// What goes with a connection to the proxy that takes over.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct About {
    client: Option<IpAddr>,
    method: String,
    host: String,
    path: String,
    site: String,
    upstream: String,
    /// When the request began, in milliseconds since 1970.
    began: u64,
    /// Seconds that either end may say nothing.
    timeout: u64,
    /// With TLS in the kernel: what is known of its key.
    tls: Option<Key>,
    /// The same of the upstream's, which only a proxy that says so takes.
    upstream_tls: Option<Key>,
    /// Whether the client has been heard since its TLS was moved.
    heard: bool,
    /// Whether an end has said all it had to say: the other end has been
    /// told so, and is given a moment to say the same.
    client_done: bool,
    upstream_done: bool,
    /// How many times the connection was handed over.
    handed: u32,
    /// What else the line of its request says.
    queued_ms: Option<u64>,
    client_cert: Option<String>,
    security: Option<(String, String)>,
    cleared: Option<String>,
    trace_id: Option<String>,
    /// Whether it came through a port that passes on what connects to it:
    /// there was no request then, and its line says so.
    raw: bool,
    /// The bytes written to the upstream and to the client.
    sent: u64,
    received: u64,
    /// What else the line of its request says.
    lined: Lined,
    /// Seconds one end has to finish when the other has, where that is not
    /// the five of a WebSocket.
    linger: Option<u64>,
    /// Of a WebSocket: where what was read from the upstream, and from the
    /// client, stands in its frames, so that a close frame can be told to
    /// the client at a shutdown. None from a proxy before these.
    frames: Option<(Frames, Frames)>,
}

/// What is kept of a key that the kernel encrypts with, towards the client
/// or towards the upstream. Nobody renews it there, so the connection ends
/// before it has been used for more than its cipher allows.
#[derive(Serialize, Deserialize, Clone, Copy, Default, Debug, PartialEq)]
struct Key {
    /// The records it may encrypt, where the cipher has a limit.
    limit: Option<u64>,
    /// The records it has encrypted, at the most.
    sent: u64,
}

impl Key {
    /// The largest record, in bytes of what it carries.
    const RECORD: u64 = 16 * 1024;

    /// Counts a write of `bytes` to the kernel, which makes records of at
    /// most 16 KiB of it: one for each 16 KiB begun. Never fewer than it
    /// made: a record that a write left open is counted with that write,
    /// and what the next one adds to it is counted again.
    fn wrote(&mut self, bytes: usize) {
        self.sent = (self.sent).saturating_add((bytes as u64).div_ceil(Key::RECORD));
    }

    /// Whether another write of a whole buffer could pass the limit.
    fn used_up(&self) -> bool {
        let next = (PIECE as u64).div_ceil(Key::RECORD);
        (self.limit).is_some_and(|limit| self.sent.saturating_add(next) >= limit)
    }
}

/// What a carried connection is counted in while it is here.
struct Counted {
    stats: Option<Arc<SiteStats>>,
    _in_flight: Option<InFlight>,
    _room: crate::limits::Held<'static>,
    long_lived: crate::drain::Counted,
}

impl Counted {
    /// The request is one in progress already: the proxy counted it when
    /// it arrived.
    fn of(stats: Option<Arc<SiteStats>>, in_flight: Option<InFlight>) -> Counted {
        Counted::with(stats, in_flight, None)
    }

    /// As `of`, for a connection that may have its turn in a shutdown
    /// already: it was counted here before.
    fn with(
        stats: Option<Arc<SiteStats>>,
        in_flight: Option<InFlight>,
        turn: Option<crate::drain::Turn>,
    ) -> Counted {
        Counted {
            stats,
            _in_flight: in_flight,
            // The client's socket and the upstream's.
            _room: ROOM.hold(2),
            long_lived: crate::drain::Counted::with(turn),
        }
    }

    /// Returns when it is time to close the connection in a shutdown: the
    /// same moment in every way that it is served.
    fn moment(&self) -> impl Future<Output = ()> + Send + 'static + use<> {
        self.long_lived.moment()
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        metrics::IN_FLIGHT.fetch_sub(1, Relaxed);
    }
}

/// One connection among those that can be handed over, while this lives.
struct Ready;

impl Ready {
    fn new() -> Ready {
        CARRIED.fetch_add(1, Relaxed);
        Ready
    }
}

impl Drop for Ready {
    fn drop(&mut self) {
        CARRIED.fetch_sub(1, Relaxed);
    }
}

/// How long the upstream is waited for where the route says nothing.
const PATIENCE: Duration = Duration::from_secs(60);
/// The most that a client may have sent before its upgrade is answered.
const MOST_EARLY: usize = 256 * 1024;
/// How much is read from an end at once.
const PIECE: usize = 16 * 1024;

thread_local! {
    /// What is read from an end on its way to the other: one for each
    /// thread, and none for each connection. A connection that held two of
    /// its own held them for its whole life, for the most part while it
    /// said nothing: 32 KiB for each WebSocket, most of what a proxy with
    /// very many of them used. Only what the other end does not take at
    /// once is kept with the connection, for as long as it waits (`Held`).
    static PIECE_HERE: RefCell<Box<[u8]>> = RefCell::new(vec![0; PIECE].into_boxed_slice());
}

/// How long one end has to finish when the other has. Closing at once
/// would throw away what is on its way to it: a socket that is closed
/// while its end still sends is reset, and what it had not read is lost.
/// nginx waits five seconds in the same place (`lingering_timeout`).
const LINGER: Duration = Duration::from_secs(5);

/// Ends a connection from this side without a reset: says that nothing
/// more comes, and waits until the other end has closed too, for a moment
/// at the most.
async fn part(from: &TcpStream) {
    finish(from);
    let until = Instant::now() + LINGER;
    while Instant::now() < until {
        match from.ready(Interest::READABLE | Interest::ERROR).await {
            Ok(ready) if !ready.is_read_closed() && !ready.is_error() => {
                // What it still sends is not read, so this is asked again.
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            _ => return,
        }
    }
}

/// Tells an end that the other has said all: nothing more is sent to it.
fn finish(to: &TcpStream) {
    let _ = socket2::SockRef::from(to).shutdown(std::net::Shutdown::Write);
}

/// Tells an end whose TLS the kernel does that nothing more comes, as TLS
/// says it: a `close_notify` alert. Without one, a client that holds to
/// TLS takes the end of the stream for one that was cut, and what came
/// before it for maybe not all. Returns whether that is done, sent or
/// failed for good, or has to wait for room in its socket.
fn closing_said(to: &TcpStream) -> bool {
    let said = to.try_io(Interest::WRITABLE, || kernel::close_notify(to));
    !matches!(said, Err(e) if e.kind() == io::ErrorKind::WouldBlock)
}

/// The same, waiting for room for it, for so long at the most.
async fn say_closing(to: &TcpStream, within: Duration) {
    let said = async { while to.writable().await.is_ok() && !closing_said(to) {} };
    let _ = tokio::time::timeout(within, said).await;
}

/// Answers an upgrade request without Pingora's upstream side: connects to
/// the upstream that Pingora would have, sends the request's head, reads
/// the answer's, and passes it to the client. If the upstream agrees, the
/// connection is taken out of Pingora and carried from here on.
///
/// Returns `None` if this request is not one for here, and then nothing
/// has been done to it; else whether the request is finished, as a request
/// filter says it. `about` says what the proxy knows of the request, and
/// is asked when the connection is taken.
/// What a request's trace is told of a try that the tunnel makes, which
/// Pingora's hooks do not see.
pub trait Traced {
    /// The upstream answered the try under way.
    fn traced_answer(&mut self, status: u16);
    /// The try under way is given back to Pingora, which makes it again.
    fn traced_untried(&mut self);
}

pub async fn serve<P>(
    proxy: &P,
    session: &mut Session,
    ctx: &mut P::CTX,
    upstream_tls: bool,
    about: impl FnOnce(&Session, &mut P::CTX) -> Request,
) -> Result<Option<bool>>
where
    P: ProxyHttp + Send + Sync,
    P::CTX: Send + Sync + Traced,
{
    // Where the setting is on, how the kernel does TLS.
    let able = ABLE.get();
    // Only a connection that is ours to take: one that speaks HTTP/1.
    if !crate::head::lent() {
        return Ok(None);
    }
    // Pingora may hold nothing of the client's but the head of this
    // request. What has come from the socket since the head is counted
    // as it comes; a head that came behind another request was read with
    // what came behind it before it was waited for, and that is held in
    // the session.
    let held = (session.as_downstream().as_http1()).is_some_and(|h1| h1.holds_client_bytes());
    if crate::head::beyond() != Some(0) || held {
        stays(Stays::SentEarly);
        return Ok(None);
    }
    // Only the upgrade that WebSocket clients send. Whatever else asks
    // for an upgrade is Pingora's to deal with, which knows what to do
    // with each: it lets no other protocol through, such as HTTP/2 in
    // clear, behind which requests would pass that the proxy never saw.
    if !plain_upgrade(session.req_header()) {
        stays(Stays::Request);
        return Ok(None);
    }
    // A WebSocket goes to a proxy that takes over where the setting is on
    // and the kernel does its TLS, if it has any. Any other is kept here,
    // its TLS with rustls, and closed over the grace period at a
    // replacement as one that Pingora serves.
    let tls = session
        .digest()
        .and_then(|digest| digest.ssl_digest.clone());
    let handed = able.filter(|able| match &tls {
        Some(tls) => able.does(&tls.version, &tls.cipher),
        None => true,
    });
    if able.is_some() && handed.is_none() {
        stays(Stays::Cipher);
    }
    // One that is kept here has its upstream without TLS: where the route
    // has any over TLS, it is Pingora's, as it was, before an upstream is
    // chosen for it, which would be chosen again there.
    if handed.is_none() && upstream_tls {
        return Ok(None);
    }

    // The upstream, found and reached as Pingora would have: the next one
    // is tried where the proxy says so, and what failed is marked.
    let (peer, upstream) = loop {
        let peer = proxy.upstream_peer(session, ctx).await?;
        // Over TLS, only an upstream whose TLS can be done as Pingora does
        // it. Otherwise Pingora asks for the upstream again, and goes on
        // from there.
        let tls = match peer.is_tls() {
            true => tls_for(&peer),
            false => None,
        };
        if peer.is_tls() && tls.is_none() {
            stays(Stays::UpstreamTls);
            ctx.traced_untried();
            return Ok(None);
        }
        let to = crate::upstream::shown(peer.address());
        let wait = peer.options.connection_timeout.unwrap_or(PATIENCE);
        let context = || format!("connecting to {to}");
        let reached = match tokio::time::timeout(wait, reach(peer.address())).await {
            Err(_) => Err(Error::explain(ErrorType::ConnectTimedout, context())),
            Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
                Err(Error::because(ErrorType::ConnectRefused, context(), e))
            }
            Ok(Err(e)) => Err(Error::because(ErrorType::ConnectError, context(), e)),
            Ok(Ok(upstream)) => Ok(upstream),
        };
        // The handshake, given as long again, as Pingora gives it.
        let reached = match (reached, tls) {
            (Ok(socket), None) => {
                let _ = socket.set_nodelay(true);
                Ok(Upstream::Plain(socket))
            }
            (Ok(socket), Some((config, name))) => {
                let _ = socket.set_nodelay(true);
                let connector = tokio_rustls::TlsConnector::from(config);
                let shaken = connector.connect(name, Records::new(socket));
                match tokio::time::timeout(wait, shaken).await {
                    Err(_) => Err(Error::explain(ErrorType::ConnectTimedout, context())),
                    Ok(Err(e)) => Err(Error::because(ErrorType::TLSHandshakeFailure, context(), e)),
                    // What the kernel does not do stays with Pingora, which
                    // makes a connection of its own.
                    Ok(Ok(tls))
                        if !(tls.get_ref().1.negotiated_cipher_suite())
                            .is_some_and(|suite| handed.is_some_and(|able| able.takes(suite))) =>
                    {
                        stays(Stays::UpstreamTls);
                        ctx.traced_untried();
                        return Ok(None);
                    }
                    Ok(Ok(tls)) => Ok(Upstream::Tls(Box::new(tls))),
                }
            }
            (Err(e), _) => Err(e),
        };
        match reached {
            Ok(upstream) => break (peer, upstream),
            Err(e) => {
                let e = proxy.fail_to_connect(session, &peer, ctx, e.into_up());
                if !e.retry() {
                    return Err(e);
                }
                log::warn!(
                    "upstream {to} failed, trying again: {}",
                    crate::proxy::reason(&e)
                );
            }
        }
    };

    // The exchange is Pingora's: it writes the head and reads the answer
    // as it does for every request. The stream under it is ours, and
    // keeps what the upstream sent.
    let ours = Arc::new(parking_lot::Mutex::new(Ours {
        socket: Some(upstream),
        read: Vec::new(),
        keep: true,
    }));
    let stream: Stream = Box::new(OnLoan(ours.clone()));
    let mut exchange = HttpSession::new_with_options(stream, &*peer);
    let mut request = for_upstream(session.req_header())?;
    proxy
        .upstream_request_filter(session, &mut request, ctx)
        .await?;
    // What the filter made of it is held to what Pingora holds every
    // request to: one `Host`, as the request had, and nothing in it or in
    // the target that names another authority.
    if !request.headers.contains_key(http::header::HOST) {
        request.insert_header(http::header::HOST, "")?;
    }
    validate_request_authority(&request).map_err(|e| e.into_in())?;
    (exchange.write_request_header(Box::new(request)).await).map_err(|e| e.into_up())?;
    // Where the answer's head ends in what the upstream sent.
    let mut end = 0;
    let mut said_before = 0;
    let mut answer = loop {
        end += exchange.read_response().await.map_err(|e| e.into_up())?;
        let Some(answer) = exchange.resp_header() else {
            return Error::e_explain(ErrorType::InvalidHTTPHeader, "no answer was read");
        };
        let answer = answer.clone();
        // Something said on the way to the answer is passed on.
        if answer.status.is_informational() && answer.status.as_u16() != 101 {
            // Not without end: what was read is kept until the answer.
            said_before += 1;
            if said_before > 8 {
                let odd = "the upstream says more before its answer than is taken";
                return Err(Error::explain(ErrorType::InvalidHTTPHeader, odd).into_up());
            }
            session
                .write_response_header(Box::new(answer), false)
                .await?;
            continue;
        }
        break answer;
    };
    ctx.traced_answer(answer.status.as_u16());
    proxy.response_filter(session, &mut answer, ctx).await?;
    // An upgrade is one only if both sides say so: the upstream to the
    // request that was sent it, and what the filter left of its answer.
    if (answer.status.as_u16() == 101) != exchange.was_upgraded() {
        let odd = "the upstream and the proxy do not agree on whether this is an upgrade";
        return Err(Error::explain(ErrorType::InvalidHTTPHeader, odd).into_up());
    }

    if answer.status.as_u16() != 101 {
        // Refused: an answer like any other, passed on with its body as
        // the filter has it, which for a browser may be the site's page in
        // place of what the upstream said.
        ours.lock().keep = false;
        session
            .write_response_header(Box::new(answer), false)
            .await?;
        while let Some(piece) = exchange.read_body_bytes().await.map_err(|e| e.into_up())? {
            let mut piece = Some(piece);
            proxy.response_body_filter(session, &mut piece, false, ctx)?;
            if piece.as_ref().is_some_and(|piece| !piece.is_empty()) {
                session.write_response_body(piece, false).await?;
            }
        }
        let mut last = None;
        proxy.response_body_filter(session, &mut last, true, ctx)?;
        session.write_response_body(last, true).await?;
        return Ok(Some(true));
    }

    // The upstream's end, and what it sent behind its answer. Its TLS goes
    // into the kernel before the client hears anything: where that cannot
    // be done, the client is answered as where an upstream fails.
    let (upstream, mut to_client) = {
        let mut ours = ours.lock();
        let end = end.min(ours.read.len());
        let rest = ours.read.split_off(end);
        (ours.socket.take(), rest)
    };
    drop(exchange);
    let (upstream, upstream_tls) = match upstream {
        Some(Upstream::Plain(socket)) => (Some(socket), None),
        Some(Upstream::Tls(tls)) => {
            // The rest of a record on its way is a moment away.
            let moved = tokio::time::timeout(LOOK, kernel::moved_upstream(*tls)).await;
            match moved.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())) {
                Ok((socket, key, more)) => {
                    to_client.extend_from_slice(&more);
                    (Some(socket), Some(key))
                }
                Err(e) => {
                    let what = "moving the TLS of the upstream into the kernel";
                    return Err(Error::because(ErrorType::ReadError, what, e).into_up());
                }
            }
        }
        None => (None, None),
    };
    // What the client sent before this answer. From here to the switch
    // nothing is read, and what it sends on being answered stays in its
    // socket.
    let early = match crate::head::early(MOST_EARLY) {
        Ok(early) => early,
        Err(e) => {
            return Err(Error::because(
                ErrorType::ReadError,
                "what a client sent before its upgrade was answered",
                e,
            )
            .into_down());
        }
    };
    // Through Pingora, which flushes an answer of this kind at once; and
    // then the stream is ours again.
    session
        .write_response_header(Box::new(answer), false)
        .await?;
    let request = about(session, ctx);
    let about = About {
        client: request.client,
        method: request.method,
        host: request.host,
        path: request.path,
        site: request.site,
        upstream: request.upstream,
        began: (SystemTime::now() - request.began.elapsed())
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_millis() as u64),
        timeout: request.timeout.as_secs().max(1),
        queued_ms: request.queued.map(|queued| queued.as_millis() as u64),
        client_cert: request.client_cert,
        security: request.security,
        cleared: request.cleared,
        trace_id: request.trace_id,
        upstream_tls,
        lined: request.lined,
        ..About::default()
    };
    let counted = Counted::of(request.stats, request.in_flight);
    let (Some(client), Some(upstream)) = (crate::head::take().and_then(taken), upstream) else {
        ended(
            &about,
            &counted,
            End::Cut(
                Cut::Failed,
                "it could not be taken out of Pingora".to_string(),
            ),
        );
        return Ok(Some(true));
    };
    match handed {
        Some(_) => tokio::spawn(carry(client, upstream, to_client, early, about, counted)),
        None => tokio::spawn(stays_here(
            client, upstream, to_client, early, about, counted,
        )),
    };
    Ok(Some(true))
}

/// Carries a WebSocket that does not go to a proxy that takes over: one
/// without TLS as one that does, one with TLS with rustls doing it here.
/// Either way an idle one holds no buffer: its sockets are read only when
/// there is something in them, into the thread's piece.
async fn stays_here(
    client: Taken,
    upstream: TcpStream,
    to_client: Vec<u8>,
    early: Vec<u8>,
    about: About,
    counted: Counted,
) {
    let lost = |about: &About, counted: &Counted, e: io::Error| {
        let why = format!("it was lost as it was taken out of Pingora: {e}");
        ended(about, counted, End::Cut(Cut::Failed, why));
    };
    match client {
        Taken::Plain(mut socket) => {
            let client = match socket.flush().await {
                Ok(()) => own(*socket),
                Err(e) => Err(e),
            };
            match client {
                Ok(client) => {
                    let carried = Carried {
                        client,
                        upstream,
                        to_upstream: early,
                        to_client,
                        about,
                        counted,
                    };
                    between(carried, false).await;
                }
                Err(e) => lost(&about, &counted, e),
            }
        }
        Taken::Tls(mut tls) => {
            // All that was written goes out before the socket is ours.
            let client = match tls.flush().await {
                Ok(()) => {
                    let (socket, tls) = tls.into_inner();
                    own(socket).map(|client| (client, Box::new(tls)))
                }
                Err(e) => Err(e),
            };
            match client {
                Ok((client, tls)) => {
                    let carried = Carried {
                        client,
                        upstream,
                        to_upstream: early,
                        to_client,
                        about,
                        counted,
                    };
                    over_rustls(tls, carried).await;
                }
                Err(e) => lost(&about, &counted, e),
            }
        }
    }
}

/// Whether a request is the upgrade that WebSocket clients send, and
/// nothing else: `GET` with a path, over HTTP/1.1, one `Host`, no body,
/// `Upgrade: websocket`, and a `Connection` that names `Upgrade` and at
/// most `keep-alive` besides (Firefox sends both).
///
/// For such a request, what Pingora does to a request on its way to an
/// upstream comes to what `for_upstream` does. For any other it does
/// more: it takes out the headers that `Connection` names, refuses the
/// ones that may not be named, and drops upgrades to anything but a
/// WebSocket. None of that is repeated here; those requests are left to
/// Pingora.
fn plain_upgrade(request: &porten_base::http::RequestHeader) -> bool {
    use http::header::{CONNECTION, CONTENT_LENGTH, HOST, TRANSFER_ENCODING, UPGRADE};
    let one = |name| {
        let mut values = request.headers.get_all(name).iter();
        values.next().filter(|_| values.next().is_none())
    };
    let named: Vec<&[u8]> = (request.headers.get_all(CONNECTION).iter())
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .map(|token| token.trim_ascii())
        .filter(|token| !token.is_empty())
        .collect();
    let is = |token: &[u8], name: &str| token.eq_ignore_ascii_case(name.as_bytes());
    request.method == http::Method::GET
        && request.version == http::Version::HTTP_11
        && request.raw_path().starts_with(b"/")
        && request.uri.authority().is_none()
        && one(HOST).is_some_and(|host| !host.as_bytes().contains(&b'@'))
        && one(UPGRADE).is_some_and(|upgrade| is(upgrade.as_bytes(), "websocket"))
        && named.iter().any(|token| is(token, "upgrade"))
        && (named.iter()).all(|token| is(token, "upgrade") || is(token, "keep-alive"))
        && !request.headers.contains_key(CONTENT_LENGTH)
        && !request.headers.contains_key(TRANSFER_ENCODING)
}

/// The request as it goes to the upstream, before the proxy's own filter:
/// what Pingora makes of a plain upgrade (`plain_upgrade`) with its
/// standard policy for upstream requests. The headers that are for one
/// connection only are taken out, and the two of the upgrade are said
/// anew.
fn for_upstream(
    request: &porten_base::http::RequestHeader,
) -> Result<porten_base::http::RequestHeader> {
    use http::header;
    let mut request = request.clone();
    request.set_version(http::Version::HTTP_11);
    // First what `Connection` names, in its order, as Pingora does: of a
    // plain upgrade these are `Upgrade` and `Keep-Alive`. The order makes
    // no difference to what is sent but the order it is sent in.
    let named: Vec<http::HeaderName> = (request.headers.get_all(header::CONNECTION).iter())
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .filter_map(|token| http::HeaderName::from_bytes(token.trim_ascii()).ok())
        .collect();
    for name in &named {
        request.remove_header(name);
    }
    request.remove_header("keep-alive");
    request.remove_header("proxy-connection");
    request.remove_header(&header::PROXY_AUTHENTICATE);
    request.remove_header(&header::PROXY_AUTHORIZATION);
    request.remove_header(&header::TE);
    request.remove_header(&header::TRAILER);
    request.remove_header(&header::TRANSFER_ENCODING);
    request.remove_header(&header::CONNECTION);
    request.remove_header(&header::UPGRADE);
    request.remove_header("http2-settings");
    request.insert_header(header::CONNECTION, "Upgrade")?;
    request.insert_header(header::UPGRADE, "websocket")?;
    Ok(request)
}

/// The upstream's end of an upgrade until it is agreed: a socket, or one
/// whose TLS rustls does until then.
enum Upstream {
    Plain(TcpStream),
    Tls(Box<UpstreamTls>),
}

type UpstreamTls = tokio_rustls::client::TlsStream<Records<TcpStream>>;

impl AsyncRead for Upstream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Upstream::Plain(socket) => Pin::new(socket).poll_read(cx, buf),
            Upstream::Tls(tls) => Pin::new(&mut **tls).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Upstream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Upstream::Plain(socket) => Pin::new(socket).poll_write(cx, buf),
            Upstream::Tls(tls) => Pin::new(&mut **tls).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Upstream::Plain(socket) => Pin::new(socket).poll_flush(cx),
            Upstream::Tls(tls) => Pin::new(&mut **tls).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Upstream::Plain(socket) => Pin::new(socket).poll_shutdown(cx),
            Upstream::Tls(tls) => Pin::new(&mut **tls).poll_shutdown(cx),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Upstream::Plain(socket) => Pin::new(socket).poll_write_vectored(cx, bufs),
            Upstream::Tls(tls) => Pin::new(&mut **tls).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Upstream::Plain(socket) => socket.is_write_vectored(),
            Upstream::Tls(tls) => tls.is_write_vectored(),
        }
    }
}

/// The socket under an upstream's TLS, read one TLS record at a time:
/// rustls is given the head of a record and then its body, and never
/// anything of the record after. So where reading stops, at the end of a
/// record, the next byte in the socket begins one, and the kernel can take
/// the TLS over from there. The `ktls` crate reads so for the same reason
/// (its `CorkStream`), and OpenSSL, which moves TLS into the kernel too,
/// does it only where it reads without reading ahead.
struct Records<S> {
    socket: S,
    /// The head of the record that is being read, and how much of it has
    /// come.
    head: [u8; 5],
    got: usize,
    /// How much of its body is still to come.
    left: usize,
    /// Set when the kernel is to take over: at the end of a record,
    /// nothing more is read, and rustls is told that this is the end.
    stopped: bool,
}

impl<S> Records<S> {
    fn new(socket: S) -> Records<S> {
        Records {
            socket,
            head: [0; 5],
            got: 0,
            left: 0,
            stopped: false,
        }
    }

    /// Whether what has been read ends with a whole record.
    fn between(&self) -> bool {
        self.got == 0 && self.left == 0
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Records<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.stopped && this.between() {
            return Poll::Ready(Ok(()));
        }
        // To the end of the head or of the body, and no further.
        let want = match this.left {
            0 => this.head.len() - this.got,
            left => left,
        };
        let mut part = [0u8; 4096];
        let room = want.min(buf.remaining()).min(part.len());
        let mut into = ReadBuf::new(&mut part[..room]);
        std::task::ready!(Pin::new(&mut this.socket).poll_read(cx, &mut into))?;
        let read = into.filled();
        buf.put_slice(read);
        if this.left > 0 {
            this.left -= read.len();
        } else {
            this.head[this.got..this.got + read.len()].copy_from_slice(read);
            this.got += read.len();
            if this.got == this.head.len() {
                this.got = 0;
                this.left = usize::from(u16::from_be_bytes([this.head[3], this.head[4]]));
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Records<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }
}

/// How an upstream over TLS is spoken to from here, if it is one that this
/// is done for: one with the settings that the proxy gives its upstreams,
/// for which `upstream_config` does what Pingora would, or with those of a
/// `tls` block, for which `upstream_config_with` does. Any other is left to
/// Pingora, as is a name with an underscore, which Pingora changes before
/// it holds the certificate to it.
fn tls_for(
    peer: &porten_base::upstreams::peer::HttpPeer,
) -> Option<(Arc<rustls::ClientConfig>, ServerName<'static>)> {
    let config = UPSTREAM_TLS.get()?;
    let name = peer.sni();
    if name.is_empty() || name.contains('_') || !peer.verify_hostname() {
        return None;
    }
    let name = ServerName::try_from(name.to_string()).ok()?;
    let ca = peer.get_ca();
    let client = peer.get_client_cert_key();
    if peer.verify_cert() && ca.is_none() && client.is_none() {
        return Some((config.clone(), name));
    }
    // Made for each WebSocket, as Pingora makes one for each connection.
    let roots = match ca {
        None => UPSTREAM_ROOTS.get()?.clone(),
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            for authority in ca.iter() {
                let der =
                    rustls::pki_types::CertificateDer::from(authority.borrow_raw_cert().clone());
                roots.add(der).ok()?;
            }
            Arc::new(roots)
        }
    };
    let config = upstream_config_with(&roots, peer.verify_cert(), client.map(|c| &**c)).ok()?;
    Some((Arc::new(config), name))
}

/// The upstream's end of an exchange, and what has been read from it.
struct Ours {
    socket: Option<Upstream>,
    /// What the upstream has sent, for as long as that is kept.
    read: Vec<u8>,
    keep: bool,
}

/// What Pingora is given of it: everything goes to the socket, and what is
/// read is kept as well.
struct OnLoan(Arc<parking_lot::Mutex<Ours>>);

impl AsyncRead for OnLoan {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut ours = self.0.lock();
        let ours = &mut *ours;
        let Some(socket) = ours.socket.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        let before = buf.filled().len();
        let read = Pin::new(socket).poll_read(cx, buf);
        if ours.keep {
            ours.read.extend_from_slice(&buf.filled()[before..]);
        }
        read
    }
}

impl AsyncWrite for OnLoan {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.0.lock().socket.as_mut() {
            Some(socket) => Pin::new(socket).poll_write(cx, buf),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.0.lock().socket.as_mut() {
            Some(socket) => Pin::new(socket).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.0.lock().socket.as_mut() {
            Some(socket) => Pin::new(socket).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.0.lock().socket.as_mut() {
            Some(socket) => Pin::new(socket).poll_write_vectored(cx, bufs),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn is_write_vectored(&self) -> bool {
        (self.0.lock().socket.as_ref()).is_some_and(|socket| socket.is_write_vectored())
    }
}

impl std::fmt::Debug for OnLoan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the upstream of an upgrade")
    }
}

#[async_trait]
impl Shutdown for OnLoan {
    async fn shutdown(&mut self) {
        let socket = self.0.lock().socket.take();
        if let Some(mut socket) = socket {
            let _ = AsyncWriteExt::shutdown(&mut socket).await;
        }
    }
}

impl UniqueID for OnLoan {
    fn id(&self) -> UniqueIDType {
        0
    }
}

impl Ssl for OnLoan {
    fn get_ssl_digest(&self) -> Option<Arc<SslDigest>> {
        None
    }

    fn selected_alpn_proto(&self) -> Option<ALPN> {
        None
    }
}

impl GetTimingDigest for OnLoan {
    fn get_timing_digest(&self) -> porten_base::protocols::Timings {
        Default::default()
    }
}

impl GetProxyDigest for OnLoan {
    fn get_proxy_digest(&self) -> Option<Arc<ProxyDigest>> {
        None
    }
}

impl GetSocketDigest for OnLoan {
    fn get_socket_digest(&self) -> Option<Arc<SocketDigest>> {
        None
    }
}

#[async_trait]
impl Peek for OnLoan {}

/// Told when the connections carried here begin to go to another proxy.
static PASS: LazyLock<watch::Sender<bool>> = LazyLock::new(|| watch::channel(false).0);

/// The connections carried here go to the proxy that has taken over, a few
/// at a time: each stops only for as long as its own few take to go over,
/// and the others go on meanwhile. Stopping them all at once had the last
/// of 150,000 wait two seconds and more for the rest, and a million would
/// have waited a quarter of a minute.
///
/// `turns` gives the next few their turn, and says how many there were.
/// From the first call on, a connection that has just been answered does
/// not wait for its first bytes before it waits for its turn.
pub fn turns(few: usize) -> usize {
    PASS.send_if_modified(|pass| !std::mem::replace(pass, true));
    let over_tls = crate::takeover::takes_upstream_tls();
    let (called, passed_over) = QUEUE.lock().next(few, over_tls);
    if passed_over {
        staying();
    }
    for turn in &called {
        turn.give();
    }
    called.len()
}

/// The connections that wait for their turn.
static QUEUE: parking_lot::Mutex<Queue> = parking_lot::const_mutex(Queue::new());

/// Connections in the order in which they came to wait, the first to go
/// first.
struct Queue {
    next: u64,
    /// Each with whether its upstream is reached over TLS.
    waiting: BTreeMap<u64, (bool, Arc<Turn>)>,
    /// Every one that waited has had its turn: one that comes to wait now
    /// has its turn at once.
    over: bool,
    /// Whether those whose upstream is reached over TLS are given a turn:
    /// the proxy that took over takes them.
    over_tls: bool,
}

impl Queue {
    const fn new() -> Queue {
        Queue {
            next: 0,
            waiting: BTreeMap::new(),
            over: false,
            over_tls: false,
        }
    }

    /// A place for one more, and its turn.
    fn join(&mut self, upstream_tls: bool) -> (u64, Arc<Turn>) {
        let (at, turn) = (self.next, Arc::new(Turn::default()));
        self.next += 1;
        match self.over {
            true if !upstream_tls || self.over_tls => turn.give(),
            true => {}
            false => drop(self.waiting.insert(at, (upstream_tls, turn.clone()))),
        }
        (at, turn)
    }

    fn leave(&mut self, at: u64) {
        self.waiting.remove(&at);
    }

    /// Takes the next `few` out, to be given their turn. Fewer means that
    /// every one has had its turn. Where `over_tls` is not set, those whose
    /// upstream is reached over TLS are taken out and given none, and it
    /// says whether there were such.
    fn next(&mut self, few: usize, over_tls: bool) -> (Vec<Arc<Turn>>, bool) {
        self.over_tls = over_tls;
        let mut called = Vec::with_capacity(few.min(self.waiting.len()));
        let mut passed_over = false;
        while called.len() < few
            && let Some((_, (upstream_tls, turn))) = self.waiting.pop_first()
        {
            match upstream_tls && !over_tls {
                true => passed_over = true,
                false => called.push(turn),
            }
        }
        self.over |= called.len() < few;
        (called, passed_over)
    }
}

/// Whether a connection's turn has come, and whom to tell when it does.
#[derive(Default)]
struct Turn(parking_lot::Mutex<(bool, Option<Waker>)>);

impl Turn {
    fn give(&self) {
        let waker = {
            let mut turn = self.0.lock();
            turn.0 = true;
            turn.1.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn poll_come(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut turn = self.0.lock();
        if turn.0 {
            return Poll::Ready(());
        }
        if !(turn.1.as_ref()).is_some_and(|waker| waker.will_wake(cx.waker())) {
            turn.1 = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

/// A connection's place in the queue, for as long as it is carried here.
struct Place {
    at: u64,
    turn: Arc<Turn>,
}

/// Connections that hold a place: those that may still go to a proxy that
/// takes over. One is given to that proxy, and counted on its way there
/// (`takeover::pass_tunnel`), before its place is let go.
static PLACES: AtomicUsize = AtomicUsize::new(0);

/// How many connections may still go to a proxy that takes over.
pub fn places() -> usize {
    PLACES.load(SeqCst)
}

impl Place {
    fn take(upstream_tls: bool) -> Place {
        PLACES.fetch_add(1, SeqCst);
        let (at, turn) = QUEUE.lock().join(upstream_tls);
        Place { at, turn }
    }

    async fn come(&self) {
        std::future::poll_fn(|cx| self.turn.poll_come(cx)).await;
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        QUEUE.lock().leave(self.at);
        PLACES.fetch_sub(1, SeqCst);
    }
}

/// The client's end of a connection that was taken out of Pingora.
enum Taken {
    /// Without TLS.
    Plain(Box<Socket>),
    /// With TLS, which is still rustls's.
    Tls(Box<Tls>),
}

/// What Pingora was lent, as what it is.
fn taken(stream: Stream) -> Option<Taken> {
    let any = stream.into_any();
    let any = match any.downcast::<OverTls>() {
        Ok(tls) => match tls.into_rustls()? {
            tokio_rustls::TlsStream::Server(tls) => return Some(Taken::Tls(Box::new(tls))),
            tokio_rustls::TlsStream::Client(_) => return None,
        },
        Err(any) => any,
    };
    any.downcast::<Socket>().ok().map(Taken::Plain)
}

/// Connects to an upstream, over TCP or a Unix socket.
///
/// A Unix socket is carried as a `TcpStream` of the same descriptor: what
/// is done with a connection here is done by its number, reading, writing,
/// waiting until it can be, and shutting a direction, which is all the same
/// for either kind; nothing asks it for an address, and TLS is not done
/// over one. So it is handed over as any other, and the proxy that takes it
/// opens it the same way.
async fn reach(to: &crate::upstream::PeerAddr) -> io::Result<TcpStream> {
    match to {
        crate::upstream::PeerAddr::Inet(at) => TcpStream::connect(at).await,
        crate::upstream::PeerAddr::Unix(at) => {
            let path = at.as_pathname().ok_or(io::ErrorKind::InvalidInput)?;
            let socket = tokio::net::UnixStream::connect(path).await?.into_std()?;
            open(OwnedFd::from(socket))
        }
    }
}

/// A socket of our own for the one inside Pingora's, which is then let go.
/// Pingora gives a socket as a number only.
fn own(socket: Socket) -> io::Result<TcpStream> {
    use std::os::fd::AsRawFd;
    let ours = crate::takeover::duplicate(socket.as_raw_fd())?;
    drop(socket);
    open(ours)
}

fn open(socket: OwnedFd) -> io::Result<TcpStream> {
    let socket = std::net::TcpStream::from(socket);
    socket.set_nonblocking(true)?;
    TcpStream::from_std(socket)
}

/// Carries a connection that was taken out of Pingora. `to_client` is what
/// the upstream sent behind its answer, `early` what the client sent
/// before it had that answer.
///
/// What is done before the connection is carried, with TLS above all, takes
/// much more room than carrying it, and a task keeps the room of its
/// largest step for its whole life. So that is done in room of its own,
/// given back when it is over: without, each WebSocket held 5.5 KB for good
/// where carrying it takes 1.8.
async fn carry(
    client: Taken,
    upstream: TcpStream,
    to_client: Vec<u8>,
    early: Vec<u8>,
    about: About,
    counted: Counted,
) {
    let ready = Box::pin(prepared(client, upstream, to_client, early, about, counted)).await;
    if let Some(carried) = ready {
        between(carried, true).await;
    }
}

/// Makes a connection that was taken out of Pingora one to carry, with its
/// TLS in the kernel if it has any. `None` where it is not to be carried:
/// it has then been served to its end here, or it has ended.
async fn prepared(
    client: Taken,
    upstream: TcpStream,
    to_client: Vec<u8>,
    early: Vec<u8>,
    mut about: About,
    counted: Counted,
) -> Option<Carried> {
    let lost = |about: &About, counted: &Counted, e: io::Error| {
        let why = format!("it was lost as it was taken out of Pingora: {e}");
        ended(about, counted, End::Cut(Cut::Failed, why));
        None
    };
    let tls = match client {
        // Without TLS there is nothing to move, and nothing that could be
        // held back: what the client sent early are bytes like any.
        Taken::Plain(mut socket) => {
            let client = match socket.flush().await {
                Ok(()) => own(*socket),
                Err(e) => Err(e),
            };
            return match client {
                Ok(client) => Some(Carried {
                    client,
                    upstream,
                    to_upstream: early,
                    to_client,
                    about,
                    counted,
                }),
                Err(e) => lost(&about, &counted, e),
            };
        }
        Taken::Tls(tls) => *tls,
    };
    // A client that has sent before it was answered may have sent more
    // than has arrived: part of a TLS record, which rustls would hold and
    // nothing could tell. So its TLS stays where it is, with rustls, which
    // takes the rest of that record when it comes. The connection is
    // served from here, and not handed over.
    if !early.is_empty() {
        stays(Stays::SentEarly);
        let tls = Taken::Tls(Box::new(tls));
        stays_here(tls, upstream, to_client, early, about, counted).await;
        return None;
    }
    // One that seems to have waited may still have sent the beginning of
    // a record, of which nothing whole has come. That is seen when its
    // next bytes come: looked at in its socket, not taken.
    let of_upstream = Reading::of_upstream(&about);
    let mut received = 0;
    // The frames to the client are followed from the switch on, through
    // what goes out while the client is waited for. Of the client nothing
    // has been read yet. A connection through a port has no frames.
    let mut out = (!about.raw).then(Frames::new);
    let moment = counted.moment();
    let looked = waited(
        tls,
        upstream,
        of_upstream,
        to_client,
        &mut received,
        out.as_mut(),
        moment,
    )
    .await;
    about.received += received;
    about.frames = out.map(|out| (out, Frames::new()));
    let (tls, upstream) = match looked {
        Ok(Waited::Record(tls, upstream)) => (tls, upstream),
        // Its TLS stays with rustls: what the client sent is not yet looked
        // at, and the connection ends within a moment anyway. The upstream's
        // end is passed on by rustls; the client may still send.
        Ok(Waited::UpstreamEnded(mut tls, upstream, clean)) => {
            stays(Stays::Closing);
            about.upstream_done = true;
            if clean {
                tls.get_mut().1.send_close_notify();
            }
            let tls = Taken::Tls(tls);
            stays_here(tls, upstream, Vec::new(), Vec::new(), about, counted).await;
            return None;
        }
        Ok(Waited::Middle(tls, upstream)) => {
            stays(Stays::SentEarly);
            let tls = Taken::Tls(tls);
            stays_here(tls, upstream, Vec::new(), Vec::new(), about, counted).await;
            return None;
        }
        Ok(Waited::Ended(end)) => {
            ended(&about, &counted, end);
            return None;
        }
        Err(e) => return lost(&about, &counted, e),
    };
    match kernel::moved(*tls).await {
        // Served by rustls to its end, as one that is not handed over.
        Err(NotMoved::Kept(tls)) => {
            stays(Stays::Closing);
            let tls = Taken::Tls(tls);
            stays_here(tls, upstream, Vec::new(), Vec::new(), about, counted).await;
            None
        }
        Err(NotMoved::Lost(e)) => lost(&about, &counted, e),
        Ok((client, key, more)) => {
            about.tls = Some(key);
            // What rustls made plain of the client and nobody read: the
            // first of its frames, which wait for the upstream.
            if let Some((_, back)) = about.frames.as_mut() {
                back.take(&more);
            }
            Some(Carried {
                client,
                upstream,
                to_upstream: more,
                to_client: Vec::new(),
                about,
                counted,
            })
        }
    }
}

/// Why a client's TLS was not moved into the kernel.
enum NotMoved {
    /// It is still with rustls, untouched: the kernel would not take it.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Kept(Box<Tls>),
    /// The connection is lost.
    Lost(io::Error),
}

impl From<io::Error> for NotMoved {
    fn from(e: io::Error) -> NotMoved {
        NotMoved::Lost(e)
    }
}

/// What the first bytes of a client after its answer showed.
enum Waited {
    /// They begin a TLS record, or none have come: nothing of the client's
    /// is in rustls, and its TLS can be moved.
    Record(Box<Tls>, TcpStream),
    /// They are the middle of a record, whose beginning rustls has.
    Middle(Box<Tls>, TcpStream),
    /// None have come, and the upstream has said all it had to say: as its
    /// protocol says it, or by just stopping.
    UpstreamEnded(Box<Tls>, TcpStream, bool),
    /// The connection ended before any came.
    Ended(End),
}

/// How long a client's next bytes are waited for before its TLS is moved.
/// The rest of a record that was on its way when the answer was written
/// has come by then.
const LOOK: Duration = Duration::from_secs(1);

/// Whether these bytes, the first of what a client sent, can be the head
/// of a TLS record: its type, the version that every record says since
/// TLS 1.2, and a length that a record may have.
fn begins_a_record(first: &[u8]) -> bool {
    let length = usize::from(first[3]) << 8 | usize::from(first[4]);
    (20..=23).contains(&first[0]) && first[1..3] == [3, 3] && (1..=16384 + 2048).contains(&length)
}

/// Serves a connection whose upgrade has just been answered until its
/// client sends something, for a second at the most, and looks at that
/// without taking it: at the head of a record, the client has waited for
/// its answer, as it should. Until then nothing is read from the client,
/// and what the upstream sends goes out through rustls.
async fn waited(
    mut client: Tls,
    upstream: TcpStream,
    of_upstream: Reading,
    to_client: Vec<u8>,
    received: &mut u64,
    mut frames: Option<&mut Frames>,
    moment: impl Future<Output = ()>,
) -> io::Result<Waited> {
    use std::os::fd::AsRawFd;
    if let Some(frames) = frames.as_deref_mut() {
        frames.take(&to_client);
    }
    client.write_all(&to_client).await?;
    client.flush().await?;
    // What goes to the client meanwhile is counted with the rest.
    *received += to_client.len() as u64;
    // The same socket, to look into: what is seen stays in it.
    let socket = open(crate::takeover::duplicate(client.get_ref().0.as_raw_fd())?)?;
    let began = Instant::now();
    let seen = async {
        let mut first = [0u8; 5];
        loop {
            match socket.peek(&mut first).await {
                Ok(0) | Err(_) => return None,
                Ok(5) => return Some(begins_a_record(&first)),
                // A head in pieces: the rest of it is a moment away.
                Ok(_) if began.elapsed() > LOOK => return Some(false),
                Ok(_) => tokio::time::sleep(Duration::from_millis(2)).await,
            }
        }
    };
    let mut pass = PASS.subscribe();
    let passing = async { drop(pass.wait_for(|pass| *pass).await) };
    let long_enough = tokio::time::sleep(LOOK);
    tokio::pin!(seen, passing, moment, long_enough);
    loop {
        tokio::select! {
            biased;
            seen = &mut seen => return Ok(match seen {
                Some(true) => Waited::Record(Box::new(client), upstream),
                Some(false) => Waited::Middle(Box::new(client), upstream),
                None => Waited::Ended(End::Left),
            }),
            // To the next proxy as it is, or on with nothing seen.
            () = &mut passing => return Ok(Waited::Record(Box::new(client), upstream)),
            () = &mut long_enough => return Ok(Waited::Record(Box::new(client), upstream)),
            // Where the WebSockets go to another proxy, this one does too.
            () = &mut moment => {
                if crate::takeover::tunnels_go() {
                    return Ok(Waited::Record(Box::new(client), upstream));
                }
                // Told so, as one that is carried is: nothing has been
                // read of the client, so its frames are followed from
                // their start.
                if let Some(frames) = frames {
                    drop(upstream);
                    crate::goodbye::say(&mut client, *frames, Frames::new()).await;
                }
                return Ok(Waited::Ended(End::Shutdown));
            }
            readable = upstream.readable() => {
                if readable.is_err() {
                    return Ok(Waited::Ended(End::Left));
                }
                // Only what came is kept, while rustls takes it. Session
                // tickets of an upstream over TLS are passed over.
                let read = PIECE_HERE.with_borrow_mut(|piece| {
                    let got = match of_upstream {
                        Reading::Plain => upstream.try_read(piece).map(Got::Bytes),
                        _ => upstream.try_io(Interest::READABLE, || kernel::record(&upstream, piece)),
                    };
                    got.map(|got| match got {
                        Got::Bytes(n) => (got, piece[..n].to_vec()),
                        got => (got, Vec::new()),
                    })
                });
                let clean = match &read {
                    Ok((Got::Bytes(0), _)) => Some(of_upstream == Reading::Plain),
                    Ok((Got::Closing, _)) => Some(true),
                    Ok((Got::Record(21), _)) => Some(false),
                    _ => None,
                };
                if let Some(clean) = clean {
                    return Ok(Waited::UpstreamEnded(Box::new(client), upstream, clean));
                }
                match read {
                    Ok((Got::Tickets, _)) => {}
                    Ok((Got::Bytes(_), read)) => {
                        if let Some(frames) = frames.as_deref_mut() {
                            frames.take(&read);
                        }
                        client.write_all(&read).await?;
                        client.flush().await?;
                        *received += read.len() as u64;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    _ => return Ok(Waited::Ended(End::Left)),
                }
            },
        }
    }
}

/// A socket read and written as far as it goes without waiting, for
/// rustls.
struct AtOnce<'a>(&'a TcpStream);

impl io::Read for AtOnce<'_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        self.0.try_read(into)
    }
}

impl io::Write for AtOnce<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.try_write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The client's end of a connection kept here with its TLS, as a stream:
/// for what is said to it as it is closed.
struct OverRustls<'a> {
    tls: &'a mut rustls::ServerConnection,
    socket: &'a TcpStream,
}

impl OverRustls<'_> {
    fn poll_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tls.wants_write() {
            match self.tls.write_tls(&mut AtOnce(self.socket)) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::task::ready!(self.socket.poll_write_ready(cx))?;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for OverRustls<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        use std::io::Read;
        let this = self.get_mut();
        loop {
            match this.tls.reader().read(buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            match this.tls.read_tls(&mut AtOnce(this.socket)) {
                Ok(0) => return Poll::Ready(Ok(())),
                Ok(_) => {
                    let processed = this.tls.process_new_packets();
                    processed.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    std::task::ready!(this.poll_out(cx))?;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::task::ready!(this.socket.poll_read_ready(cx))?;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl AsyncWrite for OverRustls<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        use std::io::Write;
        let this = self.get_mut();
        std::task::ready!(this.poll_out(cx))?;
        Poll::Ready(this.tls.writer().write(bytes))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_out(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.tls.send_close_notify();
        this.poll_out(cx)
    }
}

/// What a turn of a connection kept with its TLS came to.
enum Turned {
    /// Nothing more moves without waiting.
    Still,
    /// It could go on, but others have their turn first.
    Busy,
    /// It is over.
    Over(End),
}

/// Waits until `socket` is ready for what is asked, or for good if nothing
/// is: for its errors too, until one has been seen, which stays.
async fn ready_for(
    socket: &TcpStream,
    asked: Option<Interest>,
    errors: bool,
) -> io::Result<tokio::io::Ready> {
    match (asked, errors) {
        (Some(asked), true) => socket.ready(asked | Interest::ERROR).await,
        (Some(asked), false) => socket.ready(asked).await,
        (None, _) => std::future::pending().await,
    }
}

/// Passes bytes between a client whose TLS is rustls's and its upstream,
/// until one ends, its moment in a shutdown comes, or nothing is said for
/// the route's `timeout`. As `between` does: each direction goes by itself,
/// what one end does not take at once waits for it, and while it waits
/// nothing more is read of the other. So at most a piece waits each way,
/// and a connection where nothing moves holds no buffer but rustls's own.
async fn over_rustls(mut tls: Box<rustls::ServerConnection>, carried: Carried) {
    let Carried {
        client,
        upstream,
        to_upstream,
        to_client,
        mut about,
        counted,
    } = carried;
    // Frames are followed from the switch, where nothing has gone either
    // way but this, or on from where they were followed before. A
    // connection through a port has none.
    let (mut to_client_frames, mut from_client_frames) = match about.raw {
        true => (None, None),
        false => {
            let frames = about.frames.take();
            let (mut out, mut back) = frames.unwrap_or_else(|| (Frames::new(), Frames::new()));
            out.take(&to_client);
            back.take(&to_upstream);
            (Some(out), Some(back))
        }
    };
    // An upstream over TLS has its TLS in the kernel: read a record at a
    // time, told that the client has finished as TLS says it, and its key
    // counted.
    let tls_upstream = Reading::of_upstream(&about) != Reading::Plain;
    let mut owe_upstream = false;
    // An upstream over TLS that ended without saying so may have been cut
    // off, and the client is not told that it has all.
    let mut upstream_cut = false;
    {
        use std::io::Write;
        // Into rustls, which holds it until the client takes it: all of
        // it. From here on rustls is given a piece at a time, and only
        // once it has written the one before.
        tls.set_buffer_limit(None);
        let _ = tls.writer().write_all(&to_client);
    }
    about.received += to_client.len() as u64;
    let mut up = Held::of(to_upstream);
    // Once the upstream is done, rustls says so, and when that has gone
    // out the client is told no more comes.
    let mut client_finished = false;
    let quiet = Duration::from_secs(about.timeout.max(1));
    let linger = about.linger.map_or(LINGER, Duration::from_secs);
    let (mut client_spoke, mut upstream_spoke) = (Instant::now(), Instant::now());
    let patience = tokio::time::sleep(quiet);
    let moment = counted.moment();
    tokio::pin!(patience, moment);
    // When one end has finished, the other has a moment to do so.
    if about.client_done || about.upstream_done {
        patience.as_mut().reset((Instant::now() + linger).into());
    }
    // Which socket has said that it failed. What came before the failure
    // is still read, and passed on as the other end takes it; the
    // connection ends when that socket is read and gives nothing.
    let (mut client_failed, mut upstream_failed) = (false, false);
    let end = loop {
        let (client_was_done, upstream_was_done) = (about.client_done, about.upstream_done);
        let turned = PIECE_HERE.with_borrow_mut(|piece| {
            let mut turns = 0;
            loop {
                let mut moved = false;
                // What rustls has for the client.
                while tls.wants_write() {
                    match tls.write_tls(&mut AtOnce(&client)) {
                        Ok(0) => return Turned::Over(End::Left),
                        Ok(_) => moved = true,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => return Turned::Over(End::Left),
                    }
                }
                if about.upstream_done && !client_finished && !tls.wants_write() {
                    finish(&client);
                    client_finished = true;
                }
                // What waits for the upstream.
                if !up.is_empty() {
                    match upstream.try_write(up.waiting()) {
                        Ok(0) => return Turned::Over(End::Left),
                        Ok(n) => {
                            up.taken(n);
                            about.sent += n as u64;
                            moved = true;
                            if let Some(end) = upstream_key(&mut about, n) {
                                return Turned::Over(end);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => return Turned::Over(End::Left),
                    }
                }
                if owe_upstream && closing_said(&upstream) {
                    owe_upstream = false;
                    finish(&upstream);
                    moved = true;
                }
                // From the client, while nothing of its waits.
                if up.is_empty() && !about.client_done {
                    use std::io::Read;
                    match tls.reader().read(piece) {
                        // It said that it closes, and so is the upstream.
                        Ok(0) => {
                            about.client_done = true;
                            owe_upstream = tls_upstream && !closing_said(&upstream);
                            if !owe_upstream {
                                finish(&upstream);
                            }
                            moved = true;
                        }
                        Ok(n) => {
                            if let Some(frames) = from_client_frames.as_mut() {
                                frames.take(&piece[..n]);
                            }
                            let wrote = match upstream.try_write(&piece[..n]) {
                                Ok(wrote) => wrote,
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
                                Err(_) => return Turned::Over(End::Left),
                            };
                            about.sent += wrote as u64;
                            up = Held::of(piece[wrote..n].to_vec());
                            if let Some(end) = upstream_key(&mut about, wrote) {
                                return Turned::Over(end);
                            }
                            about.heard = true;
                            client_spoke = Instant::now();
                            moved = true;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            match tls.read_tls(&mut AtOnce(&client)) {
                                // Gone without saying so.
                                Ok(0) => {
                                    about.client_done = true;
                                    finish(&upstream);
                                    moved = true;
                                }
                                Ok(_) => {
                                    if let Err(e) = tls.process_new_packets() {
                                        // Told why, as far as it goes.
                                        let _ = tls.write_tls(&mut AtOnce(&client));
                                        let why = format!("its client broke TLS: {e}");
                                        return Turned::Over(End::Broke(why));
                                    }
                                    moved = true;
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                                Err(_) => return Turned::Over(End::Left),
                            }
                        }
                        Err(_) => return Turned::Over(End::Left),
                    }
                }
                // From the upstream, while nothing for the client waits.
                if !tls.wants_write() && !about.upstream_done {
                    let got = match tls_upstream {
                        true => upstream.try_io(Interest::READABLE, || kernel::record(&upstream, piece)),
                        false => upstream.try_read(piece).map(Got::Bytes),
                    };
                    match got {
                        // Of no use here, and passed over.
                        Ok(Got::Tickets) => moved = true,
                        // It said that it closes, or just stopped.
                        Ok(got @ (Got::Bytes(0) | Got::Closing | Got::Record(21))) => {
                            about.upstream_done = true;
                            match got {
                                Got::Closing => tls.send_close_notify(),
                                Got::Bytes(0) if !tls_upstream => tls.send_close_notify(),
                                _ => upstream_cut = true,
                            }
                            moved = true;
                        }
                        Ok(Got::Record(_)) => {
                            let why = "its upstream renews its TLS keys, which the kernel that has its TLS does not follow";
                            return Turned::Over(End::Cut(Cut::KeyUpdate, why.to_string()));
                        }
                        Err(e) if tls_upstream && refusal(&e) => {
                            let why = format!("a TLS record from its upstream was refused ({e})");
                            return Turned::Over(End::Cut(Cut::Record, why));
                        }
                        Ok(Got::Bytes(n)) => {
                            use std::io::Write;
                            if let Some(frames) = to_client_frames.as_mut() {
                                frames.take(&piece[..n]);
                            }
                            let _ = tls.writer().write_all(&piece[..n]);
                            about.received += n as u64;
                            upstream_spoke = Instant::now();
                            moved = true;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => return Turned::Over(End::Left),
                    }
                }
                if about.client_done && about.upstream_done && !tls.wants_write() && !owe_upstream {
                    return Turned::Over(End::Left);
                }
                if !moved {
                    return Turned::Still;
                }
                turns += 1;
                if turns == 16 {
                    return Turned::Busy;
                }
            }
        });
        // When one end has finished, the other has a moment to do so, from
        // when it last spoke.
        if about.client_done != client_was_done || about.upstream_done != upstream_was_done {
            patience.as_mut().reset((Instant::now() + linger).into());
        }
        match turned {
            Turned::Over(end) => break end,
            // Its moment in a shutdown comes to a busy one too.
            Turned::Busy => {
                tokio::select! {
                    biased;
                    () = &mut moment => break End::Shutdown,
                    () = tokio::task::yield_now() => continue,
                }
            }
            Turned::Still
                if (client_failed && up.is_empty() && !about.client_done)
                    || (upstream_failed && !tls.wants_write() && !about.upstream_done) =>
            {
                // The kernel refuses a TLS record by setting an error on its
                // socket, which is seen here and not by a read.
                let refused = (upstream_failed && tls_upstream)
                    .then(|| upstream.take_error().ok().flatten())
                    .flatten()
                    .filter(refusal);
                break match refused {
                    Some(e) => End::Cut(
                        Cut::Record,
                        format!("a TLS record from its upstream was refused ({e})"),
                    ),
                    None => End::Left,
                };
            }
            Turned::Still => {}
        }
        let of_client = match (up.is_empty() && !about.client_done, tls.wants_write()) {
            (true, true) => Some(Interest::READABLE | Interest::WRITABLE),
            (true, false) => Some(Interest::READABLE),
            (false, true) => Some(Interest::WRITABLE),
            (false, false) => None,
        };
        let of_upstream = match (
            !tls.wants_write() && !about.upstream_done,
            !up.is_empty() || owe_upstream,
        ) {
            (true, true) => Some(Interest::READABLE | Interest::WRITABLE),
            (true, false) => Some(Interest::READABLE),
            (false, true) => Some(Interest::WRITABLE),
            (false, false) => None,
        };
        tokio::select! {
            biased;
            () = &mut moment => break End::Shutdown,
            // An error is seen by itself, as it may come with nothing to
            // read that would show it.
            ready = ready_for(&client, of_client, !client_failed) => match ready {
                Ok(ready) => client_failed |= ready.is_error(),
                Err(_) => break End::Left,
            },
            ready = ready_for(&upstream, of_upstream, !upstream_failed) => match ready {
                Ok(ready) => upstream_failed |= ready.is_error(),
                Err(_) => break End::Left,
            },
            () = &mut patience => {
                // Whoever spoke last moves the limit; looked at only when
                // it is reached, not at every message.
                let (until, end) = match (about.client_done, about.upstream_done) {
                    (false, false) => (client_spoke.max(upstream_spoke) + quiet, End::Quiet),
                    (true, _) => (upstream_spoke + linger, End::Left),
                    (_, true) => (client_spoke + linger, End::Left),
                };
                if until <= Instant::now() {
                    break end;
                }
                patience.as_mut().reset(until.into());
            }
        }
    };
    // A WebSocket closed at its moment in a shutdown is told so, where all
    // that was read from the upstream has gone out and ends between two
    // frames.
    let goodbye = match (&end, to_client_frames.zip(from_client_frames)) {
        (End::Shutdown, Some(frames)) if !tls.wants_write() && !about.upstream_done => Some(frames),
        _ => None,
    };
    // Ends that the proxy closes are told so as TLS says it, as `between`
    // tells them: where it stops waiting or stops, to an end that is owed
    // nothing more; never where an end left or broke what it speaks.
    // Where it is for a reason of TLS, the client is given a moment to hear
    // it, as `between` gives it.
    let gently = matches!(end, End::Cut(Cut::KeyUpdate | Cut::KeyLimit, _));
    let closes = gently || matches!(end, End::Quiet | End::Shutdown);
    let tell_client = closes && !about.upstream_done && !tls.wants_write() && !upstream_cut;
    let tell_upstream =
        tls_upstream && (owe_upstream || (closes && !about.client_done && up.is_empty()));
    ended(&about, &counted, end);
    if tell_upstream {
        say_closing(&upstream, linger).await;
    }
    drop(upstream);
    let mut client_end = OverRustls {
        tls: &mut tls,
        socket: &client,
    };
    // In room of its own, which a task would otherwise keep for its whole
    // life.
    if let Some((to_client, from_client)) = goodbye {
        Box::pin(crate::goodbye::say(&mut client_end, to_client, from_client)).await;
    }
    // Told that this is the end, if it takes it at once; what rustls was
    // told before goes out too.
    if tell_client {
        tls.send_close_notify();
    }
    let _ = tls.write_tls(&mut AtOnce(&client));
    if gently {
        part(&client).await;
    }
}

/// Counts what was written to an upstream whose TLS the kernel does against
/// its key: the end of the connection where the key has encrypted as much
/// as its cipher allows.
fn upstream_key(about: &mut About, wrote: usize) -> Option<End> {
    let key = about.upstream_tls.as_mut()?;
    if wrote > 0 {
        key.wrote(wrote);
    }
    key.used_up().then(|| {
        let why = "its TLS key towards the upstream has encrypted as much as its cipher allows";
        End::Cut(Cut::KeyLimit, why.to_string())
    })
}

/// A connection that is carried here.
struct Carried {
    client: TcpStream,
    upstream: TcpStream,
    /// What was read from one end and has not been written to the other.
    to_upstream: Vec<u8>,
    to_client: Vec<u8>,
    about: About,
    counted: Counted,
}

/// Takes a connection that the proxy before this one handed over.
pub fn adopted(passed: Passed) -> impl Future<Output = ()> + Send + 'static {
    /// The one thing that is asked of it before it is gone on with.
    #[derive(Deserialize)]
    struct Kind {
        #[serde(default)]
        raw: bool,
    }
    TAKEN.fetch_add(1, Relaxed);
    if serde_json::from_slice::<Kind>(&passed.about).is_ok_and(|kind| kind.raw) {
        RAW_TAKEN.fetch_add(1, Relaxed);
    }
    resumed(passed, true, 1)
}

/// Goes on with a connection that was to go to another proxy and could
/// not be given to it. It is closed over this proxy's grace period then.
pub fn kept(passed: Passed) -> impl Future<Output = ()> + Send + 'static {
    resumed(passed, false, 0)
}

async fn resumed(passed: Passed, passable: bool, handed: u32) {
    let Ok(mut about) = serde_json::from_slice::<About>(&passed.about) else {
        return;
    };
    about.handed += handed;
    let (Ok(client), Ok(upstream)) = (open(passed.client), open(passed.upstream)) else {
        return;
    };
    metrics::IN_FLIGHT.fetch_add(1, Relaxed);
    let counted = Counted::with(Some(metrics::site(&about.site)), None, passed.turn);
    let carried = Carried {
        client,
        upstream,
        to_upstream: passed.to_upstream,
        to_client: passed.to_client,
        about,
        counted,
    };
    between(carried, passable).await;
}

/// Bytes read from one end and not yet written to the other. Mostly there
/// are none, and then nothing is held.
#[derive(Default)]
struct Held {
    bytes: Vec<u8>,
    at: usize,
}

impl Held {
    fn of(bytes: Vec<u8>) -> Held {
        match bytes.is_empty() {
            true => Held::default(),
            false => Held { bytes, at: 0 },
        }
    }

    fn is_empty(&self) -> bool {
        self.at == self.bytes.len()
    }

    fn waiting(&self) -> &[u8] {
        &self.bytes[self.at..]
    }

    /// The other end has taken `n` more. Once it has all, they are let go.
    fn taken(&mut self, n: usize) {
        self.at += n;
        if self.is_empty() {
            *self = Held::default();
        }
    }
}

/// What a read gave.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum Got {
    /// So many bytes; none is the end.
    Bytes(usize),
    /// A TLS record that is not data, of this type.
    Record(u8),
    /// The alert that says that the end closes, close_notify.
    Closing,
    /// One of the handshake with nothing but session tickets in it.
    Tickets,
}

/// Whether a TLS record of the handshake holds session tickets and nothing
/// else, each whole (`NewSessionTicket`, RFC 8446 4.6.1): what a server
/// may send at any time after its handshake, for a later connection to
/// resume with. A connection carried here never resumes, so they are of no
/// use, and are passed over.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn tickets_only(record: &[u8]) -> bool {
    let mut rest = record;
    if rest.is_empty() {
        return false;
    }
    while let &[kind, a, b, c, ..] = rest {
        let length = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
        if kind != 4 || rest.len() < 4 + length {
            return false;
        }
        rest = &rest[4 + length..];
    }
    rest.is_empty()
}

/// How an end's socket is read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// As bytes.
    Plain,
    /// As TLS records that the kernel decrypts, of the client.
    Client,
    /// As those of the upstream, which may send session tickets.
    Upstream,
}

impl Reading {
    fn of_client(about: &About) -> Reading {
        match about.tls {
            Some(_) => Reading::Client,
            None => Reading::Plain,
        }
    }

    fn of_upstream(about: &About) -> Reading {
        match about.upstream_tls {
            Some(_) => Reading::Upstream,
            None => Reading::Plain,
        }
    }
}

/// Why nothing more passes in a direction.
enum Stopped {
    /// The end that was read from has said all it had to say: as its
    /// protocol says it (a close_notify over TLS, the stream's end without
    /// it), or by just stopping, which over TLS may be a cut.
    Ended(bool),
    /// One of the ends has left, or is gone.
    Left,
    /// The kernel refused what the end sent as TLS.
    Refused(io::Error),
    /// The end sent a TLS record of the handshake: it renews its keys.
    Handshake,
}

/// What a step in one direction did.
enum Step {
    /// Read, and so many bytes of it written at once.
    Read(usize),
    Wrote(usize),
}

/// Errors with which the kernel refuses a TLS record: one that it cannot
/// decrypt, one that is too long, one of a version it was not told, and
/// one after the client's keys have changed.
#[cfg(target_os = "linux")]
fn refusal(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(
            libc::EBADMSG
                | libc::EMSGSIZE
                | libc::EINVAL
                | libc::EIO
                | libc::EPROTO
                | libc::EKEYEXPIRED
        )
    )
}

#[cfg(not(target_os = "linux"))]
fn refusal(_: &io::Error) -> bool {
    false
}

/// Reads from an end and writes what came to the other, as much of it as
/// that takes at once; the rest is kept in `held`. Waits until there is
/// something to read. A socket's error is looked for as well as its bytes:
/// the kernel refuses a record by setting an error on the socket, and such
/// a socket never becomes readable again. Whoever only waited to read
/// would wait for good.
async fn read(
    from: &TcpStream,
    reading: Reading,
    to: &TcpStream,
    held: &mut Held,
    frames: Option<&mut Frames>,
) -> std::result::Result<usize, Stopped> {
    let mut frames = frames;
    let tls = reading != Reading::Plain;
    let stopped = |e: io::Error| match tls && refusal(&e) {
        true => Stopped::Refused(e),
        false => Stopped::Left,
    };
    loop {
        let ready = from.ready(Interest::READABLE | Interest::ERROR).await;
        let ready = ready.map_err(|_| Stopped::Left)?;
        if ready.is_readable() {
            // Read and written with nothing awaited in between: for that
            // long the thread's piece is this connection's.
            let moved = PIECE_HERE.with_borrow_mut(|piece| {
                let got = loop {
                    let got = match tls {
                        true => from.try_io(Interest::READABLE, || kernel::record(from, piece)),
                        false => from.try_read(piece).map(Got::Bytes),
                    };
                    match got {
                        Ok(Got::Tickets) if reading == Reading::Upstream => {}
                        got => break got,
                    }
                };
                let n = match got {
                    Ok(Got::Bytes(0)) => return Some(Err(Stopped::Ended(!tls))),
                    Ok(Got::Bytes(n)) => n,
                    // An alert: the end says that it closes, or why.
                    Ok(Got::Closing) => return Some(Err(Stopped::Ended(true))),
                    Ok(Got::Record(21)) => return Some(Err(Stopped::Ended(false))),
                    Ok(Got::Record(_) | Got::Tickets) => return Some(Err(Stopped::Handshake)),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return None,
                    Err(e) => return Some(Err(stopped(e))),
                };
                if let Some(frames) = frames.as_deref_mut() {
                    frames.take(&piece[..n]);
                }
                // On at once, if the other end takes it, as it mostly does:
                // only what it does not take waits for it.
                let wrote = match to.try_write(&piece[..n]) {
                    Ok(wrote) => wrote,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
                    Err(_) => return Some(Err(Stopped::Left)),
                };
                *held = Held::of(piece[wrote..n].to_vec());
                Some(Ok(wrote))
            });
            if let Some(moved) = moved {
                return moved;
            }
        }
        if ready.is_error() {
            return Err(match from.take_error() {
                Ok(Some(e)) | Err(e) => stopped(e),
                Ok(None) => Stopped::Left,
            });
        }
    }
}

/// One step in one direction: reads from `from` if nothing waits to be
/// written, else writes to `to` what does. It never waits for both.
async fn step(
    from: &TcpStream,
    reading: Reading,
    to: &TcpStream,
    held: &mut Held,
    frames: Option<&mut Frames>,
) -> std::result::Result<Step, Stopped> {
    if held.is_empty() {
        return read(from, reading, to, held, frames).await.map(Step::Read);
    }
    loop {
        to.writable().await.map_err(|_| Stopped::Left)?;
        match to.try_write(held.waiting()) {
            Ok(0) => return Err(Stopped::Left),
            Ok(n) => {
                held.taken(n);
                return Ok(Step::Wrote(n));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => return Err(Stopped::Left),
        }
    }
}

/// How a carried connection ends here.
enum End {
    /// It goes to the proxy that has taken over.
    Pass,
    /// One of its ends left.
    Left,
    /// Neither of its ends said anything for the route's `timeout`.
    Quiet,
    /// Its moment in a shutdown came.
    Shutdown,
    /// It is closed where Pingora would have gone on, and why.
    Cut(Cut, String),
    /// One of its ends broke the protocol it speaks, as said.
    Broke(String),
}

/// Passes bytes between the two ends of a connection until one ends, or
/// until they are to go to another proxy.
///
/// Each direction goes by itself: what was read from one end waits here
/// until the other end takes it, and while it waits the other direction
/// goes on. So two ends that both send more than their sockets hold do
/// not bring each other to a stop. And wherever it stands, the connection
/// can be handed over: what waits goes with it.
async fn between(carried: Carried, passable: bool) {
    let Carried {
        client,
        upstream,
        to_upstream,
        to_client,
        mut about,
        counted,
    } = carried;
    // Counted where it may go to a proxy that takes over.
    let _ready = passable.then(Ready::new);
    let (of_client, of_upstream) = (Reading::of_client(&about), Reading::of_upstream(&about));
    let (mut up, mut down) = (Held::of(to_upstream), Held::of(to_client));
    // A WebSocket's frames are followed from its switch, where nothing has
    // gone either way yet but what waits here: what was handed over has
    // them followed already, or, from a proxy before these, not at all.
    if about.frames.is_none() && !about.raw && about.handed == 0 {
        let mut to_client = match about.received {
            0 => Frames::new(),
            _ => Frames::lost(),
        };
        to_client.take(down.waiting());
        let from_client = match about.sent == 0 && up.is_empty() {
            true => Frames::new(),
            false => Frames::lost(),
        };
        about.frames = Some((to_client, from_client));
    }
    // Followed here, and put back where they go with the connection.
    let (mut to_client_frames, mut from_client_frames) = about.frames.unzip();
    let quiet = Duration::from_secs(about.timeout.max(1));
    let linger = about.linger.map_or(LINGER, Duration::from_secs);
    let (mut client_spoke, mut upstream_spoke) = (Instant::now(), Instant::now());
    let patience = tokio::time::sleep(quiet);
    // A connection whose upstream is reached over TLS goes only to a proxy
    // that says it takes such ones: with one of a version before, it is
    // given no turn, stays here, and is closed at its moment.
    let over_tls = about.upstream_tls.is_some();
    let place = passable.then(|| Place::take(over_tls));
    let passing = async {
        match &place {
            Some(place) => place.come().await,
            None => std::future::pending().await,
        }
    };
    let moment = counted.moment();
    tokio::pin!(patience, passing, moment);
    let goes =
        || crate::takeover::tunnels_go() && (!over_tls || crate::takeover::takes_upstream_tls());
    // When one end has finished, the other has a moment to do so, from
    // when it last spoke.
    if about.client_done || about.upstream_done {
        patience.as_mut().reset((Instant::now() + linger).into());
    }
    // An end that speaks TLS is told that the other has finished with a
    // close_notify and then the stream's end, the two in that order; where
    // its socket has no room for the alert yet, they wait for it here.
    let (tls_client, tls_upstream) = (of_client != Reading::Plain, of_upstream != Reading::Plain);
    let (mut owe_client, mut owe_upstream) = (false, false);
    let end = loop {
        tokio::select! {
            biased;
            () = &mut passing => break End::Pass,
            // This proxy stops, and closes its WebSockets a few at a time.
            // One that is to go to the proxy that took over and is still
            // waiting for its turn goes now instead.
            () = &mut moment => match passable && goes() {
                true => break End::Pass,
                false => break End::Shutdown,
            },
            moved = step(&client, of_client, &upstream, &mut up, from_client_frames.as_mut()), if !about.client_done => match moved {
                Ok(step) => {
                    let wrote = match step {
                        Step::Read(wrote) => {
                            about.heard = true;
                            client_spoke = Instant::now();
                            wrote
                        }
                        Step::Wrote(wrote) => wrote,
                    };
                    about.sent += wrote as u64;
                    // What the kernel encrypted towards the upstream counts
                    // against the key of that side.
                    if wrote > 0 && let Some(key) = about.upstream_tls.as_mut() {
                        key.wrote(wrote);
                        if key.used_up() {
                            break End::Cut(
                                Cut::KeyLimit,
                                "its TLS key towards the upstream has encrypted as much as its cipher allows".to_string(),
                            );
                        }
                    }
                }
                // All that it said has been written to the upstream,
                // which is told that this was all.
                // Told as TLS says it only where the client said it so: a
                // client over TLS that just stops may have been cut off.
                Err(Stopped::Ended(clean)) => {
                    owe_upstream = clean && tls_upstream && !closing_said(&upstream);
                    if !owe_upstream {
                        finish(&upstream);
                    }
                    about.client_done = true;
                    if about.upstream_done {
                        break End::Left;
                    }
                    patience.as_mut().reset((Instant::now() + linger).into());
                }
                Err(Stopped::Left) => break End::Left,
                Err(Stopped::Handshake) => break End::Cut(
                    Cut::KeyUpdate,
                    "its client renews its TLS keys, which a connection that can be handed over does not follow".to_string(),
                ),
                Err(Stopped::Refused(e)) if !about.heard => break End::Cut(
                    Cut::EarlyRecord,
                    format!("its client had sent part of a TLS record before its upgrade was answered ({e})"),
                ),
                Err(Stopped::Refused(e)) => break End::Cut(
                    Cut::Record,
                    format!("a TLS record from its client was refused ({e})"),
                ),
            },
            moved = step(&upstream, of_upstream, &client, &mut down, to_client_frames.as_mut()), if !about.upstream_done => match moved {
                Err(Stopped::Ended(clean)) => {
                    owe_client = clean && tls_client && !closing_said(&client);
                    if !owe_client {
                        finish(&client);
                    }
                    about.upstream_done = true;
                    if about.client_done {
                        break End::Left;
                    }
                    patience.as_mut().reset((Instant::now() + linger).into());
                }
                Ok(step) => {
                    let wrote = match step {
                        Step::Read(wrote) => {
                            upstream_spoke = Instant::now();
                            wrote
                        }
                        Step::Wrote(wrote) => wrote,
                    };
                    about.received += wrote as u64;
                    // What the kernel encrypted counts against the key.
                    if wrote > 0 && let Some(key) = about.tls.as_mut() {
                        key.wrote(wrote);
                        if key.used_up() {
                            break End::Cut(
                                Cut::KeyLimit,
                                "its TLS key has encrypted as much as its cipher allows".to_string(),
                            );
                        }
                    }
                }
                Err(Stopped::Handshake) => break End::Cut(
                    Cut::KeyUpdate,
                    "its upstream renews its TLS keys, which a connection that can be handed over does not follow".to_string(),
                ),
                Err(Stopped::Refused(e)) => break End::Cut(
                    Cut::Record,
                    format!("a TLS record from its upstream was refused ({e})"),
                ),
                Err(Stopped::Left) => break End::Left,
            },
            ready = client.writable(), if owe_client => {
                if ready.is_err() || closing_said(&client) {
                    owe_client = false;
                    finish(&client);
                }
            },
            ready = upstream.writable(), if owe_upstream => {
                if ready.is_err() || closing_said(&upstream) {
                    owe_upstream = false;
                    finish(&upstream);
                }
            },
            () = &mut patience => {
                // Whoever spoke last moves the limit; looked at only when
                // it is reached, not at every message.
                let (until, end) = match (about.client_done, about.upstream_done) {
                    (false, false) => (client_spoke.max(upstream_spoke) + quiet, End::Quiet),
                    (true, _) => (upstream_spoke + linger, End::Left),
                    (_, true) => (client_spoke + linger, End::Left),
                };
                if until <= Instant::now() {
                    break end;
                }
                patience.as_mut().reset(until.into());
            }
        }
    };
    if !matches!(end, End::Pass) {
        // Where the proxy ends a connection for a reason of TLS, its
        // client is told that this is the end and given a moment to hear
        // it. Dropped at once, the socket would be reset, since what the
        // client sent under its new key lies in it unread, and a reset
        // can take with it what was on its way to the client.
        let gently = matches!(end, End::Cut(Cut::KeyUpdate | Cut::KeyLimit, _));
        // A WebSocket closed at its moment in a shutdown is told so, where
        // all that was read from the upstream has gone out and ends between
        // two frames.
        let goodbye = match (&end, to_client_frames.zip(from_client_frames)) {
            (End::Shutdown, Some((to_client, from_client)))
                if down.is_empty() && !about.upstream_done =>
            {
                Some((to_client, from_client))
            }
            _ => None,
        };
        // Ends that the proxy closes are told so as TLS says it: where it
        // stops waiting for them, or stops, or for a reason of TLS. Not
        // where an end left, which the other is not to take for an end as
        // agreed; not where the kernel refused what one sent, which leaves
        // the other side of its TLS unknown; and not to an end that is
        // still owed what was read for it, whose stream is cut short.
        let refused = matches!(end, End::Cut(Cut::Record | Cut::EarlyRecord, _));
        let closes = matches!(
            end,
            End::Quiet | End::Shutdown | End::Cut(Cut::KeyUpdate | Cut::KeyLimit, _)
        );
        let tell_client = !refused
            && tls_client
            && (owe_client || (closes && !about.upstream_done && down.is_empty()));
        let tell_upstream = !refused
            && tls_upstream
            && (owe_upstream || (closes && !about.client_done && up.is_empty()));
        ended(&about, &counted, end);
        if tell_upstream {
            say_closing(&upstream, linger).await;
        }
        if gently {
            finish(&upstream);
            if tell_client {
                say_closing(&client, linger).await;
            }
            part(&client).await;
            return;
        }
        // In room of its own, which a task would otherwise keep for its
        // whole life. The client is told after its close frame.
        let mut client = client;
        if let Some((to_client, from_client)) = goodbye {
            drop(upstream);
            Box::pin(crate::goodbye::say(&mut client, to_client, from_client)).await;
        }
        if tell_client {
            say_closing(&client, linger).await;
        }
        return;
    }
    // One that goes to another proxy is told first what it is owed: the
    // proxy that takes it knows only that the end has finished.
    for (owed, end) in [(owe_client, &client), (owe_upstream, &upstream)] {
        if owed {
            say_closing(end, Duration::from_secs(1)).await;
            finish(end);
        }
    }
    about.frames = to_client_frames.zip(from_client_frames);
    let passed = (
        client.into_std(),
        upstream.into_std(),
        serde_json::to_vec(&about),
    );
    let (Ok(client), Ok(upstream), Ok(said)) = passed else {
        return ended(&about, &counted, End::Left);
    };
    // The proxy that takes it would take no more after one that says more
    // than it takes, and they would be lost with this one.
    let (to_upstream, to_client) = (up.waiting(), down.waiting());
    if said.len() > crate::takeover::MOST_ABOUT
        || to_upstream.len() > crate::takeover::MOST_HELD
        || to_client.len() > crate::takeover::MOST_HELD
    {
        let why = "what goes with it is more than a proxy takes over";
        return ended(&about, &counted, End::Cut(Cut::Failed, why.to_string()));
    }
    // If nobody takes it, it is closed here at the moment it had.
    let turn = Some(counted.long_lived.turn());
    drop(counted);
    let raw = about.raw;
    let passed = Passed {
        client: client.into(),
        upstream: upstream.into(),
        about: said,
        to_upstream: to_upstream.to_vec(),
        to_client: to_client.to_vec(),
        turn,
    };
    match crate::takeover::pass_tunnel(passed) {
        Ok(()) => {
            GIVEN.fetch_add(1, Relaxed);
            if raw {
                RAW_GIVEN.fetch_add(1, Relaxed);
            }
        }
        // Nobody takes it: it stays, and is closed in this proxy's time.
        Err(passed) => drop(tokio::spawn(kept(passed))),
    }
}

/// Writes the line of a carried connection's request, as the proxy writes
/// one for every request when it is over, and counts it.
fn ended(about: &About, counted: &Counted, end: End) {
    let lasted = SystemTime::now()
        .duration_since(UNIX_EPOCH + Duration::from_millis(about.began))
        .unwrap_or_default();
    if let Some(stats) = &counted.stats {
        // A connection through a port has no status: it is counted as one
        // of its site with none.
        stats.record(if about.raw { 0 } else { 101 }, lasted);
    }
    let (level, error) = match end {
        End::Pass | End::Left | End::Shutdown => (log::Level::Info, None),
        End::Quiet => (
            log::Level::Info,
            Some(format!("nothing was said for {}s", about.timeout)),
        ),
        End::Broke(why) => (log::Level::Info, Some(why)),
        End::Cut(cut, why) => {
            CUTS[cut as usize].fetch_add(1, Relaxed);
            let level = match cut {
                Cut::KeyLimit => log::Level::Info,
                _ => log::Level::Warn,
            };
            (level, Some(why))
        }
    };
    if level > log::max_level() {
        return;
    }
    if about.raw {
        return connection_line(about, level, lasted, error.as_deref());
    }
    let lined = &about.lined;
    if lined.quiet && error.is_none() {
        return;
    }
    let (shape, formatted) = crate::logger::shape_now();
    let mut line = match shape {
        crate::logger::Shape::Fields => crate::logger::Line::request(level).written_as(formatted),
        crate::logger::Shape::Common { combined } => {
            // From a proxy that did not say them: what it said.
            let (target, version) = match lined.target.is_empty() {
                true => (about.path.as_str(), "HTTP/1.1"),
                false => (lined.target.as_str(), lined.version.as_str()),
            };
            crate::logger::Common {
                client: about.client,
                user: lined.user.as_deref(),
                at: UNIX_EPOCH + Duration::from_millis(about.began),
                method: &about.method,
                target,
                version,
                status: 101,
                bytes: about.received,
                referer: lined.referer.as_deref(),
                agent: lined.agent.as_deref(),
                combined,
                formatted,
            }
            .write();
            match error {
                Some(_) => crate::logger::Line::failed_request(level),
                None => return,
            }
        }
    };
    match about.client {
        Some(client) => line.address("client", client, None),
        None => line.text("client", ""),
    }
    line.text("method", &about.method);
    line.text("host", &about.host);
    line.text("path", &about.path);
    line.number("status", 101);
    line.number("ms", lasted.as_millis() as u64);
    match about.upstream.parse::<std::net::SocketAddr>() {
        Ok(upstream) => line.address("upstream", upstream.ip(), Some(upstream.port())),
        Err(_) => line.text("upstream", &about.upstream),
    }
    if let Some(queued) = about.queued_ms {
        line.number("queued_ms", queued);
    }
    if about.handed > 0 {
        line.number("handed_over", u64::from(about.handed));
    }
    if let Some(error) = error {
        line.text("error", &error);
    }
    if let Some((what, rule)) = &about.security {
        line.text("security", what);
        line.text("rule", rule);
    }
    if let Some(cleared) = &about.cleared {
        line.text("cleared", cleared);
    }
    if let Some(subject) = &about.client_cert {
        line.text("client_cert", subject);
    }
    if let Some(trace_id) = &about.trace_id {
        line.text("trace_id", trace_id);
    }
    if crate::logger::has("bytes") {
        line.number("bytes", about.received);
    }
    if let Some(user) = lined.user.as_ref().filter(|_| crate::logger::has("user")) {
        line.text("user", user);
    }
    for (key, value) in &lined.fields {
        line.text(key, value);
    }
    line.write();
}

/// The line of a connection through a port, written when it is over: who
/// connected, where to, where it went, how long it lasted and how much
/// went each way.
fn connection_line(about: &About, level: log::Level, lasted: Duration, error: Option<&str>) {
    let mut line = crate::logger::Line::connection(level);
    match about.client {
        Some(client) => line.address("client", client, None),
        None => line.text("client", ""),
    }
    line.text("site", &about.site);
    match about.upstream.parse::<std::net::SocketAddr>() {
        Ok(upstream) => line.address("upstream", upstream.ip(), Some(upstream.port())),
        Err(_) => line.text("upstream", &about.upstream),
    }
    line.number("ms", lasted.as_millis() as u64);
    line.number("sent", about.sent);
    line.number("received", about.received);
    if about.handed > 0 {
        line.number("handed_over", u64::from(about.handed));
    }
    if let Some(error) = error {
        line.text("error", error);
    }
    line.write();
}

/// How long an upstream of a port has to take a connection, which is what
/// one of a site has. One that does not is left for the next, as one that
/// refuses is.
const REACH: Duration = Duration::from_secs(3);
/// How long one end of a connection through a port has to finish when the
/// other has said all it had to say, from when it last spoke. A client may
/// send what it asks, say that this was all, and wait for an answer that
/// takes its time: half a minute of nothing, where a WebSocket gets five
/// seconds to say goodbye.
const HALF_OPEN: u64 = 30;

/// How long a client has to say which name it asks for, where a port is
/// shared by names: for the beginning of its TLS to arrive.
const HELLO: Duration = Duration::from_secs(5);
/// How long a TLS handshake may take, with a client or with an upstream.
const HANDSHAKE: Duration = Duration::from_secs(10);

/// What the proxy speaks TLS to upstreams of ports with: the system's
/// roots, and those that `SSL_CERT_FILE` and `SSL_CERT_DIR` name, as for
/// the upstreams of sites.
fn port_upstream_tls() -> Option<Arc<rustls::ClientConfig>> {
    static CONFIG: OnceLock<Option<Arc<rustls::ClientConfig>>> = OnceLock::new();
    let made = || {
        let mut roots = rustls::RootCertStore::empty();
        porten_base::tls::load_platform_certs_incl_env_into_store(&mut roots).ok()?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?;
        let mut config = builder.with_root_certificates(roots).with_no_client_auth();
        // Where connections go to a proxy that takes over, their TLS is
        // moved into the kernel, and for that its keys leave rustls.
        config.enable_secret_extraction = keys_may_leave();
        Some(Arc::new(config))
    };
    CONFIG.get_or_init(made).clone()
}

/// Whether TLS is moved into the kernel here at all: the setting is on,
/// and the kernel does some TLS.
fn keys_may_leave() -> bool {
    (ABLE.get()).is_some_and(|able| !able.tls13.is_empty() || !able.tls12.is_empty())
}

/// Whether the TLS that was agreed on with this cipher can be moved into
/// the kernel, which is what lets its connection go to a proxy that takes
/// over.
fn movable(suite: Option<rustls::SupportedCipherSuite>) -> bool {
    match (ABLE.get(), suite) {
        (Some(able), Some(suite)) => able.takes(suite),
        _ => false,
    }
}

/// An upstream's end of a connection through a port.
enum Reached {
    Plain(TcpStream),
    Tls(Box<UpstreamTls>),
}

/// Moves the TLS of an upstream of a port into the kernel, at the end of
/// the record that was being read: the socket, what is to be known of its
/// key, and what the upstream had said that nobody had read.
async fn upstream_moved(tls: UpstreamTls) -> io::Result<(TcpStream, Key, Vec<u8>)> {
    // The rest of a record on its way is a moment away.
    let moved = tokio::time::timeout(LOOK, kernel::moved_upstream(tls)).await;
    moved.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

/// Passes a connection to a port on to one of the port's upstreams, and
/// carries it from then on. `room` is the room that was made for it.
///
/// Where the port is shared by names, the name that the client asks for as
/// its TLS begins says whose site it is. That TLS is ended here, or passed
/// on unread with the rest.
///
/// A connection that the proxy reads no TLS of, its client's or its
/// upstream's, is two sockets and the bytes between them: with
/// `websocket_handover` it goes to the proxy that takes over like a
/// WebSocket, which it is but for the request at its beginning.
///
/// `announced` says that a PROXY header may have been read from it, and
/// `meant_for` where its client had connected to, if the header said.
pub async fn through(
    stream: Stream,
    at: Arc<crate::state::PortAt>,
    room: crate::limits::Held<'static>,
    announced: bool,
    meant_for: Option<std::net::SocketAddr>,
    certs: Arc<crate::tls::store::CertStore>,
) {
    use crate::config::PortTls;
    let began = SystemTime::now();
    let digest = stream.get_socket_digest();
    let ends = |digest: &porten_base::protocols::SocketDigest| {
        let from = digest.peer_addr().and_then(|at| at.as_inet().copied());
        let to = digest.local_addr().and_then(|at| at.as_inet().copied());
        (from, to)
    };
    let (from, here) = digest.as_deref().map_or((None, None), ends);
    let client = from.map(|from| from.ip());
    let mut about = About {
        client,
        site: at.name.clone(),
        began: (began.duration_since(UNIX_EPOCH).unwrap_or_default()).as_millis() as u64,
        raw: true,
        linger: Some(HALF_OPEN),
        ..About::default()
    };
    // One that ends before it has a site is counted with none.
    let turned_away = |about: &About, why: &str| {
        connection_line(about, log::Level::Info, Duration::ZERO, Some(why));
    };
    let Some(Taken::Plain(mut socket)) = taken(stream) else {
        return turned_away(&about, "it was lost as it was taken out of Pingora");
    };
    // The site: the one that has the port whole, or the one for the name
    // that the client asks for. Nothing but that name is taken from what
    // the client sent, and what was read to find it is kept.
    let (port, hello) = match &at.whole {
        Some(port) => (port.clone(), Vec::new()),
        None => {
            let asked = crate::tls::on_demand::client_hello(&mut socket);
            let Ok((seen, name)) = tokio::time::timeout(HELLO, asked).await else {
                return turned_away(&about, "it did not say which name it asks for in 5 s");
            };
            let Some(name) = name else {
                let why = "it did not begin with TLS that names a host, which says whose site a connection to this port is";
                return turned_away(&about, why);
            };
            match at.site_for(&name) {
                Some(port) => (port, seen),
                None => {
                    let why = format!("no site of this port has the name it asks for, {name}");
                    return turned_away(&about, &why);
                }
            }
        }
    };
    about.site = port.name.clone();
    about.timeout = port.pool.timeout.as_secs();
    // Nothing of it is counted as in progress before it has an upstream.
    let refused = |about: &About, why: &str| {
        port.stats.record(0, Duration::ZERO);
        connection_line(about, log::Level::Info, Duration::ZERO, Some(why));
    };
    // One whose address could not be read may be one denied or banned.
    if client.is_none() && (port.site.deny_banned || !port.site.admits(None)) {
        return refused(&about, "its address could not be read");
    }
    if !port.site.admits(client) {
        return refused(&about, "its address is not allowed here");
    }
    if port.site.deny_banned && client.is_some() {
        crate::takeover::bans_known().await;
    }
    if let (true, Some(client)) = (port.site.deny_banned, client)
        && let Some(site) = crate::security::banned_anywhere(client)
    {
        return refused(&about, &format!("its address is banned from {site}"));
    }
    // An upstream that is to be told whose connection this is, is told
    // before anything else, TLS too: the client, and where it had
    // connected to.
    let announce = match (port.site.proxy.proxy_protocol, from, meant_for.or(here)) {
        (Some(version), Some(from), Some(to)) => crate::proxy_protocol::written(version, from, to),
        (Some(version), ..) => crate::proxy_protocol::own(version),
        (None, ..) => Vec::new(),
    };
    // An upstream that cannot be reached is left for the next one, while
    // nothing of the connection has gone anywhere: after that it has one
    // upstream, and ends with it.
    let mut failed = Vec::new();
    // The protocol that a client whose TLS ends here was agreed with.
    let agreed: OnceLock<Vec<u8>> = OnceLock::new();
    let reach = async {
        loop {
            let Some(up) = port.pool.select(client, &failed) else {
                return Err(match failed.is_empty() {
                    true => "no upstream is up",
                    false => "no upstream could be reached",
                });
            };
            let reached = async {
                let to = (up.addr.as_inet()).ok_or(io::Error::from(io::ErrorKind::Unsupported))?;
                let mut upstream = match tokio::time::timeout(REACH, TcpStream::connect(to)).await {
                    Ok(reached) => reached?,
                    Err(_) => return Err(io::Error::from(io::ErrorKind::TimedOut)),
                };
                // Bytes go on as they come: what waits for more to send
                // with them is an interactive protocol's keystroke.
                let _ = upstream.set_nodelay(true);
                if !up.tls {
                    return Ok::<Reached, io::Error>(Reached::Plain(upstream));
                }
                let mut config = port_upstream_tls()
                    .ok_or_else(|| io::Error::other("the system's roots could not be read"))?;
                // The upstream is offered the protocol that the client
                // was agreed with, or all that the site names.
                let offered: Vec<Vec<u8>> = match agreed.get() {
                    Some(protocol) => vec![protocol.clone()],
                    None => (port.site.alpn.iter())
                        .map(|name| name.clone().into_bytes())
                        .collect(),
                };
                if !offered.is_empty() {
                    let mut with = (*config).clone();
                    with.alpn_protocols = offered;
                    config = Arc::new(with);
                }
                let name = ServerName::try_from(up.name.to_string())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                let shaken = async {
                    upstream.write_all(&announce).await?;
                    let connector = tokio_rustls::TlsConnector::from(config);
                    connector.connect(name, Records::new(upstream)).await
                };
                match tokio::time::timeout(HANDSHAKE, shaken).await {
                    Ok(tls) => Ok(Reached::Tls(Box::new(tls?))),
                    Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
                }
            };
            match reached.await {
                Ok(upstream) => {
                    return Ok((upstream, up.addr.to_string(), port.pool.begin(&up.addr)));
                }
                Err(e) => {
                    log::warn!(
                        "upstream {} of {} failed, trying another: {e}",
                        up.addr,
                        port.name
                    );
                    port.pool.failed_to_connect(&up.addr);
                    failed.push(up.addr);
                }
            }
        }
    };
    let ended_tls = matches!(port.site.tls, Some(PortTls::Ended(_)));
    if ended_tls {
        // The handshake first, as with any server: a client that fails it
        // costs no upstream a connection. It begins with what was read to
        // find the name, which goes back to where it was read from.
        socket.rewind(&hello);
        let config = port.acceptor.get_or_init(|| {
            // What the config offers, as on the HTTPS ports.
            let offered = crate::tls::crypto::offered();
            let builder = rustls::ServerConfig::builder_with_provider(offered.provider.clone())
                .with_protocol_versions(&offered.versions())
                .expect("the config has checked that the versions have suites");
            let mut config = builder.with_no_client_auth().with_cert_resolver(certs);
            // With protocols named, a client that offers some is agreed
            // with on the first of these that it offers, and refused if
            // it offers none of them. One that offers none at all is taken.
            config.alpn_protocols = (port.site.alpn.iter())
                .map(|name| name.clone().into_bytes())
                .collect();
            config.enable_secret_extraction = keys_may_leave();
            Arc::new(config)
        });
        let acceptor = tokio_rustls::TlsAcceptor::from(config.clone());
        let shaken = tokio::time::timeout(HANDSHAKE, acceptor.accept(*socket)).await;
        let client_end = match shaken {
            Ok(Ok(tls)) => tls,
            Ok(Err(e)) => return refused(&about, &format!("its TLS handshake failed: {e}")),
            Err(_) => return refused(&about, "its TLS handshake was not done in 10 s"),
        };
        if let Some(protocol) = client_end.get_ref().1.alpn_protocol() {
            let _ = agreed.set(protocol.to_vec());
        }
        let (upstream, to, in_flight) = match reach.await {
            Ok(reached) => reached,
            Err(why) => return refused(&about, why),
        };
        about.upstream = to;
        metrics::IN_FLIGHT.fetch_add(1, Relaxed);
        let counted = Counted::of(Some(port.stats.clone()), in_flight);
        drop(room);
        // Where the kernel does the TLS that was agreed on, on every side
        // the proxy speaks it, that TLS is moved there: the connection is
        // then two sockets like any, and goes to a proxy that takes over.
        // Otherwise it stays in this process to its end.
        let ours = movable(client_end.get_ref().1.negotiated_cipher_suite());
        return match upstream {
            Reached::Plain(mut upstream) if ours => {
                if upstream.write_all(&announce).await.is_err() {
                    return ended(&about, &counted, End::Left);
                }
                let client = Taken::Tls(Box::new(client_end));
                tokio::spawn(carry(
                    client,
                    upstream,
                    Vec::new(),
                    Vec::new(),
                    about,
                    counted,
                ));
            }
            Reached::Tls(upstream)
                if ours && movable(upstream.get_ref().1.negotiated_cipher_suite()) =>
            {
                match upstream_moved(*upstream).await {
                    Ok((upstream, key, said)) => {
                        about.upstream_tls = Some(key);
                        let client = Taken::Tls(Box::new(client_end));
                        tokio::spawn(carry(client, upstream, said, Vec::new(), about, counted));
                    }
                    Err(e) => {
                        let why = format!(
                            "the TLS of its upstream was lost on its way into the kernel: {e}"
                        );
                        ended(&about, &counted, End::Cut(Cut::Failed, why));
                    }
                }
            }
            Reached::Plain(upstream) => {
                tokio::spawn(relayed(client_end, upstream, announce, about, counted));
            }
            Reached::Tls(upstream) => {
                tokio::spawn(relayed(client_end, *upstream, Vec::new(), about, counted));
            }
        };
    }
    // The client's end is a socket and nothing else: what it has sent so
    // far goes to the upstream first. With a PROXY header before it, more
    // may have been read into the stream that Pingora made of the socket
    // than was asked for.
    let mut early = hello;
    if announced || !early.is_empty() {
        early.extend(read_ahead(&mut socket));
    }
    let Ok(client_end) = own(*socket) else {
        return refused(&about, "it was lost as it was taken out of Pingora");
    };
    let _ = client_end.set_nodelay(true);
    let (upstream, to, in_flight) = match reach.await {
        Ok(reached) => reached,
        Err(why) => return refused(&about, why),
    };
    about.upstream = to;
    metrics::IN_FLIGHT.fetch_add(1, Relaxed);
    let counted = Counted::of(Some(port.stats.clone()), in_flight);
    drop(room);
    match upstream {
        Reached::Plain(upstream) => {
            let mut first = announce;
            first.extend(early);
            let carried = Carried {
                client: client_end,
                upstream,
                to_upstream: first,
                to_client: Vec::new(),
                about,
                counted,
            };
            // In a task of its own, which is as large as carrying takes
            // and no larger: the one that Pingora runs this in holds much
            // more.
            tokio::spawn(between(carried, on()));
        }
        // The header went before the handshake. With the upstream's TLS in
        // the kernel, this too is two sockets and the bytes between them.
        Reached::Tls(upstream) if movable(upstream.get_ref().1.negotiated_cipher_suite()) => {
            match upstream_moved(*upstream).await {
                Ok((upstream, key, said)) => {
                    about.upstream_tls = Some(key);
                    let carried = Carried {
                        client: client_end,
                        upstream,
                        to_upstream: early,
                        to_client: said,
                        about,
                        counted,
                    };
                    tokio::spawn(between(carried, true));
                }
                Err(e) => {
                    let why =
                        format!("the TLS of its upstream was lost on its way into the kernel: {e}");
                    ended(&about, &counted, End::Cut(Cut::Failed, why));
                }
            }
        }
        Reached::Tls(upstream) => {
            tokio::spawn(relayed(client_end, *upstream, early, about, counted));
        }
    }
}

/// Passes bytes between the ends of a connection through a port where the
/// proxy speaks TLS on one side or on both: what it reads from one it
/// writes to the other, until both have said all, neither has said
/// anything for the port's `timeout`, or the connection's moment in a
/// shutdown comes. `first` goes to the upstream before anything else.
///
/// Such a connection stays with this proxy to its end. Its TLS is in this
/// process, and is not handed to one that takes over: this is how a
/// connection is served where TLS is not moved into the kernel, because
/// the setting is off or the kernel does not do its cipher.
async fn relayed<C, U>(
    client: C,
    mut upstream: U,
    first: Vec<u8>,
    mut about: About,
    counted: Counted,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt;
    let begun = async {
        upstream.write_all(&first).await?;
        upstream.flush().await
    };
    if begun.await.is_err() {
        return ended(&about, &counted, End::Left);
    }
    let quiet = Duration::from_secs(about.timeout.max(1));
    let linger = about.linger.map_or(LINGER, Duration::from_secs);
    // When either end last spoke, in milliseconds since this began, and
    // whether one of them has said all it had to say.
    let (began, spoke, one_done) = (Instant::now(), AtomicU64::new(0), AtomicBool::new(false));
    let speaks = || spoke.store(began.elapsed().as_millis() as u64, Relaxed);
    let (sent, received) = (AtomicU64::new(first.len() as u64), AtomicU64::new(0));
    let (mut from_client, mut to_client) = tokio::io::split(client);
    let (mut from_upstream, mut to_upstream) = tokio::io::split(upstream);
    // Each direction by itself, so that neither waits for the other. One
    // that has ended tells the other end so, and leaves the other
    // direction to go on.
    let up = async {
        let mut piece = vec![0u8; PIECE];
        loop {
            let n = from_client.read(&mut piece).await?;
            speaks();
            if n == 0 {
                one_done.store(true, Relaxed);
                let _ = to_upstream.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            to_upstream.write_all(&piece[..n]).await?;
            to_upstream.flush().await?;
            sent.fetch_add(n as u64, Relaxed);
        }
    };
    let down = async {
        let mut piece = vec![0u8; PIECE];
        loop {
            let n = from_upstream.read(&mut piece).await?;
            speaks();
            if n == 0 {
                one_done.store(true, Relaxed);
                let _ = to_client.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            to_client.write_all(&piece[..n]).await?;
            to_client.flush().await?;
            received.fetch_add(n as u64, Relaxed);
        }
    };
    let patient = async {
        loop {
            let wait = match one_done.load(Relaxed) {
                true => linger,
                false => quiet,
            };
            let until = began + Duration::from_millis(spoke.load(Relaxed)) + wait;
            if until <= Instant::now() {
                break;
            }
            tokio::time::sleep_until(until.into()).await;
        }
    };
    let end = tokio::select! {
        biased;
        () = counted.moment() => End::Shutdown,
        _ = async { tokio::try_join!(up, down) } => End::Left,
        () = patient => match one_done.load(Relaxed) {
            true => End::Left,
            false => End::Quiet,
        },
    };
    about.sent = sent.load(Relaxed);
    about.received = received.load(Relaxed);
    ended(&about, &counted, end);
}

/// What has been read from a connection's socket into the stream that
/// Pingora made of it, and not taken out of there yet. Nothing is waited
/// for: what has not come is read from the socket later, by whoever has it
/// then.
fn read_ahead<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    // More than Pingora's stream holds (`server::READ_BUFFER`), so that one
    // read empties it.
    let mut piece = vec![0u8; PIECE];
    let mut into = ReadBuf::new(&mut piece);
    let mut asked = Context::from_waker(Waker::noop());
    let came = match Pin::new(stream).poll_read(&mut asked, &mut into) {
        Poll::Ready(Ok(())) => into.filled().len(),
        _ => 0,
    };
    piece.truncate(came);
    piece
}

/// TLS moved into the kernel.
#[cfg(target_os = "linux")]
mod kernel {
    use std::io::{self, IoSliceMut, Read};
    use std::os::fd::AsRawFd;

    use nix::sys::socket::sockopt::{self, TlsCryptoInfo};
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, TlsGetRecordType, recvmsg, setsockopt};
    use rustls::ConnectionTrafficSecrets as Secrets;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    use super::{Able, Cipher, Got, Key, NotMoved, Tls, UpstreamTls, own, tickets_only};

    /// What the kernel does of TLS, found by asking it: a connection to
    /// this machine itself is given each cipher in turn, with a key of
    /// nothing. An error says that it does no TLS at all.
    pub fn probe() -> io::Result<Able> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let at = listener.local_addr()?;
        let pair = || -> io::Result<(std::net::TcpStream, std::net::TcpStream)> {
            let one = std::net::TcpStream::connect(at)?;
            let (other, _) = listener.accept()?;
            Ok((one, other))
        };
        let (one, _other) = pair()?;
        setsockopt(&one, sockopt::TcpUlp::default(), &"tls")?;
        let does = |version: u16, cipher: Cipher| -> io::Result<()> {
            let (one, _other) = pair()?;
            setsockopt(&one, sockopt::TcpUlp::default(), &"tls")?;
            let (key, iv) = ([0u8; 32], [0u8; 12]);
            let key = match cipher {
                Cipher::Aes128Gcm => &key[..16],
                _ => &key[..],
            };
            setsockopt(
                &one,
                sockopt::TcpTlsTx,
                &info(version, cipher, key, &iv, 0)?,
            )?;
            setsockopt(
                &one,
                sockopt::TcpTlsRx,
                &info(version, cipher, key, &iv, 0)?,
            )?;
            Ok(())
        };
        let of = |version: u16| {
            let does = |cipher: &Cipher| does(version, *cipher).is_ok();
            Cipher::ALL.into_iter().filter(does).collect()
        };
        Ok(Able {
            tls13: of(libc::TLS_1_3_VERSION),
            tls12: of(libc::TLS_1_2_VERSION),
        })
    }

    /// Moves the TLS of `tls` into the kernel and returns the socket, on
    /// which plain bytes are then read and written, with what is to be
    /// known of its key, and with what the client had said that nobody had
    /// read. An error means that the connection is lost.
    pub async fn moved(mut tls: Tls) -> Result<(TcpStream, Key, Vec<u8>), NotMoved> {
        // All that was written is out, down to the socket.
        tls.flush().await?;
        let (version, limit) = agreed(tls.get_ref().1.negotiated_cipher_suite())?;
        // The kernel takes TLS only on a connection that is open both ways:
        // a client that has sent all and closed its side already is
        // refused. Asked first, while nothing of rustls has been touched,
        // so that such a client stays with rustls instead of being lost.
        let socket = crate::takeover::duplicate(tls.get_ref().0.as_raw_fd())?;
        if setsockopt(&socket, sockopt::TcpUlp::default(), &"tls").is_err() {
            return Err(NotMoved::Kept(Box::new(tls)));
        }
        drop(socket);
        // What rustls has made plain and nobody has read. There is none:
        // the stream was read empty before the answer, and nothing has
        // been read from the socket since. Looked at all the same.
        let mut early = Vec::new();
        let mut some = [0u8; 4096];
        while let Ok(n) = tls.get_mut().1.reader().read(&mut some) {
            if n == 0 {
                break;
            }
            early.extend_from_slice(&some[..n]);
        }
        if tls.get_ref().1.wants_write() {
            return Err(io::Error::other("not all that was written is out").into());
        }
        let (socket, session) = tls.into_inner();
        // From here on there is no way back: the keys leave rustls. They
        // go to the kernel and nowhere else, and what held them here is
        // wiped by rustls when it is dropped, at the end of this function.
        let secrets = session
            .dangerous_extract_secrets()
            .map_err(io::Error::other)?;
        let key = Key {
            limit,
            sent: secrets.tx.0,
        };
        let socket = own(socket)?;
        given(&socket, version, secrets)?;
        Ok((socket, key, early))
    }

    /// Moves the TLS of an upstream into the kernel, at the end of the
    /// record that was being read, and returns the socket, with what is to
    /// be known of its key, and with what the upstream had said that nobody
    /// had read. An error means that the connection is lost.
    pub async fn moved_upstream(mut tls: UpstreamTls) -> io::Result<(TcpStream, Key, Vec<u8>)> {
        use tokio::io::AsyncReadExt;
        tls.flush().await?;
        // Read on to the end of the record that has begun, if one has, and
        // no further. What rustls makes plain of it, and of whole records
        // before it that nobody has read, is the upstream's to the client.
        tls.get_mut().0.stopped = true;
        let mut more = Vec::new();
        let mut some = [0u8; 4096];
        loop {
            match tls.read(&mut some).await {
                Ok(0) => break,
                Ok(n) => more.extend_from_slice(&some[..n]),
                // The stop is an end without a warning, to rustls.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e),
            }
        }
        if tls.get_ref().1.wants_write() {
            return Err(io::Error::other("not all that was written is out"));
        }
        let (version, limit) = agreed(tls.get_ref().1.negotiated_cipher_suite())?;
        let (records, session) = tls.into_inner();
        if !records.between() {
            return Err(io::Error::other("the upstream ended within a record"));
        }
        // As for the client's, the kernel is asked to take TLS first, and
        // the keys go to it and nowhere else.
        setsockopt(&records.socket, sockopt::TcpUlp::default(), &"tls")?;
        let secrets = session
            .dangerous_extract_secrets()
            .map_err(io::Error::other)?;
        let key = Key {
            limit,
            sent: secrets.tx.0,
        };
        given(&records.socket, version, secrets)?;
        Ok((records.socket, key, more))
    }

    /// The version of TLS that the kernel is told, and the records that a
    /// key of the agreed cipher may encrypt, where there is a limit.
    fn agreed(suite: Option<rustls::SupportedCipherSuite>) -> io::Result<(u16, Option<u64>)> {
        let suite = suite.ok_or_else(|| io::Error::other("no cipher was agreed"))?;
        let (version, limit) = match suite {
            rustls::SupportedCipherSuite::Tls12(suite) => {
                (libc::TLS_1_2_VERSION, suite.common.confidentiality_limit)
            }
            rustls::SupportedCipherSuite::Tls13(suite) => {
                (libc::TLS_1_3_VERSION, suite.common.confidentiality_limit)
            }
        };
        Ok((version, (limit < u64::MAX).then_some(limit)))
    }

    /// Gives the kernel the keys of a connection, of both directions. The
    /// copies that are made for it are wiped when it has them, or has
    /// refused them.
    fn given(
        socket: &TcpStream,
        version: u16,
        secrets: rustls::ExtractedSecrets,
    ) -> io::Result<()> {
        let mut sends = told(version, secrets.tx)?;
        let mut receives = match told(version, secrets.rx) {
            Ok(receives) => receives,
            Err(e) => {
                wipe(&mut sends);
                return Err(e);
            }
        };
        // The kernel was asked to take TLS on the socket before.
        let given = (|| {
            setsockopt(socket, sockopt::TcpTlsTx, &sends)?;
            setsockopt(socket, sockopt::TcpTlsRx, &receives)
        })();
        wipe(&mut sends);
        wipe(&mut receives);
        given.map_err(io::Error::from)
    }

    /// Overwrites the key in what the kernel was told.
    fn wipe(told: &mut TlsCryptoInfo) {
        use zeroize::Zeroize;
        match told {
            TlsCryptoInfo::Aes128Gcm(told) => {
                told.key.zeroize();
                told.salt.zeroize();
                told.iv.zeroize();
            }
            TlsCryptoInfo::Aes256Gcm(told) => {
                told.key.zeroize();
                told.salt.zeroize();
                told.iv.zeroize();
            }
            TlsCryptoInfo::Chacha20Poly1305(told) => {
                told.key.zeroize();
                told.iv.zeroize();
            }
            #[allow(unreachable_patterns)]
            _ => {}
        }
    }

    /// What the kernel is told for one direction, from what rustls gives.
    fn told(version: u16, (sequence, secrets): (u64, Secrets)) -> io::Result<TlsCryptoInfo> {
        match &secrets {
            // For TLS 1.2 rustls says this for both sizes of key.
            Secrets::Aes128Gcm { key, iv } | Secrets::Aes256Gcm { key, iv } => {
                let cipher = match key.as_ref().len() {
                    16 => Cipher::Aes128Gcm,
                    _ => Cipher::Aes256Gcm,
                };
                info(version, cipher, key.as_ref(), iv.as_ref(), sequence)
            }
            Secrets::Chacha20Poly1305 { key, iv } => info(
                version,
                Cipher::Chacha20Poly1305,
                key.as_ref(),
                iv.as_ref(),
                sequence,
            ),
            _ => Err(io::Error::other("a cipher that the kernel is not told of")),
        }
    }

    /// What the kernel is told for one direction: the cipher, the key,
    /// and the number of the next record.
    fn info(
        version: u16,
        cipher: Cipher,
        key: &[u8],
        iv: &[u8],
        sequence: u64,
    ) -> io::Result<TlsCryptoInfo> {
        fn sized<const N: usize>(bytes: &[u8]) -> io::Result<[u8; N]> {
            (bytes.try_into())
                .map_err(|_| io::Error::other("a key of a size that the cipher does not have"))
        }
        if iv.len() != 12 {
            return Err(io::Error::other("an IV of a size that TLS does not have"));
        }
        let rec_seq = sequence.to_be_bytes();
        // The first four bytes of what rustls calls the IV are the salt.
        let (salt, rest) = iv.split_at(4);
        Ok(match cipher {
            Cipher::Aes128Gcm => TlsCryptoInfo::Aes128Gcm(libc::tls12_crypto_info_aes_gcm_128 {
                info: libc::tls_crypto_info {
                    version,
                    cipher_type: libc::TLS_CIPHER_AES_GCM_128,
                },
                iv: sized(rest)?,
                key: sized(key)?,
                salt: sized(salt)?,
                rec_seq,
            }),
            Cipher::Aes256Gcm => TlsCryptoInfo::Aes256Gcm(libc::tls12_crypto_info_aes_gcm_256 {
                info: libc::tls_crypto_info {
                    version,
                    cipher_type: libc::TLS_CIPHER_AES_GCM_256,
                },
                iv: sized(rest)?,
                key: sized(key)?,
                salt: sized(salt)?,
                rec_seq,
            }),
            Cipher::Chacha20Poly1305 => {
                TlsCryptoInfo::Chacha20Poly1305(libc::tls12_crypto_info_chacha20_poly1305 {
                    info: libc::tls_crypto_info {
                        version,
                        cipher_type: libc::TLS_CIPHER_CHACHA20_POLY1305,
                    },
                    iv: sized(iv)?,
                    key: sized(key)?,
                    salt: [],
                    rec_seq,
                })
            }
        })
    }

    /// Sends a TLS alert that says the connection closes: a record of type
    /// 21 that the kernel encrypts, as it is told by a control message. No
    /// safe call sends one (nix has none), so this is one of the few places
    /// that is not safe Rust.
    #[allow(unsafe_code)]
    pub fn close_notify(to: &TcpStream) -> io::Result<()> {
        /// From `linux/tls.h`.
        const TLS_SET_RECORD_TYPE: libc::c_int = 1;
        const ALERT: u8 = 21;
        // Of level warning (1), description close_notify (0).
        let mut alert = [1u8, 0u8];
        let mut part = libc::iovec {
            iov_base: alert.as_mut_ptr().cast(),
            iov_len: alert.len(),
        };
        // Room for one control message of one byte, aligned as the kernel
        // reads it.
        let mut control = [0u64; 4];
        // SAFETY: CMSG_SPACE only computes a size.
        let space = unsafe { libc::CMSG_SPACE(1) } as usize;
        if space > std::mem::size_of_val(&control) {
            return Err(io::Error::other("no room for the control message"));
        }
        // SAFETY: a msghdr of zeros is one that names nothing.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = space as _;
        // SAFETY: `message` names `control`, which has room for the header
        // and its byte (checked above), so CMSG_FIRSTHDR gives a header
        // within it and CMSG_DATA a byte within it; `part` and `alert`
        // outlive the call, which only reads them, and the socket is open
        // for as long as `to` is borrowed.
        let sent = unsafe {
            let header = libc::CMSG_FIRSTHDR(&message);
            if header.is_null() {
                return Err(io::Error::other("no room for the control message"));
            }
            (*header).cmsg_level = libc::SOL_TLS;
            (*header).cmsg_type = TLS_SET_RECORD_TYPE;
            (*header).cmsg_len = libc::CMSG_LEN(1) as _;
            *libc::CMSG_DATA(header) = ALERT;
            libc::sendmsg(
                to.as_raw_fd(),
                &message,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        match sent {
            n if n < 0 => Err(io::Error::last_os_error()),
            2 => Ok(()),
            _ => Err(io::Error::other("the alert went in part")),
        }
    }

    thread_local! {
        /// Where the kernel says of what type a record is.
        static SAID: std::cell::RefCell<Vec<u8>> =
            std::cell::RefCell::new(nix::cmsg_space!(TlsGetRecordType));
    }

    /// Reads from a socket whose TLS the kernel does: data, or a record
    /// of another type, which the kernel gives only to who asks for the
    /// type with it.
    pub fn record(from: &TcpStream, into: &mut [u8]) -> io::Result<Got> {
        SAID.with_borrow_mut(|said| {
            let (bytes, other) = {
                let mut parts = [IoSliceMut::new(into)];
                let flags = MsgFlags::MSG_DONTWAIT;
                let got = recvmsg::<()>(from.as_raw_fd(), &mut parts, Some(said), flags)?;
                let other = got.cmsgs()?.find_map(|message| match message {
                    ControlMessageOwned::TlsGetRecordType(TlsGetRecordType::ApplicationData) => {
                        None
                    }
                    ControlMessageOwned::TlsGetRecordType(kind) => Some(match kind {
                        TlsGetRecordType::ChangeCipherSpec => 20,
                        TlsGetRecordType::Alert => 21,
                        TlsGetRecordType::Handshake => 22,
                        TlsGetRecordType::ApplicationData => 23,
                        TlsGetRecordType::Unknown(kind) => kind,
                        _ => 0,
                    }),
                    _ => None,
                });
                (got.bytes, other)
            };
            Ok(match other {
                None => Got::Bytes(bytes),
                Some(22) if tickets_only(&into[..bytes]) => Got::Tickets,
                // Its level, then its description: 0 is close_notify.
                Some(21) if bytes >= 2 && into[1] == 0 => Got::Closing,
                Some(kind) => Got::Record(kind),
            })
        })
    }
}

#[cfg(not(target_os = "linux"))]
mod kernel {
    use std::io;
    use tokio::net::TcpStream;

    use super::{Got, Key, NotMoved, Tls, UpstreamTls};

    pub async fn moved(_: Tls) -> Result<(TcpStream, Key, Vec<u8>), NotMoved> {
        Err(io::Error::other("there is no TLS in this kernel").into())
    }

    pub async fn moved_upstream(_: UpstreamTls) -> io::Result<(TcpStream, Key, Vec<u8>)> {
        Err(io::Error::other("there is no TLS in this kernel"))
    }

    pub fn record(_: &TcpStream, _: &mut [u8]) -> io::Result<Got> {
        Err(io::Error::other("there is no TLS in this kernel"))
    }

    pub fn close_notify(_: &TcpStream) -> io::Result<()> {
        Err(io::Error::other("there is no TLS in this kernel"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_counted_to_its_limit_and_not_past_it() {
        // A record for each 16 KiB begun.
        let mut key = Key {
            limit: Some(1 << 24),
            sent: 3,
        };
        key.wrote(1);
        assert_eq!(key.sent, 4);
        key.wrote(16 * 1024);
        assert_eq!(key.sent, 5);
        key.wrote(16 * 1024 + 1);
        assert_eq!(key.sent, 7);
        key.wrote(0);
        assert_eq!(key.sent, 7);
        assert!(!key.used_up());
        // The connection ends before the limit, a write early.
        key.sent = (1 << 24) - 3;
        assert!(!key.used_up());
        key.wrote(10);
        assert!(!key.used_up());
        key.wrote(10);
        assert!(key.used_up());
        // A cipher without a limit is never used up.
        let mut free = Key {
            limit: None,
            sent: u64::MAX - 1,
        };
        free.wrote(1 << 20);
        assert!(!free.used_up());
        assert_eq!(free.sent, u64::MAX);
    }

    /// Connections go to the next proxy in the order they came, a few at
    /// a time; one that has gone is not given a turn; and once every one
    /// has had its turn, one that comes has it at once.
    #[test]
    fn connections_go_over_in_turns_in_the_order_they_came() {
        let mut queue = Queue::new();
        let places: Vec<(u64, Arc<Turn>)> = (0..5).map(|_| queue.join(false)).collect();
        let come = |turn: &Turn| turn.0.lock().0;
        queue.leave(places[1].0);
        let (first, passed_over) = queue.next(2, false);
        assert_eq!(first.len(), 2);
        assert!(!passed_over);
        assert!(Arc::ptr_eq(&first[0], &places[0].1));
        assert!(Arc::ptr_eq(&first[1], &places[2].1));
        assert!(!queue.over);
        for turn in &first {
            turn.give();
        }
        assert!(come(&places[0].1) && come(&places[2].1));
        assert!(!come(&places[3].1), "not its turn yet");
        // Fewer than asked for: all have had their turn.
        assert_eq!(queue.next(4, false).0.len(), 2);
        assert!(queue.over);
        let (_, late) = queue.join(false);
        assert!(come(&late), "one that comes after has its turn at once");
        assert!(queue.next(4, false).0.is_empty());
        assert!(queue.waiting.is_empty());
    }

    /// Where the proxy that took over does not take connections whose
    /// upstream is reached over TLS, those are given no turn, and do not
    /// hold up the others; where it does, they go like any.
    #[test]
    fn connections_to_upstreams_over_tls_go_only_where_they_are_taken() {
        let mut queue = Queue::new();
        let over_tls = [false, true, true, false, true, false];
        let places: Vec<(u64, Arc<Turn>)> = over_tls.iter().map(|tls| queue.join(*tls)).collect();
        let (called, passed_over) = queue.next(2, false);
        assert!(passed_over);
        assert!(Arc::ptr_eq(&called[0], &places[0].1));
        assert!(Arc::ptr_eq(&called[1], &places[3].1));
        let (called, passed_over) = queue.next(2, false);
        assert!(passed_over);
        assert_eq!(called.len(), 1);
        assert!(Arc::ptr_eq(&called[0], &places[5].1));
        assert!(queue.over);
        // One that comes later is given its turn at once, or none.
        let (_, plain) = queue.join(false);
        let (_, tls) = queue.join(true);
        assert!(plain.0.lock().0 && !tls.0.lock().0);
        // Taken, they go in their order with the rest.
        let mut queue = Queue::new();
        let places: Vec<(u64, Arc<Turn>)> = over_tls.iter().map(|tls| queue.join(*tls)).collect();
        let (called, passed_over) = queue.next(3, true);
        assert!(!passed_over);
        for (turn, place) in called.iter().zip(&places) {
            assert!(Arc::ptr_eq(turn, &place.1));
        }
        let (_, late) = {
            queue.next(10, true);
            queue.join(true)
        };
        assert!(late.0.lock().0);
    }

    #[tokio::test]
    async fn a_connection_is_woken_for_its_turn() {
        let turn = Arc::new(Turn::default());
        let waits = {
            let turn = turn.clone();
            tokio::spawn(async move { std::future::poll_fn(|cx| turn.poll_come(cx)).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waits.is_finished());
        turn.give();
        let woken = tokio::time::timeout(Duration::from_secs(5), waits).await;
        assert!(woken.is_ok_and(|woken| woken.is_ok()));
    }

    /// Bytes are held only while the other end has not taken them.
    #[test]
    fn what_the_other_end_has_taken_is_let_go() {
        assert_eq!(Held::of(Vec::with_capacity(64)).bytes.capacity(), 0);
        let mut held = Held::of(b"abcdef".to_vec());
        held.taken(2);
        assert_eq!(held.waiting(), b"cdef");
        assert!(!held.is_empty());
        held.taken(4);
        assert!(held.is_empty());
        assert_eq!(held.bytes.capacity(), 0);
    }

    /// Records of the given lengths, each with the head that TLS gives it,
    /// and its body all of one byte.
    fn records(lengths: &[usize]) -> Vec<u8> {
        let mut all = Vec::new();
        for (n, length) in lengths.iter().enumerate() {
            all.extend_from_slice(&[23, 3, 3]);
            all.extend_from_slice(&(*length as u16).to_be_bytes());
            all.extend(std::iter::repeat_n(n as u8, *length));
        }
        all
    }

    /// What is read through `Records` until it gives nothing more.
    async fn read_through<S: AsyncRead + Unpin>(records: &mut Records<S>) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut got = Vec::new();
        let mut some = [0u8; 64 * 1024];
        loop {
            let n = records.read(&mut some).await.unwrap();
            if n == 0 {
                return got;
            }
            got.extend_from_slice(&some[..n]);
        }
    }

    /// Never more than a record is read at once, and once stopped, at the
    /// end of a record, nothing of the next one is taken from the socket:
    /// when it is stopped in the middle of one, it reads on to its end.
    #[tokio::test]
    async fn an_upstream_is_read_a_record_at_a_time_and_stopped_at_the_end_of_one() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let sent = records(&[100, 20_000, 7]);
        let (mut far, near) = tokio::io::duplex(64 * 1024);
        far.write_all(&sent).await.unwrap();
        let mut records = Records::new(near);
        let mut some = [0u8; 64 * 1024];
        // The head, then the body, and not a byte of the next head.
        assert_eq!(records.read(&mut some).await.unwrap(), 5);
        assert!(!records.between());
        assert_eq!(records.read(&mut some).await.unwrap(), 100);
        assert!(records.between());
        // Part of the next.
        assert_eq!(records.read(&mut some[..3]).await.unwrap(), 3);
        assert!(!records.between());
        records.stopped = true;
        let rest = read_through(&mut records).await;
        assert_eq!(rest, sent[108..105 + 5 + 20_000]);
        assert!(records.between());
        // The last record is still in the socket, all of it.
        drop(far);
        let mut left = Vec::new();
        records.socket.read_to_end(&mut left).await.unwrap();
        assert_eq!(left, sent[105 + 20_005..]);
    }

    #[test]
    fn records_of_the_handshake_with_only_tickets_in_them_are_known() {
        let ticket = |length: usize| {
            let mut one = vec![4, 0, (length >> 8) as u8, length as u8];
            one.extend(std::iter::repeat_n(9, length));
            one
        };
        assert!(tickets_only(&ticket(200)));
        assert!(tickets_only(
            &[ticket(200), ticket(0), ticket(1000)].concat()
        ));
        // A renewal of keys, alone or behind a ticket.
        let renewal = [24, 0, 0, 1, 0];
        assert!(!tickets_only(&renewal));
        assert!(!tickets_only(&[ticket(10), renewal.to_vec()].concat()));
        // A ticket that goes on in the next record, and nothing at all.
        assert!(!tickets_only(&ticket(200)[..100]));
        assert!(!tickets_only(&[4, 0]));
        assert!(!tickets_only(&[]));
    }

    #[test]
    fn ciphers_are_known_by_the_names_of_their_suites() {
        let able = Able {
            tls13: vec![Cipher::Aes256Gcm, Cipher::Chacha20Poly1305],
            tls12: vec![Cipher::Aes128Gcm],
        };
        assert!(able.does("TLSv1_3", "TLS13_AES_256_GCM_SHA384"));
        assert!(able.does("TLSv1_3", "TLS13_CHACHA20_POLY1305_SHA256"));
        assert!(!able.does("TLSv1_3", "TLS13_AES_128_GCM_SHA256"));
        assert!(able.does("TLSv1_2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"));
        assert!(!able.does("TLSv1_2", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"));
        assert!(!able.does("TLSv1_1", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"));
        assert!(!able.does("TLSv1_3", ""));
    }

    #[test]
    fn what_goes_with_a_connection_is_read_back_and_what_is_missing_has_a_value() {
        let about = About {
            client: Some("192.0.2.7".parse().unwrap()),
            path: "/chat".to_string(),
            tls: Some(Key {
                limit: Some(9),
                sent: 4,
            }),
            upstream_tls: Some(Key {
                limit: None,
                sent: 11,
            }),
            heard: true,
            handed: 2,
            ..About::default()
        };
        let said = serde_json::to_vec(&about).unwrap();
        let back: About = serde_json::from_slice(&said).unwrap();
        assert_eq!((back.client, back.path.as_str()), (about.client, "/chat"));
        assert_eq!((back.tls, back.heard, back.handed), (about.tls, true, 2));
        assert_eq!(back.upstream_tls, about.upstream_tls);
        // A proxy of another version may say less, or more.
        let other: About = serde_json::from_slice(br#"{"path":"/x","later":1}"#).unwrap();
        assert_eq!(
            (other.path.as_str(), other.tls, other.timeout),
            ("/x", None, 0)
        );
    }
}
