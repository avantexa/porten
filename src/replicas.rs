//! Replicas of the proxy tell each other about bans, and what they have
//! counted towards rate limits and bans (`replicas`).
//!
//! Each replica keeps a connection to every other and sends its own news
//! down it: a ban that starts here, and a ban that the `unban` command
//! lifts. A connection begins with all the bans in force, and with those
//! that have ended and that the next would be longer for, so a replica that
//! starts,
//! or was out of reach, catches up from whoever it talks to first. Nothing
//! is central, and no request waits for another replica.
//!
//! What a replica counted goes the same way: a moment after it was counted,
//! together with whatever else was in that moment, or at once for a client
//! that is close to a limit. A replica says how much it has counted so far
//! for a client, never how much more, and each adds up what the others
//! last said: see `security::Heard`.
//!
//! How others do it, and what was taken from them:
//!
//! - HAProxy's `peers` gave the shape: lasting connections between all, each
//!   pushing what it knows itself, everything again after a reconnection,
//!   a heartbeat when there is nothing to say. Its peers are a name in the
//!   first line and nothing more, with TLS as an option. What one of them
//!   pushes replaces what the other had, so two that both take requests
//!   cannot count together; for that there is a separate server in the
//!   paid version, which keeps each peer's numbers and sends back the sum.
//! - Limitador and other counters that are merged without a centre keep
//!   one number for each of those who count, take the highest heard of for
//!   each, and add them up. That is what is done here, by each replica for
//!   itself.
//! - Gubernator, and Cloudflare by its own account, answer from what is
//!   known locally and bring the counts together a moment later, in
//!   batches. A burst that reaches several replicas in that moment gets
//!   past each of them once, and is held against the client afterwards.
//! - etcd and Consul gave the trust: mutual TLS, and a certificate that
//!   must say what it is for, not only who signed it.
//! - RFC 9257 says why not a key that all replicas share: "Any group
//!   member can impersonate any other group member", and no single member
//!   can be turned out.
//!
//! So here a connection is TLS 1.3 with a certificate on both sides, and
//! there is no way to turn that off. Nothing of ours is read from anyone
//! who has not proven to be a replica: until then it is all the TLS
//! library's.
//!
//! A replica's private key is made when it starts, kept in memory for as
//! long as it runs and never written anywhere. What makes its certificate
//! count is one of two things:
//!
//! - It published the certificate of the authority it made for itself in
//!   the storage the replicas share. Being a replica then takes being able
//!   to write there; reading the storage gives nothing away, and a replica
//!   is turned out by removing what it published. That authority's own key
//!   signs one certificate and is forgotten.
//! - Or the certificates are given: each replica's, and the authority that
//!   signed them, from files.
//!
//! A replica is believed, but only so far: see `security::learn`. And it
//! speaks for itself alone. What it says it counted is kept under the key
//! that it proved to hold when the connection was set up, as SSH and
//! WireGuard know their peers by a key and not by a name they give, so that
//! it cannot say it is another replica and have its word taken for the
//! other's: see `Who`.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use porten_base::server::ShutdownWatch;
use porten_base::services::background::BackgroundService;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{ParsedCertificate, WebPkiClientVerifier};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::broadcast::error::{RecvError, TryRecvError};
use tokio::sync::mpsc::error::TrySendError;
use tokio::task::AbortHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::config::{self, APP, GivenCertificates, REPLICA_NAME};
use crate::metrics;
use crate::security::{self, News};
use crate::tls::storage::Storage;

/// How often the names of the replicas are looked up again, and what makes
/// a replica is read again.
const LOOK: Duration = Duration::from_secs(10);
/// The least time between two such looks, however many ask for one.
const HURRY: Duration = Duration::from_secs(2);
/// How long a connection gets to be set up, and a message to be sent.
const PATIENCE: Duration = Duration::from_secs(3);
/// How often a replica says that it is still there, which HAProxy's peers
/// do after as long a silence.
const BEAT: Duration = Duration::from_secs(3);
/// A replica that is not heard from for this long is taken for gone.
const DEAD: Duration = Duration::from_secs(10);
/// For how long a replica may be out of reach, or someone may knock without
/// being one, before the log says so. A replica that has just started is
/// not known to the others for a moment, and that is no news.
const SETTLE: Duration = Duration::from_secs(15);
/// At most this often does the log say that someone who is no replica
/// knocks, however often they do.
const COMPLAIN: Duration = Duration::from_secs(60);

/// The longest message taken, from a replica: nobody else gets to send one.
const MAX_FRAME: usize = 64 * 1024;
/// News is put into one message until it is this long.
const FRAME_FULL: usize = 16 * 1024;
/// How many pieces of news go out at once at most.
const BATCH: usize = 256;
/// How many may be in the middle of proving that they are replicas: so many
/// from where the replicas are, and so many from elsewhere. One more, and
/// one of them picked at random is dropped: knocking on the port uses up
/// neither memory nor files, and a flood from elsewhere keeps no replica
/// out. Of those from where the replicas are, one address has
/// `KNOCKING_EACH` at most: a node's address is that of every pod on it
/// that calls another node, behind the cluster's NAT; and a few replicas
/// may share one machine.
const MAX_KNOCKING: usize = 16;
const KNOCKING_EACH: usize = 4;
/// How many replicas are listened to, and how many are talked to.
const MAX_REPLICAS: usize = 32;
/// Files that all of this may have open, for the room that connections
/// from clients are left with: those of the replicas listened to and
/// talked to, and of those knocking.
pub const FILES: u64 = 2 * (MAX_REPLICAS + MAX_KNOCKING) as u64;

/// How long a certificate made here is good for, and after how long the
/// replica makes itself a new one. What a replica that is gone published
/// stops counting when it runs out.
const LIFETIME: Duration = Duration::from_secs(24 * 3600);
const RENEW: Duration = Duration::from_secs(8 * 3600);
/// Certificates are dated back by this much, for replicas whose clocks run
/// behind, and what has run out stays in the storage for as long.
const SLACK: Duration = Duration::from_secs(3600);
/// After this long, what a replica published is removed even by a replica
/// that sees no other: its own leftovers from earlier lives.
const FORGOTTEN: Duration = Duration::from_secs(30 * 24 * 3600);
/// Where the replicas publish what they are known by.
const GROUP: &str = "replicas";

/// What is spoken once two replicas know each other. A change that the
/// other side would misread gets another number.
const PROTOCOL: &[u8] = b"porten-replica/1";
const HELLO: u8 = 0;
const STILL_HERE: u8 = 1;
const NEWS: u8 = 2;
/// Said by a replica that is shutting down, so that the others need not
/// wonder where it went.
const GOODBYE: u8 = 3;
/// How long the others get to hear that.
const PARTING: Duration = Duration::from_millis(200);
/// What a replica has counted. A replica from before there was this takes
/// it for something it can do without, and says nothing of the kind.
const COUNTS: u8 = 4;
/// How long what was counted waits for more of it before the others are
/// told, unless it is close to a limit: that is told at once.
const GATHER: Duration = Duration::from_millis(20);
/// The least time between telling them twice, however close to a limit. In
/// that time a client can get past each replica once.
const APART: Duration = Duration::from_millis(2);
/// How long a replica that starts waits to be told what the others know
/// before it says that it is ready for requests all the same, which is
/// how long a new process of HAProxy waits for its peers.
const CATCH_UP: Duration = Duration::from_secs(5);
/// How many messages of counts are kept for a replica that is slow to take
/// them, before it is sent everything again instead.
const COUNTS_KEPT: usize = 64;
/// Of how many replicas it is remembered what they said they counted:
/// those that are connected, and some that were.
const MAX_HEARD: usize = 4 * MAX_REPLICAS;

type Failed = String;

/// What a replica proves itself with.
struct Identity {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl Identity {
    /// A new key, and what `with_key` makes of it.
    #[cfg(test)]
    fn make(slot: &str) -> Result<(Identity, String), Failed> {
        let key = KeyPair::generate().map_err(|e| format!("cannot make a key: {e}"))?;
        Identity::with_key(slot, &key)
    }

    /// A certificate for this replica's key, signed by an authority made
    /// for the occasion. Returns that authority's certificate too, which is
    /// what the other replicas are to believe; its key signs this one
    /// certificate and is dropped. The replica's own key stays the same
    /// from one certificate to the next, since it is what the others know
    /// the replica by.
    fn with_key(slot: &str, key: &KeyPair) -> Result<(Identity, String), Failed> {
        let failed = |e: rcgen::Error| format!("cannot make a certificate: {e}");
        let now = time::OffsetDateTime::now_utc();
        let (from, until) = (now - SLACK, now + LIFETIME);

        // Whoever calls is shown the name of this authority, replica or
        // not, so it says nothing about the machine: a mark to tell the
        // authorities apart by, and no more.
        let mark: String = ring::digest::digest(&ring::digest::SHA256, slot.as_bytes()).as_ref()
            [..6]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let mut root = CertificateParams::default();
        root.distinguished_name = DistinguishedName::new();
        root.distinguished_name
            .push(DnType::CommonName, format!("{APP} replica {mark}"));
        root.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        root.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        (root.not_before, root.not_after) = (from, until);
        let root_key = KeyPair::generate().map_err(failed)?;
        let root_pem = root.self_signed(&root_key).map_err(failed)?.pem();
        let issuer = Issuer::new(root, root_key);

        let mut leaf = CertificateParams::new(vec![REPLICA_NAME.to_string()]).map_err(failed)?;
        leaf.distinguished_name = DistinguishedName::new();
        leaf.distinguished_name
            .push(DnType::CommonName, REPLICA_NAME);
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        leaf.use_authority_key_identifier_extension = true;
        (leaf.not_before, leaf.not_after) = (from, until);
        let cert = leaf.signed_by(key, &issuer).map_err(failed)?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        Ok((
            Identity {
                chain: vec![cert.der().clone()],
                key,
            },
            root_pem,
        ))
    }

    /// The certificate and key in two files, and the first file as it was
    /// read.
    fn from_files(given: &GivenCertificates) -> Result<(Identity, Vec<u8>), Failed> {
        let read = |path: &std::path::Path| {
            std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
        };
        let (cert, key) = (read(&given.cert)?, read(&given.key)?);
        let chain: Vec<_> = CertificateDer::pem_slice_iter(&cert)
            .collect::<Result<_, _>>()
            .map_err(|e| format!("{} is not a certificate: {e}", given.cert.display()))?;
        if chain.is_empty() {
            return Err(format!("{} holds no certificate", given.cert.display()));
        }
        let key = PrivateKeyDer::from_pem_slice(&key)
            .map_err(|e| format!("{} is not a private key: {e}", given.key.display()))?;
        // The key must be the certificate's, which is found out here and
        // not when the first replica calls.
        crate::tls::store::from_der(chain.clone(), key.clone_key())
            .map_err(|e| format!("{}: {e}", given.cert.display()))?;
        Ok((Identity { chain, key }, cert))
    }
}

/// When a certificate runs out, in seconds since 1970.
fn runs_out(der: &CertificateDer<'_>) -> Option<u64> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    u64::try_from(cert.validity().not_after.timestamp()).ok()
}

fn seconds_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Both ends of a connection between replicas, as TLS wants them.
struct Tls {
    accept: TlsAcceptor,
    connect: TlsConnector,
    /// Says whether a certificate is from an authority believed here.
    verifier: Arc<dyn ClientCertVerifier>,
    /// The name a certificate must be for.
    name: ServerName<'static>,
}

/// The certificate a replica showed, with what lies between it and its
/// authority.
type Shown = Vec<CertificateDer<'static>>;

impl Tls {
    /// TLS 1.3 only, a certificate asked of both sides, and nothing kept
    /// from one connection that could stand in for proof on the next.
    fn new(identity: &Identity, roots: RootCertStore, name: &str) -> Result<Tls, Failed> {
        let failed = |e: rustls::Error| format!("cannot set up TLS between replicas: {e}");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let roots = Arc::new(roots);
        let verifier = WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
            .build()
            .map_err(|e| format!("cannot set up TLS between replicas: {e}"))?;
        let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(failed)?
            .with_client_cert_verifier(verifier.clone())
            .with_single_cert(identity.chain.clone(), identity.key.clone_key())
            .map_err(failed)?;
        server.alpn_protocols = vec![PROTOCOL.to_vec()];
        server.send_tls13_tickets = 0;
        server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});

        let mut client = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(failed)?
            .with_root_certificates(roots)
            .with_client_auth_cert(identity.chain.clone(), identity.key.clone_key())
            .map_err(failed)?;
        client.alpn_protocols = vec![PROTOCOL.to_vec()];
        client.resumption = rustls::client::Resumption::disabled();
        client.enable_sni = false;

        let name = ServerName::try_from(name.to_string())
            .map_err(|_| format!("\"{name}\" cannot be the name in a certificate"))?;
        Ok(Tls {
            accept: TlsAcceptor::from(Arc::new(server)),
            connect: TlsConnector::from(Arc::new(client)),
            verifier,
            name,
        })
    }

    /// Whether whoever showed this certificate is a replica, now: it is
    /// from an authority believed here, has not run out, and is for the
    /// name that replicas go by. The handshake asks the same, once. This is
    /// for asking again later, of a connection that is still open, when a
    /// replica may have been turned out in the meantime.
    fn believes(&self, shown: &Shown) -> bool {
        let Some((end, between)) = shown.split_first() else {
            return false;
        };
        let now = rustls::pki_types::UnixTime::now();
        self.verifier.verify_client_cert(end, between, now).is_ok()
            && ParsedCertificate::try_from(end)
                .is_ok_and(|cert| rustls::client::verify_server_name(&cert, &self.name).is_ok())
    }

    /// Calls a replica, and returns the connection once it has proven to
    /// be one: its certificate is from an authority believed here, and is
    /// for the name that replicas go by.
    async fn call(
        &self,
        to: SocketAddr,
    ) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, Shown), Failed> {
        let calling = async {
            let conn = TcpStream::connect(to).await.map_err(|e| e.to_string())?;
            let _ = conn.set_nodelay(true);
            let stream = self
                .connect
                .connect(self.name.clone(), conn)
                .await
                .map_err(|e| not_a_replica(&e))?;
            Ok::<_, Failed>(stream)
        };
        let stream = match tokio::time::timeout(PATIENCE, calling).await {
            Ok(stream) => stream?,
            Err(_) => return Err("no answer in time".into()),
        };
        let session = stream.get_ref().1;
        if session.alpn_protocol() != Some(PROTOCOL) {
            return Err("it does not speak as this replica does".into());
        }
        let shown = shown(session.peer_certificates());
        Ok((stream, shown))
    }

    /// Takes a call, and returns the connection once the caller has proven
    /// to be a replica.
    async fn take(
        &self,
        conn: TcpStream,
    ) -> Result<(tokio_rustls::server::TlsStream<TcpStream>, Shown), Failed> {
        let _ = conn.set_nodelay(true);
        let taking = self.accept.accept(conn);
        let stream = match tokio::time::timeout(PATIENCE, taking).await {
            Ok(stream) => stream.map_err(|e| not_a_replica(&e))?,
            Err(_) => return Err("it did not prove itself in time".into()),
        };
        let session = stream.get_ref().1;
        if session.alpn_protocol() != Some(PROTOCOL) {
            return Err("it does not speak as this replica does".into());
        }
        // Signed by an authority believed here, which the handshake made
        // sure of. Whether it is a replica's certificate, and not another
        // that the same authority signed, is in its name.
        let shown = shown(session.peer_certificates());
        if !self.believes(&shown) {
            return Err(format!(
                "its certificate is not for \"{}\"",
                self.name.to_str()
            ));
        }
        Ok((stream, shown))
    }
}

fn shown(certs: Option<&[CertificateDer<'_>]>) -> Shown {
    let certs = certs.unwrap_or_default();
    certs.iter().map(|cert| cert.clone().into_owned()).collect()
}

/// What is said of a certificate that nobody believed here vouches for.
const UNKNOWN_AUTHORITY: &str = "its certificate is not from an authority that is believed here";

/// Why a handshake came to nothing, said plainly.
fn not_a_replica(e: &std::io::Error) -> Failed {
    let text = e.to_string();
    let said = |words: &[&str]| words.iter().any(|word| text.contains(word));
    let plain = if said(&["UnknownIssuer", "BadSignature"]) {
        UNKNOWN_AUTHORITY
    } else if said(&["not valid for name", "NotValidForName"]) {
        "its certificate is not for the name that replicas go by"
    } else if said(&[
        "certificate expired",
        "not valid yet",
        "Expired",
        "NotValidYet",
    ]) {
        "its certificate is not good at this time; are the clocks right?"
    } else if said(&["NoCertificatesPresented", "CertificateRequired"]) {
        "it showed no certificate"
    } else if said(&["alert: CertificateExpired"]) {
        "it takes this replica's certificate for out of date; are the clocks right?"
    } else if said(&[
        "alert: UnknownCA",
        "alert: DecryptError",
        "alert: BadCertificate",
    ]) {
        "it does not believe this replica's certificate"
    } else if said(&["any known protocol", "NoApplicationProtocol"]) {
        "it does not speak as replicas do"
    } else if said(&["InvalidContentType", "InvalidMessage", "corrupt message"]) {
        "it does not speak TLS"
    } else {
        return text;
    };
    format!("{plain} ({text})")
}

async fn write_frame<W: AsyncWrite + Unpin>(
    to: &mut W,
    kind: u8,
    body: &[u8],
) -> Result<(), Failed> {
    let mut frame = Vec::with_capacity(5 + body.len());
    frame.extend(((body.len() + 1) as u32).to_be_bytes());
    frame.push(kind);
    frame.extend(body);
    let sending = async {
        to.write_all(&frame).await?;
        to.flush().await
    };
    match tokio::time::timeout(PATIENCE, sending).await {
        Ok(sent) => sent.map_err(|e| e.to_string()),
        Err(_) => Err("it does not take what is sent".into()),
    }
}

async fn read_frame<R: AsyncRead + Unpin>(from: &mut R) -> Result<(u8, Vec<u8>), Failed> {
    let reading = async {
        let length = from.read_u32().await? as usize;
        if length == 0 || length > MAX_FRAME {
            return Err(std::io::Error::other(format!(
                "a message of {length} bytes"
            )));
        }
        let kind = from.read_u8().await?;
        let mut body = vec![0; length - 1];
        from.read_exact(&mut body).await?;
        Ok((kind, body))
    };
    reading.await.map_err(|e: std::io::Error| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => "it closed the connection".to_string(),
        _ => e.to_string(),
    })
}

/// Pieces of news as messages, each as full as `FRAME_FULL` allows.
fn pack(news: impl IntoIterator<Item = Value>) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    let mut frame = Vec::new();
    for item in news {
        let item = item.to_string();
        if !frame.is_empty() && frame.len() + item.len() >= FRAME_FULL {
            frame.push(b']');
            frames.push(std::mem::take(&mut frame));
        }
        frame.push(if frame.is_empty() { b'[' } else { b',' });
        frame.extend(item.as_bytes());
    }
    if !frame.is_empty() {
        frame.push(b']');
        frames.push(frame);
    }
    frames
}

/// A ban as the others are told of it. `earlier`, the bans that came
/// before it in a row, is only said where there were any: a replica that
/// does not know the word passes over it.
fn banned(site: &str, rule: &str, client: IpAddr, seconds: u64, earlier: u8) -> Value {
    let mut ban =
        json!({"site": site, "rule": rule, "client": client.to_string(), "seconds": seconds});
    if earlier > 0 {
        ban["earlier"] = earlier.into();
    }
    json!({"banned": ban})
}

fn as_message(news: &News) -> Value {
    match news {
        News::Banned {
            site,
            rule,
            client,
            seconds,
            earlier,
        } => banned(site, rule, *client, *seconds, *earlier),
        News::Lifted { client } => json!({"lifted": client.to_string()}),
        News::Cleared {
            site,
            rule,
            client,
            seconds,
        } => cleared(site, rule, *client, *seconds),
    }
}

/// A banned address that a browser showed itself from, as the others are
/// told of it: they keep their door open to it (`security::learn_cleared`).
/// A replica that does not know the word passes over it.
fn cleared(site: &str, rule: &str, client: IpAddr, seconds: u64) -> Value {
    json!({"cleared": {"site": site, "rule": rule, "client": client.to_string(), "seconds": seconds}})
}

/// A ban that has ended, and that the next would be longer for, as a
/// replica is told of it that may have started since.
fn ended(ban: &security::Ended) -> Value {
    json!({"ended": {"site": ban.site, "rule": ban.rule, "client": ban.client.to_string(), "earlier": ban.earlier, "seconds": ban.seconds_left}})
}

/// Sends every ban in force here, and those that have ended and are
/// remembered: a part of them at a time, so that a replica that is slow to
/// take them holds up one part and not a copy of them all, and so that
/// others get their turn in between. A ban that begins in a part that
/// was sent already is news, which whoever is sent this has asked for
/// before.
async fn send_bans<W: AsyncWrite + Unpin>(to: &mut W) -> Result<(), Failed> {
    for part in 0..security::PARTS {
        for frame in bans_packed(part) {
            write_frame(to, NEWS, &frame).await?;
        }
        tokio::task::yield_now().await;
    }
    Ok(())
}

/// One part of the bans as messages.
fn bans_packed(part: usize) -> Vec<Vec<u8>> {
    let (bans, over) = (security::bans_in(part), security::ended_in(part));
    let bans = bans.iter().map(|ban| {
        banned(
            &ban.site,
            &ban.rule,
            ban.client,
            ban.seconds_left,
            ban.earlier,
        )
    });
    // After the bans they are for: without its ban one is not taken up.
    let let_in = security::cleared_in(part);
    let let_in = (let_in.iter()).map(|c| cleared(&c.site, &c.rule, c.client, c.seconds_left));
    pack(bans.chain(over.iter().map(ended)).chain(let_in))
}

/// The site, rule, client and seconds that a piece of news about a ban
/// names, if it names them all.
fn named(ban: &Value) -> Option<(&str, &str, IpAddr, u64)> {
    Some((
        ban["site"].as_str()?,
        ban["rule"].as_str()?,
        ban["client"].as_str()?.parse().ok()?,
        ban["seconds"].as_u64()?,
    ))
}

/// How many bans it says came before that one in a row: none, if it does
/// not say.
fn earlier(ban: &Value) -> u8 {
    ban["earlier"].as_u64().unwrap_or(0).min(u8::MAX.into()) as u8
}

/// What this proxy knows of bans, for the proxy that takes over from it,
/// in the messages that replicas tell each other of them with: one of the
/// `security::PARTS` at a time.
pub fn bans_to_pass_on(part: usize) -> Vec<Vec<u8>> {
    bans_packed(part)
}

/// What this proxy has counted, for the proxy that takes over from it, in
/// the messages that replicas tell each other of it with.
pub fn counts_to_pass_on() -> Vec<Vec<u8>> {
    pack_counts(&security::all_counted())
}

/// Takes up what the proxy before this one says of bans. Returns how many
/// of them were news here. It is believed as a replica is, which is as far
/// as the rules here go themselves: see `security::learn`.
pub fn bans_passed_on(message: &[u8]) -> usize {
    let Ok(Value::Array(news)) = serde_json::from_slice(message) else {
        return 0;
    };
    let mut taken = 0;
    for item in &news {
        let (ban, over) = (&item["banned"], &item["ended"]);
        if let Some((site, rule, client, seconds)) = named(ban) {
            taken += usize::from(security::learn(site, rule, client, seconds, earlier(ban)));
        } else if let Some((site, rule, client, seconds)) = named(over) {
            security::recall(site, rule, client, earlier(over), seconds);
        } else if let Some((site, rule, client, _)) = named(&item["cleared"]) {
            security::learn_cleared(site, rule, client);
        }
    }
    taken
}

/// Takes in what the proxy before this one says it has counted, as what a
/// replica says: added to what is counted here, and held against the same
/// limits. Returns under how many rules.
pub fn counts_passed_on(message: &[u8], heard: &mut security::Heard) -> usize {
    let counted = unpack_counts(message).unwrap_or_default();
    for rule in &counted {
        heard.take(rule);
    }
    counted.len()
}

/// Does what a message of news from a replica says.
fn take_up(message: &[u8], replica: SocketAddr) {
    // The replicas that a unit test starts are in one process with every
    // other test. What those ban they would tell each other of, and so ban
    // a second time whenever the word arrives: under test they only listen.
    // What news does is tested with replicas that are processes of their
    // own, in `tests/replicas.rs`.
    if cfg!(test) {
        return;
    }
    let Ok(Value::Array(news)) = serde_json::from_slice(message) else {
        return;
    };
    for item in &news {
        let (ban, over) = (&item["banned"], &item["ended"]);
        if let Some((site, rule, client, seconds)) = named(ban) {
            if security::learn(site, rule, client, seconds, earlier(ban)) {
                let client = match crate::challenge::counted_for_a_cookie(client) {
                    true => format!("the clearance {client}"),
                    false => client.to_string(),
                };
                log::info!(
                    "{site}: {client} is banned, as the replica at {} reports ({rule})",
                    replica.ip()
                );
            }
        } else if let Some((site, rule, client, seconds)) = named(over) {
            security::recall(site, rule, client, earlier(over), seconds);
        } else if let Some((site, rule, client, _)) = named(&item["cleared"]) {
            security::learn_cleared(site, rule, client);
        } else if let Some(client) = item["lifted"].as_str()
            && let Ok(client) = client.parse::<IpAddr>()
            && security::forget(client) > 0
        {
            log::info!(
                "the bans of {client} were lifted, as the replica at {} reports",
                replica.ip()
            );
        }
    }
}

/// A number in as few bytes as it takes: seven bits in each, the lowest
/// first, and the top bit set on all but the last.
fn put_number(to: &mut Vec<u8>, mut number: u64) {
    while number >= 0x80 {
        to.push(number as u8 | 0x80);
        number >>= 7;
    }
    to.push(number as u8);
}

/// A message, read piece by piece. Every piece is `None` once the message
/// has run out, or does not hold what it should.
struct Reading<'a>(&'a [u8]);

impl<'a> Reading<'a> {
    fn bytes(&mut self, length: usize) -> Option<&'a [u8]> {
        let (bytes, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(bytes)
    }

    fn byte(&mut self) -> Option<u8> {
        self.bytes(1).map(|byte| byte[0])
    }

    fn number(&mut self) -> Option<u64> {
        let mut number = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            let bits = u64::from(byte & 0x7F);
            // The tenth byte has room for one bit more, and no more.
            if shift == 63 && bits > 1 {
                return None;
            }
            number |= bits << shift;
            if byte & 0x80 == 0 {
                return Some(number);
            }
        }
        None
    }

    fn count(&mut self) -> Option<u32> {
        u32::try_from(self.number()?).ok()
    }

    fn text(&mut self) -> Option<&'a str> {
        let length = u16::from_be_bytes(self.bytes(2)?.try_into().ok()?);
        std::str::from_utf8(self.bytes(usize::from(length))?).ok()
    }
}

/// The longest that a client's count gets in a message.
const COUNT_AT_MOST: usize = 1 + 8 + 10 + 3 * 5 + 1 + 4 * security::PROBES;

/// Counts as messages, each as full as `FRAME_FULL` allows. A message holds
/// rule after rule, and for each:
///
/// - a byte that is 1 for failures towards a ban and 0 for requests let
///   through under a rate limit;
/// - the site and the rule as written, each as its length in two bytes and
///   the text;
/// - the window that most of what follows was counted in, a number;
/// - how many clients follow, in two bytes, and for each client:
///   - a byte that is 4 or 6, and the 4 bytes of its address or the first 8
///     of them, an IPv6 client being its whole /64;
///   - how many windows after the one above its window is, or before it;
///   - what it counted in that window, and in the one before it;
///   - for failures, which count it is of those that started over, a byte
///     that says how many paths the client probed, and 4 bytes for each.
///
/// The numbers are written as `put_number` writes them.
fn pack_counts(counted: &[security::Counted]) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    let mut frame = Vec::new();
    for rule in counted {
        let Some(window) = rule.counts.first().map(|count| count.index) else {
            continue;
        };
        let mut head = vec![u8::from(rule.failures)];
        for text in [&rule.site, &rule.rule] {
            // No rule is written at a length that does not fit, and none
            // is sent: see below.
            head.extend((text.len() as u16).to_be_bytes());
            head.extend(text.as_bytes());
        }
        put_number(&mut head, window);
        let fits = |text: &String| u16::try_from(text.len()).is_ok();
        if !fits(&rule.site) || !fits(&rule.rule) || head.len() + 2 + COUNT_AT_MOST > FRAME_FULL {
            continue;
        }
        // Where the number of clients of the rule goes in this message,
        // once it is known, and the number itself.
        let mut clients: Option<(usize, u16)> = None;
        for (n, count) in rule.counts.iter().enumerate() {
            if let Some((at, so_far)) = clients
                && frame.len() + COUNT_AT_MOST > FRAME_FULL
            {
                frame[at..at + 2].copy_from_slice(&so_far.to_be_bytes());
                frames.push(std::mem::take(&mut frame));
                clients = None;
            }
            if clients.is_none() {
                if !frame.is_empty() && frame.len() + head.len() + 2 + COUNT_AT_MOST > FRAME_FULL {
                    frames.push(std::mem::take(&mut frame));
                }
                frame.extend(&head);
                clients = Some((frame.len(), 0));
                frame.extend([0, 0]);
            }
            match count.client {
                IpAddr::V4(v4) => {
                    frame.push(4);
                    frame.extend(v4.octets());
                }
                IpAddr::V6(v6) => {
                    frame.push(6);
                    frame.extend(&v6.octets()[..8]);
                }
            }
            let ahead = count.index.wrapping_sub(window) as i64;
            put_number(&mut frame, ((ahead << 1) ^ (ahead >> 63)) as u64);
            put_number(&mut frame, count.current.into());
            put_number(&mut frame, count.previous.into());
            if rule.failures {
                put_number(&mut frame, count.era.into());
                let probed = rule.probed.get(n).copied().unwrap_or_default();
                // A print of a header's value is this replica's alone: the
                // others could not tell it from another.
                let probed = (probed.iter())
                    .filter(|print| **print != 0 && !crate::protect::of_a_header(**print));
                frame.push(probed.clone().count() as u8);
                for print in probed {
                    frame.extend(print.to_be_bytes());
                }
            }
            if let Some((_, so_far)) = &mut clients {
                *so_far += 1;
            }
        }
        if let Some((at, so_far)) = clients {
            frame[at..at + 2].copy_from_slice(&so_far.to_be_bytes());
        }
    }
    if !frame.is_empty() {
        frames.push(frame);
    }
    frames
}

/// What a message of counts says, if it is one from end to end.
fn unpack_counts(message: &[u8]) -> Option<Vec<security::Counted>> {
    let mut message = Reading(message);
    let mut counted = Vec::new();
    while !message.0.is_empty() {
        let failures = match message.byte()? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let mut rule = security::Counted {
            site: message.text()?.to_string(),
            rule: message.text()?.to_string(),
            failures,
            ..security::Counted::default()
        };
        let window = message.number()?;
        let clients = u16::from_be_bytes(message.bytes(2)?.try_into().ok()?);
        for _ in 0..clients {
            let client = match message.byte()? {
                4 => IpAddr::from(<[u8; 4]>::try_from(message.bytes(4)?).ok()?),
                6 => {
                    let mut address = [0u8; 16];
                    address[..8].copy_from_slice(message.bytes(8)?);
                    IpAddr::from(address)
                }
                _ => return None,
            };
            let ahead = message.number()?;
            let ahead = (ahead >> 1) as i64 ^ -((ahead & 1) as i64);
            let mut count = security::Count {
                client,
                index: window.wrapping_add_signed(ahead),
                current: message.count()?,
                previous: message.count()?,
                era: 0,
            };
            if failures {
                count.era = message.count()?;
                let mut probed = [0u32; security::PROBES];
                let paths = usize::from(message.byte()?);
                for print in probed.get_mut(..paths)? {
                    *print = u32::from_be_bytes(message.bytes(4)?.try_into().ok()?);
                }
                rule.probed.push(probed);
            }
            rule.counts.push(count);
        }
        counted.push(rule);
    }
    Some(counted)
}

/// Sends everything that was counted here and still matters.
async fn send_counts<W: AsyncWrite + Unpin>(to: &mut W) -> Result<(), Failed> {
    for frame in pack_counts(&security::counts()) {
        write_frame(to, COUNTS, &frame).await?;
    }
    Ok(())
}

/// What one other replica has said that it counted, shared by the
/// connections there are with it.
type Counts = Arc<Mutex<security::Heard>>;

/// Who another replica is, for keeping apart what each of them says.
///
/// The key is what counts: it is the one in the certificate that the
/// replica showed, which the handshake made it prove that it holds. So a
/// replica can only ever speak for itself, whatever it says its name is.
/// What it calls itself is there to tell apart replicas that were given
/// the same certificate, and one that restarted from the one it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Who {
    key: [u8; 32],
    id: [u8; 16],
}

impl Who {
    /// `None` for a name that is not the kind that replicas give
    /// themselves.
    fn new(shown: &Shown, id: &[u8]) -> Option<Who> {
        let (_, cert) = X509Certificate::from_der(shown.first()?).ok()?;
        let key = ring::digest::digest(&ring::digest::SHA256, cert.public_key().raw);
        Some(Who {
            key: key.as_ref().try_into().ok()?,
            id: id.try_into().ok()?,
        })
    }
}

/// Takes in what a message of counts from a replica says. A message that
/// is not in order from end to end says nothing.
fn take_counts(message: &[u8], of: Option<&Counts>, replica: SocketAddr) {
    let Some(of) = of else { return };
    let Some(counted) = unpack_counts(message) else {
        log::debug!(
            "the replica at {} sent counts that cannot be read, and none of them is taken",
            replica.ip()
        );
        return;
    };
    let mut heard = of.lock().unwrap_or_else(|e| e.into_inner());
    for rule in &counted {
        heard.take(rule);
    }
}

fn random(bytes: &mut [u8]) {
    SystemRandom::new()
        .fill(bytes)
        .expect("the system has random bytes to give");
}

/// Returns once this replica is shutting down.
async fn parting(leaving: &mut tokio::sync::watch::Receiver<bool>) {
    // An error would mean that nobody is left to say so, which is as good.
    let _ = leaving.wait_for(|leaving| *leaving).await;
}

/// A number below `below`, at random.
fn any(below: usize) -> usize {
    let mut bytes = [0u8; 8];
    random(&mut bytes);
    (u64::from_le_bytes(bytes) % below.max(1) as u64) as usize
}

/// Where what makes a replica comes from.
enum Trust {
    /// Each replica makes its own and publishes it in the storage, under a
    /// name of its own there.
    Published {
        storage: Arc<dyn Storage>,
        slot: String,
    },
    /// From files.
    Given(GivenCertificates),
}

/// What TLS was last set up from, to tell when it has to be set up again.
#[derive(Default)]
struct Made {
    /// This replica's key, where it makes its own.
    key: Option<KeyPair>,
    identity: Option<(Arc<Identity>, String, Instant)>,
    from: Vec<u8>,
    /// What the log last said went wrong.
    said: Option<Failed>,
    /// Whether the log said that another replica publishes under this
    /// one's name.
    shared_name: bool,
    /// Whether the log said that a certificate in the storage is good for
    /// longer than a replica's is.
    outlasting: bool,
}

pub struct Replicas(Arc<Replica>);

struct Replica {
    listener: crate::takeover::Listener,
    names: Vec<(String, u16)>,
    /// Tells this replica apart from itself, when its own address is among
    /// those the names resolve to.
    id: [u8; 16],
    trust: Trust,
    made: tokio::sync::Mutex<Made>,
    tls: ArcSwapOption<Tls>,
    known: Mutex<Known>,
    knocking: Mutex<Knocking>,
    /// Asks for a look around before the next one is due.
    sooner: tokio::sync::Notify,
    heard: Arc<tokio::sync::Semaphore>,
    /// How many other replicas this one is connected to and tells its news.
    reached: AtomicUsize,
    /// Whether this replica is shutting down.
    leaving: tokio::sync::watch::Sender<bool>,
    /// What was counted here, as messages ready to be sent: put together
    /// once, for all the replicas that are told.
    counts: tokio::sync::broadcast::Sender<Arc<Vec<u8>>>,
    /// What each of the other replicas has said it counted.
    others: Mutex<HashMap<Who, Counts>>,
    /// Whether the other replicas have told this one what they knew when
    /// it started, or it has waited long enough for that.
    caught_up: Arc<AtomicBool>,
}

/// How a connection to a replica ended, when nothing went wrong.
enum Over {
    /// It was this replica itself.
    Own,
    /// The other said that it is shutting down.
    Left,
}

#[derive(Default)]
struct Known {
    /// Where the replicas are, this one included until it is recognised.
    replicas: HashSet<SocketAddr>,
    /// The addresses that turned out to be this replica.
    own: HashSet<SocketAddr>,
    /// The replicas that are talked to, each by a task of its own.
    talking: HashMap<SocketAddr, AbortHandle>,
    /// Names that did not resolve, to say so once.
    unresolved: HashSet<String>,
    /// Whether the names were looked up at all yet, and the replicas that
    /// have told this one all they had to tell when it called.
    looked: bool,
    told: HashSet<SocketAddr>,
    /// Whether all of them have, which is said once.
    all_told: bool,
    /// Who knocked without being a replica, and since when.
    strangers: HashMap<IpAddr, Instant>,
    /// When the log last said so.
    complained: Option<Instant>,
}

/// Those in the middle of proving that they are replicas: from where the
/// replicas are, and from elsewhere, each with room of its own. So that
/// whoever floods the port from elsewhere pushes out others like itself,
/// and never a replica that calls (review of 2026-12-13, L3).
#[derive(Default)]
struct Knocking {
    next: u64,
    tasks: Vec<(u64, AbortHandle)>,
    ours: Vec<(u64, IpAddr, AbortHandle)>,
}

/// One of them, until it is dropped.
struct Knock {
    id: u64,
    replica: Arc<Replica>,
}

impl Drop for Knock {
    fn drop(&mut self) {
        let mut knocking = self.replica.knocking();
        knocking.tasks.retain(|(id, _)| *id != self.id);
        knocking.ours.retain(|(id, ..)| *id != self.id);
    }
}

/// One replica that is reached, in the count of them, while this lives.
struct Reached<'a>(&'a Replica);

impl Reached<'_> {
    fn new(replica: &Replica) -> Reached<'_> {
        replica.reached.fetch_add(1, Relaxed);
        metrics::REPLICAS_REACHED.fetch_add(1, Relaxed);
        Reached(replica)
    }
}

impl Drop for Reached<'_> {
    fn drop(&mut self) {
        self.0.reached.fetch_sub(1, Relaxed);
        metrics::REPLICAS_REACHED.fetch_sub(1, Relaxed);
    }
}

/// Ends a task when it is dropped.
struct Ended(AbortHandle);

impl Drop for Ended {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The name this replica publishes under: its host's, with what it listens
/// on, so that a replica that restarts replaces what it published before.
fn slot(listen: SocketAddr) -> String {
    let host = nix::unistd::gethostname()
        .ok()
        .and_then(|host| host.into_string().ok())
        .filter(|host| !host.is_empty())
        .unwrap_or_else(|| format!("{APP}-{}", std::process::id()));
    let on = match listen.ip().is_unspecified() {
        true => listen.port().to_string(),
        false => format!("{}-{}", listen.ip(), listen.port()),
    };
    let mut name: String = format!("{host}-{on}")
        .chars()
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() => c.to_ascii_lowercase(),
            _ => '-',
        })
        .collect();
    name.truncate(200);
    name
}

impl Replicas {
    /// Binds right away so that a port conflict stops startup, as do
    /// certificates that were given and cannot be used.
    pub fn bind(
        bind: IpAddr,
        config: &config::Replicas,
        storage: Arc<dyn Storage>,
    ) -> Result<Replicas, Failed> {
        let addr = SocketAddr::new(config.listen.unwrap_or(bind), config.port);
        let listener = crate::takeover::Listener::at(&format!("replicas {addr}"), addr)
            .map_err(|e| format!("cannot listen for the other replicas on {addr}: {e}"))?;
        let mut id = [0u8; 16];
        random(&mut id);
        let trust = match &config.given {
            Some(given) => Trust::Given(given.clone()),
            None => Trust::Published {
                storage,
                slot: slot(addr),
            },
        };
        let replica = Replica {
            listener,
            names: config.peers.clone(),
            id,
            trust,
            made: Default::default(),
            tls: ArcSwapOption::empty(),
            known: Mutex::default(),
            knocking: Mutex::default(),
            sooner: tokio::sync::Notify::new(),
            // Twice over: a replica that calls again may not have been
            // missed yet on the connection it had. The places are for all
            // the replicas together and none is kept for any one of them,
            // so a replica that was taken over can take them all, and the
            // others then hear nothing new from each other. That is left
            // as it is, and the README says so. A place for each replica
            // would need something to tell them apart by that such a
            // replica cannot make more of, which a key is not where
            // whoever writes the storage is a replica; and it holds the
            // sites' private keys in any case, as Vault's nodes all hold
            // the one key of their cluster and are not told apart either.
            heard: Arc::new(tokio::sync::Semaphore::new(2 * MAX_REPLICAS)),
            reached: AtomicUsize::new(0),
            leaving: tokio::sync::watch::channel(false).0,
            counts: tokio::sync::broadcast::channel(COUNTS_KEPT).0,
            others: Mutex::default(),
            caught_up: Arc::default(),
        };
        if let Trust::Given(given) = &replica.trust {
            let mut made = replica.made.try_lock().expect("nobody else has it yet");
            replica
                .given(given, &mut made)
                .map_err(|e| format!("replicas: {e}"))?;
        }
        Ok(Replicas(Arc::new(replica)))
    }

    /// Turns true once this replica knows what the others knew when it
    /// started, or has waited long enough to be told.
    pub fn caught_up(&self) -> Arc<AtomicBool> {
        self.0.caught_up.clone()
    }

    /// What turning this on means, for the log.
    pub fn notice(bind: IpAddr, config: &config::Replicas, storage: &str) -> String {
        let names: Vec<String> = config
            .peers
            .iter()
            .map(|(host, port)| format!("{host}:{port}"))
            .collect();
        let proof = match &config.given {
            Some(given) => format!(
                "the certificate in {}, and takes for a replica whoever has one for \"{}\" from an authority in {}",
                given.cert.display(),
                given.name,
                given.ca.display()
            ),
            None => format!(
                "a certificate it made, and takes for a replica whoever published one in the storage ({storage}), which the replicas must share"
            ),
        };
        format!(
            "sharing bans and counts with the replicas at {}: listening for them on {}. This replica proves itself with {proof}. A replica can ban a client on all of them",
            names.join(", "),
            SocketAddr::new(config.listen.unwrap_or(bind), config.port)
        )
    }
}

impl Replica {
    fn known(&self) -> MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn knocking(&self) -> MutexGuard<'_, Knocking> {
        self.knocking.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn others(&self) -> MutexGuard<'_, HashMap<Who, Counts>> {
        self.others.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Says that this replica is ready for requests, once every other
    /// replica that the names gave has told it what it knows. One that
    /// cannot be asked is waited for no longer than `CATCH_UP`; when they
    /// have told it after all, the log says that as well.
    fn settle(&self) {
        let mut known = self.known();
        if known.all_told {
            return;
        }
        let mut others = known.replicas.difference(&known.own);
        if !known.looked || !others.all(|other| known.told.contains(other)) {
            return;
        }
        known.all_told = true;
        let asked = known.told.len();
        drop(known);
        let late = self.caught_up.swap(true, Relaxed);
        match (asked, late) {
            (0, _) => {}
            (_, false) => log::info!(
                "the other replicas have told this one what they know: it is ready for requests"
            ),
            (_, true) => log::info!("the other replicas have since told this one what they know"),
        }
    }

    /// A replica has told this one everything it had to tell when called.
    fn told(&self, by: SocketAddr) {
        self.known().told.insert(by);
        self.settle();
    }

    /// Under how many names one key is heard at a time. A replica that
    /// made its own key is the only one to hold it. A certificate that was
    /// given may be the same for all of them.
    fn names_for_a_key(&self) -> usize {
        match self.trust {
            Trust::Published { .. } => 1,
            Trust::Given(_) => MAX_REPLICAS,
        }
    }

    /// Where it is kept what a replica says it counted: the same for every
    /// connection there is with it, since it may say the same on each.
    /// `None` when too many are remembered, or too many for its key: then
    /// those that no connection is left with make way, and if that is not
    /// enough, what it says it counted is not taken in.
    fn counts_of(&self, who: Who) -> Option<Counts> {
        let mut others = self.others();
        if let Some(counts) = others.get(&who) {
            return Some(counts.clone());
        }
        let most = self.names_for_a_key();
        let same_key = |others: &HashMap<Who, Counts>| {
            let same = others.keys().filter(|other| other.key == who.key);
            same.count()
        };
        if same_key(&others) >= most {
            others.retain(|other, counts| other.key != who.key || Arc::strong_count(counts) > 1);
        }
        if others.len() >= MAX_HEARD {
            others.retain(|_, counts| Arc::strong_count(counts) > 1);
        }
        if same_key(&others) >= most || others.len() >= MAX_HEARD {
            return None;
        }
        Some(others.entry(who).or_default().clone())
    }

    /// Forgets what replicas said that are gone, once it no longer matters.
    fn tidy_counts(&self) {
        self.others().retain(|_, counts| {
            let nothing = counts.lock().unwrap_or_else(|e| e.into_inner()).tidy();
            !nothing || Arc::strong_count(counts) > 1
        });
    }

    /// Tells the other replicas what is counted here, as the same messages
    /// to all of them: a moment after the first of it, so that what else is
    /// counted in that moment goes with it, or at once if a client is close
    /// to a limit.
    async fn keep_telling(self: Arc<Self>) {
        loop {
            security::counted().await;
            tokio::select! {
                () = tokio::time::sleep(GATHER) => {}
                () = security::pressing() => {}
            }
            let counted = security::untold();
            // With nobody to tell, it is said when somebody is reached:
            // everything is, then.
            if self.counts.receiver_count() > 0 {
                for frame in pack_counts(&counted) {
                    let _ = self.counts.send(Arc::new(frame));
                }
            }
            tokio::time::sleep(APART).await;
        }
    }

    /// Sets TLS up from the files, if they are not the ones it was last
    /// set up from.
    fn given(&self, given: &GivenCertificates, made: &mut Made) -> Result<(), Failed> {
        let (identity, certificate) = Identity::from_files(given)?;
        let authorities = std::fs::read(&given.ca)
            .map_err(|e| format!("cannot read {}: {e}", given.ca.display()))?;
        // A digest of all three, to tell whether any of them changed. The
        // key goes into it from where it is held, and is copied nowhere.
        let mut from = ring::digest::Context::new(&ring::digest::SHA256);
        from.update(&certificate);
        from.update(identity.key.secret_der());
        from.update(&authorities);
        let from = from.finish().as_ref().to_vec();
        if made.from == from {
            return Ok(());
        }
        let mut roots = RootCertStore::empty();
        for authority in CertificateDer::pem_slice_iter(&authorities) {
            let authority = authority
                .map_err(|e| format!("{} is not a certificate: {e}", given.ca.display()))?;
            roots
                .add(authority)
                .map_err(|e| format!("{} cannot be used: {e}", given.ca.display()))?;
        }
        if roots.is_empty() {
            return Err(format!("{} holds no certificate", given.ca.display()));
        }
        let tls = Tls::new(&identity, roots, &given.name)?;
        // Would this replica take itself for one? If not, neither will the
        // others, and it is better said now than found out from them.
        if !tls.believes(&identity.chain) {
            return Err(format!(
                "the certificate in {} does not make a replica: it has to be for \"{}\", for use by servers and clients, in date, and signed by an authority in {}",
                given.cert.display(),
                given.name,
                given.ca.display()
            ));
        }
        self.tls.store(Some(Arc::new(tls)));
        if !made.from.is_empty() {
            log::info!("the certificates for the replicas were read again: they changed");
        }
        made.from = from;
        Ok(())
    }

    /// Makes this replica's certificate if it is time for a new one,
    /// publishes it, reads what the others published, and sets TLS up from
    /// that if any of it changed.
    async fn published(
        &self,
        storage: &dyn Storage,
        slot: &str,
        made: &mut Made,
    ) -> Result<(), Failed> {
        let io = |e: std::io::Error| format!("the storage cannot be used: {e}");
        let own = format!("{slot}.pem");
        let key = format!("{GROUP}/{own}");
        let fresh = match &made.identity {
            Some((_, _, at)) => at.elapsed() >= RENEW,
            None => true,
        };
        if fresh {
            if made.key.is_none() {
                let made_now = KeyPair::generate().map_err(|e| format!("cannot make a key: {e}"));
                made.key = Some(made_now?);
            }
            let own_key = made.key.as_ref().expect("made above");
            let (identity, root) = Identity::with_key(slot, own_key)?;
            storage.store(&key, root.as_bytes()).await.map_err(io)?;
            made.identity = Some((Arc::new(identity), root, Instant::now()));
        }
        let (identity, root, _) = made.identity.clone().expect("made above");

        let now = seconds_now();
        let mut roots = RootCertStore::empty();
        let mut from = ring::digest::Context::new(&ring::digest::SHA256);
        from.update(identity.chain[0].as_ref());
        let mut there = false;
        // What has run out, by how long, and how many of the others' have
        // not.
        let mut run_out = Vec::new();
        let mut others = 0;
        for (name, value) in storage.list(GROUP).await.map_err(io)? {
            if !name.ends_with(".pem") {
                continue;
            }
            if name == own {
                // Not what this replica published: it is put back below.
                // An operator turning it out would have stopped it too, so
                // it is more likely another replica of the same name.
                if value != root.as_bytes() {
                    if !std::mem::replace(&mut made.shared_name, true) {
                        log::warn!(
                            "replicas: another replica publishes its certificate under this one's name ({slot}), and each keeps replacing the other's. Two replicas on machines with the same host name must listen on different ports"
                        );
                    }
                    continue;
                }
                there = true;
            }
            let Ok(cert) = CertificateDer::from_pem_slice(&value) else {
                continue;
            };
            match runs_out(&cert) {
                // A replica makes its certificate for a day. One that is
                // good for longer was put there by something else, such as
                // a replica that was taken over and means to be believed
                // after it is gone: it is not believed at all.
                Some(at) if at > now + (LIFETIME + SLACK).as_secs() => {
                    if !std::mem::replace(&mut made.outlasting, true) {
                        log::warn!(
                            "replicas: {name} in the storage is a certificate that is good for longer than a replica makes them, and is not believed"
                        );
                    }
                }
                Some(at) if at >= now => {
                    from.update(cert.as_ref());
                    let _ = roots.add(cert);
                    others += usize::from(name != own);
                }
                Some(at) => run_out.push((name, now - at)),
                None => {}
            }
        }
        // What ran out a while ago was left by a replica that is gone, and
        // is removed. But if every other replica's seems to have run out,
        // it is more likely this one's clock that is wrong: then they are
        // left alone, unless it has been a very long time.
        let enough = match others {
            0 => FORGOTTEN,
            _ => SLACK,
        };
        for (name, ago) in run_out {
            if ago > enough.as_secs() {
                let _ = storage.delete(&format!("{GROUP}/{name}")).await;
            }
        }
        if !there {
            storage.store(&key, root.as_bytes()).await.map_err(io)?;
            let cert = CertificateDer::from_pem_slice(root.as_bytes())
                .map_err(|e| format!("cannot read back a certificate made here: {e}"))?;
            from.update(cert.as_ref());
            let _ = roots.add(cert);
        }
        let from = from.finish().as_ref().to_vec();
        if made.from != from {
            self.tls
                .store(Some(Arc::new(Tls::new(&identity, roots, REPLICA_NAME)?)));
            made.from = from;
        }
        Ok(())
    }

    /// Brings what makes a replica up to date.
    async fn renew(&self) {
        let mut made = self.made.lock().await;
        let renewed = match &self.trust {
            Trust::Given(given) => self.given(given, &mut made),
            Trust::Published { storage, slot } => {
                self.published(storage.as_ref(), slot, &mut made).await
            }
        };
        match renewed {
            Ok(()) => {
                if made.said.take().is_some() {
                    log::info!("the certificates for the replicas are in order again");
                }
            }
            // Said once for as long as it stays the same.
            Err(e) if made.said.as_ref() != Some(&e) => {
                let kept = match self.tls.load().is_some() {
                    true => "; the ones in use are kept",
                    false => "; until then nothing is shared with the replicas",
                };
                log::warn!("replicas: {e}{kept}");
                made.said = Some(e);
            }
            Err(_) => {}
        }
    }

    /// Looks the names up again.
    async fn lookup(&self) {
        let mut found = HashSet::new();
        for (host, port) in &self.names {
            let name = format!("{host}:{port}");
            match tokio::net::lookup_host((host.as_str(), *port)).await {
                Ok(addrs) => {
                    found.extend(addrs);
                    if self.known().unresolved.remove(&name) {
                        log::info!("the replicas at {name} are found again");
                    }
                }
                Err(e) => {
                    // Keep what the name gave last time.
                    let mut known = self.known();
                    found.extend(known.replicas.iter().filter(|a| a.port() == *port));
                    if known.unresolved.insert(name.clone()) {
                        log::warn!(
                            "cannot find the replicas at {name} to share bans and counts with: {e}"
                        );
                    }
                }
            }
        }
        let mut known = self.known();
        known.own.retain(|addr| found.contains(addr));
        known.replicas = found;
        known
            .strangers
            .retain(|_, since| since.elapsed() < 10 * COMPLAIN);
    }

    /// Has every other replica talked to by a task of its own, and nobody
    /// else.
    fn talk_to_all(self: &Arc<Self>) {
        let mut known = self.known();
        let mut others: Vec<SocketAddr> = known.replicas.difference(&known.own).copied().collect();
        others.sort();
        if others.len() > MAX_REPLICAS {
            log::warn!(
                "{} replicas were found and only {MAX_REPLICAS} are told about bans and counts",
                others.len()
            );
            others.truncate(MAX_REPLICAS);
        }
        known.talking.retain(|to, task| {
            let wanted = others.contains(to) && !task.is_finished();
            if !wanted {
                task.abort();
            }
            wanted
        });
        for to in others {
            known
                .talking
                .entry(to)
                .or_insert_with(|| tokio::spawn(self.clone().talk(to)).abort_handle());
        }
    }

    /// Keeps a connection to the replica at `to` for as long as it is one,
    /// and sends this replica's news down it.
    async fn talk(self: Arc<Self>, to: SocketAddr) {
        let began = Instant::now();
        // What the log last said: reached, or not.
        let mut said: Option<bool> = None;
        loop {
            let mut reached = false;
            match self.speak(to, &mut reached, &mut said).await {
                Ok(Over::Own) => {
                    self.known().own.insert(to);
                    self.settle();
                    return;
                }
                // Nothing to worry about, and not said as if it were: it
                // is told everything when it is back.
                Ok(Over::Left) => {
                    if said == Some(true) {
                        said = Some(false);
                        log::info!("the replica at {to} has shut down");
                    }
                }
                // This replica is the one shutting down.
                Err(_) if *self.leaving.borrow() => return,
                Err(lost) => {
                    if !reached {
                        // It may have a certificate that is not known here
                        // yet.
                        self.sooner.notify_one();
                    }
                    if said == Some(true) {
                        said = Some(false);
                        log::warn!(
                            "the replica at {to} is no longer reached ({lost}): bans and counts from here do not get to it until it is"
                        );
                    } else if said.is_none() && began.elapsed() >= SETTLE {
                        said = Some(false);
                        // The usual reason for this one, where replicas
                        // are known by what they published.
                        let published = matches!(self.trust, Trust::Published { .. });
                        let hint = match published && lost.starts_with(UNKNOWN_AUTHORITY) {
                            true => ". Do the replicas share the storage?",
                            false => "",
                        };
                        log::warn!(
                            "the replica at {to} cannot be reached ({lost}): bans and counts from here do not get to it until it is{hint}"
                        );
                    }
                }
            }
            // Not all at once, and not in step with it, as HAProxy's peers
            // wait before they call again.
            let wait = Duration::from_millis(50 + any(2000) as u64);
            tokio::time::sleep(wait).await;
        }
    }

    /// One connection to the replica at `to`, from the first byte to the
    /// last, and how it ended.
    async fn speak(
        self: &Arc<Self>,
        to: SocketAddr,
        reached: &mut bool,
        said: &mut Option<bool>,
    ) -> Result<Over, Failed> {
        let tls = self
            .tls
            .load_full()
            .ok_or("this replica has no certificate yet")?;
        let (stream, shown) = tls.call(to).await?;
        let (mut read, mut write) = tokio::io::split(stream);
        write_frame(&mut write, HELLO, &self.id).await?;
        let hello = match tokio::time::timeout(PATIENCE, read_frame(&mut read)).await {
            Ok(hello) => hello?,
            Err(_) => return Err("it does not say who it is".into()),
        };
        let other = match hello {
            (HELLO, id) if id == self.id => return Ok(Over::Own),
            (HELLO, id) => id,
            _ => return Err("it does not say who it is".into()),
        };
        let who = Who::new(&shown, &other);
        let counted = who.and_then(|who| self.counts_of(who));
        if counted.is_none() {
            self.unheard(to.ip());
        }
        *reached = true;
        let _reached = Reached::new(self);
        if *said != Some(true) {
            *said = Some(true);
            log::info!("the replica at {to} is reached: bans and counts are shared with it");
        }

        // What the other side says is read by a task of its own, which
        // does what it reads and waits for nothing here. Both sides start
        // with all their bans: if either read only once it had written,
        // two long lists would hold each other up for good.
        let (heard, mut hears) = tokio::sync::mpsc::channel(1);
        let left = Arc::new(AtomicBool::new(false));
        let reader = tokio::spawn({
            let left = left.clone();
            let replica = self.clone();
            let mut told = false;
            async move {
                while let Ok((kind, body)) = read_frame(&mut read).await {
                    match kind {
                        // The bans in force there, sent once, and what was
                        // counted there.
                        NEWS => take_up(&body, to),
                        COUNTS => take_counts(&body, counted.as_ref(), to),
                        // Its first answer comes after all of that.
                        STILL_HERE if !told => {
                            told = true;
                            replica.told(to);
                        }
                        GOODBYE => {
                            left.store(true, Relaxed);
                            break;
                        }
                        _ => {}
                    }
                    // Heard from; one such note is as good as several.
                    if let Err(TrySendError::Closed(())) = heard.try_send(()) {
                        break;
                    }
                }
            }
        });
        let _reader = Ended(reader.abort_handle());

        let lost = self.converse(&mut write, &mut hears, &shown).await;
        // However the end showed here, it was a goodbye if one was said.
        match left.load(Relaxed) {
            true => {
                self.gone(who);
                Ok(Over::Left)
            }
            false => Err(lost),
        }
    }

    /// A replica said that it is shutting down: what it said it counted
    /// stays counted, and need not be compared with what it says next.
    fn gone(&self, who: Option<Who>) {
        if let Some(who) = who {
            self.others().remove(&who);
        }
    }

    /// Says that what a replica counted is not taken in.
    fn unheard(&self, replica: IpAddr) {
        log::debug!(
            "what the replica at {replica} says it counted is not taken in: it is heard under as many names as its key can have, or too many replicas are remembered"
        );
    }

    /// Sends the bans in force and what was counted, and then the news as
    /// it comes, until the connection is over, and returns why it is.
    async fn converse<W: AsyncWrite + Unpin>(
        &self,
        write: &mut W,
        hears: &mut tokio::sync::mpsc::Receiver<()>,
        shown: &Shown,
    ) -> Failed {
        let talking = async {
            // The news from now on, asked for before the bans in force
            // are read, so that none falls between the two. The same goes
            // for what is counted, of which some may then be said twice,
            // which does no harm.
            let mut news = security::news();
            let mut counts = self.counts.subscribe();
            send_bans(write).await?;
            send_counts(write).await?;
            self.tell(write, &mut news, &mut counts, hears, shown).await
        };
        match talking.await {
            Ok(over) | Err(over) => over,
        }
    }

    /// The part of `converse` that lasts.
    async fn tell<W: AsyncWrite + Unpin>(
        &self,
        write: &mut W,
        news: &mut tokio::sync::broadcast::Receiver<News>,
        counts: &mut tokio::sync::broadcast::Receiver<Arc<Vec<u8>>>,
        hears: &mut tokio::sync::mpsc::Receiver<()>,
        shown: &Shown,
    ) -> Result<Failed, Failed> {
        let mut leaving = self.leaving.subscribe();
        let mut beat = tokio::time::interval(BEAT);
        beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut heard_at = Instant::now();
        loop {
            tokio::select! {
                first = news.recv() => {
                    let mut behind = false;
                    let mut batch = Vec::new();
                    match first {
                        Ok(first) => batch.push(as_message(&first)),
                        Err(RecvError::Lagged(_)) => behind = true,
                        Err(RecvError::Closed) => return Err("nothing more to tell".into()),
                    }
                    // Whatever else has happened goes out with it.
                    while batch.len() < BATCH {
                        match news.try_recv() {
                            Ok(more) => batch.push(as_message(&more)),
                            Err(TryRecvError::Lagged(_)) => behind = true,
                            Err(_) => break,
                        }
                    }
                    for frame in pack(batch) {
                        write_frame(write, NEWS, &frame).await?;
                    }
                    // More happened than was kept for it: everything again.
                    if behind {
                        send_bans(write).await?;
                    }
                }
                counted = counts.recv() => match counted {
                    Ok(frame) => write_frame(write, COUNTS, &frame).await?,
                    // More was counted than was kept for it: everything
                    // again, which says the same and more.
                    Err(RecvError::Lagged(_)) => send_counts(write).await?,
                    Err(RecvError::Closed) => return Err("nothing more to tell".into()),
                },
                _ = beat.tick() => {
                    if heard_at.elapsed() > DEAD {
                        return Err("it stopped answering".into());
                    }
                    // Still a replica, by what is believed now? It may have
                    // been turned out since it was called.
                    if !self.tls.load().as_ref().is_some_and(|tls| tls.believes(shown)) {
                        return Err("it is no longer taken for a replica".into());
                    }
                    write_frame(write, STILL_HERE, &[]).await?;
                }
                heard = hears.recv() => match heard {
                    Some(()) => heard_at = Instant::now(),
                    None => return Err("it closed the connection".into()),
                },
                // Shutting down, which the other side is told.
                () = parting(&mut leaving) => {
                    write_frame(write, GOODBYE, &[]).await?;
                    return Ok("this replica is shutting down".into());
                }
            }
        }
    }

    /// Takes one connection from whoever calls, and if that is a replica,
    /// what it has to say.
    async fn hear(self: Arc<Self>, conn: TcpStream, from: SocketAddr, knock: Knock) {
        let Some(tls) = self.tls.load_full() else {
            return;
        };
        let (mut stream, shown) = match tls.take(conn).await {
            Ok(taken) => taken,
            Err(why) => return self.stranger(from.ip(), &why),
        };
        // A replica from here on.
        drop(knock);
        self.known()
            .strangers
            .remove(&crate::security::subject(from.ip()));
        let Ok(_room) = self.heard.clone().try_acquire_owned() else {
            log::warn!(
                "the replica at {} is not listened to: {} connections from replicas are open already",
                from.ip(),
                2 * MAX_REPLICAS
            );
            return;
        };
        let hello = tokio::time::timeout(PATIENCE, read_frame(&mut stream)).await;
        let Ok(Ok((HELLO, id))) = hello else {
            return;
        };
        if write_frame(&mut stream, HELLO, &self.id).await.is_err() || id == self.id {
            return;
        }
        let who = Who::new(&shown, &id);
        let counted = who.and_then(|who| self.counts_of(who));
        if counted.is_none() {
            self.unheard(from.ip());
        }
        // One that the names have not shown yet is looked for now, to be
        // told this replica's news in turn.
        if !self.is_replica(from.ip()) {
            self.sooner.notify_one();
        }
        // Reading and writing go side by side, neither waiting for the
        // other: the caller sends all its bans while it is sent all of
        // those here.
        let (mut read, mut write) = tokio::io::split(stream);
        let (answer, mut answers) = tokio::sync::mpsc::channel(1);
        let mut leaving = self.leaving.subscribe();
        let writing = async {
            // The caller may have just started, and knows nothing yet.
            send_bans(&mut write).await?;
            send_counts(&mut write).await?;
            loop {
                tokio::select! {
                    answer = answers.recv() => match answer {
                        Some(()) => write_frame(&mut write, STILL_HERE, &[]).await?,
                        None => break,
                    },
                    // Shutting down, which the caller is told.
                    () = parting(&mut leaving) => {
                        write_frame(&mut write, GOODBYE, &[]).await?;
                        break;
                    }
                }
            }
            Ok::<(), Failed>(())
        };
        // Returns whether the caller said that it is shutting down.
        let reading = async {
            let mut believed = Instant::now();
            loop {
                let frame = tokio::time::timeout(DEAD, read_frame(&mut read)).await;
                let Ok(Ok((kind, body))) = frame else {
                    return false;
                };
                // Still a replica, by what is believed now? One that was
                // turned out is not heard a moment longer. Asked whenever
                // it says it is still here, and as often of one that only
                // sends news: it does not get to stay by keeping quiet
                // about being here.
                if kind == STILL_HERE || believed.elapsed() >= BEAT {
                    let still = |tls: &Arc<Tls>| tls.believes(&shown);
                    if !self.tls.load().as_ref().is_some_and(still) {
                        return false;
                    }
                    believed = Instant::now();
                }
                match kind {
                    STILL_HERE => {
                        // One answer that is still to be sent is enough.
                        let _ = answer.try_send(());
                    }
                    NEWS => take_up(&body, from),
                    COUNTS => take_counts(&body, counted.as_ref(), from),
                    GOODBYE => return true,
                    // Something a newer replica says, that this one can
                    // do without.
                    _ => {}
                }
            }
        };
        tokio::select! {
            _ = writing => {}
            left = reading => if left {
                self.gone(who);
            }
        }
    }

    /// Notes that someone called who is not a replica, and says so in the
    /// log if they keep at it.
    fn stranger(&self, ip: IpAddr, why: &str) {
        log::debug!("{ip} called on the port for replicas and is not taken for one: {why}");
        let replica = self.is_replica(ip);
        // An IPv6 client is its /64, as for bans.
        let ip = crate::security::subject(ip);
        let mut known = self.known();
        // Unless it is a replica that this one does not know of yet, or one
        // that started again and whose certificate is not out yet: looked
        // for at once the first time an address calls, and each time where
        // a replica is, and not each time another calls, or a flood would
        // have the names looked up as often as it may.
        if replica || !known.strangers.contains_key(&ip) {
            self.sooner.notify_one();
        }
        if known.strangers.len() >= 256 && !known.strangers.contains_key(&ip) {
            known.strangers.clear();
        }
        let since = *known.strangers.entry(ip).or_insert_with(Instant::now);
        if since.elapsed() >= SETTLE && known.complained.is_none_or(|at| at.elapsed() > COMPLAIN) {
            known.complained = Some(Instant::now());
            log::warn!(
                "{ip} keeps calling on the port for replicas and is not taken for one: {why}. Nothing it sends is read"
            );
        }
    }

    /// Hands a new connection to a task that finds out who it is from.
    fn knocked(self: &Arc<Self>, conn: TcpStream, from: SocketAddr) {
        // From the address of a replica, as far as this one knows where
        // they are: that is no proof, which comes after, only room.
        let ip = from.ip().to_canonical();
        let ours = self.is_replica(ip);
        let mut knocking = self.knocking();
        let id = knocking.next;
        knocking.next += 1;
        let dropped = match ours {
            true => {
                let room = &mut knocking.ours;
                // The oldest of this address's, where it has its share.
                let mine = room.iter().filter(|(_, at, _)| *at == ip);
                let oldest = match mine.clone().count() >= KNOCKING_EACH {
                    true => mine.map(|(id, ..)| *id).min(),
                    false => None,
                };
                let at = oldest.and_then(|oldest| room.iter().position(|(id, ..)| *id == oldest));
                let at = at.or_else(|| (room.len() >= MAX_KNOCKING).then(|| any(room.len())));
                at.map(|at| room.swap_remove(at).2)
            }
            false => {
                let room = &mut knocking.tasks;
                let at = (room.len() >= MAX_KNOCKING).then(|| any(room.len()));
                at.map(|at| room.swap_remove(at).1)
            }
        };
        if let Some(dropped) = dropped {
            dropped.abort();
        }
        let knock = Knock {
            id,
            replica: self.clone(),
        };
        // Noted before the lock is let go, which the task needs to take
        // itself off the list.
        let task = tokio::spawn(self.clone().hear(conn, from, knock));
        match ours {
            true => knocking.ours.push((id, ip, task.abort_handle())),
            false => knocking.tasks.push((id, task.abort_handle())),
        }
    }

    /// Whether `ip` is the address of a replica, as far as the names have
    /// shown: one this replica listens to on IPv6 may be an IPv4 one.
    fn is_replica(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        (self.known().replicas.iter()).any(|at| at.ip().to_canonical() == ip)
    }

    /// Looks around now and then, and sooner when asked.
    async fn keep_looking(self: Arc<Self>) {
        loop {
            self.renew().await;
            self.lookup().await;
            self.talk_to_all();
            self.known().looked = true;
            self.settle();
            self.tidy_counts();
            tokio::time::sleep(HURRY).await;
            tokio::select! {
                () = tokio::time::sleep(LOOK - HURRY) => {}
                () = self.sooner.notified() => {}
            }
        }
    }
}

#[async_trait]
impl BackgroundService for Replicas {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let replica = &self.0;
        // It may be another proxy's still: see `takeover::Listener`.
        let listener = tokio::select! {
            listener = replica.listener.get() => listener,
            _ = shutdown.changed() => return,
        };
        let listener = match listener {
            Ok(l) => l,
            Err(e) => {
                log::error!("nothing can be shared with the replicas: {e}");
                return;
            }
        };
        let looking = tokio::spawn(replica.clone().keep_looking());
        let looking = Ended(looking.abort_handle());
        let telling = tokio::spawn(replica.clone().keep_telling());
        let _telling = Ended(telling.abort_handle());
        let waiting = tokio::spawn({
            let replica = replica.clone();
            async move {
                tokio::time::sleep(CATCH_UP).await;
                if !replica.caught_up.swap(true, Relaxed) {
                    log::warn!(
                        "not every replica has told this one what it knows after {} s: it is ready for requests with what it has",
                        CATCH_UP.as_secs()
                    );
                }
            }
        });
        let _waiting = Ended(waiting.abort_handle());
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                accepted = listener.accept() => match accepted {
                    Ok((conn, from)) => replica.knocked(conn, from),
                    // Out of files, most likely: not in a tight loop.
                    Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                },
            }
        }
        // Shutting down: the others are told, and given a moment to hear
        // it, so that they need not report this replica as lost.
        drop(looking);
        replica.leaving.send_replace(true);
        tokio::time::sleep(PARTING).await;
        let mut known = replica.known();
        known.talking.drain().for_each(|(_, task)| task.abort());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::storage::FileStorage;
    use tokio::net::TcpListener;

    #[test]
    fn news_is_packed_into_messages() {
        assert!(pack(Vec::new()).is_empty());
        let one = pack([json!({"lifted": "203.0.113.5"})]);
        assert_eq!(one, [br#"[{"lifted":"203.0.113.5"}]"#.to_vec()]);
        // Many of them make several messages, none too long, and nothing
        // is lost or doubled on the way.
        let rule = "ban for 10m after 3 failures";
        let many = (0..2000).map(|n| banned("a.test", rule, ip(n), 600, 0));
        let frames = pack(many);
        assert!(frames.len() > 5, "{}", frames.len());
        let mut clients = Vec::new();
        for frame in &frames {
            assert!(frame.len() < FRAME_FULL + 200, "{}", frame.len());
            let Value::Array(news) = serde_json::from_slice(frame).unwrap() else {
                panic!("not a list")
            };
            clients.extend(
                news.iter()
                    .map(|n| n["banned"]["client"].as_str().unwrap().to_string()),
            );
        }
        let expected: Vec<String> = (0..2000).map(|n| ip(n).to_string()).collect();
        assert_eq!(clients, expected);
    }

    #[test]
    fn a_ban_says_how_many_came_before_it() {
        // Not where none did: that is how a ban was always told.
        assert_eq!(
            banned("a.test", "ban for 10m after 3 failures", ip(1), 600, 0).to_string(),
            r#"{"banned":{"client":"198.51.100.1","rule":"ban for 10m after 3 failures","seconds":600,"site":"a.test"}}"#
        );
        let rule = "ban for 10m doubling up to 1d after 3 failures";
        let third = News::Banned {
            site: "a.test".into(),
            rule: rule.into(),
            client: ip(2),
            seconds: 2400,
            earlier: 2,
        };
        assert_eq!(
            as_message(&third).to_string(),
            format!(
                r#"{{"banned":{{"client":"198.51.100.2","earlier":2,"rule":"{rule}","seconds":2400,"site":"a.test"}}}}"#
            )
        );
    }

    /// That a browser showed itself at a banned address is told with the
    /// bans, after the ban it is for, and taken up from the proxy before
    /// this one: the door stays open to that address then.
    #[test]
    fn a_cleared_address_is_told_after_its_ban() {
        let rule = "ban for 10m after 3 failures";
        let news = News::Cleared {
            site: "a.test".into(),
            rule: rule.into(),
            client: ip(3),
            seconds: 590,
        };
        assert_eq!(
            as_message(&news).to_string(),
            format!(
                r#"{{"cleared":{{"client":"198.51.100.3","rule":"{rule}","seconds":590,"site":"a.test"}}}}"#
            )
        );

        let site =
            crate::config::Config::parse(&format!(":80 {{\n {rule}\n file_server\n}}\n")).unwrap();
        let kept = crate::security::Security::new("cleared-told.test", &site.sites[0]);
        let client = ip(77);
        // Told before the ban is known, it is nothing; after it, it is.
        let cleared = pack([cleared("cleared-told.test", rule, client, 590)]);
        assert_eq!(bans_passed_on(&cleared[0]), 0);
        assert!(security::learn("cleared-told.test", rule, client, 600, 0));
        assert!(kept.keeps_out(client));
        assert_eq!(bans_passed_on(&cleared[0]), 0);
        assert!(!kept.keeps_out(client));
        // And it is in what this one tells in turn, behind its ban.
        let ours: Vec<String> = (0..security::PARTS)
            .flat_map(bans_packed)
            .flat_map(|frame| serde_json::from_slice::<Vec<Value>>(&frame).unwrap())
            .filter(|item| {
                (item["banned"]["site"] == "cleared-told.test")
                    || item["cleared"]["site"] == "cleared-told.test"
            })
            .map(|item| item.as_object().unwrap().keys().next().unwrap().clone())
            .collect();
        assert_eq!(ours, ["banned", "cleared"]);
    }

    fn ip(n: u32) -> IpAddr {
        IpAddr::V4((0xC633_6400 + n).into())
    }

    #[test]
    fn counts_are_packed_into_messages() {
        use security::{Count, Counted, PROBES};
        assert!(pack_counts(&[]).is_empty());
        assert_eq!(unpack_counts(&[]), Some(Vec::new()));
        let count = |client: IpAddr, index: u64, era: u32, current: u32, previous: u32| Count {
            client,
            index,
            era,
            current,
            previous,
        };
        let window = 29_711_000;
        let mut probed = [0; PROBES];
        // A header's print, which is even, is this replica's and is not told.
        (probed[0], probed[3], probed[5]) = (0xDEAD_BEEF, 7, 8);
        let counted = vec![
            Counted {
                site: "a.test".into(),
                rule: "rate_limit 100/min".into(),
                counts: vec![
                    count(ip(1), window, 0, 3, 0),
                    // An IPv6 client is its /64, and a window may be the
                    // one before the rest, or far from them.
                    count("2001:db8:1:2::".parse().unwrap(), window - 1, 0, 70_000, 12),
                    count(ip(2), u64::MAX, 0, u32::MAX, u32::MAX),
                    count(ip(3), 0, 0, 0, 0),
                ],
                ..Counted::default()
            },
            Counted {
                site: "b.test".into(),
                rule: "ban for 15m after 10 failures".into(),
                failures: true,
                counts: vec![
                    count(ip(4), window, 9, 2, 1),
                    count(ip(5), window, u32::MAX, 0, 0),
                ],
                probed: vec![probed, [u32::MAX; PROBES]],
            },
            // A rule that nothing was counted for says nothing.
            Counted {
                site: "c.test".into(),
                rule: "rate_limit 1/s".into(),
                ..Counted::default()
            },
        ];
        let frames = pack_counts(&counted);
        assert_eq!(frames.len(), 1);
        // The paths probed come back as many as they were, in their order.
        let mut expected = counted[..2].to_vec();
        expected[1].probed[0] = [0xDEAD_BEEF, 7, 0, 0, 0, 0, 0, 0];
        assert_eq!(unpack_counts(&frames[0]), Some(expected));
        // Eight bytes for a client, as a rule, after what says which rule.
        let head = |rule: &Counted| 1 + 2 + rule.site.len() + 2 + rule.rule.len() + 4 + 2;
        let plain = Counted {
            counts: (0..100).map(|n| count(ip(n), window, 0, 1, 0)).collect(),
            ..counted[0].clone()
        };
        let packed = pack_counts(std::slice::from_ref(&plain));
        assert_eq!(packed[0].len(), head(&plain) + 800);

        // A message that is cut off anywhere but between two rules says
        // nothing at all, and neither does one with anything else in it.
        let few = pack_counts(&counted[..1]);
        let between = few[0].len();
        for length in 1..frames[0].len() {
            let cut = unpack_counts(&frames[0][..length]);
            assert_eq!(cut.is_some(), length == between, "{length}");
        }
        for byte in [2u8, 0xFF] {
            let mut odd = frames[0].clone();
            odd[0] = byte;
            assert_eq!(unpack_counts(&odd), None);
        }
        let mut odd = frames[0].clone();
        odd.push(0);
        assert_eq!(unpack_counts(&odd), None);
        // More paths than a client is remembered by, or an address that is
        // neither kind.
        let mut odd = pack_counts(&counted[1..2]).remove(0);
        // After the kind of address, the address, and four small numbers.
        let paths = head(&counted[1]) + 1 + 4 + 4;
        assert_eq!(odd[paths], 2, "{odd:?}");
        odd[paths] = 9;
        assert_eq!(unpack_counts(&odd), None);
        let mut odd = few[0].clone();
        assert_eq!(odd[head(&counted[0])], 4);
        odd[head(&counted[0])] = 5;
        assert_eq!(unpack_counts(&odd), None);
        // A number that never ends, or is more than a number holds.
        assert_eq!(Reading(&[0xFF; 11]).number(), None);
        let mut most = vec![0xFF; 9];
        most.push(1);
        assert_eq!(Reading(&most).number(), Some(u64::MAX));
        *most.last_mut().unwrap() = 2;
        assert_eq!(Reading(&most).number(), None);

        // Many clients make several messages, none too long, and each can
        // be read on its own: nothing is lost or doubled on the way.
        let many = Counted {
            site: "a.test".into(),
            rule: "ban for 10m after 3 failures".into(),
            failures: true,
            counts: (0..5000)
                .map(|n| count(ip(n), window + u64::from(n % 3), n, n, 1))
                .collect(),
            probed: (0..5000).map(|n| [2 * n + 1; PROBES]).collect(),
        };
        let frames = pack_counts(&[counted[0].clone(), many.clone()]);
        assert!(frames.len() > 10, "{}", frames.len());
        let mut back = Counted {
            counts: Vec::new(),
            probed: Vec::new(),
            ..many.clone()
        };
        for frame in &frames {
            assert!(frame.len() <= FRAME_FULL, "{}", frame.len());
            for rule in unpack_counts(frame).unwrap() {
                if rule.failures {
                    assert_eq!((&rule.site, &rule.rule), (&many.site, &many.rule));
                    back.counts.extend(rule.counts);
                    back.probed.extend(rule.probed);
                }
            }
        }
        assert_eq!(back, many);
    }

    #[tokio::test]
    async fn messages_are_framed_and_bounded() {
        let (mut here, mut there) = tokio::io::duplex(256 * 1024);
        write_frame(&mut here, NEWS, b"[]").await.unwrap();
        write_frame(&mut here, STILL_HERE, &[]).await.unwrap();
        assert_eq!(
            read_frame(&mut there).await.unwrap(),
            (NEWS, b"[]".to_vec())
        );
        assert_eq!(
            read_frame(&mut there).await.unwrap(),
            (STILL_HERE, Vec::new())
        );
        // The longest that is taken, and one byte more.
        write_frame(&mut here, NEWS, &vec![b' '; MAX_FRAME - 1])
            .await
            .unwrap();
        assert_eq!(read_frame(&mut there).await.unwrap().1.len(), MAX_FRAME - 1);
        write_frame(&mut here, NEWS, &vec![b' '; MAX_FRAME])
            .await
            .unwrap();
        let refused = read_frame(&mut there).await.unwrap_err();
        assert!(refused.contains("a message of 65537 bytes"), "{refused}");
        // A message of nothing is none.
        let (mut here, mut there) = tokio::io::duplex(64);
        here.write_all(&[0, 0, 0, 0]).await.unwrap();
        assert!(read_frame(&mut there).await.is_err());
        // Cut off in the middle.
        let (mut here, mut there) = tokio::io::duplex(64);
        here.write_all(&[0, 0, 0, 9, NEWS, b'[']).await.unwrap();
        drop(here);
        assert_eq!(
            read_frame(&mut there).await.unwrap_err(),
            "it closed the connection"
        );
    }

    /// A replica as far as its certificates go, publishing in `storage`.
    async fn publishing(storage: &Arc<FileStorage>, slot: &str) -> Arc<Tls> {
        let (identity, root) = Identity::make(slot).unwrap();
        storage
            .store(&format!("{GROUP}/{slot}.pem"), root.as_bytes())
            .await
            .unwrap();
        believing(storage, &identity).await
    }

    /// TLS for `identity`, believing whoever published in `storage`.
    async fn believing(storage: &Arc<FileStorage>, identity: &Identity) -> Arc<Tls> {
        let mut roots = RootCertStore::empty();
        for (_, pem) in storage.list(GROUP).await.unwrap() {
            roots
                .add(CertificateDer::from_pem_slice(&pem).unwrap())
                .unwrap();
        }
        Arc::new(Tls::new(identity, roots, REPLICA_NAME).unwrap())
    }

    /// Has `caller` call `taker`, and returns what each made of it.
    async fn calling(
        caller: &Arc<Tls>,
        taker: &Arc<Tls>,
    ) -> (Result<(), Failed>, Result<(), Failed>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = listener.local_addr().unwrap();
        let taker = taker.clone();
        let taking = tokio::spawn(async move {
            let (conn, _) = listener.accept().await.unwrap();
            let (mut stream, _) = taker.take(conn).await?;
            // The caller only knows that it was let in once something
            // comes back.
            write_frame(&mut stream, HELLO, b"in").await
        });
        let called = async {
            let (mut stream, _) = caller.call(to).await?;
            match tokio::time::timeout(PATIENCE, read_frame(&mut stream)).await {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(e)) => Err(e),
                Err(_) => Err("nothing came back".to_string()),
            }
        };
        let called = called.await;
        (called, taking.await.unwrap())
    }

    #[tokio::test]
    async fn replicas_know_each_other_by_what_they_published() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(FileStorage::new(dir.path()));
        // Each believes what was published when it looked.
        let a = publishing(&storage, "a-9181").await;
        let b = publishing(&storage, "b-9181").await;
        // The first has not seen the second's yet, and neither takes the
        // other's word.
        let (called, taken) = calling(&b, &a).await;
        assert!(called.is_err() && taken.is_err(), "{called:?} {taken:?}");
        let (called, taken) = calling(&a, &b).await;
        assert!(called.is_err(), "{called:?} {taken:?}");
        // Once both have looked again, they talk, either way round.
        let (of_a, root) = Identity::make("a-9181").unwrap();
        storage
            .store("replicas/a-9181.pem", root.as_bytes())
            .await
            .unwrap();
        let (of_b, root) = Identity::make("b-9181").unwrap();
        storage
            .store("replicas/b-9181.pem", root.as_bytes())
            .await
            .unwrap();
        let a = believing(&storage, &of_a).await;
        let b = believing(&storage, &of_b).await;
        assert_eq!(calling(&a, &b).await, (Ok(()), Ok(())));
        assert_eq!(calling(&b, &a).await, (Ok(()), Ok(())));
        // A replica talks to itself too, to find out that it is itself.
        assert_eq!(calling(&a, &a).await, (Ok(()), Ok(())));

        // Someone who published elsewhere is no replica here, and takes
        // none of these for one.
        let elsewhere = tempfile::tempdir().unwrap();
        let other = Arc::new(FileStorage::new(elsewhere.path()));
        let stranger = publishing(&other, "c-9181").await;
        let (called, taken) = calling(&stranger, &a).await;
        let unknown = "its certificate is not from an authority that is believed here";
        let unbelieved = "it does not believe this replica's certificate";
        assert!(called.unwrap_err().starts_with(unknown));
        assert!(taken.unwrap_err().starts_with(unbelieved));
        let (called, taken) = calling(&a, &stranger).await;
        assert!(called.unwrap_err().starts_with(unknown));
        assert!(taken.unwrap_err().starts_with(unbelieved));
    }

    fn roots_of(pem: &str) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(pem.as_bytes()).unwrap())
            .unwrap();
        roots
    }

    #[tokio::test]
    async fn a_certificate_must_be_a_replicas_and_not_only_signed() {
        // One authority signs for the replicas and for everything else in
        // the company, as authorities do.
        let mut root = CertificateParams::default();
        root.distinguished_name = DistinguishedName::new();
        root.distinguished_name
            .push(DnType::CommonName, "an authority of the company");
        root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let root_key = KeyPair::generate().unwrap();
        let root_pem = root.self_signed(&root_key).unwrap().pem();
        let issuer = Issuer::new(root, root_key);
        let certificate = |name: &str| {
            let mut leaf = CertificateParams::new(vec![name.to_string()]).unwrap();
            leaf.extended_key_usages = vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ];
            let key = KeyPair::generate().unwrap();
            let cert = leaf.signed_by(&key, &issuer).unwrap();
            Identity {
                chain: vec![cert.der().clone()],
                key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            }
        };
        let tls = |identity: &Identity, name: &str| {
            Arc::new(Tls::new(identity, roots_of(&root_pem), name).unwrap())
        };
        let a = tls(&certificate("edge-replica"), "edge-replica");
        let b = tls(&certificate("edge-replica"), "edge-replica");
        assert_eq!(calling(&a, &b).await, (Ok(()), Ok(())));

        // A certificate for some other service of the company, however
        // rightly signed, does not make its holder a replica: not when it
        // calls, and not when it is called.
        let service = tls(&certificate("billing.internal"), "edge-replica");
        let (called, taken) = calling(&service, &a).await;
        assert!(called.is_err(), "{called:?}");
        assert_eq!(
            taken.unwrap_err(),
            "its certificate is not for \"edge-replica\""
        );
        let (called, _) = calling(&a, &service).await;
        assert!(
            called
                .unwrap_err()
                .starts_with("its certificate is not for the name that replicas go by")
        );
        // Nor do the replicas of another group under the same authority.
        let other = tls(&certificate("lab-replica"), "lab-replica");
        let (called, taken) = calling(&other, &a).await;
        assert!(called.is_err() && taken.is_err());
    }

    #[tokio::test]
    async fn nobody_gets_in_without_a_certificate_or_with_older_tls() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(FileStorage::new(dir.path()));
        let (identity, root) = Identity::make("a-9181").unwrap();
        storage
            .store("replicas/a-9181.pem", root.as_bytes())
            .await
            .unwrap();
        let a = believing(&storage, &identity).await;
        let provider = Arc::new(rustls::crypto::ring::default_provider());

        // A client that believes the replica but has nothing to show.
        let listen = |taker: Arc<Tls>| async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let to = listener.local_addr().unwrap();
            let taking = tokio::spawn(async move {
                let (conn, _) = listener.accept().await.unwrap();
                taker.take(conn).await.map(|_| ())
            });
            (to, taking)
        };
        let (to, taking) = listen(a.clone()).await;
        let mut bare = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots_of(&root))
            .with_no_client_auth();
        bare.alpn_protocols = vec![PROTOCOL.to_vec()];
        let conn = TcpStream::connect(to).await.unwrap();
        let name = ServerName::try_from(REPLICA_NAME).unwrap();
        // In TLS 1.3 the client learns of the refusal only when it reads.
        if let Ok(mut stream) = TlsConnector::from(Arc::new(bare)).connect(name, conn).await {
            let mut byte = [0u8; 1];
            assert!(!matches!(stream.read(&mut byte).await, Ok(1)));
        }
        assert!(taking.await.unwrap().is_err());

        // A replica in every other way, but speaking the TLS of before.
        let (to, taking) = listen(a.clone()).await;
        let mut older = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(roots_of(&root))
            .with_client_auth_cert(identity.chain.clone(), identity.key.clone_key())
            .unwrap();
        older.alpn_protocols = vec![PROTOCOL.to_vec()];
        let conn = TcpStream::connect(to).await.unwrap();
        let name = ServerName::try_from(REPLICA_NAME).unwrap();
        let called = TlsConnector::from(Arc::new(older)).connect(name, conn);
        assert!(called.await.is_err());
        assert!(taking.await.unwrap().is_err());

        // Plain text, such as a ban written out by hand.
        let (to, taking) = listen(a.clone()).await;
        let mut conn = TcpStream::connect(to).await.unwrap();
        conn.write_all(br#"[{"banned":{"site":"a.test","client":"203.0.113.9"}}]"#)
            .await
            .unwrap();
        assert!(taking.await.unwrap().is_err());

        // Someone who says nothing at all is not waited for.
        let (to, taking) = listen(a.clone()).await;
        let _quiet = TcpStream::connect(to).await.unwrap();
        let began = Instant::now();
        assert_eq!(
            taking.await.unwrap().unwrap_err(),
            "it did not prove itself in time"
        );
        assert!(began.elapsed() < PATIENCE + Duration::from_secs(2));
    }

    #[tokio::test]
    async fn a_certificate_that_outlasts_a_replicas_is_not_believed() {
        let dir = tempfile::tempdir().unwrap();
        let files = Arc::new(FileStorage::new(dir.path()));
        let storage: Arc<dyn Storage> = files.clone();
        let replicas = on_free_ports(1, |ports| {
            let config = config::Replicas {
                listen: Some("127.0.0.1".parse().unwrap()),
                port: ports[0],
                peers: vec![("127.0.0.1".to_string(), ports[0])],
                given: None,
            };
            Replicas::bind("127.0.0.1".parse().unwrap(), &config, storage.clone())
        })
        .unwrap();
        let replica = &replicas.0;

        // An authority good for ten years, put next to those the replicas
        // published by one that was taken over, to be believed long after
        // it is gone; and a replica's certificate from it.
        let mut root = CertificateParams::default();
        root.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        root.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let now = time::OffsetDateTime::now_utc();
        (root.not_before, root.not_after) = (now - SLACK, now + 3650 * LIFETIME);
        let root_key = KeyPair::generate().unwrap();
        let planted_pem = root.self_signed(&root_key).unwrap().pem();
        let issuer = Issuer::new(root, root_key);
        let mut leaf = CertificateParams::new(vec![REPLICA_NAME.to_string()]).unwrap();
        leaf.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let key = KeyPair::generate().unwrap();
        let cert = leaf.signed_by(&key, &issuer).unwrap();
        let planted = Identity {
            chain: vec![cert.der().clone()],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        };
        files
            .store("replicas/planted.pem", planted_pem.as_bytes())
            .await
            .unwrap();
        replica.renew().await;
        let honest = replica.tls.load_full().unwrap();

        // Its holder believes the replica, which published; the replica
        // does not believe it.
        let intruder = believing(&files, &planted).await;
        let (called, taken) = calling(&intruder, &honest).await;
        assert!(called.is_err(), "{called:?}");
        let refused = taken.unwrap_err();
        assert!(refused.starts_with(UNKNOWN_AUTHORITY), "{refused}");

        // A replica's own certificate, good for a day, is believed as ever.
        let other = publishing(&files, "other-9181").await;
        replica.renew().await;
        let honest = replica.tls.load_full().unwrap();
        assert_eq!(calling(&other, &honest).await, (Ok(()), Ok(())));
    }

    #[tokio::test]
    async fn what_was_published_is_kept_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let replicas = on_free_ports(1, |ports| {
            let config = config::Replicas {
                listen: Some("127.0.0.1".parse().unwrap()),
                port: ports[0],
                peers: vec![("127.0.0.1".to_string(), ports[0])],
                given: None,
            };
            Replicas::bind("127.0.0.1".parse().unwrap(), &config, storage.clone())
        })
        .unwrap();
        let replica = &replicas.0;
        assert!(replica.tls.load().is_none());

        // What a replica that is long gone left behind, what one that is
        // just gone left, and something that is no certificate.
        let old = |ago: Duration| {
            let mut root = CertificateParams::default();
            root.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            let now = time::OffsetDateTime::now_utc();
            (root.not_before, root.not_after) = (now - ago - LIFETIME, now - ago);
            root.self_signed(&KeyPair::generate().unwrap())
                .unwrap()
                .pem()
        };
        storage
            .store("replicas/long-gone.pem", old(3 * SLACK).as_bytes())
            .await
            .unwrap();
        storage
            .store("replicas/just-gone.pem", old(SLACK / 2).as_bytes())
            .await
            .unwrap();
        storage
            .store("replicas/junk.pem", b"not a certificate")
            .await
            .unwrap();

        // With nobody else there whose certificate is good, it may be this
        // replica's clock that is wrong: nothing is removed.
        replica.renew().await;
        assert!(replica.tls.load().is_some());
        assert_eq!(storage.list(GROUP).await.unwrap().len(), 4);
        // Unless it ran out so long ago that no clock is that wrong.
        storage
            .store("replicas/forgotten.pem", old(FORGOTTEN + SLACK).as_bytes())
            .await
            .unwrap();
        replica.renew().await;
        assert_eq!(storage.list(GROUP).await.unwrap().len(), 4);
        // Once another replica is there, what is long gone is removed.
        let (_, root) = Identity::make("another-9181").unwrap();
        storage
            .store("replicas/another-9181.pem", root.as_bytes())
            .await
            .unwrap();
        replica.renew().await;
        let names = |listed: Vec<(String, Vec<u8>)>| -> Vec<String> {
            listed.into_iter().map(|(name, _)| name).collect()
        };
        let Trust::Published { slot, .. } = &replica.trust else {
            panic!("it was given nothing")
        };
        let own = format!("{slot}.pem");
        let mut expected = vec![
            "another-9181.pem".to_string(),
            "junk.pem".to_string(),
            "just-gone.pem".to_string(),
            own.clone(),
        ];
        expected.sort();
        assert_eq!(names(storage.list(GROUP).await.unwrap()), expected);
        // Only the public half is there: nothing to make a replica of.
        let published = storage
            .load(&format!("replicas/{own}"))
            .await
            .unwrap()
            .unwrap();
        let published = String::from_utf8(published).unwrap();
        assert!(published.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(!published.contains("PRIVATE KEY"));
        for (_, value) in storage.list(GROUP).await.unwrap() {
            assert!(!String::from_utf8_lossy(&value).contains("PRIVATE KEY"));
        }

        // Nothing changes while nothing changed.
        let before = replica.made.lock().await.from.clone();
        replica.renew().await;
        assert_eq!(replica.made.lock().await.from, before);
        // Another replica publishes: TLS is set up again to believe it.
        let (_, root) = Identity::make("other-9181").unwrap();
        storage
            .store("replicas/other-9181.pem", root.as_bytes())
            .await
            .unwrap();
        replica.renew().await;
        assert_ne!(replica.made.lock().await.from, before);
        // What this replica published is put back if it disappears.
        storage.delete(&format!("replicas/{own}")).await.unwrap();
        replica.renew().await;
        let again = storage
            .load(&format!("replicas/{own}"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(String::from_utf8(again).unwrap(), published);
        // And if another replica's lies there under this one's name.
        let (_, of_another) = Identity::make("another").unwrap();
        storage
            .store(&format!("replicas/{own}"), of_another.as_bytes())
            .await
            .unwrap();
        replica.renew().await;
        let again = storage
            .load(&format!("replicas/{own}"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(String::from_utf8(again).unwrap(), published);
    }

    /// A storage that can be told to take nothing more.
    struct Freezable {
        inner: FileStorage,
        frozen: std::sync::atomic::AtomicBool,
    }

    impl Freezable {
        fn writable(&self) -> std::io::Result<()> {
            match self.frozen.load(Relaxed) {
                true => Err(std::io::Error::other("no longer allowed to write")),
                false => Ok(()),
            }
        }
    }

    #[async_trait]
    impl Storage for Freezable {
        async fn load(&self, key: &str) -> std::io::Result<Option<Vec<u8>>> {
            self.inner.load(key).await
        }
        async fn store(&self, key: &str, value: &[u8]) -> std::io::Result<()> {
            self.writable()?;
            self.inner.store(key, value).await
        }
        async fn delete(&self, key: &str) -> std::io::Result<()> {
            self.writable()?;
            self.inner.delete(key).await
        }
        async fn list(&self, group: &str) -> std::io::Result<Vec<(String, Vec<u8>)>> {
            self.inner.list(group).await
        }
        async fn lock(
            &self,
            name: &str,
        ) -> std::io::Result<Option<Box<dyn crate::tls::storage::Lock>>> {
            self.inner.lock(name).await
        }
    }

    fn free_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    /// What `bind` makes of `n` ports that were free a moment before. In
    /// that moment another test may take one, as the tests of a file run
    /// side by side: that is tried again with other ports.
    fn on_free_ports<T>(
        n: usize,
        mut bind: impl FnMut(&[u16]) -> Result<T, Failed>,
    ) -> Result<T, Failed> {
        for _ in 0..20 {
            let ports: Vec<u16> = (0..n).map(|_| free_port()).collect();
            match bind(&ports) {
                Err(e) if e.contains("Address already in use") => continue,
                done => return done,
            }
        }
        panic!("no {n} ports were free twenty times over");
    }

    /// Waits until `check` passes.
    async fn until(what: &str, seconds: u64, check: impl Fn() -> bool) {
        let began = Instant::now();
        while !check() {
            assert!(
                began.elapsed() < Duration::from_secs(seconds),
                "timed out waiting until {what}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test]
    async fn a_replica_that_is_turned_out_is_dropped_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let config = |port: u16, other: u16| config::Replicas {
            listen: Some(local),
            port,
            peers: vec![("127.0.0.1".to_string(), other)],
            given: None,
        };
        let storage_a: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let storage_b = Arc::new(Freezable {
            inner: FileStorage::new(dir.path()),
            frozen: Default::default(),
        });
        let (a, b) = on_free_ports(2, |ports| {
            let [port_a, port_b] = ports else {
                unreachable!()
            };
            let a = Replicas::bind(local, &config(*port_a, *port_b), storage_a.clone())?;
            let b = Replicas::bind(local, &config(*port_b, *port_a), storage_b.clone())?;
            Ok((a, b))
        })
        .unwrap();
        let (a, b) = (Arc::new(a), Arc::new(b));
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        for replicas in [a.clone(), b.clone()] {
            let shutdown = shutdown.clone();
            tokio::spawn(async move { replicas.start(shutdown).await });
        }
        let reached = |replicas: &Arc<Replicas>| replicas.0.reached.load(Relaxed);
        let both = |n: usize| reached(&a) == n && reached(&b) == n;
        until("they reach each other", 20, || both(1)).await;

        // The second is turned out: it may no longer write to the storage,
        // and what it published there is removed.
        storage_b.frozen.store(true, Relaxed);
        let Trust::Published { slot, .. } = &b.0.trust else {
            panic!("it was given nothing")
        };
        let published = format!("{GROUP}/{slot}.pem");
        storage_a.delete(&published).await.unwrap();
        a.0.renew().await;
        // The connections it had are closed within a heartbeat or two,
        // whichever side made them, and it does not get back in however
        // often it calls.
        until("it is dropped", 10, || both(0)).await;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(both(0));
        }
        assert!(storage_a.load(&published).await.unwrap().is_none());

        // Allowed to write again, it publishes again and is a replica.
        storage_b.frozen.store(false, Relaxed);
        b.0.renew().await;
        a.0.renew().await;
        until("it is back", 20, || both(1)).await;
        stop.send(true).unwrap();
    }

    #[tokio::test]
    async fn two_long_lists_of_bans_do_not_hold_each_other_up() {
        // Both replicas of this test are in one process and so have the
        // same bans: 40,000 of them, some megabytes to send, which is far
        // more than a connection takes in while nobody reads the other end.
        let rule = "ban for 10m after 3 failures";
        let site =
            crate::config::Config::parse(&format!(":80 {{\n {rule}\n file_server\n}}\n")).unwrap();
        let _kept = crate::security::Security::new("long.test", &site.sites[0]);
        for n in 0..40_000u32 {
            let client = IpAddr::V4((0xAC10_0000 + n).into());
            assert!(security::learn("long.test", rule, client, 600, 0));
        }

        let dir = tempfile::tempdir().unwrap();
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let bind = |port: u16, other: u16| {
            let config = config::Replicas {
                listen: Some(local),
                port,
                peers: vec![("127.0.0.1".to_string(), other)],
                given: None,
            };
            Replicas::bind(local, &config, storage.clone()).map(Arc::new)
        };
        let (a, b) = on_free_ports(2, |ports| {
            Ok((bind(ports[0], ports[1])?, bind(ports[1], ports[0])?))
        })
        .unwrap();
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        for replicas in [a.clone(), b.clone()] {
            let shutdown = shutdown.clone();
            tokio::spawn(async move { replicas.start(shutdown).await });
        }
        let both = || a.0.reached.load(Relaxed) == 1 && b.0.reached.load(Relaxed) == 1;
        until("they reach each other", 20, both).await;
        // And stay connected: a list that got stuck would end the
        // connection after a few seconds, again and again.
        for _ in 0..80 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(both(), "a connection was lost");
        }
        stop.send(true).unwrap();
    }

    #[tokio::test]
    async fn every_ban_is_sent_and_never_more_than_a_part_is_held() {
        let rule = "ban for 10m after 3 failures";
        let site =
            crate::config::Config::parse(&format!(":80 {{\n {rule}\n file_server\n}}\n")).unwrap();
        let _kept = crate::security::Security::new("sent-in-parts.test", &site.sites[0]);
        let clients: HashSet<IpAddr> = (0..8000u32)
            .map(|n| IpAddr::V4((0xC633_0000 + n).into()))
            .collect();
        for client in &clients {
            assert!(security::learn("sent-in-parts.test", rule, *client, 600, 0));
        }
        let ours = |frames: &[Vec<u8>]| -> Vec<IpAddr> {
            let mut named = Vec::new();
            for frame in frames {
                let items: Vec<Value> = serde_json::from_slice(frame).unwrap();
                for item in &items {
                    let ban = &item["banned"];
                    if ban["site"] == "sent-in-parts.test" {
                        named.push(ban["client"].as_str().unwrap().parse().unwrap());
                    }
                }
            }
            named
        };

        // No part holds more than a share of them.
        let most = (0..security::PARTS)
            .map(|part| ours(&bans_packed(part)).len())
            .max()
            .unwrap();
        assert!(most > 0 && most < clients.len() / 4, "{most}");

        // And whoever is sent them gets each of them once, however slowly
        // it reads.
        let (mut near, mut far) = tokio::io::duplex(4096);
        let sending = tokio::spawn(async move { send_bans(&mut near).await });
        let mut frames = Vec::new();
        while let Ok((kind, body)) = read_frame(&mut far).await {
            assert_eq!(kind, NEWS);
            frames.push(body);
        }
        assert_eq!(sending.await.unwrap(), Ok(()));
        let sent = ours(&frames);
        assert_eq!(sent.len(), clients.len());
        assert_eq!(sent.into_iter().collect::<HashSet<_>>(), clients);
    }

    #[test]
    fn certificates_that_are_given_must_be_usable() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let bind = |name: &str| {
            on_free_ports(1, |ports| {
                let config = config::Replicas {
                    listen: None,
                    port: ports[0],
                    peers: vec![("127.0.0.1".to_string(), 9181)],
                    given: Some(GivenCertificates {
                        cert: path("cert.pem"),
                        key: path("key.pem"),
                        ca: path("ca.pem"),
                        name: name.to_string(),
                    }),
                };
                Replicas::bind(local, &config, storage.clone()).map(|_| ())
            })
        };
        let missing = bind("edge-replica").unwrap_err();
        assert!(missing.starts_with("replicas: cannot read "), "{missing}");
        assert!(missing.contains("cert.pem"), "{missing}");

        let (own, root) = Identity::make("x").unwrap();
        let (other, _) = Identity::make("y").unwrap();
        let pem = |label: &str, der: &[u8]| {
            use base64::Engine;
            let body = base64::engine::general_purpose::STANDARD.encode(der);
            format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
        };
        std::fs::write(path("cert.pem"), pem("CERTIFICATE", &own.chain[0])).unwrap();
        std::fs::write(path("ca.pem"), &root).unwrap();
        // A key that is another certificate's.
        std::fs::write(path("key.pem"), pem("PRIVATE KEY", other.key.secret_der())).unwrap();
        let mismatch = bind("edge-replica").unwrap_err();
        assert!(
            mismatch.contains("the private key does not belong to the certificate"),
            "{mismatch}"
        );
        std::fs::write(path("key.pem"), pem("PRIVATE KEY", own.key.secret_der())).unwrap();
        std::fs::write(path("ca.pem"), "").unwrap();
        let empty = bind("edge-replica").unwrap_err();
        assert!(empty.contains("ca.pem holds no certificate"), "{empty}");
        std::fs::write(path("ca.pem"), &root).unwrap();
        // The certificate is one that replicas make themselves, and is
        // for the name they go by: under any other it makes no replica,
        // which is said at once.
        let other_name = bind("edge-replica").unwrap_err();
        assert!(
            other_name.contains("does not make a replica: it has to be for \"edge-replica\""),
            "{other_name}"
        );
        // Nor does one that the authority given did not sign.
        let (_, another_root) = Identity::make("z").unwrap();
        std::fs::write(path("ca.pem"), &another_root).unwrap();
        assert!(
            bind(REPLICA_NAME)
                .unwrap_err()
                .contains("does not make a replica")
        );
        std::fs::write(path("ca.pem"), &root).unwrap();
        assert_eq!(bind(REPLICA_NAME), Ok(()));
    }

    #[test]
    fn what_a_replica_says_is_kept_under_the_key_it_proved() {
        let dir = tempfile::tempdir().unwrap();
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let storage: Arc<dyn Storage> = Arc::new(FileStorage::new(dir.path()));
        let config = |port, given| config::Replicas {
            listen: Some(local),
            port,
            peers: vec![("127.0.0.1".to_string(), 9181)],
            given,
        };
        let replica = on_free_ports(1, |ports| {
            Replicas::bind(local, &config(ports[0], None), storage.clone())
        })
        .unwrap()
        .0;

        let key = KeyPair::generate().unwrap();
        let (first, root) = Identity::with_key("a", &key).unwrap();
        let (renewed, _) = Identity::with_key("a", &key).unwrap();
        let (another, _) = Identity::make("b").unwrap();
        assert_ne!(first.chain, renewed.chain);
        let who = |identity: &Identity, name: u8| Who::new(&identity.chain, &[name; 16]);
        assert!(Who::new(&first.chain, b"not a name").is_none());
        assert!(Who::new(&Vec::new(), &[1; 16]).is_none());

        // A replica is the same one after it renewed its certificate, and
        // on every connection there is with it.
        assert_eq!(who(&first, 1), who(&renewed, 1));
        let heard = replica.counts_of(who(&first, 1).unwrap()).unwrap();
        let again = replica.counts_of(who(&renewed, 1).unwrap()).unwrap();
        assert!(Arc::ptr_eq(&heard, &again));
        // Another that says it is this one is still another.
        let of_another = replica.counts_of(who(&another, 1).unwrap()).unwrap();
        assert!(!Arc::ptr_eq(&heard, &of_another));
        // And it is one replica, whatever else it says its name is, for as
        // long as there is a connection with it under the first.
        assert!(replica.counts_of(who(&first, 2).unwrap()).is_none());
        assert_eq!(replica.others().len(), 2);
        // Saying goodbye under the name of another takes nothing away
        // that the other said.
        replica.gone(who(&another, 2));
        assert_eq!(replica.others().len(), 2);
        drop((heard, again));
        assert!(replica.counts_of(who(&first, 2).unwrap()).is_some());
        assert_eq!(replica.others().len(), 2);
        replica.gone(who(&another, 1));
        assert_eq!(replica.others().len(), 1);

        // A certificate that was given may be the same for all the
        // replicas, which then differ by name alone: as many as there can
        // be replicas, and no more.
        let path = |name: &str| dir.path().join(name);
        let pem = |label: &str, der: &[u8]| {
            use base64::Engine;
            let body = base64::engine::general_purpose::STANDARD.encode(der);
            format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
        };
        std::fs::write(path("cert.pem"), pem("CERTIFICATE", &first.chain[0])).unwrap();
        std::fs::write(path("key.pem"), pem("PRIVATE KEY", first.key.secret_der())).unwrap();
        std::fs::write(path("ca.pem"), &root).unwrap();
        let given = GivenCertificates {
            cert: path("cert.pem"),
            key: path("key.pem"),
            ca: path("ca.pem"),
            name: REPLICA_NAME.to_string(),
        };
        let replica = on_free_ports(1, |ports| {
            Replicas::bind(
                local,
                &config(ports[0], Some(given.clone())),
                storage.clone(),
            )
        })
        .unwrap()
        .0;
        let all: Vec<Counts> = (0..MAX_REPLICAS as u8)
            .map(|name| replica.counts_of(who(&first, name).unwrap()).unwrap())
            .collect();
        assert!(replica.counts_of(who(&first, 200).unwrap()).is_none());
        // Which is nothing to one with a key of its own.
        assert!(replica.counts_of(who(&another, 200).unwrap()).is_some());
        drop(all);
        assert!(replica.counts_of(who(&first, 200).unwrap()).is_some());
        assert_eq!(replica.others().len(), 2);
    }

    #[tokio::test]
    async fn a_replica_cannot_speak_for_another() {
        let dir = tempfile::tempdir().unwrap();
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let storage = Arc::new(FileStorage::new(dir.path()));
        let (replica, port) = on_free_ports(2, |ports| {
            let config = config::Replicas {
                listen: Some(local),
                port: ports[0],
                peers: vec![("127.0.0.1".to_string(), ports[1])],
                given: None,
            };
            Ok((Replicas::bind(local, &config, storage.clone())?, ports[0]))
        })
        .unwrap();
        let replica = Arc::new(replica);
        replica.0.renew().await;
        // Two more that are replicas by what they published, of which one
        // has been taken over.
        let mut callers = Vec::new();
        for slot in ["honest", "taken-over"] {
            let (identity, root) = Identity::make(slot).unwrap();
            let published = format!("{GROUP}/{slot}.pem");
            storage.store(&published, root.as_bytes()).await.unwrap();
            callers.push(believing(&storage, &identity).await);
        }
        let (honest, taken_over) = (callers[0].clone(), callers[1].clone());
        replica.0.renew().await;
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        tokio::spawn({
            let replica = replica.clone();
            async move { replica.start(shutdown).await }
        });

        // Each says hello under the same name, and is let in.
        let to = SocketAddr::new(local, port);
        let name = [7u8; 16];
        let hello = |tls: Arc<Tls>, name: [u8; 16]| async move {
            let (mut stream, _) = tls.call(to).await.unwrap();
            write_frame(&mut stream, HELLO, &name).await.unwrap();
            let (kind, _) = read_frame(&mut stream).await.unwrap();
            assert_eq!(kind, HELLO);
            stream
        };
        let remembered = || replica.0.others().len();
        let _honest = hello(honest.clone(), name).await;
        until("the first is heard", 10, || remembered() == 1).await;
        let _other = hello(taken_over.clone(), name).await;
        until("the second is heard apart from it", 10, || {
            remembered() == 2
        })
        .await;
        let keys: HashSet<[u8; 32]> = replica.0.others().keys().map(|who| who.key).collect();
        assert_eq!(keys.len(), 2);
        // Nor is it several replicas for having several names.
        let _third = hello(taken_over, [8u8; 16]).await;
        let _fourth = hello(honest, name).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(remembered(), 2);
        stop.send(true).unwrap();
    }

    #[test]
    fn a_replica_publishes_under_a_name_of_its_own() {
        let a = slot("0.0.0.0:9181".parse().unwrap());
        let b = slot("0.0.0.0:9182".parse().unwrap());
        let c = slot("[fd00::5]:9181".parse().unwrap());
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert!(a.ends_with("-9181"), "{a}");
        assert!(c.ends_with("-fd00--5-9181"), "{c}");
        // The same after a restart, to replace what was there.
        assert_eq!(a, slot("0.0.0.0:9181".parse().unwrap()));
        for name in [a, b, c] {
            assert!(crate::tls::storage::check(&format!("{GROUP}/{name}.pem")).is_ok());
        }
    }
}
