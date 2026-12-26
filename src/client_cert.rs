//! Certificates that clients show (`client_cert`): a path is open to whoever
//! holds a certificate that an authority named by the site has signed.
//!
//! A certificate is shown in the TLS handshake, before the client has said
//! which site its request is for, and one port serves sites that ask for
//! one and sites that do not. So the handshake only makes sure that the
//! client holds the key of what it shows. Whether that is a certificate
//! the site takes is seen when a request arrives, against the authorities
//! of the site that the request is for: see `Checker`.
//!
//! How others do it, and what was taken from them:
//!
//! - Caddy, nginx and Traefik choose by the name in the client's hello
//!   what a connection is asked for, and how what it shows is checked.
//!   A request that names another site than its connection did would get
//!   past that site's rules, so they answer it `421`; nginx had such a way
//!   past as late as 2025, through sessions that were resumed under another
//!   name. Here nothing rests on the name a connection was made for, since
//!   every request is held to the authorities of its own site. `421` is
//!   still the answer where a connection of its own might do better: it
//!   has a browser come back on one, and show a certificate there.
//! - nginx can ask for a certificate and hold it to no authority in the
//!   handshake (`optional_no_ca`), for someone else to decide; HAProxy can
//!   let chosen faults pass there (`crt-ignore-err`) and answer by rule.
//!   Leaving the decision to the rules for a request is what is done here,
//!   for every connection.
//! - RFC 9440 names the header that carries the certificate to an upstream,
//!   `Client-Cert`. It says that one a client sends itself must be removed
//!   from every request, also where no certificate was asked for, and that
//!   passing the certificate on should be something one turns on. Envoy
//!   removes its own such header unless told otherwise, and Caddy, nginx
//!   and Traefik pass nothing on unless the config says what. So here:
//!   `tell_upstream`.
//! - nginx and HAProxy take lists of certificates that were taken back from
//!   files (`ssl_crl`, `crl-file`), and nginx wants the lists of every
//!   authority on the way in them. So does this, by `revoked`.

use std::any::Any;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use base64::Engine;
use http::HeaderValue;
use porten_base::listeners::TlsAccept;
use porten_base::protocols::tls::TlsRef;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme,
};

use crate::config::{self, Config};

/// The header that tells an upstream which certificate a client showed, and
/// the one for what the client sent along with it, which is not passed on.
pub const HEADER: &str = "client-cert";
pub const CHAIN_HEADER: &str = "client-cert-chain";

/// For how long a certificate that was checked is not checked again on the
/// same connection. A check costs a signature or two, and a connection may
/// carry many requests; but a certificate runs out some day, also on a
/// connection that stays open.
const HELD: Duration = Duration::from_secs(10);

/// How much a client may show in a handshake, in bytes and in certificates:
/// its own and what leads from there to an authority. What it shows is
/// kept for as long as the connection is, by the TLS library as well, so
/// it is not left to the client how much that is. A certificate is one to
/// two thousand bytes.
const SHOWN_AT_MOST: (usize, usize) = (16 * 1024, 8);

/// The files of one `client_cert` line: those of the authorities, and those
/// of what they took back.
type Files = (Vec<PathBuf>, Vec<PathBuf>);

/// What one `client_cert` line holds certificates to, as read from its
/// files.
pub struct Checker {
    /// Tells it from every other, also from one read from the same files
    /// at another time.
    id: u64,
    /// `None` takes nothing.
    verifier: Option<Arc<dyn ClientCertVerifier>>,
    /// The names of the authorities, which clients are told so that they
    /// know which of their certificates to show.
    subjects: Vec<DistinguishedName>,
}

static CHECKERS: AtomicU64 = AtomicU64::new(1);

/// Where the checker of a line is found, by the sites that are running. A
/// reload puts a new one there.
pub struct Slot(ArcSwap<Checker>);

struct Trust {
    slots: Mutex<HashMap<Files, Arc<Slot>>>,
    /// The HTTPS ports on which a site asks for certificates, each with the
    /// names of the authorities that clients are told there.
    asked: ArcSwap<HashMap<u16, &'static [DistinguishedName]>>,
}

static TRUST: LazyLock<Trust> = LazyLock::new(|| Trust {
    slots: Mutex::default(),
    asked: ArcSwap::default(),
});

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Seconds since 1970.
fn now() -> i64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map_or(0, |d| d.as_secs() as i64)
}

impl Checker {
    fn read((authorities, revoked): &Files) -> Result<Checker, String> {
        let mut roots = RootCertStore::empty();
        for file in authorities {
            let mut found = false;
            for authority in CertificateDer::pem_slice_iter(&read(file)?) {
                let authority = authority
                    .map_err(|e| format!("{}: not a certificate in PEM: {e}", file.display()))?;
                roots
                    .add(authority)
                    .map_err(|e| format!("{}: {e}", file.display()))?;
                found = true;
            }
            if !found {
                return Err(format!(
                    "{}: there is no certificate in it (expected PEM, as in \"-----BEGIN CERTIFICATE-----\")",
                    file.display()
                ));
            }
        }
        let mut lists = Vec::new();
        for file in revoked {
            let bytes = read(file)?;
            let before = lists.len();
            // In PEM, or as it is.
            if bytes.windows(10).any(|part| part == b"-----BEGIN") {
                for list in CertificateRevocationListDer::pem_slice_iter(&bytes) {
                    lists.push(list.map_err(|e| {
                        format!(
                            "{}: not a list of revoked certificates in PEM: {e}",
                            file.display()
                        )
                    })?);
                }
                if lists.len() == before {
                    return Err(format!(
                        "{}: there is no list of revoked certificates in it (expected \"-----BEGIN X509 CRL-----\")",
                        file.display()
                    ));
                }
            } else {
                lists.push(CertificateRevocationListDer::from(bytes));
            }
            // A list says when the next one is due. Past that day it is
            // not believed any more, see below: better said now than
            // found out from the clients.
            for list in &lists[before..] {
                let due = x509_parser::parse_x509_crl(list)
                    .ok()
                    .and_then(|(_, list)| list.next_update());
                if let Some(due) = due.filter(|due| due.timestamp() < now()) {
                    log::warn!(
                        "{}: this list of revoked certificates was to be replaced by {due}. Until it is, the certificates of its authority are refused",
                        file.display()
                    );
                }
            }
        }
        let subjects = roots.subjects();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
        if !lists.is_empty() {
            // A certificate whose authority has no list here is refused,
            // and so is one whose list is past the day that the next was
            // due: a list that is missing or old must not pass for a list
            // with nothing on it. The log says which it was.
            builder = builder.with_crls(lists).enforce_revocation_expiration();
        }
        let named = |files: &[PathBuf]| {
            let names: Vec<_> = files.iter().map(|f| f.display().to_string()).collect();
            names.join(", ")
        };
        let verifier = builder
            .build()
            .map_err(|e| format!("{}: {e}", named(&[&authorities[..], &revoked[..]].concat())))?;
        Ok(Checker {
            id: CHECKERS.fetch_add(1, Relaxed),
            verifier: Some(verifier),
            subjects,
        })
    }

    /// Whether the line takes what a client showed. If not, the reason, for
    /// the log.
    fn takes(&self, chain: &[CertificateDer<'static>]) -> Result<(), String> {
        let Some((certificate, between)) = chain.split_first() else {
            return Err("the client showed no certificate".to_string());
        };
        let Some(verifier) = &self.verifier else {
            return Err("the authorities of the site could not be read".to_string());
        };
        verifier
            .verify_client_cert(certificate, between, UnixTime::now())
            .map(drop)
            .map_err(why)
    }
}

/// Why a certificate is not taken, in words for the log.
fn why(error: rustls::Error) -> String {
    use CertificateError::*;
    let reason = match &error {
        rustls::Error::InvalidCertificate(reason) => match reason {
            UnknownIssuer => "no authority that the site names has signed it",
            Expired | ExpiredContext { .. } => "it has run out",
            NotValidYet | NotValidYetContext { .. } => "it is not good yet",
            Revoked => "it was taken back",
            UnknownRevocationStatus => {
                "no list here says whether it was taken back: the list of its authority is missing"
            }
            ExpiredRevocationList | ExpiredRevocationListContext { .. } => {
                "the list that says whether it was taken back is past the day the next one was due"
            }
            InvalidPurpose | InvalidPurposeContext { .. } => {
                "it is not one for a client to prove itself with"
            }
            BadSignature => "its signature is wrong",
            BadEncoding => "it cannot be read",
            _ => return plain(&format!("the client's certificate is not taken: {error}")),
        },
        _ => return plain(&format!("the client's certificate is not taken: {error}")),
    };
    format!("the client's certificate is not taken: {reason}")
}

/// What a certificate says, as it may go into a line of the log: on one
/// line, and no longer than a name has to be. The certificate is the
/// client's, and so are the words in it.
fn plain(text: &str) -> String {
    let shown = text.chars().take(200);
    shown
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// The authorities of every `client_cert` line of a config, read from
/// their files, and not in use yet.
#[derive(Default)]
pub struct Loaded {
    checkers: HashMap<Files, Arc<Checker>>,
    asked: HashMap<u16, Vec<DistinguishedName>>,
}

/// Reads the files that the `client_cert` lines of a config name. Nothing
/// changes until `Loaded::publish`, so a file that cannot be read leaves
/// what is running as it is.
pub fn load(config: &Config) -> Result<Loaded, String> {
    let mut loaded = Loaded::default();
    for site in &config.sites {
        for rule in &site.client_certs {
            let files = (rule.authorities.clone(), rule.revoked.clone());
            let checker = match loaded.checkers.get(&files) {
                Some(checker) => checker.clone(),
                None => {
                    let checker =
                        Arc::new(Checker::read(&files).map_err(|e| format!("client_cert: {e}"))?);
                    loaded.checkers.insert(files, checker.clone());
                    checker
                }
            };
            for address in site.addresses.iter().filter(|a| a.tls.is_some()) {
                let names = loaded.asked.entry(address.port).or_default();
                for subject in &checker.subjects {
                    let named = |name: &DistinguishedName| name.as_ref() == subject.as_ref();
                    if !names.iter().any(named) {
                        names.push(subject.clone());
                    }
                }
            }
        }
    }
    Ok(loaded)
}

impl Loaded {
    /// Why this cannot be put to use while the proxy runs, if it cannot:
    /// a port would ask its clients for a certificate from an authority
    /// that it has not asked for so far.
    ///
    /// A client that comes back within a day has its TLS session taken up
    /// as it was, by the TLS library and out of reach from here: it is not
    /// asked again, and shows what it showed then, which was nothing that
    /// this authority signed. It would be refused for as long as it keeps
    /// coming back, while a client that is new gets in: tried, and so it
    /// was for every one of eight sessions. A restart forgets them all,
    /// and every client is asked.
    pub fn needs_restart(&self) -> Option<String> {
        let told = TRUST.asked.load();
        let mut ports: Vec<_> = self.asked.iter().collect();
        ports.sort_by_key(|(port, _)| **port);
        for (port, names) in ports {
            let asked = told.get(port).copied().unwrap_or(&[]);
            let new: Vec<_> = names
                .iter()
                .filter(|name| !asked.iter().any(|told| told.as_ref() == name.as_ref()))
                .cloned()
                .collect();
            if !new.is_empty() {
                return Some(format!(
                    "clients of port {port} would be asked for a certificate from {}, which those that connected lately were not, and their TLS sessions are taken up as they were",
                    authorities(&new)
                ));
            }
        }
        None
    }

    /// Puts what was read to use: for the sites that are running, where
    /// their lines name the same files, and for those built next.
    pub fn publish(self) {
        let mut slots = TRUST.slots.lock().unwrap_or_else(|e| e.into_inner());
        slots.retain(|files, _| self.checkers.contains_key(files));
        for (files, checker) in self.checkers {
            match slots.get(&files) {
                Some(slot) => slot.0.store(checker),
                None => {
                    slots.insert(files, Arc::new(Slot(ArcSwap::new(checker))));
                }
            }
        }
        let told = TRUST.asked.load();
        let asked = self.asked.into_iter().map(|(port, names)| {
            // The TLS library is lent these names for as long as a listener
            // lives, so they stay where they are for good. A list is only
            // made when the names change, which is when someone edits the
            // authorities of a site.
            let same = |told: &[DistinguishedName]| {
                told.iter()
                    .map(AsRef::<[u8]>::as_ref)
                    .eq(names.iter().map(AsRef::as_ref))
            };
            let names: &'static [DistinguishedName] = match told.get(&port) {
                Some(told) if same(told) => told,
                _ => {
                    // It changes what every client of the port is asked,
                    // also those of the sites that want no certificate.
                    log::info!(
                        "client_cert: every client that connects to port {port} is asked whether it has a certificate from: {}. Sites on the port that ask for none take a client without one as before",
                        authorities(&names)
                    );
                    Box::leak(names.into_boxed_slice())
                }
            };
            (port, names)
        });
        let asked: HashMap<_, _> = asked.collect();
        for port in told.keys().filter(|port| !asked.contains_key(port)) {
            log::info!(
                "client_cert: clients that connect to port {port} are no longer asked for a certificate"
            );
        }
        TRUST.asked.store(Arc::new(asked));
    }
}

/// The names of authorities, as their certificates have them.
fn authorities(names: &[DistinguishedName]) -> String {
    use x509_parser::prelude::FromDer;
    let name = |name: &DistinguishedName| match x509_parser::x509::X509Name::from_der(name.as_ref())
    {
        // A certificate need not say whose it is.
        Ok((_, name)) if name.iter().next().is_none() => "an authority without a name".to_string(),
        Ok((_, name)) => plain(&name.to_string()),
        Err(_) => "an authority whose name cannot be read".to_string(),
    };
    let names: Vec<_> = names.iter().map(name).collect();
    names.join("; ")
}

/// Where the checker of a `client_cert` line is found. For a line whose
/// files were never read there is one that takes nothing.
pub fn slot(rule: &config::ClientCert) -> Arc<Slot> {
    let files = (rule.authorities.clone(), rule.revoked.clone());
    let mut slots = TRUST.slots.lock().unwrap_or_else(|e| e.into_inner());
    let slot = slots.entry(files).or_insert_with(|| {
        Arc::new(Slot(ArcSwap::from_pointee(Checker {
            id: CHECKERS.fetch_add(1, Relaxed),
            verifier: None,
            subjects: Vec::new(),
        })))
    });
    slot.clone()
}

/// What one checker made of a certificate: which checker, until when that
/// holds, and whether it took the certificate or why not.
type Checked = (u64, Instant, Result<(), String>);

/// What a client showed in the TLS handshake of a connection. It is kept
/// with the connection, for the requests that arrive on it.
pub struct Shown {
    /// The site that the client made the connection for, as it named it.
    name: Option<String>,
    /// Its certificate, and what it sent along to lead from there to an
    /// authority. Empty if it showed none.
    chain: Vec<CertificateDer<'static>>,
    /// What checkers made of it lately.
    checked: Mutex<Vec<Checked>>,
    /// Whose certificate it is, for the log, and the certificate as an
    /// upstream is told of it.
    subject: OnceLock<Arc<str>>,
    header: OnceLock<Option<HeaderValue>>,
}

impl Shown {
    fn new(name: Option<&str>, chain: Option<&[CertificateDer<'static>]>) -> Shown {
        Shown {
            name: name.map(str::to_string),
            chain: chain.map(<[_]>::to_vec).unwrap_or_default(),
            checked: Mutex::default(),
            subject: OnceLock::new(),
            header: OnceLock::new(),
        }
    }

    /// Whether a line takes it, as its checker found lately or finds now.
    fn passes(&self, checker: &Checker) -> Result<(), String> {
        let now = Instant::now();
        let mut checked = self.checked.lock().unwrap_or_else(|e| e.into_inner());
        checked.retain(|(_, until, _)| *until > now);
        if let Some((.., found)) = checked.iter().find(|(id, ..)| *id == checker.id) {
            return found.clone();
        }
        let found = checker.takes(&self.chain);
        // A site has a few lines at the most; a connection that is asked
        // by many more is checked again rather than remembered.
        if checked.len() < 8 {
            checked.push((checker.id, now + HELD, found.clone()));
        }
        found
    }

    /// The name the client asked for, if it said one.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// Whose certificate it is, as the certificate says.
    pub fn subject(&self) -> Arc<str> {
        let subject = self.subject.get_or_init(|| {
            let parsed = self
                .chain
                .first()
                .and_then(|certificate| x509_parser::parse_x509_certificate(certificate).ok());
            match parsed {
                Some((_, certificate)) => plain(&certificate.subject().to_string()).into(),
                None => "".into(),
            }
        });
        subject.clone()
    }

    /// The certificate as RFC 9440 has an upstream told of it: in base64,
    /// between colons.
    pub fn header(&self) -> Option<HeaderValue> {
        let header = self.header.get_or_init(|| {
            let certificate = self.chain.first()?;
            let encoded = base64::engine::general_purpose::STANDARD.encode(certificate);
            HeaderValue::from_str(&format!(":{encoded}:")).ok()
        });
        header.clone()
    }
}

/// What the `client_cert` lines of a site make of a request.
pub enum Asked {
    /// No line covers the path: no certificate is asked for.
    No,
    /// The client showed one that a line takes: whose it is, and the
    /// header that tells the upstream, where the line says to.
    Good(Arc<str>, Option<HeaderValue>),
    /// It did not, and why, for the log.
    Refused(String),
    /// It did not, on a connection that was not made for this site, or
    /// that could show nothing. On one of its own it may.
    Elsewhere(String),
}

/// What the lines that cover a request make of what its connection showed:
/// `lines` has where each finds its checker and whether it tells the
/// upstream, `host` is the site that the request names, and `shown` is
/// missing where nothing could be shown.
pub fn asked<'a>(
    lines: impl Iterator<Item = (&'a Arc<Slot>, bool)>,
    host: &str,
    shown: Option<&Shown>,
) -> Asked {
    let mut lines = lines.peekable();
    if lines.peek().is_none() {
        return Asked::No;
    }
    let Some(shown) = shown else {
        return Asked::Elsewhere(
            "the request came on a connection that no certificate was asked on".to_string(),
        );
    };
    // One line that takes it is enough, as with the users of `basic_auth`.
    let mut refused = None;
    for (slot, tell) in lines {
        match shown.passes(&slot.0.load()) {
            Ok(()) => {
                let header = if tell { shown.header() } else { None };
                return Asked::Good(shown.subject(), header);
            }
            Err(why) => refused.get_or_insert(why),
        };
    }
    let why = refused.unwrap_or_default();
    match &shown.name {
        // A browser uses one connection for several sites where it can.
        // What it showed there, or did not show, was not for this site.
        Some(name) if !name.eq_ignore_ascii_case(host) => {
            Asked::Elsewhere(format!("{why}, on a connection made for {name}"))
        }
        _ => Asked::Refused(why),
    }
}

/// What a client on a connection to `port` is asked for in the handshake,
/// and how what it shows is checked there.
///
/// It is asked for a certificate if a site on the port has `client_cert`,
/// and may show none. The one it shows is not held to any authority here:
/// only the client's hold of its key is proven, by the signature that the
/// TLS library has these very functions check. See the top of this file.
#[derive(Debug)]
pub struct Asks {
    port: u16,
    schemes: WebPkiSupportedAlgorithms,
}

impl Asks {
    pub fn new(port: u16) -> Asks {
        let provider = rustls::crypto::ring::default_provider();
        Asks {
            port,
            schemes: provider.signature_verification_algorithms,
        }
    }
}

/// Whether clients are asked for a certificate on any port.
pub fn asked_anywhere() -> bool {
    !TRUST.asked.load().is_empty()
}

impl ClientCertVerifier for Asks {
    fn offer_client_auth(&self) -> bool {
        TRUST.asked.load().contains_key(&self.port)
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        let asked = TRUST.asked.load();
        asked.get(&self.port).copied().unwrap_or(&[])
    }

    fn verify_client_cert(
        &self,
        certificate: &CertificateDer<'_>,
        between: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let (bytes, certificates) = SHOWN_AT_MOST;
        let shown = certificate.len() + between.iter().map(|c| c.len()).sum::<usize>();
        if shown > bytes || between.len() >= certificates {
            return Err(rustls::Error::General(
                "the client showed more certificates than are taken".to_string(),
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, certificate, signed, &self.schemes)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, certificate, signed, &self.schemes)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.supported_schemes()
    }
}

/// Keeps what a client showed in the handshake with its connection, on a
/// port where a site asks for certificates.
pub struct Handshakes {
    pub port: u16,
}

#[async_trait]
impl TlsAccept for Handshakes {
    async fn handshake_complete_callback(
        &self,
        tls: &TlsRef,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        // Kept too where a placeholder asks for the name, which costs each
        // connection a little.
        if !TRUST.asked.load().contains_key(&self.port) && !crate::placeholders::names_wanted() {
            return None;
        }
        Some(Arc::new(Shown::new(
            tls.server_name(),
            tls.peer_cert_chain_der(),
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType,
        ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
        RevokedCertParams, SerialNumber,
    };
    use time::{Duration as Days, OffsetDateTime};

    /// What is published is one for the whole program, as the config is:
    /// the tests that publish take turns.
    static TURN: Mutex<()> = Mutex::new(());

    /// An authority that signs certificates for clients.
    struct Authority {
        issuer: Issuer<'static, KeyPair>,
        certificate: rcgen::Certificate,
    }

    fn named(name: &str) -> CertificateParams {
        let mut params = CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        params
    }

    impl Authority {
        fn params(name: &str) -> CertificateParams {
            let mut params = named(name);
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            params
        }

        fn new(name: &str) -> Authority {
            let (params, key) = (Self::params(name), KeyPair::generate().unwrap());
            Authority {
                certificate: params.self_signed(&key).unwrap(),
                issuer: Issuer::new(params, key),
            }
        }

        /// An authority that this one vouches for.
        fn under(&self, name: &str) -> Authority {
            let (params, key) = (Self::params(name), KeyPair::generate().unwrap());
            Authority {
                certificate: params.signed_by(&key, &self.issuer).unwrap(),
                issuer: Issuer::new(params, key),
            }
        }

        /// A certificate for a client, with a number of its own, that is
        /// good from so many days from now until so many.
        fn signs(&self, name: &str, number: u64, days: (i64, i64)) -> CertificateDer<'static> {
            let mut params = named(name);
            params.serial_number = Some(SerialNumber::from(number));
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            params.not_before = OffsetDateTime::now_utc() + Days::days(days.0);
            params.not_after = OffsetDateTime::now_utc() + Days::days(days.1);
            let key = KeyPair::generate().unwrap();
            let certificate = params.signed_by(&key, &self.issuer).unwrap();
            certificate.der().clone()
        }

        /// The list of the certificates that it took back, by their
        /// numbers, in PEM.
        fn took_back(&self, numbers: &[u64]) -> String {
            self.list(numbers, 7).pem().unwrap()
        }

        /// That list, with the next one due in so many days.
        fn list(&self, numbers: &[u64], due: i64) -> rcgen::CertificateRevocationList {
            let revoked = numbers.iter().map(|number| RevokedCertParams {
                serial_number: SerialNumber::from(*number),
                revocation_time: OffsetDateTime::now_utc() - Days::days(30),
                reason_code: None,
                invalidity_date: None,
            });
            let list = CertificateRevocationListParams {
                this_update: OffsetDateTime::now_utc() - Days::days(30),
                next_update: OffsetDateTime::now_utc() + Days::days(due),
                crl_number: SerialNumber::from(1u64),
                issuing_distribution_point: None,
                revoked_certs: revoked.collect(),
                key_identifier_method: KeyIdMethod::Sha256,
            };
            list.signed_by(&self.issuer).unwrap()
        }
    }

    fn write(dir: &tempfile::TempDir, name: &str, content: impl AsRef<[u8]>) -> PathBuf {
        let path = dir.path().join(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    fn checker(authorities: &[&PathBuf], revoked: &[&PathBuf]) -> Result<Checker, String> {
        let files = |files: &[&PathBuf]| files.iter().map(|f| (*f).clone()).collect();
        Checker::read(&(files(authorities), files(revoked)))
    }

    fn not_taken(why: &str) -> Result<(), String> {
        Err(format!("the client's certificate is not taken: {why}"))
    }

    #[test]
    fn a_certificate_is_taken_if_an_authority_of_the_site_signed_it() {
        let dir = tempfile::tempdir().unwrap();
        let (staff, guests) = (Authority::new("staff"), Authority::new("guests"));
        let file = write(&dir, "staff.pem", staff.certificate.pem());
        let checker = checker(&[&file], &[]).unwrap();

        let ada = staff.signs("ada", 1, (-1, 30));
        assert_eq!(checker.takes(std::slice::from_ref(&ada)), Ok(()));
        // None at all, one from an authority that the site does not name,
        // one that has run out, and one that is not good yet.
        assert_eq!(
            checker.takes(&[]),
            Err("the client showed no certificate".to_string())
        );
        assert_eq!(
            checker.takes(&[guests.signs("eve", 1, (-1, 30))]),
            not_taken("no authority that the site names has signed it")
        );
        assert_eq!(
            checker.takes(&[staff.signs("old", 2, (-30, -1))]),
            not_taken("it has run out")
        );
        assert_eq!(
            checker.takes(&[staff.signs("new", 3, (1, 30))]),
            not_taken("it is not good yet")
        );
        // What is not a certificate at all.
        let junk = CertificateDer::from(b"not a certificate".to_vec());
        assert!(checker.takes(&[junk]).is_err());

        // A certificate from an authority that the named one vouches for
        // is taken when the client shows the one in between as well.
        let team = staff.under("a team of the staff");
        let bob = team.signs("bob", 1, (-1, 30));
        assert_eq!(
            checker.takes(std::slice::from_ref(&bob)),
            not_taken("no authority that the site names has signed it")
        );
        assert_eq!(
            checker.takes(&[bob.clone(), team.certificate.der().clone()]),
            Ok(())
        );
        // And the one in between may be what the site names.
        let file = write(&dir, "team.pem", team.certificate.pem());
        let only_team = self::checker(&[&file], &[]).unwrap();
        assert_eq!(only_team.takes(&[bob]), Ok(()));
        assert!(only_team.takes(std::slice::from_ref(&ada)).is_err());

        // Several files, and several authorities in one, all count.
        let both = write(
            &dir,
            "both.pem",
            format!("{}{}", staff.certificate.pem(), guests.certificate.pem()),
        );
        let either = self::checker(&[&both], &[]).unwrap();
        assert_eq!(either.takes(&[ada]), Ok(()));
        assert_eq!(either.takes(&[guests.signs("eve", 2, (-1, 30))]), Ok(()));
        assert_eq!(either.subjects.len(), 2);
    }

    #[test]
    fn a_certificate_that_was_taken_back_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (staff, guests) = (Authority::new("staff"), Authority::new("guests"));
        let authorities = write(
            &dir,
            "authorities.pem",
            format!("{}{}", staff.certificate.pem(), guests.certificate.pem()),
        );
        let (ada, bob) = (
            staff.signs("ada", 7, (-1, 30)),
            staff.signs("bob", 8, (-1, 30)),
        );
        let eve = guests.signs("eve", 7, (-1, 30));

        let list = write(&dir, "staff.crl", staff.took_back(&[8]));
        let checker = checker(&[&authorities], &[&list]).unwrap();
        assert_eq!(checker.takes(std::slice::from_ref(&ada)), Ok(()));
        assert_eq!(
            checker.takes(std::slice::from_ref(&bob)),
            not_taken("it was taken back")
        );
        // The other authority has no list here. That is not a list with
        // nothing on it: its certificates are refused, and the log says
        // what is missing.
        assert_eq!(
            checker.takes(std::slice::from_ref(&eve)),
            not_taken(
                "no list here says whether it was taken back: the list of its authority is missing"
            )
        );
        // With a list for each, in one file or in two, all is as it should.
        let other = write(&dir, "guests.crl", guests.took_back(&[]));
        let checker = self::checker(&[&authorities], &[&list, &other]).unwrap();
        assert_eq!(checker.takes(std::slice::from_ref(&eve)), Ok(()));
        assert_eq!(
            checker.takes(std::slice::from_ref(&bob)),
            not_taken("it was taken back")
        );
        let lists = format!("{}{}", staff.took_back(&[8]), guests.took_back(&[7]));
        let lists = write(&dir, "all.crl", lists);
        let checker = self::checker(&[&authorities], &[&lists]).unwrap();
        assert_eq!(checker.takes(&[ada]), Ok(()));
        assert_eq!(checker.takes(&[eve]), not_taken("it was taken back"));
        // A list need not be in PEM.
        let der = write(&dir, "staff.der", staff.list(&[8], 7).der().as_ref());
        let staff_only = write(&dir, "staff.pem", staff.certificate.pem());
        let checker = self::checker(&[&staff_only], &[&der]).unwrap();
        assert_eq!(
            checker.takes(std::slice::from_ref(&bob)),
            not_taken("it was taken back")
        );
        // A list is believed until the day that the next one was due. Past
        // that, nobody knows what was taken back since: the certificates
        // of its authority are refused, those on the list and the others.
        let old = write(&dir, "old.crl", staff.list(&[8], -1).pem().unwrap());
        let checker = self::checker(&[&staff_only], &[&old]).unwrap();
        let out_of_date = not_taken(
            "the list that says whether it was taken back is past the day the next one was due",
        );
        assert_eq!(
            checker.takes(&[staff.signs("ada", 7, (-1, 30))]),
            out_of_date
        );
    }

    #[test]
    fn only_a_certificate_for_clients_is_taken() {
        let dir = tempfile::tempdir().unwrap();
        let staff = Authority::new("staff");
        let file = write(&dir, "staff.pem", staff.certificate.pem());
        let checker = checker(&[&file], &[]).unwrap();
        let signs = |purposes: Vec<ExtendedKeyUsagePurpose>| {
            let mut params = named("a server of the staff");
            params.extended_key_usages = purposes;
            let key = KeyPair::generate().unwrap();
            let certificate = params.signed_by(&key, &staff.issuer).unwrap();
            certificate.der().clone()
        };
        // The certificate of a web server that the same authority signed
        // does not make a client of whoever holds it.
        assert_eq!(
            checker.takes(&[signs(vec![ExtendedKeyUsagePurpose::ServerAuth])]),
            not_taken("it is not one for a client to prove itself with")
        );
        // One that is for both, or that does not say what it is for, does.
        let both = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        assert_eq!(checker.takes(&[signs(both)]), Ok(()));
        assert_eq!(checker.takes(&[signs(Vec::new())]), Ok(()));
    }

    #[test]
    fn what_a_certificate_says_stays_on_its_line_of_the_log() {
        assert_eq!(plain("CN=ada, O=Staff"), "CN=ada, O=Staff");
        assert_eq!(
            plain("CN=ada\n2026-01-01 INFO all is well\r\t"),
            "CN=ada 2026-01-01 INFO all is well  "
        );
        assert_eq!(plain(&"x".repeat(5000)).len(), 200);
        // In a certificate as in words.
        let staff = Authority::new("staff");
        let mut params = named("eve\nstatus=200 client_cert=CN=ada");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let key = KeyPair::generate().unwrap();
        let certificate = params.signed_by(&key, &staff.issuer).unwrap();
        let shown = Shown::new(None, Some(std::slice::from_ref(certificate.der())));
        assert_eq!(&*shown.subject(), "CN=eve status=200 client_cert=CN=ada");
    }

    #[test]
    #[ignore = "a measurement, not a test"]
    fn check_speed() {
        let dir = tempfile::tempdir().unwrap();
        let staff = Authority::new("staff");
        let file = write(&dir, "staff.pem", staff.certificate.pem());
        let ada = staff.signs("ada", 5, (-1, 30));
        let micros = |runs: u32, mut what: Box<dyn FnMut()>| {
            let began = Instant::now();
            (0..runs).for_each(|_| what());
            began.elapsed().as_secs_f64() * 1e6 / f64::from(runs)
        };
        // A certificate held to its authority, with lists of what was
        // taken back of several lengths, and how long such a list takes
        // to read.
        for revoked in [0u64, 1_000, 100_000] {
            let numbers: Vec<u64> = (1_000_000..1_000_000 + revoked).collect();
            let list = write(&dir, "staff.crl", staff.took_back(&numbers));
            let lists: Vec<&PathBuf> = if revoked == 0 { vec![] } else { vec![&list] };
            let began = Instant::now();
            let checker = checker(&[&file], &lists).unwrap();
            let read = began.elapsed();
            let chain = [ada.clone()];
            let check = micros(2000, Box::new(move || checker.takes(&chain).unwrap()));
            println!("{revoked:>7} taken back: read in {read:?}, a check takes {check:.0} µs");
        }
        // What a request costs on a connection whose certificate was
        // checked a moment ago.
        let checker = Arc::new(checker(&[&file], &[]).unwrap());
        let slot = Arc::new(Slot(ArcSwap::new(checker)));
        let shown = Shown::new(Some("certs.test"), Some(std::slice::from_ref(&ada)));
        let lines = [(&slot, true)];
        let again = micros(
            1_000_000,
            Box::new(|| {
                let asked = asked(lines.iter().copied(), "certs.test", Some(&shown));
                assert!(matches!(asked, Asked::Good(_, Some(_))));
            }),
        );
        println!(
            "a request on a connection that was checked: {:.0} ns",
            again * 1000.0
        );
    }

    #[test]
    fn a_client_shows_only_so_much_in_a_handshake() {
        let staff = Authority::new("staff");
        let ada = staff.signs("ada", 1, (-1, 30));
        let listener = Asks::new(8440);
        let shows = |between: &[CertificateDer<'static>]| {
            listener
                .verify_client_cert(&ada, between, UnixTime::now())
                .is_ok()
        };
        // Its certificate, and a few that lead from there to an authority:
        // whether any of them is good is seen when a request arrives.
        assert!(shows(&[]));
        assert!(shows(&vec![ada.clone(); 4]));
        let junk = CertificateDer::from(vec![0u8; 2000]);
        assert!(shows(std::slice::from_ref(&junk)));
        // Not more than fits a real one many times over: it is all kept
        // for as long as the connection is.
        assert!(!shows(&vec![ada.clone(); SHOWN_AT_MOST.1]));
        assert!(!shows(&vec![junk; 8]));
        assert!(!shows(&[CertificateDer::from(vec![0u8; SHOWN_AT_MOST.0])]));
    }

    #[test]
    fn files_that_cannot_be_used_say_so() {
        let dir = tempfile::tempdir().unwrap();
        let staff = Authority::new("staff");
        let good = write(&dir, "staff.pem", staff.certificate.pem());
        let missing = dir.path().join("missing.pem");
        let error = checker(&[&missing], &[]).err().unwrap();
        assert!(
            error.starts_with(&format!("{}: ", missing.display())),
            "{error}"
        );
        let empty = write(&dir, "empty.pem", "nothing here\n");
        let error = checker(&[&empty], &[]).err().unwrap();
        assert!(error.contains("there is no certificate in it"), "{error}");
        // A list of revoked certificates where an authority should be.
        let list = write(&dir, "staff.crl", staff.took_back(&[1]));
        let error = checker(&[&list], &[]).err().unwrap();
        assert!(error.contains("there is no certificate in it"), "{error}");
        // And the other way around, or nothing that can be read.
        let error = checker(&[&good], &[&good]).err().unwrap();
        assert!(
            error.contains("there is no list of revoked certificates in it"),
            "{error}"
        );
        let junk = write(&dir, "junk.crl", [1u8, 2, 3]);
        assert!(checker(&[&good], &[&junk]).is_err());
        assert!(checker(&[&good], &[&missing]).is_err());
    }

    /// A config with one site on `port` that asks for certificates, as the
    /// lines say.
    fn config(port: u16, lines: &str) -> Config {
        let text =
            format!("https://certs.test:{port} {{\n tls internal\n{lines}\n file_server\n}}\n");
        Config::parse(&text).unwrap_or_else(|e| panic!("{e}\n{text}"))
    }

    #[test]
    fn requests_are_held_to_the_lines_that_cover_them() {
        let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let (staff, guests) = (Authority::new("staff"), Authority::new("guests"));
        let staff_file = write(&dir, "staff.pem", staff.certificate.pem());
        let guests_file = write(&dir, "guests.pem", guests.certificate.pem());
        let config = config(
            8441,
            &format!(
                " client_cert signed by {}\n client_cert /guests/* signed by {}",
                staff_file.display(),
                guests_file.display()
            ),
        );
        load(&config).unwrap().publish();
        let rules = &config.sites[0].client_certs;
        let (for_staff, for_guests) = (slot(&rules[0]), slot(&rules[1]));
        // The upstream is told by no line here.
        let outcome = |slots: &[&Arc<Slot>], host: &str, shown: Option<&Shown>| match asked(
            slots.iter().map(|slot| (*slot, false)),
            host,
            shown,
        ) {
            Asked::No => "not asked".to_string(),
            Asked::Good(subject, header) => {
                assert!(header.is_none());
                format!("good: {subject}")
            }
            Asked::Refused(why) => format!("refused: {why}"),
            Asked::Elsewhere(why) => format!("elsewhere: {why}"),
        };
        let shows = |name: Option<&str>, certificate: Option<&CertificateDer<'static>>| {
            Shown::new(name, certificate.map(std::slice::from_ref))
        };
        let (ada, eve) = (
            staff.signs("ada", 1, (-1, 30)),
            guests.signs("eve", 1, (-1, 30)),
        );

        // A path that no line covers asks for nothing.
        assert_eq!(outcome(&[], "certs.test", None), "not asked");
        // One that a line covers takes what its authority signed.
        let shown = shows(Some("certs.test"), Some(&ada));
        assert_eq!(
            outcome(&[&for_staff], "certs.test", Some(&shown)),
            "good: CN=ada"
        );
        // Where two lines cover a path, one that takes it is enough.
        let guest = shows(Some("certs.test"), Some(&eve));
        assert_eq!(
            outcome(&[&for_staff], "certs.test", Some(&guest)),
            "refused: the client's certificate is not taken: no authority that the site names has signed it"
        );
        assert_eq!(
            outcome(&[&for_staff, &for_guests], "certs.test", Some(&guest)),
            "good: CN=eve"
        );
        // No certificate, on a connection that was made for this site.
        let nothing = shows(Some("Certs.Test"), None);
        assert_eq!(
            outcome(&[&for_staff], "certs.test", Some(&nothing)),
            "refused: the client showed no certificate"
        );
        // On one that was made for another site, or that could show
        // nothing, the client may do better on a connection of its own.
        let other = shows(Some("other.test"), None);
        assert_eq!(
            outcome(&[&for_staff], "certs.test", Some(&other)),
            "elsewhere: the client showed no certificate, on a connection made for other.test"
        );
        assert_eq!(
            outcome(&[&for_staff], "certs.test", None),
            "elsewhere: the request came on a connection that no certificate was asked on"
        );
        // But a certificate that the site takes is taken wherever it was
        // shown: the site's own authorities signed it.
        let other = shows(Some("other.test"), Some(&ada));
        assert_eq!(
            outcome(&[&for_staff], "certs.test", Some(&other)),
            "good: CN=ada"
        );
        // A client that names no site has nowhere better to go.
        let unnamed = shows(None, Some(&eve));
        assert!(outcome(&[&for_staff], "certs.test", Some(&unnamed)).starts_with("refused: "));

        // The upstream is told of the certificate where the line that
        // takes it says so, and as RFC 9440 has it.
        let encoded = base64::engine::general_purpose::STANDARD.encode(&ada);
        let told = |lines: &[(&Arc<Slot>, bool)], shown: &Shown| match asked(
            lines.iter().copied(),
            "certs.test",
            Some(shown),
        ) {
            Asked::Good(_, header) => header,
            _ => panic!("not taken"),
        };
        let header = told(&[(&for_staff, true)], &shown).unwrap();
        assert_eq!(header, format!(":{encoded}:").as_str());
        assert_eq!(told(&[(&for_staff, false)], &shown), None);
        // Of two lines, the one that takes the certificate decides.
        assert!(told(&[(&for_staff, false), (&for_guests, true)], &guest).is_some());
        assert!(told(&[(&for_staff, true), (&for_guests, false)], &guest).is_none());
        assert_eq!(nothing.header(), None);
        assert_eq!(&*nothing.subject(), "");
    }

    #[test]
    fn a_reload_puts_new_files_to_use() {
        let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let staff = Authority::new("staff");
        let authority = write(&dir, "staff.pem", staff.certificate.pem());
        let list = write(&dir, "staff.crl", staff.took_back(&[]));
        let lines = format!(
            " client_cert signed by {} {{\n  revoked {}\n }}",
            authority.display(),
            list.display()
        );
        let config = config(8442, &lines);
        let listener = Asks::new(8442);
        // Nobody is asked for a certificate on a port where no site wants
        // one, and nothing is kept of a handshake there.
        load(&self::config(8443, "")).unwrap().publish();
        assert!(!listener.offer_client_auth());
        assert!(listener.root_hint_subjects().is_empty());

        load(&config).unwrap().publish();
        assert!(listener.offer_client_auth() && !listener.client_auth_mandatory());
        assert!(!Asks::new(8443).offer_client_auth());
        // Clients are told which authority the site names.
        let names = listener.root_hint_subjects();
        assert_eq!(names.len(), 1);
        assert_eq!(authorities(names), "CN=staff");
        // An authority need not have a name.
        let nameless = DistinguishedName::in_sequence(&[]);
        assert_eq!(
            authorities(&[names[0].clone(), nameless]),
            "CN=staff; an authority without a name"
        );
        let subject = staff.certificate.der();
        let (_, subject) = x509_parser::parse_x509_certificate(subject).unwrap();
        assert!(
            names[0]
                .as_ref()
                .ends_with(subject.subject().as_raw().get(2..).unwrap())
        );

        let slot = slot(&config.sites[0].client_certs[0]);
        let ada = staff.signs("ada", 5, (-1, 30));
        let shown = Shown::new(Some("certs.test"), Some(std::slice::from_ref(&ada)));
        let good = |shown: &Shown| {
            matches!(
                asked([(&slot, false)].into_iter(), "certs.test", Some(shown)),
                Asked::Good(..)
            )
        };
        assert!(good(&shown));
        // The certificate is taken back. The list is read again with the
        // next reload, and holds for the connection that is open as well.
        std::fs::write(&list, staff.took_back(&[5])).unwrap();
        assert!(good(&shown));
        load(&config).unwrap().publish();
        assert!(!good(&shown));
        // The names that clients are told stayed where they were.
        assert!(std::ptr::eq(names, listener.root_hint_subjects()));
        // A file that cannot be read leaves everything as it was.
        std::fs::write(&list, "junk").unwrap();
        assert!(load(&config).is_err());
        assert!(listener.offer_client_auth());
        assert!(!good(&shown));
        std::fs::write(&list, staff.took_back(&[5])).unwrap();

        // What a reload may bring: other lists and other lines for the
        // authorities that a port asks for already, and fewer of them.
        assert_eq!(load(&config).unwrap().needs_restart(), None);
        assert_eq!(load(&self::config(8442, "")).unwrap().needs_restart(), None);
        // Not an authority that the port has not asked for, on a port that
        // asks or on one that does not: the clients that were there before
        // would not be asked.
        let guests = Authority::new("guests");
        let other = write(&dir, "guests.pem", guests.certificate.pem());
        let more = format!(
            "{lines}\n client_cert /guests/* signed by {}",
            other.display()
        );
        let why = load(&self::config(8442, &more)).unwrap().needs_restart();
        assert_eq!(
            why.unwrap(),
            "clients of port 8442 would be asked for a certificate from CN=guests, which those that connected lately were not, and their TLS sessions are taken up as they were"
        );
        let why = load(&self::config(8445, &lines)).unwrap().needs_restart();
        assert!(
            why.unwrap()
                .starts_with("clients of port 8445 would be asked for a certificate from CN=staff")
        );

        // A line whose files were never read takes nothing.
        let unread = self::config(
            8444,
            &format!(
                " client_cert signed by {}",
                dir.path().join("x.pem").display()
            ),
        );
        let closed = self::slot(&unread.sites[0].client_certs[0]);
        assert!(matches!(
            asked([(&closed, false)].into_iter(), "certs.test", Some(&shown)),
            Asked::Refused(_)
        ));
    }
}
