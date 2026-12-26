//! `tls` in a `reverse_proxy` block: the authorities that its upstreams'
//! certificates are held to, the certificate the proxy proves itself with,
//! the name asked for, or no check at all.
//!
//! The files are read as a config is put to use, at the start and at every
//! reload, also one of a config that is the same as before: a certificate
//! that was renewed at the same path is read then. A file that cannot be
//! read, or holds nothing that can be used, fails the load, and what runs
//! stays as it is. Everything that Pingora would otherwise find out while
//! connecting, by a panic for some of it, is found out here.
//!
//! What is read goes on every connection to the route's upstreams: those of
//! requests, those of health checks, and those of WebSockets that are
//! handed over. Pingora keeps the connections it may use again apart by
//! the name, the client certificate and whether it is checked, but not by
//! the authorities: a group of their own keeps those apart as well, so that
//! a connection checked against one route's authorities is never taken for
//! another's.

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::Path;
use std::sync::{Arc, LazyLock};

use arc_swap::ArcSwap;
use porten_base::upstreams::peer::HttpPeer;
use porten_base::utils::tls::{CertKey, WrappedX509};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::config::{Config, Handler, UpstreamTls};

/// What the files of one `tls` block hold, ready to be put on connections.
pub struct Ready {
    ca: Option<Arc<[WrappedX509]>>,
    client: Option<Arc<CertKey>>,
    server_name: Option<String>,
    verify: bool,
    /// Keeps the connections made with these settings apart from others.
    group: u64,
}

impl Ready {
    /// Puts the settings on a connection to an upstream, if it is one over
    /// TLS.
    pub fn apply(&self, peer: &mut HttpPeer) {
        if !peer.is_tls() {
            return;
        }
        if let Some(name) = &self.server_name {
            peer.sni = name.clone();
        }
        peer.options.verify_cert = self.verify;
        peer.options.ca = self.ca.clone();
        peer.client_cert_key = self.client.clone();
        peer.group_key = self.group;
    }

    /// The settings of a block whose files were not read, which cannot be
    /// once a config runs. A certificate is then held to the authorities
    /// that the system trusts, and none is shown: the upstream is not
    /// reached, rather than reached unchecked.
    fn unread(rule: &UpstreamTls) -> Ready {
        let mut group = DefaultHasher::new();
        rule.hash(&mut group);
        Ready {
            ca: None,
            client: None,
            server_name: rule.server_name.clone(),
            verify: rule.verify,
            group: group.finish(),
        }
    }
}

/// An authority that signs nothing, for the upstreams of `verify off`.
/// Pingora makes what checks that an upstream signed the handshake from a
/// peer's own authorities, or else from the system's, and rustls makes
/// nothing of none: on a machine without any, as a small container is, no
/// such upstream would be reached. No certificate is held to it.
static NOBODY: LazyLock<Option<Arc<[WrappedX509]>>> = LazyLock::new(|| {
    let mut params = rcgen::CertificateParams::default();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().ok()?;
    let der = params.self_signed(&key).ok()?.der().to_vec();
    let nobody = WrappedX509::new(der, porten_base::utils::tls::parse_x509);
    Some(Arc::from(vec![nobody]))
});

/// What the running config's blocks hold.
static READY: LazyLock<ArcSwap<HashMap<UpstreamTls, Arc<Ready>>>> = LazyLock::new(ArcSwap::default);

/// The settings for a route's `tls` block, as read for the config that runs.
pub fn ready(rule: &UpstreamTls) -> Arc<Ready> {
    match READY.load().get(rule) {
        Some(ready) => ready.clone(),
        None => {
            log::error!(
                "the files of a reverse_proxy's tls block were not read before it was used"
            );
            Arc::new(Ready::unread(rule))
        }
    }
}

/// The files of a config's `tls` blocks, read.
pub struct Loaded(HashMap<UpstreamTls, Arc<Ready>>);

/// Reads the files that the `tls` blocks of a config name. Nothing changes
/// until `Loaded::publish`.
pub fn load(config: &Config) -> Result<Loaded, String> {
    let mut loaded = HashMap::new();
    let routes = config.sites.iter().flat_map(|site| &site.routes);
    for route in routes {
        let Handler::Proxy(proxy) = &route.handler else {
            continue;
        };
        let Some(rule) = proxy.tls.as_deref() else {
            continue;
        };
        if !rule.verify {
            let canary = proxy.canary.iter().flat_map(|canary| &canary.upstreams);
            let to: Vec<String> = (proxy.upstreams.iter().chain(canary))
                .filter(|u| u.tls)
                .map(|u| u.to_string())
                .collect();
            log::warn!(
                "reverse_proxy {} has \"verify off\": any certificate is taken from it, also one of whoever is in between",
                to.join(" ")
            );
        }
        if loaded.contains_key(rule) {
            continue;
        }
        let ready = read(rule).map_err(|e| format!("reverse_proxy tls: {e}"))?;
        loaded.insert(rule.clone(), Arc::new(ready));
    }
    Ok(Loaded(loaded))
}

impl Loaded {
    /// Whether the files say something other than they did for the config
    /// that runs, which the routes have to be built again for.
    pub fn changed(&self) -> bool {
        let running = READY.load();
        running.len() != self.0.len()
            || (self.0.iter())
                .any(|(rule, ready)| running.get(rule).is_none_or(|was| was.group != ready.group))
    }

    /// Puts what was read to use, for the routes built next.
    pub fn publish(self) {
        READY.store(Arc::new(self.0));
    }
}

fn file(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The certificates of a file in PEM, each one of them checked to be one.
fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let bytes = file(path)?;
    let mut found = Vec::new();
    for certificate in CertificateDer::pem_slice_iter(&bytes) {
        let certificate = certificate
            .map_err(|e| format!("{}: not a certificate in PEM: {e}", path.display()))?;
        // Pingora reads each again, with this version, and panics where it
        // cannot.
        if x509_parser_pingora::parse_x509_certificate(&certificate).is_err() {
            return Err(format!(
                "{}: a certificate in it cannot be read",
                path.display()
            ));
        }
        found.push(certificate);
    }
    if found.is_empty() {
        return Err(format!(
            "{}: there is no certificate in it (expected PEM, as in \"-----BEGIN CERTIFICATE-----\")",
            path.display()
        ));
    }
    Ok(found)
}

fn read(rule: &UpstreamTls) -> Result<Ready, String> {
    let mut group = DefaultHasher::new();
    rule.hash(&mut group);
    let mut ca = Vec::new();
    for path in &rule.ca {
        for authority in certificates(path)? {
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(authority.clone())
                .map_err(|e| format!("{}: {e}", path.display()))?;
            authority.as_ref().hash(&mut group);
            ca.push(WrappedX509::new(
                authority.to_vec(),
                porten_base::utils::tls::parse_x509,
            ));
        }
    }
    let client = match &rule.client_cert {
        None => None,
        Some((cert, key)) => {
            let chain = certificates(cert)?;
            let key_bytes = file(key)?;
            let unreadable = |what: String| format!("{}: {what}", key.display());
            if key_bytes
                .windows(b"ENCRYPTED".len())
                .any(|part| part == b"ENCRYPTED")
            {
                return Err(unreadable(
                    "the key is encrypted, and a key is read as it is: give one without a password (openssl pkey -in <file> -out <new file>)".into(),
                ));
            }
            let private = PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|e| {
                unreadable(format!(
                    "not a private key in PEM ({e}; expected \"-----BEGIN PRIVATE KEY-----\" or the like)"
                ))
            })?;
            // Read again from its bytes as Pingora reads it, which panics
            // where it cannot.
            let der = private.secret_der().to_vec();
            if PrivateKeyDer::try_from(der.clone()).is_err() {
                return Err(unreadable(
                    "the key is of a kind that cannot be used".into(),
                ));
            }
            // Whether the key is the certificate's, and of a kind that
            // TLS can sign with.
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_client_auth_cert(chain.clone(), private)
                .map_err(|e| format!("client_cert {} {}: {e}", cert.display(), key.display()))?;
            for certificate in &chain {
                certificate.as_ref().hash(&mut group);
            }
            let chain = chain.into_iter().map(|c| c.to_vec()).collect();
            Some(Arc::new(CertKey::new(chain, der)))
        }
    };
    let ca = match rule.verify {
        true => (!ca.is_empty()).then(|| Arc::from(ca)),
        // With `verify off` there is no `ca`.
        false => NOBODY.clone(),
    };
    Ok(Ready {
        ca,
        client,
        server_name: rule.server_name.clone(),
        verify: rule.verify,
        group: group.finish(),
    })
}
