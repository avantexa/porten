//! The certificates currently being served. One store backs every TLS
//! listener and picks a certificate by the name the client asks for.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use super::local_ca::LocalCa;
use super::storage::Storage;
use crate::config::{AcmeCa, Config, HostPattern, TlsMode};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Origin {
    Manual,
    Internal,
    Acme,
    /// Self-signed stand-in until the ACME certificate arrives.
    Placeholder,
}

#[derive(Clone, Debug)]
struct Entry {
    key: Arc<CertifiedKey>,
    origin: Origin,
}

#[derive(Default, Debug, Clone)]
struct Certs {
    exact: HashMap<String, Entry>,
    /// Suffixes such as `.example.com`, longest first.
    wildcard: Vec<(String, Entry)>,
    /// For clients that send no name, or one nothing else matches.
    default: Option<Entry>,
    /// The sites that get certificates on demand: the names each answers
    /// for and the URL that says which of them may have one. Most specific
    /// first.
    on_demand: Vec<(HostPattern, String)>,
    /// The certificates obtained on demand so far, by name.
    issued: HashMap<String, Entry>,
    /// The names of what is served over TLS, sites and ports, and whether
    /// each is served over TLS 1.3 alone.
    tls13: Vec<(HostPattern, bool)>,
}

impl Certs {
    fn get(&self, host: &HostPattern) -> Option<&Entry> {
        match host {
            HostPattern::Exact(h) => self.exact.get(h),
            HostPattern::Wildcard(s) => self.wildcard.iter().find(|(w, _)| w == s).map(|(_, e)| e),
            HostPattern::Any => self.default.as_ref(),
        }
    }

    fn insert(&mut self, host: &HostPattern, entry: Entry) {
        match host {
            HostPattern::Exact(h) => {
                self.exact.insert(h.clone(), entry);
            }
            HostPattern::Wildcard(s) => {
                self.wildcard.retain(|(w, _)| w != s);
                self.wildcard.push((s.clone(), entry));
                self.wildcard
                    .sort_by_key(|(w, _)| std::cmp::Reverse(w.len()));
            }
            HostPattern::Any => self.default = Some(entry),
        }
    }

    /// The certificate of a configured site that answers for `name`.
    fn configured(&self, name: &str) -> Option<&Entry> {
        self.exact.get(name).or_else(|| {
            self.wildcard
                .iter()
                .find(|(suffix, _)| name.len() > suffix.len() && name.ends_with(suffix.as_str()))
                .map(|(_, e)| e)
        })
    }

    /// Whether all that may answer for `name` is served over TLS 1.3 alone:
    /// every site and port of that name, of a suffix of it, or for any
    /// name, on any port. Not where one of them is not: which of them a
    /// connection is for is not known at its handshake, and a request
    /// for a site of TLS 1.3 alone on a connection of TLS 1.2 is refused.
    fn tls13_only(&self, name: Option<&str>) -> bool {
        let matches = |pattern: &HostPattern| match (pattern, name) {
            (HostPattern::Exact(host), Some(name)) => host == name,
            (HostPattern::Wildcard(suffix), Some(name)) => {
                name.len() > suffix.len() && name.ends_with(suffix.as_str())
            }
            (HostPattern::Any, _) => true,
            _ => false,
        };
        let mut matching = (self.tls13.iter()).filter(|(pattern, _)| matches(pattern));
        let first = matching.next();
        first.is_some_and(|(_, only)| *only) && matching.all(|(_, only)| *only)
    }

    fn find(&self, name: Option<&str>) -> Option<&Entry> {
        name.and_then(|name| self.configured(name).or_else(|| self.issued.get(name)))
            .or(self.default.as_ref())
    }

    /// The URL to ask about `name`, if an on-demand site answers for it.
    fn on_demand(&self, name: &str) -> Option<&str> {
        self.on_demand
            .iter()
            .find(|(pattern, _)| match pattern {
                HostPattern::Wildcard(suffix) => {
                    name.len() > suffix.len() && name.ends_with(suffix.as_str())
                }
                HostPattern::Any => true,
                HostPattern::Exact(_) => false,
            })
            .map(|(_, ask)| ask.as_str())
    }
}

#[derive(Debug, Default)]
pub struct CertStore {
    certs: ArcSwap<Certs>,
}

impl ResolvesServerCert for CertStore {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name().map(str::to_ascii_lowercase);
        let certs = self.certs.load();
        // A site served over TLS 1.3 alone has no certificate for a client
        // that cannot speak it, which then fails its handshake. Such a
        // client offers no suite of TLS 1.3: rustls speaks TLS 1.3 with any
        // client that does. One that offers them and asks for TLS 1.2
        // anyway is told so when it asks for something (`speaks_enough`).
        if certs.tls13_only(name.as_deref()) && !offers_tls13(&hello) {
            return None;
        }
        certs.find(name.as_deref()).map(|e| e.key.clone())
    }
}

/// Whether a client offers a cipher suite of TLS 1.3, of which there are
/// only five, numbered 0x1301 to 0x1305.
fn offers_tls13(hello: &ClientHello<'_>) -> bool {
    (hello.cipher_suites().iter()).any(|suite| (0x1301..=0x1305).contains(&u16::from(*suite)))
}

/// Storage keys for the certificate of `host` issued by `ca`.
pub fn cert_keys(ca: &AcmeCa, host: &str) -> (String, String) {
    let dir = format!("certs/{}/{}", ca_name(ca), storage_name(host));
    (format!("{dir}/cert.pem"), format!("{dir}/key.pem"))
}

/// `*.example.com` as a name that storage accepts.
pub fn storage_name(host: &str) -> String {
    host.replace('*', "_wildcard")
}

/// A storage-safe name per authority, so that staging and production
/// certificates never mix.
pub fn ca_name(ca: &AcmeCa) -> String {
    match ca {
        AcmeCa::Production => "letsencrypt-production".into(),
        AcmeCa::Staging => "letsencrypt-staging".into(),
        AcmeCa::Url(url) => url
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect(),
    }
}

/// Builds a servable certificate from PEM data, checking that the key
/// belongs to the certificate.
pub fn certified_key(cert_pem: &[u8], key_pem: &[u8]) -> Result<CertifiedKey, String> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("invalid certificate: {e}"))?;
    if chain.is_empty() {
        return Err("no certificate found".into());
    }
    let key =
        PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| format!("invalid private key: {e}"))?;
    from_der(chain, key)
}

pub fn from_der(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<CertifiedKey, String> {
    let signer = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|e| format!("unsupported private key: {e}"))?;
    let certified = CertifiedKey::new(chain, signer);
    certified
        .keys_match()
        .map_err(|_| "the private key does not belong to the certificate".to_string())?;
    Ok(certified)
}

/// Marks a certificate as ours when someone inspects it.
const SELF_SIGNED_ORG: &str = concat!(env!("CARGO_PKG_NAME"), " self-signed");
/// Long enough that a running proxy never needs to renew it.
const SELF_SIGNED_LIFETIME: time::Duration = time::Duration::days(3650);

fn self_signed(host: &HostPattern) -> Result<CertifiedKey, String> {
    let name = match host {
        HostPattern::Exact(h) => h.clone(),
        HostPattern::Wildcard(s) => format!("*{s}"),
        HostPattern::Any => "localhost".into(),
    };
    let failed = |e: rcgen::Error| format!("cannot generate a self-signed certificate: {e}");
    let mut params = rcgen::CertificateParams::new(vec![name.clone()]).map_err(failed)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, SELF_SIGNED_ORG);
    // Backdated a little for clients whose clocks run behind.
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + SELF_SIGNED_LIFETIME;
    let signing_key = rcgen::KeyPair::generate().map_err(failed)?;
    let cert = params.self_signed(&signing_key).map_err(failed)?;
    let key = PrivatePkcs8KeyDer::from(signing_key.serialize_der());
    from_der(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(key))
}

/// Whether a certificate should be replaced: a third of its lifetime is
/// left, or it cannot be read at all.
fn due(key: &CertifiedKey) -> bool {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let Some(Ok((_, cert))) = key.cert.first().map(|der| X509Certificate::from_der(der)) else {
        return true;
    };
    let (from, to) = (
        cert.validity().not_before.timestamp(),
        cert.validity().not_after.timestamp(),
    );
    time::OffsetDateTime::now_utc().unix_timestamp() >= to - (to - from) / 3
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

impl CertStore {
    /// Makes the store serve exactly the certificates `config` asks for.
    /// Certificates that are still wanted are kept as they are, except
    /// manual ones, which are always read again from disk. On error nothing
    /// changes.
    pub async fn apply(&self, config: &Config, storage: &dyn Storage) -> Result<(), String> {
        let old = self.certs.load_full();
        let mut new = Certs::default();
        let mut manual: HashMap<(&PathBuf, &PathBuf), Arc<CertifiedKey>> = HashMap::new();
        let mut local_ca: Option<LocalCa> = None;

        /// A name as the address of a site names it, for what follows.
        struct Named<'a> {
            host: &'a HostPattern,
        }
        for (host, mode) in config.tls_names() {
            let addr = Named { host };
            let kept = |origins: &[Origin]| {
                old.get(addr.host)
                    .filter(|e| origins.contains(&e.origin))
                    .cloned()
            };
            let entry = match mode {
                // Nothing to serve until a client asks for a name.
                TlsMode::OnDemand { ask } => {
                    new.on_demand.push((addr.host.clone(), ask.clone()));
                    continue;
                }
                TlsMode::Manual { cert, key } => {
                    let loaded = match manual.get(&(cert, key)) {
                        Some(k) => k.clone(),
                        None => {
                            let k = certified_key(&read(cert)?, &read(key)?)
                                .map_err(|e| format!("{}: {e}", cert.display()))?;
                            let k = Arc::new(k);
                            manual.insert((cert, key), k.clone());
                            k
                        }
                    };
                    Entry {
                        key: loaded,
                        origin: Origin::Manual,
                    }
                }
                TlsMode::Internal => match kept(&[Origin::Internal]).filter(|e| !due(&e.key)) {
                    Some(e) => e,
                    None => {
                        let ca = match &mut local_ca {
                            Some(ca) => ca,
                            none => none.insert(LocalCa::load_or_create(storage).await?),
                        };
                        Entry {
                            key: Arc::new(ca.issue(addr.host)?),
                            origin: Origin::Internal,
                        }
                    }
                },
                TlsMode::Auto => match kept(&[Origin::Acme, Origin::Placeholder]) {
                    Some(e) => e,
                    None => match stored(config, addr.host, storage).await {
                        Some(key) => Entry {
                            key: Arc::new(key),
                            origin: Origin::Acme,
                        },
                        None => Entry {
                            key: Arc::new(self_signed(addr.host)?),
                            origin: Origin::Placeholder,
                        },
                    },
                },
            };
            new.insert(addr.host, entry);
        }
        for site in &config.sites {
            for address in site.addresses.iter().filter(|a| a.tls.is_some()) {
                new.tls13.push((address.host.clone(), site.tls13_only));
            }
        }
        // A port that ends TLS takes what the proxy offers.
        let ends_tls = |site: &&crate::config::PortSite| {
            matches!(site.tls, Some(crate::config::PortTls::Ended(_)))
        };
        for site in config.ports.iter().filter(ends_tls) {
            for (.., host) in &site.listens {
                if let Some(host) = host {
                    new.tls13.push((host.clone(), false));
                }
            }
        }
        // Longer suffixes first, and the site for any name last.
        new.on_demand.sort_by_key(|(pattern, _)| match pattern {
            HostPattern::Wildcard(suffix) => std::cmp::Reverse(suffix.len()),
            _ => std::cmp::Reverse(0),
        });
        // What was obtained on demand stays, where a site still wants it.
        for (name, entry) in &old.issued {
            if new.configured(name).is_none() && new.on_demand(name).is_some() {
                new.issued.insert(name.clone(), entry.clone());
            }
        }
        self.certs.store(Arc::new(new));
        Ok(())
    }

    /// Whether any site gets its certificates on demand.
    pub fn has_on_demand(&self) -> bool {
        !self.certs.load().on_demand.is_empty()
    }

    /// The URL to ask whether `name` may get a certificate: `None` if it
    /// has one already, or if no on-demand site answers for it.
    pub fn on_demand(&self, name: &str) -> Option<String> {
        let certs = self.certs.load();
        if certs.configured(name).is_some() || certs.issued.contains_key(name) {
            return None;
        }
        certs.on_demand(name).map(str::to_string)
    }

    /// The names whose on-demand certificates are due for renewal, each
    /// with the URL to ask whether it may still have one.
    pub fn on_demand_due(&self) -> Vec<(String, String)> {
        let certs = self.certs.load();
        let mut names: Vec<_> = certs
            .issued
            .iter()
            .filter(|(_, entry)| due(&entry.key))
            .filter_map(|(name, _)| Some((name.clone(), certs.on_demand(name)?.to_string())))
            .collect();
        names.sort();
        names
    }

    /// Replaces the `tls internal` certificates that are due for renewal.
    pub async fn renew_internal(&self, storage: &dyn Storage) -> Result<(), String> {
        let due: Vec<HostPattern> = {
            let certs = self.certs.load();
            let exact = certs
                .exact
                .iter()
                .map(|(h, e)| (HostPattern::Exact(h.clone()), e));
            let wildcard = certs
                .wildcard
                .iter()
                .map(|(s, e)| (HostPattern::Wildcard(s.clone()), e));
            let default = certs.default.iter().map(|e| (HostPattern::Any, e));
            exact
                .chain(wildcard)
                .chain(default)
                .filter(|(_, e)| e.origin == Origin::Internal && due(&e.key))
                .map(|(host, _)| host)
                .collect()
        };
        if due.is_empty() {
            return Ok(());
        }
        let ca = LocalCa::load_or_create(storage).await?;
        let mut fresh = Vec::new();
        for host in due {
            let entry = Entry {
                key: Arc::new(ca.issue(&host)?),
                origin: Origin::Internal,
            };
            fresh.push((host, entry));
        }
        self.certs.rcu(|certs| {
            let mut next = Certs::clone(certs);
            for (host, entry) in &fresh {
                // Only if the site is still there; a reload may have changed it.
                if next.get(host).is_some_and(|e| e.origin == Origin::Internal) {
                    next.insert(host, entry.clone());
                }
            }
            next
        });
        Ok(())
    }

    /// Every certificate being served: the name it is for, whether it is
    /// the one the site is meant to have (not a stand-in still waiting for
    /// the authority), and when it expires as a Unix time.
    pub fn report(&self) -> Vec<(String, bool, i64)> {
        use x509_parser::prelude::{FromDer, X509Certificate};
        let certs = self.certs.load();
        let exact = certs.exact.iter().map(|(h, e)| (h.clone(), e));
        let wildcard = certs.wildcard.iter().map(|(s, e)| (format!("*{s}"), e));
        let default = certs.default.iter().map(|e| ("*".to_string(), e));
        let mut out: Vec<_> = exact
            .chain(wildcard)
            .chain(default)
            .filter_map(|(host, entry)| {
                let (_, cert) = X509Certificate::from_der(entry.key.cert.first()?).ok()?;
                let expires = cert.validity().not_after.timestamp();
                Some((host, entry.origin != Origin::Placeholder, expires))
            })
            .collect();
        out.sort();
        out
    }

    /// Starts serving a certificate obtained through ACME.
    pub fn set_acme(&self, host: &str, key: CertifiedKey) {
        let entry = Entry {
            key: Arc::new(key),
            origin: Origin::Acme,
        };
        self.certs.rcu(|certs| {
            let mut next = Certs::clone(certs);
            // Only if the host is still configured; a reload may have removed it.
            match host.strip_prefix('*') {
                Some(suffix) => {
                    if let Some(slot) = next.wildcard.iter_mut().find(|(w, _)| w == suffix) {
                        slot.1 = entry.clone();
                    }
                }
                None if next.exact.contains_key(host) => {
                    next.exact.insert(host.to_string(), entry.clone());
                }
                None if next.configured(host).is_none() && next.on_demand(host).is_some() => {
                    next.issued.insert(host.to_string(), entry.clone());
                }
                None => {}
            }
            next
        });
    }
}

/// A previously issued certificate for `host`, if storage has a usable one.
async fn stored(
    config: &Config,
    host: &HostPattern,
    storage: &dyn Storage,
) -> Option<CertifiedKey> {
    let host = &match host {
        HostPattern::Exact(host) => host.clone(),
        HostPattern::Wildcard(suffix) => format!("*{suffix}"),
        HostPattern::Any => return None,
    };
    stored_for(&config.global.acme_ca, host, storage).await
}

/// A certificate in storage for `name` that has not expired yet.
pub async fn stored_unexpired(
    ca: &AcmeCa,
    name: &str,
    storage: &dyn Storage,
) -> Option<CertifiedKey> {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let key = stored_for(ca, name, storage).await?;
    let (_, cert) = X509Certificate::from_der(key.cert.first()?).ok()?;
    cert.validity().is_valid().then_some(key)
}

async fn stored_for(ca: &AcmeCa, host: &str, storage: &dyn Storage) -> Option<CertifiedKey> {
    let (cert_key, key_key) = cert_keys(ca, host);
    let cert = storage.load(&cert_key).await.ok()??;
    let key = storage.load(&key_key).await.ok()??;
    match certified_key(&cert, &key) {
        Ok(k) => Some(k),
        Err(e) => {
            log::warn!("ignoring stored certificate for {host}: {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::storage::FileStorage;

    #[test]
    fn self_signed_names_the_site() {
        use x509_parser::prelude::{FromDer, X509Certificate};
        let key = self_signed(&HostPattern::Exact("internal.test".into())).unwrap();
        let (_, cert) = X509Certificate::from_der(&key.cert[0]).unwrap();
        let subject = cert.subject().to_string();
        assert!(subject.contains("CN=internal.test"), "{subject}");
        assert!(subject.contains("O=porten self-signed"), "{subject}");
        let validity = cert.validity();
        assert!(validity.is_valid());
        let days = (validity.not_after.timestamp() - validity.not_before.timestamp()) / 86400;
        assert_eq!(days, 3650);
    }

    fn pem(name: &str) -> (String, String) {
        let c = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
        (c.cert.pem(), c.signing_key.serialize_pem())
    }

    /// The first certificate of the entry served for `name`, as DER.
    fn served(store: &CertStore, name: Option<&str>) -> Option<Vec<u8>> {
        store
            .certs
            .load()
            .find(name)
            .map(|e| e.key.cert[0].to_vec())
    }

    fn origin(store: &CertStore, name: &str) -> Origin {
        store.certs.load().find(Some(name)).unwrap().origin
    }

    #[test]
    fn rejects_mismatched_key() {
        let (cert, key) = pem("a.test");
        let (_, other_key) = pem("a.test");
        assert!(certified_key(cert.as_bytes(), key.as_bytes()).is_ok());
        assert_eq!(
            certified_key(cert.as_bytes(), other_key.as_bytes()).unwrap_err(),
            "the private key does not belong to the certificate"
        );
        assert_eq!(
            certified_key(b"", key.as_bytes()).unwrap_err(),
            "no certificate found"
        );
        assert!(
            certified_key(cert.as_bytes(), b"junk")
                .unwrap_err()
                .starts_with("invalid private key")
        );
    }

    #[tokio::test]
    async fn serves_by_name_and_keeps_certificates_across_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let storage = FileStorage::new(dir.path().join("data"));
        let (cert, key) = pem("*.wild.test");
        let cert_path = dir.path().join("c.pem");
        let key_path = dir.path().join("k.pem");
        std::fs::write(&cert_path, &cert).unwrap();
        std::fs::write(&key_path, &key).unwrap();

        // A certificate already issued for acme.example.com sits in storage.
        let (issued_cert, issued_key) = pem("stored.example.com");
        let (ck, kk) = cert_keys(&AcmeCa::Production, "stored.example.com");
        storage.store(&ck, issued_cert.as_bytes()).await.unwrap();
        storage.store(&kk, issued_key.as_bytes()).await.unwrap();

        let src = format!(
            "internal.test {{\n tls internal\n file_server\n}}\n\
             *.wild.test {{\n tls {} {}\n file_server\n}}\n\
             stored.example.com, new.example.com {{\n file_server\n}}\n",
            cert_path.display(),
            key_path.display()
        );
        let config = Config::parse(&src).unwrap();
        let store = CertStore::default();
        store.apply(&config, &storage).await.unwrap();

        assert_eq!(origin(&store, "internal.test"), Origin::Internal);
        assert_eq!(origin(&store, "a.wild.test"), Origin::Manual);
        assert_eq!(origin(&store, "stored.example.com"), Origin::Acme);
        assert_eq!(origin(&store, "new.example.com"), Origin::Placeholder);
        assert!(served(&store, Some("unknown.test")).is_none());
        assert!(served(&store, None).is_none());

        // Reloading the same config keeps generated certificates stable.
        let before = served(&store, Some("internal.test"));
        store.apply(&config, &storage).await.unwrap();
        assert_eq!(served(&store, Some("internal.test")), before);

        // An issued certificate replaces the placeholder.
        let (c, k) = pem("new.example.com");
        store.set_acme(
            "new.example.com",
            certified_key(c.as_bytes(), k.as_bytes()).unwrap(),
        );
        assert_eq!(origin(&store, "new.example.com"), Origin::Acme);
        store.set_acme(
            "gone.example.com",
            certified_key(c.as_bytes(), k.as_bytes()).unwrap(),
        );
        assert!(served(&store, Some("gone.example.com")).is_none());

        // A rotated manual certificate is picked up on the next apply.
        let old_manual = served(&store, Some("a.wild.test"));
        let (cert2, key2) = pem("*.wild.test");
        std::fs::write(&cert_path, &cert2).unwrap();
        std::fs::write(&key_path, &key2).unwrap();
        store.apply(&config, &storage).await.unwrap();
        assert_ne!(served(&store, Some("a.wild.test")), old_manual);

        // A broken manual certificate is an error and changes nothing.
        let good = served(&store, Some("a.wild.test"));
        std::fs::write(&key_path, &key).unwrap();
        let err = store.apply(&config, &storage).await.unwrap_err();
        assert!(
            err.ends_with("the private key does not belong to the certificate"),
            "{err}"
        );
        assert_eq!(served(&store, Some("a.wild.test")), good);
    }

    #[test]
    fn due_when_a_third_of_the_lifetime_is_left() {
        let aged = |days_old: i64, days_left: i64| {
            let now = time::OffsetDateTime::now_utc();
            let mut params = rcgen::CertificateParams::new(vec!["a.test".to_string()]).unwrap();
            params.not_before = now - time::Duration::days(days_old);
            params.not_after = now + time::Duration::days(days_left);
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = params.self_signed(&key).unwrap();
            let key = PrivatePkcs8KeyDer::from(key.serialize_der());
            from_der(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(key)).unwrap()
        };
        assert!(!due(&aged(1, 89)));
        assert!(!due(&aged(59, 31)));
        assert!(due(&aged(61, 29)));
        assert!(due(&aged(100, -10)));
    }

    #[tokio::test]
    async fn reports_readiness_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let storage = FileStorage::new(dir.path());
        let config = Config::parse(
            "{\n acme_dns cloudflare t\n}\nlocal.test {\n tls internal\n file_server\n}\n\
             *.example.com, example.com {\n file_server\n}\n",
        )
        .unwrap();
        let store = CertStore::default();
        store.apply(&config, &storage).await.unwrap();
        let ready = |store: &CertStore| -> Vec<(String, bool)> {
            store.report().into_iter().map(|(h, r, _)| (h, r)).collect()
        };
        // Automatic certificates are stand-ins until the authority answers.
        assert_eq!(
            ready(&store),
            [
                ("*.example.com".to_string(), false),
                ("example.com".to_string(), false),
                ("local.test".to_string(), true)
            ]
        );
        for name in ["*.example.com", "example.com"] {
            let (cert, key) = pem(name);
            store.set_acme(
                name,
                certified_key(cert.as_bytes(), key.as_bytes()).unwrap(),
            );
        }
        assert!(ready(&store).iter().all(|(_, ready)| *ready));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!(store.report().iter().all(|(_, _, expires)| *expires > now));
    }

    #[tokio::test]
    async fn default_certificate_for_bare_port() {
        let dir = tempfile::tempdir().unwrap();
        let storage = FileStorage::new(dir.path());
        let config = Config::parse(":8443 {\n tls internal\n file_server\n}\n").unwrap();
        let store = CertStore::default();
        store.apply(&config, &storage).await.unwrap();
        assert!(served(&store, None).is_some());
        assert!(served(&store, Some("anything.test")).is_some());
    }
}
