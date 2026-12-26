//! A certificate authority of our own for `tls internal`: a root
//! certificate, created on first use and kept in storage, that signs a
//! certificate for each such site. Clients that trust the root once trust
//! every site, now and after restarts.

use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;

use super::storage::Storage;
use super::store::from_der;
use crate::config::{APP, HostPattern};

const ROOT_CERT: &str = "local-ca/root.pem";
const ROOT_KEY: &str = "local-ca/root-key.pem";
const ROOT_LIFETIME: time::Duration = time::Duration::days(3650);
/// Short enough for every client to accept, and renewed while running.
pub const LEAF_LIFETIME: time::Duration = time::Duration::days(90);
/// Marks a certificate as ours when someone inspects it.
pub const ORGANIZATION: &str = concat!(env!("CARGO_PKG_NAME"), " local authority");

pub struct LocalCa {
    /// The root certificate, for clients to trust.
    pub root_pem: String,
    issuer: Issuer<'static, KeyPair>,
}

fn failed(e: rcgen::Error) -> String {
    format!("cannot create a certificate: {e}")
}

impl LocalCa {
    /// The authority in storage, created if there is none yet.
    pub async fn load_or_create(storage: &dyn Storage) -> Result<LocalCa, String> {
        let io = |e: std::io::Error| format!("cannot use the local certificate authority: {e}");
        if let Some(ca) = Self::stored(storage).await? {
            return Ok(ca);
        }
        // Replicas sharing the storage must end up with the same root.
        let mut lock = None;
        for _ in 0..50 {
            lock = storage.lock("local-ca").await.map_err(io)?;
            if lock.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let Some(lock) = lock else {
            return Err("the local certificate authority is locked by another process".into());
        };
        let made = Self::create(storage).await;
        lock.release().await;
        made
    }

    /// The authority in storage, if there is one.
    async fn stored(storage: &dyn Storage) -> Result<Option<LocalCa>, String> {
        let io = |e: std::io::Error| format!("cannot use the local certificate authority: {e}");
        let stored = (
            storage.load(ROOT_CERT).await.map_err(io)?,
            storage.load(ROOT_KEY).await.map_err(io)?,
        );
        if let (Some(cert), Some(key)) = stored {
            let unreadable = |what: &str| {
                format!(
                    "the stored local certificate authority is unreadable ({what}); delete the local-ca directory in the storage to start a new one"
                )
            };
            let root_pem = String::from_utf8(cert).map_err(|_| unreadable("certificate"))?;
            let key = String::from_utf8(key).map_err(|_| unreadable("key"))?;
            let key = KeyPair::from_pem(&key).map_err(|_| unreadable("key"))?;
            let issuer =
                Issuer::from_ca_cert_pem(&root_pem, key).map_err(|_| unreadable("certificate"))?;
            return Ok(Some(LocalCa { root_pem, issuer }));
        }
        Ok(None)
    }

    /// Makes a new authority and stores it, unless another process did so
    /// while this one waited for the lock.
    async fn create(storage: &dyn Storage) -> Result<LocalCa, String> {
        let io = |e: std::io::Error| format!("cannot use the local certificate authority: {e}");
        if let Some(ca) = Self::stored(storage).await? {
            return Ok(ca);
        }

        let mut params = CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, format!("{APP} local root"));
        params
            .distinguished_name
            .push(DnType::OrganizationName, ORGANIZATION);
        // It signs site certificates and nothing below it may sign.
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::hours(1);
        params.not_after = now + ROOT_LIFETIME;
        let key = KeyPair::generate().map_err(failed)?;
        let root_pem = params.self_signed(&key).map_err(failed)?.pem();
        // Key first: a root without its key could never sign anything.
        storage
            .store(ROOT_KEY, key.serialize_pem().as_bytes())
            .await
            .map_err(io)?;
        storage
            .store(ROOT_CERT, root_pem.as_bytes())
            .await
            .map_err(io)?;
        log::info!("created a local certificate authority for \"tls internal\" sites");
        Ok(LocalCa {
            root_pem,
            issuer: Issuer::new(params, key),
        })
    }

    /// A certificate for `host`, signed by the root.
    pub fn issue(&self, host: &HostPattern) -> Result<CertifiedKey, String> {
        let name = match host {
            HostPattern::Exact(h) => h.clone(),
            HostPattern::Wildcard(s) => format!("*{s}"),
            HostPattern::Any => "localhost".into(),
        };
        let mut params = CertificateParams::new(vec![name.clone()]).map_err(failed)?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        params
            .distinguished_name
            .push(DnType::OrganizationName, ORGANIZATION);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        // Backdated a little for clients whose clocks run behind.
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::hours(1);
        params.not_after = now + LEAF_LIFETIME;
        let key = KeyPair::generate().map_err(failed)?;
        let cert = params.signed_by(&key, &self.issuer).map_err(failed)?;
        let key = PrivatePkcs8KeyDer::from(key.serialize_der());
        from_der(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(key))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

    use super::*;
    use crate::tls::storage::FileStorage;

    /// Whether a client that trusts only `root_pem` accepts `key` for `name`.
    fn trusted(root_pem: &str, key: &CertifiedKey, name: &str) -> bool {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(root_pem.as_bytes()).unwrap())
            .unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
        let name = ServerName::try_from(name.to_string()).unwrap();
        verifier
            .verify_server_cert(&key.cert[0], &[], &name, &[], UnixTime::now())
            .is_ok()
    }

    #[tokio::test]
    async fn signs_site_certificates_with_a_lasting_root() {
        let dir = tempfile::tempdir().unwrap();
        let storage = FileStorage::new(dir.path());
        let ca = LocalCa::load_or_create(&storage).await.unwrap();
        let site = ca
            .issue(&HostPattern::Exact("app.internal".into()))
            .unwrap();
        assert!(trusted(&ca.root_pem, &site, "app.internal"));
        assert!(!trusted(&ca.root_pem, &site, "other.internal"));
        let wild = ca
            .issue(&HostPattern::Wildcard(".lab.internal".into()))
            .unwrap();
        assert!(trusted(&ca.root_pem, &wild, "x.lab.internal"));
        let ip = ca.issue(&HostPattern::Exact("192.0.2.7".into())).unwrap();
        assert!(trusted(&ca.root_pem, &ip, "192.0.2.7"));

        // The same root after a restart, so clients keep trusting the sites.
        let again = LocalCa::load_or_create(&storage).await.unwrap();
        assert_eq!(again.root_pem, ca.root_pem);
        let later = again
            .issue(&HostPattern::Exact("app.internal".into()))
            .unwrap();
        assert!(trusted(&ca.root_pem, &later, "app.internal"));

        // Another authority's certificates are not trusted.
        let other_dir = tempfile::tempdir().unwrap();
        let other = LocalCa::load_or_create(&FileStorage::new(other_dir.path()))
            .await
            .unwrap();
        let foreign = other
            .issue(&HostPattern::Exact("app.internal".into()))
            .unwrap();
        assert!(!trusted(&ca.root_pem, &foreign, "app.internal"));

        std::fs::write(dir.path().join("local-ca/root-key.pem"), "junk").unwrap();
        let Err(e) = LocalCa::load_or_create(&storage).await else {
            panic!("a broken key must not be replaced silently")
        };
        assert!(e.contains("unreadable (key)"), "{e}");
    }
}
