//! What the proxy's TLS offers clients: which versions, cipher suites and
//! key exchanges, as `tls_protocols`, `tls_ciphers` and `tls_curves` say.
//! Everything rustls has is strong; these are for a policy that names what
//! may be used, such as one that wants TLS 1.3 alone.

use std::sync::Arc;

use rustls::SupportedCipherSuite;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};

/// The suites by the names IANA gives them, which OpenSSL's are not: of
/// TLS 1.3, then of TLS 1.2.
pub const SUITES: [&str; 9] = [
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
];

/// The key exchanges by the names they are known by.
pub const CURVES: [&str; 3] = ["x25519", "secp256r1", "secp384r1"];

/// The suite IANA names so, as it is written in any case.
pub fn suite(name: &str) -> Option<SupportedCipherSuite> {
    let name = name.to_ascii_uppercase();
    // rustls writes TLS 1.3's suites as `TLS13_...`.
    let ours = |suite: &SupportedCipherSuite| {
        let written = suite.suite().as_str().unwrap_or_default();
        written == name || written.strip_prefix("TLS13_") == name.strip_prefix("TLS_")
    };
    let found = rustls::crypto::ring::default_provider()
        .cipher_suites
        .into_iter()
        .find(ours)?;
    // Only what is listed: what rustls may add is looked at first.
    SUITES.contains(&name.as_str()).then_some(found)
}

/// Whether the suite is one of TLS 1.3.
pub fn of_tls13(suite: &SupportedCipherSuite) -> bool {
    matches!(suite, SupportedCipherSuite::Tls13(_))
}

/// The key exchange of that name, as it is written in any case.
pub fn curve(name: &str) -> Option<&'static dyn SupportedKxGroup> {
    let name = name.to_ascii_lowercase();
    if !CURVES.contains(&name.as_str()) {
        return None;
    }
    rustls::crypto::ring::default_provider()
        .kx_groups
        .into_iter()
        .find(|group| {
            (group.name().as_str()).is_some_and(|written| written.eq_ignore_ascii_case(&name))
        })
}

/// What the TLS listeners offer: rustls's own, but for the suites and
/// key exchanges that `ciphers` and `curves` name where they name any. The
/// names are those the config has taken.
pub fn provider(ciphers: &[String], curves: &[String]) -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    if !ciphers.is_empty() {
        let named: Vec<_> = ciphers.iter().filter_map(|name| suite(name)).collect();
        provider
            .cipher_suites
            .retain(|suite| named.iter().any(|n| n.suite() == suite.suite()));
    }
    if !curves.is_empty() {
        let named: Vec<_> = curves.iter().filter_map(|name| curve(name)).collect();
        provider
            .kx_groups
            .retain(|group| named.iter().any(|n| n.name() == group.name()));
    }
    Arc::new(provider)
}

/// What HTTP/3 offers: the TLS 1.3 suites of `provider`, and always
/// TLS_AES_128_GCM_SHA256, which QUIC's first packets are sealed with
/// whatever is agreed (RFC 9001), and without which a QUIC endpoint is not
/// one.
pub fn for_quic(provider: &CryptoProvider) -> Arc<CryptoProvider> {
    let mut quic = provider.clone();
    quic.cipher_suites.retain(of_tls13);
    let first = suite("TLS_AES_128_GCM_SHA256").expect("rustls has it");
    if !quic
        .cipher_suites
        .iter()
        .any(|s| s.suite() == first.suite())
    {
        quic.cipher_suites.push(first);
    }
    Arc::new(quic)
}

/// What this process offers, as its config said when it started: TLS's
/// settings are fixed then, as its listeners are.
static OFFERED: std::sync::OnceLock<Offered> = std::sync::OnceLock::new();

/// The suites and key exchanges offered, and the versions.
#[derive(Clone)]
pub struct Offered {
    pub provider: Arc<CryptoProvider>,
    pub tls12: bool,
    pub tls13: bool,
}

impl Offered {
    /// The versions, for a rustls builder.
    pub fn versions(&self) -> Vec<&'static rustls::SupportedProtocolVersion> {
        [
            (self.tls12, &rustls::version::TLS12),
            (self.tls13, &rustls::version::TLS13),
        ]
        .into_iter()
        .filter_map(|(on, version)| on.then_some(version))
        .collect()
    }
}

/// Sets what is offered, from the config the process starts with.
pub fn offer(global: &crate::config::Global) {
    let _ = OFFERED.set(Offered {
        provider: provider(&global.tls_ciphers, &global.tls_curves),
        tls12: global.tls12,
        tls13: global.tls13,
    });
}

/// What is offered: all that rustls has, where nothing was set.
pub fn offered() -> Offered {
    OFFERED
        .get_or_init(|| Offered {
            provider: provider(&[], &[]),
            tls12: true,
            tls13: true,
        })
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suites_and_curves_are_found_by_their_names() {
        for name in SUITES {
            assert!(suite(name).is_some(), "{name}");
            assert!(suite(&name.to_ascii_lowercase()).is_some(), "{name}");
        }
        assert!(suite("TLS13_AES_128_GCM_SHA256").is_none());
        assert!(suite("ECDHE-RSA-AES128-GCM-SHA256").is_none());
        assert!(of_tls13(&suite("tls_aes_256_gcm_sha384").unwrap()));
        assert!(!of_tls13(
            &suite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256").unwrap()
        ));
        for name in CURVES {
            assert!(curve(name).is_some(), "{name}");
        }
        assert!(curve("X25519").is_some());
        assert!(curve("secp521r1").is_none());

        let all = provider(&[], &[]);
        assert_eq!(all.cipher_suites.len(), SUITES.len());
        let some = provider(
            &[
                "TLS_AES_256_GCM_SHA384".into(),
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".into(),
            ],
            &["x25519".into()],
        );
        assert_eq!(some.cipher_suites.len(), 2);
        assert_eq!(some.kx_groups.len(), 1);
        let quic = for_quic(&some);
        let names: Vec<_> = (quic.cipher_suites.iter())
            .map(|s| s.suite().as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            ["TLS13_AES_256_GCM_SHA384", "TLS13_AES_128_GCM_SHA256"]
        );
    }
}
