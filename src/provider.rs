//! Where configuration comes from. The proxy only needs something that can
//! produce a [`Config`] and say when it may have changed, so a Proxyfile is
//! one source among possible others (such as a Kubernetes controller).

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;

use crate::config::source::Source;
use crate::config::{Config, TlsMode};

const POLL_INTERVAL: Duration = Duration::from_secs(2);

#[async_trait]
pub trait ConfigProvider: Send + Sync {
    /// Produces the current configuration. Errors are ready to show to a user.
    async fn load(&self) -> Result<Config, String>;
    /// Completes when the configuration may have changed. A provider that
    /// cannot tell never completes.
    async fn changed(&self);
    /// The text that the last successful `load` read.
    fn source(&self) -> String;
}

/// Reads a Proxyfile. With `watch`, it also notices changes to the file and
/// to the certificate files it names.
pub struct FileProvider {
    path: PathBuf,
    watch: bool,
    watched: Mutex<Watched>,
}

#[derive(Default)]
struct Watched {
    /// Certificate and key files named by the last loaded config.
    extra: Vec<PathBuf>,
    fingerprint: u64,
    /// The config as it was read, imports included.
    text: String,
}

impl FileProvider {
    pub fn new(path: PathBuf, watch: bool) -> Self {
        Self {
            path,
            watch,
            watched: Mutex::default(),
        }
    }

    /// Hashes file contents rather than timestamps: a Kubernetes ConfigMap
    /// update swaps a symlink, and the new target may have any mtime.
    ///
    /// The config is hashed with its imports resolved, which also notices a
    /// new file that an import pattern now matches.
    fn fingerprint(&self, extra: &[PathBuf]) -> u64 {
        let mut hasher = DefaultHasher::new();
        Source::read(&self.path).map(|s| s.text).hash(&mut hasher);
        for path in extra {
            std::fs::read(path).ok().hash(&mut hasher);
        }
        hasher.finish()
    }
}

#[async_trait]
impl ConfigProvider for FileProvider {
    async fn load(&self) -> Result<Config, String> {
        let source = Source::read(&self.path)?;
        let config = source.parse()?;

        let mut extra = Vec::new();
        for addr in config.sites.iter().flat_map(|s| &s.addresses) {
            if let Some(TlsMode::Manual { cert, key }) = &addr.tls {
                extra.extend([cert.clone(), key.clone()]);
            }
        }
        // And the files that clients' certificates are held to: a list of
        // those taken back is replaced every so often.
        for rule in config.sites.iter().flat_map(|s| &s.client_certs) {
            extra.extend(rule.authorities.iter().chain(&rule.revoked).cloned());
        }
        // And those of the upstreams' tls blocks: the certificate that the
        // proxy shows them is renewed in place, as an authority may be.
        for route in config.sites.iter().flat_map(|s| &s.routes) {
            if let crate::config::Handler::Proxy(proxy) = &route.handler
                && let Some(tls) = proxy.tls.as_deref()
            {
                extra.extend(tls.ca.iter().cloned());
                if let Some((cert, key)) = &tls.client_cert {
                    extra.extend([cert.clone(), key.clone()]);
                }
            }
        }
        extra.sort();
        extra.dedup();
        let fingerprint = self.fingerprint(&extra);
        *self.watched.lock().unwrap() = Watched {
            extra,
            fingerprint,
            text: source.text,
        };
        Ok(config)
    }

    fn source(&self) -> String {
        self.watched.lock().unwrap().text.clone()
    }

    async fn changed(&self) {
        if !self.watch {
            return std::future::pending().await;
        }
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            let extra = self.watched.lock().unwrap().extra.clone();
            let now = self.fingerprint(&extra);
            let mut watched = self.watched.lock().unwrap();
            if watched.fingerprint != now {
                // Remember it even if the new content turns out to be
                // invalid, so a bad file is reported once, not every poll.
                watched.fingerprint = now;
                return;
            }
        }
    }
}
