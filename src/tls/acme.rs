//! Automatic certificates: obtains and renews them from an ACME authority
//! (Let's Encrypt by default), proving control of each name over HTTP
//! (the HTTP-01 challenge) or, with `acme_dns`, through DNS (DNS-01).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use porten_base::server::ShutdownWatch;
use porten_base::services::background::BackgroundService;
use x509_parser::prelude::{FromDer, X509Certificate};

use super::dns;
use super::on_demand;
use super::storage::{Lock, Storage};
use super::store::{ca_name, cert_keys, certified_key, storage_name};
use crate::config::{AcmeCa, Global};
use crate::state::State;

/// How often every certificate is looked at again.
const CHECK_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);
const FIRST_RETRY: Duration = Duration::from_secs(60);
const MAX_RETRY: Duration = Duration::from_secs(6 * 60 * 60);
/// How long the authority gets to validate the challenge.
const ORDER_TIMEOUT: Duration = Duration::from_secs(90);
/// How long the provider gets to put up a record, and to remove one.
const PUBLISH: Duration = Duration::from_secs(120);
const REMOVE: Duration = Duration::from_secs(120);
/// Where each DNS record put up for a challenge is noted until it is
/// removed, from before it is put up: one that could not be removed as
/// its order ended, whose order the proxy stopped in the middle of, or
/// that the provider put up as it failed to say so, is removed by a later
/// round (`clean_up`).
const RECORDS: &str = "dns-records";
/// How old a note is before a round removes its record: older than any
/// order runs (each of its steps has a time limit, and all of them come to
/// less than the time after which its lock goes stale), so that no order
/// still needs it, whatever the locks say.
const LEFT_AFTER: Duration = Duration::from_secs(60 * 60);
/// How long a record that cannot be removed is tried again, before it is
/// left to the user: one that is gone already, or that the provider's
/// settings no longer reach.
const GIVE_UP: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// How often at most a round looks for records left up.
const CLEAN_EVERY: Duration = Duration::from_secs(5 * 60);

/// What an order published to answer its challenges, to be taken down
/// when the order ends either way.
enum Published {
    Token(String),
    /// A DNS record: what is noted of it, and where.
    Record {
        note: Noted,
        noted: String,
    },
}

/// What is noted of a DNS record that is up, or may be (`RECORDS`).
/// `record` is always written, as replicas from before the rest read a
/// note by it alone, and delete one that they cannot read.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Noted {
    provider: String,
    name: String,
    /// What the provider said of the record that it put up last; empty
    /// where it has said nothing yet.
    #[serde(default)]
    record: String,
    /// What it said of those that it put up before, of the same value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    earlier: Vec<String>,
    /// What it holds; `None` in a note from before this was noted.
    #[serde(default)]
    value: Option<String>,
    /// Whether one may be up that the provider did not say: a `publish`
    /// of the value failed, or has not answered yet. Each record that
    /// holds the value is then to be removed.
    #[serde(default)]
    unsure: bool,
    /// When it was put up, in seconds since 1970.
    #[serde(default)]
    at: u64,
}

impl Noted {
    /// What the provider said of the records that it put up.
    fn said(&self) -> impl Iterator<Item = &String> {
        (std::iter::once(&self.record).filter(|record| !record.is_empty())).chain(&self.earlier)
    }
}

/// Seconds since 1970.
fn now_secs() -> u64 {
    (SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)).map_or(0, |since| since.as_secs())
}

/// Where a record is noted: one key for each name and value, the same each
/// time, as an authority may give the same challenge again.
fn noted_key(provider: &str, name: &str, value: &str) -> String {
    let said = format!("{provider} {name} {value}");
    let digest = ring::digest::digest(&ring::digest::SHA256, said.as_bytes());
    let hex: String = digest.as_ref()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{RECORDS}/{hex}")
}

/// The lock that one order at a time holds to put a record up in a
/// provider's `slot` (`DnsProvider::slot`) and take it down: a wildcard
/// and its domain have theirs at the same name, and so have all names
/// whose challenge is delegated to one, and those a provider keeps one
/// value for.
fn record_lock(slot: &str) -> String {
    let safe: String = (slot.chars())
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() || "-_.".contains(c) => c,
            _ => '_',
        })
        .collect();
    format!("dns-{safe}")
}

/// The locks that an order for `host` holds: the host's own, and where a
/// DNS record answers its challenge, that of the record's slot. `None`
/// where another holds either.
async fn order_locks(
    storage: &dyn Storage,
    host: &str,
    dns: Option<&crate::config::Dns>,
) -> Result<Option<Vec<Box<dyn Lock>>>, String> {
    let lock = |name: String| async move { storage.lock(&name).await.map_err(|e| e.to_string()) };
    let Some(own) = lock(format!("issue-{}", storage_name(host))).await? else {
        return Ok(None);
    };
    let mut held = vec![own];
    if let Some(dns) = dns {
        let slot = dns.provider.slot(&dns.record_name(host));
        match lock(record_lock(&slot)).await {
            Ok(Some(record)) => held.push(record),
            taken => {
                release(held).await;
                return taken.map(|_| None);
            }
        }
    }
    Ok(Some(held))
}

/// Gives locks back, the last taken first.
async fn release(held: Vec<Box<dyn Lock>>) {
    for lock in held.into_iter().rev() {
        lock.release().await;
    }
}

/// Puts up the record `name` holding `value` for an order, noted first:
/// a record that the provider puts up as `publish` fails, or after it is
/// given up on, is found by its value by a later round. A note of the same
/// value from before, as an authority gives a challenge again, is taken
/// over with what it says is up.
async fn put_up(
    storage: &dyn Storage,
    dns: &crate::config::Dns,
    name: &str,
    value: &str,
    published: &mut Vec<Published>,
) -> Result<(), String> {
    let noted = noted_key(&dns.name, name, value);
    let before = storage.load(&noted).await.map_err(|e| e.to_string())?;
    let before = before.and_then(|note| serde_json::from_slice::<Noted>(&note).ok());
    let mut note = Noted {
        provider: dns.name.clone(),
        name: name.to_string(),
        record: String::new(),
        earlier: before.iter().flat_map(Noted::said).cloned().collect(),
        value: Some(value.to_string()),
        unsure: true,
        at: now_secs(),
    };
    let stored = serde_json::to_vec(&note).map_err(|e| e.to_string())?;
    storage
        .store(&noted, &stored)
        .await
        .map_err(|e| e.to_string())?;
    let publish = dns.provider.publish(name, value);
    let record = (tokio::time::timeout(PUBLISH, publish).await).map_err(|_| {
        format!(
            "{} did not put up the DNS record in {}",
            dns.name,
            humantime::format_duration(PUBLISH)
        )
    })??;
    note.earlier.retain(|earlier| *earlier != record);
    note.record = record;
    note.unsure = before.is_some_and(|before| before.unsure);
    published.push(Published::Record {
        note: note.clone(),
        noted: noted.clone(),
    });
    let stored = serde_json::to_vec(&note).map_err(|e| e.to_string())?;
    storage
        .store(&noted, &stored)
        .await
        .map_err(|e| e.to_string())
}

/// Takes down what an order published, as it ends either way.
async fn take_down(
    storage: &dyn Storage,
    dns: Option<&crate::config::Dns>,
    published: Vec<Published>,
) {
    for item in published {
        match (item, dns) {
            (Published::Token(token), _) => {
                let _ = storage.delete(&challenge_key(&token)).await;
            }
            (Published::Record { note, noted }, Some(dns)) => {
                remove_record(storage, dns, &note, &noted, Duration::ZERO).await;
            }
            (Published::Record { .. }, None) => {}
        }
    }
}

/// Removes the records of a note, and the note where they are gone: each
/// that holds its value where one may be up that the provider did not
/// say, and those it said. What is not gone stays noted, to be tried again,
/// until it has been up for `GIVE_UP`: then it is left to the user, and
/// said. Where nothing was said of a record it may never have been put up,
/// and a failure to look for it is said only then.
async fn remove_record(
    storage: &dyn Storage,
    dns: &crate::config::Dns,
    note: &Noted,
    noted: &str,
    up_for: Duration,
) {
    let name = &note.name;
    // Whether all is gone: not where one may be up that the provider
    // cannot look for.
    let asked = async {
        if let (true, Some(value)) = (note.unsure, &note.value)
            && let Some(removed) = dns.provider.remove_value(name, value).await
        {
            return removed.map(|()| true);
        }
        // Each, also after one that fails.
        let mut failed = None;
        for record in note.said() {
            if let Err(e) = dns.provider.remove(record).await {
                failed.get_or_insert(e);
            }
        }
        failed.map_or(Ok(!note.unsure), Err)
    };
    let why = match tokio::time::timeout(REMOVE, asked).await {
        Ok(Ok(gone)) => {
            if !gone {
                log::warn!(
                    "{} may have put up a DNS record at {name} without saying so, and cannot look for it: it is left for you to check",
                    dns.name
                );
            }
            if let Err(e) = storage.delete(noted).await {
                log::warn!("the note of the DNS record {name} could not be deleted: {e}");
            }
            return;
        }
        Ok(Err(e)) => e,
        Err(_) => format!("no answer in {}", humantime::format_duration(REMOVE)),
    };
    let surely = note.said().next().is_some();
    match up_for < GIVE_UP {
        true if surely => {
            log::warn!(
                "the DNS record {name} could not be removed: {why}; it is tried again later"
            );
        }
        true => log::debug!("the DNS records at {name} could not be looked for: {why}"),
        false if surely => {
            log::warn!(
                "the DNS record {name} could not be removed for a week, and is left for you to remove: {why}"
            );
            let _ = storage.delete(noted).await;
        }
        false => {
            log::warn!(
                "the DNS records at {name} that may have been put up could not be looked for in a week, and are left for you to check: {why}"
            );
            let _ = storage.delete(noted).await;
        }
    }
}

pub const CHALLENGE_PATH: &str = "/.well-known/acme-challenge/";

/// Removes the DNS records that orders put up and did not take down, as
/// they could not or the proxy stopped first: those noted `LEFT_AFTER`
/// ago, under the lock of their slot, so that an order that is putting up
/// another record there now is not undone. One put up with another
/// provider than the one the config has now cannot be, and is said.
async fn clean_up(storage: &dyn Storage, dns: &crate::config::Dns, now: u64) {
    let noted = match storage.list(RECORDS).await {
        Ok(noted) => noted,
        Err(e) => {
            log::warn!("cannot read which DNS records are still up: {e}");
            return;
        }
    };
    for (key, value) in noted {
        let key = format!("{RECORDS}/{key}");
        let Ok(note) = serde_json::from_slice::<Noted>(&value) else {
            let _ = storage.delete(&key).await;
            continue;
        };
        // An order may still be at work on a young one, on this replica or
        // another, with a provider that this one no longer names.
        let up_for = Duration::from_secs(now.saturating_sub(note.at));
        if up_for < LEFT_AFTER {
            continue;
        }
        if note.provider != dns.name {
            log::warn!(
                "the DNS record {} was put up with {}, which acme_dns no longer names: it is left for you to remove",
                note.name,
                note.provider
            );
            let _ = storage.delete(&key).await;
            continue;
        }
        let lock = storage
            .lock(&record_lock(&dns.provider.slot(&note.name)))
            .await;
        let Ok(Some(held)) = lock else {
            continue;
        };
        remove_record(storage, dns, &note, &key, up_for).await;
        held.release().await;
    }
}

/// The DNS provider that answers the challenges for a name, where one does:
/// not for a name served on demand, which is validated over HTTP.
fn dns_for(global: &Global, on_demand: bool) -> Option<&crate::config::Dns> {
    global.acme_dns.as_ref().filter(|_| !on_demand)
}

/// The response to an HTTP-01 challenge request, if the token is one of ours.
pub async fn challenge_response(storage: &dyn Storage, path: &str) -> Option<Vec<u8>> {
    let token = path.strip_prefix(CHALLENGE_PATH)?;
    // Anyone may ask this of any site, before any limit applies, so
    // nothing is looked up for what no authority would send. A token is a
    // word in the URL-safe base64 alphabet (RFC 8555, 8.1). One with a `/`
    // in it would be looked for in a place of its own in the storage: a
    // call to the Kubernetes API for every such request, with every other
    // use of the storage waiting behind it.
    let word = (1..=256).contains(&token.len())
        && (token.bytes()).all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !word {
        return None;
    }
    storage.load(&challenge_key(token)).await.ok()?
}

fn challenge_key(token: &str) -> String {
    format!("challenges/{token}")
}

fn directory_url(ca: &AcmeCa) -> String {
    match ca {
        AcmeCa::Production => LetsEncrypt::Production.url().to_string(),
        AcmeCa::Staging => LetsEncrypt::Staging.url().to_string(),
        AcmeCa::Url(url) => url.clone(),
    }
}

/// When the certificate should be replaced: once a third of its lifetime is
/// left, which works for 90-day and short-lived certificates alike.
fn renew_at(cert_pem: &[u8]) -> Result<SystemTime, String> {
    let key = rustls::pki_types::pem::PemObject::pem_slice_iter(cert_pem)
        .next()
        .ok_or("no certificate found")?
        .map_err(|e| format!("invalid certificate: {e}"))?;
    let der: rustls::pki_types::CertificateDer = key;
    let (_, cert) =
        X509Certificate::from_der(&der).map_err(|e| format!("invalid certificate: {e}"))?;
    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    let renew = not_after - (not_after - not_before) / 3;
    Ok(SystemTime::UNIX_EPOCH + Duration::from_secs(renew.max(0) as u64))
}

pub enum Outcome {
    /// A valid certificate is in place.
    Current,
    /// Another process holds the lock; look again shortly.
    Busy,
}

pub struct Acme {
    pub state: Arc<State>,
}

impl Acme {
    async fn account(&self, global: &Global) -> Result<Account, String> {
        let storage = self.state.storage.as_ref();
        let builder = || {
            match &global.acme_ca_root {
                Some(root) => Account::builder_with_root(root),
                None => Account::builder(),
            }
            .map_err(|e| format!("cannot set up the ACME client: {e}"))
        };

        let key = format!("acme/{}/account.json", ca_name(&global.acme_ca));
        if let Some(saved) = storage.load(&key).await.map_err(|e| e.to_string())? {
            let credentials: AccountCredentials = serde_json::from_slice(&saved)
                .map_err(|e| format!("stored ACME account is unreadable: {e}"))?;
            return builder()?
                .from_credentials(credentials)
                .await
                .map_err(|e| format!("cannot load the ACME account: {e}"));
        }

        let contact = global.email.as_ref().map(|e| format!("mailto:{e}"));
        let contact: Vec<&str> = contact.iter().map(String::as_str).collect();
        let (account, credentials) = builder()?
            .create(
                &NewAccount {
                    contact: &contact,
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                directory_url(&global.acme_ca),
                None,
            )
            .await
            .map_err(|e| format!("cannot create an ACME account: {e}"))?;
        let saved = serde_json::to_vec(&credentials).map_err(|e| e.to_string())?;
        storage
            .store(&key, &saved)
            .await
            .map_err(|e| e.to_string())?;
        log::info!(
            "created an ACME account at {}",
            directory_url(&global.acme_ca)
        );
        Ok(account)
    }

    /// Makes sure `host` has a certificate that is not due for renewal. A
    /// name served on demand is always validated over HTTP: it is usually
    /// someone else's domain, whose DNS we cannot change.
    pub async fn ensure(
        &self,
        global: &Global,
        host: &str,
        on_demand: bool,
    ) -> Result<Outcome, String> {
        let storage = self.state.storage.as_ref();
        let (cert_key, key_key) = cert_keys(&global.acme_ca, host);
        let load = |key: String| async move { storage.load(&key).await.map_err(|e| e.to_string()) };

        if let (Some(cert), Some(key)) =
            (load(cert_key.clone()).await?, load(key_key.clone()).await?)
            && let Ok(certified) = certified_key(&cert, &key)
            && renew_at(&cert).is_ok_and(|at| SystemTime::now() < at)
        {
            // Covers a certificate another replica obtained since we started.
            self.state.certs.set_acme(host, certified);
            return Ok(Outcome::Current);
        }

        let Some(held) = order_locks(storage, host, dns_for(global, on_demand)).await? else {
            return Ok(Outcome::Busy);
        };
        let obtained = self.obtain(global, host, on_demand).await;
        release(held).await;
        obtained.map(|()| Outcome::Current)
    }

    /// Orders a certificate for `host`, stores it and starts serving it.
    async fn obtain(&self, global: &Global, host: &str, on_demand: bool) -> Result<(), String> {
        let storage = self.state.storage.as_ref();
        let (cert_key, key_key) = cert_keys(&global.acme_ca, host);
        log::info!("obtaining a certificate for {host}");
        let account = self.account(global).await?;
        let dns = dns_for(global, on_demand);
        let mut published = Vec::new();
        let issued = self.order(&account, host, dns, &mut published).await;
        take_down(storage, dns, published).await;
        let (cert_pem, key_pem) = issued?;

        let certified = certified_key(cert_pem.as_bytes(), key_pem.as_bytes())?;
        // Key first: a certificate without its key would be useless.
        storage
            .store(&key_key, key_pem.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        storage
            .store(&cert_key, cert_pem.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        self.state.certs.set_acme(host, certified);
        log::info!("certificate for {host} is ready");
        Ok(())
    }

    /// Runs one ACME order. Returns the certificate chain and private key as
    /// PEM. What it publishes for the challenges is appended to `published`.
    async fn order(
        &self,
        account: &Account,
        host: &str,
        dns: Option<&crate::config::Dns>,
        published: &mut Vec<Published>,
    ) -> Result<(String, String), String> {
        let storage = self.state.storage.as_ref();
        let fail = |what: &str, e: instant_acme::Error| format!("{what}: {e}");

        let identifiers = [Identifier::Dns(host.to_string())];
        let mut order = account
            .new_order(&NewOrder::new(&identifiers))
            .await
            .map_err(|e| fail("cannot create the order", e))?;

        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authz = result.map_err(|e| fail("cannot read the authorization", e))?;
            match authz.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                other => return Err(format!("authorization is {other:?}")),
            }
            let mut challenge = match dns {
                Some(dns) => {
                    let challenge = authz
                        .challenge(ChallengeType::Dns01)
                        .ok_or("the authority offers no DNS-01 challenge")?;
                    let value = challenge.key_authorization().dns_value();
                    put_up(storage, dns, &dns.record_name(host), &value, published).await?;
                    // Where the authority looks: at the challenge's own
                    // name, which leads to a delegated one.
                    let resolvers = match dns.resolvers.is_empty() {
                        true => dns::lookup::system_resolvers(),
                        false => dns.resolvers.clone(),
                    };
                    (dns::lookup::Propagation::new(resolvers))
                        .wait(&dns::challenge_name(host), &value)
                        .await?;
                    challenge
                }
                None => {
                    let challenge = authz
                        .challenge(ChallengeType::Http01)
                        .ok_or("the authority offers no HTTP-01 challenge")?;
                    let token = challenge.token.clone();
                    storage
                        .store(
                            &challenge_key(&token),
                            challenge.key_authorization().as_str().as_bytes(),
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    published.push(Published::Token(token));
                    challenge
                }
            };
            challenge
                .set_ready()
                .await
                .map_err(|e| fail("cannot start the challenge", e))?;
        }

        let retry = RetryPolicy::new().timeout(ORDER_TIMEOUT);
        let status = order
            .poll_ready(&retry)
            .await
            .map_err(|e| fail("validation did not finish", e))?;
        if status != OrderStatus::Ready {
            let hint = match dns {
                Some(dns) if dns.delegated_to.is_some() => format!(
                    "is {} a CNAME to {}, and {} the DNS provider that answers for that?",
                    dns::challenge_name(host),
                    dns.record_name(host),
                    dns.name,
                ),
                Some(dns) => format!(
                    "is {} the DNS provider that answers for {}?",
                    dns.name,
                    dns::challenge_name(host)
                ),
                None => format!("is port 80 of {host} reachable from the internet?"),
            };
            return Err(format!("validation failed (order is {status:?}); {hint}"));
        }
        let key_pem = order
            .finalize()
            .await
            .map_err(|e| fail("cannot finalize the order", e))?;
        let cert_pem = order
            .poll_certificate(&retry)
            .await
            .map_err(|e| fail("cannot download the certificate", e))?;
        Ok((cert_pem, key_pem))
    }
}

#[async_trait]
impl BackgroundService for Acme {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        // Per host: when to try again, and the delay that led there.
        let mut retries: HashMap<String, (Instant, Duration)> = HashMap::new();
        // How certificates are obtained, as the config last had it.
        let mut way = None;
        // When records left up were last looked for.
        let mut cleaned = None;
        loop {
            let runtime = self.state.runtime.load_full();
            let global = &runtime.config.global;
            // A reload may have fixed what made hosts fail: another
            // authority, account or DNS provider. Then every host is tried
            // again now instead of after its delay. Any other reload leaves
            // the delays alone, and only hosts that are new are tried at
            // once: where sites come from a cluster, a pod that comes or
            // goes is a reload, and whoever can make one flap could
            // otherwise have every failing host asked for again each time,
            // until the authority takes no more orders from this account.
            let now = Some((
                global.email.clone(),
                global.acme_ca.clone(),
                global.acme_ca_root.clone(),
                global.acme_dns.clone(),
            ));
            if way.is_some() && way != now {
                retries.clear();
            }
            way = now;
            // Records left up by orders that did not end well.
            if let Some(dns) = &global.acme_dns
                && cleaned.is_none_or(|at: Instant| at.elapsed() >= CLEAN_EVERY)
            {
                cleaned = Some(Instant::now());
                tokio::select! {
                    _ = shutdown.changed() => return,
                    () = clean_up(self.state.storage.as_ref(), dns, now_secs()) => {}
                }
            }
            let storage = self.state.storage.as_ref();
            if let Err(e) = self.state.certs.renew_internal(storage).await {
                log::error!("cannot renew the \"tls internal\" certificates: {e}");
            }
            // Each with the URL to ask first, for a name served on demand.
            let mut hosts: Vec<(String, Option<String>)> = runtime
                .config
                .acme_hosts()
                .into_iter()
                .map(|host| (host, None))
                .collect();
            let due = self.state.certs.on_demand_due();
            hosts.extend(due.into_iter().map(|(name, ask)| (name, Some(ask))));
            retries.retain(|host, _| hosts.iter().any(|(h, _)| h == host));
            let mut wait = CHECK_INTERVAL;

            for (host, ask) in &hosts {
                if let Some((at, _)) = retries.get(host)
                    && Instant::now() < *at
                {
                    wait = wait.min(at.duration_since(Instant::now()));
                    continue;
                }
                // A name that may no longer have a certificate keeps the
                // one it has until that expires.
                let work = async {
                    match ask {
                        Some(ask) if !on_demand::allowed(ask, host).await? => Ok(Outcome::Current),
                        _ => self.ensure(global, host, ask.is_some()).await,
                    }
                };
                let result = tokio::select! {
                    _ = shutdown.changed() => return,
                    result = work => result,
                };
                let delay = match result {
                    Ok(Outcome::Current) => {
                        retries.remove(host);
                        continue;
                    }
                    Ok(Outcome::Busy) => FIRST_RETRY,
                    Err(e) => {
                        let delay = retries
                            .get(host)
                            .map_or(FIRST_RETRY, |(_, last)| (*last * 2).min(MAX_RETRY));
                        log::error!(
                            "no certificate for {host} yet: {e} (next attempt in {})",
                            humantime::format_duration(delay)
                        );
                        delay
                    }
                };
                retries.insert(host.clone(), (Instant::now() + delay, delay));
                wait = wait.min(delay);
            }

            tokio::select! {
                _ = shutdown.changed() => return,
                // The config changed: looked at again above.
                _ = self.state.acme_wake.notified() => {}
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::plugin::DnsProvider;

    /// Records the provider was asked to remove. A record "fails" is never
    /// removed; each record of a name under `one.slot` is in one slot.
    static REMOVED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    struct Fake;
    #[async_trait]
    impl DnsProvider for Fake {
        async fn publish(&self, _: &str, _: &str) -> Result<String, String> {
            Ok("record".into())
        }
        async fn remove(&self, record: &str) -> Result<(), String> {
            if record == "fails" {
                return Err("refused".into());
            }
            REMOVED.lock().unwrap().push(record.to_string());
            Ok(())
        }
        fn slot(&self, name: &str) -> String {
            match name.ends_with(".one.slot") {
                true => "one.slot".into(),
                false => name.into(),
            }
        }
    }

    /// The `acme_dns` of a config with the fake provider, and the block
    /// `block`.
    fn fake_dns(block: &str) -> crate::config::Dns {
        static REGISTERED: std::sync::Once = std::sync::Once::new();
        REGISTERED.call_once(|| {
            crate::plugin::dns_provider("fake_cleanup", |_| {
                Ok(Arc::new(Fake) as Arc<dyn DnsProvider>)
            });
        });
        let text = format!(
            "{{\n acme_dns fake_cleanup x {block}\n}}\n*.example.com {{\n file_server\n}}\n"
        );
        let config = crate::config::Config::parse(&text).unwrap();
        config.global.acme_dns.clone().unwrap()
    }

    /// What orders left up is removed, as far as it can be: not a record
    /// that is younger than any order runs, nor one in a slot that an order
    /// holds now, and not one that another provider put up. One that
    /// cannot be removed is tried again, for a week.
    #[tokio::test]
    async fn records_left_up_are_removed_but_not_one_in_use() {
        let dns = fake_dns("");
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::tls::storage::FileStorage::new(dir.path());
        let now = 10_000_000;
        let (old, young) = (now - LEFT_AFTER.as_secs() - 1, now - 60);
        let ancient = now - GIVE_UP.as_secs() - 1;
        let mut keys = HashMap::new();
        for (provider, name, record, at) in [
            ("fake_cleanup", "_acme-challenge.a.example", "left", old),
            ("fake_cleanup", "_acme-challenge.b.example", "in-use", old),
            ("fake_cleanup", "_acme-challenge.c.example", "fails", old),
            ("fake_cleanup", "_acme-challenge.d.example", "young", young),
            (
                "fake_cleanup",
                "_acme-challenge.e.example",
                "fails",
                ancient,
            ),
            ("other", "_acme-challenge.f.example", "elsewhere", old),
            // An order of a replica that still names the other provider.
            ("other", "_acme-challenge.g.example", "elsewhere", young),
        ] {
            // As noted before the value was: found by the record alone.
            let note = Noted {
                provider: provider.into(),
                name: name.into(),
                record: record.into(),
                earlier: Vec::new(),
                value: None,
                unsure: false,
                at,
            };
            let key = noted_key(provider, name, record);
            storage
                .store(&key, &serde_json::to_vec(&note).unwrap())
                .await
                .unwrap();
            keys.insert(name, key);
        }
        storage
            .store(&format!("{RECORDS}/garbage"), b"not a note")
            .await
            .unwrap();
        let noted = || async {
            let listed = storage.list(RECORDS).await.unwrap();
            let mut noted: Vec<String> = listed
                .into_iter()
                .map(|(key, _)| format!("{RECORDS}/{key}"))
                .collect();
            noted.sort();
            noted
        };
        let these = |names: &[&str]| {
            let mut these: Vec<String> = names.iter().map(|name| keys[name].clone()).collect();
            these.sort();
            these
        };

        // An order has the record at b up.
        let order = storage
            .lock(&record_lock("_acme-challenge.b.example"))
            .await
            .unwrap()
            .unwrap();
        clean_up(&storage, &dns, now).await;
        assert_eq!(*REMOVED.lock().unwrap(), ["left"]);
        let left = [
            "_acme-challenge.b.example",
            "_acme-challenge.c.example",
            "_acme-challenge.d.example",
            "_acme-challenge.g.example",
        ];
        assert_eq!(noted().await, these(&left));

        // Once it is done with it, a later round removes it. The one the
        // provider would not remove is tried again each time.
        order.release().await;
        clean_up(&storage, &dns, now).await;
        assert_eq!(*REMOVED.lock().unwrap(), ["left", "in-use"]);
        let left = [
            "_acme-challenge.c.example",
            "_acme-challenge.d.example",
            "_acme-challenge.g.example",
        ];
        assert_eq!(noted().await, these(&left));
        // And the lock is given back.
        let lock = storage
            .lock(&record_lock("_acme-challenge.b.example"))
            .await;
        assert!(lock.unwrap().is_some());
    }

    /// What the provider of the tests of putting up was asked, as "remove
    /// <record>" and "remove_value <name> <value>"; and the records it was
    /// asked to put up. It puts up a record for the value "unsaid" and
    /// fails to say so, for "unsaid-once" the first time only; and cannot
    /// look for records at a name that ends with ".blind".
    static ASKED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    static TRIED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    struct Put;
    #[async_trait]
    impl DnsProvider for Put {
        async fn publish(&self, name: &str, value: &str) -> Result<String, String> {
            let tried = format!("{name} {value}");
            let first = !TRIED.lock().unwrap().contains(&tried);
            TRIED.lock().unwrap().push(tried);
            match value {
                "unsaid" => Err("no answer".into()),
                "unsaid-once" if first => Err("no answer".into()),
                _ => Ok(format!("{name}/{value}")),
            }
        }
        async fn remove(&self, record: &str) -> Result<(), String> {
            ASKED.lock().unwrap().push(format!("remove {record}"));
            match record.ends_with("/stuck") {
                true => Err("refused".into()),
                false => Ok(()),
            }
        }
        async fn remove_value(&self, name: &str, value: &str) -> Option<Result<(), String>> {
            if name.ends_with(".blind") {
                return None;
            }
            ASKED
                .lock()
                .unwrap()
                .push(format!("remove_value {name} {value}"));
            Some(Ok(()))
        }
    }

    fn put_dns() -> crate::config::Dns {
        static REGISTERED: std::sync::Once = std::sync::Once::new();
        REGISTERED.call_once(|| {
            crate::plugin::dns_provider("fake_put", |_| Ok(Arc::new(Put) as Arc<dyn DnsProvider>));
        });
        let text = "{\n acme_dns fake_put x\n}\n*.example.com {\n file_server\n}\n";
        let config = crate::config::Config::parse(text).unwrap();
        config.global.acme_dns.clone().unwrap()
    }

    /// What the provider was asked of the records at `name`.
    fn asked(name: &str) -> Vec<String> {
        let asked = ASKED.lock().unwrap();
        asked.iter().filter(|a| a.contains(name)).cloned().collect()
    }

    /// The note of the value `value` at `name`, if there is one.
    async fn note_of(storage: &dyn Storage, name: &str, value: &str) -> Option<Noted> {
        let noted = storage.load(&noted_key("fake_put", name, value)).await;
        noted
            .unwrap()
            .map(|note| serde_json::from_slice(&note).unwrap())
    }

    /// A record that the provider put up as its `publish` failed is noted
    /// all the same, and a later round looks for it by its value, once
    /// no order may be at work on it.
    #[tokio::test]
    async fn a_record_put_up_as_its_publish_failed_is_looked_for_later() {
        let dns = put_dns();
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::tls::storage::FileStorage::new(dir.path());
        let name = "_acme-challenge.unsaid.example";
        let mut published = Vec::new();
        let e = put_up(&storage, &dns, name, "unsaid", &mut published).await;
        assert_eq!(e.unwrap_err(), "no answer");
        assert!(published.is_empty());
        let note = note_of(&storage, name, "unsaid").await.unwrap();
        let what = (note.record.as_str(), note.value.as_deref(), note.unsure);
        assert_eq!(what, ("", Some("unsaid"), true));

        clean_up(&storage, &dns, now_secs()).await;
        assert!(note_of(&storage, name, "unsaid").await.is_some());
        clean_up(&storage, &dns, now_secs() + LEFT_AFTER.as_secs() + 1).await;
        assert_eq!(asked(name), [format!("remove_value {name} unsaid")]);
        assert!(note_of(&storage, name, "unsaid").await.is_none());

        // A provider that cannot look for it leaves it to the user.
        let name = "_acme-challenge.unsaid.blind";
        let e = put_up(&storage, &dns, name, "unsaid", &mut published).await;
        assert!(e.is_err());
        clean_up(&storage, &dns, now_secs() + LEFT_AFTER.as_secs() + 1).await;
        assert!(asked(name).is_empty());
        assert!(note_of(&storage, name, "unsaid").await.is_none());
    }

    /// The record of an order is removed as the provider said it at the
    /// order's end. Where the same value was put up before, as for a
    /// challenge that the authority gives again after a try whose publish
    /// failed, each record that holds it is: the one of that try may be
    /// there too.
    #[tokio::test]
    async fn a_value_put_up_again_has_each_of_its_records_removed() {
        let dns = put_dns();
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::tls::storage::FileStorage::new(dir.path());
        let name = "_acme-challenge.said.example";
        let mut published = Vec::new();
        put_up(&storage, &dns, name, "said", &mut published)
            .await
            .unwrap();
        let note = note_of(&storage, name, "said").await.unwrap();
        assert_eq!((note.record, note.unsure), (format!("{name}/said"), false));
        take_down(&storage, Some(&dns), std::mem::take(&mut published)).await;
        assert_eq!(asked(name), [format!("remove {name}/said")]);
        assert!(note_of(&storage, name, "said").await.is_none());

        let name = "_acme-challenge.again.example";
        let first = put_up(&storage, &dns, name, "unsaid-once", &mut published).await;
        assert!(first.is_err());
        put_up(&storage, &dns, name, "unsaid-once", &mut published)
            .await
            .unwrap();
        let note = note_of(&storage, name, "unsaid-once").await.unwrap();
        assert_eq!(
            (note.record, note.unsure),
            (format!("{name}/unsaid-once"), true)
        );
        take_down(&storage, Some(&dns), std::mem::take(&mut published)).await;
        assert_eq!(asked(name), [format!("remove_value {name} unsaid-once")]);
        assert!(note_of(&storage, name, "unsaid-once").await.is_none());

        // A provider that cannot look for records by their value still has
        // the one removed that it said.
        let name = "_acme-challenge.again.blind";
        let first = put_up(&storage, &dns, name, "unsaid-once", &mut published).await;
        assert!(first.is_err());
        put_up(&storage, &dns, name, "unsaid-once", &mut published)
            .await
            .unwrap();
        take_down(&storage, Some(&dns), std::mem::take(&mut published)).await;
        assert_eq!(asked(name), [format!("remove {name}/unsaid-once")]);
        assert!(note_of(&storage, name, "unsaid-once").await.is_none());

        // What a note from before said is up is kept, and removed with the
        // new one: a removal of it had failed.
        let name = "_acme-challenge.kept.example";
        let before = Noted {
            provider: "fake_put".into(),
            name: name.into(),
            record: format!("{name}/old"),
            earlier: Vec::new(),
            value: Some("kept".into()),
            unsure: false,
            at: now_secs(),
        };
        let key = noted_key("fake_put", name, "kept");
        let stored = serde_json::to_vec(&before).unwrap();
        storage.store(&key, &stored).await.unwrap();
        put_up(&storage, &dns, name, "kept", &mut published)
            .await
            .unwrap();
        let note = note_of(&storage, name, "kept").await.unwrap();
        assert_eq!(note.earlier, [format!("{name}/old")]);
        take_down(&storage, Some(&dns), published).await;
        let removed = [format!("remove {name}/kept"), format!("remove {name}/old")];
        assert_eq!(asked(name), removed);
        assert!(note_of(&storage, name, "kept").await.is_none());
    }

    /// Each record that was said is asked to be removed, also after one
    /// that cannot be: the note stays for that one.
    #[tokio::test]
    async fn every_record_said_is_removed_also_after_one_that_fails() {
        let dns = put_dns();
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::tls::storage::FileStorage::new(dir.path());
        let name = "_acme-challenge.stuck.example";
        let note = Noted {
            provider: "fake_put".into(),
            name: name.into(),
            record: format!("{name}/new"),
            earlier: vec![format!("{name}/stuck"), format!("{name}/old")],
            value: Some("stuck".into()),
            unsure: false,
            at: now_secs(),
        };
        let key = noted_key("fake_put", name, "stuck");
        let stored = serde_json::to_vec(&note).unwrap();
        storage.store(&key, &stored).await.unwrap();
        remove_record(&storage, &dns, &note, &key, Duration::ZERO).await;
        let removed = ["new", "stuck", "old"].map(|record| format!("remove {name}/{record}"));
        assert_eq!(asked(name), removed);
        assert!(note_of(&storage, name, "stuck").await.is_some());
    }

    /// A replica from before the value was noted reads a note by its
    /// record alone, and deletes one that it cannot read: it can read
    /// each that is written now, also one of which nothing was said.
    #[test]
    fn a_note_is_read_by_replicas_from_before() {
        #[derive(serde::Deserialize)]
        #[allow(dead_code)]
        struct Before {
            provider: String,
            name: String,
            record: String,
            #[serde(default)]
            at: u64,
        }
        let note = Noted {
            provider: "fake_put".into(),
            name: "_acme-challenge.example.com".into(),
            record: String::new(),
            earlier: Vec::new(),
            value: Some("proof".into()),
            unsure: true,
            at: 1,
        };
        let written = serde_json::to_vec(&note).unwrap();
        assert!(serde_json::from_slice::<Before>(&written).is_ok());
    }

    /// An order holds its host's lock, and that of its record's slot: an
    /// order whose record would be in a slot that another holds waits.
    #[tokio::test]
    async fn an_order_holds_the_slot_of_its_record() {
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::tls::storage::FileStorage::new(dir.path());
        let dns = fake_dns("");
        // A wildcard and its domain put their records at one name.
        let first = order_locks(&storage, "*.example.com", Some(&dns))
            .await
            .unwrap()
            .unwrap();
        assert!(
            order_locks(&storage, "example.com", Some(&dns))
                .await
                .unwrap()
                .is_none()
        );
        // Which gave back its own lock.
        let own = storage.lock("issue-example.com").await.unwrap().unwrap();
        own.release().await;
        // Others are free.
        let other = order_locks(&storage, "other.org", Some(&dns))
            .await
            .unwrap()
            .unwrap();
        release(other).await;
        release(first).await;
        assert!(
            order_locks(&storage, "example.com", Some(&dns))
                .await
                .unwrap()
                .is_some()
        );

        // Two names in a slot that holds one value.
        let first = order_locks(&storage, "a.one.slot", Some(&dns))
            .await
            .unwrap()
            .unwrap();
        assert!(
            order_locks(&storage, "b.one.slot", Some(&dns))
                .await
                .unwrap()
                .is_none()
        );
        release(first).await;
        // As are all names whose challenge is delegated to one.
        let delegated = fake_dns("{\n  delegated_to _acme.example.net\n }");
        let first = order_locks(&storage, "a.example", Some(&delegated))
            .await
            .unwrap()
            .unwrap();
        assert!(
            order_locks(&storage, "b.example", Some(&delegated))
                .await
                .unwrap()
                .is_none()
        );
        release(first).await;
        // Over HTTP, only the host's own.
        let first = order_locks(&storage, "a.example", None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.len(), 1);
        release(first).await;
    }

    #[test]
    fn a_record_is_noted_under_the_same_key_each_time() {
        let key = noted_key("cloudflare", "_acme-challenge.a", "zone/record");
        assert_eq!(
            key,
            noted_key("cloudflare", "_acme-challenge.a", "zone/record")
        );
        assert_ne!(
            key,
            noted_key("cloudflare", "_acme-challenge.a", "zone/other")
        );
        assert_ne!(
            key,
            noted_key("cloudflare", "_acme-challenge.b", "zone/record")
        );
        assert_ne!(
            key,
            noted_key("route53", "_acme-challenge.a", "zone/record")
        );
        crate::tls::storage::check(&key).unwrap();
        // Of every slot, the lock is one the storage takes.
        for slot in ["_acme-challenge.*.a.example", "sub/../x", "a b"] {
            crate::tls::storage::check(&record_lock(slot)).unwrap();
        }
    }

    #[tokio::test]
    async fn only_what_a_token_can_be_is_looked_up() {
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::tls::storage::FileStorage::new(dir.path());
        // Things that are there to be found, under names no token has.
        for key in ["challenges/token-_1", "challenges/a/b", "challenges/a.b"] {
            storage.store(key, b"answer").await.unwrap();
        }
        let asked = |path: &'static str| {
            let storage = &storage;
            async move { challenge_response(storage, path).await }
        };
        let answer = Some(b"answer".to_vec());
        assert_eq!(asked("/.well-known/acme-challenge/token-_1").await, answer);
        for path in [
            "/.well-known/acme-challenge/a/b",
            "/.well-known/acme-challenge/a.b",
            "/.well-known/acme-challenge/",
            "/.well-known/acme-challenge/a%2Fb",
            "/.well-known/acme-challenge/token-_1/",
            "/.well-known/acme-challenge/token-_1?x",
        ] {
            assert_eq!(asked(path).await, None, "{path}");
        }
        let long = format!("/.well-known/acme-challenge/{}", "a".repeat(300));
        assert_eq!(challenge_response(&storage, &long).await, None);
    }

    #[test]
    fn renews_when_a_third_of_the_lifetime_is_left() {
        let mut params = rcgen::CertificateParams::new(vec!["a.example.com".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2026, 4, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let pem = params.self_signed(&key).unwrap().pem();

        let at = renew_at(pem.as_bytes()).unwrap();
        // 90 days from January 1st, minus 30: March 2nd.
        assert_eq!(
            humantime::format_rfc3339_seconds(at).to_string(),
            "2026-03-02T00:00:00Z"
        );
        assert!(renew_at(b"junk").is_err());
    }

    #[tokio::test]
    async fn answers_only_known_challenges() {
        let dir = tempfile::tempdir().unwrap();
        let storage = crate::tls::storage::FileStorage::new(dir.path());
        storage
            .store(&challenge_key("tok-EN_1"), b"tok-EN_1.thumb")
            .await
            .unwrap();
        let get = |path: &'static str| challenge_response(&storage, path);
        assert_eq!(
            get("/.well-known/acme-challenge/tok-EN_1").await.unwrap(),
            b"tok-EN_1.thumb"
        );
        assert!(get("/.well-known/acme-challenge/other").await.is_none());
        assert!(
            get("/.well-known/acme-challenge/../locks/x")
                .await
                .is_none()
        );
        assert!(get("/.well-known/acme-challenge/").await.is_none());
        assert!(get("/elsewhere").await.is_none());
    }
}
