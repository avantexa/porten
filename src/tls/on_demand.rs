//! Certificates obtained during the first TLS handshake that asks for a
//! name, for sites that answer for names not known in advance.
//!
//! Before each handshake the client's opening message is read to learn the
//! name it wants. If an on-demand site answers for that name and there is
//! no certificate yet, the handshake waits here while one is obtained, so
//! that the certificate resolver, which cannot wait, finds it in place.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use porten_base::listeners::PreTlsProcess;
use porten_base::protocols::l4::stream::Stream;
use tokio::io::AsyncReadExt;

use super::acme::{Acme, Outcome};
use super::store::stored_unexpired;
use crate::config::valid_hostname;
use crate::state::State;

/// More than any client's opening message, and what BoringSSL and Envoy
/// take of one at the most; one that is still incomplete after this much
/// is left to the handshake to refuse.
const MAX_HELLO: usize = 16 * 1024;
/// How much is read of a connection at once.
const AT_ONCE: usize = 4096;
/// How long the service that is asked may take to answer.
const ASK_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a name that got no certificate is left alone, so that a client
/// that keeps trying does not keep the proxy asking.
const REFUSED_FOR: Duration = Duration::from_secs(60);
/// Names remembered as refused, before the list is cleared to bound memory.
const MAX_REFUSED: usize = 10_000;
/// Another process obtaining the same certificate is waited for this often
/// and this many times.
const BUSY_WAIT: Duration = Duration::from_secs(2);
const BUSY_TURNS: usize = 20;

pub struct OnDemand(Arc<Inner>);

struct Inner {
    state: Arc<State>,
    /// One at a time per name; the others wait and find the result.
    working: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Names that recently got no certificate, and until when to skip them.
    refused: Mutex<HashMap<String, Instant>>,
}

impl OnDemand {
    pub fn new(state: Arc<State>) -> Arc<OnDemand> {
        Arc::new(OnDemand(Arc::new(Inner {
            state,
            working: Mutex::new(HashMap::new()),
            refused: Mutex::new(HashMap::new()),
        })))
    }
}

/// Asks the service at `ask` whether `name` may have a certificate. Any
/// answer but a success status means no.
/// The URL of the ask service as it may be logged: without a user and
/// password, and without its query, either of which may hold a key.
fn shown(ask: &str) -> String {
    match reqwest::Url::parse(ask) {
        Ok(mut url) => {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_query(None);
            url.to_string()
        }
        Err(_) => "the ask service".to_string(),
    }
}

pub async fn allowed(ask: &str, name: &str) -> Result<bool, String> {
    // A client of its own each time: this is rare, and connections kept
    // from one worker's runtime must not be used on another's.
    let setup = |builder: reqwest::ClientBuilder| {
        builder
            .timeout(ASK_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
    };
    let client = crate::web::client(ask, setup).map_err(|e| {
        let why = crate::web::why(&e);
        format!("cannot set up the request to {}: {why}", shown(ask))
    })?;
    // Host names need no escaping in a query.
    let separator = if ask.contains('?') { '&' } else { '?' };
    let response = client
        .get(format!("{ask}{separator}domain={name}"))
        .send()
        .await
        .map_err(|e| format!("cannot ask {}: {}", shown(ask), e.without_url()))?;
    Ok(response.status().is_success())
}

/// Reads the client's opening message. Returns everything that was read,
/// to be put back for the handshake, and the name the client asked for.
pub(crate) async fn client_hello(stream: &mut Stream) -> (Vec<u8>, Option<String>) {
    let (seen, name, _) = opening(stream).await;
    (seen, name)
}

/// Like `client_hello`, and whether the client left before its message was
/// whole: nothing more comes from it then, a handshake least of all.
async fn opening(stream: &mut Stream) -> (Vec<u8>, Option<String>, bool) {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut seen = Vec::new();
    let mut buf = [0u8; AT_ONCE];
    loop {
        let n = match stream.read(&mut buf).await {
            Ok(n) if n > 0 => n,
            _ => return (seen, None, true),
        };
        seen.extend_from_slice(&buf[..n]);
        let mut fresh = &buf[..n];
        while !fresh.is_empty() {
            match acceptor.read_tls(&mut fresh) {
                Ok(n) if n > 0 => {}
                _ => return (seen, None, false),
            }
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => {
                let name = accepted
                    .client_hello()
                    .server_name()
                    .map(str::to_ascii_lowercase);
                return (seen, name, false);
            }
            Ok(None) if seen.len() < MAX_HELLO => {}
            _ => return (seen, None, false),
        }
    }
}

/// Whether a public authority could issue for `name` at all.
fn issuable(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.parse::<IpAddr>().is_err()
        && valid_hostname(name)
}

impl Inner {
    fn recently_refused(&self, name: &str) -> bool {
        let refused = self.refused.lock().unwrap_or_else(|e| e.into_inner());
        refused
            .get(name)
            .is_some_and(|until| Instant::now() < *until)
    }

    fn refuse(&self, name: &str) {
        let mut refused = self.refused.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if refused.len() >= MAX_REFUSED {
            refused.retain(|_, until| now < *until);
        }
        if refused.len() >= MAX_REFUSED {
            refused.clear();
        }
        refused.insert(name.to_string(), now + REFUSED_FOR);
    }

    /// The service to ask about `name`, if a handshake for it has a
    /// certificate to wait for.
    fn wanted(&self, name: &str) -> Option<String> {
        if !issuable(name) {
            return None;
        }
        (self.state.certs.on_demand(name)).filter(|_| !self.recently_refused(name))
    }

    /// Makes sure `name` has a certificate if it may have one. Whatever the
    /// outcome, the handshake goes on and uses what it finds.
    async fn prepare(&self, name: &str) {
        let wanted = || self.wanted(name);
        if wanted().is_none() {
            return;
        }
        let turn = {
            let mut working = self.working.lock().unwrap_or_else(|e| e.into_inner());
            working.entry(name.to_string()).or_default().clone()
        };
        let guard = turn.lock().await;
        // Whoever went first may have settled it while we waited.
        if let Some(ask) = wanted() {
            match self.obtain(name, &ask).await {
                Ok(true) => {}
                Ok(false) => self.refuse(name),
                Err(e) => {
                    log::warn!("no certificate on demand for {name}: {e}");
                    self.refuse(name);
                }
            }
        }
        drop(guard);
        self.working
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
    }

    /// Returns whether `name` now has a certificate; `false` means it may
    /// not have one.
    async fn obtain(&self, name: &str, ask: &str) -> Result<bool, String> {
        let runtime = self.state.runtime.load_full();
        let global = &runtime.config.global;
        let storage = self.state.storage.as_ref();
        // Obtained before a restart, or by another replica.
        if let Some(key) = stored_unexpired(&global.acme_ca, name, storage).await {
            self.state.certs.set_acme(name, key);
            return Ok(true);
        }
        if !allowed(ask, name).await? {
            return Ok(false);
        }
        let acme = Acme {
            state: self.state.clone(),
        };
        for _ in 0..BUSY_TURNS {
            match acme.ensure(global, name, true).await? {
                Outcome::Current => return Ok(true),
                Outcome::Busy => tokio::time::sleep(BUSY_WAIT).await,
            }
        }
        Err("another process is still obtaining it".into())
    }
}

impl OnDemand {
    /// The client of a connection and the port it came to, if the door of
    /// any site is shut to that client. Nobody where the connection comes
    /// from a proxy in front, which passes on those of many.
    fn shut_to(&self, stream: &Stream) -> Option<(IpAddr, u16)> {
        if !crate::shut::any() {
            return None;
        }
        let digest = porten_base::protocols::GetSocketDigest::get_socket_digest(stream)?;
        let client = digest.peer_addr()?.as_inet()?.ip();
        crate::shut::shut(client, None)?;
        let global = &self.0.state.runtime.load().config.global;
        if global
            .trusted_proxies
            .iter()
            .any(|net| net.contains(client))
        {
            return None;
        }
        let port = digest.local_addr()?.as_inet()?.port();
        Some((client, port))
    }

    /// Whether a connection is closed before its handshake: the site it
    /// names has its door shut to the client and still lets nothing in
    /// from its address. One that names no site of the proxy has nothing
    /// to get from one that does keep it out.
    fn kept_out(&self, client: IpAddr, port: u16, name: Option<&str>) -> bool {
        let runtime = self.0.state.runtime.load();
        match runtime.router.lookup(port, name.unwrap_or("")) {
            crate::router::Lookup::Site(site) => crate::shut::shut(client, Some(&site.name))
                .is_some_and(|shut| site.security.shuts_out(client, shut)),
            _ => crate::shut::shut(client, None)
                .is_some_and(|shut| crate::security::kept_out_anywhere(client, shut)),
        }
    }
}

#[async_trait]
impl PreTlsProcess for OnDemand {
    async fn process(&self, stream: &mut Stream) -> porten_base::Result<()> {
        // Here a TLS connection is first seen, before its handshake.
        crate::leave::tls_begins(stream);
        // Where it comes from one that is to say whose connection it passes
        // on, that is said before TLS, and read here.
        let senders = (self.0.state.runtime.load().config.global.proxy_protocol).clone();
        if !senders.is_empty() {
            let fd = std::os::fd::AsRawFd::as_raw_fd(stream);
            if let Err(why) = crate::proxy_protocol::begun(stream, fd, &senders).await {
                log::info!("{why}");
                return Err(porten_base::Error::explain(
                    porten_base::ErrorType::HandshakeError,
                    "no PROXY header",
                ));
            }
        }
        // A banned client that keeps coming is not answered again: where
        // the door of some site is shut to its address, what it says first
        // is read for the site it wants, and its connection closed if
        // that is the one.
        let shut = self.shut_to(stream);
        let on_demand = self.0.state.certs.has_on_demand();
        let prints = crate::placeholders::prints_wanted();
        // While handshakes are many, one that has said nothing is given up
        // before the others when a place is needed, and one kind of client
        // has no part in the last of the places: what a client says first
        // is waited for here, and tells its kind.
        let crowded = crate::limits::watched();
        let file = std::os::fd::AsRawFd::as_raw_fd(stream);
        if shut.is_none() && !on_demand && !prints && !crowded {
            // Nobody waits here for what the client says: from now on it
            // is TLS that does.
            crate::limits::said(file, None);
            return Ok(());
        }
        let (mut seen, name, left) = opening(stream).await;
        if let Some((client, port)) = shut
            && self.kept_out(client, port, name.as_deref())
        {
            crate::shut::closed();
            return Err(porten_base::Error::explain(
                porten_base::ErrorType::HandshakeError,
                crate::shut::NOT_BEGUN,
            ));
        }
        // What the client looks like, for the requests of the connection
        // to be counted by and the log to say, where the config asks, and
        // for its handshake to be counted by while many are under way.
        let print = crate::hello::print(&seen);
        if prints {
            match print {
                Some(print) => {
                    let digest = porten_base::protocols::GetSocketDigest::get_socket_digest(stream);
                    if let Some(digest) = digest {
                        let _ = digest.hello.set(print);
                    }
                }
                // It left before it had said it all, as a check that only
                // connects does and a browser that connects ahead of need:
                // TLS finds that for itself below, and it is no error.
                None if left => {}
                // A connection whose opening message cannot be read has no
                // handshake. TLS itself is more patient: it takes a warning
                // before the message, and a message of up to 64 KiB, and a
                // client that sent either would be one without a
                // fingerprint, counted apart from all the others of its
                // kind. No program that is not out for that does either.
                None => {
                    return Err(porten_base::Error::explain(
                        porten_base::ErrorType::HandshakeError,
                        "the opening message of TLS could not be read for its fingerprint",
                    ));
                }
            }
        }
        // The client has said what it has to say first: its handshake is
        // one that is under way, unless its kind has as many as it may.
        // One that could not be read here is of no kind, whatever TLS makes
        // of it below.
        if !left && !crate::limits::said(file, print) {
            return Err(porten_base::Error::explain(
                porten_base::ErrorType::HandshakeError,
                crate::limits::NO_PLACE,
            ));
        }
        if !on_demand {
            stream.rewind(&seen);
            return Ok(());
        }
        if let Some(name) = name.filter(|name| self.0.wanted(name).is_some()) {
            // Only so many handshakes wait for a certificate at once. One
            // more goes on with what there is, which is none for its name.
            let file = std::os::fd::AsRawFd::as_raw_fd(stream);
            let Some(waiting) = crate::limits::awaits_certificate(file) else {
                log::info!("no certificate on demand for {name}: too many handshakes wait for one");
                stream.rewind(&seen);
                return Ok(());
            };
            // In a task of its own, so that a client that gives up does not
            // abandon an order half way; the next one finds the result.
            let inner = self.0.clone();
            let mut order = tokio::spawn(async move { inner.prepare(&name).await });
            // The client has said what it has to say until it is answered.
            // What comes of it meanwhile is that it has gone, and then its
            // connection is not kept for the order to end.
            let mut more = [0u8; 512];
            loop {
                tokio::select! {
                    _ = &mut order => break,
                    read = stream.read(&mut more) => match read {
                        Ok(n) if n > 0 && seen.len() + n <= MAX_HELLO + AT_ONCE => {
                            seen.extend_from_slice(&more[..n]);
                        }
                        _ => {
                            return Err(porten_base::Error::explain(
                                porten_base::ErrorType::HandshakeError,
                                "the client left while its certificate was obtained",
                            ));
                        }
                    },
                }
            }
            drop(waiting);
        }
        stream.rewind(&seen);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ask_url_is_shown_without_what_may_be_a_key() {
        assert_eq!(
            shown("https://check.example/ask"),
            "https://check.example/ask"
        );
        assert_eq!(
            shown("https://user:s3cret@check.example:8443/ask?key=s3cret"),
            "https://check.example:8443/ask"
        );
        assert_eq!(shown("not a url"), "the ask service");
    }

    #[test]
    fn only_public_host_names_are_issuable() {
        assert!(issuable("shop.example.com"));
        assert!(issuable("xn--bcher-kva.example"));
        assert!(!issuable("localhost"));
        assert!(!issuable("192.0.2.7"));
        assert!(!issuable("::1"));
        assert!(!issuable("bad name.example.com"));
        assert!(!issuable("a..example.com"));
        assert!(!issuable(&format!("{}.example.com", "a".repeat(250))));
    }
}
