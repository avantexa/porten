//! Sticky sessions: a client keeps going to the upstream that answered it
//! first, by a cookie that names that upstream.
//!
//! The cookie holds no address. It is a keyed hash of the route and the
//! upstream's address, so a client learns nothing from it about the
//! network behind the proxy, and cannot tell which of two cookies is for
//! which upstream. It can still send back any cookie it was ever given,
//! and so choose among the upstreams it has seen: no cookie can prevent
//! that, and what bounds a client is what bounds it everywhere, the rate
//! limits and `max_requests`.
//!
//! The key is made once and kept in the proxy's storage, beside its
//! certificates. Replicas that share the storage have the same key, and a
//! client that moves between them stays with its upstream.

use std::sync::{Arc, OnceLock};

use porten_base::http::RequestHeader;

use crate::config::{Config, Handler};
use crate::tls::storage::Storage;

/// Where the key is kept in the storage.
const KEPT_AT: &str = "sticky/key";

/// The name of the cookie, unless a route gives another.
pub const NAME: &str = "sticky";

static KEY: OnceLock<ring::hmac::Key> = OnceLock::new();

fn keyed(secret: &[u8]) -> ring::hmac::Key {
    ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret)
}

/// Reads the key from the storage, or makes one and keeps it there, if a
/// route of the config has `sticky`. Called before such a config runs.
pub async fn ready(storage: &dyn Storage, config: &Config) -> Result<(), String> {
    let asked = (config.sites.iter().flat_map(|site| &site.routes))
        .any(|route| matches!(&route.handler, Handler::Proxy(proxy) if proxy.sticky.is_some()));
    if !asked || KEY.get().is_some() {
        return Ok(());
    }
    let failed = |e: std::io::Error| format!("cannot keep the key of sticky cookies: {e}");
    let kept = |secret: Option<Vec<u8>>| secret.filter(|secret| secret.len() == 32);
    if let Some(secret) = kept(storage.load(KEPT_AT).await.map_err(failed)?) {
        let _ = KEY.set(keyed(&secret));
        return Ok(());
    }
    // One replica at a time makes it, so that two that start together
    // end up with the same one: whoever does not get the lock waits for
    // the one that has it, and then finds its key.
    let mut lock = None;
    for _ in 0..50 {
        lock = storage.lock("sticky").await.map_err(failed)?;
        if lock.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let Some(lock) = lock else {
        return Err("the key of sticky cookies is locked by another process".into());
    };
    let made = make(storage).await;
    lock.release().await;
    let _ = KEY.set(keyed(&made?));
    Ok(())
}

/// The key that is in the storage by now, or a new one, put there. With
/// the lock held.
async fn make(storage: &dyn Storage) -> Result<Vec<u8>, String> {
    let failed = |e: std::io::Error| format!("cannot keep the key of sticky cookies: {e}");
    let kept = storage.load(KEPT_AT).await.map_err(failed)?;
    if let Some(secret) = kept.filter(|secret| secret.len() == 32) {
        return Ok(secret);
    }
    let mut secret = vec![0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut secret)
        .map_err(|_| "no random bytes for the key of sticky cookies".to_string())?;
    storage.store(KEPT_AT, &secret).await.map_err(failed)?;
    Ok(secret)
}

/// The key, or one for this process alone where none was read: a pool
/// made without a storage, as in tests.
fn key() -> &'static ring::hmac::Key {
    KEY.get_or_init(|| {
        let mut secret = [0u8; 32];
        let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut secret);
        keyed(&secret)
    })
}

/// How a route's cookies are made.
#[derive(Clone, Debug)]
pub struct Sticky {
    /// The cookie's name.
    pub name: Arc<str>,
    /// The path it is for: that of the route.
    path: Arc<str>,
    /// What tells this route's cookies from another's: the site and the
    /// route. Two routes to the same upstream give it two names.
    scope: Arc<str>,
}

impl Sticky {
    pub fn new(name: &str, site: &str, path: &str, scope: &str) -> Sticky {
        Sticky {
            name: name.into(),
            path: path.into(),
            scope: format!("{site}\n{scope}").into(),
        }
    }

    /// What the cookie says for an upstream: sixteen hex digits.
    pub fn token(&self, upstream: &str) -> Arc<str> {
        let mut signed = ring::hmac::Context::with_key(key());
        signed.update(self.scope.as_bytes());
        signed.update(b"\n");
        signed.update(upstream.as_bytes());
        let tag = signed.sign();
        let hex: String = tag.as_ref()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        hex.into()
    }

    /// What the request's cookies of this name say. There may be several:
    /// a browser sends every cookie of a name whose path covers the
    /// request, and HTTP/2 sends each cookie in a header of its own.
    ///
    /// Read as bytes: another cookie in the same header may hold anything,
    /// and is no reason to lose this one. What this one says is hex, so
    /// a value that is not text names no upstream.
    pub fn said<'a>(&'a self, request: &'a RequestHeader) -> impl Iterator<Item = &'a str> {
        (request.headers.get_all(http::header::COOKIE).iter())
            .flat_map(|cookies| cookies.as_bytes().split(|byte| *byte == b';'))
            .filter_map(|cookie| {
                let cookie = cookie.trim_ascii();
                let named = cookie.strip_prefix(self.name.as_bytes())?;
                std::str::from_utf8(named.strip_prefix(b"=")?).ok()
            })
    }

    /// The `Set-Cookie` that ties a client to an upstream. For as long as
    /// the browser is open; kept from scripts, which have no use for it;
    /// and sent over TLS only where it was given over TLS.
    pub fn cookie(&self, token: &str, tls: bool) -> String {
        let secure = if tls { "; Secure" } else { "" };
        format!(
            "{}={token}; Path={}; HttpOnly; SameSite=Lax{secure}",
            self.name, self.path
        )
    }
}

/// Whether a cookie may have this name: a token of RFC 9110, as a cookie's
/// name has to be.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(cookies: &[&str]) -> RequestHeader {
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        for cookie in cookies {
            request.append_header("Cookie", *cookie).unwrap();
        }
        request
    }

    #[test]
    fn a_cookie_names_an_upstream_and_nothing_of_it() {
        let sticky = Sticky::new("sticky", "a.test", "/", "/*");
        let (one, two) = (sticky.token("10.0.0.1:80"), sticky.token("10.0.0.2:80"));
        assert_eq!(one.len(), 16);
        assert!(one.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(one, two);
        // The same for the same upstream, every time.
        assert_eq!(one, sticky.token("10.0.0.1:80"));
        // Another route, or another site, has another name for it.
        assert_ne!(
            one,
            Sticky::new("sticky", "a.test", "/", "/api/*").token("10.0.0.1:80")
        );
        assert_ne!(
            one,
            Sticky::new("sticky", "b.test", "/", "/*").token("10.0.0.1:80")
        );
        // And no two parts read as one.
        let run_on = Sticky::new("sticky", "a.test\n/*", "/", "");
        assert_ne!(one, run_on.token("10.0.0.1:80"));
    }

    #[test]
    fn the_cookies_of_a_request_are_found_however_they_are_sent() {
        let sticky = Sticky::new("sticky", "a.test", "/", "/*");
        let said = |cookies: &[&str]| -> Vec<String> {
            let request = request(cookies);
            sticky.said(&request).map(str::to_string).collect()
        };
        assert_eq!(said(&[]), Vec::<String>::new());
        assert_eq!(said(&["sticky=abc"]), ["abc"]);
        assert_eq!(said(&["a=1; sticky=abc; b=2"]), ["abc"]);
        assert_eq!(said(&["a=1;sticky=abc;b=2"]), ["abc"]);
        // Two of the name, in one header or in two.
        assert_eq!(said(&["sticky=abc; sticky=def"]), ["abc", "def"]);
        assert_eq!(said(&["a=1", "sticky=abc", "sticky=def"]), ["abc", "def"]);
        // Not a cookie whose name only ends or begins like it.
        assert_eq!(
            said(&["unsticky=abc; sticky2=def; Sticky=ghi"]),
            Vec::<String>::new()
        );
        assert_eq!(said(&["sticky"]), Vec::<String>::new());
        assert_eq!(said(&["sticky="]), [""]);
        // Another cookie that is not text takes nothing from this one.
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        let odd = http::HeaderValue::from_bytes(b"name=J\xf6rg; sticky=abc; t=\xff").unwrap();
        request.append_header("Cookie", odd).unwrap();
        assert_eq!(sticky.said(&request).collect::<Vec<_>>(), ["abc"]);
    }

    #[test]
    fn a_cookie_is_for_its_route_and_for_tls_where_it_was_given_over_tls() {
        let sticky = Sticky::new("lb", "a.test", "/api/", "/api/*");
        assert_eq!(
            sticky.cookie("0123456789abcdef", false),
            "lb=0123456789abcdef; Path=/api/; HttpOnly; SameSite=Lax"
        );
        assert_eq!(
            sticky.cookie("0123456789abcdef", true),
            "lb=0123456789abcdef; Path=/api/; HttpOnly; SameSite=Lax; Secure"
        );
    }

    #[test]
    fn names_that_a_cookie_may_have() {
        for name in ["sticky", "lb", "SERVERID", "my-app_1", "a.b"] {
            assert!(valid_name(name), "{name}");
        }
        for name in ["", "a b", "a=b", "a;b", "a,b", "\"a\"", "naïve"] {
            assert!(!valid_name(name), "{name}");
        }
    }
}
