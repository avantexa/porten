//! The values of a request's placeholders (see `config::template`).
//!
//! Each comes from the request as it stands: the path and query still
//! encoded as the client sent them, so that nothing decoded into a line
//! break can reach a header. Where a value cannot be a header's or a path's
//! all the same, as a capture of a decoded query parameter may not, the
//! request is refused with `400` where the value is put to use.

use std::fmt::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use porten_base::http::RequestHeader;
use porten_base::protocols::tls::SslDigest;
use ring::rand::SecureRandom;

use crate::client_cert::Shown;
use crate::config::{Config, Handler, HeaderOp, LogField, Per, Template, Values, Var};

/// A request's ID: a random UUID (version 4), as Caddy and Envoy make
/// them, made the first time a placeholder asks for it, and written in the
/// request's log line from then on. One that the client sent is not taken
/// for it.
#[derive(Default)]
pub struct RequestId(OnceLock<Box<str>>);

impl RequestId {
    pub fn get(&self) -> &str {
        self.0.get_or_init(uuid)
    }

    /// The ID, if one was made.
    pub fn made(&self) -> Option<&str> {
        self.0.get().map(|id| &**id)
    }
}

fn uuid() -> Box<str> {
    let mut bytes = [0u8; 16];
    if ring::rand::SystemRandom::new().fill(&mut bytes).is_err() {
        // The system has always had randomness to give; without it, two
        // requests still get two IDs.
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        bytes = now.map_or(0, |d| d.as_nanos()).to_le_bytes();
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut id = String::with_capacity(36);
    for (at, byte) in bytes.iter().enumerate() {
        if matches!(at, 4 | 6 | 8 | 10) {
            id.push('-');
        }
        let _ = write!(id, "{byte:02x}");
    }
    id.into()
}

/// What a request's placeholders are filled in from.
pub struct Facts<'a> {
    pub req: &'a RequestHeader,
    /// The host it asks for, without the port.
    pub host: &'a str,
    pub tls: bool,
    pub peer: Option<SocketAddr>,
    /// The client, looking past trusted proxies.
    pub client: Option<IpAddr>,
    pub server_port: u16,
    pub digest: Option<&'a SslDigest>,
    /// Whose certificate a `client_cert` line took, where one did.
    pub client_subject: Option<&'a str>,
    /// What the client's opening message of TLS looked like, where the
    /// config asks for it and the connection had one.
    pub fingerprint: Option<u64>,
    pub request_id: &'a RequestId,
}

impl Facts<'_> {
    fn shown(&self) -> Option<&Shown> {
        self.digest?.extension.get::<Shown>()
    }
}

impl Values for Facts<'_> {
    fn value(&self, var: &Var, out: &mut String) {
        let uri = &self.req.uri;
        match var {
            Var::RemoteHost => {
                if let Some(peer) = self.peer {
                    let _ = write!(out, "{}", crate::client::canonical(peer.ip()));
                }
            }
            Var::RemotePort => {
                if let Some(peer) = self.peer {
                    let _ = write!(out, "{}", peer.port());
                }
            }
            Var::ClientIp => {
                let peer = self.peer.map(|peer| crate::client::canonical(peer.ip()));
                if let Some(client) = self.client.or(peer) {
                    let _ = write!(out, "{client}");
                }
            }
            Var::Method => out.push_str(self.req.method.as_str()),
            Var::Host => out.push_str(self.host),
            Var::Uri => out.push_str(uri.path_and_query().map_or("/", |p| p.as_str())),
            Var::Path => out.push_str(uri.path()),
            Var::Query => out.push_str(uri.query().unwrap_or("")),
            Var::Scheme => out.push_str(if self.tls { "https" } else { "http" }),
            Var::ServerPort => {
                let _ = write!(out, "{}", self.server_port);
            }
            Var::RequestId => out.push_str(self.request_id.get()),
            Var::TlsVersion => {
                let version = self
                    .digest
                    .and_then(|tls| crate::trace::tls_version(&tls.version));
                // QUIC is TLS 1.3, and its connections have no digest.
                let quic = (self.req.version == http::Version::HTTP_3).then_some("1.3");
                if let Some(version) = version.or(quic) {
                    out.push_str("TLSv");
                    out.push_str(version);
                }
            }
            Var::TlsCipher => {
                if let Some(tls) = self.digest {
                    out.push_str(crate::trace::cipher(&tls.cipher));
                }
            }
            Var::TlsServerName => {
                if let Some(name) = self.shown().and_then(Shown::name) {
                    out.push_str(name);
                }
            }
            // Only one that a `client_cert` line took: what a client shows
            // is not held to an authority before a line asks for it.
            Var::TlsClientSubject => {
                if let Some(subject) = self.client_subject {
                    out.push_str(subject);
                }
            }
            Var::Asn => {
                if let Some(asn) = self.client.and_then(|c| crate::geo::find(c).asn) {
                    let _ = write!(out, "{asn}");
                }
            }
            Var::Country => {
                if let Some(country) = self.client.and_then(|c| crate::geo::find(c).country) {
                    out.push_str(&crate::geo::written(country));
                }
            }
            Var::Fingerprint => {
                if let Some(print) = self.fingerprint {
                    out.push_str(&crate::hello::written(print));
                }
            }
            // Only a rewrite has it, which fills it in itself.
            Var::Rest => {}
            Var::Capture(capture) => {
                if let Some(found) = capture.found(self.req) {
                    out.push_str(&String::from_utf8_lossy(&found));
                }
            }
        }
    }
}

/// Whether the running config asks for the name a TLS client asked for:
/// the connections it comes in on keep it.
static NAMES: AtomicBool = AtomicBool::new(false);

pub fn names_wanted() -> bool {
    NAMES.load(Ordering::Relaxed)
}

/// Whether the running config asks for the fingerprint of a TLS client:
/// its opening message is read for it before the handshake then.
static PRINTS: AtomicBool = AtomicBool::new(false);

pub fn prints_wanted() -> bool {
    PRINTS.load(Ordering::Relaxed)
}

/// Notes what the config asks of the connections, as it is put to use.
pub fn note(config: &Config) {
    NAMES.store(asks_for(config, &Var::TlsServerName), Ordering::Relaxed);
    PRINTS.store(asks_for_prints(config), Ordering::Relaxed);
}

/// Whether the config asks for the fingerprint: as a placeholder, as a
/// field of the log, or as what a limit counts by.
fn asks_for_prints(config: &Config) -> bool {
    let fields = config.global.log_fields.as_ref();
    let logged = (fields.and_then(|log| log.fields.as_ref())).is_some_and(|fields| {
        (fields.iter()).any(|field| matches!(field, LogField::Var(_, Var::Fingerprint)))
    });
    let counted = (config.sites.iter())
        .flat_map(|site| &site.rate_limits)
        .any(|limit| limit.per.contains(&Per::Fingerprint));
    logged || counted || asks_for(config, &Var::Fingerprint)
}

/// Whether a line of the config that is filled in for a request asks for
/// this placeholder.
pub fn asks_for(config: &Config, wanted: &Var) -> bool {
    let tls = |t: &Template| t.vars().any(|var| var == wanted);
    let ops = |ops: &[HeaderOp]| ops.iter().any(|op| op.value.as_ref().is_some_and(tls));
    config.sites.iter().any(|site| {
        ops(&site.headers)
            || site.rewrites.iter().any(|r| tls(&r.to))
            || site.mirrors.iter().any(|m| ops(&m.header_up))
            || site.routes.iter().any(|route| match &route.handler {
                Handler::Proxy(p) => {
                    ops(&p.header_up)
                        || ops(&p.header_down)
                        || p.mirrors.iter().any(|m| ops(&m.header_up))
                }
                Handler::Redirect(r) => tls(&r.to),
                _ => false,
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The opening message of TLS is only read where the config asks for
    /// the fingerprint, in any of the ways it can.
    #[test]
    fn the_fingerprint_is_asked_for_in_three_ways() {
        let asks = |global: &str, site: &str| {
            let config = format!("{{\n{global}}}\n:80 {{\n{site} reverse_proxy 127.0.0.1:1\n}}\n");
            asks_for_prints(&Config::parse(&config).unwrap())
        };
        assert!(!asks("", ""));
        assert!(!asks(" log json {\n  fields status tls_cipher\n }\n", ""));
        let other = " rate_limit 5/s per subnet\n header X-Name {tls_server_name}\n";
        assert!(!asks("", other));
        assert!(asks(" log json {\n  fields status fingerprint\n }\n", ""));
        assert!(asks("", " rate_limit 5/s per subnet fingerprint\n"));
        assert!(asks("", " header X-Print {fingerprint}\n"));
        assert!(asks("", " rewrite /a /b?{fingerprint}\n"));
    }

    #[test]
    fn request_ids_are_uuids_of_version_4() {
        let id = RequestId::default();
        assert_eq!(id.made(), None);
        let made = id.get().to_string();
        assert_eq!(id.made(), Some(made.as_str()));
        assert_eq!(id.get(), made, "made once");
        let parts: Vec<&str> = made.split('-').collect();
        assert_eq!(
            parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
            [8, 4, 4, 4, 12]
        );
        assert!(parts[2].starts_with('4'), "{made}");
        assert!(matches!(&parts[3][..1], "8" | "9" | "a" | "b"), "{made}");
        assert!(
            made.bytes()
                .all(|b| b == b'-' || b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_ne!(RequestId::default().get(), made);
    }
}
