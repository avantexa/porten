//! Publishes the TXT records that prove control of a domain to an ACME
//! authority (the DNS-01 challenge), through a DNS provider, and waits
//! until the nameservers of the zone have them.

mod acmedns;
mod cloudflare;
mod desec;
mod digitalocean;
mod duckdns;
mod hetzner;
mod httpreq;
pub mod lookup;
mod porkbun;
mod rfc2136;
mod route53;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use reqwest::StatusCode;
use serde_json::Value;

use crate::plugin::DnsProvider;

/// How long one request to a provider's API may take.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Makes a provider from the settings after its name in `acme_dns`.
pub type Create = fn(&[String]) -> Result<Arc<dyn DnsProvider>, String>;

/// The providers that are built in, by the name `acme_dns` knows them by.
pub const BUILT_IN: [(&str, Create); 10] = [
    ("acmedns", acmedns::create),
    ("cloudflare", cloudflare::create),
    ("desec", desec::create),
    ("digitalocean", digitalocean::create),
    ("duckdns", duckdns::create),
    ("hetzner", hetzner::create),
    ("httpreq", httpreq::create),
    ("porkbun", porkbun::create),
    ("rfc2136", rfc2136::create),
    ("route53", route53::create),
];

/// The name of the TXT record that validates `host`. A wildcard is
/// validated at the name it hangs under.
pub fn challenge_name(host: &str) -> String {
    format!("_acme-challenge.{}", host.trim_start_matches("*."))
}

/// `name` and the domains it is under, longest first, without the
/// top-level domain alone, which is never a zone of one's own: the zones
/// that the record may be in.
fn zones_of(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |name| name.split_once('.').map(|(_, up)| up))
        .filter(|name| name.contains('.'))
}

/// `name` as written in `zone`: the labels before the zone's, or `apex`
/// for the zone's own name.
fn within<'a>(name: &'a str, zone: &str, apex: &'a str) -> &'a str {
    match name.strip_suffix(zone) {
        Some("") => apex,
        Some(rest) => rest.strip_suffix('.').unwrap_or(rest),
        None => name,
    }
}

/// A setting that goes into a header, such as a token: one that cannot be
/// sent is said to be wrong when the config is read.
fn header_safe(setting: &str, what: &str) -> Result<(), String> {
    if setting.is_empty() || http::HeaderValue::from_str(setting).is_err() {
        return Err(format!("this is not {what}"));
    }
    Ok(())
}

/// A provider's HTTP API. The client is made for each use: a provider is
/// made whenever the config file is read, and used a few times a year.
struct Api {
    who: &'static str,
    client: reqwest::Client,
}

impl Api {
    fn new(who: &'static str) -> Result<Api, String> {
        let client = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .build()
            .map_err(|e| format!("cannot set up the {who} client: {}", crate::web::why(&e)))?;
        Ok(Api { who, client })
    }

    /// Sends a request and returns the status and body of the answer. A
    /// request turned away for coming too often is sent again when the
    /// answer says, if that is within a minute, three times at most.
    async fn send(
        &self,
        mut request: reqwest::RequestBuilder,
    ) -> Result<(StatusCode, Bytes), String> {
        let mut tries = 0;
        loop {
            let again = request.try_clone();
            // Some APIs take their token in the URL: it is not repeated.
            let response = request.send().await.map_err(|e| {
                format!(
                    "cannot reach {}: {}",
                    self.who,
                    crate::web::why(&e.without_url())
                )
            })?;
            let status = response.status();
            let after = (response.headers().get("retry-after"))
                .and_then(|v| v.to_str().ok()?.trim().parse::<u64>().ok())
                .unwrap_or(2);
            if status == StatusCode::TOO_MANY_REQUESTS
                && tries < 3
                && after <= 60
                && let Some(again) = again
            {
                tokio::time::sleep(Duration::from_secs(after)).await;
                request = again;
                tries += 1;
                continue;
            }
            let body = response.bytes().await.map_err(|e| {
                format!(
                    "cannot read {}'s answer: {}",
                    self.who,
                    crate::web::why(&e.without_url())
                )
            })?;
            return Ok((status, body));
        }
    }

    /// The body of an answer as JSON.
    fn json(&self, status: StatusCode, body: &[u8]) -> Result<Value, String> {
        serde_json::from_slice(body)
            .map_err(|_| format!("{} answered {status} with something unreadable", self.who))
    }
}

/// A request with a JSON body.
fn with_json(request: reqwest::RequestBuilder, body: &Value) -> reqwest::RequestBuilder {
    request
        .header("Content-Type", "application/json")
        .body(body.to_string())
}

/// What an API said was wrong, from the field of its error answers that
/// says it, or the status alone.
fn refusal(who: &str, status: StatusCode, said: Option<&str>) -> String {
    format!(
        "{who} answered {status}: {}",
        said.filter(|s| !s.is_empty()).unwrap_or("no reason given")
    )
}

/// A TXT record's value as zone files and most APIs write it.
fn quoted(value: &str) -> String {
    format!("\"{value}\"")
}

/// A TXT record's value as a provider lists it, quoted or not.
fn unquoted(value: &str) -> &str {
    (value.strip_prefix('"').and_then(|v| v.strip_suffix('"'))).unwrap_or(value)
}

/// Whether a name that a provider lists is `name`: DNS names are the same
/// whatever their case, and may end with a dot.
fn same_name(listed: &str, name: &str) -> bool {
    listed
        .trim_end_matches('.')
        .eq_ignore_ascii_case(name.trim_end_matches('.'))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// A request that a fake API got.
    #[derive(Clone, Debug)]
    pub struct Asked {
        /// `GET /path?query`.
        pub line: String,
        /// The header lines, in lower case.
        pub head: String,
        pub body: String,
    }

    impl Asked {
        pub fn json(&self) -> Value {
            serde_json::from_str(&self.body).unwrap()
        }
    }

    pub type Seen = Arc<Mutex<Vec<Asked>>>;

    /// A stand-in for a provider's API, at the URL it returns, answering
    /// each request with `answer`'s status and body, and keeping what it
    /// was asked. An answer of 429 says to try again at once.
    pub async fn fake_api(
        answer: impl Fn(&Asked) -> (u16, String) + Send + Sync + 'static,
    ) -> (String, Seen) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let seen: Seen = Arc::default();
        let log = seen.clone();
        let answer = Arc::new(answer);
        tokio::spawn(async move {
            loop {
                let (mut conn, _) = listener.accept().await.unwrap();
                let (log, answer) = (log.clone(), answer.clone());
                tokio::spawn(async move {
                    let mut data = Vec::new();
                    let mut buf = [0u8; 4096];
                    let (head, body) = loop {
                        let n = conn.read(&mut buf).await.unwrap();
                        data.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&data).to_string();
                        let Some((head, body)) = text.split_once("\r\n\r\n") else {
                            continue;
                        };
                        let length = (head.lines())
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")?
                                    .parse()
                                    .ok()
                            })
                            .unwrap_or(0usize);
                        if body.len() >= length {
                            break (head.to_string(), body.to_string());
                        }
                    };
                    let (line, head) = head.split_once("\r\n").unwrap_or((&head, ""));
                    let line = line.trim_end_matches(" HTTP/1.1").to_string();
                    let asked = Asked {
                        line,
                        head: head.to_ascii_lowercase(),
                        body,
                    };
                    let (status, answer) = answer(&asked);
                    log.lock().unwrap().push(asked);
                    let response = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n{answer}",
                        answer.len(),
                        if status == 429 {
                            "Retry-After: 0\r\n"
                        } else {
                            ""
                        },
                    );
                    let _ = conn.write_all(response.as_bytes()).await;
                });
            }
        });
        (api, seen)
    }

    pub fn lines(seen: &Seen) -> Vec<String> {
        seen.lock()
            .unwrap()
            .iter()
            .map(|a| a.line.clone())
            .collect()
    }

    #[test]
    fn the_zones_a_name_may_be_in_are_those_it_is_under() {
        let all: Vec<&str> = zones_of("_acme-challenge.a.example.com").collect();
        assert_eq!(
            all,
            [
                "_acme-challenge.a.example.com",
                "a.example.com",
                "example.com"
            ]
        );
        assert_eq!(
            within("_acme-challenge.a.example.com", "example.com", "@"),
            "_acme-challenge.a"
        );
        assert_eq!(within("example.com", "example.com", "@"), "@");
        assert_eq!(
            challenge_name("*.a.example.com"),
            "_acme-challenge.a.example.com"
        );
    }

    #[tokio::test]
    async fn a_request_turned_away_for_coming_too_often_is_sent_again() {
        let count = Arc::new(Mutex::new(0));
        let counted = count.clone();
        let (api, seen) = fake_api(move |_| {
            let mut count = counted.lock().unwrap();
            *count += 1;
            match *count {
                1 | 2 => (429, "{}".into()),
                _ => (200, "{\"ok\":true}".into()),
            }
        })
        .await;
        let client = Api::new("Test").unwrap();
        let (status, body) = client
            .send(client.client.get(format!("{api}/x")))
            .await
            .unwrap();
        assert_eq!((status.as_u16(), &body[..]), (200, &b"{\"ok\":true}"[..]));
        assert_eq!(lines(&seen).len(), 3);
    }
}
