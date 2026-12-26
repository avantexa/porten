//! Asks another service whether a request may proceed, the way single
//! sign-on gateways such as Authelia or oauth2-proxy expect.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::HeaderValue;
use porten_base::connectors::http::Connector;
use porten_base::http::{RequestHeader, ResponseHeader};
use porten_base::prelude::*;

use crate::config::{self, Matcher};

/// How long the auth service gets to answer.
const TIMEOUT: Duration = Duration::from_secs(10);
/// How long its address is used before it is looked up again.
const DNS_INTERVAL: Duration = Duration::from_secs(10);
/// How long an unused connection to it is kept.
const IDLE: Duration = Duration::from_secs(60);
/// More than any login page or error message needs.
const MAX_BODY: usize = 1024 * 1024;

/// Headers that belong to one connection and are not passed along.
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "content-length",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

thread_local! {
    /// One connection pool per worker thread, since a connection is tied to
    /// the runtime of the thread that opened it.
    static CONNECTOR: Arc<Connector> = Arc::new(Connector::new(None));
}

pub struct ForwardAuth {
    pub matcher: Matcher,
    pub when: crate::config::When,
    upstream: config::Upstream,
    uri: String,
    /// Lowercase names of the headers passed on from the auth service's
    /// answer to the upstream.
    copy: Vec<String>,
    address: Mutex<Option<(Instant, SocketAddr)>>,
}

pub enum Verdict {
    /// Go ahead, with these headers for the upstream.
    Allowed(Vec<(String, HeaderValue)>),
    /// Answer the client with what the auth service said.
    Denied(Box<ResponseHeader>, Bytes),
}

/// What the auth service is told about the request, beyond its headers.
pub struct Asked<'a> {
    pub client: Option<std::net::IpAddr>,
    pub tls: bool,
    pub host: &'a str,
}

impl ForwardAuth {
    pub fn new(rule: &config::ForwardAuth) -> ForwardAuth {
        ForwardAuth {
            matcher: rule.matcher.clone(),
            when: rule.when.clone(),
            upstream: rule.upstream.clone(),
            uri: rule.uri.clone(),
            copy: rule
                .copy_headers
                .iter()
                .map(|h| h.to_ascii_lowercase())
                .collect(),
            address: Mutex::new(None),
        }
    }

    pub fn copied(&self) -> &[String] {
        &self.copy
    }

    async fn address(&self) -> Result<SocketAddr> {
        if let Some((at, addr)) = *self.address.lock().unwrap()
            && at.elapsed() < DNS_INTERVAL
        {
            return Ok(addr);
        }
        let target = (self.upstream.host.as_str(), self.upstream.port);
        let addr = tokio::net::lookup_host(target)
            .await
            .ok()
            .and_then(|mut found| found.next())
            .ok_or_else(|| {
                Error::explain(
                    ConnectNoRoute,
                    format!("cannot resolve the auth service {}", self.upstream),
                )
                .into_up()
            })?;
        *self.address.lock().unwrap() = Some((Instant::now(), addr));
        Ok(addr)
    }

    /// The request sent to the auth service: a GET for its endpoint that
    /// carries the original request's headers (cookies above all) and a
    /// description of what was asked for.
    fn request(&self, original: &RequestHeader, asked: &Asked) -> Result<RequestHeader> {
        let mut req = RequestHeader::build("GET", self.uri.as_bytes(), None)?;
        for (name, value) in original.headers.iter() {
            // What the request was for, the service is told below and by
            // nobody else: not by the client in the headers that say so to
            // a service behind another kind of proxy. Nor is it asked to
            // wait for a body that is not coming.
            // Spelled with an underscore, it is the same header to a
            // service that reads headers as CGI does.
            let name_is = name.as_str();
            let spelled = name_is.replace('_', "-");
            let told_here = crate::headers::is_claim(&spelled)
                || spelled.starts_with("x-original-")
                || spelled == "x-rewrite-url"
                || name_is == "expect";
            if !HOP_BY_HOP.contains(&name_is) && !told_here {
                req.append_header(name.clone(), value.clone())?;
            }
        }
        if !req.headers.contains_key("host") && !asked.host.is_empty() {
            req.insert_header("Host", asked.host)?;
        }
        let uri = original.uri.path_and_query().map_or("/", |p| p.as_str());
        req.insert_header("X-Forwarded-Method", original.method.as_str())?;
        req.insert_header(
            "X-Forwarded-Proto",
            if asked.tls { "https" } else { "http" },
        )?;
        req.insert_header("X-Forwarded-Host", asked.host)?;
        req.insert_header("X-Forwarded-Uri", uri)?;
        if let Some(client) = asked.client {
            req.insert_header("X-Forwarded-For", client.to_string())?;
        }
        Ok(req)
    }

    pub async fn check(&self, original: &RequestHeader, asked: &Asked<'_>) -> Result<Verdict> {
        let mut peer = match &self.upstream.unix {
            Some(path) => {
                let at = crate::upstream::unix_addr(path);
                crate::upstream::http_peer(&at, false, String::new())
            }
            None => HttpPeer::new(
                self.address().await?,
                self.upstream.tls,
                self.upstream.host.clone(),
            ),
        };
        peer.options.connection_timeout = Some(Duration::from_secs(3));
        let connector = CONNECTOR.with(Arc::clone);
        let (mut session, _reused) = connector
            .get_http_session(&peer)
            .await
            .map_err(|e| e.into_up())?;
        session.set_read_timeout(Some(TIMEOUT));
        session.set_write_timeout(Some(TIMEOUT));
        let exchange = async {
            session
                .write_request_header(Box::new(self.request(original, asked)?))
                .await?;
            session.finish_request_body().await?;
            session.read_response_header().await?;
            // "Go on" and early hints are not the answer. A few of them
            // are read past; a service that sends nothing else has none.
            for _ in 0..8 {
                match session.response_header() {
                    Some(interim) if interim.status.is_informational() => {
                        session.read_response_header().await?;
                    }
                    _ => break,
                }
            }
            if (session.response_header()).is_none_or(|h| h.status.is_informational()) {
                return Error::e_explain(ReadError, "the auth service did not answer");
            }
            let mut body = Vec::new();
            while let Some(chunk) = session.read_response_body().await? {
                if body.len() + chunk.len() > MAX_BODY {
                    return Error::e_explain(ReadError, "the auth service's answer is too large");
                }
                body.extend_from_slice(&chunk);
            }
            Ok(Bytes::from(body))
        };
        let body = exchange.await.map_err(|e: Box<Error>| e.into_up())?;
        let answer = session
            .response_header()
            .ok_or_else(|| Error::explain(InternalError, "auth answer without a header"))?;

        let verdict = if answer.status.is_success() {
            let copied = self.copy.iter().flat_map(|name| {
                let values = answer.headers.get_all(name.as_str());
                values.iter().map(move |v| (name.clone(), v.clone()))
            });
            Verdict::Allowed(copied.collect())
        } else {
            let mut denied = ResponseHeader::build(answer.status, None)?;
            for (name, value) in answer.headers.iter() {
                if !HOP_BY_HOP.contains(&name.as_str()) {
                    denied.append_header(name.clone(), value.clone())?;
                }
            }
            denied.insert_header("Content-Length", body.len().to_string())?;
            Verdict::Denied(Box::new(denied), body)
        };
        connector
            .release_http_session(session, &peer, Some(IDLE))
            .await;
        Ok(verdict)
    }
}
