//! Pages for errors, and for a site that is down for maintenance.
//!
//! `errors 502 503 504 /srv/errors/down.html` answers the proxy's own
//! errors of those statuses on a site with the file, in place of its few
//! words of text. With `{ upstream }`, the errors that the site's upstreams
//! answer are replaced with it too, for browsers: only for a request that
//! asks for HTML, never for a gRPC call or an answer in JSON, which a
//! program reads.
//!
//! The files are read when a config is loaded, and again at every reload,
//! and are served from memory. `{status}` and `{text}` in one are the
//! status and its words, and `{trace}` the id of the trace the request is
//! part of, where the site is traced: nothing the client wrote is written
//! into a page. The id is hex the proxy wrote, its own or one a trusted
//! proxy's `traceparent` said, which was read as hex.
//!
//! `maintenance` says what a site answers while it is down for maintenance,
//! which `porten maintenance on <site>` begins and `off` ends: `503` with
//! `Retry-After`, but for the clients it allows, and for `/robots.txt`,
//! which a search engine that is told 503 there stops reading the site
//! for. That a site is down is kept in the storage, where a restart, and
//! the other replicas, find it.

use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock};

use arc_swap::ArcSwap;
use bytes::Bytes;
use porten_base::prelude::*;
use porten_base::proxy::Session;

use crate::client::Net;
use crate::config::{Config, Statuses};
use crate::tls::storage::Storage;
use crate::trace::TraceId;

/// The largest page that is read.
const LARGEST: u64 = 1024 * 1024;
/// What a site down for maintenance says with no page of its own.
const DOWN: &str = "Down for maintenance\n";
/// Where it is kept which sites are down.
const KEPT: &str = "maintenance";

/// A page, read from its file.
#[derive(Debug)]
pub struct Page {
    content: Bytes,
    content_type: String,
    /// Whether it has `{status}`, `{text}` or `{trace}` in it.
    filled: bool,
}

/// Whether a page has anything in it that is filled for an answer.
fn fills(content: &[u8]) -> bool {
    ["{status}", "{text}", "{trace}"]
        .iter()
        .any(|word| content.windows(word.len()).any(|w| w == word.as_bytes()))
}

impl Page {
    fn read(file: &std::path::Path, what: &str) -> Result<Page, String> {
        let failed = |e: std::io::Error| format!("cannot read the {what} {}: {e}", file.display());
        let size = std::fs::metadata(file).map_err(failed)?.len();
        if size > LARGEST {
            return Err(format!(
                "the {what} {} is {size} bytes, more than the {LARGEST} a page may be",
                file.display()
            ));
        }
        let content = std::fs::read(file).map_err(failed)?;
        let mime = mime_guess::from_path(file).first_or_octet_stream();
        let content_type = match mime.type_() {
            mime_guess::mime::TEXT => format!("{mime}; charset=utf-8"),
            _ => mime.to_string(),
        };
        Ok(Page {
            filled: fills(&content),
            content: Bytes::from(content),
            content_type,
        })
    }

    /// The page for an answer of `status` to a request of `trace`.
    pub fn body(&self, status: u16, trace: Option<&TraceId>) -> Bytes {
        if !self.filled {
            return self.content.clone();
        }
        let text = http::StatusCode::from_u16(status)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("Error");
        let trace = trace.map(|trace| crate::trace::hex(trace));
        let page = String::from_utf8_lossy(&self.content);
        Bytes::from(
            page.replace("{status}", &status.to_string())
                .replace("{text}", text)
                .replace("{trace}", trace.as_deref().unwrap_or_default()),
        )
    }

    pub fn content_type(&self) -> &str {
        &self.content_type
    }
}

/// What a site is down with.
#[derive(Debug)]
pub struct Down {
    page: Option<Arc<Page>>,
    retry_after: Option<u64>,
    allow: Vec<Net>,
}

/// What the errors of a request are answered with: the pages of its site,
/// where it has any, and the trace it is part of, which a page may show.
#[derive(Clone, Copy, Default)]
pub struct Errors<'a> {
    pub pages: Option<&'a Pages>,
    pub trace: Option<&'a TraceId>,
}

/// The pages of a site.
#[derive(Debug, Default)]
pub struct Pages {
    errors: Vec<(Vec<Statuses>, Arc<Page>, bool)>,
    pub down: Option<Down>,
}

impl Pages {
    /// The page for errors of `status`, of upstreams' errors if `upstream`:
    /// one for that status before one for all of its hundred.
    pub fn error(&self, status: u16, upstream: bool) -> Option<&Arc<Page>> {
        let of = |exact: bool| {
            self.errors.iter().find(|(statuses, _, _)| {
                statuses
                    .iter()
                    .any(|s| s.covers(status) && matches!(s, Statuses::One(_)) == exact)
            })
        };
        let (_, page, for_upstreams) = of(true).or_else(|| of(false))?;
        (!upstream || *for_upstreams).then_some(page)
    }

    /// What a site down for maintenance answers `client`, unless it lets
    /// it through: the page, and how long to wait.
    pub fn down_for(
        &self,
        client: Option<std::net::IpAddr>,
    ) -> Option<(Option<&Arc<Page>>, Option<u64>)> {
        let down = self.down.as_ref()?;
        if client.is_some_and(|ip| down.allow.iter().any(|net| net.contains(ip))) {
            return None;
        }
        let page = down.page.as_ref().or_else(|| self.error(503, false));
        Some((page, down.retry_after))
    }
}

/// The pages of each site of `config`, in its order.
pub fn load(config: &Config) -> Result<Vec<Arc<Pages>>, String> {
    let mut out = Vec::with_capacity(config.sites.len());
    // A file named by several sites is read once.
    let mut read: Vec<(std::path::PathBuf, Arc<Page>)> = Vec::new();
    let mut page = |file: &std::path::Path, what: &str| -> Result<Arc<Page>, String> {
        if let Some((_, page)) = read.iter().find(|(f, _)| f == file) {
            return Ok(page.clone());
        }
        let page = Arc::new(Page::read(file, what)?);
        read.push((file.to_path_buf(), page.clone()));
        Ok(page)
    };
    for site in &config.sites {
        let mut pages = Pages::default();
        for error in &site.errors {
            let read = page(&error.file, "error page")?;
            pages
                .errors
                .push((error.statuses.clone(), read, error.upstream));
        }
        if let Some(maintenance) = &site.maintenance {
            let read = match &maintenance.file {
                Some(file) => Some(page(file, "maintenance page")?),
                None => None,
            };
            pages.down = Some(Down {
                page: read,
                retry_after: maintenance.retry_after,
                allow: maintenance.allow.clone(),
            });
        }
        out.push(Arc::new(pages));
    }
    Ok(out)
}

/// Writes a complete answer of the proxy's own: the site's page for
/// `status` if it has one, and else `said`.
pub async fn respond(
    session: &mut Session,
    errors: Errors<'_>,
    status: u16,
    headers: &[(&'static str, String)],
    said: &str,
) -> Result<()> {
    let Some(page) = errors.pages.and_then(|pages| pages.error(status, false)) else {
        return crate::proxy::respond(session, status, headers, said.to_string()).await;
    };
    page_answer(session, status, headers, page, errors.trace).await
}

/// Writes `page` as a complete answer of `status` to a request of `trace`.
pub async fn page_answer(
    session: &mut Session,
    status: u16,
    headers: &[(&'static str, String)],
    page: &Page,
    trace: Option<&TraceId>,
) -> Result<()> {
    let body = page.body(status, trace);
    let mut header = ResponseHeader::build(status, Some(headers.len() + 3))?;
    for (name, value) in headers {
        header.insert_header(*name, value)?;
    }
    header.insert_header("Content-Type", page.content_type())?;
    header.insert_header("Content-Length", body.len().to_string())?;
    // An error is no page to keep: the next request may be answered.
    header.insert_header("Cache-Control", "no-store")?;
    let head = session.req_header().method == http::Method::HEAD;
    session
        .write_response_header(Box::new(header), head)
        .await?;
    if !head {
        session.write_response_body(Some(body), true).await?;
    }
    Ok(())
}

/// The answer of a site down for maintenance.
pub async fn down(
    session: &mut Session,
    page: Option<&Arc<Page>>,
    retry_after: Option<u64>,
    trace: Option<&TraceId>,
) -> Result<()> {
    let headers: Vec<(&'static str, String)> = retry_after
        .map(|seconds| ("Retry-After", seconds.to_string()))
        .into_iter()
        .collect();
    match page {
        Some(page) => page_answer(session, 503, &headers, page, trace).await,
        None => crate::proxy::respond(session, 503, &headers, DOWN).await,
    }
}

/// Whether a request is a browser's asking for a page, whose answer of an
/// upstream's error can be replaced with one of the site's pages.
pub fn browsing(req: &http::request::Parts) -> bool {
    let navigates = req
        .headers
        .get("sec-fetch-mode")
        .is_some_and(|mode| mode == "navigate");
    let html = (req.headers.get_all(http::header::ACCEPT).iter())
        .filter_map(|value| value.to_str().ok())
        .any(|value| value.to_ascii_lowercase().contains("text/html"));
    navigates || html
}

/// Whether an upstream's answer is one for a program to read, which is
/// passed on as it is.
pub fn for_programs(response: &ResponseHeader) -> bool {
    let kind = response.headers.get(http::header::CONTENT_TYPE);
    let kind = kind
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let kind = kind
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_string();
    kind == "application/json" || kind.ends_with("+json") || kind.starts_with("application/grpc")
}

/// The headers of an upstream's answer that say what its body is, which
/// go with the body that is replaced.
pub const OF_THE_BODY: &[&str] = &[
    "content-type",
    "content-length",
    "content-encoding",
    "content-range",
    "content-language",
    "content-disposition",
    "content-location",
    "transfer-encoding",
    "etag",
    "last-modified",
    "accept-ranges",
    "cache-control",
    "expires",
];

/// The names of the sites that are down for maintenance.
static MAINTAINED: LazyLock<ArcSwap<BTreeSet<String>>> = LazyLock::new(ArcSwap::default);

/// Whether the site called `name` is down for maintenance.
pub fn is_down(name: &str) -> bool {
    MAINTAINED.load().contains(name)
}

/// The key a site's being down is kept under: the name made into what any
/// storage takes, as names with a `*` or a `:` are not.
fn key(name: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, name.as_bytes());
    let hex: String = digest.as_ref()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{KEPT}/{hex}")
}

/// Reads again which sites are down, as kept in the storage by this proxy
/// or another.
pub async fn refresh(storage: &dyn Storage) -> std::io::Result<()> {
    let kept = storage.list(KEPT).await?;
    let names: BTreeSet<String> = (kept.into_iter())
        .filter_map(|(_, name)| String::from_utf8(name).ok())
        .collect();
    if **MAINTAINED.load() != names {
        MAINTAINED.store(Arc::new(names));
    }
    Ok(())
}

/// Takes the site called `name` down for maintenance, or brings it back.
pub async fn set(storage: &dyn Storage, name: &str, down: bool) -> std::io::Result<()> {
    match down {
        true => storage.store(&key(name), name.as_bytes()).await?,
        false => storage.delete(&key(name)).await?,
    }
    let mut names = (**MAINTAINED.load()).clone();
    match down {
        true => names.insert(name.to_string()),
        false => names.remove(name),
    };
    MAINTAINED.store(Arc::new(names));
    Ok(())
}

/// The sites that are down, of those that `names` has.
pub fn down_of<'a>(names: impl Iterator<Item = &'a str>) -> Vec<String> {
    let down = MAINTAINED.load();
    names
        .filter(|name| down.contains(*name))
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(text: &str) -> Arc<Page> {
        Arc::new(Page {
            content: Bytes::from(text.to_string()),
            content_type: "text/html; charset=utf-8".into(),
            filled: fills(text.as_bytes()),
        })
    }

    #[test]
    fn a_page_for_one_status_comes_before_one_for_its_hundred() {
        let pages = Pages {
            errors: vec![
                (vec![Statuses::Class(5)], page("five"), true),
                (
                    vec![Statuses::One(502), Statuses::One(504)],
                    page("gone"),
                    false,
                ),
            ],
            down: None,
        };
        assert_eq!(pages.error(502, false).unwrap().body(502, None), "gone");
        assert_eq!(pages.error(503, false).unwrap().body(503, None), "five");
        assert!(pages.error(404, false).is_none());
        // Only those said to be for upstreams' errors are.
        assert_eq!(pages.error(503, true).unwrap().body(503, None), "five");
        assert!(pages.error(502, true).is_none());
    }

    #[test]
    fn a_page_is_filled_with_the_status_and_the_trace_and_nothing_else() {
        let filled = page("<h1>{status} {text}</h1>{path}");
        assert_eq!(
            filled.body(503, None),
            "<h1>503 Service Unavailable</h1>{path}"
        );
        assert_eq!(filled.body(599, None), "<h1>599 Error</h1>{path}");
        // The trace, where there is one, and nothing where there is not.
        let traced = page("<p>Reference: {trace}</p>");
        assert!(traced.filled);
        let trace: TraceId = *b"\x4b\xf9\x2f\x35\x77\xb3\x4d\xa6\xa3\xce\x92\x9d\x0e\x0e\x47\x36";
        assert_eq!(
            traced.body(502, Some(&trace)),
            "<p>Reference: 4bf92f3577b34da6a3ce929d0e0e4736</p>"
        );
        assert_eq!(traced.body(502, None), "<p>Reference: </p>");
        // A page with none of them is served as it was read.
        assert!(!page("<p>{tracing}</p>").filled);
    }

    #[test]
    fn browsers_are_told_from_programs() {
        let req = |headers: &[(&str, &str)]| {
            let mut req = http::Request::builder().uri("/");
            for (name, value) in headers {
                req = req.header(*name, *value);
            }
            req.body(()).unwrap().into_parts().0
        };
        assert!(browsing(&req(&[(
            "accept",
            "text/html,application/xhtml+xml,*/*;q=0.8"
        )])));
        assert!(browsing(&req(&[("sec-fetch-mode", "navigate")])));
        assert!(!browsing(&req(&[("accept", "application/json")])));
        assert!(!browsing(&req(&[])));
        let answer = |kind: &str| {
            let mut head = ResponseHeader::build(500, None).unwrap();
            head.insert_header("content-type", kind).unwrap();
            for_programs(&head)
        };
        assert!(answer("application/json; charset=utf-8"));
        assert!(answer("application/problem+json"));
        assert!(!answer("text/html"));
    }
}
