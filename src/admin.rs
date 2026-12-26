//! The admin endpoint, for orchestrators and monitoring: `/healthz` says
//! the process is alive, `/readyz` says it should receive traffic, and
//! `/metrics`, `/upstreams` and `/certificates` say how it is doing.
//!
//! It answers whoever can reach its address, and so it only answers what
//! anyone there may know. What is for whoever runs the proxy (the config,
//! the bans, lifting one, a reload) is asked through the control socket,
//! which only the proxy's own user can open, see `crate::reload`. An address
//! says where a request came from and not who sent it: on the machine
//! itself that is every user and every container that shares its network.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use porten_base::server::ShutdownWatch;
use porten_base::services::background::BackgroundService;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

use crate::config::APP;
use crate::state::State;

pub struct Admin {
    pub state: Arc<State>,
    pub listener: crate::takeover::Listener,
}

/// What answering a request needs, shared by the connections being served.
struct Served {
    state: Arc<State>,
}

/// How many connections are served at once. Probes and a monitoring system
/// need a handful; each one is an open file out of the few kept back for
/// everything that is not a client.
const AT_ONCE: usize = 16;
/// How long a connection gets, from being taken to being answered.
const PATIENCE: Duration = Duration::from_secs(10);

/// A request as far as this endpoint cares: its first line, and whether a
/// page in a browser sent it.
struct Request {
    method: String,
    path: String,
    from_a_page: bool,
}

/// Whether the headers of a request say that a page in a browser sent it.
/// A browser on a machine that reaches this port asks what pages from
/// anywhere tell it to, and how the proxy is doing is not for them.
fn from_a_page<'a>(headers: impl Iterator<Item = (&'a str, &'a str)>) -> bool {
    headers.into_iter().any(|(name, value)| {
        let name = name.trim();
        name.eq_ignore_ascii_case("origin")
            || (name.eq_ignore_ascii_case("sec-fetch-site")
                && !matches!(value.trim(), "none" | "same-origin"))
    })
}

struct Reply {
    status: &'static str,
    content_type: &'static str,
    body: String,
}

const TEXT: &str = "text/plain; charset=utf-8";
const METRICS: &str = "text/plain; version=0.0.4";
const JSON: &str = "application/json";

fn text(status: &'static str, body: impl Into<String>) -> Reply {
    Reply {
        status,
        content_type: TEXT,
        body: body.into(),
    }
}

fn json(value: serde_json::Value) -> Reply {
    Reply {
        status: "200 OK",
        content_type: JSON,
        body: format!("{value}\n"),
    }
}

/// The command that answers what a path of this endpoint used to, before
/// those were moved to where only the proxy's own user can ask.
fn moved(path: &str) -> Option<&'static str> {
    match path {
        "/config" => Some("show-config"),
        "/reload" => Some("reload"),
        "/security" => Some("security"),
        _ if path.starts_with("/security/bans/") => Some("unban <address>"),
        _ => None,
    }
}

impl Admin {
    /// Binds right away so that a port conflict stops startup.
    pub fn bind(state: Arc<State>, addr: SocketAddr) -> Result<Admin, String> {
        // The one the proxy before this one answered on, if this one takes
        // over from it: whoever asks after its health is answered all along.
        let listener = crate::takeover::Listener::at(&format!("admin {addr}"), addr)
            .map_err(|e| format!("cannot listen on admin address {addr}: {e}"))?;
        Ok(Admin { state, listener })
    }
}

/// Why this proxy is not to be sent clients, if it is not: what `/readyz`
/// and the `ready` command say.
pub fn not_ready(state: &State) -> Option<&'static str> {
    if state.draining.load(Ordering::Relaxed) || crate::stop::stopping() {
        return Some("shutting down");
    }
    let caught_up = state.caught_up.get();
    if !caught_up.is_none_or(|caught_up| caught_up.load(Ordering::Relaxed)) {
        return Some("waiting to hear what the other replicas know");
    }
    None
}

impl Served {
    fn response(&self, request: &Request) -> Reply {
        let path = request.path.split('?').next().unwrap_or("");
        if request.from_a_page {
            return text("403 Forbidden", "this is not for pages in a browser\n");
        }
        if let Some(command) = moved(path) {
            return text(
                "404 Not Found",
                format!(
                    "this is not asked over the network: run `{APP} {command}` as the user the proxy runs as\n"
                ),
            );
        }
        if !matches!(request.method.as_str(), "GET" | "HEAD") {
            return match path {
                "/healthz" | "/readyz" | "/metrics" | "/upstreams" | "/certificates" => {
                    text("405 Method Not Allowed", "method not allowed\n")
                }
                _ => text("404 Not Found", "not found\n"),
            };
        }
        match path {
            "/healthz" => text("200 OK", "ok\n"),
            "/readyz" => match not_ready(&self.state) {
                Some(why) => text("503 Service Unavailable", format!("{why}\n")),
                None => text("200 OK", "ready\n"),
            },
            "/metrics" => {
                let runtime = self.state.runtime.load();
                Reply {
                    status: "200 OK",
                    content_type: METRICS,
                    body: crate::metrics::render(&runtime, &self.state.certs),
                }
            }
            "/upstreams" => {
                // An upstream shared by several routes is healthy if all of
                // them say so.
                let mut upstreams: BTreeMap<String, bool> = BTreeMap::new();
                for pool in &self.state.runtime.load().pools {
                    for (addr, healthy) in pool.health() {
                        *upstreams.entry(addr).or_insert(true) &= healthy;
                    }
                }
                json(serde_json::Value::Array(
                    upstreams
                        .into_iter()
                        .map(|(address, healthy)| {
                            serde_json::json!({"address": address, "healthy": healthy})
                        })
                        .collect(),
                ))
            }
            "/certificates" => json(serde_json::Value::Array(
                self.state
                    .certs
                    .report()
                    .into_iter()
                    .map(|(host, ready, expires)| {
                        let expires =
                            SystemTime::UNIX_EPOCH + Duration::from_secs(expires.max(0) as u64);
                        serde_json::json!({
                            "host": host,
                            "ready": ready,
                            "expires": humantime::format_rfc3339_seconds(expires).to_string(),
                        })
                    })
                    .collect(),
            )),
            _ => text("404 Not Found", "not found\n"),
        }
    }

    /// Reads the head of one request. Nothing here takes a body.
    async fn read(conn: &mut TcpStream) -> Option<Request> {
        let mut data = Vec::new();
        let mut buf = [0u8; 4096];
        let head_end = loop {
            if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                break end + 4;
            }
            // A client that only sends a request line is answered too.
            if data.len() > 16 * 1024 {
                return None;
            }
            match conn.read(&mut buf).await {
                Ok(0) | Err(_) if data.contains(&b'\n') => break data.len(),
                Ok(0) | Err(_) => return None,
                Ok(n) => data.extend_from_slice(&buf[..n]),
            }
        };
        let head = String::from_utf8_lossy(&data[..head_end]).to_string();
        let mut lines = head.lines();
        let mut first = lines.next()?.split(' ');
        let (method, path) = (first.next()?.to_string(), first.next()?.to_string());
        Some(Request {
            method,
            path,
            from_a_page: from_a_page(lines.filter_map(|line| line.split_once(':'))),
        })
    }

    /// Answers the one request of a connection. `asked` is set once the
    /// request has been read.
    async fn serve(&self, mut conn: TcpStream, asked: &AtomicBool) {
        let Some(request) = Self::read(&mut conn).await else {
            return;
        };
        asked.store(true, Ordering::Relaxed);
        let reply = self.response(&request);
        // The length is that of the body even when a HEAD leaves it out.
        let length = reply.body.len();
        let body = if request.method == "HEAD" {
            ""
        } else {
            &reply.body
        };
        let reply = format!(
            "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}",
            reply.status, reply.content_type
        );
        let _ = conn.write_all(reply.as_bytes()).await;
    }
}

#[async_trait]
impl BackgroundService for Admin {
    /// Keeps answering after shutdown begins, so `/readyz` can report 503
    /// while in-flight requests drain.
    async fn start(&self, mut shutdown: ShutdownWatch) {
        // It may be another proxy's still: see `takeover::Listener`.
        let listener = tokio::select! {
            listener = self.listener.get() => listener,
            _ = shutdown.changed() => return,
        };
        let listener = match listener {
            Ok(l) => l,
            Err(e) => {
                log::error!("admin endpoint unavailable: {e}");
                return;
            }
        };
        let served = Arc::new(Served {
            state: self.state.clone(),
        });
        // The connections being served, the oldest first, each with whether
        // its request has been read.
        let mut open: VecDeque<(JoinHandle<()>, Arc<AtomicBool>)> = VecDeque::new();
        // How long to wait before accepting again after a failure. A
        // failure such as having no files left does not go away by asking
        // again at once, and asking in a loop would only burn CPU.
        let mut pause = Duration::ZERO;
        loop {
            tokio::select! {
                _ = shutdown.changed(), if !self.state.draining.load(Ordering::Relaxed) => {
                    self.state.draining.store(true, Ordering::Relaxed);
                    // Another proxy has taken over and answers here from
                    // now on, on this very socket: whoever asks is to hear
                    // of that one, which is ready, and not of this one,
                    // which is leaving. What was asked already is answered.
                    if crate::takeover::handed_over() {
                        break;
                    }
                }
                accepted = listener.accept() => match accepted {
                    Ok((conn, _)) => {
                        pause = Duration::ZERO;
                        // Each connection is served on its own, so that one
                        // that says nothing keeps no probe waiting. When
                        // there are too many, the one that has said nothing
                        // for longest makes way: a probe says what it wants
                        // at once, so it is never the one.
                        open.retain(|(serving, _)| !serving.is_finished());
                        if open.len() >= AT_ONCE {
                            let silent = open.iter().position(|(_, asked)| !asked.load(Ordering::Relaxed));
                            match silent.and_then(|at| open.remove(at)) {
                                Some((serving, _)) => serving.abort(),
                                // Every one of them is being answered.
                                None => continue,
                            }
                        }
                        let (served, asked) = (served.clone(), Arc::new(AtomicBool::new(false)));
                        let serving = {
                            let asked = asked.clone();
                            tokio::spawn(async move {
                                let _ = tokio::time::timeout(PATIENCE, served.serve(conn, &asked)).await;
                            })
                        };
                        open.push_back((serving, asked));
                    }
                    Err(e) => {
                        if pause.is_zero() {
                            log::error!("admin endpoint cannot accept a connection: {e}");
                        }
                        pause = (pause * 2).clamp(Duration::from_millis(5), Duration::from_secs(1));
                        tokio::time::sleep(pause).await;
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_for_the_operator_is_not_asked_here() {
        for path in [
            "/config",
            "/reload",
            "/security",
            "/security/bans/203.0.113.1",
        ] {
            assert!(moved(path).is_some(), "{path}");
        }
        for path in [
            "/healthz",
            "/readyz",
            "/metrics",
            "/upstreams",
            "/certificates",
            "/",
        ] {
            assert!(moved(path).is_none(), "{path}");
        }
    }

    #[test]
    fn a_request_says_whether_a_page_sent_it() {
        let from_a_page = |headers: &[(&str, &str)]| from_a_page(headers.iter().copied());
        assert!(!from_a_page(&[]));
        assert!(!from_a_page(&[("Host", "127.0.0.1:9180")]));
        assert!(from_a_page(&[("Origin", "https://evil.example")]));
        assert!(from_a_page(&[("origin", "null")]));
        assert!(from_a_page(&[("Sec-Fetch-Site", "cross-site")]));
        assert!(from_a_page(&[("Sec-Fetch-Site", "same-site")]));
        assert!(!from_a_page(&[("Sec-Fetch-Site", "none")]));
        assert!(!from_a_page(&[("Sec-Fetch-Site", "same-origin")]));
    }
}
