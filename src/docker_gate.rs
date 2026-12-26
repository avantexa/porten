//! `porten docker-gate`: the Docker API, but only what the proxy reads.
//!
//! Whoever may speak to Docker's socket is root on the machine: mounting it
//! read-only changes nothing, since every call is a request written to it.
//! A proxy is what faces the internet, so it is given this gate instead,
//! which runs in a container of its own with the socket and lets through
//! the four calls that sites from labels need, all reads of what containers
//! there are: `GET /_ping`, `GET /version`, `GET /events` and
//! `GET /containers/json`, under a version or not. Not a container's
//! details (`/containers/{id}/json` has its environment, where secrets
//! often are), its logs, its files or anything that changes something.
//!
//! Nothing of a request is passed on but its path and query, which are
//! checked: the request to Docker is written here anew, and is the only one
//! on its connection. Whatever else a client sends is not read.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::Semaphore;

/// The longest head of a request that is read.
const HEAD: usize = 8 * 1024;
/// How long a client has to send it.
const SEND: Duration = Duration::from_secs(10);
/// Connections at once: the proxy needs two.
const AT_ONCE: usize = 64;

/// What a request asks for, if it is let through: the path and query to
/// ask Docker for.
pub(crate) fn allowed(head: &[u8]) -> Result<String, &'static str> {
    let text = std::str::from_utf8(head).map_err(|_| "not a request")?;
    let mut lines = text.split("\r\n");
    let line = lines.next().unwrap_or_default();
    let mut words = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err("not a request");
    };
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err("not a request");
    }
    // A body would be read by Docker as the next request.
    for header in lines {
        let name = header.split(':').next().unwrap_or_default().trim();
        if name.eq_ignore_ascii_case("content-length") {
            let value = header
                .split_once(':')
                .map(|(_, v)| v.trim())
                .unwrap_or_default();
            if value != "0" {
                return Err("a request with a body");
            }
        }
        if name.eq_ignore_ascii_case("transfer-encoding") || name.eq_ignore_ascii_case("upgrade") {
            return Err("a request with a body");
        }
    }
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    // Under a version, `/v1.47/...`, or not.
    let bare = match path.strip_prefix("/v") {
        Some(rest) => match rest.split_once('/') {
            Some((version, rest)) if is_version(version) => format!("/{rest}"),
            _ => return Err("a call that is not let through"),
        },
        None => path.to_string(),
    };
    let (methods, queried): (&[&str], bool) = match bare.as_str() {
        "/_ping" => (&["GET", "HEAD"], false),
        "/version" => (&["GET"], false),
        "/events" | "/containers/json" => (&["GET"], true),
        _ => return Err("a call that is not let through"),
    };
    if !methods.contains(&method) {
        return Err("a call that is not let through");
    }
    match query {
        None => Ok(path.to_string()),
        Some(_) if !queried => Err("a call that is not let through"),
        // What a filter is written with, and nothing that could end the
        // line or start another.
        Some(query)
            if query.len() <= 2048
                && (query.bytes())
                    .all(|b| b.is_ascii_alphanumeric() || b"%=&_.-+:,".contains(&b)) =>
        {
            Ok(target.to_string())
        }
        Some(_) => Err("a call that is not let through"),
    }
}

fn is_version(text: &str) -> bool {
    match text.split_once('.') {
        Some((major, minor)) => {
            !major.is_empty()
                && !minor.is_empty()
                && major.len() <= 2
                && minor.len() <= 3
                && (major.bytes().chain(minor.bytes())).all(|b| b.is_ascii_digit())
        }
        None => false,
    }
}

/// Reads the head of a request, up to the empty line.
async fn head(client: &mut (impl AsyncRead + Unpin)) -> Option<Vec<u8>> {
    let mut head = Vec::with_capacity(1024);
    let mut byte = [0u8; 1024];
    loop {
        let read = client.read(&mut byte).await.ok()?;
        if read == 0 {
            return None;
        }
        head.extend_from_slice(&byte[..read]);
        if let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            head.truncate(end);
            return Some(head);
        }
        if head.len() > HEAD {
            return None;
        }
    }
}

async fn serve(mut client: impl AsyncRead + AsyncWrite + Unpin, docker: &Path) {
    let Ok(Some(head)) = tokio::time::timeout(SEND, head(&mut client)).await else {
        return;
    };
    let target = match allowed(&head) {
        Ok(target) => target,
        Err(why) => {
            let line =
                String::from_utf8_lossy(head.split(|b| *b == b'\r').next().unwrap_or_default());
            let line: String = line.chars().filter(|c| !c.is_control()).take(200).collect();
            eprintln!("porten docker-gate: refused {why}: {line}");
            let body = format!("{{\"message\":\"porten docker-gate: refused {why}\"}}\n");
            let answer = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = client.write_all(answer.as_bytes()).await;
            let _ = client.shutdown().await;
            return;
        }
    };
    let method = if head.starts_with(b"HEAD ") {
        "HEAD"
    } else {
        "GET"
    };
    let mut upstream = match UnixStream::connect(docker).await {
        Ok(upstream) => upstream,
        Err(e) => {
            eprintln!(
                "porten docker-gate: cannot reach Docker at {}: {e}",
                docker.display()
            );
            let _ = (client.write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ))
            .await;
            return;
        }
    };
    let request =
        format!("{method} {target} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n");
    if upstream.write_all(request.as_bytes()).await.is_err() {
        return;
    }
    // Docker's answer, to its end; what the client says after its request
    // is not passed on. But that it has gone is heard: the events that a
    // client has stopped following would otherwise hold their connection
    // until Docker next had something to say, and a gate that has as many
    // as it takes open answers nobody.
    let (mut heard, mut told) = tokio::io::split(client);
    let gone = async {
        let mut rest = [0u8; 1024];
        while let Ok(1..) = heard.read(&mut rest).await {}
    };
    // Only a client following the events is let go when it stops: one that
    // shuts its side once it has asked, as some tools do, is answered.
    // What is let through ends in `/events` only where it is the events,
    // under a version or not.
    let path = target.split('?').next().unwrap_or_default();
    let follows = path.ends_with("/events");
    tokio::select! {
        _ = tokio::io::copy(&mut upstream, &mut told) => {}
        _ = gone, if follows => {}
    }
    let _ = told.shutdown().await;
}

/// Where the gate listens: a Unix socket, or an address of TCP.
enum Listener {
    Unix(UnixListener),
    Tcp(TcpListener),
}

async fn listen(at: &str) -> Result<Listener, String> {
    if at.starts_with('/') {
        let path = Path::new(at);
        // A socket left by a gate that ended: nobody listens on it.
        if path.exists() && std::os::unix::net::UnixStream::connect(path).is_err() {
            std::fs::remove_file(path).map_err(|e| format!("cannot remove {at}: {e}"))?;
        }
        return UnixListener::bind(path)
            .map(Listener::Unix)
            .map_err(|e| format!("cannot listen on {at}: {e}"));
    }
    TcpListener::bind(at)
        .await
        .map(Listener::Tcp)
        .map_err(|e| format!("cannot listen on {at}: {e}"))
}

/// Runs the gate until it is stopped.
pub fn run(at: &str, docker: PathBuf) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start: {e}"))?;
    runtime.block_on(async move {
        let listener = listen(at).await?;
        let docker = Arc::new(docker);
        let room = Arc::new(Semaphore::new(AT_ONCE));
        eprintln!(
            "porten docker-gate: listening on {at}, letting through to {} what sites from labels read",
            docker.display()
        );
        let mut stop = std::pin::pin!(tokio::signal::ctrl_c());
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|e| format!("cannot wait for signals: {e}"))?;
        loop {
            let permit = tokio::select! {
                permit = room.clone().acquire_owned() => permit.expect("never closed"),
                _ = &mut stop => return Ok(()),
                _ = term.recv() => return Ok(()),
            };
            let docker = docker.clone();
            let accepted = tokio::select! {
                accepted = async {
                    match &listener {
                        Listener::Unix(listener) => listener.accept().await.map(|(s, _)| Either::Unix(s)),
                        Listener::Tcp(listener) => listener.accept().await.map(|(s, _)| Either::Tcp(s)),
                    }
                } => accepted,
                _ = &mut stop => return Ok(()),
                _ = term.recv() => return Ok(()),
            };
            match accepted {
                Ok(Either::Unix(stream)) => {
                    tokio::spawn(async move {
                        serve(stream, &docker).await;
                        drop(permit);
                    });
                }
                Ok(Either::Tcp(stream)) => {
                    tokio::spawn(async move {
                        serve(stream, &docker).await;
                        drop(permit);
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    })
}

enum Either {
    Unix(UnixStream),
    Tcp(tokio::net::TcpStream),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(line: &str) -> Result<String, &'static str> {
        allowed(format!("{line}\r\nHost: docker").as_bytes())
    }

    #[test]
    fn what_the_proxy_reads_is_let_through() {
        assert_eq!(asked("GET /_ping HTTP/1.1"), Ok("/_ping".into()));
        assert_eq!(asked("HEAD /_ping HTTP/1.1"), Ok("/_ping".into()));
        assert_eq!(
            asked("GET /v1.47/version HTTP/1.1"),
            Ok("/v1.47/version".into())
        );
        assert_eq!(
            asked(&format!("GET {} HTTP/1.1", crate::docker::LIST)),
            Ok(crate::docker::LIST.into())
        );
        assert_eq!(
            asked(&format!("GET {} HTTP/1.1", crate::docker::EVENTS)),
            Ok(crate::docker::EVENTS.into())
        );
    }

    #[test]
    fn nothing_else_is() {
        for line in [
            "GET /containers/abc/json HTTP/1.1",
            "GET /containers/abc/logs HTTP/1.1",
            "GET /containers/abc/archive?path=/etc HTTP/1.1",
            "GET /containers/json/../abc/json HTTP/1.1",
            "GET /v1.47/../containers/abc/json HTTP/1.1",
            "GET /vx/containers/json HTTP/1.1",
            "POST /containers/create HTTP/1.1",
            "POST /containers/json HTTP/1.1",
            "DELETE /containers/abc HTTP/1.1",
            "GET /images/json HTTP/1.1",
            "GET /secrets HTTP/1.1",
            "GET /version?x=1 HTTP/1.1",
            "GET /events?since=1 HTTP/1.1 extra",
            "GET /events?a=b\"c HTTP/1.1",
            "GET /events?a=b/../c HTTP/1.1",
            "GET /_ping HTTP/2.0",
            "GET /_ping",
        ] {
            assert!(asked(line).is_err(), "{line}");
        }
        // A query of the characters a filter takes is let through, an
        // encoded line end as well: Docker reads it as part of a value.
        assert!(asked("GET /events?a=b%0d%0a HTTP/1.1").is_ok());
        // A request with a body, which Docker would read as the next one.
        assert!(allowed(b"GET /_ping HTTP/1.1\r\nContent-Length: 50").is_err());
        assert!(allowed(b"GET /_ping HTTP/1.1\r\nTransfer-Encoding: chunked").is_err());
        assert!(allowed(b"GET /_ping HTTP/1.1\r\nContent-Length: 0").is_ok());
    }
}
