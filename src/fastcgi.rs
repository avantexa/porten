//! Runs PHP through a FastCGI server such as php-fpm.
//!
//! One directive does what a PHP site needs: a file that exists is served
//! as it is, a `.php` script that exists is run, and any other path goes to
//! `index.php`, the front controller of the application.
//!
//! A FastCGI server runs one request at a time in each of a few workers,
//! five in php-fpm as it comes, and a worker is busy until all of its
//! answer has been taken off it. So the answer is taken as fast as the
//! server gives it, into memory, and passed on to the client from there:
//! a megabyte of each answer at the most, and 64 MiB for all at once.
//! Beyond that an answer is read as fast as its client takes it, which is
//! how nginx (`fastcgi_buffers`) and Apache bound it as well. The server's
//! connection is closed with the end of the answer, since that is when
//! php-fpm has the worker go on to the next request.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use bytes::Bytes;
use porten_base::http::ResponseHeader;
use porten_base::prelude::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::config::{FastCgiAddress, Matcher};
use crate::files::{self, Files, Resolved};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const SCRIPT_SUFFIX: &str = ".php";
const INDEX: &str = "index.php";

// Record types of the FastCGI protocol.
const BEGIN_REQUEST: u8 = 1;
const END_REQUEST: u8 = 3;
const PARAMS: u8 = 4;
const STDIN: u8 = 5;
const STDOUT: u8 = 6;
const STDERR: u8 = 7;
/// What we ask of the server: answer one request, then close.
const RESPONDER: [u8; 8] = [0, 1, 0, 0, 0, 0, 0, 0];
const REQUEST_ID: u16 = 1;
/// How much of what a script writes to its error output is logged.
const MAX_STDERR: usize = 2048;
/// A response whose headers are longer than this is refused.
const MAX_HEAD: usize = 64 * 1024;
/// How much of an answer is taken off the server ahead of its client.
const AHEAD: usize = 1 << 20;
/// And of all answers together.
const AHEAD_IN_ALL: usize = 64 << 20;

/// What is left of `AHEAD_IN_ALL`, in bytes.
static LEFT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(AHEAD_IN_ALL);

/// A piece of an answer on its way from the server to the client.
struct Piece {
    content: Bytes,
    /// What says where it is, until the client has it.
    _kept: Kept,
}

enum Kept {
    /// In memory, ahead of the client: counted there until it is written.
    Ahead {
        _all: tokio::sync::SemaphorePermit<'static>,
        of_this: Arc<AtomicUsize>,
        bytes: usize,
    },
    /// The server is not read from again until the client has this.
    Awaited(#[allow(dead_code)] tokio::sync::oneshot::Sender<()>),
}

impl Drop for Kept {
    fn drop(&mut self) {
        if let Kept::Ahead { of_this, bytes, .. } = self {
            of_this.fetch_sub(*bytes, Relaxed);
        }
    }
}

/// Reads the answer off `server`, which has `timeout` to say something
/// each time, and passes what the script printed to `pieces`. Returns at
/// the end of the answer, or when it breaks off, with what the script wrote
/// to its error output, having closed the connection.
async fn answer_of(
    mut server: Box<dyn Io>,
    timeout: Duration,
    pieces: tokio::sync::mpsc::UnboundedSender<Piece>,
) -> (Vec<u8>, Result<()>) {
    let mut complaints = Vec::new();
    let ended = read_answer(&mut server, timeout, pieces, &mut complaints).await;
    (complaints, ended)
}

async fn read_answer(
    server: &mut Box<dyn Io>,
    timeout: Duration,
    pieces: tokio::sync::mpsc::UnboundedSender<Piece>,
    complaints: &mut Vec<u8>,
) -> Result<()> {
    let silent = || Error::explain(HTTPStatus(504), "the FastCGI server did not answer in time");
    let broken = |e: std::io::Error| {
        Error::explain(HTTPStatus(502), format!("the FastCGI server hung up: {e}"))
    };
    let ahead = Arc::new(AtomicUsize::new(0));
    // Only what the script prints is an answer: error output and empty
    // records do not give it more time.
    let mut until = tokio::time::Instant::now() + timeout;
    loop {
        let mut header = [0u8; 8];
        let read = async {
            server.read_exact(&mut header).await?;
            let length = u16::from_be_bytes([header[4], header[5]]) as usize;
            let mut content = vec![0u8; length + header[6] as usize];
            server.read_exact(&mut content).await?;
            content.truncate(length);
            Ok::<_, std::io::Error>(content)
        };
        let content = tokio::time::timeout_at(until, read)
            .await
            .map_err(|_| silent())?
            .map_err(broken)?;
        match header[1] {
            STDOUT if content.is_empty() => {}
            STDOUT => {
                let bytes = content.len();
                let room = ahead.load(Relaxed) + bytes <= AHEAD;
                let all = match room {
                    true => LEFT.try_acquire_many(bytes as u32).ok(),
                    false => None,
                };
                let (kept, written) = match all {
                    Some(all) => {
                        ahead.fetch_add(bytes, Relaxed);
                        let of_this = ahead.clone();
                        let _all = all;
                        (
                            Kept::Ahead {
                                _all,
                                of_this,
                                bytes,
                            },
                            None,
                        )
                    }
                    None => {
                        let (written, wait) = tokio::sync::oneshot::channel();
                        (Kept::Awaited(written), Some(wait))
                    }
                };
                let piece = Piece {
                    content: Bytes::from(content),
                    _kept: kept,
                };
                // Nobody takes it: the client has gone, and so does this.
                if pieces.send(piece).is_err() {
                    return Ok(());
                }
                if let Some(written) = written {
                    // Done when it is written, or dropped unwritten.
                    let _ = written.await;
                }
                until = tokio::time::Instant::now() + timeout;
            }
            STDERR => {
                let room = MAX_STDERR.saturating_sub(complaints.len());
                complaints.extend_from_slice(&content[..content.len().min(room)]);
            }
            END_REQUEST => return Ok(()),
            _ => {}
        }
    }
}

/// Ends a task when dropped: the reading of an answer whose client has
/// gone, and with it the server's connection.
struct Ended<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for Ended<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub struct Php {
    pub address: FastCgiAddress,
    /// How long the server may take to connect, and to say anything.
    pub timeout: Duration,
    pub max_body: u64,
    /// Extra variables for every script.
    pub env: Vec<(String, String)>,
    /// The directory of the application, and how its other files are served.
    pub files: Files,
}

/// What the script is told about the request, beyond its headers.
pub struct Request<'a> {
    /// What its errors are answered with.
    pub errors: crate::pages::Errors<'a>,
    pub client: Option<IpAddr>,
    pub host: &'a str,
    pub port: u16,
    pub tls: bool,
    /// The site's headers, with the request's placeholders filled in.
    pub headers: &'a crate::headers::Edits,
    /// Whether the client has been banned since its request was let in,
    /// by other requests of its at the same time: what the script answers
    /// is not passed on then, nor the cookie it sets.
    pub banned: &'a (dyn Fn() -> bool + Sync),
    /// Given the body once it is read whole: whether the request is
    /// refused for what is in it. For a body that was not looked at before
    /// it came here, since its client took its time.
    pub body_read: &'a (dyn Fn(&[u8]) -> bool + Sync),
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// The script a path runs, relative to the root, and what follows it in
/// the path: `blog/index.php/2024` is `blog/index.php` and `/2024`.
fn split_script(relative: &str) -> Option<(&str, &str)> {
    let mut from = 0;
    while let Some(found) = relative[from..].find(SCRIPT_SUFFIX) {
        let end = from + found + SCRIPT_SUFFIX.len();
        if relative[end..].is_empty() || relative[end..].starts_with('/') {
            return Some(relative.split_at(end));
        }
        from = end;
    }
    None
}

/// The real path of `relative` under `root`, if it is a file inside it.
async fn file_in(root: &Path, relative: &Path) -> Option<PathBuf> {
    let path = tokio::fs::canonicalize(root.join(relative)).await.ok()?;
    let meta = tokio::fs::metadata(&path).await.ok()?;
    (path.starts_with(root) && meta.is_file()).then_some(path)
}

/// Appends one name and value of the request's parameters.
fn param(out: &mut Vec<u8>, name: &str, value: &str) {
    for len in [name.len(), value.len()] {
        if len < 128 {
            out.push(len as u8);
        } else {
            out.extend_from_slice(&(len as u32 | 0x8000_0000).to_be_bytes());
        }
    }
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(value.as_bytes());
}

/// Appends `content` as records of one type, followed by the empty record
/// that ends the stream.
fn stream(out: &mut Vec<u8>, kind: u8, content: &[u8]) {
    for chunk in content.chunks(65535).chain(std::iter::once(&[][..])) {
        record(out, kind, chunk);
    }
}

fn record(out: &mut Vec<u8>, kind: u8, content: &[u8]) {
    let [id_high, id_low] = REQUEST_ID.to_be_bytes();
    let [len_high, len_low] = (content.len() as u16).to_be_bytes();
    out.extend_from_slice(&[1, kind, id_high, id_low, len_high, len_low, 0, 0]);
    out.extend_from_slice(content);
}

/// The status and headers a script printed before its output.
fn parse_head(head: &str) -> Result<ResponseHeader> {
    let mut status = None;
    let mut headers = Vec::new();
    for line in head.lines().filter(|l| !l.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("status") {
            status = value
                .split(' ')
                .next()
                .and_then(|code| code.parse::<u16>().ok());
        } else {
            headers.push((name.to_string(), value.to_string()));
        }
    }
    let redirect = headers
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case("location"));
    let status = status.unwrap_or(if redirect { 302 } else { 200 });
    let mut response = ResponseHeader::build(status, Some(headers.len() + 2))
        .or_err(HTTPStatus(502), "the script sent an invalid status")?;
    for (name, value) in headers {
        // A header the script got wrong is dropped, not the response.
        let _ = response.append_header(name, value);
    }
    Ok(response)
}

impl Php {
    async fn connect(&self) -> Result<Box<dyn Io>> {
        let unreachable = |e: std::io::Error| {
            Error::explain(
                HTTPStatus(502),
                format!("cannot reach the FastCGI server at {}: {e}", self.address),
            )
        };
        let connecting = async {
            Ok::<Box<dyn Io>, std::io::Error>(match &self.address {
                FastCgiAddress::Tcp(host, port) => {
                    let server = tokio::net::TcpStream::connect((host.as_str(), *port)).await?;
                    // The request goes out in several writes, none of which
                    // is to wait for the one before to be acknowledged.
                    server.set_nodelay(true)?;
                    Box::new(server)
                }
                FastCgiAddress::Unix(path) => {
                    Box::new(tokio::net::UnixStream::connect(path).await?)
                }
            })
        };
        match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
            Ok(connected) => connected.map_err(unreachable),
            Err(_) => Err(unreachable(std::io::ErrorKind::TimedOut.into())),
        }
    }

    /// Serves the request: a file as it is, or the output of a script.
    pub async fn serve(
        &self,
        session: &mut Session,
        matcher: &Matcher,
        request: &Request<'_>,
    ) -> Result<()> {
        let root = &self.files.root;
        let url_path = session.req_header().uri.path().to_string();
        let relative = match files::resolve(matcher, &url_path) {
            Resolved::File(p) => p,
            // The redirect and the refusals are the file server's.
            _ => {
                return files::serve(
                    session,
                    &self.files,
                    request.headers,
                    matcher,
                    request.errors,
                )
                .await;
            }
        };
        let Ok(root) = tokio::fs::canonicalize(root).await else {
            return crate::pages::respond(session, request.errors, 404, &[], "Not found\n").await;
        };
        let relative_text = relative.to_string_lossy().to_string();

        // Where the application is mounted: "" or "/app".
        let mount = match matcher {
            Matcher::Prefix(p) if p.ends_with('/') => p.trim_end_matches('/'),
            _ => "",
        };
        let run = |script: PathBuf, name: String, path_info: String| Script {
            file: script,
            name: format!("{mount}/{name}"),
            path_info,
            root: root.clone(),
        };

        // A script named in the path, if it exists: nothing else is ever
        // run, whatever the path looks like.
        if let Some((script, path_info)) = split_script(&relative_text)
            && let Some(file) = file_in(&root, Path::new(script)).await
        {
            let script = run(file, script.to_string(), path_info.to_string());
            return self.run(session, &script, request).await;
        }
        let target = root.join(&relative);
        match tokio::fs::metadata(&target).await {
            Ok(meta) if meta.is_file() => {
                return files::serve(
                    session,
                    &self.files,
                    request.headers,
                    matcher,
                    request.errors,
                )
                .await;
            }
            Ok(meta) if meta.is_dir() => {
                let index = relative.join(INDEX);
                match file_in(&root, &index).await {
                    // Without the slash, relative links in the page break.
                    Some(_) if !url_path.ends_with('/') => {
                        return files::serve(
                            session,
                            &self.files,
                            request.headers,
                            matcher,
                            request.errors,
                        )
                        .await;
                    }
                    Some(file) => {
                        let script = run(file, index.to_string_lossy().to_string(), String::new());
                        return self.run(session, &script, request).await;
                    }
                    None if file_in(&root, &relative.join("index.html")).await.is_some() => {
                        return files::serve(
                            session,
                            &self.files,
                            request.headers,
                            matcher,
                            request.errors,
                        )
                        .await;
                    }
                    None => {}
                }
            }
            _ => {}
        }
        // Everything else is the application's to answer.
        match file_in(&root, Path::new(INDEX)).await {
            Some(file) => {
                let script = run(file, INDEX.to_string(), String::new());
                self.run(session, &script, request).await
            }
            None => crate::pages::respond(session, request.errors, 404, &[], "Not found\n").await,
        }
    }

    async fn run(
        &self,
        session: &mut Session,
        script: &Script,
        request: &Request<'_>,
    ) -> Result<()> {
        // The server wants the length up front, so the body is read whole.
        let mut body = Vec::new();
        // A body that was read already, to be looked at, is with the session.
        if let Some(read) = session.get_retry_buffer() {
            body.extend_from_slice(&read);
        }
        // A length that says the body is too long is refused before the
        // client is told to send it.
        let declared = (session.req_header().headers)
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
        // So is one that was read already, without a length.
        if declared.is_some_and(|n| n > self.max_body) || body.len() as u64 > self.max_body {
            session.set_keepalive(None);
            return crate::pages::respond(
                session,
                request.errors,
                413,
                &[],
                "Request body too large\n",
            )
            .await;
        }
        crate::proxy::go_on(session).await?;
        // It keeps the pace of any body, or the request is answered 408.
        let from = Some(std::time::Instant::now());
        while let Some(chunk) = crate::proxy::next_of_body(session, from).await? {
            if (body.len() + chunk.len()) as u64 > self.max_body {
                session.set_keepalive(None);
                return crate::pages::respond(
                    session,
                    request.errors,
                    413,
                    &[],
                    "Request body too large\n",
                )
                .await;
            }
            body.extend_from_slice(&chunk);
        }
        // The body may have taken its time: the script is not run for a
        // client banned meanwhile, nor for a body that is refused now that
        // it is here.
        if (request.body_read)(&body) || (request.banned)() {
            session.set_keepalive(None);
            return crate::proxy::respond(session, 403, &[], "Forbidden\n").await;
        }

        let mut message = Vec::with_capacity(2048);
        record(&mut message, BEGIN_REQUEST, &RESPONDER);
        stream(
            &mut message,
            PARAMS,
            &self.params(session, script, request, body.len()),
        );

        let mut server = self.connect().await?;
        let silent =
            || Error::explain(HTTPStatus(504), "the FastCGI server did not answer in time");
        let broken = |e: std::io::Error| {
            Error::explain(HTTPStatus(502), format!("the FastCGI server hung up: {e}"))
        };
        // The body goes as it is, each piece behind its record's header:
        // it is held once, and no longer than it takes to send.
        let sending = async {
            server.write_all(&message).await?;
            for chunk in body.chunks(65535).chain(std::iter::once(&[][..])) {
                let mut header = Vec::with_capacity(8);
                record(&mut header, STDIN, &[]);
                header[4..6].copy_from_slice(&(chunk.len() as u16).to_be_bytes());
                server.write_all(&header).await?;
                server.write_all(chunk).await?;
            }
            server.flush().await
        };
        tokio::time::timeout(self.timeout, sending)
            .await
            .map_err(|_| silent())?
            .map_err(broken)?;
        drop((body, message));

        // The answer is read by a task of its own, which does not wait for
        // the client: see the top of this file.
        let (pieces, mut arriving) = tokio::sync::mpsc::unbounded_channel();
        let mut reading = Ended(tokio::spawn(answer_of(server, self.timeout, pieces)));

        let head_only = session.req_header().method == http::Method::HEAD;
        // Output before the blank line that ends the script's headers.
        let mut head: Option<Vec<u8>> = Some(Vec::new());
        while let Some(piece) = arriving.recv().await {
            match &mut head {
                Some(seen) => {
                    seen.extend_from_slice(&piece.content);
                    let end = seen
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .map(|i| (i, 4))
                        .or_else(|| seen.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2)));
                    let Some((end, gap)) = end else {
                        if seen.len() > MAX_HEAD {
                            return Error::e_explain(
                                HTTPStatus(502),
                                "the script's headers are too long",
                            );
                        }
                        continue;
                    };
                    let rest = Bytes::copy_from_slice(&seen[end + gap..]);
                    let mut response = parse_head(&String::from_utf8_lossy(&seen[..end]))?;
                    if !response.headers.contains_key(http::header::CONTENT_LENGTH) {
                        response.insert_header("Transfer-Encoding", "chunked")?;
                    }
                    request.headers.response(&mut response, &())?;
                    if (request.banned)() {
                        session.set_keepalive(None);
                        return crate::proxy::respond(session, 403, &[], "Forbidden\n").await;
                    }
                    session
                        .write_response_header(Box::new(response), false)
                        .await?;
                    head = None;
                    if !rest.is_empty() && !head_only {
                        session.write_response_body(Some(rest), false).await?;
                    }
                }
                None if head_only => {}
                None => {
                    session
                        .write_response_body(Some(piece.content.clone()), false)
                        .await?;
                }
            }
        }
        // The answer is over, or broke off: the task says which, and what
        // the script had to complain of either way.
        let (complaints, ended) = match (&mut reading.0).await {
            Ok(ended) => ended,
            Err(e) => (
                Vec::new(),
                Error::e_explain(InternalError, format!("reading the answer: {e}")),
            ),
        };
        if !complaints.is_empty() {
            log::warn!(
                "{} wrote to its error output: {}",
                script.name,
                String::from_utf8_lossy(&complaints).trim_end()
            );
        }
        // What the client has of an answer that broke off cannot be taken
        // back: its connection is closed on it, which tells it.
        ended?;
        if head.is_some() {
            return Error::e_explain(HTTPStatus(502), "the script ended without a response");
        }
        session.write_response_body(None, true).await
    }

    /// The CGI variables of the request, encoded.
    fn params(
        &self,
        session: &Session,
        script: &Script,
        request: &Request<'_>,
        body_len: usize,
    ) -> Vec<u8> {
        let req = session.req_header();
        let header = |name: http::HeaderName| {
            req.headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
        };
        let uri = req.uri.path_and_query().map_or("/", |p| p.as_str());
        let mut out = Vec::with_capacity(1024);
        let mut set = |name: &str, value: &str| param(&mut out, name, value);
        set("GATEWAY_INTERFACE", "CGI/1.1");
        set("SERVER_SOFTWARE", crate::config::APP);
        set("SERVER_PROTOCOL", "HTTP/1.1");
        set("REQUEST_METHOD", req.method.as_str());
        set("REQUEST_URI", uri);
        set("QUERY_STRING", req.uri.query().unwrap_or(""));
        set("SCRIPT_FILENAME", &script.file.to_string_lossy());
        set("SCRIPT_NAME", &script.name);
        set("DOCUMENT_URI", &script.name);
        set("PATH_INFO", &script.path_info);
        set("DOCUMENT_ROOT", &script.root.to_string_lossy());
        set("CONTENT_TYPE", header(http::header::CONTENT_TYPE));
        set("CONTENT_LENGTH", &body_len.to_string());
        set("SERVER_NAME", request.host);
        set("SERVER_PORT", &request.port.to_string());
        set("REQUEST_SCHEME", if request.tls { "https" } else { "http" });
        if request.tls {
            set("HTTPS", "on");
        }
        set(
            "REMOTE_ADDR",
            &request.client.map(|ip| ip.to_string()).unwrap_or_default(),
        );
        set("REMOTE_PORT", "0");
        for (name, value) in &self.env {
            set(name, value);
        }
        for (name, value) in &req.headers {
            // "Proxy" would become HTTP_PROXY, which scripts take for the
            // proxy they should send their own requests through.
            let Ok(value) = value.to_str() else { continue };
            if name == "proxy" || name == http::header::CONTENT_LENGTH {
                continue;
            }
            // Nor one with an underscore: it would be the same variable as
            // the header with a hyphen in that place, and a script could
            // not tell `Client_Cert` or `X_Forwarded_For`, which anyone may
            // send, from the header that a proxy vouches for.
            if name.as_str().contains('_') {
                continue;
            }
            let name = format!(
                "HTTP_{}",
                name.as_str().to_ascii_uppercase().replace('-', "_")
            );
            set(&name, value);
        }
        out
    }
}

struct Script {
    /// The file to run, as the FastCGI server finds it.
    file: PathBuf,
    /// Its path in the URL, such as `/blog/index.php`.
    name: String,
    /// What followed the script in the URL.
    path_info: String,
    root: PathBuf,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As many records of what a script printed, each as long as one can
    /// be, and the end of the answer.
    async fn printed(mut php: tokio::io::DuplexStream, records: usize) {
        let mut out = Vec::new();
        record(&mut out, STDOUT, &vec![b'x'; 65535]);
        for _ in 0..records {
            php.write_all(&out).await.unwrap();
        }
        let mut end = Vec::new();
        record(&mut end, STDERR, b"a complaint");
        record(&mut end, END_REQUEST, &[0; 8]);
        php.write_all(&end).await.unwrap();
        // Until the other end has closed.
        let _ = php.read(&mut [0u8; 1]).await;
    }

    #[tokio::test]
    async fn an_answer_is_read_ahead_only_so_far() {
        let wait = || tokio::time::sleep(Duration::from_millis(200));
        let held = || AHEAD_IN_ALL - LEFT.available_permits();

        // A megabyte and a half, printed as fast as it is read.
        let (php, ours) = tokio::io::duplex(64 * 1024);
        let (pieces, mut arriving) = tokio::sync::mpsc::unbounded_channel();
        let reading = tokio::spawn(answer_of(Box::new(ours), Duration::from_secs(5), pieces));
        let printing = tokio::spawn(printed(php, 24));
        // A megabyte of it is read with nobody taking it, and one record
        // more, which waits to be taken before the next is read.
        wait().await;
        assert!(!reading.is_finished());
        assert_eq!(held(), 16 * 65535);
        assert_eq!(arriving.len(), 17);
        // As it is taken, the rest comes, and what was held is given back.
        let mut got = 0;
        while let Some(piece) = arriving.recv().await {
            got += piece.content.len();
        }
        assert_eq!(got, 24 * 65535);
        let (complaints, ended) = reading.await.unwrap();
        assert!(ended.is_ok());
        assert_eq!(complaints, b"a complaint");
        assert_eq!(held(), 0);
        // The connection is closed at the end of the answer.
        printing.await.unwrap();

        // An answer of less is read to its end, and its connection closed,
        // with all of it still to be taken.
        let (php, ours) = tokio::io::duplex(64 * 1024);
        let (pieces, mut arriving) = tokio::sync::mpsc::unbounded_channel();
        let reading = tokio::spawn(answer_of(Box::new(ours), Duration::from_secs(5), pieces));
        printed(php, 12).await;
        assert!(reading.await.unwrap().1.is_ok());
        assert_eq!((arriving.len(), held()), (12, 12 * 65535));

        // With the memory for all answers in use, one is read as it is taken.
        let rest = LEFT
            .try_acquire_many((AHEAD_IN_ALL - held()) as u32)
            .unwrap();
        let (php, ours) = tokio::io::duplex(64 * 1024);
        let (pieces, mut taken) = tokio::sync::mpsc::unbounded_channel();
        let reading = tokio::spawn(answer_of(Box::new(ours), Duration::from_secs(5), pieces));
        let printing = tokio::spawn(printed(php, 3));
        wait().await;
        assert_eq!(taken.len(), 1);
        drop(taken.recv().await);
        wait().await;
        assert_eq!(taken.len(), 1);
        // A client that goes takes the reading with it.
        drop(taken);
        assert!(reading.await.unwrap().1.is_ok());
        printing.await.unwrap();
        drop(rest);
        while arriving.recv().await.is_some() {}
        assert_eq!(held(), 0);
    }

    #[tokio::test]
    async fn only_what_a_script_prints_gives_it_more_time() {
        let (mut php, ours) = tokio::io::duplex(64 * 1024);
        let (pieces, _arriving) = tokio::sync::mpsc::unbounded_channel();
        let began = std::time::Instant::now();
        let reading = tokio::spawn(answer_of(
            Box::new(ours),
            Duration::from_millis(400),
            pieces,
        ));
        // Error output and empty records, more often than it has time for.
        let complaining = tokio::spawn(async move {
            let mut out = Vec::new();
            record(&mut out, STDERR, b"still at it");
            record(&mut out, STDOUT, b"");
            while php.write_all(&out).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        // It is told as one that said nothing, with what it complained of.
        let (complaints, ended) = reading.await.unwrap();
        assert_eq!(ended.unwrap_err().etype(), &HTTPStatus(504));
        assert!(complaints.starts_with(b"still at it"));
        assert!(
            began.elapsed() < Duration::from_secs(3),
            "{:?}",
            began.elapsed()
        );
        complaining.await.unwrap();
    }

    #[test]
    fn finds_the_script_in_a_path() {
        assert_eq!(split_script("index.php"), Some(("index.php", "")));
        assert_eq!(
            split_script("blog/index.php/2024/first"),
            Some(("blog/index.php", "/2024/first"))
        );
        // Only a whole name counts.
        assert_eq!(split_script("a.phpx/b.php"), Some(("a.phpx/b.php", "")));
        assert_eq!(split_script("image.php.jpg"), None);
        assert_eq!(split_script("uploads/photo.jpg"), None);
        assert_eq!(split_script(""), None);
    }

    #[test]
    fn encodes_parameters_and_records() {
        let mut out = Vec::new();
        param(&mut out, "A", "bc");
        assert_eq!(out, [1, 2, b'A', b'b', b'c']);
        let mut out = Vec::new();
        param(&mut out, "N", &"x".repeat(300));
        assert_eq!(out[..6], [1, 0x80, 0, 1, 0x2c, b'N']);
        assert_eq!(out.len(), 6 + 300);

        let mut out = Vec::new();
        stream(&mut out, STDIN, b"hi");
        assert_eq!(
            out,
            [
                1, STDIN, 0, 1, 0, 2, 0, 0, b'h', b'i', 1, STDIN, 0, 1, 0, 0, 0, 0
            ]
        );
        // More than one record can hold is split.
        let mut out = Vec::new();
        stream(&mut out, STDIN, &vec![7u8; 70_000]);
        assert_eq!(out.len(), 70_000 + 3 * 8);
        assert_eq!(out[4..6], [0xff, 0xff]);
    }

    #[test]
    fn reads_what_a_script_printed() {
        let page =
            parse_head("Content-Type: text/html\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2").unwrap();
        assert_eq!(page.status, 200);
        assert_eq!(page.headers.get_all("set-cookie").iter().count(), 2);
        let missing = parse_head("Status: 404 Not Found\nContent-Type: text/plain").unwrap();
        assert_eq!(missing.status, 404);
        let moved = parse_head("Location: /login").unwrap();
        assert_eq!(moved.status, 302);
        let moved = parse_head("Status: 301\r\nLocation: /new\r\nbad header line").unwrap();
        assert_eq!((moved.status.as_u16(), moved.headers.len()), (301, 1));
    }
}
