//! Static file serving.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use bytes::Bytes;
use porten_base::http::ResponseHeader;
use porten_base::prelude::*;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::config::Matcher;
use crate::headers::Edits;
use crate::proxy::{accepts, respond, set_compression};

const CHUNK: usize = 64 * 1024;

/// What a request path maps to, before touching the filesystem.
#[derive(Debug, PartialEq, Eq)]
pub enum Resolved {
    /// Path relative to the root directory.
    File(PathBuf),
    /// The directory was requested without its trailing slash.
    AddSlash,
    BadRequest,
    NotFound,
}

/// Maps a URL path to a path under the root. A `/dir/*` matcher mounts the
/// root at `/dir/`, so the prefix is removed. Dotfiles are never served,
/// except under `.well-known`.
pub fn resolve(matcher: &Matcher, url_path: &str) -> Resolved {
    let rest = match matcher {
        Matcher::Prefix(p) if p.ends_with('/') => match url_path.strip_prefix(p.as_str()) {
            Some(rest) => rest,
            None => return Resolved::AddSlash,
        },
        _ => url_path,
    };
    let Some(decoded) = percent_decode(rest) else {
        return Resolved::BadRequest;
    };
    if decoded.contains('\0') || decoded.contains('\\') {
        return Resolved::BadRequest;
    }
    let mut out = PathBuf::new();
    for part in decoded.split('/') {
        match part {
            "" | "." => {}
            ".." => return Resolved::BadRequest,
            p if p.starts_with('.') && p != ".well-known" => return Resolved::NotFound,
            p => out.push(p),
        }
    }
    Resolved::File(out)
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn content_type(path: &Path) -> String {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    if mime.type_() == "text" || mime.subtype() == "javascript" || mime.subtype() == "json" {
        format!("{mime}; charset=utf-8")
    } else {
        mime.to_string()
    }
}

/// What a `file_server` directive serves, and how.
pub struct Files {
    pub root: PathBuf,
    /// The site's response header changes.
    pub headers: Edits,
    /// List directories that have no index.
    pub browse: bool,
    /// The file to serve in place of a missing one.
    pub fallback: Option<PathBuf>,
    /// Serve `file.br`, `file.zst` or `file.gz` to clients that accept it.
    pub precompressed: bool,
}

/// A content encoding and the extension of files stored in it, smallest
/// output first.
type Encoding = (&'static str, &'static str);
const ENCODINGS: [Encoding; 3] = [("br", "br"), ("zstd", "zst"), ("gzip", "gz")];

/// The encodings a client accepts, from its `Accept-Encoding` headers, in
/// our order and not the client's.
fn accepted(headers: &[&str]) -> Vec<Encoding> {
    ENCODINGS
        .into_iter()
        .filter(|(name, _)| accepts(headers, name))
        .collect()
}

/// Opens the file for a request, following the rules above. `Err` carries
/// the HTTP status to answer with. If the file has a stored form in one of
/// `encodings`, the first such form is opened instead.
async fn open(
    root: &Path,
    relative: &Path,
    dir_ok: bool,
    browse: bool,
    encodings: &[Encoding],
) -> std::result::Result<Opened, u16> {
    let root = tokio::fs::canonicalize(root).await.map_err(|_| 404u16)?;
    // Canonicalizing resolves symlinks, so a link pointing outside the root
    // is caught by the prefix check.
    let mut path = tokio::fs::canonicalize(root.join(relative))
        .await
        .map_err(|_| 404u16)?;
    if !path.starts_with(&root) {
        return Err(404);
    }
    let mut meta = tokio::fs::metadata(&path).await.map_err(|_| 404u16)?;
    if meta.is_dir() {
        if !dir_ok {
            return Ok(Opened::Directory);
        }
        // The index is held to the root like any other file: a link named
        // index.html that points out of it is no index.
        let index = match tokio::fs::canonicalize(path.join("index.html")).await {
            Ok(index) if index.starts_with(&root) => tokio::fs::metadata(&index)
                .await
                .ok()
                .map(|meta| (index, meta)),
            _ => None,
        };
        (path, meta) = match index {
            Some(index) => index,
            None if browse => return Ok(Opened::Listing(path)),
            None => return Err(404),
        };
    }
    if !meta.is_file() {
        return Err(404);
    }
    let content_type = content_type(&path);
    let mut encoding = None;
    for (name, extension) in encodings {
        let mut stored = path.clone().into_os_string();
        stored.push(".");
        stored.push(extension);
        // The same checks as for the file itself: inside the root, and a
        // regular file.
        let Ok(stored) = tokio::fs::canonicalize(&stored).await else {
            continue;
        };
        match tokio::fs::metadata(&stored).await {
            Ok(m) if m.is_file() && stored.starts_with(&root) => {
                (path, encoding) = (stored, Some(*name));
                break;
            }
            _ => {}
        }
    }
    // What is sent is judged once more as it was opened: the name was
    // checked a moment ago, and whoever can write here may have put a link
    // or a pipe in its place since. A link is not followed, and a pipe is
    // not waited for.
    let file = tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .await
        .map_err(|_| 404u16)?;
    let meta = file.metadata().await.map_err(|_| 404u16)?;
    if !meta.is_file() {
        return Err(404);
    }
    Ok(Opened::File {
        file,
        len: meta.len(),
        modified: meta.modified().ok().filter(writable),
        content_type,
        encoding,
    })
}

enum Opened {
    File {
        file: tokio::fs::File,
        len: u64,
        modified: Option<SystemTime>,
        content_type: String,
        /// The content encoding the file is stored in, if not as it is.
        encoding: Option<&'static str>,
    },
    /// A directory requested without a trailing slash.
    Directory,
    /// A directory without an index, whose contents are to be listed.
    Listing(PathBuf),
}

/// For text between HTML tags and inside double-quoted attributes.
fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// A file name as one path segment of a URL.
fn url_escape(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

/// Whether a time can be written as a date in a header or a listing: from
/// 1970 to the year 9999. A file may say anything about when it was
/// changed, and the libraries that format dates panic outside that span.
fn writable(time: &std::time::SystemTime) -> bool {
    const YEAR_10000: u64 = 253_402_300_800;
    time.duration_since(std::time::UNIX_EPOCH)
        .is_ok_and(|since| since.as_secs() < YEAR_10000)
}

/// An HTML page listing a directory: folders first, then files, by name.
/// Dotfiles are left out, as they are never served.
async fn listing(dir: &Path, url_path: &str) -> std::io::Result<String> {
    let mut entries = Vec::new();
    let mut reader = tokio::fs::read_dir(dir).await?;
    while let Some(entry) = reader.next_entry().await? {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        // Follows symlinks, so a link to a folder is shown as a folder.
        let Ok(meta) = tokio::fs::metadata(entry.path()).await else {
            continue;
        };
        let modified = meta.modified().ok().filter(writable);
        entries.push((!meta.is_dir(), name, meta.len(), modified));
    }
    entries.sort();

    let title = html_escape(url_path);
    let mut page = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>Index of {title}</title>\n\
         <style>body{{font-family:system-ui,sans-serif;margin:2rem}}table{{border-collapse:collapse}}\
         td,th{{padding:.2rem 1.5rem .2rem 0;text-align:left}}td.n{{text-align:right}}\
         a{{text-decoration:none}}a:hover{{text-decoration:underline}}</style>\n\
         </head>\n<body>\n<h1>Index of {title}</h1>\n<table>\n\
         <tr><th>Name</th><th>Size</th><th>Modified</th></tr>\n"
    );
    if url_path != "/" {
        page.push_str("<tr><td><a href=\"../\">../</a></td><td></td><td></td></tr>\n");
    }
    for (is_file, name, len, modified) in entries {
        let slash = if is_file { "" } else { "/" };
        let size = if is_file {
            human_size(len)
        } else {
            String::new()
        };
        let modified = modified
            .map(|m| {
                humantime::format_rfc3339_seconds(m)
                    .to_string()
                    .replace('T', " ")
            })
            .unwrap_or_default();
        page.push_str(&format!(
            "<tr><td><a href=\"{}{slash}\">{}{slash}</a></td><td class=\"n\">{size}</td><td>{}</td></tr>\n",
            url_escape(&name),
            html_escape(&name),
            modified.trim_end_matches('Z'),
        ));
    }
    page.push_str("</table>\n</body>\n</html>\n");
    Ok(page)
}

/// `headers` are the site's, with the request's placeholders filled in
/// (`Edits::resolved`).
pub async fn serve(
    session: &mut Session,
    files: &Files,
    headers: &Edits,
    matcher: &Matcher,
    errors: crate::pages::Errors<'_>,
) -> Result<()> {
    let Files {
        root,
        headers: _,
        browse,
        fallback,
        precompressed,
    } = files;
    let (browse, precompressed) = (*browse, *precompressed);
    let req = session.req_header();
    let encodings = match precompressed {
        true => {
            let headers = req.headers.get_all(http::header::ACCEPT_ENCODING);
            let headers: Vec<&str> = headers.iter().filter_map(|v| v.to_str().ok()).collect();
            accepted(&headers)
        }
        false => Vec::new(),
    };
    let head = req.method == http::Method::HEAD;
    let allowed = head || req.method == http::Method::GET;
    let url_path = req.uri.path().to_string();
    let query = req.uri.query().map(|q| format!("?{q}")).unwrap_or_default();
    // A range is honoured unless the client makes it conditional: checking
    // If-Range needs validators we do not have, and the whole file is
    // always a correct answer.
    let range = match req.headers.get(http::header::IF_RANGE) {
        Some(_) => None,
        None => req
            .headers
            .get(http::header::RANGE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
    };
    let if_modified_since = req
        .headers
        .get(http::header::IF_MODIFIED_SINCE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| httpdate::parse_http_date(v).ok());
    if !allowed {
        return crate::pages::respond(session, errors, 405, &[("Allow", "GET, HEAD".into())], "")
            .await;
    }
    let with_slash = || format!("{url_path}/{query}");

    let relative = match resolve(matcher, &url_path) {
        Resolved::File(p) => p,
        Resolved::AddSlash => {
            let location = with_slash();
            return respond(session, 308, &[("Location", location)], "").await;
        }
        Resolved::BadRequest => {
            return crate::pages::respond(session, errors, 400, &[], "Bad request\n").await;
        }
        Resolved::NotFound => {
            return crate::pages::respond(session, errors, 404, &[], "Not found\n").await;
        }
    };

    let found = open(root, &relative, url_path.ends_with('/'), browse, &encodings).await;
    let opened = match (found, fallback) {
        // A single-page app answers for paths that only exist in the browser.
        (Err(404), Some(file)) => open(root, file, false, false, &encodings).await,
        (other, _) => other,
    };
    let (mut file, len, modified, content_type, encoding) = match opened {
        Ok(Opened::File {
            file,
            len,
            modified,
            content_type,
            encoding,
        }) => (file, len, modified, content_type, encoding),
        Ok(Opened::Directory) => {
            let location = with_slash();
            return respond(session, 308, &[("Location", location)], "").await;
        }
        Ok(Opened::Listing(dir)) => {
            let Ok(page) = listing(&dir, &url_path).await else {
                return crate::pages::respond(session, errors, 404, &[], "Not found\n").await;
            };
            let mut header = ResponseHeader::build(200, Some(3))?;
            header.insert_header("Content-Type", "text/html; charset=utf-8")?;
            header.insert_header("Content-Length", page.len().to_string())?;
            headers.response(&mut header, &())?;
            session
                .write_response_header(Box::new(header), head)
                .await?;
            let body = (!head).then(|| Bytes::from(page));
            return session.write_response_body(body, true).await;
        }
        Err(status) => {
            return crate::pages::respond(session, errors, status, &[], "Not found\n").await;
        }
    };

    // HTTP dates have one-second resolution, so compare whole seconds.
    let not_modified = modified
        .zip(if_modified_since)
        .is_some_and(|(m, since)| secs(m) <= secs(since));

    let mut header = ResponseHeader::build(if not_modified { 304 } else { 200 }, Some(4))?;
    if let Some(m) = modified {
        header.insert_header("Last-Modified", httpdate::fmt_http_date(m))?;
    }
    if precompressed {
        // What is sent depends on what the client accepts, which a cache
        // in between has to know.
        header.insert_header("Vary", "Accept-Encoding")?;
    }
    if let Some(encoding) = encoding {
        header.insert_header("Content-Encoding", encoding)?;
        // Already as small as it gets.
        set_compression(session, false);
    }
    if not_modified {
        headers.response(&mut header, &())?;
        session
            .write_response_header(Box::new(header), true)
            .await?;
        return session.write_response_body(None, true).await;
    }
    let (start, send) = match range.as_deref().map(|r| byte_range(r, len)) {
        None | Some(Range::Whole) => (0, len),
        Some(Range::Part(start, end)) => {
            header.set_status(206)?;
            header.insert_header("Content-Range", format!("bytes {start}-{end}/{len}"))?;
            // A part of the compressed form would not be the part asked for.
            set_compression(session, false);
            (start, end - start + 1)
        }
        Some(Range::Unsatisfiable) => {
            let total = format!("bytes */{len}");
            return crate::pages::respond(session, errors, 416, &[("Content-Range", total)], "")
                .await;
        }
    };
    header.insert_header("Content-Type", content_type)?;
    header.insert_header("Content-Length", send.to_string())?;
    header.insert_header("Accept-Ranges", "bytes")?;
    headers.response(&mut header, &())?;
    session
        .write_response_header(Box::new(header), head || send == 0)
        .await?;
    if head || send == 0 {
        return session.write_response_body(None, true).await;
    }
    if start > 0 {
        file.seek(std::io::SeekFrom::Start(start))
            .await
            .or_err(ReadError, "seeking in a static file")?;
    }

    // Send exactly that many bytes even if the file changes size underneath us.
    let mut remaining = send;
    let mut buf = vec![0u8; CHUNK];
    while remaining > 0 {
        let want = remaining.min(CHUNK as u64) as usize;
        let n = file
            .read(&mut buf[..want])
            .await
            .or_err(ReadError, "reading a static file")?;
        if n == 0 {
            return Error::e_explain(ReadError, "static file was truncated while being served");
        }
        remaining -= n as u64;
        session
            .write_response_body(Some(Bytes::copy_from_slice(&buf[..n])), remaining == 0)
            .await?;
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum Range {
    /// No usable range: send the whole file.
    Whole,
    /// First and last byte to send, both inside the file.
    Part(u64, u64),
    /// A valid range that lies outside the file.
    Unsatisfiable,
}

/// Reads a `Range` header for a file of `len` bytes. Only a single range of
/// bytes is supported; anything else is answered with the whole file, which
/// the standard allows.
fn byte_range(header: &str, len: u64) -> Range {
    let Some(spec) = header.trim().strip_prefix("bytes=") else {
        return Range::Whole;
    };
    let Some((first, last)) = spec.trim().split_once('-') else {
        return Range::Whole;
    };
    let number = |s: &str| match s.trim() {
        "" => Some(None),
        n if n.bytes().all(|b| b.is_ascii_digit()) => n.parse::<u64>().ok().map(Some),
        _ => None,
    };
    match (number(first), number(last)) {
        // "500-" and "500-999"
        (Some(Some(first)), Some(last)) => match last {
            Some(last) if last < first => Range::Whole,
            _ if first >= len => Range::Unsatisfiable,
            Some(last) => Range::Part(first, last.min(len - 1)),
            None => Range::Part(first, len - 1),
        },
        // "-500": the last 500 bytes
        (Some(None), Some(Some(suffix))) if suffix == 0 || len == 0 => Range::Unsatisfiable,
        (Some(None), Some(Some(suffix))) => Range::Part(len.saturating_sub(suffix), len - 1),
        _ => Range::Whole,
    }
}

fn secs(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(p: &str) -> Resolved {
        Resolved::File(PathBuf::from(p))
    }

    #[test]
    fn resolve_paths() {
        let any = Matcher::Any;
        assert_eq!(resolve(&any, "/"), file(""));
        assert_eq!(resolve(&any, "/a/b.txt"), file("a/b.txt"));
        assert_eq!(resolve(&any, "/a//./b.txt"), file("a/b.txt"));
        assert_eq!(resolve(&any, "/my%20file.txt"), file("my file.txt"));
        assert_eq!(resolve(&any, "/.well-known/x"), file(".well-known/x"));
    }

    #[test]
    fn resolve_strips_mount_prefix() {
        let docs = Matcher::Prefix("/docs/".into());
        assert_eq!(resolve(&docs, "/docs/guide.html"), file("guide.html"));
        assert_eq!(resolve(&docs, "/docs/"), file(""));
        assert_eq!(resolve(&docs, "/docs"), Resolved::AddSlash);
        // A prefix that is not a directory mount keeps the whole path.
        assert_eq!(
            resolve(&Matcher::Prefix("/im".into()), "/images/a.png"),
            file("images/a.png")
        );
    }

    #[test]
    fn resolve_rejects_escapes_and_dotfiles() {
        let any = Matcher::Any;
        assert_eq!(resolve(&any, "/../etc/passwd"), Resolved::BadRequest);
        assert_eq!(resolve(&any, "/a/%2e%2e/b"), Resolved::BadRequest);
        assert_eq!(resolve(&any, "/a%2f..%2fb"), Resolved::BadRequest);
        assert_eq!(resolve(&any, "/a\\..\\b"), Resolved::BadRequest);
        assert_eq!(resolve(&any, "/a%00b"), Resolved::BadRequest);
        assert_eq!(resolve(&any, "/bad%zz"), Resolved::BadRequest);
        assert_eq!(resolve(&any, "/%ff"), Resolved::BadRequest);
        assert_eq!(resolve(&any, "/.env"), Resolved::NotFound);
        assert_eq!(resolve(&any, "/.git/config"), Resolved::NotFound);
    }

    #[test]
    fn byte_ranges() {
        assert_eq!(byte_range("bytes=0-99", 1000), Range::Part(0, 99));
        assert_eq!(byte_range("bytes=500-", 1000), Range::Part(500, 999));
        assert_eq!(byte_range("bytes=-200", 1000), Range::Part(800, 999));
        assert_eq!(byte_range("bytes=-5000", 1000), Range::Part(0, 999));
        assert_eq!(byte_range("bytes=990-2000", 1000), Range::Part(990, 999));
        assert_eq!(byte_range(" bytes= 0 - 0 ", 1000), Range::Part(0, 0));
        assert_eq!(byte_range("bytes=1000-", 1000), Range::Unsatisfiable);
        assert_eq!(byte_range("bytes=-0", 1000), Range::Unsatisfiable);
        assert_eq!(byte_range("bytes=0-", 0), Range::Unsatisfiable);
        // Not understood, so the whole file is sent.
        for odd in [
            "bytes=0-10,20-30",
            "bytes=5-2",
            "items=0-5",
            "bytes=a-b",
            "bytes=-",
            "bytes=+1-2",
        ] {
            assert_eq!(byte_range(odd, 1000), Range::Whole, "{odd}");
        }
    }

    #[test]
    fn reads_accept_encoding() {
        let names = |headers: &[&str]| -> Vec<&str> {
            accepted(headers)
                .into_iter()
                .map(|(name, _)| name)
                .collect()
        };
        // Our order, not the client's.
        assert_eq!(names(&["gzip, deflate, br, zstd"]), ["br", "zstd", "gzip"]);
        assert_eq!(names(&["GZIP;q=0.5", "br ; q=1.0"]), ["br", "gzip"]);
        assert_eq!(names(&["gzip;q=0, br;Q=0.0, zstd;q=0.001"]), ["zstd"]);
        assert_eq!(names(&["identity", "*"]), Vec::<&str>::new());
        assert_eq!(names(&[]), Vec::<&str>::new());
    }

    #[tokio::test]
    async fn opens_the_stored_encoding() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("app.js"), "plain").unwrap();
        std::fs::write(root.join("app.js.gz"), "gz").unwrap();
        std::fs::write(root.join("app.js.zst"), "zstd!").unwrap();
        std::fs::write(root.join("index.html"), "home").unwrap();
        std::fs::write(root.join("index.html.br"), "b").unwrap();
        std::fs::write(dir.path().join("secret"), "s").unwrap();
        std::fs::write(root.join("leak.txt"), "x").unwrap();
        std::os::unix::fs::symlink(dir.path().join("secret"), root.join("leak.txt.gz")).unwrap();
        std::fs::create_dir(root.join("dir.txt.gz")).unwrap();
        std::fs::write(root.join("dir.txt"), "x").unwrap();

        let opened = |relative: &'static str, encodings: &'static [Encoding]| {
            let root = root.clone();
            async move {
                match open(&root, Path::new(relative), true, false, encodings).await {
                    Ok(Opened::File {
                        len,
                        content_type,
                        encoding,
                        ..
                    }) => (len, content_type, encoding),
                    _ => panic!("{relative} should open"),
                }
            }
        };
        let js = "text/javascript; charset=utf-8".to_string();
        assert_eq!(opened("app.js", &[]).await, (5, js.clone(), None));
        // The first accepted encoding that is stored, with the type of the
        // file it stands for.
        assert_eq!(
            opened("app.js", &ENCODINGS).await,
            (5, js.clone(), Some("zstd"))
        );
        assert_eq!(
            opened("app.js", &[("gzip", "gz")]).await,
            (2, js.clone(), Some("gzip"))
        );
        assert_eq!(opened("app.js", &[("br", "br")]).await, (5, js, None));
        // A directory's index has one too.
        let html = "text/html; charset=utf-8".to_string();
        assert_eq!(opened("", &ENCODINGS).await, (1, html, Some("br")));
        // A link out of the root, or a directory, is not a stored form.
        assert_eq!(opened("leak.txt", &ENCODINGS).await.2, None);
        assert_eq!(opened("dir.txt", &ENCODINGS).await.2, None);
    }

    #[tokio::test]
    async fn open_stays_inside_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("a.txt"), "hello").unwrap();
        std::fs::write(root.join("sub/index.html"), "<p>").unwrap();
        std::fs::write(dir.path().join("secret"), "s").unwrap();
        std::os::unix::fs::symlink(dir.path().join("secret"), root.join("link")).unwrap();

        let Ok(Opened::File {
            len, content_type, ..
        }) = open(&root, Path::new("a.txt"), false, false, &[]).await
        else {
            panic!("a.txt should open")
        };
        assert_eq!(
            (len, content_type.as_str()),
            (5, "text/plain; charset=utf-8")
        );
        assert!(matches!(
            open(&root, Path::new("sub"), true, false, &[]).await,
            Ok(Opened::File { len: 3, .. })
        ));
        assert!(matches!(
            open(&root, Path::new("sub"), false, false, &[]).await,
            Ok(Opened::Directory)
        ));
        assert!(matches!(
            open(&root, Path::new(""), true, false, &[]).await,
            Err(404)
        ));
        // An index that is a link out of the root is no index.
        std::fs::create_dir_all(root.join("linked")).unwrap();
        let outside = dir.path().join("secret");
        std::os::unix::fs::symlink(&outside, root.join("linked/index.html")).unwrap();
        assert!(matches!(
            open(&root, Path::new("linked"), true, false, &[]).await,
            Err(404)
        ));
        assert!(matches!(
            open(&root, Path::new("linked"), true, true, &[]).await,
            Ok(Opened::Listing(_))
        ));
        // One that is a link to a file inside it is.
        std::fs::create_dir_all(root.join("inside")).unwrap();
        std::os::unix::fs::symlink(root.join("a.txt"), root.join("inside/index.html")).unwrap();
        assert!(matches!(
            open(&root, Path::new("inside"), true, false, &[]).await,
            Ok(Opened::File { len: 5, .. })
        ));
        // A file that says it is from before 1970 is served without a date.
        std::fs::write(root.join("old.txt"), "old").unwrap();
        let long_ago = std::time::UNIX_EPOCH - std::time::Duration::from_secs(86_400 * 3650);
        let old = std::fs::File::options()
            .write(true)
            .open(root.join("old.txt"))
            .unwrap();
        old.set_modified(long_ago).unwrap();
        assert!(matches!(
            open(&root, Path::new("old.txt"), false, false, &[]).await,
            Ok(Opened::File {
                len: 3,
                modified: None,
                ..
            })
        ));
        assert!(listing(&root, "/").await.unwrap().contains("old.txt"));
        // With browsing on, a directory without an index is listed.
        assert!(matches!(
            open(&root, Path::new(""), true, true, &[]).await,
            Ok(Opened::Listing(_))
        ));
        assert!(matches!(
            open(&root, Path::new("sub"), true, true, &[]).await,
            Ok(Opened::File { len: 3, .. })
        ));
        std::fs::write(root.join("a <b>&\".txt"), "x").unwrap();
        std::fs::write(root.join(".hidden"), "x").unwrap();
        let page = listing(&root, "/files/").await.unwrap();
        assert!(page.contains("<title>Index of /files/</title>"), "{page}");
        assert!(page.contains("<a href=\"../\">../</a>"), "{page}");
        assert!(page.contains("<a href=\"sub/\">sub/</a>"), "{page}");
        assert!(
            page.contains("<a href=\"a%20%3Cb%3E%26%22.txt\">a &lt;b&gt;&amp;&quot;.txt</a></td><td class=\"n\">1 B</td>"),
            "{page}"
        );
        assert!(!page.contains("hidden"), "{page}");
        // Folders come before files.
        assert!(page.find("sub/").unwrap() < page.find("a.txt").unwrap());
        assert_eq!(human_size(1536), "1.5 KB");
        assert_eq!(human_size(5 * 1024 * 1024 * 1024), "5.0 GB");
        assert!(matches!(
            open(&root, Path::new("missing"), false, false, &[]).await,
            Err(404)
        ));
        assert!(matches!(
            open(&root, Path::new("link"), false, false, &[]).await,
            Err(404)
        ));
    }
}
