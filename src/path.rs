//! How the path of a request is read.
//!
//! A rule for `/admin/*` is worth what the proxy and the server behind it
//! agree `/admin/` to be. `/%61dmin/x` is `/admin/x` to every server, and
//! `//admin/x`, `/ADMIN/x`, `/admin;v=1/x`, `/admin%2Fx` and `/x/../admin/x`
//! are each `/admin/x` to some servers and another path to others: Rails
//! merges slashes, Express ignores case, Tomcat drops what follows a
//! semicolon, PHP and Python decode an encoded slash, nearly all of them
//! resolve dots. A proxy that holds its rules against the path as it was
//! written, and passes that on, is walked around by the spelling its
//! upstream reads and it does not.
//!
//! What others do:
//!
//! - nginx holds its locations against the path decoded, with dots resolved
//!   and slashes merged, and by default passes on what the client sent.
//!   Caddy does the same and ignores case as well.
//! - HAProxy holds its rules against the path as it was sent, and its
//!   manual says under "Secure filtering of HTTP requests" why a rule for
//!   `/admin` then protects nothing: it lists sixteen spellings that reach
//!   the same page on one server or another, says that no rewriting by a
//!   proxy settles which of them a server takes ("nor in which order, e.g.
//!   `//` before or after `..`"), and concludes that rules may only allow
//!   what they match and deny the rest. Its spellings are the test of the
//!   loose reading here.
//! - Envoy changes the request itself: dots are resolved and, if asked,
//!   slashes merged, so that what was checked is what the upstream gets. An
//!   encoded slash can be kept, decoded, or have the request refused.
//!   Traefik resolves dots and merges slashes, and can refuse `%2F` and its
//!   like. Spring's firewall refuses whatever is not in plain form.
//!
//! Matching loosely and passing on what was sent, as nginx and Caddy do,
//! holds for a rule that restricts. It turns against a rule that lets
//! something off: with `protect /hooks/* off`, `/hooks%2Fx` would be let off
//! too, on its way to an upstream that reads it as some other page. And no
//! proxy can change every spelling into the plain one: `%2F` in a path is
//! data to a server that follows the standard, and a slash to others.
//!
//! So a path is read twice here, and nothing is guessed:
//!
//! - **As it stands**, once `.` and `..` are resolved and it begins with
//!   one slash, which are the two changes made to what is passed on. A
//!   client is to resolve dots before it sends (RFC 3986, 5.2.4), and no
//!   reading of what is left holds unless they are gone: `/a/b//../../admin`
//!   is `/a/admin` to a server that resolves dots first and `/admin` to one
//!   that merges slashes first. And `//a/admin` is `/admin` on the host `a`
//!   to a server that reads what it was asked for as a URL, which is what
//!   Node's `new URL(req.url, base)`, PHP's `parse_url` and Python's
//!   `urlsplit` do; no reading of the path that was sent finds that page.
//!   More than one slash at the start is what a client makes of a base
//!   that ends in one and a path that begins with one, so it is taken for
//!   that, as nginx, Caddy and Envoy take it when they pick.
//! - **As loosely as a server might read it**: decoded, however often it
//!   was encoded, also from the `%u0061` that IIS takes; ended at a `?`
//!   that was encoded; `\` as `/`; without what follows a `;`; without
//!   the dots and spaces at the end of a name, which Windows drops; with
//!   slashes merged and none at the end; in lower case.
//!
//! A rule that restricts must be passed under both readings, and what picks
//! where a request goes must pick the same under both; a request for which
//! it does not is refused. So is a path that only the loose reading finds
//! dots in (`..%2F`, `..;`, `%252e`), which nobody sends in good faith.

use std::borrow::Cow;

/// Why a path is not served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    /// The request is not for a path: its target does not begin with `/`.
    NoPath,
    /// It holds a zero byte.
    Null,
    /// Its `..` lead out of the site.
    Climbs,
    /// It holds `.` or `..` in a spelling that only some servers take for
    /// that.
    Hidden,
    /// It is encoded more often over than anything is in good faith.
    Encoded,
    /// What follows a semicolon in it ends in another place for some
    /// servers than for others.
    Blurred,
    /// It begins with what some servers read as two slashes, and the first
    /// name of it as a host.
    Elsewhere,
}

impl Unreadable {
    /// For the log.
    pub fn why(self) -> &'static str {
        match self {
            Unreadable::NoPath => "the request names no path",
            Unreadable::Null => "the path holds a zero byte",
            Unreadable::Climbs => "the path leads out of the site",
            Unreadable::Hidden => "the path hides a . or .. from some servers",
            Unreadable::Encoded => "the path is encoded too many times over",
            Unreadable::Blurred => "the path has a semicolon whose reach is not clear",
            Unreadable::Elsewhere => "the path begins like the name of another host",
        }
    }
}

/// One way of reading the path of a request.
#[derive(Debug, Clone, Copy)]
pub enum Reading<'a> {
    /// As it stands.
    Plain(&'a str),
    /// As loosely as a server might read it, and whether it ended in a
    /// slash, which that reading leaves out: a pattern may ask for one.
    Loose(&'a [u8], bool),
}

/// How many dots a segment stands for, if it is a dot segment: `.` and
/// `..`, also with `%2e` for a dot, which is a dot to every server.
fn dots(segment: &str) -> usize {
    let mut rest = segment.as_bytes();
    let mut dots = 0;
    while !rest.is_empty() {
        rest = match rest {
            [b'.', rest @ ..] | [b'%', b'2', b'e' | b'E', rest @ ..] => rest,
            _ => return 0,
        };
        dots += 1;
    }
    if dots > 2 { 0 } else { dots }
}

/// The path from the last of the slashes it begins with.
fn from_one_slash(path: &str) -> &str {
    let slashes = path.bytes().take_while(|byte| *byte == b'/').count();
    &path[slashes.saturating_sub(1)..]
}

/// The path with `.` and `..` resolved and one slash at its start, which is
/// the path itself where it was written so.
pub fn plain(path: &str) -> Result<Cow<'_, str>, Unreadable> {
    let Some(inner) = path.strip_prefix('/') else {
        return Err(Unreadable::NoPath);
    };
    if memchr::memmem::find(path.as_bytes(), b"%00").is_some() {
        return Err(Unreadable::Null);
    }
    // Nearly every path: no segment begins with a dot, encoded or not.
    let dotted = |at: usize| matches!(path.as_bytes().get(at + 1), Some(b'.' | b'%'));
    if !memchr::memchr_iter(b'/', path.as_bytes()).any(dotted) {
        return Ok(Cow::Borrowed(from_one_slash(path)));
    }
    let mut kept: Vec<&str> = Vec::new();
    let (mut changed, mut open) = (false, false);
    for segment in inner.split('/') {
        open = match dots(segment) {
            0 => {
                kept.push(segment);
                false
            }
            1 => true,
            _ => {
                if kept.pop().is_none() {
                    return Err(Unreadable::Climbs);
                }
                true
            }
        };
        changed |= open;
    }
    if !changed {
        return Ok(Cow::Borrowed(from_one_slash(path)));
    }
    // What ended in a dot segment is a directory.
    let mut out = String::with_capacity(path.len());
    for segment in &kept {
        out.push('/');
        out.push_str(segment);
    }
    if open || kept.is_empty() {
        out.push('/');
    }
    // What the dots led around may have left slashes at the start.
    let more = out.len() - from_one_slash(&out).len();
    out.drain(..more);
    Ok(Cow::Owned(out))
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// The escape that `bytes` begin with, if they begin with a whole one: what
/// it stands for, and how long it is. `%61` is one, and so is the `%u0061`
/// that IIS takes.
fn escape(bytes: &[u8]) -> Option<(char, usize)> {
    let number = |digits: &[u8]| {
        let digit = |number: u32, byte: &u8| Some(number << 4 | u32::from(hex(*byte)?));
        digits.iter().try_fold(0, digit)
    };
    match bytes {
        [b'%', b'u' | b'U', digits @ ..] if digits.len() >= 4 => {
            Some((char::from_u32(number(&digits[..4])?)?, 6))
        }
        [b'%', digits @ ..] if digits.len() >= 2 => {
            Some((char::from_u32(number(&digits[..2])?)?, 3))
        }
        _ => None,
    }
}

/// Decodes the escapes that are whole, once. Returns what came of it and
/// whether there were any.
fn decode_once(bytes: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(bytes.len());
    let (mut at, mut any) = (0, false);
    while at < bytes.len() {
        match escape(&bytes[at..]) {
            // A byte, as `%E9` is, and not the character of that number.
            Some((byte, 3)) => {
                out.push(byte as u8);
                at += 3;
                any = true;
            }
            Some((character, length)) => {
                out.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
                at += length;
                any = true;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    (out, any)
}

/// Whether there is a whole escape in `bytes`.
fn has_escape(bytes: &[u8]) -> bool {
    memchr::memchr_iter(b'%', bytes).any(|at| escape(&bytes[at..]).is_some())
}

/// Decodes until no escape is left, as a server that decodes more than once
/// ends up reading it. Nothing is copied where there is nothing to decode.
fn decode(bytes: &[u8]) -> Result<Cow<'_, [u8]>, Unreadable> {
    let mut bytes = Cow::Borrowed(bytes);
    // Twice is what a link in a link makes; three times is generous.
    for _ in 0..3 {
        if !has_escape(&bytes) {
            break;
        }
        bytes = Cow::Owned(decode_once(&bytes).0);
    }
    if has_escape(&bytes) {
        return Err(Unreadable::Encoded);
    }
    if bytes.contains(&0) {
        return Err(Unreadable::Null);
    }
    Ok(bytes)
}

/// Drops what follows a semicolon in each segment, as Java servers do.
fn without_parameters(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut dropping = false;
    for &byte in bytes {
        match byte {
            b'/' => dropping = false,
            b';' => dropping = true,
            _ => {}
        }
        if !dropping {
            out.push(byte);
        }
    }
    out
}

/// The last steps of the loose reading, on a path that is decoded and has
/// lost its parameters. With whether it ended in a slash.
fn loosened(bytes: &[u8]) -> Result<(Vec<u8>, bool), Unreadable> {
    // A `?` or `#` that was encoded ends the path for a server that decodes
    // before it looks for one.
    let end = bytes.iter().position(|byte| matches!(byte, b'?' | b'#'));
    let bytes = &bytes[..end.unwrap_or(bytes.len())];
    let mut out = Vec::with_capacity(bytes.len());
    // Whether the last name was none, as after a slash at the end.
    let mut ended = false;
    for segment in bytes.split(|&byte| byte == b'/' || byte == b'\\') {
        let dotty = !segment.is_empty() && segment.iter().all(|byte| matches!(byte, b'.' | b' '));
        // `.` and `..` that were not there before, or that Windows finds
        // once it has dropped the spaces after them.
        if dotty && (segment.len() < 3 || segment.contains(&b' ')) {
            return Err(Unreadable::Hidden);
        }
        let end = segment
            .iter()
            .rposition(|byte| !matches!(byte, b'.' | b' '))
            .map_or(0, |last| last + 1);
        ended = end == 0;
        if end > 0 {
            out.push(b'/');
            out.extend(segment[..end].iter().map(u8::to_ascii_lowercase));
        }
    }
    let slash = ended && !out.is_empty();
    if out.is_empty() {
        out.push(b'/');
    }
    Ok((out, slash))
}

/// Whether no server reads the path otherwise than as it stands.
fn only_one_reading(path: &[u8]) -> bool {
    path.iter().enumerate().all(|(at, byte)| match byte {
        b'A'..=b'Z' | b'%' | b';' | b'\\' => false,
        // Not doubled, and not at the end unless it is all there is.
        b'/' => path.get(at + 1).map_or(at == 0, |next| *next != b'/'),
        // Not at the end of a name.
        b'.' | b' ' => path.get(at + 1).is_some_and(|next| *next != b'/'),
        _ => true,
    })
}

/// The loose readings of a path, where they are other paths than the path
/// itself: none for nearly every path, one, or two.
///
/// There are two where the path has an encoded semicolon. A Java server
/// drops what follows a semicolon before it decodes, so `%3B` is part of a
/// name to it; a server that decodes first drops what follows that one too.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Loose {
    first: Option<Vec<u8>>,
    second: Option<Vec<u8>>,
    /// Whether each ended in a slash.
    slashes: (bool, bool),
}

impl Loose {
    #[cfg(test)]
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> + Clone {
        self.ended().map(|(reading, _)| reading)
    }

    /// Each with whether it ended in a slash.
    fn ended(&self) -> impl Iterator<Item = (&[u8], bool)> + Clone {
        [
            (&self.first, self.slashes.0),
            (&self.second, self.slashes.1),
        ]
        .into_iter()
        .filter_map(|(reading, slash)| Some((reading.as_deref()?, slash)))
    }
}

/// Whether what follows each semicolon of a path, encoded or not, ends in
/// the same place for every server: at the next slash, with nothing before
/// that which some servers take for a slash themselves.
fn semicolons_reach_as_far_for_all(path: &[u8]) -> bool {
    let mut after_semicolon = false;
    for at in 0..path.len() {
        let escaped = escape(&path[at..]).map(|(character, _)| character);
        match (path[at], escaped) {
            (b'/', _) => after_semicolon = false,
            (b';', _) | (_, Some(';')) => after_semicolon = true,
            (b'\\', _) | (_, Some('/' | '\\' | '?' | '#')) if after_semicolon => return false,
            _ => {}
        }
    }
    true
}

/// Whether a path begins with two slashes once a server has decoded it or
/// dropped its parameters, a `\` being a slash to some. As it stands it
/// begins with one, see `plain`; where only some servers find a second, the
/// first name is a host to those of them that read a URL, and part of the
/// path to all others.
fn begins_elsewhere(path: &[u8]) -> bool {
    matches!(path, [b'/', b'/' | b'\\', ..])
}

/// The loose readings of a path that stands as `plain` made it.
pub fn loose(plain: &str) -> Result<Loose, Unreadable> {
    let path = plain.as_bytes();
    if only_one_reading(path) {
        return Ok(Loose::default());
    }
    let decoded = decode(path)?;
    if begins_elsewhere(&decoded) {
        return Err(Unreadable::Elsewhere);
    }
    if !decoded.contains(&b';') {
        let (loose, slash) = loosened(&decoded)?;
        return Ok(Loose {
            first: (loose != path).then_some(loose),
            second: None,
            slashes: (slash, false),
        });
    }
    // With a semicolon it matters when a server drops what follows one:
    // before it decodes or after, and how far that reaches. Two readings
    // cover the servers there are, where the reach is clear and nothing is
    // encoded twice; other paths with semicolons nobody sends in good faith.
    if has_escape(&decode_once(path).0) {
        return Err(Unreadable::Encoded);
    }
    if !semicolons_reach_as_far_for_all(path) {
        return Err(Unreadable::Blurred);
    }
    let bare = without_parameters(path);
    let first = decode(&bare)?;
    let second = without_parameters(&decoded);
    if begins_elsewhere(&first) || begins_elsewhere(&second) {
        return Err(Unreadable::Elsewhere);
    }
    let ((first, first_slash), (second, second_slash)) = (loosened(&first)?, loosened(&second)?);
    Ok(Loose {
        second: (second != first && second != path).then_some(second),
        first: (first != path).then_some(first),
        slashes: (first_slash, second_slash),
    })
}

/// Every reading of a path: as it stands, and then the loose ones.
pub fn readings<'a>(plain: &'a str, loose: &'a Loose) -> impl Iterator<Item = Reading<'a>> + Clone {
    let loose = loose
        .ended()
        .map(|(reading, slash)| Reading::Loose(reading, slash));
    std::iter::once(Reading::Plain(plain)).chain(loose)
}

/// A path of the config in its loosest reading, to hold the loose reading
/// of a request against. One that cannot be read is taken as it stands.
pub fn loosely(pattern: &str) -> Cow<'_, [u8]> {
    match loose(pattern) {
        Ok(Loose {
            first: Some(loose), ..
        }) => Cow::Owned(loose),
        _ => Cow::Borrowed(pattern.as_bytes()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plainly(path: &str) -> String {
        plain(path).unwrap().into_owned()
    }

    /// The loose readings of a path, or the path itself where there is no
    /// other.
    fn loosest(path: &str) -> Result<Vec<String>, Unreadable> {
        let plain = plain(path)?;
        let loose = loose(&plain)?;
        let text = |reading: &[u8]| String::from_utf8_lossy(reading).into_owned();
        Ok(match loose.iter().next() {
            None => vec![plain.into_owned()],
            Some(_) => loose.iter().map(text).collect(),
        })
    }

    #[test]
    fn dots_are_resolved() {
        // Most paths have none, and are not copied.
        for path in [
            "/",
            "/a",
            "/a/b.html",
            "/a.b/c..d/e.",
            "/a/b/",
            "/a//b",
            "/%41",
        ] {
            assert!(
                matches!(plain(path), Ok(Cow::Borrowed(p)) if p == path),
                "{path}"
            );
        }
        // Hidden names are names.
        for path in [
            "/.env",
            "/.well-known/x",
            "/a/.git/config",
            "/...",
            "/a/...",
        ] {
            assert!(
                matches!(plain(path), Ok(Cow::Borrowed(p)) if p == path),
                "{path}"
            );
        }
        for (path, resolved) in [
            ("/a/./b", "/a/b"),
            ("/a/../b", "/b"),
            ("/a/b/../../c", "/c"),
            ("/a/b/..", "/a/"),
            ("/a/b/.", "/a/b/"),
            ("/a/..", "/"),
            ("/.", "/"),
            ("/./", "/"),
            ("/a/./", "/a/"),
            ("/./a", "/a"),
            // A dot is a dot however it is written.
            ("/a/%2e/b", "/a/b"),
            ("/a/%2E%2e/b", "/b"),
            ("/a/.%2e/b", "/b"),
            ("/a/%2e./b", "/b"),
            // An empty segment is a segment, as the standard has it.
            ("/a//../b", "/a/b"),
            ("/a/b//../../admin", "/a/admin"),
            // What is escaped otherwise stays as it is.
            ("/x/../%61dmin", "/%61dmin"),
        ] {
            assert_eq!(plainly(path), resolved, "{path}");
        }
        for path in [
            "/..",
            "/../a",
            "/a/../..",
            "/a/../../b",
            "/%2e%2e/a",
            "/./..",
        ] {
            assert_eq!(plain(path), Err(Unreadable::Climbs), "{path}");
        }
        for path in ["", "a", "a/b", "*", "x:/admin", "?a", "http://a/b"] {
            assert_eq!(plain(path), Err(Unreadable::NoPath), "{path}");
        }
        assert_eq!(plain("/a%00"), Err(Unreadable::Null));
        assert_eq!(plain("/a/%00/../b"), Err(Unreadable::Null));
    }

    #[test]
    fn most_paths_read_one_way() {
        for path in [
            "/",
            "/a",
            "/a/b.html",
            "/api/v1/users/42",
            "/a-b_c~d/e+f=g&h,i@j:k!l$m'n(o)p*q",
            "/.well-known/acme-challenge/x",
            "/a.b/c",
        ] {
            assert_eq!(loose(path), Ok(Loose::default()), "{path}");
        }
    }

    #[test]
    fn the_loose_reading_is_what_some_server_makes_of_a_path() {
        for (path, read) in [
            // Decoded, however often it was encoded.
            ("/%61dmin/x", "/admin/x"),
            ("/%2561dmin/x", "/admin/x"),
            ("/%252561dmin/x", "/admin/x"),
            ("/admin%2Fx", "/admin/x"),
            ("/admin%2fx", "/admin/x"),
            ("/a%20b", "/a b"),
            // Slashes merged, and none at the end.
            ("/admin//x", "/admin/x"),
            ("/admin/x/", "/admin/x"),
            ("/admin/", "/admin"),
            ("//", "/"),
            // A backslash is a slash to Windows.
            ("/admin\\x", "/admin/x"),
            ("/admin%5Cx", "/admin/x"),
            ("/x\\admin", "/x/admin"),
            // What follows a semicolon is not part of the name to Java.
            ("/admin;v=1/x", "/admin/x"),
            ("/admin/x;jsessionid=ABC", "/admin/x"),
            ("/x;/admin/x", "/x/admin/x"),
            // Nor are dots and spaces at its end to Windows.
            ("/admin./x", "/admin/x"),
            ("/admin%20/x", "/admin/x"),
            ("/admin.. ./x", "/admin/x"),
            ("/admin/.../x", "/admin/x"),
            // Case.
            ("/ADMIN/x", "/admin/x"),
            ("/Admin/X.HTML", "/admin/x.html"),
            // The escapes of IIS, and a path that an encoded `?` ends.
            ("/%u0061dmin/x", "/admin/x"),
            ("/%U0041dmin/x", "/admin/x"),
            ("/admin%u002Fx", "/admin/x"),
            ("/admin/x%3fy/z", "/admin/x"),
            ("/admin/x%23y", "/admin/x"),
            ("/admin%3Fx", "/admin"),
            // Bad escapes are no escapes.
            ("/a%zz", "/a%zz"),
            ("/a%2", "/a%2"),
            ("/100%", "/100%"),
        ] {
            let path = if path.starts_with('/') {
                path.to_string()
            } else {
                format!("/{path}")
            };
            assert_eq!(loosest(&path), Ok(vec![read.to_string()]), "{path}");
        }
    }

    #[test]
    fn dots_that_only_some_servers_find_are_refused() {
        for path in [
            "/a/..%2Fadmin",
            "/a/..%2fadmin",
            "/a%2F..%2Fadmin",
            "/a/..\\admin",
            "/a/..%5Cadmin",
            "/a/..;/admin",
            "/a/..;x=y/admin",
            "/a/.;/admin",
            "/a/%252e%252e/admin",
            "/a/%252E./admin",
            "/a/.. /admin",
            "/a/..%20/admin",
            "/a/. /admin",
            "/a/. ./admin",
            "/%2e%2e%2fadmin",
        ] {
            assert_eq!(loosest(path), Err(Unreadable::Hidden), "{path}");
        }
        assert_eq!(loosest("/a/%2F../b"), Err(Unreadable::Hidden));
        assert_eq!(loosest("/a/%2500"), Err(Unreadable::Null));
        assert_eq!(loosest("/a/%25252561"), Err(Unreadable::Encoded));
    }

    #[test]
    fn a_semicolon_that_only_some_servers_see_makes_two_readings() {
        for (path, readings) in [
            // An encoded one is part of the name to a server that drops
            // parameters before it decodes.
            ("/admin%3Bv/x", ["/admin;v/x", "/admin/x"]),
            ("/Admin;a=b/x%3by", ["/admin/x;y", "/admin/x"]),
        ] {
            assert_eq!(
                loosest(path),
                Ok(readings.map(String::from).to_vec()),
                "{path}"
            );
        }
        // Where a semicolon's reach depends on the server, or on how often
        // it decodes, there is no telling.
        for path in [
            "/a;x%2Fb/c",
            "/a;x%5cb/c",
            "/a;x\\b/c",
            "/a%3Bx%2fb/c",
            "/%3b.%5cadmin",
        ] {
            assert_eq!(loosest(path), Err(Unreadable::Blurred), "{path}");
        }
        for path in ["/a%253Bb/c", "/a;b/%2561"] {
            assert_eq!(loosest(path), Err(Unreadable::Encoded), "{path}");
        }
        // Parameters as they are sent in good faith read one way.
        assert_eq!(loosest("/a;v=1.0/c;x=%20y"), Ok(vec!["/a/c".to_string()]));
    }

    #[test]
    fn the_spellings_in_haproxys_manual_all_read_as_the_page() {
        // "Secure filtering of HTTP requests", in the order of its table.
        // Each reaches /admin on some server; here each is /admin under one
        // of the readings, or is passed on as /admin, or is nobody's.
        for (path, comes_to) in [
            ("/Admin", "loose"),
            ("/admin/", "loose"),
            ("//admin", "plain"),
            ("/./admin", "plain"),
            ("/x/../admin", "plain"),
            // `..` before `//`, and after it: the dots are gone from what
            // is passed on, so no server gets to choose.
            ("/admin//../", "loose"),
            ("/admin//a/../", "loose"),
            ("/%61dmin", "loose"),
            ("/%2e/admin", "plain"),
            ("/%u0061dmin", "loose"),
            // A second slash at the start that only some servers find: the
            // page to those that merge it away, another host to those that
            // read a URL.
            ("/\\admin", "refused"),
            ("/%5Cadmin", "refused"),
            ("/;x=1/admin", "refused"),
            ("/admin%00.png", "refused"),
            ("/admin%3ffoo", "loose"),
            ("/%2561dmin", "loose"),
        ] {
            let came_to = match plain(path) {
                Err(_) => "refused",
                Ok(plain) if plain == "/admin" => "plain",
                Ok(plain) => match loose(&plain) {
                    Err(_) => "refused",
                    Ok(loose) if loose.iter().any(|reading| reading == b"/admin") => "loose",
                    Ok(_) => "missed",
                },
            };
            assert_eq!(came_to, comes_to, "{path}");
        }
    }

    #[test]
    fn a_path_begins_with_one_slash() {
        // More than one at the start are one, also where dots led there.
        for (path, read) in [
            ("//", "/"),
            ("//a", "/a"),
            ("////a//b", "/a//b"),
            ("//a/admin/x", "/a/admin/x"),
            ("/x/..//a/admin", "/a/admin"),
            ("//./a", "/a"),
            ("//x/..//", "/"),
        ] {
            assert_eq!(plainly(path), read, "{path}");
        }
        // Nothing is copied for that.
        assert!(matches!(plain("//a/b"), Ok(Cow::Borrowed("/a/b"))));
        // A second slash that only some servers find there is refused.
        for path in [
            "/\\a/admin",
            "/%2fa/admin",
            "/%2Fa/admin",
            "/%5ca/admin",
            "/%252fa/admin",
            "/%u002fa/admin",
            "/;/a/admin",
            "/;x=1/a/admin",
            "/%3b/a/admin",
        ] {
            assert_eq!(loosest(path), Err(Unreadable::Elsewhere), "{path}");
        }
        // Further on, slashes are the application's.
        assert_eq!(loosest("/a//b"), Ok(vec!["/a/b".to_string()]));
        assert_eq!(loosest("/a/%2Fb"), Ok(vec!["/a/b".to_string()]));
    }

    /// The readings that servers make of a path, each a way of going about
    /// it that some server has: which steps it takes, and in what order.
    fn servers(path: &str) -> Vec<String> {
        fn merge(path: &str) -> String {
            let mut out = String::new();
            for c in path.chars() {
                if !(c == '/' && out.ends_with('/')) {
                    out.push(c);
                }
            }
            out
        }
        fn decoded(path: &str) -> String {
            String::from_utf8_lossy(&decode_once(path.as_bytes()).0).into_owned()
        }
        fn parameters(path: &str) -> String {
            String::from_utf8_lossy(&without_parameters(path.as_bytes())).into_owned()
        }
        fn resolved(path: &str) -> String {
            let mut kept: Vec<&str> = Vec::new();
            for segment in path.split('/').skip(1) {
                match segment {
                    "." => {}
                    ".." => {
                        kept.pop();
                    }
                    segment => kept.push(segment),
                }
            }
            format!("/{}", kept.join("/"))
        }
        type Step = fn(&str) -> String;
        let steps: [(&str, Step); 10] = [
            // What it was asked for read as a URL: after two slashes comes
            // a host, and the path begins at the slash after that.
            ("url", |p| match p.strip_prefix("//") {
                Some(rest) => rest.find('/').map_or("/", |at| &rest[at..]).to_string(),
                None => p.to_string(),
            }),
            ("cut", |p| {
                let end = p.find(['?', '#']).unwrap_or(p.len());
                p[..end].to_string()
            }),
            ("merge", merge),
            ("decode", decoded),
            ("parameters", parameters),
            ("resolve", resolved),
            ("lower", |p| p.to_ascii_lowercase()),
            ("backslash", |p| p.replace('\\', "/")),
            ("end", |p| match p.trim_end_matches('/') {
                "" => "/".to_string(),
                bare => bare.to_string(),
            }),
            ("windows", |p| {
                let names = p
                    .split('/')
                    .map(|name| match name.trim_end_matches(['.', ' ']) {
                        "" if !name.is_empty() && name.len() < 3 => name,
                        trimmed => trimmed,
                    });
                names.collect::<Vec<_>>().join("/")
            }),
        ];
        // Every server: any of the steps, in any order, each at most twice.
        let mut readings = vec![path.to_string()];
        let mut at = 0;
        while at < readings.len() && readings.len() < 4_000 {
            for (_, step) in &steps {
                let next = step(&readings[at]);
                if next.starts_with('/') && !readings.contains(&next) {
                    readings.push(next);
                }
            }
            at += 1;
        }
        readings
    }

    /// Whether a server that has the page `page` serves it for `reading`:
    /// for that very path, or for a path under it.
    fn serves(page: &str, reading: &str) -> bool {
        reading == page
            || reading
                .strip_prefix(page)
                .is_some_and(|rest| rest.starts_with('/'))
    }

    #[test]
    fn no_server_reads_a_path_as_something_neither_reading_covers() {
        // Spellings put together from the pieces that paths are confused
        // with, around the name of a page.
        let pieces = [
            "/", "//", "/./", "/../", "/x/../", "%2f", "%2F", "%5c", "\\", ";", ";a=b", ";/",
            "%3b", ".", "..", "%2e", "%2E", "%252e", "%252f", "%25", " ", "%20", "x", "X", "%3f",
            "%23", "%u002f", "%u002e", "%u005c", "%u003b",
        ];
        let names = [
            "admin",
            "ADMIN",
            "%61dmin",
            "adm%69n",
            "%2561dmin",
            "ad;x=1min",
            "admin.",
            "%u0061dmin",
        ];
        let mut rng = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = move |below: usize| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            (rng % below as u64) as usize
        };
        let page = "/admin";
        let (mut tried, mut refused, mut loosely_only) = (0, 0, 0);
        for _ in 0..40_000 {
            let mut path = String::from("/");
            for _ in 0..next(4) {
                path.push_str(pieces[next(pieces.len())]);
            }
            path.push_str(names[next(names.len())]);
            for _ in 0..next(3) {
                path.push_str(pieces[next(pieces.len())]);
            }
            tried += 1;
            // What the proxy makes of it: refused, or its two readings.
            let Ok(plain) = plain(&path) else {
                refused += 1;
                continue;
            };
            let Ok(loose) = loose(&plain) else {
                refused += 1;
                continue;
            };
            let loose: Vec<String> = loose
                .iter()
                .map(|reading| String::from_utf8_lossy(reading).into_owned())
                .collect();
            let covered = serves(page, &plain) || loose.iter().any(|loose| serves(page, loose));
            // What servers make of what is passed on, which is the plain
            // path. One that reads it as the page must have been covered.
            for reading in servers(&plain) {
                assert!(
                    covered || !serves(page, &reading.to_ascii_lowercase()),
                    "{path:?} is passed on as {plain:?} and read loosely as {loose:?}, but a server reads it as {reading:?}"
                );
            }
            loosely_only += usize::from(covered && !serves(page, &plain));
        }
        // The spellings are of the kind that matters: many are only found
        // by the loose reading, and many are refused.
        assert!(loosely_only > tried / 20, "{loosely_only} of {tried}");
        assert!(refused > tried / 20, "{refused} of {tried}");
    }

    /// What reading a path twice costs, against holding five rules to it
    /// as it was written. To be run by hand, with optimisation:
    /// `CARGO_PROFILE_TEST_OPT_LEVEL=3 cargo test --lib path::tests::speed -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn speed() {
        use crate::config::Matcher;
        use std::hint::black_box;
        use std::time::Instant;

        let prefixes = ["/admin/", "/api/", "/static/", "/internal/"];
        let mut rules: Vec<Matcher> = (prefixes.iter())
            .map(|prefix| Matcher::Prefix(prefix.to_string()))
            .collect();
        rules.push(Matcher::Exact("/login".to_string()));
        for path in [
            "/",
            "/api/v1/users/42",
            "/static/css/site.min.css",
            "/Api/V1/Users/42",
            "/files/My%20Report%20(final).pdf",
            "/a/b/../c/./d",
            "//api//v1",
            "/app;jsessionid=0123456789ABCDEF/page",
        ] {
            let times = 1_000_000;
            let mut matched = 0;
            let began = Instant::now();
            for _ in 0..times {
                for rule in &rules {
                    matched += usize::from(rule.matches(black_box(path)));
                }
            }
            let as_written = began.elapsed().as_nanos() as f64 / f64::from(times);
            let began = Instant::now();
            for _ in 0..times {
                let plain = plain(black_box(path)).unwrap();
                let loose = loose(&plain).unwrap();
                for reading in readings(&plain, &loose) {
                    for rule in &rules {
                        matched += usize::from(rule.reads(reading));
                    }
                }
            }
            let read_twice = began.elapsed().as_nanos() as f64 / f64::from(times);
            println!(
                "{path:40} as written {as_written:5.0} ns, read twice {read_twice:5.0} ns ({matched})"
            );
        }
    }
}
