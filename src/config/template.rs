//! Placeholders: `{host}`, `{request_id}` and the like in the values of
//! `header`, `header_up` and `header_down`, and in the targets of `redirect`
//! and `rewrite`, filled in for each request.
//!
//! `{name}` is a placeholder where `name` is a word of letters, digits, `_`,
//! `.` and `-`: one that is not known is an error, as in nginx, so that a
//! typo does not go out as it is written. Any other brace is itself, and
//! `\{` is a brace where a placeholder would otherwise be read.

use std::fmt;

use super::Pattern;
use super::pattern::Group;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Var {
    /// The address and port of the other end of the connection.
    RemoteHost,
    RemotePort,
    /// The client, looking past trusted proxies.
    ClientIp,
    Method,
    /// The host the request asks for, without its port.
    Host,
    /// The path and query, as they stand.
    Uri,
    Path,
    Query,
    Scheme,
    /// The port the request came in on.
    ServerPort,
    RequestId,
    TlsVersion,
    TlsCipher,
    TlsServerName,
    TlsClientSubject,
    /// What the client's opening message of TLS looks like: `crate::hello`.
    Fingerprint,
    /// The number of the autonomous system that the client's address is
    /// of, and the country it is registered in: `crate::geo`.
    Asn,
    Country,
    /// What a matcher such as `/old/*` matched after its last slash: only in
    /// a `rewrite`.
    Rest,
    /// A group of a named matcher's pattern, as it matches the request.
    Capture(Box<Capture>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    pub of: Of,
    pub group: Group,
}

/// What a capture's pattern is held to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Of {
    Path(Pattern),
    Header(http::HeaderName, Pattern),
    Query(String, Pattern),
}

impl Capture {
    /// What the group matched in the request, if the pattern matches it:
    /// in the path as it stands, in the first value of the header that it
    /// matches, or in the first value of the query parameter that it
    /// matches, decoded. The host is the one that `header_regexp` holds the
    /// pattern to, in lower case and without its port: a capture has to
    /// be of what the matcher matched, or a request that the matcher takes
    /// has an empty one, as `Host: A.test:8080` would.
    pub fn found(&self, req: &http::request::Parts) -> Option<Vec<u8>> {
        let group = &self.group;
        let found = match &self.of {
            Of::Path(pattern) => pattern.capture(req.uri.path().as_bytes(), group),
            Of::Header(name, pattern) if name == http::header::HOST => {
                let host = super::request_host(req);
                if host.is_empty() {
                    return None;
                }
                return pattern.capture(host.as_bytes(), group).map(<[u8]>::to_vec);
            }
            Of::Header(name, pattern) => (req.headers.get_all(name).iter())
                .find_map(|value| pattern.capture(value.as_bytes(), group)),
            Of::Query(key, pattern) => {
                let pairs = req.uri.query().unwrap_or("").split('&');
                return pairs.into_iter().find_map(|pair| {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    if !super::same_parameter(k, key) {
                        return None;
                    }
                    let decoded: Vec<u8> = super::form_decoded(v).collect();
                    pattern.capture(&decoded, group).map(<[u8]>::to_vec)
                });
            }
        };
        found.map(<[u8]>::to_vec)
    }
}

const NAMES: [(&str, Var); 19] = [
    ("remote_host", Var::RemoteHost),
    ("remote_port", Var::RemotePort),
    ("client_ip", Var::ClientIp),
    ("method", Var::Method),
    ("host", Var::Host),
    ("uri", Var::Uri),
    ("path", Var::Path),
    ("query", Var::Query),
    ("scheme", Var::Scheme),
    ("server_port", Var::ServerPort),
    ("request_id", Var::RequestId),
    ("tls_version", Var::TlsVersion),
    ("tls_cipher", Var::TlsCipher),
    ("tls_server_name", Var::TlsServerName),
    ("tls_client_subject", Var::TlsClientSubject),
    ("fingerprint", Var::Fingerprint),
    ("asn", Var::Asn),
    ("country", Var::Country),
    ("rest", Var::Rest),
];

/// A placeholder by its name, as a field of a request's line: one that is
/// about the request whichever directive it is in. `{rest}` is a rewrite's.
pub fn log_var(name: &str) -> Option<(&'static str, Var)> {
    (NAMES.iter())
        .find(|(known, var)| *known == name && *var != Var::Rest)
        .map(|(known, var)| (*known, var.clone()))
}

/// The names of the placeholders that can be fields of a request's line.
pub fn log_var_names() -> impl Iterator<Item = &'static str> {
    (NAMES.iter())
        .filter(|(_, var)| *var != Var::Rest)
        .map(|(name, _)| *name)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Text(String),
    Var(Var),
}

/// A value with placeholders, as written and as read.
#[derive(Clone, PartialEq, Eq)]
pub struct Template {
    source: String,
    parts: Vec<Part>,
}

/// What a request's placeholders are filled in from.
pub trait Values {
    /// Writes the value of `var` for the request to `out`; nothing where
    /// the request has none.
    fn value(&self, var: &Var, out: &mut String);
}

/// For values that have no placeholders.
impl Values for () {
    fn value(&self, _: &Var, _: &mut String) {}
}

impl Template {
    /// A value without placeholders, as it is.
    pub fn text(text: &str) -> Template {
        Template {
            source: text.to_string(),
            parts: vec![Part::Text(text.to_string())],
        }
    }

    /// Reads `source`. `rest` says whether `{rest}` may be in it, and
    /// `capture` finds what `re.<matcher>.<group>` stands for.
    pub fn parse(
        source: &str,
        rest: bool,
        capture: &dyn Fn(&str, &str) -> Result<Capture, String>,
    ) -> Result<Template, String> {
        let mut parts = Vec::new();
        let mut text = String::new();
        let mut at = 0;
        let bytes = source.as_bytes();
        while at < bytes.len() {
            let here = &source[at..];
            if here.starts_with("\\{") {
                text.push('{');
                at += 2;
                continue;
            }
            let word = here.strip_prefix('{').and_then(|after| {
                let end = after.find(|c: char| {
                    !(c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
                })?;
                (end > 0 && after[end..].starts_with('}')).then(|| &after[..end])
            });
            let Some(word) = word else {
                let c = here.chars().next().expect("not at the end");
                text.push(c);
                at += c.len_utf8();
                continue;
            };
            let var = match word.strip_prefix("re.") {
                Some(capture_of) => {
                    let Some((matcher, group)) = capture_of.split_once('.') else {
                        return Err(format!(
                            "{{{word}}}: a capture is written {{re.<matcher>.<group>}}, as in {{re.user.1}} for the first group of @user's pattern"
                        ));
                    };
                    Var::Capture(Box::new(capture(matcher, group)?))
                }
                None => match NAMES.iter().find(|(name, _)| *name == word) {
                    Some((_, Var::Rest)) if !rest => {
                        return Err(
                            "{rest} is what a rewrite's matcher such as /old/* matched after the last slash, and is only for a rewrite".to_string(),
                        );
                    }
                    Some((_, var)) => var.clone(),
                    None => {
                        let known: Vec<String> = (NAMES.iter())
                            .filter(|(name, _)| rest || *name != "rest")
                            .map(|(name, _)| format!("{{{name}}}"))
                            .collect();
                        return Err(format!(
                            "unknown placeholder {{{word}}} (expected one of: {}, {{re.<matcher>.<group>}}; write \\{{ for a brace)",
                            known.join(", ")
                        ));
                    }
                },
            };
            if !text.is_empty() {
                parts.push(Part::Text(std::mem::take(&mut text)));
            }
            parts.push(Part::Var(var));
            at += word.len() + 2;
        }
        if !text.is_empty() {
            parts.push(Part::Text(text));
        }
        Ok(Template {
            source: source.to_string(),
            parts,
        })
    }

    /// As written.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// The value, if it has no placeholders.
    pub fn fixed(&self) -> Option<String> {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                Part::Text(text) => out.push_str(text),
                Part::Var(_) => return None,
            }
        }
        Some(out)
    }

    /// The placeholders in it.
    pub fn vars(&self) -> impl Iterator<Item = &Var> {
        self.parts.iter().filter_map(|part| match part {
            Part::Var(var) => Some(var),
            Part::Text(_) => None,
        })
    }

    /// The value for a request, as a URL or a path and query: what a capture
    /// holds is encoded, as nginx encodes the captures of a rewrite, so that
    /// a parameter decoded from the query cannot add parameters of its own,
    /// end the path or be no URL. A capture of the path, which is encoded
    /// already, keeps its escapes and slashes.
    pub fn render_target(&self, values: &dyn Values) -> String {
        struct Escaped<'a>(&'a dyn Values);
        impl Values for Escaped<'_> {
            fn value(&self, var: &Var, out: &mut String) {
                let Var::Capture(capture) = var else {
                    return self.0.value(var, out);
                };
                let mut raw = String::new();
                self.0.value(var, &mut raw);
                let encoded = matches!(capture.of, Of::Path(_));
                for byte in raw.bytes() {
                    let kept = byte.is_ascii_alphanumeric()
                        || matches!(byte, b'-' | b'.' | b'_' | b'~')
                        || (encoded && matches!(byte, b'/' | b'%'));
                    match kept {
                        true => out.push(byte as char),
                        false => {
                            let _ = std::fmt::Write::write_fmt(out, format_args!("%{byte:02X}"));
                        }
                    }
                }
            }
        }
        self.render(&Escaped(values))
    }

    /// The value for a request.
    pub fn render(&self, values: &dyn Values) -> String {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                Part::Text(text) => out.push_str(text),
                Part::Var(var) => values.value(var, &mut out),
            }
        }
        out
    }
}

impl fmt::Debug for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Sample;

    impl Values for Sample {
        fn value(&self, var: &Var, out: &mut String) {
            out.push_str(match var {
                Var::Host => "a.test",
                Var::Uri => "/x?y=1",
                Var::RequestId => "id",
                Var::Rest => "rest",
                Var::Capture(_) => "captured",
                _ => "?",
            });
        }
    }

    fn no_captures(_: &str, _: &str) -> Result<Capture, String> {
        Err("none".into())
    }

    /// A capture of the host is of the host that the matcher is held to,
    /// however the request writes it.
    #[test]
    fn a_capture_of_the_host_is_of_what_the_matcher_matched() {
        let pattern = Pattern::new(r"^([a-z0-9-]+)\.example\.test$").unwrap();
        let capture = Capture {
            of: Of::Header(http::header::HOST, pattern.clone()),
            group: Group::At(1),
        };
        let asked = |uri: &str, host: Option<&str>| {
            let mut request = http::Request::builder().uri(uri);
            if let Some(host) = host {
                request = request.header("Host", host);
            }
            let (parts, ()) = request.body(()).unwrap().into_parts();
            let when = crate::config::When {
                headers: vec![(
                    http::header::HOST,
                    crate::config::Want::Like(pattern.clone()),
                )],
                ..Default::default()
            };
            (when.matches(&parts), capture.found(&parts))
        };
        let acme = (true, Some(b"acme".to_vec()));
        for host in [
            "acme.example.test",
            "Acme.Example.TEST",
            "acme.example.test:8080",
            "ACME.example.test.:8080",
        ] {
            assert_eq!(asked("/", Some(host)), acme, "{host}");
            // Over HTTP/2 and HTTP/3 it is the request's authority.
            assert_eq!(asked(&format!("https://{host}/x"), None), acme, "{host}");
        }
        // The authority counts where a request has both, as for the site.
        let both = asked("https://Acme.example.test:8443/", Some("b.example.test"));
        assert_eq!(both, acme);
        // No host, no match and nothing captured; another host likewise.
        assert_eq!(asked("/", None), (false, None));
        assert_eq!(asked("/", Some("acme.example.org")), (false, None));
    }

    #[test]
    fn placeholders_are_filled_in() {
        let read = |s: &str| Template::parse(s, false, &no_captures);
        let t = read("https://{host}{uri}").unwrap();
        assert_eq!(t.render(&Sample), "https://a.test/x?y=1");
        assert_eq!(t.fixed(), None);
        assert_eq!(read("{request_id}").unwrap().render(&Sample), "id");
        // Braces that are no placeholder are themselves, and \{ is a brace.
        for (written, out) in [
            ("{\"a\": 1}", "{\"a\": 1}"),
            ("{ host }", "{ host }"),
            ("{", "{"),
            ("}{", "}{"),
            ("{}", "{}"),
            ("\\{host}", "{host}"),
            ("a\\b", "a\\b"),
            ("é{host}é", "éa.testé"),
        ] {
            let t = read(written).unwrap();
            assert_eq!(t.render(&Sample), out, "{written}");
        }
        assert_eq!(read("\\{host}").unwrap().fixed().as_deref(), Some("{host}"));
        let e = read("{hots}").unwrap_err();
        assert!(e.contains("unknown placeholder {hots}"), "{e}");
        assert!(e.contains("{request_id}") && !e.contains("{rest}"), "{e}");
        let e = read("{rest}").unwrap_err();
        assert!(e.contains("only for a rewrite"), "{e}");
        let rewrite = Template::parse("/new/{rest}", true, &no_captures).unwrap();
        assert_eq!(rewrite.render(&Sample), "/new/rest");
        let e = read("{re.user}").unwrap_err();
        assert!(e.contains("{re.<matcher>.<group>}"), "{e}");
        let e = read("{re.user.1}").unwrap_err();
        assert_eq!(e, "none");
    }
}
