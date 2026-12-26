//! The regular expressions of matchers: `path_regexp`, `header_regexp` and
//! `query_regexp`, and the `RegularExpression` matches of Gateway API.
//!
//! They are Rust's `regex`, which takes time in proportion to what it
//! reads, whatever the pattern: none can make a request take the proxy
//! apart by backtracking, as a pattern of PCRE can. What a pattern may cost
//! is bounded where it is read: its length, and what it is made into. A
//! pattern finds its match anywhere in what it reads, unless it says `^`
//! and `$`, and tells upper from lower case, unless it says `(?i)`.
//!
//! A pattern reads bytes, and its classes are ASCII ones, as those of
//! nginx's PCRE and of Go's RE2 are: `\w` is `[0-9A-Za-z_]`. What it reads
//! may not be text: a path decoded holds whatever bytes were encoded in it,
//! a line break among them, and a pattern that could not match those would
//! let `/admin/x%FF` past `^/admin/.*$`. So `.` matches every byte.

use std::fmt;

use regex::bytes::{Regex, RegexBuilder};

/// How long a pattern may be. Gateway API allows 1024 characters in a path.
pub const LONGEST: usize = 4096;

/// How large what a pattern of the Proxyfile is made into may be, in bytes.
/// Those that are written come to 1 or 2 KiB, and a list of names as long
/// as `LONGEST` lets one be, without case, to some 160 KiB. What a pattern
/// costs a request grows with its size: the costliest of 256 KiB take some
/// 140 ms over a path of 8 KiB, of 1 MiB 340 ms.
pub const SIZE: usize = 256 * 1024;

/// What the lazy automaton of a pattern may hold at once, for each thread
/// that runs it. Past that it starts again, and is slower but no larger.
const CACHE: usize = 256 * 1024;

#[derive(Clone)]
pub struct Pattern {
    source: String,
    /// As written.
    exact: Regex,
    /// Without case: for the loose reading of a path, which is in lower
    /// case (see `crate::path`). Only a path's pattern has one.
    loose: Option<Regex>,
}

impl Pattern {
    /// A pattern for a header or a query parameter.
    pub fn new(source: &str) -> Result<Pattern, String> {
        Pattern::within(source, false, SIZE)
    }

    /// A pattern for a path, which is also held to the path's loose reading.
    pub fn for_path(source: &str) -> Result<Pattern, String> {
        Pattern::within(source, true, SIZE)
    }

    /// The same, made into no more than `size` bytes.
    pub fn within(source: &str, path: bool, size: usize) -> Result<Pattern, String> {
        Ok(Pattern {
            exact: build(source, false, size)?,
            loose: match path {
                true => Some(build(source, true, size)?),
                false => None,
            },
            source: source.to_string(),
        })
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    /// Whether it matches `text` as it is.
    pub fn is_match(&self, text: &[u8]) -> bool {
        self.exact.is_match(text)
    }

    /// Whether it has the group.
    pub fn has(&self, group: &Group) -> bool {
        match group {
            Group::At(n) => *n < self.exact.captures_len(),
            Group::Named(name) => (self.exact.capture_names()).any(|has| has == Some(name)),
        }
    }

    /// What the group matched in `text`, if the pattern matches it.
    pub fn capture<'t>(&self, text: &'t [u8], group: &Group) -> Option<&'t [u8]> {
        let captures = self.exact.captures(text)?;
        let found = match group {
            Group::At(n) => captures.get(*n),
            Group::Named(name) => captures.name(name),
        };
        Some(found?.as_bytes())
    }

    /// Whether it matches a path's loose reading, which has left out the
    /// slash that it ended in where `slash` says so: with that slash, as a
    /// pattern may ask for it, and without, as `/admin` is to a server that
    /// takes `/admin/` for it.
    pub fn covers(&self, loose: &[u8], slash: bool) -> bool {
        let Some(pattern) = &self.loose else {
            return false;
        };
        pattern.is_match(loose)
            || (slash && loose != b"/" && pattern.is_match(&[loose, b"/"].concat()))
    }
}

/// A group of a pattern: by its number, 0 for the whole match, or by its
/// name, as in `(?P<user>[a-z]+)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Group {
    At(usize),
    Named(String),
}

impl Group {
    pub fn read(text: &str) -> Group {
        match text.parse() {
            Ok(n) => Group::At(n),
            Err(_) => Group::Named(text.to_string()),
        }
    }
}

fn build(source: &str, caseless: bool, size: usize) -> Result<Regex, String> {
    if source.len() > LONGEST {
        return Err(format!(
            "the pattern is {} bytes long, and may be {LONGEST} at most",
            source.len()
        ));
    }
    let built = RegexBuilder::new(source)
        .unicode(false)
        .dot_matches_new_line(true)
        .case_insensitive(caseless)
        .size_limit(size)
        .dfa_size_limit(CACHE)
        .build();
    built.map_err(|e| match e {
        regex::Error::CompiledTooBig(_) => format!(
            "the pattern makes more than the {} KiB that one may come to here: make it simpler",
            size / 1024
        ),
        e => e.to_string(),
    })
}

/// Two patterns are the same if they are written the same.
impl PartialEq for Pattern {
    fn eq(&self, other: &Pattern) -> bool {
        self.source == other.source && self.loose.is_some() == other.loose.is_some()
    }
}

impl Eq for Pattern {}

impl fmt::Debug for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the costliest patterns that fit cost a request: run by hand,
    /// in a release build.
    #[test]
    #[ignore]
    fn cost_of_the_largest_patterns() {
        let path: Vec<u8> = (0..8192).map(|i| b"abcdefgh0123/"[i % 13]).collect();
        for size in [1 << 20, SIZE, 64 * 1024] {
            let mut best = (String::new(), 0.0);
            for shape in [
                "(?:[a-z0-9]{1,N}/){8}zz",
                "(?:[^/]{0,N}[a-h]){4}#",
                "(?:.{N}|[a-z]{N}x)+#",
                "(?:a|b|c|d|e|f|g|h|0|1|2|3|/){N}#",
            ] {
                // The largest N that fits.
                let (mut low, mut high) = (1usize, 100_000usize);
                while low < high {
                    let mid = (low + high).div_ceil(2);
                    let source = shape.replace('N', &mid.to_string());
                    match Pattern::within(&source, false, size) {
                        Ok(_) => low = mid,
                        Err(_) => high = mid - 1,
                    }
                }
                let source = shape.replace('N', &low.to_string());
                let Ok(pattern) = Pattern::within(&source, false, size) else {
                    continue;
                };
                let began = std::time::Instant::now();
                for _ in 0..5 {
                    std::hint::black_box(pattern.is_match(&path));
                }
                let ms = began.elapsed().as_secs_f64() * 1000.0 / 5.0;
                println!(
                    "size {} KiB, {shape} N={low}: {ms:.1} ms a match",
                    size / 1024
                );
                if ms > best.1 {
                    best = (source, ms);
                }
            }
            println!("size {} KiB: worst {:.1} ms", size / 1024, best.1);
        }
    }

    #[test]
    fn a_path_pattern_is_held_to_both_readings() {
        let php = Pattern::for_path(r"\.php$").unwrap();
        assert!(php.is_match(b"/index.php"));
        assert!(!php.is_match(b"/index.PHP"));
        assert!(!php.is_match(b"/index.php/x"));
        // The loose reading is in lower case, and so is held without case.
        assert!(php.covers(b"/index.php", false));
        let upper = Pattern::for_path("^/Admin/").unwrap();
        assert!(upper.is_match(b"/Admin/x"));
        assert!(upper.covers(b"/admin/x", false));
        // The slash at the end that the loose reading left out.
        assert!(!upper.covers(b"/admin", false));
        assert!(upper.covers(b"/admin", true));
        let bare = Pattern::for_path("^/admin$").unwrap();
        assert!(bare.covers(b"/admin", true));
        let dir = Pattern::for_path("/$").unwrap();
        assert!(!dir.covers(b"/foo", false) && dir.covers(b"/foo", true));
        // Every byte that a decoded path may hold.
        let under = Pattern::for_path("^/admin/.*$").unwrap();
        assert!(under.covers(b"/admin/x\xff", false));
        assert!(under.covers(b"/admin/x\n", false));
        assert!(
            Pattern::for_path("^/admin/[^/]+$")
                .unwrap()
                .covers(b"/admin/\xff", false)
        );
        // A header's has no loose reading.
        assert!(!Pattern::new("x").unwrap().covers(b"x", false));
        // A character that is encoded in the path as it stands, and not in
        // its loose reading, in both spellings.
        let both = Pattern::for_path("^/my(%20| )files$").unwrap();
        assert!(both.is_match(b"/my%20files") && both.covers(b"/my files", false));
        let e = Pattern::for_path("/caf\u{e9}").unwrap();
        assert!(e.covers("/caf\u{e9}".as_bytes(), false));
    }

    #[test]
    fn groups_are_found_by_number_and_name() {
        let p = Pattern::for_path(r"^/users/(?P<id>[0-9]+)/(\w+)$").unwrap();
        for (group, has) in [
            ("0", true),
            ("1", true),
            ("2", true),
            ("3", false),
            ("id", true),
            ("x", false),
        ] {
            assert_eq!(p.has(&Group::read(group)), has, "{group}");
        }
        let at = |group: &str| p.capture(b"/users/42/posts", &Group::read(group));
        assert_eq!(at("id"), Some(&b"42"[..]));
        assert_eq!(at("1"), Some(&b"42"[..]));
        assert_eq!(at("2"), Some(&b"posts"[..]));
        assert_eq!(at("0"), Some(&b"/users/42/posts"[..]));
        assert_eq!(p.capture(b"/other", &Group::At(1)), None);
        let optional = Pattern::new("a(b)?").unwrap();
        assert_eq!(optional.capture(b"a", &Group::At(1)), None);
    }

    #[test]
    fn what_a_pattern_may_cost_is_bounded() {
        // What patterns are written as, with Unicode classes.
        for fine in [
            r"^/api/v[0-9]+/users/(\d+)$",
            r"^/(?P<user>\w+)/repos/(?P<repo>[\w.-]+)$",
            r"\.(css|js|png|jpe?g|gif|svg|woff2?)$",
            r"^(?:/[a-z0-9_-]+){1,8}/?$",
        ] {
            assert!(Pattern::for_path(fine).is_ok(), "{fine}");
        }
        let long = "a".repeat(LONGEST + 1);
        let e = Pattern::new(&long).unwrap_err();
        assert!(e.contains("may be 4096 at most"), "{e}");
        let e = Pattern::new(r"[a-z]{100000}").unwrap_err();
        assert!(e.contains("more than the 256 KiB"), "{e}");
        // Classes are ASCII ones, as nginx's and RE2's are.
        assert!(Pattern::new(r"\p{L}").is_err());
        let word = Pattern::new(r"^\w+$").unwrap();
        assert!(word.is_match(b"abc_1") && !word.is_match("é".as_bytes()));
        let e = Pattern::new("(").unwrap_err();
        assert!(e.contains("unclosed group"), "{e}");
    }
}
