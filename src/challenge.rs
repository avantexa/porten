//! What a browser at a banned address does to be let in: a task that it
//! works out by itself, and a cookie that says it did (`challenge` under
//! `ban`).
//!
//! A page on another site can make its visitors' browsers ask this one for
//! ten things that are refused, and so have their address banned: an
//! office, or a whole IPv6 /64, with them. What that page cannot do is make
//! a browser send a cookie that is `SameSite=Strict` along: the browser
//! sends it only with what this site's own pages ask for. So a browser that
//! asks for a page from a banned address is given a task instead of a
//! refusal, and the cookie for having done it lets it past the ban of its
//! address. What it is refused after that counts against the cookie, not
//! the address: a scanner that does the task gets as many tries as it had
//! before, once more for each cookie.
//!
//! How others do it, and what was taken from them:
//!
//! - Anubis, BunkerWeb's antibot and haproxy-protection give the same kind
//!   of task, SHA-256 of a seed and a number until the hash begins with 16
//!   zero bits or more; ALTCHA measured some 100,000 hashes as a second or
//!   two on a phone. Natively it takes milliseconds, so the task is a toll
//!   and not a lock: what limits a scanner is how many cookies an address
//!   gets, `MOST_CLEARED`, which none of them limits.
//! - Each of them checks its cookie with a key, or keeps it in a store,
//!   that all its instances share. Replicas here share neither, on purpose
//!   (see `replicas`). So the cookie proves itself, as Tor's proof of work
//!   for onion services does without a key: the hash is of the address the
//!   cookie is for and the time it ends, and anyone can check it. A client
//!   can make its own instead of asking for the page; it does the same
//!   work either way.
//! - BunkerWeb tells a page from what a page loads by `Sec-Fetch-Mode` and
//!   `Sec-Fetch-Dest`, and by `Accept` where a browser sends neither. A
//!   page on another site cannot set those.
//! - RFC 6265bis says a request that a page's own script makes is
//!   same-site, and carries Strict cookies, also when the page was reached
//!   from another site. The page first asks with its own request whether
//!   the browser is let in already, then does the task only if it is not.

use std::net::{IpAddr, Ipv6Addr};

/// Zero bits the hash begins with: some 65,000 hashes on average.
pub const DIFFICULTY: u32 = 16;

/// The cookie that a browser is let in by.
pub const COOKIE: &str = "porten_clearance";

/// Where the page sends what it worked out, in a header of this name, for
/// the cookie to be set. A page on another site cannot send that header
/// here without asking first, and is not answered when it asks.
pub const PATH: &str = "/.well-known/porten-clearance";
pub const HEADER: &str = "porten-clearance";

/// Cookies let in per banned address and ban, on each replica.
pub const MOST_CLEARED: usize = 8;

/// A cookie that is the work done for an address and a ban.
pub struct Clearance {
    /// When it ends, in seconds since 1970: with the ban it was made for.
    pub until: u64,
    /// What its refusals count under: an address that no client can have,
    /// in `ff00::/16`, a multicast prefix of no scope. A multicast address
    /// is never a source.
    pub counted_as: IpAddr,
}

/// Reads a cookie's value, `<until>.<salt>.<number>`, as the work for
/// `subject`, the address that sends it as the bans count it. None if it is
/// not that.
pub fn read(value: &str, subject: IpAddr) -> Option<Clearance> {
    let mut parts = value.split('.');
    let (until, salt, number) = (parts.next()?, parts.next()?, parts.next()?);
    let digits = |text: &str, most: usize| {
        !text.is_empty() && text.len() <= most && text.bytes().all(|b| b.is_ascii_digit())
    };
    let hex = salt.len() == 32 && salt.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if parts.next().is_some() || !digits(until, 12) || !hex || !digits(number, 12) {
        return None;
    }
    let hash = ring::digest::digest(
        &ring::digest::SHA256,
        message(subject, until, salt, number).as_bytes(),
    );
    let hash = hash.as_ref();
    let first = u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]);
    if first.leading_zeros() < DIFFICULTY {
        return None;
    }
    let mut counted_as = [0u8; 16];
    counted_as[0] = 0xff;
    counted_as[2..8].copy_from_slice(&hash[8..14]);
    Some(Clearance {
        until: until.parse().ok()?,
        counted_as: IpAddr::V6(Ipv6Addr::from(counted_as)),
    })
}

/// What is hashed, as the page hashes it.
fn message(subject: IpAddr, until: &str, salt: &str, number: &str) -> String {
    format!("porten-clearance {subject} {until} {salt} {number}")
}

/// Whether refusals counted under this address are a cookie's.
pub fn counted_for_a_cookie(address: IpAddr) -> bool {
    matches!(address, IpAddr::V6(v6) if v6.segments()[0] == 0xff00)
}

/// The values of the cookie of this name that the request carries, the
/// first few. A browser sends every cookie of the name whose path and
/// domain cover the request, and over HTTP/1.1 all cookies in one header:
/// read as bytes, so that another cookie there that is not text loses this
/// one nothing.
pub fn cookies<'a>(
    req: &'a http::request::Parts,
    name: &'static str,
) -> impl Iterator<Item = &'a str> {
    (req.headers.get_all(http::header::COOKIE).iter())
        .flat_map(|cookies| cookies.as_bytes().split(|byte| *byte == b';'))
        .filter_map(move |cookie| {
            let value = cookie.trim_ascii().strip_prefix(name.as_bytes())?;
            std::str::from_utf8(value.strip_prefix(b"=")?).ok()
        })
        .take(4)
}

/// Whether a page that the browser was let in for is to be asked for again
/// only by the user's hand: unless the user asked for it, by typing it or
/// from a bookmark, or a page of the site's own did. Another site that has
/// the address banned could send the browser to anything, and have the
/// page ask for it again with the site's cookies, which that site's own
/// request was not sent with. A browser that does not say gets the same.
pub fn by_hand(req: &http::request::Parts) -> bool {
    let site = req.headers.get("sec-fetch-site");
    !site.is_some_and(|site| site == "same-origin" || site == "none")
}

/// Whether the request is a browser's for a page to show in its window,
/// which may be answered with the page that does the task. What a page
/// loads, or a program asks, gets the refusal it got before.
pub fn navigation(req: &http::request::Parts) -> bool {
    if req.method != http::Method::GET {
        return false;
    }
    let header = |name: &str| req.headers.get(name).and_then(|v| v.to_str().ok());
    match (header("sec-fetch-mode"), header("sec-fetch-dest")) {
        (None, None) => crate::pages::browsing(req),
        (mode, dest) => mode == Some("navigate") && dest.is_none_or(|dest| dest == "document"),
    }
}

/// Whether a request that sends the work in comes from this site's own
/// page. A browser says where a request comes from; one that does not say
/// is let send it, as the header could only be set by asking first.
pub fn from_the_page(req: &http::request::Parts) -> bool {
    req.headers
        .get("sec-fetch-site")
        .is_none_or(|site| site == "same-origin")
}

/// The cookie's `Set-Cookie`, kept until the ban ends.
pub fn set_cookie(value: &str, seconds: u64) -> String {
    format!("{COOKIE}={value}; Path=/; Max-Age={seconds}; Secure; HttpOnly; SameSite=Strict")
}

/// The headers of the page: it runs its own script and nothing else, and is
/// shown in no frame.
pub const PAGE_HEADERS: [(&str, &str); 3] = [
    (
        "Content-Security-Policy",
        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    ),
    ("Cache-Control", "no-store"),
    ("Content-Type", "text/html; charset=utf-8"),
];

/// What a page's task is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The address is banned.
    Ban,
    /// The site is asked more than it can answer (`crate::attack`).
    Attack,
}

/// The page that does the task for `subject`, for a ban that ends at
/// `until`, in seconds since 1970, or for a pass that does. `by_hand`: see
/// `by_hand`.
pub fn page(why: Why, subject: IpAddr, until: u64, by_hand: bool) -> String {
    let (header, said, refused) = match why {
        Why::Ban => (
            HEADER,
            "Your address was shut out after many refused requests, some of which may not have been yours. Your browser is showing that it is not one of those that made them. This takes a second or two.",
            "Your address is shut out for now. Try again later.",
        ),
        Why::Attack => (
            crate::attack::HEADER,
            "This site is being asked for more than it can answer. Your browser is doing a little work to show that it is a browser, which takes a second or two, and then goes on.",
            "That did not work. Try again in a moment.",
        ),
    };
    PAGE.replace("{by_hand}", if by_hand { "true" } else { "false" })
        .replace("{subject}", &subject.to_string())
        .replace("{until}", &until.to_string())
        .replace("{bits}", &DIFFICULTY.to_string())
        .replace("{path}", PATH)
        .replace("{header}", header)
        .replace("{said}", said)
        .replace("{refused}", refused)
}

const PAGE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>One moment</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:34em;margin:4em auto;padding:0 1em;color:#222}</style>
</head>
<body>
<h1>One moment</h1>
<p id="said">{said}</p>
<noscript><p>That needs JavaScript. Without it, try again later.</p></noscript>
<script>
"use strict";
(async () => {
  const said = document.getElementById("said");
  // A connection that cannot be made is tried again for a while: one may
  // be refused for up to two minutes while something else at the address
  // keeps asking.
  const ask = async (value) => {
    for (let tries = 0; ; tries++) {
      try {
        return (await fetch("{path}", {method: "POST", headers: {"{header}": value}, credentials: "same-origin"})).status === 204;
      } catch (failed) {
        if (tries >= 30) return false;
        await new Promise((go) => setTimeout(go, 5000));
      }
    }
  };
  // The page again, now that the browser is let in. Without its fragment,
  // or it would only scroll. If another site sent the browser here, the
  // user asks for it.
  const again = () => {
    const page = location.href.split("#")[0];
    if (!{by_hand}) return location.replace(page);
    said.textContent = "Done. Go on to ";
    const link = document.createElement("a");
    link.href = page;
    link.textContent = location.pathname + location.search;
    said.append(link);
  };
  // A browser that was let in already, and came here from another site,
  // sends its cookie with what this page asks itself.
  if (await ask("check")) return again();
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
  const w = new Uint32Array(64);
  // The first 32 bits of SHA-256 of `bytes`.
  const first = (bytes) => {
    const l = bytes.length, n = (l + 72) & ~63, m = new Uint8Array(n);
    m.set(bytes);
    m[l] = 0x80;
    m[n - 4] = l >>> 21; m[n - 3] = l >>> 13; m[n - 2] = l >>> 5; m[n - 1] = l << 3;
    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a,
        h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    for (let o = 0; o < n; o += 64) {
      for (let i = 0; i < 16; i++) {
        const j = o + 4 * i;
        w[i] = m[j] << 24 | m[j + 1] << 16 | m[j + 2] << 8 | m[j + 3];
      }
      for (let i = 16; i < 64; i++) {
        const x = w[i - 15], y = w[i - 2];
        w[i] = w[i - 16] + ((x >>> 7 | x << 25) ^ (x >>> 18 | x << 14) ^ x >>> 3)
          + w[i - 7] + ((y >>> 17 | y << 15) ^ (y >>> 19 | y << 13) ^ y >>> 10);
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const t1 = (h + ((e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7))
          + (e & f ^ ~e & g) + K[i] + w[i]) | 0;
        const t2 = (((a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10))
          + (a & b ^ a & c ^ b & c)) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
      h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
    }
    return h0 >>> 0;
  };
  const salt = Array.from(crypto.getRandomValues(new Uint8Array(16)),
    (b) => b.toString(16).padStart(2, "0")).join("");
  const text = new TextEncoder();
  const start = text.encode("porten-clearance {subject} {until} " + salt + " ");
  const bytes = new Uint8Array(start.length + 12);
  bytes.set(start);
  for (let number = 0; ; number++) {
    if (number % 4096 === 0) await new Promise((go) => setTimeout(go, 0));
    const digits = text.encode(String(number));
    bytes.set(digits, start.length);
    if (first(bytes.subarray(0, start.length + digits.length)) >>> (32 - {bits}) === 0) {
      if (!(await ask("{until}." + salt + "." + number))) {
        said.textContent = "{refused}";
      } else if (!(await ask("check"))) {
        // Again would be to the same end, and use up what the address gets.
        said.textContent = "This needs your browser to keep a cookie from this site.";
      } else {
        again();
      }
      return;
    }
  }
})();
</script>
</body>
</html>
"##;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Does the task as the page does.
    pub fn work(subject: IpAddr, until: u64, salt: &str) -> String {
        (0u64..)
            .map(|number| format!("{until}.{salt}.{number}"))
            .find(|value| read(value, subject).is_some())
            .unwrap()
    }

    const SALT: &str = "00112233445566778899aabbccddeeff";

    #[test]
    fn a_cookie_is_the_work_for_its_address() {
        let subject: IpAddr = "198.51.100.6".parse().unwrap();
        let value = work(subject, 2_000_000_000, SALT);
        let cleared = read(&value, subject).unwrap();
        assert_eq!(cleared.until, 2_000_000_000);
        assert!(counted_for_a_cookie(cleared.counted_as));
        // For no other address.
        assert!(read(&value, "198.51.100.7".parse().unwrap()).is_none());
        // Nor for longer.
        let (_, rest) = value.split_once('.').unwrap();
        assert!(read(&format!("2000000001.{rest}"), subject).is_none());
        // Each salt counts under an address of its own.
        let other = work(subject, 2_000_000_000, &SALT.replace('0', "1"));
        assert_ne!(
            read(&other, subject).unwrap().counted_as,
            cleared.counted_as
        );
        for bad in [
            "",
            "2000000000",
            "2000000000.00112233445566778899aabbccddeeff",
            &format!("{value}.1"),
            &value.replace("aabb", "AABB"),
            &format!("+{value}"),
            "2000000000.00112233445566778899aabbccddeef.1",
            "2000000000.00112233445566778899aabbccddeeff.1234567890123",
        ] {
            assert!(read(bad, subject).is_none(), "{bad}");
        }
        // No real client counts under the address of a cookie.
        for client in [
            "198.51.100.6",
            "2001:db8::1",
            "::ffff:198.51.100.6",
            "fe80::1",
        ] {
            assert!(!counted_for_a_cookie(client.parse().unwrap()));
        }
    }

    #[test]
    fn the_cookie_is_found_among_others() {
        let req = |cookies: &[&str]| {
            let mut req = http::Request::builder().uri("/");
            for cookie in cookies {
                req = req.header("cookie", *cookie);
            }
            req.body(()).unwrap().into_parts().0
        };
        let found = |list: &[&str]| {
            let req = req(list);
            cookies(&req, COOKIE)
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(found(&["a=1; porten_clearance=x.y.z; b=2"]), ["x.y.z"]);
        assert_eq!(found(&["a=1", "porten_clearance=v"]), ["v"]);
        assert_eq!(
            found(&["porten_clearance=v; porten_clearance=w"]),
            ["v", "w"]
        );
        assert!(found(&["xporten_clearance=v"]).is_empty());
        assert!(found(&[]).is_empty());
        // Another cookie that is not text loses this one nothing.
        let header = http::HeaderValue::from_bytes(b"a=\xff; porten_clearance=v").unwrap();
        let odd = http::Request::builder().uri("/").header("cookie", header);
        let odd = odd.body(()).unwrap().into_parts().0;
        assert_eq!(cookies(&odd, COOKIE).collect::<Vec<_>>(), ["v"]);
    }

    #[test]
    fn only_a_page_gets_the_task() {
        let req = |method: &str, headers: &[(&str, &str)]| {
            let mut req = http::Request::builder().method(method).uri("/");
            for (name, value) in headers {
                req = req.header(*name, *value);
            }
            req.body(()).unwrap().into_parts().0
        };
        let page = [
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
        ];
        assert!(navigation(&req("GET", &page)));
        assert!(!navigation(&req("POST", &page)));
        assert!(!navigation(&req("HEAD", &page)));
        let frame = [("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "iframe")];
        assert!(!navigation(&req("GET", &frame)));
        let image = [("sec-fetch-mode", "no-cors"), ("sec-fetch-dest", "image")];
        assert!(!navigation(&req("GET", &image)));
        // An image says it takes HTML as well, in some browsers.
        let image = [("sec-fetch-dest", "image"), ("accept", "text/html,*/*")];
        assert!(!navigation(&req("GET", &image)));
        // A browser that says neither is read by what it takes.
        assert!(navigation(&req("GET", &[("accept", "text/html")])));
        assert!(!navigation(&req("GET", &[("accept", "application/json")])));
        assert!(!navigation(&req("GET", &[])));

        // Only what the user or the site asked for is asked for again
        // without the user.
        let sites = [
            ("same-origin", false),
            ("none", false),
            ("cross-site", true),
            ("same-site", true),
        ];
        for (site, by) in sites {
            assert_eq!(
                by_hand(&req("GET", &[("sec-fetch-site", site)])),
                by,
                "{site}"
            );
        }
        assert!(by_hand(&req("GET", &[])));

        assert!(from_the_page(&req(
            "POST",
            &[("sec-fetch-site", "same-origin")]
        )));
        assert!(from_the_page(&req("POST", &[])));
        assert!(!from_the_page(&req(
            "POST",
            &[("sec-fetch-site", "cross-site")]
        )));
        assert!(!from_the_page(&req(
            "POST",
            &[("sec-fetch-site", "same-site")]
        )));
    }

    /// The two pages differ in what they say and in the header the work is
    /// sent in, and neither has a blank left to fill.
    #[test]
    fn a_page_says_what_its_task_is_for() {
        let subject: IpAddr = "198.51.100.6".parse().unwrap();
        let ban = page(Why::Ban, subject, 2_000_000_000, false);
        let attack = page(Why::Attack, subject, 2_000_000_000, true);
        assert!(ban.contains(r#"headers: {"porten-clearance": value}"#));
        assert!(attack.contains(r#"headers: {"porten-pass": value}"#));
        assert!(ban.contains("Your address was shut out") && ban.contains("if (!false)"));
        assert!(attack.contains("more than it can answer") && attack.contains("if (!true)"));
        for page in [ban, attack] {
            assert!(page.contains("\"porten-clearance 198.51.100.6 2000000000 \""));
            for blank in [
                "{said}",
                "{refused}",
                "{header}",
                "{path}",
                "{bits}",
                "{until}",
            ] {
                assert!(!page.contains(blank), "{blank}");
            }
        }
    }

    /// The page's script works out what is read here, and asks for the
    /// page again once it is let in, by itself or by the user's hand. Run
    /// where there is node.
    #[test]
    fn the_page_does_the_task() {
        if std::process::Command::new("node")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("no node here: the page's script is not run");
            return;
        }
        let subject: IpAddr = "2001:db8:1:2::".parse().unwrap();
        let run = |by_hand: bool, answers: &str| {
            let page = page(Why::Ban, subject, 2_000_000_000, by_hand);
            let script = page.split("<script>").nth(1).unwrap();
            let script = script.split("</script>").next().unwrap();
            let shim = format!(
                r#"
                let asked = [], answers = {answers}, said = {{append: (link) => said.link = [link.href, link.textContent]}};
                globalThis.document = {{getElementById: () => said, createElement: () => ({{}})}};
                globalThis.location = {{href: "https://x.test/docs?a=1#install", pathname: "/docs", search: "?a=1", replace: (to) => said.went = to}};
                globalThis.fetch = async (path, init) => {{
                    asked.push(init.headers["porten-clearance"]);
                    return {{status: answers[asked.length - 1]}};
                }};
                process.on("exit", () => console.log(JSON.stringify({{asked, said}})));
                "#
            );
            let out = std::process::Command::new("node")
                .args(["-e", &format!("{shim}\n{script}")])
                .output()
                .unwrap();
            serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
        };
        // Done, and the page is asked for again, without its fragment.
        let out = run(false, "[403, 204, 204]");
        let asked = out["asked"].as_array().unwrap();
        assert_eq!(
            (asked[0].as_str(), asked[2].as_str()),
            (Some("check"), Some("check"))
        );
        assert_eq!(out["said"]["went"], "https://x.test/docs?a=1");
        // By the user's hand, where another site sent the browser.
        let out = run(true, "[403, 204, 204]");
        assert_eq!(
            out["said"]["link"],
            serde_json::json!(["https://x.test/docs?a=1", "/docs?a=1"])
        );
        assert!(out["said"]["went"].is_null());
        // Let in already: nothing to do.
        let out = run(false, "[204]");
        assert_eq!(out["asked"].as_array().unwrap().len(), 1);
        assert_eq!(out["said"]["went"], "https://x.test/docs?a=1");
        // A cookie the browser does not keep: no going round again.
        let out = run(false, "[403, 204, 403]");
        assert!(out["said"]["went"].is_null());
        assert!(
            out["said"]["textContent"]
                .as_str()
                .unwrap()
                .contains("keep a cookie")
        );
        let out = run(false, "[403, 204, 204]");
        let asked: Vec<String> = serde_json::from_value(out["asked"].clone()).unwrap();
        let cleared = read(&asked[1], subject).unwrap();
        assert_eq!(cleared.until, 2_000_000_000);
    }
}
