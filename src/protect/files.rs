//! Values that name a file of the server's own where an application
//! expected a name of its choosing: `../../etc/passwd` in a parameter that
//! a page or a download is read by ("local file inclusion"), or a stream
//! that PHP opens as it opens a file (`php://filter/...`).
//!
//! What is looked for is the way out of the directory, not a dot: a step up
//! that ends at one of the system's own directories, three steps up or
//! more, a step that is spelled so that a filter does not see it, or one of
//! the files every such attempt reads first, named whole. "see ../README"
//! and "a/../b" are neither.

use memchr::memmem;

/// Whether a value, decoded and in lower case, names a file of the
/// server's own.
pub fn inclusion(text: &[u8]) -> bool {
    stream(text) || named(text) || climbs(text) || spelled(text) || joined(text)
}

/// What PHP and Java open as they open a file, and no page is named by.
const STREAMS: [&[u8]; 18] = [
    b"jar:file:",
    b"jar:ftp://",
    b"jar:http://",
    b"jar:https://",
    b"php://filter",
    b"php://input",
    b"php://stdin",
    b"php://fd",
    b"php://memory",
    b"php://temp",
    b"expect://",
    b"phar://",
    b"zip://",
    b"glob://",
    b"rar://",
    b"ogg://",
    b"compress.zlib://",
    b"compress.bzip2://",
];

/// Whether a value begins as a stream of PHP's does.
fn stream(text: &[u8]) -> bool {
    STREAMS.iter().any(|stream| text.starts_with(stream))
}

/// The files that are read to see whether a hole is there, and those that
/// are read through one next: by the path from the root, with `/`.
const FILES: [&str; 44] = [
    "etc/passwd",
    "etc/shadow",
    "etc/hosts",
    "etc/group",
    "etc/issue",
    "etc/motd",
    "etc/fstab",
    "etc/crontab",
    "etc/sudoers",
    "etc/hostname",
    "etc/environment",
    "etc/profile",
    "etc/os-release",
    "etc/resolv.conf",
    "etc/nginx/",
    "etc/apache",
    "etc/httpd/",
    "etc/mysql/",
    "etc/ssh/",
    "etc/php",
    "etc/my.cnf",
    "etc/shells",
    "etc/services",
    "etc/security/",
    "proc/self/",
    "proc/version",
    "proc/cpuinfo",
    "proc/meminfo",
    "proc/mounts",
    "proc/net/",
    "proc/cmdline",
    "var/log/",
    "root/.",
    "boot.ini",
    "win.ini",
    "system.ini",
    "windows/system32/drivers/etc",
    "windows/system32/config",
    "windows/repair",
    "windows/win.ini",
    "windows/system.ini",
    "windows/php.ini",
    "winnt/",
    "web-inf/web.xml",
];

/// Where a way up ends when it is a way out: the system's directories and
/// what is kept beside a site. `../lib/app.js` and `../home/` are links.
const ROOTS: [&str; 34] = [
    "etc/",
    "proc/self",
    "proc/version",
    "proc/cpuinfo",
    "proc/meminfo",
    "proc/mounts",
    "proc/net",
    "proc/cmdline",
    "var/log/",
    "var/www/",
    "var/lib/",
    "var/run/",
    "var/spool/",
    "var/mail/",
    "usr/local/",
    "usr/bin/",
    "usr/sbin/",
    "usr/lib/",
    "usr/share/",
    "root/.",
    "windows/",
    "winnt/",
    "inetpub/",
    "program files",
    "programdata/",
    "documents and settings",
    "web-inf/",
    "meta-inf/",
    "bin/sh",
    "bin/bash",
    "bin/cat",
    "sbin/",
    "dev/null",
    "boot.ini",
];

/// Names beside a site that a way up ends at, wherever it began.
const BESIDE: [&str; 10] = [
    ".env",
    ".git/",
    ".ssh/",
    ".aws/",
    ".htaccess",
    ".htpasswd",
    ".bash_history",
    "win.ini",
    "system.ini",
    "wp-config.php",
];

fn slash(byte: u8) -> bool {
    matches!(byte, b'/' | b'\\')
}

/// What follows the slashes that `rest` begins with, and each `./`
/// between them: `/./etc//passwd` is `/etc/passwd`.
fn past(rest: &[u8]) -> &[u8] {
    let mut rest = rest;
    loop {
        match rest {
            [byte, more @ ..] if slash(*byte) => rest = more,
            [b'.', byte, more @ ..] if slash(*byte) => rest = more,
            _ => return rest,
        }
    }
}

/// Whether `text` begins with `name`, where a `\` or several slashes, and
/// a `./` between them, are the one `/` of the name.
fn begins(text: &[u8], name: &str) -> bool {
    let mut rest = text;
    for expected in name.bytes() {
        match rest.split_first() {
            Some((byte, more)) if expected == b'/' && slash(*byte) => rest = past(more),
            Some((byte, more)) if *byte == expected && expected != b'/' => rest = more,
            _ => return false,
        }
    }
    true
}

/// Whether a value is one of the files, named from the root: `/etc/passwd`,
/// `c:\boot.ini`, `file:///etc/passwd`. A name with no root before it is a
/// word or two.
fn named(text: &[u8]) -> bool {
    let mut rest = text;
    let mut rooted = false;
    if let Some(after) = rest.strip_prefix(b"file:") {
        // `file://localhost/etc/passwd` names this host.
        rest = (after.strip_prefix(b"//localhost")).unwrap_or(after);
        rooted = true;
    }
    let after = past(rest);
    rooted |= after.len() < rest.len() && rest.first().is_some_and(|byte| slash(*byte));
    rest = after;
    if let [drive, b':', after @ ..] = rest
        && drive.is_ascii_lowercase()
    {
        let then = past(after);
        rooted |= then.len() < after.len();
        rest = then;
    }
    rooted && (FILES.iter().any(|file| begins(rest, file)) || around(rest))
}

/// Whether a path from the root that steps up on its way is one of the
/// files once the steps are taken: `/etc/ssl/../passwd` and
/// `/proc/self/../self/environ` leave nowhere, so they are no way out,
/// and the file they name is not named whole.
fn around(rest: &[u8]) -> bool {
    if memmem::find(rest, b"..").is_none() {
        return false;
    }
    // Where each name that still counts begins in what was put together.
    let mut led: Vec<u8> = Vec::with_capacity(rest.len());
    let mut names: Vec<usize> = Vec::new();
    let mut stepped = false;
    for name in rest.split(|byte| slash(*byte)) {
        match name {
            b"" | b"." => {}
            b".." => {
                stepped = true;
                led.truncate(names.pop().unwrap_or(0));
            }
            name => {
                // The file is named by now, or is not.
                if stepped && FILES.iter().any(|file| led.starts_with(file.as_bytes())) {
                    return true;
                }
                names.push(led.len());
                led.extend_from_slice(name);
                led.push(b'/');
            }
        }
    }
    led.pop();
    stepped
        && FILES.iter().any(|file| {
            let file = file.as_bytes();
            led.starts_with(file) || file.strip_suffix(b"/") == Some(&led[..])
        })
}

/// How many steps up, one after another, are a way out wherever they end.
const STEPS: usize = 3;

/// Whether a value climbs out of where it is: `../` three times or more
/// in a row, or fewer and then one of the system's directories. A `./` or
/// a second slash between the steps is none; `....//` is a step to the
/// filter that takes `../` out of it once, and `..;/` one to Tomcat.
fn climbs(text: &[u8]) -> bool {
    let mut from = 0;
    while let Some(found) = memmem::find(&text[from..], b"..") {
        let at = from + found;
        // The dots of a longer run are looked at from its first.
        if at > 0 && text[at - 1] == b'.' {
            from = at + 1;
            continue;
        }
        let (steps, end, odd) = steps_from(text, at);
        let rest = &text[end..];
        if odd
            || steps > 0 && ROOTS.iter().chain(&BESIDE).any(|root| begins(rest, root))
            || steps >= STEPS
        {
            return true;
        }
        from = end.max(at + 2);
    }
    false
}

/// The steps up that begin at `at`: how many, where they end, and whether
/// one is written as only an attempt to get past a filter is.
fn steps_from(text: &[u8], at: usize) -> (usize, usize, bool) {
    let mut steps = 0;
    let mut i = at;
    loop {
        let dots = text[i..].iter().take_while(|byte| **byte == b'.').count();
        let after = &text[i + dots..];
        let slashes = after.iter().take_while(|byte| slash(**byte)).count();
        match (dots, slashes) {
            // `./`, between two steps.
            (1, 1..) if steps > 0 => {}
            (2, 1..) => steps += 1,
            // `..;/`
            (2, 0) if after.starts_with(b";/") || after.starts_with(b";\\") => {
                return (steps + 1, i, true);
            }
            // `....//`, `....\/`
            (4, 2..) => return (steps + 1, i, true),
            // `..././`: the same, with the `../` in the middle.
            (3, 1..) if matches!(&after[slashes..], [b'.', next, ..] if slash(*next)) => {
                return (steps + 1, i, true);
            }
            _ => return (steps, i, false),
        }
        i += dots + slashes;
    }
}

/// The ways a dot and a slash are written that only an old or careless
/// decoder reads as one: in more bytes than UTF-8 allows, as `%u` and a
/// number, as a number in hex, or as the wide forms of them. Each is put
/// as the byte it stands for.
const SPELLED: [(&[u8], u8); 24] = [
    (b"\xc0\xae", b'.'),
    (b"\xe0\x80\xae", b'.'),
    (b"\xf0\x80\x80\xae", b'.'),
    (b"%u002e", b'.'),
    (b"%uff0e", b'.'),
    (b"\xef\xbc\x8e", b'.'),
    (b"0x2e", b'.'),
    (b"%c0%ae", b'.'),
    (b"\xc0\xaf", b'/'),
    (b"\xe0\x80\xaf", b'/'),
    (b"\xf0\x80\x80\xaf", b'/'),
    (b"\xc1\x9c", b'/'),
    (b"%u002f", b'/'),
    (b"%u005c", b'/'),
    (b"%u2215", b'/'),
    (b"%u2216", b'/'),
    (b"%uff0f", b'/'),
    (b"\xe2\x88\x95", b'/'),
    (b"\xe2\x88\x96", b'/'),
    (b"\xef\xbc\x8f", b'/'),
    (b"0x2f", b'/'),
    (b"0x5c", b'/'),
    (b"%c0%af", b'/'),
    (b"%c1%9c", b'/'),
];

/// Whether a step up is spelled in one of those ways, in part or whole:
/// `..%c0%af`, `%uff0e%uff0e/`, `0x2e0x2e0x2f`. One such step is an
/// attempt, wherever it ends: nothing honest writes a dot so.
fn spelled(text: &[u8]) -> bool {
    // The last two bytes as they are meant, and whether each was spelled
    // in such a way: two dots and a slash, one of them spelled, are a step.
    let mut before = [(0u8, false); 2];
    let mut i = 0;
    while i < text.len() {
        let mut now = (text[i], false);
        let mut length = 1;
        if matches!(text[i], b'%' | b'0' | 0x80..=0xff)
            && let Some((spelling, byte)) = SPELLED
                .iter()
                .find(|(spelling, _)| text[i..].starts_with(spelling))
        {
            now = (*byte, true);
            length = spelling.len();
        }
        if slash(now.0)
            && before[0].0 == b'.'
            && before[1].0 == b'.'
            && (now.1 || before[0].1 || before[1].1)
        {
            return true;
        }
        before = [before[1], now];
        i += length;
    }
    false
}

/// How long what stands for a slash may be.
const JOINT: usize = 12;

/// Whether one of the files is named with something else where its
/// slashes would be, before it and within it:
/// `..%uefc8..%uefc8etc%uefc8passwd`, `..\xc0%qf..\xc0%qfboot.ini`.
/// Whatever the sender takes it for, it is put where a slash goes, before
/// a file that only an attempt names. "etc. passwords" has no such file.
fn joined(text: &[u8]) -> bool {
    // What may stand for a slash: no letters and digits alone, no blank,
    // and not the slash, which `climbs` and `named` read.
    let joint = |joint: &[u8]| {
        joint.iter().any(|byte| !byte.is_ascii_alphanumeric())
            && !joint.iter().any(|byte| byte.is_ascii_whitespace())
            && !joint.iter().all(|byte| slash(*byte))
    };
    let pairs: [(&[u8], &[&[u8]]); 2] = [
        (
            b"etc",
            &[b"passwd", b"shadow", b"issue", b"hosts", b"group"],
        ),
        (b"windows", &[b"system32"]),
    ];
    for (first, seconds) in pairs {
        for at in memmem::find_iter(text, first) {
            let after = &text[at + first.len()..];
            for length in 1..=JOINT.min(after.len()) {
                let (between, rest) = after.split_at(length);
                if !seconds.iter().any(|second| rest.starts_with(second)) {
                    continue;
                }
                // The same before the name as within it: "sketch.group"
                // has a dot within and none before.
                if joint(between) && text[..at].ends_with(between) {
                    return true;
                }
                break;
            }
        }
    }
    // These two are at the root, so what stands before one is a step up:
    // the same before that step as after it, `..J..Jboot.ini`.
    for file in [&b"boot.ini"[..], b"win.ini"] {
        for at in memmem::find_iter(text, file) {
            let before = &text[..at];
            for length in 3..=JOINT.min(before.len()) {
                let (head, between) = before.split_at(before.len() - length);
                let near = &head[head.len().saturating_sub(JOINT + 8)..];
                if joint(between) && memmem::find(near, between).is_some() {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ways_out_are_found() {
        for text in [
            "../../../etc/passwd",
            "../../../../../../../../etc/passwd\0.jpg",
            "..\\..\\..\\windows\\win.ini",
            "../etc/passwd",
            "..//etc//passwd",
            "images/../../etc/shadow",
            "../../boot.ini",
            "..\\..\\boot.ini",
            "../.env",
            "../../.git/config",
            "../../../config.php",
            "../../../../uploads/avatar.png",
            "..././..././..././etc/passwd",
            "...\\.\\...\\.\\windows\\win.ini",
            "..././x",
            // However many of the name stand before it.
            "boot.ini boot.ini boot.ini boot.ini boot.ini boot.ini boot.ini boot.ini boot.ini ..%uefc8..%uefc8boot.ini",
            "/./etc/passwd",
            "/etc/./passwd",
            "/etc/.//./passwd",
            "file://localhost/etc/passwd",
            "c:\\.\\boot.ini",
            "../../../../uploads/shell.php\0.png",
            "../../../../assets/logo.png?x=../../../../etc/passwd",
            "../../../../app/../../logo.png",
            "../../../../etc/logo.png",
            "../wp-config.php",
            ".././.././etc/passwd",
            "../../../",
            "....//....//etc/passwd",
            "....\\\\....\\\\windows\\\\win.ini",
            "..;/..;/manager/html",
            "/..;/admin",
            "/etc/passwd",
            "/etc/passwd\0",
            "//etc/shadow",
            "\\etc\\passwd",
            "c:\\boot.ini",
            "c:/windows/win.ini",
            "c:\\windows\\system32\\drivers\\etc\\hosts",
            "file:///etc/passwd",
            "file://c:/boot.ini",
            "/proc/self/environ",
            "/var/log/apache2/access.log",
            "/web-inf/web.xml",
            "php://filter/convert.base64-encode/resource=index.php",
            "jar:file:///var/app/x.jar!/application.properties",
            "jar:http://203.0.113.9/x.jar!/x",
            // Steps that leave nowhere, on the way to one of the files.
            "/etc/ssl/../passwd",
            "/etc/x/y/../../shadow",
            "/proc/self/../self/environ",
            "file:///etc/ssl/../passwd",
            "c:\\windows\\x\\..\\win.ini",
            "/var/x/../log/auth.log",
            "/etc/ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../ssl/../passwd",
            "jar:ftp://203.0.113.9/x.jar!/x",
            "php://input",
            "expect://id",
            "phar://uploads/a.jpg/x.php",
            "zip://uploads/a.zip%23x.php",
            "%uff0e%uff0e/etc/passwd",
            "..%u2215..%u2215etc%u2215passwd",
            "0x2e0x2e0x2fetc0x2fpasswd",
            "..%c0%afetc/passwd",
            "\u{ff0e}\u{ff0e}/x",
            "..%uefc8..%uefc8etc%uefc8passwd",
            "..%uefc8..%uefc8boot.ini",
            "..%bg%qf..%bg%qfwindows%bg%qfsystem32%bg%qfdrivers%bg%qfetc%bg%qfhosts",
            "??%5c??%5c??%5cboot.ini",
        ] {
            assert!(inclusion(text.as_bytes()), "{text}");
        }
        // In the bytes an old decoder reads a dot and a slash from.
        for text in [
            &b"..\xc0\xaf..\xc0\xafetc\xc0\xafpasswd"[..],
            b"\xc0\xae\xc0\xae/etc/passwd",
            b"\xe0\x80\xae\xe0\x80\xae\xe0\x80\xafetc",
            b"..\xc1\x9cboot.ini",
            b"\xc0\xae\xc0\xae\xc0%qfetc\xc0%qfissue",
            b"\xc0\xfe\xc0\xfe\xc0/\xc0\xfe\xc0\xfe\xc0/boot.ini",
        ] {
            assert!(inclusion(text), "{}", String::from_utf8_lossy(text));
        }
    }

    #[test]
    fn ordinary_values_are_left_alone() {
        for text in [
            "",
            "..",
            "/home/me/x/../notes.txt",
            "/srv/www/img/../css/site.css",
            "/etc-old/../readme",
            "jar:",
            "jar: a glass one",
            "...",
            "wait... what",
            "see ../readme.md",
            "../images/logo.png",
            "created with sketch.group 2 created with sketch.group",
            "etc.passwd and etc.group",
            "wait.../.htaccess",
            "./etc/passwd",
            "a/./b/./c",
            "../../css/site.css",
            "../lib/app.js",
            "../home/index.html",
            "a/../b",
            "./a/./b",
            "src/../../shared/util.ts",
            "https://example.com/a/../b/c",
            "etc/passwd",
            "the file /etc/passwd holds no passwords",
            "edit your etc. passwords",
            "etc, hosts and so on",
            "c: drive",
            "c:\\users\\ada\\documents\\notes.txt",
            "c:\\windows\\system32\\smartscreen.exe",
            "windows/chrome",
            "file:///c:/users/ada/index.html",
            "/var/www/html/index.php",
            "/usr/bin/env python3",
            "/web-inf/fragments/product/list.jspf",
            "php://",
            "my php://filter notes",
            "winona-martini-glasses-set-of-2",
            "boot.ini",
            "a/b/boot.ini",
            "win.ini and system.ini",
            "0x2e",
            "0x2f0x2f",
            "price: 0x2e0x30",
            "%u00e9t%u00e9",
            "caf\u{e9} .. bar",
            "\u{ff0e}\u{ff0e}\u{ff0e}",
            "version 1..2/3",
            "1...10/2",
            "a..b/c",
        ] {
            assert!(!inclusion(text.as_bytes()), "{text}");
        }
    }

    #[test]
    fn long_values_are_read_once() {
        for unit in [
            "../x/", "etc%", "....", "boot.ini", ".%2f", "0x2e", "\u{ff0e}",
        ] {
            let value = unit.repeat(65536 / unit.len());
            let start = std::time::Instant::now();
            let _ = inclusion(value.as_bytes());
            assert!(
                start.elapsed() < std::time::Duration::from_millis(500),
                "{unit}"
            );
        }
    }
}
