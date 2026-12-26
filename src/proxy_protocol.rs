//! The PROXY protocol: a few bytes at the beginning of a connection in
//! which a proxy or load balancer says whose connection it passes on. Read
//! from those that are listed to send it, and written to upstreams that
//! are said to expect it. Versions 1 (a line of text) and 2 (binary), as
//! <https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt> has them.
//!
//! Whether a connection begins with it is never guessed from what the
//! connection begins with: whoever may connect could then say it is anyone.
//! It is known from the address the connection comes from, before a byte
//! is read. A connection that has to begin with it and does not is closed,
//! and nothing of it is passed on.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::RawFd;
use std::time::Duration;

use porten_base::protocols::SocketDigest;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::client::Net;

/// What begins a header of version 2.
const SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
/// The longest line of version 1, with its line end.
const LONGEST_LINE: usize = 107;
/// The most that may follow the first sixteen bytes of version 2:
/// addresses, and whatever else the sender adds, which is skipped. The
/// largest addresses are 216 bytes; a load balancer adds a few dozen.
const MOST: usize = 2048;
/// How long a connection has for its header to arrive whole. A sender
/// writes it at once, before anything else.
pub const PATIENCE: Duration = Duration::from_secs(5);

/// What a header said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said {
    /// Whose connection this is, and where that one had connected to.
    Client { from: SocketAddr, to: SocketAddr },
    /// The connection is the sender's own, such as a health check, or it
    /// said nothing that is of use here: its ends are what they seem.
    Itself,
}

/// Which version an upstream is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    V1,
    V2,
}

/// Begins a connection that has just been accepted, on the socket `fd`:
/// if it comes from one of `senders`, it has to begin with a header, which
/// is read, and from then on the connection is its client's wherever the
/// proxy asks whose it is. Gives where that client had connected to, if
/// the header says. An error says why the connection is to be closed.
pub async fn begun(
    stream: &mut dyn porten_base::protocols::IO,
    fd: RawFd,
    senders: &[Net],
) -> Result<Option<SocketAddr>, String> {
    let peer = (stream.get_socket_digest())
        .and_then(|digest| digest.peer_addr().and_then(|at| at.as_inet().copied()));
    let Some(peer) = peer else {
        return Ok(None);
    };
    if !senders.iter().any(|net| net.contains(peer.ip())) {
        return Ok(None);
    }
    match read(stream).await {
        Ok(Said::Itself) => Ok(None),
        Ok(Said::Client { from, to }) => {
            // What the connection is asked for its other end, it answers
            // from here on with what it was told.
            let digest = SocketDigest::from_raw_fd(fd);
            let _ = (digest.peer_addr).set(Some(
                porten_base::protocols::l4::socket::SocketAddr::Inet(from),
            ));
            stream.set_socket_digest(digest);
            Ok(Some(to))
        }
        Err(why) => Err(format!(
            "a connection from {}, which is to begin with a PROXY header, was closed: {why}",
            peer.ip()
        )),
    }
}

/// Reads a header from the beginning of a connection, and no byte more.
/// The error says what was wrong with it.
pub async fn read<S: AsyncRead + Unpin + ?Sized>(stream: &mut S) -> Result<Said, String> {
    match tokio::time::timeout(PATIENCE, header(stream)).await {
        Ok(said) => said,
        Err(_) => Err(format!(
            "no whole PROXY header came in {} s",
            PATIENCE.as_secs()
        )),
    }
}

async fn header<S: AsyncRead + Unpin + ?Sized>(stream: &mut S) -> Result<Said, String> {
    let gone = |e: std::io::Error| format!("it ended before its PROXY header was whole ({e})");
    // Six bytes say which version it is, and are in both.
    let mut first = [0u8; 6];
    stream.read_exact(&mut first).await.map_err(gone)?;
    if first == *b"PROXY " {
        // A line, read to its end and no further.
        let mut line = first.to_vec();
        while !line.ends_with(b"\r\n") {
            if line.len() == LONGEST_LINE {
                return Err(format!(
                    "its PROXY line is longer than {LONGEST_LINE} bytes"
                ));
            }
            line.push(stream.read_u8().await.map_err(gone)?);
        }
        return line_said(&line).map_err(str::to_string);
    }
    if first != SIGNATURE[..6] {
        return Err("it does not begin with a PROXY header".to_string());
    }
    let mut rest = [0u8; 10];
    stream.read_exact(&mut rest).await.map_err(gone)?;
    if rest[..6] != SIGNATURE[6..] {
        return Err("it does not begin with a PROXY header".to_string());
    }
    let length = usize::from(u16::from_be_bytes([rest[8], rest[9]]));
    if length > MOST {
        return Err(format!(
            "its PROXY header says {length} bytes follow, and {MOST} is the most that is read"
        ));
    }
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await.map_err(gone)?;
    binary_said(rest[6], rest[7], &body).map_err(str::to_string)
}

/// What a line of version 1 says: `PROXY TCP4 <from> <to> <port> <port>`,
/// the same with `TCP6`, or `PROXY UNKNOWN` and anything behind it.
fn line_said(line: &[u8]) -> Result<Said, &'static str> {
    let malformed = "its PROXY line is malformed";
    let line = line.strip_suffix(b"\r\n").ok_or(malformed)?;
    let line = std::str::from_utf8(line).map_err(|_| malformed)?;
    let mut words = line.split(' ');
    if words.next() != Some("PROXY") {
        return Err(malformed);
    }
    let v4 = match words.next() {
        Some("TCP4") => true,
        Some("TCP6") => false,
        // What follows is to be ignored, whatever it is.
        Some("UNKNOWN") => return Ok(Said::Itself),
        _ => return Err("its PROXY line names a protocol that is neither TCP4 nor TCP6"),
    };
    let mut address = || -> Result<IpAddr, &'static str> {
        let word = words.next().ok_or(malformed)?;
        let ip = match v4 {
            true => word.parse::<Ipv4Addr>().map(IpAddr::V4).ok(),
            false => word.parse::<Ipv6Addr>().map(IpAddr::V6).ok(),
        };
        ip.ok_or("an address in its PROXY line is not one of the protocol it names")
    };
    let (from, to) = (address()?, address()?);
    let mut port = || -> Result<u16, &'static str> {
        let word = words.next().ok_or(malformed)?;
        // Digits and nothing else: no sign, no space, no leading zero.
        let plain = !word.is_empty()
            && word.bytes().all(|b| b.is_ascii_digit())
            && (word == "0" || !word.starts_with('0'));
        (plain.then(|| word.parse().ok()).flatten()).ok_or("a port in its PROXY line is not one")
    };
    let (from_port, to_port) = (port()?, port()?);
    if words.next().is_some() {
        return Err(malformed);
    }
    Ok(Said::Client {
        from: SocketAddr::new(from, from_port),
        to: SocketAddr::new(to, to_port),
    })
}

/// What a header of version 2 says: the byte with version and command,
/// the byte with family and protocol, and what follows them.
fn binary_said(
    version_command: u8,
    family_protocol: u8,
    body: &[u8],
) -> Result<Said, &'static str> {
    if version_command >> 4 != 2 {
        return Err("its PROXY header is of a version that is not 2");
    }
    let itself = match version_command & 0x0f {
        0 => true,
        1 => false,
        _ => return Err("its PROXY header has a command that is neither LOCAL nor PROXY"),
    };
    let (family, protocol) = (family_protocol >> 4, family_protocol & 0x0f);
    if family > 3 || protocol > 2 {
        return Err("its PROXY header names a family or protocol that there is none of");
    }
    // The addresses come first in what follows; what is behind them is
    // skipped. A sender's own connection may have them or not.
    let addresses = match family {
        1 => 12,
        2 => 36,
        3 => 216,
        _ => 0,
    };
    if body.len() < addresses && !itself {
        return Err("its PROXY header is too short for the addresses of its family");
    }
    // No family, no protocol or a socket on the sender's machine: nothing
    // that says who the client is.
    if itself || family == 0 || family == 3 || protocol == 0 {
        return Ok(Said::Itself);
    }
    let port = |at: usize| u16::from_be_bytes([body[at], body[at + 1]]);
    let (from, to) = match family {
        1 => {
            let ip = |at: usize| {
                IpAddr::V4(Ipv4Addr::new(
                    body[at],
                    body[at + 1],
                    body[at + 2],
                    body[at + 3],
                ))
            };
            (
                SocketAddr::new(ip(0), port(8)),
                SocketAddr::new(ip(4), port(10)),
            )
        }
        _ => {
            let ip = |at: usize| {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&body[at..at + 16]);
                IpAddr::V6(Ipv6Addr::from(bytes))
            };
            (
                SocketAddr::new(ip(0), port(32)),
                SocketAddr::new(ip(16), port(34)),
            )
        }
    };
    Ok(Said::Client { from, to })
}

/// The header for an upstream: whose connection is passed on to it, and
/// where that one had connected to. Both addresses are written as of one
/// family, IPv6 where they differ.
pub fn written(version: Version, from: SocketAddr, to: SocketAddr) -> Vec<u8> {
    header_of(version, from, to, false)
}

/// The same for a datagram, which each one that is passed on begins with:
/// version 2, the only one that can say what it is.
pub fn written_for_a_datagram(from: SocketAddr, to: SocketAddr) -> Vec<u8> {
    header_of(Version::V2, from, to, true)
}

fn header_of(version: Version, from: SocketAddr, to: SocketAddr, datagram: bool) -> Vec<u8> {
    let both_v4 = match (from.ip(), to.ip()) {
        (IpAddr::V4(from), IpAddr::V4(to)) => Some((from, to)),
        _ => None,
    };
    let v6 = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    };
    match version {
        Version::V1 => match both_v4 {
            Some((a, b)) => format!("PROXY TCP4 {a} {b} {} {}\r\n", from.port(), to.port()),
            None => format!(
                "PROXY TCP6 {} {} {} {}\r\n",
                v6(from.ip()),
                v6(to.ip()),
                from.port(),
                to.port()
            ),
        }
        .into_bytes(),
        Version::V2 => {
            let mut out = SIGNATURE.to_vec();
            // Version 2, command PROXY.
            out.push(0x21);
            // A stream, or a datagram.
            let kind = if datagram { 2 } else { 1 };
            match both_v4 {
                Some((a, b)) => {
                    // IPv4; twelve bytes follow.
                    out.extend([0x10 | kind, 0, 12]);
                    out.extend(a.octets());
                    out.extend(b.octets());
                }
                None => {
                    out.extend([0x20 | kind, 0, 36]);
                    out.extend(v6(from.ip()).octets());
                    out.extend(v6(to.ip()).octets());
                }
            }
            out.extend(from.port().to_be_bytes());
            out.extend(to.port().to_be_bytes());
            out
        }
    }
}

/// The header of a connection that is the proxy's own and nobody's that it
/// passes on: what a health check begins with.
pub fn own(version: Version) -> Vec<u8> {
    match version {
        Version::V1 => b"PROXY UNKNOWN\r\n".to_vec(),
        Version::V2 => {
            let mut out = SIGNATURE.to_vec();
            // Version 2, command LOCAL; no family, no protocol, nothing more.
            out.extend([0x20, 0, 0, 0]);
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    /// What reading `bytes` gives, and what is left of them unread.
    async fn read_from(bytes: &[u8]) -> (Result<Said, String>, usize) {
        let mut rest = bytes;
        let said = header(&mut rest).await;
        (said, rest.len())
    }

    fn client(from: &str, to: &str) -> Result<Said, String> {
        Ok(Said::Client {
            from: at(from),
            to: at(to),
        })
    }

    #[tokio::test]
    async fn a_line_says_who_the_client_is() {
        let (said, left) =
            read_from(b"PROXY TCP4 203.0.113.9 192.0.2.1 56324 443\r\nGET / HTTP/1.1\r\n").await;
        assert_eq!(said, client("203.0.113.9:56324", "192.0.2.1:443"));
        // Not a byte of what follows was taken.
        assert_eq!(left, b"GET / HTTP/1.1\r\n".len());

        let (said, left) = read_from(b"PROXY TCP6 2001:db8::9 2001:db8::1 1 65535\r\n").await;
        assert_eq!(said, client("[2001:db8::9]:1", "[2001:db8::1]:65535"));
        assert_eq!(left, 0);

        // The longest there is: 107 bytes with its line end.
        let long = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
        let line = format!("PROXY UNKNOWN {long} {long} 65535 65535\r\n");
        assert_eq!(line.len(), LONGEST_LINE);
        assert_eq!(read_from(line.as_bytes()).await.0, Ok(Said::Itself));
        assert_eq!(
            read_from(b"PROXY UNKNOWN\r\nx").await,
            (Ok(Said::Itself), 1)
        );
    }

    #[tokio::test]
    async fn a_line_that_is_not_as_the_protocol_has_it_is_refused() {
        for line in [
            // Not this protocol, or not all of it.
            "GET / HTTP/1.1\r\n",
            "PROXY\r\n",
            "PROXY TCP4 203.0.113.9 192.0.2.1 56324\r\n",
            "PROXY TCP4 203.0.113.9 192.0.2.1 56324 443 9\r\n",
            "PROXY TCP4 203.0.113.9  192.0.2.1 56324 443\r\n",
            "PROXY TCP4 203.0.113.9 192.0.2.1 56324 443 \r\n",
            "PROXY UDP4 203.0.113.9 192.0.2.1 56324 443\r\n",
            "proxy TCP4 203.0.113.9 192.0.2.1 56324 443\r\n",
            // Addresses of another family than is named, or none.
            "PROXY TCP4 2001:db8::9 192.0.2.1 56324 443\r\n",
            "PROXY TCP6 203.0.113.9 2001:db8::1 56324 443\r\n",
            "PROXY TCP4 203.0.113.256 192.0.2.1 56324 443\r\n",
            "PROXY TCP4 localhost 192.0.2.1 56324 443\r\n",
            // Ports that are none.
            "PROXY TCP4 203.0.113.9 192.0.2.1 65536 443\r\n",
            "PROXY TCP4 203.0.113.9 192.0.2.1 +80 443\r\n",
            "PROXY TCP4 203.0.113.9 192.0.2.1 080 443\r\n",
            "PROXY TCP4 203.0.113.9 192.0.2.1 -1 443\r\n",
            "PROXY TCP4 203.0.113.9 192.0.2.1  443\r\n",
            // A line end that is none.
            "PROXY TCP4 203.0.113.9 192.0.2.1 56324 443\n",
        ] {
            // Whatever follows, so that a missing line end is not the end.
            let sent = format!("{line}{}", "x".repeat(200));
            let (said, _) = read_from(sent.as_bytes()).await;
            assert!(said.is_err(), "{line:?} gave {said:?}");
        }
        // One byte too long, and nothing behind it is looked at.
        let long = format!("PROXY UNKNOWN {}\r\n", "x".repeat(LONGEST_LINE - 15));
        assert_eq!(long.len(), LONGEST_LINE + 1);
        let (said, left) = read_from(long.as_bytes()).await;
        assert!(said.unwrap_err().contains("longer than 107"));
        assert_eq!(left, 1);
        // One that ends in the middle.
        let (said, _) = read_from(b"PROXY TCP4 203.0.113.9").await;
        assert!(said.unwrap_err().contains("ended before"));
    }

    fn binary(version_command: u8, family_protocol: u8, body: &[u8]) -> Vec<u8> {
        let mut out = SIGNATURE.to_vec();
        out.extend([version_command, family_protocol]);
        out.extend((body.len() as u16).to_be_bytes());
        out.extend(body);
        out
    }

    #[tokio::test]
    async fn a_binary_header_says_who_the_client_is() {
        let v4 = [203, 0, 113, 9, 192, 0, 2, 1, 0xdc, 0x04, 0x01, 0xbb];
        let mut sent = binary(0x21, 0x11, &v4);
        sent.extend(b"what follows");
        let (said, left) = read_from(&sent).await;
        assert_eq!(said, client("203.0.113.9:56324", "192.0.2.1:443"));
        assert_eq!(left, b"what follows".len());

        // With more behind the addresses, which is skipped: here what a
        // load balancer of AWS adds.
        let mut with_more = v4.to_vec();
        with_more.extend([0xea, 0, 5, 1, b'v', b'p', b'c', b'e']);
        let (said, left) = read_from(&binary(0x21, 0x11, &with_more)).await;
        assert_eq!(said, client("203.0.113.9:56324", "192.0.2.1:443"));
        assert_eq!(left, 0);

        let mut v6 = Vec::new();
        v6.extend(
            at("[2001:db8::9]:1")
                .ip()
                .to_string()
                .parse::<Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        v6.extend("2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        v6.extend([0, 1, 0xff, 0xff]);
        let said = read_from(&binary(0x21, 0x21, &v6)).await.0;
        assert_eq!(said, client("[2001:db8::9]:1", "[2001:db8::1]:65535"));
        // A datagram's addresses are addresses too.
        let said = read_from(&binary(0x21, 0x12, &v4)).await.0;
        assert_eq!(said, client("203.0.113.9:56324", "192.0.2.1:443"));

        // The sender's own connection, with nothing, and with addresses
        // that are then not looked at; no family; a socket on its machine.
        for sent in [
            binary(0x20, 0x00, &[]),
            binary(0x20, 0x11, &v4),
            binary(0x20, 0x11, &[]),
            binary(0x21, 0x00, &[1, 2, 3]),
            binary(0x21, 0x10, &v4),
            binary(0x21, 0x31, &[0; 216]),
        ] {
            assert_eq!(read_from(&sent).await, (Ok(Said::Itself), 0), "{sent:?}");
        }
    }

    #[tokio::test]
    async fn a_binary_header_that_is_not_as_the_protocol_has_it_is_refused() {
        let v4 = [203, 0, 113, 9, 192, 0, 2, 1, 0xdc, 0x04, 0x01, 0xbb];
        for (sent, why) in [
            (binary(0x11, 0x11, &v4), "version that is not 2"),
            (binary(0x31, 0x11, &v4), "version that is not 2"),
            (binary(0x22, 0x11, &v4), "neither LOCAL nor PROXY"),
            (binary(0x2f, 0x11, &v4), "neither LOCAL nor PROXY"),
            (
                binary(0x21, 0x41, &v4),
                "family or protocol that there is none of",
            ),
            (
                binary(0x21, 0x13, &v4),
                "family or protocol that there is none of",
            ),
            (binary(0x21, 0x11, &v4[..11]), "too short"),
            (binary(0x21, 0x21, &v4), "too short"),
            (binary(0x21, 0x31, &[0; 215]), "too short"),
            (binary(0x21, 0x11, &[]), "too short"),
        ] {
            let said = read_from(&sent).await.0;
            assert!(
                said.as_ref().is_err_and(|e| e.contains(why)),
                "{sent:?} gave {said:?}"
            );
        }
        // More than is read for anyone: refused before a byte of it is.
        let mut large = SIGNATURE.to_vec();
        large.extend([0x21, 0x11, 0x08, 0x01]);
        large.extend(vec![0; 3000]);
        let (said, left) = read_from(&large).await;
        assert!(said.unwrap_err().contains("2049 bytes follow"));
        assert_eq!(left, 3000);
        // A signature that is almost one, and a header that ends early.
        let mut almost = binary(0x21, 0x11, &v4);
        almost[11] = b'\r';
        assert!(
            read_from(&almost)
                .await
                .0
                .unwrap_err()
                .contains("does not begin")
        );
        let whole = binary(0x21, 0x11, &v4);
        for cut in 0..whole.len() {
            let said = read_from(&whole[..cut]).await.0;
            assert!(said.is_err(), "the first {cut} bytes gave {said:?}");
        }
    }

    /// Whatever comes, reading it ends with an answer, and never reads
    /// past what a header may be.
    #[tokio::test]
    async fn bytes_of_any_kind_are_read_without_harm() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let v4 = [203, 0, 113, 9, 192, 0, 2, 1, 0xdc, 0x04, 0x01, 0xbb];
        let seeds: [Vec<u8>; 4] = [
            b"PROXY TCP4 203.0.113.9 192.0.2.1 56324 443\r\n".to_vec(),
            b"PROXY TCP6 2001:db8::9 2001:db8::1 1 65535\r\n".to_vec(),
            binary(0x21, 0x11, &v4),
            binary(0x21, 0x21, &[7; 36]),
        ];
        for round in 0..200_000 {
            // A header as it should be with a few bytes changed, cut or
            // added, and now and then bytes of no kind at all.
            let mut sent = match round % 5 {
                4 => (0..next() % 300).map(|_| next() as u8).collect(),
                seed => seeds[seed].clone(),
            };
            for _ in 0..next() % 4 {
                if sent.is_empty() {
                    break;
                }
                let at = (next() as usize) % sent.len();
                match next() % 3 {
                    0 => sent[at] = next() as u8,
                    1 => sent.truncate(at),
                    _ => sent.insert(at, next() as u8),
                }
            }
            sent.extend(vec![b'x'; 4096]);
            let (said, left) = read_from(&sent).await;
            let read = sent.len() - left;
            assert!(read <= 16 + MOST, "{read} bytes read of {:?}", &sent[..40]);
            if let Ok(Said::Client { from, to }) = said {
                assert_eq!(from.is_ipv4(), to.is_ipv4());
            }
        }
    }

    #[tokio::test]
    async fn what_is_written_is_what_is_read() {
        let pairs = [
            ("203.0.113.9:56324", "192.0.2.1:443"),
            ("[2001:db8::9]:1", "[2001:db8::1]:65535"),
        ];
        for version in [Version::V1, Version::V2] {
            for (from, to) in pairs {
                let sent = written(version, at(from), at(to));
                assert_eq!(read_from(&sent).await, (client(from, to), 0));
            }
            // Addresses of two families go as IPv6 both.
            let sent = written(version, at("203.0.113.9:1"), at("[2001:db8::1]:2"));
            let said = read_from(&sent).await.0;
            assert_eq!(said, client("[::ffff:203.0.113.9]:1", "[2001:db8::1]:2"));
            assert_eq!(read_from(&own(version)).await, (Ok(Said::Itself), 0));
        }
        assert_eq!(
            written(Version::V1, at("203.0.113.9:56324"), at("192.0.2.1:443")),
            b"PROXY TCP4 203.0.113.9 192.0.2.1 56324 443\r\n"
        );
        assert_eq!(
            written(Version::V2, at("203.0.113.9:1"), at("192.0.2.1:2")).len(),
            28
        );
        assert_eq!(own(Version::V2).len(), 16);
    }
}
