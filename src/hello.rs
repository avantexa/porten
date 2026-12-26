//! The fingerprint of a client: what its opening message of TLS looks
//! like, as one value.
//!
//! A program says in its ClientHello which versions, ciphers, groups,
//! signatures and extensions it knows. That is a matter of how it was
//! built, not of who runs it or from where: every copy of one browser
//! release says the same, and a tool that floods from a thousand addresses
//! says the same from each. So it tells kinds of programs apart, not
//! clients: it is something to count requests by beside the address
//! (`rate_limit ... per fingerprint`), and to look for in the log.
//!
//! - **One value, nothing readable in it.** A hash of the fields, sixteen
//!   hexadecimal digits. It is Porten's own: made from what the standards
//!   say a ClientHello holds, in no other scheme's format, and not to be
//!   compared with any other's.
//! - **What a client changes from one connection to the next is left
//!   out:** the values that are there to be ignored (GREASE, RFC 8701), the
//!   order of the extensions, which browsers shuffle, the name asked for,
//!   padding, and what belongs to a session taken up again.
//! - **A client can lie.** It sends what it likes, another program's
//!   fields too. A fingerprint is a reason to count together, never proof
//!   of what a client is.

use ring::digest::{SHA256, digest};

/// The extensions that say nothing of the program: the name it asks for,
/// the protocols it offers (hashed by themselves, in their order), padding,
/// and those of a session that is taken up again: the ticket of TLS 1.2,
/// which a client may send only while it has none of TLS 1.3 (rustls does
/// so), the key of TLS 1.3, and data sent early with it.
const LEFT_OUT: [u16; 6] = [0, 16, 21, 35, 41, 42];

/// What is read of a ClientHello.
#[derive(Debug, Default, PartialEq, Eq)]
struct Hello {
    /// The highest version it offers.
    version: u16,
    ciphers: Vec<u16>,
    extensions: Vec<u16>,
    groups: Vec<u16>,
    signatures: Vec<u16>,
    protocols: Vec<Vec<u8>>,
}

/// A value that is there to be ignored: RFC 8701.
fn grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

/// Bytes that are read from the front.
struct Read<'a>(&'a [u8]);

impl<'a> Read<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(taken)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        let bytes = self.take(2)?;
        Some(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// What follows a length of one byte, or of two.
    fn short(&mut self) -> Option<Read<'a>> {
        let n = self.u8()?;
        Some(Read(self.take(n.into())?))
    }

    fn long(&mut self) -> Option<Read<'a>> {
        let n = self.u16()?;
        Some(Read(self.take(n.into())?))
    }

    /// The rest as numbers of two bytes.
    fn numbers(mut self) -> Option<Vec<u16>> {
        let mut all = Vec::with_capacity(self.0.len() / 2);
        while !self.0.is_empty() {
            all.push(self.u16()?);
        }
        Some(all)
    }
}

/// The ClientHello at the start of what a client sent, which may be in
/// more than one record.
fn message(seen: &[u8]) -> Option<Vec<u8>> {
    let mut records = Read(seen);
    let mut message = Vec::new();
    loop {
        // A handshake record, of whatever version it says.
        if records.u8()? != 22 {
            return None;
        }
        records.take(2)?;
        message.extend_from_slice(records.long()?.0);
        if let [1, a, b, c, ..] = message[..] {
            let length = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
            if message.len() >= 4 + length {
                message.truncate(4 + length);
                message.drain(..4);
                return Some(message);
            }
        } else if message.len() >= 4 {
            return None;
        }
    }
}

fn read(seen: &[u8]) -> Option<Hello> {
    let message = message(seen)?;
    let mut body = Read(&message);
    let mut hello = Hello {
        version: body.u16()?,
        ..Hello::default()
    };
    // Its random bytes, and the session it names.
    body.take(32)?;
    body.short()?;
    hello.ciphers = body.long()?.numbers()?;
    hello.ciphers.retain(|cipher| !grease(*cipher));
    hello.ciphers.sort_unstable();
    // Compression, which nobody offers.
    body.short()?;
    // A hello of old has no extensions at all.
    let mut extensions = match body.0.is_empty() {
        true => Read(&[]),
        false => body.long()?,
    };
    while !extensions.0.is_empty() {
        let kind = extensions.u16()?;
        let mut data = extensions.long()?;
        match kind {
            10 => {
                hello.groups = data.long()?.numbers()?;
                hello.groups.retain(|group| !grease(*group));
            }
            13 => hello.signatures = data.long()?.numbers()?,
            16 => {
                let mut protocols = data.long()?;
                while !protocols.0.is_empty() {
                    hello.protocols.push(protocols.short()?.0.to_vec());
                }
            }
            43 => {
                let offered = data.short()?.numbers()?;
                let highest = offered.into_iter().filter(|v| !grease(*v)).max();
                hello.version = highest.unwrap_or(hello.version);
            }
            _ => {}
        }
        if !grease(kind) && !LEFT_OUT.contains(&kind) {
            hello.extensions.push(kind);
        }
    }
    hello.extensions.sort_unstable();
    Some(hello)
}

/// The fingerprint of the client that sent these bytes first: none if they
/// do not begin with a whole ClientHello.
pub fn print(seen: &[u8]) -> Option<u64> {
    let hello = read(seen)?;
    // Each list with its length, so that no two hellos come to the same
    // bytes. The first line says which make of fingerprint this is: one
    // that hashes other things is another make.
    let mut said = b"porten hello 1\n".to_vec();
    let mut list = |numbers: &[u16]| {
        said.extend_from_slice(&(numbers.len() as u16).to_be_bytes());
        for number in numbers {
            said.extend_from_slice(&number.to_be_bytes());
        }
    };
    list(&[hello.version]);
    list(&hello.ciphers);
    list(&hello.extensions);
    list(&hello.groups);
    list(&hello.signatures);
    said.extend_from_slice(&(hello.protocols.len() as u16).to_be_bytes());
    for protocol in &hello.protocols {
        said.push(protocol.len() as u8);
        said.extend_from_slice(protocol);
    }
    let hash = digest(&SHA256, &said);
    let first: [u8; 8] = hash.as_ref()[..8].try_into().ok()?;
    Some(u64::from_be_bytes(first))
}

/// A fingerprint as it is written: sixteen hexadecimal digits.
pub fn written(print: u64) -> String {
    format!("{print:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An extension: its kind and what it holds.
    type Extension = (u16, Vec<u8>);

    /// A ClientHello with these ciphers and extensions, in records of at
    /// most `record` bytes.
    fn hello(ciphers: &[u16], extensions: &[Extension], record: usize) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.extend_from_slice(&[4, 1, 2, 3, 4]);
        body.extend_from_slice(&(2 * ciphers.len() as u16).to_be_bytes());
        for cipher in ciphers {
            body.extend_from_slice(&cipher.to_be_bytes());
        }
        body.extend_from_slice(&[1, 0]);
        let mut all = Vec::new();
        for (kind, data) in extensions {
            all.extend_from_slice(&kind.to_be_bytes());
            all.extend_from_slice(&(data.len() as u16).to_be_bytes());
            all.extend_from_slice(data);
        }
        body.extend_from_slice(&(all.len() as u16).to_be_bytes());
        body.extend_from_slice(&all);
        let mut message = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
        message.extend_from_slice(&body);
        let mut records = Vec::new();
        for part in message.chunks(record) {
            records.extend_from_slice(&[22, 3, 1]);
            records.extend_from_slice(&(part.len() as u16).to_be_bytes());
            records.extend_from_slice(part);
        }
        records
    }

    fn numbers(all: &[u16]) -> Vec<u8> {
        let mut data = (2 * all.len() as u16).to_be_bytes().to_vec();
        for number in all {
            data.extend_from_slice(&number.to_be_bytes());
        }
        data
    }

    fn name(host: &str) -> Extension {
        let mut entry = vec![0];
        entry.extend_from_slice(&(host.len() as u16).to_be_bytes());
        entry.extend_from_slice(host.as_bytes());
        let mut data = (entry.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&entry);
        (0, data)
    }

    fn protocols(all: &[&str]) -> Extension {
        let mut list = Vec::new();
        for protocol in all {
            list.push(protocol.len() as u8);
            list.extend_from_slice(protocol.as_bytes());
        }
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        (16, data)
    }

    const CIPHERS: [u16; 4] = [0x1301, 0x1302, 0x1303, 0xc02b];

    /// What a browser might send.
    fn browser() -> Vec<Extension> {
        vec![
            name("a.test"),
            (23, vec![]),
            (10, numbers(&[0x11ec, 0x001d, 0x0017])),
            (13, numbers(&[0x0403, 0x0804, 0x0401])),
            protocols(&["h2", "http/1.1"]),
            (43, vec![4, 3, 4, 3, 3]),
            (45, vec![1, 1]),
            (51, vec![0, 2, 0, 0]),
        ]
    }

    #[test]
    fn a_program_has_one_fingerprint_whatever_it_changes_between_connections() {
        let one = print(&hello(&CIPHERS, &browser(), 16_384)).unwrap();
        assert_eq!(written(one).len(), 16);
        // Another site, the extensions in another order, values to ignore
        // among the ciphers, the groups, the versions and the extensions,
        // padding, and a session that is taken up again.
        let mut other = browser();
        other[0] = name("another-site.example");
        other[2] = (10, numbers(&[0x4a4a, 0x11ec, 0x001d, 0x0017]));
        other[5] = (43, vec![6, 0x9a, 0x9a, 3, 4, 3, 3]);
        other.reverse();
        other.insert(0, (0x2a2a, vec![]));
        other.push((21, vec![0; 100]));
        other.push((35, vec![0; 30]));
        other.push((42, vec![]));
        other.push((41, vec![0; 40]));
        let ciphers = [0xdada, 0xc02b, 0x1303, 0x1301, 0x1302];
        assert_eq!(print(&hello(&ciphers, &other, 16_384)), Some(one));
        // In several records.
        assert_eq!(print(&hello(&CIPHERS, &browser(), 50)), Some(one));
        // With more behind it.
        let mut more = hello(&CIPHERS, &browser(), 16_384);
        more.extend_from_slice(&[23, 3, 3, 0, 2, 1, 2]);
        assert_eq!(print(&more), Some(one));
    }

    #[test]
    fn another_program_has_another_fingerprint() {
        let one = print(&hello(&CIPHERS, &browser(), 16_384)).unwrap();
        let differs = |ciphers: &[u16], change: &dyn Fn(&mut Vec<Extension>)| {
            let mut extensions = browser();
            change(&mut extensions);
            let other = print(&hello(ciphers, &extensions, 16_384)).unwrap();
            assert_ne!(other, one);
            other
        };
        let all = [
            // Other ciphers, one more extension, one fewer.
            differs(&CIPHERS[..3], &|_| {}),
            differs(&CIPHERS, &|e| e.push((27, vec![]))),
            differs(&CIPHERS, &|e| {
                e.remove(1);
            }),
            // The groups in another order, other signatures, other
            // protocols and their order, and no TLS 1.3.
            differs(&CIPHERS, &|e| {
                e[2] = (10, numbers(&[0x001d, 0x11ec, 0x0017]))
            }),
            differs(&CIPHERS, &|e| e[3] = (13, numbers(&[0x0403, 0x0804]))),
            differs(&CIPHERS, &|e| e[4] = protocols(&["http/1.1"])),
            differs(&CIPHERS, &|e| e[4] = protocols(&["http/1.1", "h2"])),
            differs(&CIPHERS, &|e| e[5] = (43, vec![2, 3, 3])),
        ];
        let mut distinct = all.to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), all.len());
    }

    #[test]
    fn what_is_no_whole_hello_has_none() {
        let whole = hello(&CIPHERS, &browser(), 16_384);
        assert!(print(&whole).is_some());
        for cut in 0..whole.len() {
            assert_eq!(print(&whole[..cut]), None, "{cut}");
        }
        assert_eq!(print(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"), None);
        // A record of another kind, a message of another kind, and lengths
        // that say more than there is.
        let mut other = whole.clone();
        other[0] = 23;
        assert_eq!(print(&other), None);
        let mut other = whole.clone();
        other[5] = 2;
        assert_eq!(print(&other), None);
        // The length of the session it names, and that of its ciphers.
        for at in [43, 48] {
            let mut other = whole.clone();
            other[at] = 0xff;
            assert_eq!(print(&other), None, "{at}");
        }
        // One without extensions is a hello.
        let mut bare = hello(&CIPHERS, &[], 16_384);
        let end = bare.len() - 2;
        bare.truncate(end);
        bare[4] -= 2;
        bare[8] -= 2;
        assert!(print(&bare).is_some());
    }

    /// The hello of a client that is one: rustls'.
    #[test]
    fn a_hello_of_rustls_is_read() {
        let said = |protocols: &[&[u8]], host: &str| {
            let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
            let mut config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
            config.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
            let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
            let mut client =
                rustls::ClientConnection::new(std::sync::Arc::new(config), name).unwrap();
            let mut sent = Vec::new();
            client.write_tls(&mut sent).unwrap();
            sent
        };
        let one = said(&[b"h2", b"http/1.1"], "a.test");
        let read = read(&one).unwrap();
        assert_eq!(read.version, 0x0304);
        assert_eq!(read.protocols, [b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert!(read.ciphers.contains(&0x1301) && read.ciphers.is_sorted());
        assert!(read.groups.contains(&0x001d) && read.signatures.contains(&0x0403));
        assert!(read.extensions.contains(&43) && !read.extensions.contains(&0));
        // The same from one connection to the next and for another site,
        // and another with other protocols.
        let print = |sent: &[u8]| print(sent).unwrap();
        assert_eq!(
            print(&one),
            print(&said(&[b"h2", b"http/1.1"], "b.example"))
        );
        assert_ne!(print(&one), print(&said(&[b"http/1.1"], "a.test")));
    }
    /// A client that takes up a session says so in its opening message,
    /// which is another message then and looks the same: whether the
    /// server knows the session or not (each worker keeps its own, so it
    /// often does not), the client is the same kind of program.
    #[test]
    fn a_hello_that_takes_up_a_session_looks_the_same() {
        use std::sync::Arc;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let made = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let cert = made.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::try_from(made.signing_key.serialize_der());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.unwrap())
            .unwrap();
        let server = Arc::new(server);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = Arc::new(client);
        // One connection between the two, in memory: its opening message,
        // and how its handshake went.
        let connection = || {
            let name = rustls::pki_types::ServerName::try_from("a.test").unwrap();
            let mut client = rustls::ClientConnection::new(client.clone(), name).unwrap();
            let mut server = rustls::ServerConnection::new(server.clone()).unwrap();
            let mut hello = Vec::new();
            client.write_tls(&mut hello).unwrap();
            let mut passed = hello.clone();
            for _ in 0..8 {
                let mut rest = &passed[..];
                while !rest.is_empty() {
                    server.read_tls(&mut rest).unwrap();
                }
                server.process_new_packets().unwrap();
                passed.clear();
                while server.wants_write() {
                    server.write_tls(&mut passed).unwrap();
                }
                let mut rest = &passed[..];
                while !rest.is_empty() {
                    client.read_tls(&mut rest).unwrap();
                }
                client.process_new_packets().unwrap();
                passed.clear();
                while client.wants_write() {
                    client.write_tls(&mut passed).unwrap();
                }
            }
            (hello, client.handshake_kind())
        };
        let (first, kind) = connection();
        assert_eq!(kind, Some(rustls::HandshakeKind::Full));
        let (second, kind) = connection();
        assert_eq!(kind, Some(rustls::HandshakeKind::Resumed));
        // The second holds the session it offers.
        assert!(second.len() > first.len() + 32);
        assert_eq!(print(&first).unwrap(), print(&second).unwrap());
    }
}
