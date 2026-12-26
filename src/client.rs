//! Works out who the client is when other proxies sit in front of this one.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};

/// The prefixes of the translators (NAT64, SIIT) that IPv4 clients come
/// through, as `nat64` names them: an address in one of them is the IPv4
/// address in it.
static NAT64: std::sync::LazyLock<arc_swap::ArcSwap<Vec<Nat64>>> =
    std::sync::LazyLock::new(Default::default);
/// Whether any is named, so that where none is nothing more is read.
static ANY_NAT64: AtomicBool = AtomicBool::new(false);

/// Held by a test that names translators, which every other test of the
/// process would see.
#[cfg(test)]
pub static NAMING_NAT64: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A translator's prefix: one of the lengths RFC 6052 has, the bits past
/// it zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nat64 {
    prefix: u128,
    length: u8,
}

/// The prefix that RFC 6052 has for every translator.
const WELL_KNOWN: Nat64 = Nat64 {
    prefix: 0x0064_ff9b_u128 << 96,
    length: 96,
};

impl FromStr for Nat64 {
    type Err = String;

    fn from_str(s: &str) -> Result<Nat64, String> {
        let bad =
            || format!("\"{s}\" is not the IPv6 prefix of a translator, such as 64:ff9b::/96");
        let (addr, length) = s.split_once('/').ok_or_else(bad)?;
        let addr: Ipv6Addr = addr.parse().map_err(|_| bad())?;
        if !length.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        let length: u8 = length.parse().map_err(|_| bad())?;
        if ![32, 40, 48, 56, 64, 96].contains(&length) {
            return Err(format!(
                "a translator's prefix is 32, 40, 48, 56, 64 or 96 bits long (RFC 6052), not {length}: {s}"
            ));
        }
        let prefix = u128::from(addr);
        if prefix & !(u128::MAX << (128 - length)) != 0 {
            return Err(format!("{s} has bits set past its length"));
        }
        // Where IPv6 keeps IPv4's own addresses (`::ffff:0:0/96`, `::/96`),
        // and multicast's, no translator is.
        if prefix >> 64 == 0 || addr.is_multicast() {
            return Err(format!("{s} is not where a translator is"));
        }
        Ok(Nat64 { prefix, length })
    }
}

impl Nat64 {
    /// The IPv4 address in `ip`, if `ip` is in this prefix and made as RFC
    /// 6052 says: the address follows the prefix, around bits 64 to 71,
    /// which are zero, as is what follows it.
    fn embedded(&self, ip: Ipv6Addr) -> Option<Ipv4Addr> {
        let bits = u128::from(ip);
        if bits & (u128::MAX << (128 - self.length)) != self.prefix {
            return None;
        }
        let octets = ip.octets();
        let mut v4 = [0u8; 4];
        let mut taken = 0;
        for (i, &octet) in octets.iter().enumerate().skip(usize::from(self.length / 8)) {
            if i == 8 {
                if octet != 0 {
                    return None;
                }
            } else if taken < 4 {
                v4[taken] = octet;
                taken += 1;
            } else if octet != 0 {
                return None;
            }
        }
        let v4 = Ipv4Addr::from(v4);
        // The well-known prefix holds only addresses of the internet
        // (RFC 6052, 3.1); one that says otherwise is not believed.
        if *self == WELL_KNOWN && !global(v4) {
            return None;
        }
        Some(v4)
    }
}

/// Whether an IPv4 address is one of the internet's, as far as RFC 6052's
/// well-known prefix is concerned.
fn global(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || a == 0
        || a >= 240
        || (a == 100 && (64..128).contains(&b))
        || (a, b, c) == (192, 0, 0))
}

/// Names the translators' prefixes, from the config.
pub fn set_nat64(prefixes: &[Nat64]) {
    NAT64.store(std::sync::Arc::new(prefixes.to_vec()));
    ANY_NAT64.store(!prefixes.is_empty(), Ordering::Relaxed);
}

/// The address a client is: an IPv4 address given as IPv6's, as a socket
/// on both gives it (`::ffff:a.b.c.d`), or in the prefix of a translator
/// that `nat64` names, is the IPv4 address.
pub fn canonical(ip: IpAddr) -> IpAddr {
    let ip = ip.to_canonical();
    let IpAddr::V6(v6) = ip else {
        return ip;
    };
    if !ANY_NAT64.load(Ordering::Relaxed) {
        return ip;
    }
    (NAT64.load().iter())
        .find_map(|nat64| nat64.embedded(v6))
        .map_or(ip, IpAddr::V4)
}

/// A range of addresses, such as `10.0.0.0/8` or a single address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    addr: IpAddr,
    prefix: u8,
}

/// The ranges that are never routed on the public internet, plus loopback.
pub const PRIVATE_RANGES: [&str; 6] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "fc00::/7",
    "::1",
];

impl FromStr for Net {
    type Err = ();

    fn from_str(s: &str) -> Result<Net, ()> {
        let (addr, prefix) = match s.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (s, None),
        };
        let addr: IpAddr = addr.parse().map_err(|_| ())?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            // "08" and "+8" parse as numbers but are not prefix lengths.
            Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => p.parse().map_err(|_| ())?,
            Some(_) => return Err(()),
            None => max,
        };
        if prefix > max {
            return Err(());
        }
        // IPv4's addresses written as IPv6's (`::ffff:10.0.0.0/104`) are a
        // range of IPv4, as the addresses it is to hold are made.
        if let IpAddr::V6(v6) = addr
            && prefix >= 96
            && let Some(v4) = v6.to_ipv4_mapped()
        {
            return Ok(Net {
                addr: IpAddr::V4(v4),
                prefix: prefix - 96,
            });
        }
        Ok(Net { addr, prefix })
    }
}

impl Net {
    /// Whether `ip` is in the range, as the address it is (`canonical`).
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, canonical(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - self.prefix as u32).unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - self.prefix as u32).unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

fn trusted(nets: &[Net], ip: IpAddr) -> bool {
    nets.iter().any(|n| n.contains(ip))
}

/// An `X-Forwarded-For` entry: an address, possibly with a port.
fn entry(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    s.parse::<IpAddr>()
        .or_else(|_| s.parse::<SocketAddr>().map(|a| a.ip()))
        .ok()
        .map(canonical)
}

/// Who a request comes from, and whether the peer that delivered it is a
/// trusted proxy.
///
/// Each proxy appends the address it received the request from, so the
/// header is read from the right: past the trusted proxies, the first
/// address that is not one of them is the client. Anything further left was
/// written by that client and proves nothing.
pub fn resolve<'a>(
    peer: IpAddr,
    forwarded_for: impl DoubleEndedIterator<Item = &'a str>,
    nets: &[Net],
) -> (IpAddr, bool) {
    let peer = canonical(peer);
    if !trusted(nets, peer) {
        return (peer, false);
    }
    let mut client = peer;
    for value in forwarded_for.rev() {
        for part in value.rsplit(',') {
            match entry(part) {
                Some(ip) => client = ip,
                None => return (client, true),
            }
            if !trusted(nets, client) {
                return (client, true);
            }
        }
    }
    (client, true)
}

/// Writes an IPv4 address as text into `out` and says how long it is. This
/// is what `Display` writes, without its machinery: a request has its
/// client's address written for the upstream and for the log, and its
/// upstream's for the log.
pub fn v4_text(ip: std::net::Ipv4Addr, out: &mut [u8; 15]) -> usize {
    let mut at = 0;
    for (i, octet) in ip.octets().into_iter().enumerate() {
        if i > 0 {
            out[at] = b'.';
            at += 1;
        }
        if octet >= 100 {
            out[at] = b'0' + octet / 100;
            at += 1;
        }
        if octet >= 10 {
            out[at] = b'0' + octet / 10 % 10;
            at += 1;
        }
        out[at] = b'0' + octet % 10;
        at += 1;
    }
    at
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(list: &[&str]) -> Vec<Net> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ranges() {
        let net: Net = "10.1.0.0/16".parse().unwrap();
        assert!(net.contains(ip("10.1.255.3")));
        assert!(!net.contains(ip("10.2.0.1")));
        assert!(!net.contains(ip("::1")));
        let one: Net = "192.0.2.7".parse().unwrap();
        assert!(one.contains(ip("192.0.2.7")) && !one.contains(ip("192.0.2.8")));
        let all: Net = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains(ip("203.0.113.1")));
        let v6: Net = "fc00::/7".parse().unwrap();
        assert!(v6.contains(ip("fd12::1")) && !v6.contains(ip("2001:db8::1")));
        for bad in [
            "10.0.0.0/33",
            "::/129",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "ten",
            "",
        ] {
            assert!(bad.parse::<Net>().is_err(), "{bad}");
        }
        for range in PRIVATE_RANGES {
            assert!(range.parse::<Net>().is_ok(), "{range}");
        }
    }

    /// A socket that listens on IPv6's addresses and IPv4's gives an IPv4
    /// client as `::ffff:a.b.c.d`: that is the IPv4 address to a range,
    /// whichever way the range is written.
    #[test]
    fn an_ipv4_address_given_as_ipv6_is_one_of_ipv4() {
        let net: Net = "203.0.113.0/24".parse().unwrap();
        assert!(net.contains(ip("::ffff:203.0.113.5")));
        assert!(!net.contains(ip("::ffff:198.51.100.5")));
        let private = nets(&PRIVATE_RANGES);
        assert!(private.iter().any(|n| n.contains(ip("::ffff:10.1.2.3"))));
        assert!(private.iter().any(|n| n.contains(ip("::ffff:127.0.0.1"))));
        let mapped: Net = "::ffff:10.0.0.0/104".parse().unwrap();
        assert!(mapped.contains(ip("10.9.8.7")) && mapped.contains(ip("::ffff:10.9.8.7")));
        assert!(!mapped.contains(ip("11.0.0.1")));
        let one: Net = "::ffff:192.0.2.7".parse().unwrap();
        assert!(one.contains(ip("192.0.2.7")) && !one.contains(ip("192.0.2.8")));
        // An IPv4 client is not one of IPv6's, though it came as one.
        let v6: Net = "::/0".parse().unwrap();
        assert!(v6.contains(ip("2001:db8::1")) && !v6.contains(ip("::ffff:192.0.2.7")));
        // A range wider than IPv4's mapped addresses stays one of IPv6.
        let wide: Net = "::ffff:0:0/95".parse().unwrap();
        assert!(wide.contains(ip("::fffe:1:2")) && !wide.contains(ip("::1:0:0")));
    }

    /// RFC 6052's own examples (2.4): 192.0.2.33 behind a prefix of each
    /// length it has.
    #[test]
    fn an_ipv4_address_is_read_out_of_a_translators_prefix() {
        let v4: Ipv4Addr = "192.0.2.33".parse().unwrap();
        for (prefix, address) in [
            ("2001:db8::/32", "2001:db8:c000:221::"),
            ("2001:db8:100::/40", "2001:db8:1c0:2:21::"),
            ("2001:db8:122::/48", "2001:db8:122:c000:2:2100::"),
            ("2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"),
            ("2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100::"),
            ("2001:db8:122:344::/96", "2001:db8:122:344::192.0.2.33"),
        ] {
            let nat64: Nat64 = prefix.parse().unwrap();
            let ip: Ipv6Addr = address.parse().unwrap();
            assert_eq!(nat64.embedded(ip), Some(v4), "{prefix}");
            // Another prefix's, or one with a bit set where none may be,
            // is no IPv4 address.
            let other = Ipv6Addr::from(u128::from(ip) ^ (1 << 127));
            assert_eq!(nat64.embedded(other), None, "{prefix}");
            if !prefix.ends_with("/96") {
                let u = Ipv6Addr::from(u128::from(ip) | (1 << 56));
                assert_eq!(nat64.embedded(u), None, "{prefix}: bits 64 to 71");
                let after = Ipv6Addr::from(u128::from(ip) | 1);
                assert_eq!(nat64.embedded(after), None, "{prefix}: past the address");
            }
        }
        // The well-known prefix holds no address that is not the internet's.
        let wkp: Nat64 = "64:ff9b::/96".parse().unwrap();
        let at = |s: &str| wkp.embedded(s.parse().unwrap());
        assert_eq!(
            at("64:ff9b::203.0.113.9"),
            Some("203.0.113.9".parse().unwrap())
        );
        for private in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.0.1",
            "100.64.0.1",
            "0.0.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.0.8",
        ] {
            assert_eq!(at(&format!("64:ff9b::{private}")), None, "{private}");
        }
        // One of one's own may.
        let own: Nat64 = "64:ff9b:1::/96".parse().unwrap();
        assert!(
            own.embedded("64:ff9b:1::10.0.0.1".parse().unwrap())
                .is_some()
        );
        for bad in [
            "64:ff9b::/95",
            "64:ff9b::",
            "64:ff9b::1/96",
            "10.0.0.0/8",
            "2001:db8::/+32",
            "x/96",
            "::/96",
            "::ffff:0:0/96",
            "ff02::/32",
        ] {
            assert!(bad.parse::<Nat64>().is_err(), "{bad}");
        }
    }

    /// Where none is named, nothing is read out of IPv6's addresses but
    /// IPv4's given as them; where one is, the client is its IPv4 address
    /// to ranges, and to the address it is counted under.
    #[test]
    fn a_translators_client_is_its_ipv4_address_where_named() {
        let _named = NAMING_NAT64.lock().unwrap_or_else(|e| e.into_inner());
        let through = ip("64:ff9b::198.51.100.7");
        assert_eq!(canonical(through), through);
        assert_eq!(canonical(ip("::ffff:198.51.100.7")), ip("198.51.100.7"));
        set_nat64(&["64:ff9b::/96".parse().unwrap()]);
        assert_eq!(canonical(through), ip("198.51.100.7"));
        let net: Net = "198.51.100.0/24".parse().unwrap();
        assert!(net.contains(through));
        assert_eq!(crate::security::subject(through), ip("198.51.100.7"));
        assert_ne!(
            crate::security::subject(through),
            crate::security::subject(ip("64:ff9b::198.51.100.8"))
        );
        let (client, _) = resolve(
            ip("127.0.0.1"),
            ["64:ff9b::198.51.100.7"].into_iter(),
            &nets(&["127.0.0.1"]),
        );
        assert_eq!(client, ip("198.51.100.7"));
        set_nat64(&[]);
        assert_eq!(canonical(through), through);
    }

    #[test]
    fn finds_the_client() {
        let lb = nets(&["10.0.0.0/8"]);
        let from = |peer: &str, header: &[&str], nets: &[Net]| {
            let (client, trusted) = resolve(ip(peer), header.iter().copied(), nets);
            (client.to_string(), trusted)
        };
        let client = |s: &str| (s.to_string(), true);

        // A peer that is not a trusted proxy is the client, whatever it says.
        assert_eq!(
            from("203.0.113.5", &["198.51.100.1"], &lb),
            ("203.0.113.5".into(), false)
        );
        assert_eq!(from("10.0.0.1", &["x"], &[]), ("10.0.0.1".into(), false));

        // One trusted proxy in front.
        assert_eq!(
            from("10.0.0.1", &["198.51.100.1"], &lb),
            client("198.51.100.1")
        );
        // The client lied about where it came from; the proxy's entry wins.
        assert_eq!(
            from("10.0.0.1", &["1.1.1.1, 198.51.100.1"], &lb),
            client("198.51.100.1")
        );
        // Two trusted proxies, and the header split over two lines.
        assert_eq!(
            from("10.0.0.1", &["198.51.100.1", "10.0.0.2"], &lb),
            client("198.51.100.1")
        );
        // Every hop is trusted: the first one started the request.
        assert_eq!(
            from("10.0.0.1", &["10.0.0.3, 10.0.0.2"], &lb),
            client("10.0.0.3")
        );
        // Without the header the trusted proxy itself is all we know.
        assert_eq!(from("10.0.0.1", &[], &lb), client("10.0.0.1"));
        // Ports and IPv6 are understood; garbage ends the walk.
        assert_eq!(
            from("10.0.0.1", &["198.51.100.1:4711"], &lb),
            client("198.51.100.1")
        );
        assert_eq!(
            from("10.0.0.1", &["[2001:db8::1]:443, 10.0.0.2"], &lb),
            client("2001:db8::1")
        );
        assert_eq!(
            from("10.0.0.1", &["unknown, 10.0.0.2"], &lb),
            client("10.0.0.2")
        );
        // A dual-stack socket reports IPv4 peers in IPv6 form.
        assert_eq!(
            from("::ffff:10.0.0.1", &["198.51.100.1"], &lb),
            client("198.51.100.1")
        );
    }

    #[test]
    fn an_address_is_written_as_display_writes_it() {
        for ip in [
            "0.0.0.0",
            "1.2.3.4",
            "10.0.200.9",
            "127.0.0.1",
            "192.168.100.255",
            "255.255.255.255",
            "9.10.99.100",
        ] {
            let mut text = [0u8; 15];
            let length = v4_text(ip.parse().unwrap(), &mut text);
            assert_eq!(std::str::from_utf8(&text[..length]).unwrap(), ip);
        }
    }
}
