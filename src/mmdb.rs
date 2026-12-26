//! Reads a database of addresses in MaxMind's DB format (`.mmdb`): which
//! network (autonomous system) an address belongs to, and which country it
//! is registered in.
//!
//! Porten ships no such data: whoever runs it supplies the file (`geoip`
//! in the global options). The free ones that fit are DB-IP's Lite
//! databases, IPinfo's Lite database and MaxMind's GeoLite2, each under its
//! own terms. The format is public and small: a binary tree over the bits
//! of an address, whose leaves point into a section of typed values. What
//! is read of a leaf is two fields, under the names those three use.
//!
//! The file is whoever-runs-the-proxy's, but it is still read as bytes
//! that may be wrong: nothing here trusts a length, an offset or a depth
//! that the file states.

use std::cell::Cell;
use std::net::IpAddr;

/// What a database says of an address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Found {
    /// The number of the autonomous system that announces it.
    pub asn: Option<u32>,
    /// The country it is registered in: two capital letters.
    pub country: Option<[u8; 2]>,
}

/// A database in memory.
pub struct Db {
    bytes: Vec<u8>,
    nodes: usize,
    /// The bits of one of a node's two records: 24, 28 or 32.
    record: usize,
    /// Whether the tree is over addresses of IPv6, with those of IPv4 at
    /// `::/96`.
    v6: bool,
    /// Where the values begin.
    data: usize,
    /// The node that the addresses of IPv4 begin at in a tree of IPv6.
    v4_from: usize,
}

const MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
/// How deep values may be nested: maps in maps, and pointers.
const DEPTH: u8 = 8;
/// How many values are passed over at the most to find what a record says:
/// a record of the largest databases, with a city's names in every
/// language, has a few hundred. A file that claims more for one keeps a
/// lookup no longer than this.
const STEPS: u32 = 10_000;

/// A value of the data section, as far as it is of use here.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Value<'a> {
    Text(&'a [u8]),
    Number(u64),
    /// A map: how many pairs, and where they begin.
    Map(usize, usize),
    /// An array: how many values, and where they begin.
    Array(usize, usize),
    /// Something else, of this many bytes.
    Other,
}

impl Db {
    /// Reads a database: an error says what is wrong with the file.
    pub fn read(bytes: Vec<u8>) -> Result<Db, String> {
        // The metadata is behind the last marker, within the last 128 KiB.
        let tail = bytes.len().saturating_sub(128 * 1024);
        let at = (bytes[tail..].windows(MARKER.len()))
            .rposition(|window| window == MARKER)
            .ok_or("it is not a MaxMind DB file: the marker of its metadata is missing")?;
        let meta = tail + at + MARKER.len();
        let mut db = Db {
            bytes,
            nodes: 0,
            record: 0,
            v6: false,
            data: meta,
            v4_from: 0,
        };
        // The metadata is a map like those of the data section, read with
        // offsets from its own start.
        let number = |db: &Db, name: &str| {
            let field = match db.value(0, DEPTH) {
                Some((Value::Map(pairs, at), _, _)) => {
                    db.member(pairs, at, name.as_bytes(), DEPTH, &Cell::new(STEPS))
                }
                _ => None,
            };
            match field {
                Some(Value::Number(n)) => {
                    usize::try_from(n).map_err(|_| format!("its \"{name}\" is {n}"))
                }
                _ => Err(format!("its metadata has no \"{name}\"")),
            }
        };
        let nodes = number(&db, "node_count")?;
        let record = number(&db, "record_size")?;
        let version = number(&db, "ip_version")?;
        let major = number(&db, "binary_format_major_version")?;
        if major != 2 {
            return Err(format!("it is of version {major} of the format, not 2"));
        }
        if !matches!(record, 24 | 28 | 32) {
            return Err(format!(
                "its records are of {record} bits, not 24, 28 or 32"
            ));
        }
        if !matches!(version, 4 | 6) {
            return Err(format!("it is for IPv{version}"));
        }
        let tree = (nodes.checked_mul(record / 4)).ok_or("its tree is larger than the file")?;
        // Sixteen bytes of nothing are between the tree and the values.
        let data = tree
            .checked_add(16)
            .filter(|data| *data <= meta - MARKER.len());
        let Some(data) = data else {
            return Err("its tree is larger than the file".to_string());
        };
        db.nodes = nodes;
        db.record = record;
        db.v6 = version == 6;
        db.data = data;
        // The data ends where the metadata begins.
        db.bytes.truncate(meta - MARKER.len());
        if db.v6 {
            let mut node = 0;
            for _ in 0..96 {
                if node >= db.nodes {
                    break;
                }
                node = db.child(node, false);
            }
            db.v4_from = node;
        }
        Ok(db)
    }

    /// One of the two records of a node. A node that the file does not
    /// hold leads nowhere.
    fn child(&self, node: usize, right: bool) -> usize {
        let at = node * (self.record / 4);
        let Some(b) = self.bytes.get(at..at + self.record / 4) else {
            return self.nodes;
        };
        let join = |bytes: &[u8]| bytes.iter().fold(0usize, |n, b| n << 8 | usize::from(*b));
        match (self.record, right) {
            (24, false) => join(&b[..3]),
            (24, true) => join(&b[3..]),
            (28, false) => usize::from(b[3] >> 4) << 24 | join(&b[..3]),
            (28, true) => usize::from(b[3] & 0x0f) << 24 | join(&b[4..]),
            (_, false) => join(&b[..4]),
            (_, true) => join(&b[4..]),
        }
    }

    /// What the database says of an address: nothing where it does not
    /// know the address, or has neither of the two fields for it.
    pub fn find(&self, address: IpAddr) -> Found {
        let (bits, length, mut node) = match (address, self.v6) {
            (IpAddr::V4(v4), false) => (u128::from(u32::from(v4)) << 96, 32, 0),
            (IpAddr::V4(v4), true) => (u128::from(u32::from(v4)) << 96, 32, self.v4_from),
            (IpAddr::V6(v6), true) => match v6.to_ipv4_mapped() {
                Some(v4) => (u128::from(u32::from(v4)) << 96, 32, self.v4_from),
                None => (u128::from(v6), 128, 0),
            },
            (IpAddr::V6(_), false) => return Found::default(),
        };
        for bit in 0..length {
            if node >= self.nodes {
                break;
            }
            node = self.child(node, bits >> (127 - bit) & 1 == 1);
        }
        // A record beyond the nodes points at a value, sixteen further
        // than it says.
        let Some(at) = node.checked_sub(self.nodes + 16) else {
            return Found::default();
        };
        self.said(at)
    }

    /// What the value at an offset of the data section says of the
    /// addresses that lead to it.
    fn said(&self, at: usize) -> Found {
        let Some((Value::Map(pairs, at), _, _)) = self.value(at, DEPTH) else {
            return Found::default();
        };
        // For all that is looked up in it together.
        let left = Cell::new(STEPS);
        let member = |name: &str| self.member(pairs, at, name.as_bytes(), DEPTH, &left);
        // MaxMind's and DB-IP's names, then IPinfo's. A number, or text
        // as in "AS64500".
        let asn = match member("autonomous_system_number").or_else(|| member("asn")) {
            Some(Value::Number(n)) => u32::try_from(n).ok(),
            Some(Value::Text(text)) => {
                let digits = text.strip_prefix(b"AS").unwrap_or(text);
                let number = std::str::from_utf8(digits).ok();
                number
                    .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|n| n.parse().ok())
            }
            _ => None,
        };
        // Two letters: in a map, as the member itself, or under a name
        // of their own beside the country's name.
        let letters = |value: Option<Value<'_>>| match value {
            Some(Value::Text(&[a, b])) if a.is_ascii_alphabetic() && b.is_ascii_alphabetic() => {
                Some([a.to_ascii_uppercase(), b.to_ascii_uppercase()])
            }
            _ => None,
        };
        let country = match member("country") {
            Some(Value::Map(pairs, at)) => {
                letters(self.member(pairs, at, b"iso_code", DEPTH, &left))
            }
            other => letters(other),
        };
        let country = country.or_else(|| letters(member("country_code")));
        Found {
            asn: asn.filter(|asn| *asn != 0),
            country,
        }
    }

    /// Which of the two the database says of any address at all, as far
    /// as its first values show: one that says neither of an address may
    /// be the wrong file for what the config asks.
    pub fn says(&self) -> (bool, bool) {
        let (mut asn, mut country) = (false, false);
        let mut ahead = vec![0];
        let (mut looked, mut values) = (0, 0);
        while let Some(node) = ahead.pop() {
            looked += 1;
            if looked > 100_000 || values >= 256 || asn && country {
                break;
            }
            // The left side first, as it is taken off last.
            for right in [true, false] {
                let next = self.child(node, right);
                if next < self.nodes {
                    ahead.push(next);
                } else if let Some(at) = next.checked_sub(self.nodes + 16) {
                    let said = self.said(at);
                    asn |= said.asn.is_some();
                    country |= said.country.is_some();
                    values += 1;
                }
            }
        }
        (asn, country)
    }

    /// The value of a map's member by its name: the map has `pairs` pairs
    /// from `at` on. `left` is how many values may still be passed over
    /// for it.
    fn member(
        &self,
        pairs: usize,
        mut at: usize,
        name: &[u8],
        depth: u8,
        left: &Cell<u32>,
    ) -> Option<Value<'_>> {
        for _ in 0..pairs {
            left.set(left.get().checked_sub(1)?);
            let (key, after, _) = self.value(at, depth)?;
            let (value, after, here) = self.value(after, depth)?;
            if key == Value::Text(name) {
                return Some(value);
            }
            at = self.skip(value, after, here, depth, left)?;
        }
        None
    }

    /// Where what follows a value begins. A map and an array that stand
    /// `here` hold their members behind them; one that a pointer led to
    /// has them elsewhere, and what follows is behind the pointer. So the
    /// place only ever moves on, and with `left` no further than a record
    /// of a database ever is long.
    fn skip(
        &self,
        value: Value<'_>,
        after: usize,
        here: bool,
        depth: u8,
        left: &Cell<u32>,
    ) -> Option<usize> {
        let depth = depth.checked_sub(1)?;
        let (members, mut after) = match value {
            Value::Map(pairs, at) if here => (pairs.checked_mul(2)?, at),
            Value::Array(values, at) if here => (values, at),
            _ => return Some(after),
        };
        for _ in 0..members {
            left.set(left.get().checked_sub(1)?);
            let (value, next, here) = self.value(after, depth)?;
            after = self.skip(value, next, here, depth, left)?;
        }
        Some(after)
    }

    /// The value at an offset of the data section, where what follows it
    /// begins, and whether the value stands here. A pointer is followed:
    /// what follows is behind the pointer then, and the value is
    /// elsewhere.
    fn value(&self, at: usize, depth: u8) -> Option<(Value<'_>, usize, bool)> {
        let depth = depth.checked_sub(1)?;
        let data = self.bytes.get(self.data..)?;
        let byte = |at: usize| data.get(at).copied().map(usize::from);
        let number = |at: usize, n: usize| {
            let bytes = data.get(at..at.checked_add(n)?)?;
            Some(bytes.iter().fold(0u64, |n, b| n << 8 | u64::from(*b)))
        };
        let control = byte(at)?;
        let mut next = at + 1;
        let mut kind = control >> 5;
        if kind == 1 {
            // A pointer: how many bytes it has is in the bits of the size.
            let (bytes, low) = (control >> 3 & 3, (control & 7) as u64);
            let to = match bytes {
                0 => low << 8 | number(next, 1)?,
                1 => 2048 + (low << 16 | number(next, 2)?),
                2 => 526_336 + (low << 24 | number(next, 3)?),
                _ => number(next, 4)?,
            };
            let (value, _, _) = self.value(usize::try_from(to).ok()?, depth)?;
            return Some((value, next + bytes + 1, false));
        }
        if kind == 0 {
            kind = 7 + byte(next)?;
            next += 1;
        }
        let size = match control & 0x1f {
            29 => {
                next += 1;
                29 + byte(next - 1)?
            }
            30 => {
                next += 2;
                285 + number(next - 2, 2)? as usize
            }
            31 => {
                next += 3;
                65_821 + number(next - 3, 3)? as usize
            }
            size => size,
        };
        let (value, after) = match kind {
            2 => (
                Value::Text(data.get(next..next.checked_add(size)?)?),
                next + size,
            ),
            // Unsigned numbers of up to eight bytes: more is none of ours.
            5 | 6 | 9 if size <= 8 => (Value::Number(number(next, size)?), next + size),
            7 => (Value::Map(size, next), next),
            11 => (Value::Array(size, next), next),
            // A boolean has its value where the size is, and nothing else.
            14 => (Value::Other, next),
            _ => (Value::Other, next.checked_add(size)?),
        };
        Some((value, after, true))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A value as the data section holds it.
    pub(crate) enum Put<'a> {
        Text(&'a str),
        Number(u32),
        Map(Vec<(&'a str, Put<'a>)>),
        Array(Vec<Put<'a>>),
        Bool(bool),
        Double(f64),
        /// A pointer to an offset of the data section.
        Pointer(u32),
        /// Bytes as they are.
        Raw(Vec<u8>),
    }

    fn put(out: &mut Vec<u8>, value: &Put<'_>) {
        let head = |out: &mut Vec<u8>, kind: u8, size: usize| {
            let (first, extended) = match kind {
                kind if kind < 8 => (kind << 5, None),
                kind => (0, Some(kind - 7)),
            };
            match size {
                size if size < 29 => out.push(first | size as u8),
                size if size < 285 => out.extend_from_slice(&[first | 29]),
                _ => out.extend_from_slice(&[first | 30]),
            }
            // The extended type comes right after the control byte.
            out.extend(extended);
            match size {
                size if size < 29 => {}
                size if size < 285 => out.push((size - 29) as u8),
                size => out.extend_from_slice(&((size - 285) as u16).to_be_bytes()),
            }
        };
        match value {
            Put::Text(text) => {
                head(out, 2, text.len());
                out.extend_from_slice(text.as_bytes());
            }
            Put::Number(n) => {
                let bytes = n.to_be_bytes();
                let skip = bytes.iter().take_while(|b| **b == 0).count();
                head(out, 6, 4 - skip);
                out.extend_from_slice(&bytes[skip..]);
            }
            Put::Map(pairs) => {
                head(out, 7, pairs.len());
                for (name, value) in pairs {
                    put(out, &Put::Text(name));
                    put(out, value);
                }
            }
            Put::Array(values) => {
                head(out, 11, values.len());
                for value in values {
                    put(out, value);
                }
            }
            Put::Bool(yes) => head(out, 14, usize::from(*yes)),
            Put::Double(n) => {
                head(out, 3, 8);
                out.extend_from_slice(&n.to_be_bytes());
            }
            // Of four bytes, which takes any offset.
            Put::Pointer(to) => {
                out.push(1 << 5 | 3 << 3);
                out.extend_from_slice(&to.to_be_bytes());
            }
            Put::Raw(bytes) => out.extend_from_slice(bytes),
        }
    }

    /// A database of these networks, each with what it says of them: of
    /// IPv6 with those of IPv4 at `::/96`, or of IPv4 alone, with records
    /// of `record` bits.
    pub(crate) fn file(networks: &[(&str, Put<'_>)], v6: bool, record: usize) -> Vec<u8> {
        // The values, and where each begins.
        let mut data = Vec::new();
        let mut at = Vec::new();
        for (_, value) in networks {
            at.push(data.len());
            put(&mut data, value);
        }
        // The tree: a node is two records, of a node, of a value, or of
        // nothing (`None`).
        #[derive(Clone, Copy, PartialEq)]
        enum Record {
            Nothing,
            Node(usize),
            Value(usize),
        }
        let mut nodes = vec![[Record::Nothing; 2]];
        for (which, (network, _)) in networks.iter().enumerate() {
            let (address, length) = network.split_once('/').unwrap();
            let length: usize = length.parse().unwrap();
            let (bits, length) = match (address.parse::<IpAddr>().unwrap(), v6) {
                (IpAddr::V4(v4), true) => (u128::from(u32::from(v4)), 96 + length),
                (IpAddr::V4(v4), false) => (u128::from(u32::from(v4)) << 96, length),
                (IpAddr::V6(v6), _) => (u128::from(v6), length),
            };
            let mut node = 0;
            for bit in 0..length {
                let side = (bits >> (127 - bit) & 1) as usize;
                if bit + 1 == length {
                    nodes[node][side] = Record::Value(which);
                } else if let Record::Node(next) = nodes[node][side] {
                    node = next;
                } else {
                    nodes.push([Record::Nothing; 2]);
                    nodes[node][side] = Record::Node(nodes.len() - 1);
                    node = nodes.len() - 1;
                }
            }
        }
        let count = nodes.len();
        let mut out = Vec::new();
        for node in &nodes {
            let records = node.map(|record| match record {
                Record::Nothing => count,
                Record::Node(node) => node,
                Record::Value(which) => count + 16 + at[which],
            });
            let bytes = records.map(|record| (record as u32).to_be_bytes());
            match record {
                24 => {
                    out.extend_from_slice(&bytes[0][1..]);
                    out.extend_from_slice(&bytes[1][1..]);
                }
                28 => {
                    out.extend_from_slice(&bytes[0][1..]);
                    out.push(bytes[0][0] << 4 | bytes[1][0] & 0x0f);
                    out.extend_from_slice(&bytes[1][1..]);
                }
                _ => {
                    out.extend_from_slice(&bytes[0]);
                    out.extend_from_slice(&bytes[1]);
                }
            }
        }
        out.extend_from_slice(&[0; 16]);
        out.extend_from_slice(&data);
        out.extend_from_slice(MARKER);
        let meta = Put::Map(vec![
            ("binary_format_major_version", Put::Number(2)),
            ("binary_format_minor_version", Put::Number(0)),
            ("database_type", Put::Text("Test")),
            (
                "description",
                Put::Map(vec![("en", Put::Text("for a test"))]),
            ),
            ("ip_version", Put::Number(if v6 { 6 } else { 4 })),
            ("languages", Put::Array(vec![Put::Text("en")])),
            ("node_count", Put::Number(count as u32)),
            ("record_size", Put::Number(record as u32)),
        ]);
        put(&mut out, &meta);
        out
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn found(asn: Option<u32>, country: Option<&str>) -> Found {
        Found {
            asn,
            country: country.map(|c| c.as_bytes().try_into().unwrap()),
        }
    }

    /// The three makes of database, as each names its fields.
    fn networks() -> Vec<(&'static str, Put<'static>)> {
        let names =
            |name: &'static str| Put::Map(vec![("de", Put::Text(name)), ("en", Put::Text(name))]);
        vec![
            // MaxMind's and DB-IP's country database.
            (
                "198.51.100.0/24",
                Put::Map(vec![
                    (
                        "continent",
                        Put::Map(vec![("code", Put::Text("EU")), ("names", names("Europe"))]),
                    ),
                    (
                        "country",
                        Put::Map(vec![
                            ("geoname_id", Put::Number(2_921_044)),
                            ("is_in_european_union", Put::Bool(true)),
                            ("iso_code", Put::Text("DE")),
                            ("names", names("Germany")),
                        ]),
                    ),
                    ("location", Put::Map(vec![("latitude", Put::Double(51.0))])),
                ]),
            ),
            // Their database of autonomous systems.
            (
                "203.0.113.0/25",
                Put::Map(vec![
                    ("autonomous_system_number", Put::Number(64_500)),
                    ("autonomous_system_organization", Put::Text("Example Net")),
                ]),
            ),
            // IPinfo's, which has both, flat, and the number as text.
            (
                "2001:db8:40::/44",
                Put::Map(vec![
                    ("asn", Put::Text("AS4200000001")),
                    ("as_name", Put::Text("Example Hosting")),
                    ("country", Put::Text("Netherlands")),
                    ("country_code", Put::Text("nl")),
                ]),
            ),
            ("192.0.2.7/32", Put::Map(vec![("asn", Put::Number(64_501))])),
            // What says nothing of use.
            (
                "192.0.2.128/25",
                Put::Map(vec![
                    ("asn", Put::Text("none")),
                    ("country_code", Put::Text("???")),
                ]),
            ),
            ("192.0.2.64/26", Put::Array(vec![Put::Number(1)])),
        ]
    }

    #[test]
    fn an_address_is_found_in_the_network_it_is_in() {
        for record in [24, 28, 32] {
            let db = Db::read(file(&networks(), true, record)).unwrap();
            assert_eq!(db.find(ip("198.51.100.1")), found(None, Some("DE")));
            assert_eq!(db.find(ip("198.51.100.255")), found(None, Some("DE")));
            assert_eq!(db.find(ip("198.51.101.0")), found(None, None));
            assert_eq!(db.find(ip("203.0.113.127")), found(Some(64_500), None));
            assert_eq!(db.find(ip("203.0.113.128")), found(None, None));
            let both = found(Some(4_200_000_001), Some("NL"));
            assert_eq!(db.find(ip("2001:db8:40::1")), both);
            assert_eq!(db.find(ip("2001:db8:4f:ffff::1")), both);
            assert_eq!(db.find(ip("2001:db8:50::1")), found(None, None));
            assert_eq!(db.find(ip("192.0.2.7")), found(Some(64_501), None));
            assert_eq!(db.find(ip("192.0.2.6")), found(None, None));
            // An address of IPv4 written as one of IPv6 is the same.
            assert_eq!(db.find(ip("::ffff:198.51.100.1")), found(None, Some("DE")));
            // What a database says that is of no use is nothing.
            assert_eq!(db.find(ip("192.0.2.200")), found(None, None));
            assert_eq!(db.find(ip("192.0.2.100")), found(None, None));
        }
        // A database of IPv4 alone knows no address of IPv6.
        let v4: Vec<_> = (networks().into_iter())
            .filter(|(network, _)| !network.contains(':'))
            .collect();
        let db = Db::read(file(&v4, false, 24)).unwrap();
        assert_eq!(db.find(ip("198.51.100.1")), found(None, Some("DE")));
        assert_eq!(db.find(ip("203.0.113.1")), found(Some(64_500), None));
        assert_eq!(db.find(ip("2001:db8:40::1")), found(None, None));
        assert_eq!(db.find(ip("::ffff:203.0.113.1")), found(None, None));
    }

    #[test]
    fn a_file_that_is_wrong_is_said_to_be_or_finds_nothing() {
        let whole = file(&networks(), true, 28);
        assert!(Db::read(whole.clone()).is_ok());
        let said = |bytes: Vec<u8>| Db::read(bytes).err().unwrap_or_default();
        assert!(said(b"not a database".to_vec()).contains("not a MaxMind DB file"));
        assert!(said(Vec::new()).contains("not a MaxMind DB file"));
        // Cut anywhere, it is refused or finds nothing: it does not panic.
        let all = [
            "198.51.100.1",
            "203.0.113.1",
            "2001:db8:40::1",
            "192.0.2.7",
            "::1",
        ];
        for cut in 0..whole.len() {
            if let Ok(db) = Db::read(whole[..cut].to_vec()) {
                for address in all {
                    db.find(ip(address));
                }
            }
        }
        // With any one byte changed, the same.
        for at in 0..whole.len() {
            let mut other = whole.clone();
            other[at] ^= 0xff;
            if let Ok(db) = Db::read(other) {
                for address in all {
                    db.find(ip(address));
                }
            }
        }
        // A value that points at itself ends.
        let mut loops = file(&[("198.51.100.0/24", Put::Number(1))], false, 24);
        let data = loops.len() - whole_meta(&loops) - 2;
        loops[data] = 0x20;
        loops[data + 1] = 0;
        let db = Db::read(loops).unwrap();
        assert_eq!(db.find(ip("198.51.100.1")), Found::default());
    }

    /// How many bytes the marker and the metadata behind it are.
    fn whole_meta(file: &[u8]) -> usize {
        let at = (file.windows(MARKER.len()))
            .rposition(|window| window == MARKER)
            .unwrap();
        file.len() - at
    }

    /// What several addresses share is written once and pointed to, as
    /// the writers of country databases do with a continent or a
    /// country. What follows a pointer in a map is the map's next member,
    /// not what follows the thing pointed to.
    #[test]
    fn a_member_that_is_pointed_to_is_passed_over_where_it_is_named() {
        let code = |name: &'static str, code: &'static str| Put::Map(vec![(name, Put::Text(code))]);
        // The first value begins the data: a byte for the map, ten for the
        // name of its first member, and the member is at 11.
        let first = Put::Map(vec![
            ("continent", code("code", "EU")),
            ("country", code("iso_code", "DE")),
        ]);
        let second = Put::Map(vec![
            ("continent", Put::Pointer(11)),
            ("country", code("iso_code", "FR")),
        ]);
        // And a value that is nothing but a pointer to another.
        let networks = [
            ("198.51.100.0/24", first),
            ("203.0.113.0/24", second),
            ("192.0.2.0/24", Put::Pointer(0)),
        ];
        let db = Db::read(file(&networks, true, 24)).unwrap();
        assert_eq!(db.find(ip("198.51.100.1")), found(None, Some("DE")));
        assert_eq!(db.find(ip("203.0.113.1")), found(None, Some("FR")));
        assert_eq!(db.find(ip("192.0.2.1")), found(None, Some("DE")));
        assert_eq!(db.says(), (false, true));

        // A map that claims sixteen million members, each a pointer back
        // to an empty map just before it (the last byte of its own size),
        // is read to the end of the file and no further.
        let endless = [0xff, 0xff, 0xff, 0xe0, 0x40, 0x38, 0, 0, 0, 3];
        let networks = [("198.51.100.0/24", Put::Raw(endless.to_vec()))];
        let db = Db::read(file(&networks, true, 24)).unwrap();
        let began = std::time::Instant::now();
        assert_eq!(db.find(ip("198.51.100.1")), found(None, None));
        assert!(began.elapsed() < std::time::Duration::from_secs(1));

        // A record with more members than any has, each of them there, is
        // given up, however far behind them a country stands: and one
        // with a few hundred is read to its end.
        let long = |members: usize| {
            let mut pairs: Vec<_> = (0..members).map(|_| ("n", Put::Number(1))).collect();
            pairs.push(("country_code", Put::Text("DE")));
            let db = Db::read(file(&[("198.51.100.0/24", Put::Map(pairs))], true, 24)).unwrap();
            db.find(ip("198.51.100.1"))
        };
        assert_eq!(long(400), found(None, Some("DE")));
        assert_eq!(long(20_000), found(None, None));
    }

    /// The number of a system is a number, or text as some write it, and
    /// a country two letters wherever they stand.
    #[test]
    fn what_a_database_says_is_read_as_its_makers_write_it() {
        let of = |asn: Put<'static>, country: Put<'static>| {
            let said = Put::Map(vec![("asn", asn), ("country", country)]);
            let db = Db::read(file(&[("198.51.100.0/24", said)], false, 24)).unwrap();
            db.find(ip("198.51.100.1"))
        };
        let de = || Put::Text("de");
        assert_eq!(
            of(Put::Text("AS64500"), de()),
            found(Some(64_500), Some("DE"))
        );
        assert_eq!(
            of(Put::Text("64500"), de()),
            found(Some(64_500), Some("DE"))
        );
        assert_eq!(
            of(Put::Number(64_500), Put::Text("Germany")),
            found(Some(64_500), None)
        );
        for wrong in ["ASAS12", "+12", "AS", "", "AS12x", "as12"] {
            assert_eq!(
                of(Put::Text(wrong), Put::Number(7)),
                found(None, None),
                "{wrong}"
            );
        }
        // A database of systems alone says so of itself.
        let said = Put::Map(vec![("autonomous_system_number", Put::Number(7))]);
        let db = Db::read(file(&[("198.51.100.0/24", said)], true, 28)).unwrap();
        assert_eq!(db.says(), (true, false));
        assert_eq!(
            Db::read(file(&networks(), true, 32)).unwrap().says(),
            (true, true)
        );
    }
}
