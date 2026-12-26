//! Where an address is from: the autonomous system that announces it and
//! the country it is registered in, from databases that whoever runs the
//! proxy supplies (`geoip <file>...` in the global options, see `mmdb`).
//!
//! Both are things to count requests by (`rate_limit ... per asn`) and to
//! say in the log. Neither is who a client is: an address is where its
//! provider registered it, and a database is as old as its file.

use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};

use arc_swap::ArcSwap;

use crate::config::{Config, LogField, Per, Var};
use crate::mmdb::Db;
pub use crate::mmdb::Found;

/// A database, and what its file was like when it was read.
struct Kept {
    path: PathBuf,
    file: Stamp,
    db: Arc<Db>,
    /// Whether it says of any address which system it is of, and which
    /// country it is in.
    says: (bool, bool),
}

/// What tells a file from the one that was there before: where it is on
/// the disk, how large it is, and when it was written and last changed.
/// A newer file under the same name is another file, or was written
/// since; the time of its last change is nothing a program can set.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
struct Stamp {
    device: u64,
    inode: u64,
    len: u64,
    written: (i64, i64),
    changed: (i64, i64),
}

impl Stamp {
    fn of(file: &std::fs::Metadata) -> Stamp {
        Stamp {
            device: file.dev(),
            inode: file.ino(),
            len: file.len(),
            written: (file.mtime(), file.mtime_nsec()),
            changed: (file.ctime(), file.ctime_nsec()),
        }
    }
}

/// The databases in use.
static READY: LazyLock<ArcSwap<Vec<Kept>>> = LazyLock::new(Default::default);

/// What was last said to be asked for in vain, so that it is said once
/// and not at every reload.
static LACKED: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

/// Databases that were read, and are not in use yet.
pub struct Loaded {
    kept: Vec<Kept>,
    /// What the config asks for that none of them says.
    lacking: Vec<&'static str>,
}

/// The largest file that is read, which is read whole into memory. Those
/// of countries and of autonomous systems are a tenth of this; those that
/// go down to cities are of no use here.
const LARGEST: u64 = 256 * 1024 * 1024;

/// Reads the databases that a config names. Nothing changes until
/// `Loaded::publish`. A config that asks where an address is from and
/// names no database is refused: it would count by client and say nothing,
/// without a word.
///
/// A file that is in use and is the same file still is not read again: a
/// reload comes with every change of the config, and where the sites are a
/// cluster's, with every change there.
pub fn load(config: &Config) -> Result<Loaded, String> {
    load_after(config, &READY.load())
}

/// As `load`, with the databases in use given.
fn load_after(config: &Config, before: &[Kept]) -> Result<Loaded, String> {
    let files: &[PathBuf] = &config.global.geoip;
    if files.is_empty() {
        if let Some(what) = asks(config).into_iter().flatten().next() {
            return Err(format!(
                "{what} needs a database of addresses: name one with \"geoip <file>\" in the global options"
            ));
        }
        return Ok(Loaded {
            kept: Vec::new(),
            lacking: Vec::new(),
        });
    }
    let mut kept = Vec::new();
    for path in files {
        let wrong = |why: &dyn std::fmt::Display| format!("geoip {}: {why}", path.display());
        let file = std::fs::metadata(path).map_err(|e| wrong(&e))?;
        // What is no file has no size to go by, and may have no end.
        if !file.is_file() {
            return Err(wrong(&"it is not a file"));
        }
        let stamp = Stamp::of(&file);
        let same = (before.iter()).find(|kept| kept.path == *path && kept.file == stamp);
        let (db, says) = match same {
            Some(kept) => (kept.db.clone(), kept.says),
            None if stamp.len > LARGEST => {
                let (is, most) = (stamp.len >> 20, LARGEST >> 20);
                return Err(wrong(&format!(
                    "it is of {is} MiB, and a database may be of {most} MiB: one of countries or of autonomous systems is far smaller"
                )));
            }
            None => {
                let bytes = std::fs::read(path).map_err(|e| wrong(&e))?;
                let db = Db::read(bytes).map_err(|e| wrong(&e))?;
                let says = db.says();
                (Arc::new(db), says)
            }
        };
        kept.push(Kept {
            path: path.clone(),
            file: stamp,
            db,
            says,
        });
    }
    let lacking = lacking(config, &kept);
    Ok(Loaded { kept, lacking })
}

/// What in a config asks for something that none of the databases says:
/// the system of an address where only a file of countries is named, or
/// the other way round.
fn lacking(config: &Config, kept: &[Kept]) -> Vec<&'static str> {
    let [asn, country] = asks(config);
    let asn = asn.filter(|_| !kept.iter().any(|kept| kept.says.0));
    let country = country.filter(|_| !kept.iter().any(|kept| kept.says.1));
    asn.into_iter().chain(country).collect()
}

/// What in a config asks which system an address is of, and what asks
/// which country it is in, if anything does.
fn asks(config: &Config) -> [Option<&'static str>; 2] {
    let limits = || config.sites.iter().flat_map(|site| &site.rate_limits);
    let fields = config.global.log_fields.as_ref();
    let logged = |wanted: &Var| {
        (fields.and_then(|log| log.fields.as_ref())).is_some_and(|fields| {
            (fields.iter()).any(|field| matches!(field, LogField::Var(_, var) if var == wanted))
        })
    };
    let asked = |per: Per, var: Var, limit: &'static str, name: &'static str| {
        if limits().any(|limit| limit.per.contains(&per)) {
            return Some(limit);
        }
        (logged(&var) || crate::placeholders::asks_for(config, &var)).then_some(name)
    };
    [
        asked(Per::Asn, Var::Asn, "\"rate_limit ... per asn\"", "\"asn\""),
        asked(
            Per::Country,
            Var::Country,
            "\"rate_limit ... per country\"",
            "\"country\"",
        ),
    ]
}

impl Loaded {
    /// Puts what was read to use, and says in the log what the config
    /// asks for in vain, if that is news.
    pub fn publish(self) {
        let mut lacked = LACKED.lock().unwrap_or_else(|e| e.into_inner());
        for note in self.notes() {
            if !lacked.contains(&note.0) {
                log::warn!("{}", note.1);
            }
        }
        *lacked = self.lacking;
        READY.store(Arc::new(self.kept));
    }

    /// What the config asks for that no database named says, each with a
    /// sentence that says so.
    pub fn notes(&self) -> impl Iterator<Item = (&'static str, String)> + '_ {
        self.lacking.iter().map(|what| {
            let note = format!(
                "geoip: {what} asks for what none of the databases named says of any address, as far as their first values show: it stays empty, and a limit that counts by it counts by client"
            );
            (*what, note)
        })
    }
}

/// Where an address is from, as far as the databases in use say.
pub fn find(address: IpAddr) -> Found {
    find_in(READY.load().iter().map(|kept| &*kept.db), address)
}

/// Of each of the two, what the first database says that knows it.
fn find_in<'a>(dbs: impl Iterator<Item = &'a Db>, address: IpAddr) -> Found {
    let mut found = Found::default();
    for db in dbs {
        let said = db.find(address);
        found.asn = found.asn.or(said.asn);
        found.country = found.country.or(said.country);
        if found.asn.is_some() && found.country.is_some() {
            break;
        }
    }
    found
}

/// A country as it is written: two capital letters.
pub fn written(country: [u8; 2]) -> String {
    String::from_utf8_lossy(&country).into_owned()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::mmdb::tests::{Put, file};

    /// The database that the tests of the proxy count by: it is put to use
    /// for every test of the process, and says the same to each.
    /// - `198.51.100.0/24` and `198.51.101.0/24`: AS 64500, in DE.
    /// - `203.0.113.0/24`: AS 64501, in DE.
    /// - `192.0.2.0/25`: AS 64502, in NL.
    /// - `192.0.2.128/25`: in NL, of no known system.
    /// - `2001:db8:1::/48`: AS 64500, in DE.
    pub(crate) fn for_tests() -> Vec<u8> {
        let of = |asn: Option<u32>, country: &'static str| {
            let mut pairs = vec![("country_code", Put::Text(country))];
            if let Some(asn) = asn {
                pairs.push(("asn", Put::Number(asn)));
            }
            Put::Map(pairs)
        };
        let networks = [
            ("198.51.100.0/23", of(Some(64_500), "DE")),
            ("203.0.113.0/24", of(Some(64_501), "DE")),
            ("192.0.2.0/25", of(Some(64_502), "NL")),
            ("192.0.2.128/25", of(None, "NL")),
            ("2001:db8:1::/48", of(Some(64_500), "DE")),
            // Half of what an address of IPv6 is counted under.
            ("2001:db8:2:0:8000::/65", of(Some(64_500), "DE")),
        ];
        file(&networks, true, 24)
    }

    /// The same addresses as another database would have them: all of
    /// one system in another country.
    pub(crate) fn other_for_tests() -> Vec<u8> {
        let said = Put::Map(vec![
            ("country_code", Put::Text("FR")),
            ("asn", Put::Number(64_999)),
        ]);
        file(&[("198.51.100.0/23", said)], true, 24)
    }

    fn kept(bytes: Vec<u8>) -> Kept {
        let db = Db::read(bytes).unwrap();
        Kept {
            path: PathBuf::new(),
            file: Stamp::default(),
            says: db.says(),
            db: Arc::new(db),
        }
    }

    pub(crate) fn in_use() {
        let loaded = Loaded {
            kept: vec![kept(for_tests())],
            lacking: Vec::new(),
        };
        loaded.publish();
    }

    /// The file that the tests of the whole proxy name is this database:
    /// written anew with `PORTEN_WRITE_FIXTURES=1 cargo test --lib geo::`.
    #[test]
    fn the_file_for_the_tests_is_this_database() {
        let files = [
            ("geo.mmdb", for_tests()),
            ("geo-other.mmdb", other_for_tests()),
        ];
        for (name, bytes) in files {
            let path = format!("{}/tests/common/{name}", env!("CARGO_MANIFEST_DIR"));
            if std::env::var_os("PORTEN_WRITE_FIXTURES").is_some() {
                std::fs::write(&path, &bytes).unwrap();
            }
            assert!(std::fs::read(&path).unwrap() == bytes, "{name}");
        }
    }

    #[test]
    fn each_database_says_what_it_knows() {
        let asns = file(
            &[(
                "198.51.100.0/24",
                Put::Map(vec![("autonomous_system_number", Put::Number(7))]),
            )],
            false,
            24,
        );
        let country = Put::Map(vec![("iso_code", Put::Text("FR"))]);
        let countries = file(
            &[("198.51.100.0/23", Put::Map(vec![("country", country)]))],
            true,
            28,
        );
        let dbs = [Db::read(asns).unwrap(), Db::read(countries).unwrap()];
        let find = |address: &str| {
            let found = find_in(dbs.iter(), address.parse().unwrap());
            (found.asn, found.country.map(written))
        };
        assert_eq!(find("198.51.100.9"), (Some(7), Some("FR".to_string())));
        assert_eq!(find("198.51.101.9"), (None, Some("FR".to_string())));
        assert_eq!(find("198.51.102.9"), (None, None));
    }

    #[test]
    fn a_config_that_asks_needs_a_database() {
        let load = |global: &str, site: &str| {
            let config = format!("{{\n{global}}}\n:80 {{\n{site} reverse_proxy 127.0.0.1:1\n}}\n");
            load_after(&Config::parse(&config).unwrap(), &[]).map(|loaded| loaded.kept.len())
        };
        assert_eq!(load("", ""), Ok(0));
        assert_eq!(load("", " rate_limit 5/s per subnet fingerprint\n"), Ok(0));
        for (global, site, what) in [
            (
                "",
                " rate_limit 5/s per asn\n",
                "\"rate_limit ... per asn\"",
            ),
            (
                "",
                " rate_limit 5/s per fingerprint country\n",
                "\"rate_limit ... per country\"",
            ),
            (" log json {\n  fields status asn\n }\n", "", "\"asn\""),
            ("", " header X-From {country}\n", "\"country\""),
        ] {
            let said = load(global, site).unwrap_err();
            assert!(
                said.starts_with(&format!("{what} needs a database")),
                "{said}"
            );
        }
        let said = load(" geoip /nowhere/at-all.mmdb\n", "").unwrap_err();
        assert!(said.starts_with("geoip /nowhere/at-all.mmdb: "), "{said}");
        let dir = tempfile::tempdir().unwrap();
        let (good, bad) = (dir.path().join("good.mmdb"), dir.path().join("bad.mmdb"));
        std::fs::write(&good, for_tests()).unwrap();
        std::fs::write(&bad, b"something else").unwrap();
        let named = |path: &std::path::Path| format!(" geoip \"{}\"\n", path.display());
        assert_eq!(load(&named(&good), " rate_limit 5/s per asn\n"), Ok(1));
        // The same file again is the same database, not read again; and
        // what a file of systems alone does not say is asked for in vain.
        let config = |site: &str| {
            let config = format!(
                "{{\n{}}}\n:80 {{\n{site} reverse_proxy 127.0.0.1:1\n}}\n",
                named(&good)
            );
            Config::parse(&config).unwrap()
        };
        // (With the databases in use given, not asked for: other tests
        // put theirs to use meanwhile.)
        let first = load_after(&config(""), &[]).unwrap();
        let read = Arc::as_ptr(&first.kept[0].db);
        let again = load_after(&config(" rate_limit 5/s per asn\n"), &first.kept).unwrap();
        assert_eq!(Arc::as_ptr(&again.kept[0].db), read);
        assert!(again.lacking.is_empty() && again.notes().next().is_none());
        // A file of the same size, written at the same time, is still
        // another file where it was put in the place of the first.
        let aside = dir.path().join("aside.mmdb");
        std::fs::write(&aside, for_tests()).unwrap();
        let written = std::fs::metadata(&good).unwrap().modified().unwrap();
        let times = std::fs::FileTimes::new().set_modified(written);
        (std::fs::File::options().write(true).open(&aside).unwrap())
            .set_times(times)
            .unwrap();
        std::fs::rename(&aside, &good).unwrap();
        let replaced = load_after(&config(""), &first.kept).unwrap();
        assert_ne!(Arc::as_ptr(&replaced.kept[0].db), read);
        std::fs::write(&good, other_for_tests()).unwrap();
        let other = load_after(&config(""), &first.kept).unwrap();
        assert_ne!(Arc::as_ptr(&other.kept[0].db), read);
        // What is no file is not read.
        let said = load(&named(dir.path()), "").unwrap_err();
        assert!(said.ends_with(": it is not a file"), "{said}");
        let systems = crate::mmdb::tests::file(
            &[("198.51.100.0/24", Put::Map(vec![("asn", Put::Number(7))]))],
            true,
            24,
        );
        let systems = [kept(systems)];
        let lacks = |site: &str| lacking(&config(site), &systems);
        assert_eq!(lacks(" rate_limit 5/s per asn\n"), [""; 0]);
        assert_eq!(
            lacks(" rate_limit 5/s per country\n"),
            ["\"rate_limit ... per country\""]
        );
        assert_eq!(lacks(" header X-From {asn}/{country}\n"), ["\"country\""]);
        let countries = crate::mmdb::tests::file(
            &[(
                "198.51.100.0/24",
                Put::Map(vec![("country_code", Put::Text("DE"))]),
            )],
            true,
            24,
        );
        let countries = [kept(countries)];
        let lacks = |site: &str| lacking(&config(site), &countries);
        assert_eq!(
            lacks(" rate_limit 5/s per asn country\n"),
            ["\"rate_limit ... per asn\""]
        );
        assert_eq!(lacks(" header X-From {country}\n"), [""; 0]);
        // A file far larger than any such database is not read at all.
        let huge = dir.path().join("huge.mmdb");
        let file = std::fs::File::create(&huge).unwrap();
        file.set_len(2 * LARGEST).unwrap();
        let said = load(&named(&huge), "").unwrap_err();
        assert!(
            said.contains("it is of 512 MiB, and a database may be of 256 MiB"),
            "{said}"
        );
        let said = load(&named(&bad), "").unwrap_err();
        assert!(
            said.ends_with("it is not a MaxMind DB file: the marker of its metadata is missing"),
            "{said}"
        );
    }
}
