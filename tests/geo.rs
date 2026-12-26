//! Where an address is from, from a database that the config names: what
//! a limit counts by, a placeholder and a field of the log.

mod common;

use common::*;
use std::time::Duration;

/// The database of `src/geo.rs` (`for_tests`): 198.51.100.0/23 and
/// 2001:db8:1::/48 are AS 64500 in DE, 203.0.113.0/24 is AS 64501 in DE,
/// 192.0.2.0/25 is AS 64502 in NL, and 192.0.2.128/25 is in NL and of no
/// known system.
const DATABASE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/geo.mmdb");

/// Another, in which 198.51.100.0/23 is AS 64999 in FR.
const OTHER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/geo-other.mmdb");

fn config(port: u16, admin: u16, up: u16, geoip: &str, site: &str) -> String {
    format!(
        "{{\n bind 127.0.0.1\n admin 127.0.0.1:{admin}\n grace_period 1\n trusted_proxies 127.0.0.1\n{geoip} log json {{\n  fields client status asn country\n }}\n}}\n\
         :{port} {{\n{site} header X-From \"{{asn}}/{{country}}\"\n reverse_proxy 127.0.0.1:{up}\n}}\n"
    )
}

/// A limit per autonomous system is one share for all of its addresses,
/// whatever part of the net they are in, and a limit per country one for
/// all of a country's. An address that the database does not know is
/// counted by itself.
#[tokio::test]
async fn a_network_has_one_share_whatever_its_addresses() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let geoip = format!(" geoip \"{DATABASE}\"\n");
    let site = " rate_limit /by-asn/* 3/min per asn\n rate_limit /by-country/* 3/min per country\n";
    let proxy = Proxy::start(&config(port, admin, upstream.port, &geoip, site), port);
    let ask = |path: &'static str, from: &'static str| async move {
        let request = client()
            .get(format!("http://127.0.0.1:{port}{path}"))
            .header("X-Forwarded-For", from);
        let reply = send(request, "x.test").await;
        (reply.status, reply.header("x-from").to_string())
    };
    room_in_the_window(Duration::from_secs(60), Duration::from_secs(10)).await;
    // Three requests from three parts of one network, and the fourth is
    // refused from wherever in it.
    let ours = (200, "64500/DE".to_string());
    assert_eq!(ask("/by-asn/", "198.51.100.1").await, ours);
    assert_eq!(ask("/by-asn/", "198.51.101.1").await, ours);
    assert_eq!(ask("/by-asn/", "2001:db8:1::7").await, ours);
    assert_eq!(ask("/by-asn/", "198.51.100.77").await.0, 429);
    assert_eq!(ask("/by-asn/", "2001:db8:1:5::7").await.0, 429);
    // Another network of the same country has its own share.
    let theirs = (200, "64501/DE".to_string());
    assert_eq!(ask("/by-asn/", "203.0.113.1").await, theirs);
    // An address of no known network is counted by itself, and one that
    // the database does not know at all says nothing.
    for from in ["192.0.2.200", "192.0.2.201"] {
        for _ in 0..3 {
            assert_eq!(ask("/by-asn/", from).await, (200, "/NL".to_string()));
        }
        assert_eq!(ask("/by-asn/", from).await.0, 429);
    }
    assert_eq!(ask("/by-asn/", "100.64.0.1").await, (200, "/".to_string()));

    // A country: both of its networks together.
    assert_eq!(ask("/by-country/", "198.51.100.1").await.0, 200);
    assert_eq!(ask("/by-country/", "203.0.113.1").await.0, 200);
    assert_eq!(ask("/by-country/", "2001:db8:1::7").await.0, 200);
    assert_eq!(ask("/by-country/", "203.0.113.2").await.0, 429);
    assert_eq!(
        ask("/by-country/", "192.0.2.1").await,
        (200, "64502/NL".to_string())
    );

    // The log says both, where there is something to say. (Each worker
    // writes its lines when it comes to it: the ones looked at are waited
    // for, not the last request's.)
    let wanted = ["198.51.101.1", "192.0.2.200", "100.64.0.1"];
    eventually("the log", || async {
        let log = proxy.log();
        (wanted.iter()).all(|client| log.contains(&format!("\"client\":\"{client}\"")))
    })
    .await;
    let log = proxy.log();
    let line = |client: &str| {
        let line = (log.lines()).find(|line| line.contains(&format!("\"client\":\"{client}\"")));
        line.unwrap_or_else(|| panic!("{log}")).to_string()
    };
    assert!(
        line("198.51.101.1").contains("\"asn\":64500")
            || line("198.51.101.1").contains("\"asn\":\"64500\""),
        "{log}"
    );
    assert!(line("198.51.101.1").contains("\"country\":\"DE\""), "{log}");
    assert!(line("192.0.2.200").contains("\"country\":\"NL\""), "{log}");
    assert!(!line("192.0.2.200").contains("\"asn\""), "{log}");
    assert!(!line("100.64.0.1").contains("\"country\""), "{log}");
}

/// A reload reads the database: a config that names one for the first
/// time has it from then on. One that takes the database away from a
/// config that counts by it is refused, and so is one whose file is no
/// database: what ran before stays.
#[tokio::test]
async fn a_reload_reads_the_database_or_changes_nothing() {
    let upstream = Upstream::start("app").await;
    let (port, admin) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("addresses.mmdb");
    std::fs::copy(DATABASE, &file).unwrap();
    let geoip = format!(" geoip \"{}\"\n", file.display());
    let site = " rate_limit 30/min per asn\n";
    // Without a database, and with nothing that asks where an address is
    // from.
    let bare = format!(
        "{{\n bind 127.0.0.1\n admin 127.0.0.1:{admin}\n grace_period 1\n trusted_proxies 127.0.0.1\n}}\n\
         :{port} {{\n reverse_proxy 127.0.0.1:{up}\n}}\n",
        up = upstream.port
    );
    let proxy = Proxy::start(&bare, port);
    let from = || async {
        let request = client()
            .get(format!("http://127.0.0.1:{port}/"))
            .header("X-Forwarded-For", "198.51.100.1");
        let reply = send(request, "x.test").await;
        (reply.status, reply.header("x-from").to_string())
    };
    assert_eq!(from().await, (200, String::new()));

    // The database is named, and a limit counts by it.
    let with = config(port, admin, upstream.port, &geoip, site);
    std::fs::write(&proxy.config, &with).unwrap();
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(ok, "{said}");
    assert_eq!(from().await, (200, "64500/DE".to_string()));

    // The same config and a newer file: a reload reads it.
    std::fs::copy(OTHER, &file).unwrap();
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(ok, "{said}");
    assert_eq!(from().await, (200, "64999/FR".to_string()));
    std::fs::copy(DATABASE, &file).unwrap();
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(ok, "{said}");
    assert_eq!(from().await, (200, "64500/DE".to_string()));

    // The config without the database: neither a reload takes it nor is
    // it called valid.
    let without = config(port, admin, upstream.port, "", site);
    let needs = "\"rate_limit ... per asn\" needs a database of addresses: name one with \"geoip <file>\" in the global options";
    let aside = proxy.config.with_file_name("without");
    std::fs::write(&aside, &without).unwrap();
    let (ok, said) = proxy.cli(&["validate", "--config", "without"]);
    assert!(!ok && said.contains(needs), "{said}");
    std::fs::write(&proxy.config, &without).unwrap();
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(!ok && said.contains(needs), "{said}");
    assert_eq!(from().await, (200, "64500/DE".to_string()));

    // The same config, and a file that is something else now.
    std::fs::write(&proxy.config, &with).unwrap();
    std::fs::write(&file, b"something else").unwrap();
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(
        !ok && said.contains("it is not a MaxMind DB file"),
        "{said}"
    );
    assert_eq!(from().await, (200, "64500/DE".to_string()));

    // A reload that takes both away is one that nothing stands against.
    std::fs::write(&proxy.config, &bare).unwrap();
    let (ok, said) = proxy.cli(&["reload"]);
    assert!(ok, "{said}");
    assert_eq!(from().await, (200, String::new()));
}
