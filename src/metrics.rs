//! Counters for the `/metrics` endpoint, in the Prometheus text format.
//!
//! Everything on the request path is a handful of atomic additions, with no
//! lock and no lookup: a site holds its own counters.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::state::Runtime;

/// Upper bounds of the request duration buckets, in seconds.
const BUCKETS: [f64; 11] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];
/// Responses are counted by class; the last one is for requests that ended
/// without a response, such as a client that went away.
const CLASSES: [&str; 6] = ["1xx", "2xx", "3xx", "4xx", "5xx", "none"];

/// Requests answered for no configured site.
pub const NO_SITE: &str = "-";

#[derive(Default)]
pub struct SiteStats {
    classes: [AtomicU64; CLASSES.len()],
    /// Requests that took at most `BUCKETS[i]`, not cumulative.
    buckets: [AtomicU64; BUCKETS.len()],
    micros: AtomicU64,
}

impl SiteStats {
    pub fn record(&self, status: u16, took: Duration) {
        let class = match status / 100 {
            n @ 1..=5 => n as usize - 1,
            _ => CLASSES.len() - 1,
        };
        self.classes[class].fetch_add(1, Relaxed);
        let seconds = took.as_secs_f64();
        if let Some(i) = BUCKETS.iter().position(|&le| seconds <= le) {
            self.buckets[i].fetch_add(1, Relaxed);
        }
        self.micros.fetch_add(took.as_micros() as u64, Relaxed);
    }
}

/// Counters by site name. They live here and not in the config snapshot so
/// that a reload does not reset them.
static SITES: Mutex<BTreeMap<String, Arc<SiteStats>>> = Mutex::new(BTreeMap::new());
pub static IN_FLIGHT: AtomicI64 = AtomicI64::new(0);
/// Requests with no end in sight that are open: WebSockets and streams of
/// server-sent events.
pub static LONG_LIVED: AtomicI64 = AtomicI64::new(0);
/// The other replicas that this one is connected to and tells its news.
pub static REPLICAS_REACHED: AtomicI64 = AtomicI64::new(0);
static RELOADS: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// The counters of a site, created on first use.
pub fn site(name: &str) -> Arc<SiteStats> {
    let mut sites = SITES.lock().unwrap_or_else(|e| e.into_inner());
    sites.entry(name.to_string()).or_default().clone()
}

pub fn reloaded(ok: bool) {
    RELOADS[usize::from(!ok)].fetch_add(1, Relaxed);
}

/// A label value, escaped as the format requires.
pub fn label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

pub fn render(runtime: &Runtime, certs: &crate::tls::store::CertStore) -> String {
    let mut out = String::new();
    // Writing to a String cannot fail.
    macro_rules! line { ($($arg:tt)*) => { let _ = writeln!(out, $($arg)*); } }

    line!("# HELP porten_build_info The version that is running.");
    line!("# TYPE porten_build_info gauge");
    line!(
        "porten_build_info{{version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    );

    let sites = SITES.lock().unwrap_or_else(|e| e.into_inner()).clone();
    line!("# HELP porten_requests_total Requests handled, by site and response class.");
    line!("# TYPE porten_requests_total counter");
    for (name, stats) in &sites {
        for (class, count) in CLASSES.iter().zip(&stats.classes) {
            line!(
                "porten_requests_total{{site=\"{}\",code=\"{class}\"}} {}",
                label(name),
                count.load(Relaxed)
            );
        }
    }

    line!(
        "# HELP porten_request_duration_seconds Time from reading a request to finishing its response."
    );
    line!("# TYPE porten_request_duration_seconds histogram");
    for (name, stats) in &sites {
        let name = label(name);
        let mut within = 0;
        for (le, count) in BUCKETS.iter().zip(&stats.buckets) {
            within += count.load(Relaxed);
            line!("porten_request_duration_seconds_bucket{{site=\"{name}\",le=\"{le}\"}} {within}");
        }
        let total: u64 = stats.classes.iter().map(|c| c.load(Relaxed)).sum();
        // A request counted between the reads above must not make a bucket
        // exceed the total.
        let total = total.max(within);
        line!("porten_request_duration_seconds_bucket{{site=\"{name}\",le=\"+Inf\"}} {total}");
        line!(
            "porten_request_duration_seconds_sum{{site=\"{name}\"}} {}",
            stats.micros.load(Relaxed) as f64 / 1e6
        );
        line!("porten_request_duration_seconds_count{{site=\"{name}\"}} {total}");
    }

    line!("# HELP porten_requests_in_flight Requests being handled right now.");
    line!("# TYPE porten_requests_in_flight gauge");
    line!(
        "porten_requests_in_flight {}",
        IN_FLIGHT.load(Relaxed).max(0)
    );
    line!(
        "# HELP porten_long_lived_requests WebSockets and streams of server-sent events that are open right now."
    );
    line!("# TYPE porten_long_lived_requests gauge");
    line!(
        "porten_long_lived_requests {}",
        LONG_LIVED.load(Relaxed).max(0)
    );

    line!(
        "# HELP porten_replicas_reached The other replicas that this one is connected to and tells about bans and counts. Always 0 without \"replicas\" in the config."
    );
    line!("# TYPE porten_replicas_reached gauge");
    line!(
        "porten_replicas_reached {}",
        REPLICAS_REACHED.load(Relaxed).max(0)
    );

    let room = &crate::limits::ROOM;
    let most = crate::limits::OPEN_FILES.load(Relaxed);
    if most != 0 {
        line!("# HELP process_max_fds The open files limit of the proxy, as raised at its start.");
        line!("# TYPE process_max_fds gauge");
        line!("process_max_fds {most}");
    }
    if room.most() != usize::MAX {
        line!(
            "# HELP porten_connection_room_files Files that connections may take up, from the open files limit: a proxied connection takes two."
        );
        line!("# TYPE porten_connection_room_files gauge");
        line!("porten_connection_room_files {}", room.most());
    }
    // Counted as they are taken: listing the files of a proxy with a
    // million connections would hold up the admin port at every scrape.
    line!(
        "# HELP porten_connection_room_used_files Files that connections hold now, of the room for them."
    );
    line!("# TYPE porten_connection_room_used_files gauge");
    line!("porten_connection_room_used_files {}", room.files());
    line!(
        "# HELP porten_connection_room_used_ratio How much of the room for connections is taken, from 0 to 1. The room follows from the open files limit."
    );
    line!("# TYPE porten_connection_room_used_ratio gauge");
    line!("porten_connection_room_used_ratio {:.4}", room.used());
    line!(
        "# HELP porten_connections_refused_total Connections closed on arrival because there was no room for them, or because the last places for TLS handshakes were not for their kind of client."
    );
    line!("# TYPE porten_connections_refused_total counter");
    line!(
        "porten_connections_refused_total {}",
        room.refused.load(Relaxed)
    );
    line!(
        "# HELP porten_requests_refused_total Requests on open HTTP/2 and HTTP/3 connections refused, for their clients to ask again, because there was no room for their upstream."
    );
    line!("# TYPE porten_requests_refused_total counter");
    line!(
        "porten_requests_refused_total {}",
        room.requests_refused.load(Relaxed)
    );
    line!(
        "# HELP porten_banned_connections_closed_total Connections of banned clients that kept coming, closed before their TLS or QUIC handshake."
    );
    line!("# TYPE porten_banned_connections_closed_total counter");
    line!(
        "porten_banned_connections_closed_total {}",
        crate::shut::closed_so_far()
    );
    line!(
        "# HELP porten_idle_connections_closed_total Idle connections closed to make room for new ones, and TLS handshakes given up for the same."
    );
    line!("# TYPE porten_idle_connections_closed_total counter");
    line!(
        "porten_idle_connections_closed_total {}",
        room.made_room.load(Relaxed)
    );
    line!(
        "# HELP porten_lingering_connections Connections that were answered while their client still sent, an upload that was refused for one, and are open until the client has closed or their time is up: closed at once, the client's upload would fail and its answer could be lost."
    );
    line!("# TYPE porten_lingering_connections gauge");
    line!("porten_lingering_connections {}", crate::linger::now());
    line!(
        "# HELP porten_lingered_connections_total Connections that were kept open so after their answer."
    );
    line!("# TYPE porten_lingered_connections_total counter");
    line!(
        "porten_lingered_connections_total {}",
        crate::linger::WAITED_ON.load(Relaxed)
    );
    line!(
        "# HELP porten_lingering_connections_refused_total Connections that were closed at once after such an answer because an eighth of the room for connections was kept open so already."
    );
    line!("# TYPE porten_lingering_connections_refused_total counter");
    line!(
        "porten_lingering_connections_refused_total {}",
        crate::linger::TOO_MANY.load(Relaxed)
    );
    line!(
        "# HELP porten_delayed_requests Requests over a limit that are held before they are told so (\"delay\" of a rate_limit)."
    );
    line!("# TYPE porten_delayed_requests gauge");
    line!("porten_delayed_requests {}", crate::delay::now());
    line!("# HELP porten_delayed_requests_total Requests that were held so.");
    line!("# TYPE porten_delayed_requests_total counter");
    line!(
        "porten_delayed_requests_total {}",
        crate::delay::HELD.load(Relaxed)
    );
    line!(
        "# HELP porten_requests_not_delayed_total Requests over a limit with a delay that were answered at once: as many were held as may be at once (full), more than half of the room for connections was taken (room), or a request of the same client was held (client)."
    );
    line!("# TYPE porten_requests_not_delayed_total counter");
    for (why, count) in crate::delay::WHY.iter().zip(&crate::delay::AT_ONCE) {
        line!(
            "porten_requests_not_delayed_total{{why=\"{why}\"}} {}",
            count.load(Relaxed)
        );
    }
    line!(
        "# HELP porten_tls_handshakes TLS handshakes under way: connections that were accepted and have not finished theirs. Each may take handshake_timeout, and the longest under way are given up when there are too many."
    );
    line!("# TYPE porten_tls_handshakes gauge");
    line!("porten_tls_handshakes {}", crate::limits::handshakes());
    line!(
        "# HELP porten_tls_handshakes_timed_out_total TLS handshakes given up because they were not done within handshake_timeout."
    );
    line!("# TYPE porten_tls_handshakes_timed_out_total counter");
    line!(
        "porten_tls_handshakes_timed_out_total {}",
        crate::limits::LATE.load(Relaxed)
    );

    crate::gate::render(&mut out);
    crate::attack::render(&mut out);

    // An upstream shared by several routes is healthy if all of them say so.
    let mut upstreams: BTreeMap<String, bool> = BTreeMap::new();
    for pool in &runtime.pools {
        for (addr, healthy) in pool.health() {
            *upstreams.entry(addr).or_insert(true) &= healthy;
        }
    }
    line!("# HELP porten_upstream_healthy Whether an upstream passes its health check.");
    line!("# TYPE porten_upstream_healthy gauge");
    for (addr, healthy) in upstreams {
        line!(
            "porten_upstream_healthy{{upstream=\"{}\"}} {}",
            label(&addr),
            u8::from(healthy)
        );
    }

    let certs = certs.report();
    line!(
        "# HELP porten_certificate_ready Whether a host serves its real certificate (0 while an automatic one has not been obtained)."
    );
    line!("# TYPE porten_certificate_ready gauge");
    for (host, ready, _) in &certs {
        line!(
            "porten_certificate_ready{{host=\"{}\"}} {}",
            label(host),
            u8::from(*ready)
        );
    }
    line!(
        "# HELP porten_certificate_expiry_timestamp_seconds When a host's certificate expires, as a Unix time."
    );
    line!("# TYPE porten_certificate_expiry_timestamp_seconds gauge");
    for (host, _, expires) in certs.iter().filter(|(_, ready, _)| *ready) {
        line!(
            "porten_certificate_expiry_timestamp_seconds{{host=\"{}\"}} {expires}",
            label(host)
        );
    }

    line!(
        "# HELP porten_security_events_total Requests that a rate_limit, a ban or a protect finding applied to, by what that led to; counted means count mode."
    );
    line!("# TYPE porten_security_events_total counter");
    for (site, rule, action, count) in crate::security::events() {
        line!(
            "porten_security_events_total{{site=\"{}\",rule=\"{rule}\",action=\"{action}\"}} {count}",
            label(&site)
        );
    }

    line!("# HELP porten_config_reloads_total Config reloads, by outcome.");
    line!("# TYPE porten_config_reloads_total counter");
    for (result, count) in ["ok", "failed"].iter().zip(&RELOADS) {
        line!(
            "porten_config_reloads_total{{result=\"{result}\"}} {}",
            count.load(Relaxed)
        );
    }
    let (requests, other) = crate::logger::dropped();
    line!(
        "# HELP porten_log_lines_dropped_total Lines of the log that were dropped because the log did not take them: standard output or the log file was not written as fast as the lines came, or not at all. Nobody who serves waits for the log."
    );
    line!("# TYPE porten_log_lines_dropped_total counter");
    line!("porten_log_lines_dropped_total{{kind=\"request\"}} {requests}");
    line!("porten_log_lines_dropped_total{{kind=\"other\"}} {other}");
    crate::tunnel::render(&mut out);
    crate::relay::render(&mut out);
    crate::cache::render(&mut out);
    crate::mirror::render(&mut out);
    crate::canary::render(&mut out);
    crate::takeback::render(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_buckets() {
        let stats = SiteStats::default();
        stats.record(200, Duration::from_millis(3));
        stats.record(204, Duration::from_millis(5));
        stats.record(404, Duration::from_millis(40));
        stats.record(502, Duration::from_secs(30));
        stats.record(0, Duration::from_millis(1));
        let classes: Vec<u64> = stats.classes.iter().map(|c| c.load(Relaxed)).collect();
        assert_eq!(classes, [0, 2, 0, 1, 1, 1]);
        let buckets: Vec<u64> = stats.buckets.iter().map(|c| c.load(Relaxed)).collect();
        // 30 s is beyond the last bucket and only shows in +Inf.
        assert_eq!(buckets, [3, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(stats.micros.load(Relaxed), 30_049_000);
        assert_eq!(label("a\"b\\c\n"), "a\\\"b\\\\c\\n");
    }
}
