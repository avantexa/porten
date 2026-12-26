//! Traffic splitting: a share of a route's clients is answered by other
//! upstreams than the rest, the canary. For trying a new version on a few
//! before all get it, and for switching from one set of upstreams to
//! another without touching the first.
//!
//! Who is the canary's is decided by the client's address, not request by
//! request: a page and what it loads come from one version, and a client
//! that was the canary's stays so while the share grows. The address is
//! hashed with the route, without a key, so that every replica decides
//! the same and a client is not the canary's on every route at once.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use porten_base::http::RequestHeader;

use crate::upstream::Pool;

/// How many requests of a route went where.
#[derive(Default)]
pub struct Counted {
    pub stable: AtomicU64,
    pub canary: AtomicU64,
    /// The canary's, answered by the others because none of the canary's
    /// upstreams was up.
    pub fell_back: AtomicU64,
}

/// A route's site, its path as the metrics name it, and its counts.
type Named = (String, String, Arc<Counted>);

static COUNTED: Mutex<BTreeMap<String, Named>> = Mutex::new(BTreeMap::new());

/// The counts of a route, kept by `key` (`site|path|conditions`), which a
/// reload carries over. Those of routes that no config has any more are
/// forgotten. `site` and `route` are what the metrics call it: they are not
/// read out of the key, which has a route's pattern in it, with whatever a
/// pattern may hold.
pub fn counted(key: &str, site: &str, route: &str) -> Arc<Counted> {
    let mut all = COUNTED.lock().unwrap_or_else(|e| e.into_inner());
    all.retain(|name, (.., counted)| name == key || Arc::strong_count(counted) > 1);
    let (.., counted) = all
        .entry(key.to_string())
        .or_insert_with(|| (site.to_string(), route.to_string(), Arc::default()));
    counted.clone()
}

/// Every route that splits its clients, with its counts, for the metrics.
pub fn all() -> Vec<Named> {
    let all = COUNTED.lock().unwrap_or_else(|e| e.into_inner());
    all.values().cloned().collect()
}

/// Of this many clients, `share` are the canary's.
const OUT_OF: u64 = 10_000;

pub struct Canary {
    /// The canary's upstreams, with everything the route says of its own.
    pub pool: Arc<Pool>,
    /// How many clients of `OUT_OF` are the canary's.
    share: u64,
    /// A header and its value by which a request asks for the canary,
    /// whoever sends it.
    header: Option<(http::HeaderName, String)>,
    /// What is hashed with a client's address: the site and the route.
    scope: String,
    counted: Arc<Counted>,
}

impl Canary {
    pub fn new(
        pool: Arc<Pool>,
        percent: u32,
        header: Option<(http::HeaderName, String)>,
        key: &str,
        site: &str,
        route: &str,
    ) -> Canary {
        Canary {
            pool,
            share: u64::from(percent) * OUT_OF / 100,
            header,
            scope: key.to_string(),
            counted: counted(key, site, route),
        }
    }

    /// Where a client's address falls among `OUT_OF`. The same on every
    /// replica and after every restart: the hash is one that no later
    /// version of anything computes differently. What it is made over is
    /// the route as the config names it, so a route that is written
    /// otherwise deals its clients anew.
    fn place(&self, client: IpAddr) -> u64 {
        let mut hashed = ring::digest::Context::new(&ring::digest::SHA256);
        hashed.update(self.scope.as_bytes());
        hashed.update(&[0]);
        match client {
            IpAddr::V4(ip) => hashed.update(&ip.octets()),
            IpAddr::V6(ip) => hashed.update(&ip.octets()),
        }
        let hashed = hashed.finish();
        let first: [u8; 8] = hashed.as_ref()[..8].try_into().unwrap_or_default();
        u64::from_be_bytes(first) % OUT_OF
    }

    /// Whether a request is the canary's: it asks for it by the header,
    /// or its client is of the canary's share. A client that was is still
    /// when the share grows.
    fn takes(&self, request: &RequestHeader, client: Option<IpAddr>) -> bool {
        let asks = self.header.as_ref().is_some_and(|(name, value)| {
            let mut said = request.headers.get_all(name).iter();
            said.any(|said| said.as_bytes() == value.as_bytes())
        });
        // All of them is all of them, also a request that nobody can say
        // where it is from.
        let everybody = self.share >= OUT_OF;
        asks || everybody || client.is_some_and(|client| self.place(client) < self.share)
    }

    /// The upstreams that answer a request: the canary's or `stable`, and
    /// whether it is the canary's. A request of the canary's goes to the
    /// others while none of the canary's upstreams is up: a new version
    /// that fell over is not an error for the clients it was tried on.
    pub fn arm<'a>(
        &'a self,
        stable: &'a Arc<Pool>,
        request: &RequestHeader,
        client: Option<IpAddr>,
    ) -> (&'a Arc<Pool>, bool) {
        if !self.takes(request, client) {
            self.counted.stable.fetch_add(1, Relaxed);
            return (stable, false);
        }
        if !self.pool.any_up() {
            self.counted.fell_back.fetch_add(1, Relaxed);
            return (stable, false);
        }
        self.counted.canary.fetch_add(1, Relaxed);
        (&self.pool, true)
    }
}

/// The canaries' part of `/metrics`.
pub fn render(out: &mut String) {
    use std::fmt::Write;
    let all = all();
    if all.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "# HELP porten_canary_requests_total Requests on routes with a canary, by who answered: the canary's upstreams (canary), the others (stable), or the others in place of the canary's because none of those was up (fallback)."
    );
    let _ = writeln!(out, "# TYPE porten_canary_requests_total counter");
    for (site, route, counted) in all {
        let (site, route) = (crate::metrics::label(&site), crate::metrics::label(&route));
        for (arm, count) in [
            ("canary", &counted.canary),
            ("stable", &counted.stable),
            ("fallback", &counted.fell_back),
        ] {
            let _ = writeln!(
                out,
                "porten_canary_requests_total{{site=\"{site}\",route=\"{route}\",arm=\"{arm}\"}} {}",
                count.load(Relaxed)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// A route by a pattern is named by it, and a pattern may hold a bar,
    /// a quote or a backslash: the metrics have it whole, and escaped.
    #[test]
    fn a_route_by_a_pattern_is_named_whole_in_the_metrics() {
        let route = r#"~^/(a|b)\.x"$"#;
        let _kept = counted(&format!("named.test|{route}|-"), "named.test", route);
        let mut out = String::new();
        render(&mut out);
        let line = r#"porten_canary_requests_total{site="named.test",route="~^/(a|b)\\.x\"$",arm="canary"} 0"#;
        assert!(out.lines().any(|has| has == line), "{line}\n{out}");
    }

    async fn canary(percent: u32, header: Option<(&str, &str)>, route: &str) -> Canary {
        let config = crate::config::Config::parse(":80 {\n reverse_proxy 10.0.0.9:80\n}").unwrap();
        let crate::config::Handler::Proxy(proxy) = &config.sites[0].routes[0].handler else {
            panic!()
        };
        let pool = Arc::new(Pool::new(proxy, &[], None).await);
        let header = header.map(|(name, value)| (name.parse().unwrap(), value.to_string()));
        Canary::new(pool, percent, header, route, "a.test", route)
    }

    fn request(headers: &[(&'static str, &str)]) -> RequestHeader {
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        for (name, value) in headers {
            request.append_header(*name, *value).unwrap();
        }
        request
    }

    fn client(n: u32) -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::from(0xC633_6400 + n)))
    }

    #[tokio::test]
    async fn a_client_is_the_canarys_or_not_and_stays_so_as_the_share_grows() {
        let plain = request(&[]);
        let ten = canary(10, None, "a|/*|").await;
        let fifty = canary(50, None, "a|/*|").await;
        let mut of_ten = 0;
        let mut of_fifty = 0;
        for n in 0..4000 {
            let was = ten.takes(&plain, client(n));
            assert_eq!(ten.takes(&plain, client(n)), was);
            let is = fifty.takes(&plain, client(n));
            assert!(
                is || !was,
                "client {n} was the canary's at 10% and is not at 50%"
            );
            of_ten += u32::from(was);
            of_fifty += u32::from(is);
        }
        assert!((320..=480).contains(&of_ten), "{of_ten}");
        assert!((1850..=2150).contains(&of_fifty), "{of_fifty}");
        // Another route splits its clients another way.
        let other = canary(10, None, "a|/api/*|").await;
        let both = |n: &u32| ten.takes(&plain, client(*n)) && other.takes(&plain, client(*n));
        assert!((0..4000).filter(both).count() < 100);
        // None, all, and a request from nowhere.
        let none = canary(0, Some(("x-canary", "yes")), "a|/*|").await;
        let all = canary(100, None, "a|/*|").await;
        assert!((0..500).all(|n| !none.takes(&plain, client(n))));
        assert!((0..500).all(|n| all.takes(&plain, client(n))));
        assert!(all.takes(&plain, None) && !fifty.takes(&plain, None));
    }

    #[tokio::test]
    async fn a_request_asks_for_the_canary_by_the_header_and_its_value() {
        let asked = canary(0, Some(("x-canary", "yes")), "a|/*|").await;
        assert!(asked.takes(&request(&[("X-Canary", "yes")]), client(1)));
        assert!(asked.takes(&request(&[("X-Canary", "yes")]), None));
        // One of several lines of it.
        let two = request(&[("X-Canary", "no"), ("X-Canary", "yes")]);
        assert!(asked.takes(&two, client(1)));
        for said in ["no", "YES", "yes, no", "yess"] {
            assert!(
                !asked.takes(&request(&[("X-Canary", said)]), client(1)),
                "{said:?}"
            );
        }
        assert!(!asked.takes(&request(&[("X-Other", "yes")]), client(1)));
    }
}
