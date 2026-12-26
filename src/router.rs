//! Finds the site and route for a request: by listening port, then host
//! (exact names before wildcards), then the most specific path.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::access::Access;
use http::request::Parts;

use crate::config::{
    Cache, Config, Handler, HostPattern, Matcher, Plugged, Rewrite, UnderAttack, When,
};
use crate::fastcgi::Php;
use crate::files::Files;
use crate::headers::Edits;
use crate::metrics::{self, SiteStats};
use crate::path::Reading;
use crate::security::Security;
use crate::upstream::Pool;

pub enum Target {
    Php(Php),
    Proxy(Arc<Pool>),
    Files(Files),
    /// Where to send the client, and the status to do it with.
    Redirect(crate::config::Template, u16),
}

pub struct Route {
    pub matcher: Matcher,
    when: When,
    pub target: Target,
    /// What the route is for, as its site tells it from its other
    /// routes: the path and what else has to hold. The same after a
    /// reload that leaves the route as it is, wherever it then stands
    /// among the others.
    pub id: Arc<str>,
}

pub struct Site {
    /// Its place among the sites of the config: where its pages are.
    pub index: usize,
    /// Most specific first.
    routes: Vec<Route>,
    /// Compress responses for clients that accept it.
    pub compress: bool,
    /// Served over TLS 1.3 alone.
    pub tls13_only: bool,
    /// Paths whose answers from upstreams are kept, most specific first.
    caches: Vec<Cache>,
    pub stats: Arc<SiteStats>,
    /// The name that it is counted by.
    pub name: Arc<str>,
    pub access: Access,
    /// Upstreams that are sent copies of requests.
    mirrors: Vec<Arc<crate::mirror::Mirror>>,
    rewrites: Vec<Rewrite>,
    plugins: Vec<Plugged>,
    /// Requests that have no line in the log.
    quiet: Vec<crate::config::Quiet>,
    pub security: Security,
    /// Whether the site is asked more than it can answer, and whether
    /// this block of it goes by that.
    pub attack: Arc<crate::attack::Attack>,
    pub under_attack: UnderAttack,
    /// Whether it gives browsers a task then: not where it has no address
    /// over TLS, as a pass is a cookie that only such a site can keep to
    /// itself.
    pub tasks: bool,
    /// Whether anything here is for some paths of the site and not others.
    by_path: bool,
}

impl Site {
    /// The path and query to serve instead of the ones asked for, if a
    /// rewrite covers the path. The most specific rule wins and is applied
    /// once.
    pub fn rewritten(&self, req: &Parts, values: &dyn crate::config::Values) -> Option<String> {
        self.rewrites.iter().find_map(|r| r.apply(req, values))
    }

    /// What `cache` says for the request, where its path is one whose
    /// answers are kept. By the path as it stands, which is the one an
    /// answer is kept under.
    pub fn cache(&self, req: &Parts) -> Option<&Cache> {
        let reading = Reading::Plain(req.uri.path());
        (self.caches.iter()).find(|c| c.matcher.reads(reading) && c.when.matches(req))
    }

    /// Whether the request has no line in the log, with its path read one
    /// way.
    pub fn quiet(&self, req: &Parts, reading: Reading) -> bool {
        (self.quiet.iter()).any(|q| q.matcher.reads(reading) && q.when.matches(req))
    }

    /// Which rewrite covers the request, with its path read one way.
    pub fn rewrite(&self, req: &Parts, reading: Reading) -> Option<usize> {
        self.rewrites.iter().position(|r| r.covers(req, reading))
    }

    /// The handlers from plugins that this request passes, in order,
    /// starting with number `from`. A handler may change the request, so
    /// the next one is looked up after it has run.
    pub fn plugin(&self, from: usize, req: &Parts, reading: Reading) -> Option<(usize, &Plugged)> {
        self.plugins
            .iter()
            .enumerate()
            .skip(from)
            .find(|(_, p)| p.matcher.reads(reading) && p.when.matches(req))
    }

    /// The mirrors that are sent a copy of the request, by its path as it
    /// stands.
    pub fn mirrors<'a>(
        &'a self,
        req: &'a Parts,
    ) -> impl Iterator<Item = &'a Arc<crate::mirror::Mirror>> {
        let reading = Reading::Plain(req.uri.path());
        (self.mirrors.iter()).filter(move |m| m.matcher.reads(reading) && m.when.matches(req))
    }

    /// Which route the request takes, with its path read one way.
    pub fn route(&self, req: &Parts, reading: Reading) -> Option<(usize, &Route)> {
        self.routes
            .iter()
            .enumerate()
            .find(|(_, r)| r.matcher.reads(reading) && r.when.matches(req))
    }

    /// Whether anything about the site goes by the path of a request. Where
    /// nothing does, how a path may be read does not matter.
    pub fn goes_by_path(&self) -> bool {
        self.by_path
    }
}

#[derive(Default)]
struct Hosts {
    exact: HashMap<String, Arc<Site>>,
    /// Suffixes such as `.example.com`, longest first.
    wildcard: Vec<(String, Arc<Site>)>,
    any: Option<Arc<Site>>,
}

impl Hosts {
    fn find(&self, host: &str) -> Option<&Arc<Site>> {
        self.exact
            .get(host)
            .or_else(|| {
                self.wildcard
                    .iter()
                    .find(|(suffix, _)| {
                        host.len() > suffix.len() && host.ends_with(suffix.as_str())
                    })
                    .map(|(_, site)| site)
            })
            .or(self.any.as_ref())
    }
}

pub enum Lookup {
    Site(Arc<Site>),
    /// The host is only served over HTTPS; send the client there.
    RedirectHttps {
        port: u16,
    },
    NotFound,
}

pub struct Router {
    ports: HashMap<u16, Hosts>,
    tls_ports: HashSet<u16>,
    http_port: u16,
    https_port: u16,
    https_redirect_port: u16,
    /// Whether any site asks clients for certificates.
    pub asks_certs: bool,
}

/// What a site is called: after its first address, "example.com", or
/// ":8080" for a site that answers on a port for any host.
pub fn site_name(site: &crate::config::Site) -> String {
    match &site.addresses[0] {
        a if a.host == HostPattern::Any => format!(":{}", a.port),
        a => a.host.to_string(),
    }
}

impl Router {
    pub async fn new(config: &Config) -> (Router, Vec<Arc<Pool>>) {
        crate::placeholders::note(config);
        let mut ports: HashMap<u16, Hosts> = HashMap::new();
        let mut tls_ports = HashSet::new();
        let mut pools = Vec::new();
        // What each block says of its site being under attack.
        let mut under_attack_said = Vec::new();

        for (index, site) in config.sites.iter().enumerate() {
            // Responses of a site that is also served over HTTP/3 say so,
            // which is how clients find out.
            let mut site = site.clone();
            // Not where the site asks clients for certificates: those are
            // shown on connections that Pingora accepts, and HTTP/3 is not
            // among them.
            if config.global.http3
                && site.client_certs.is_empty()
                && site.addresses.iter().any(|a| a.tls.is_some())
            {
                let (name, value) = crate::http3::alt_svc(config.global.https_redirect_port);
                site.headers.insert(
                    0,
                    crate::config::HeaderOp {
                        name: name.to_string(),
                        value: value.to_str().ok().map(crate::config::Template::text),
                    },
                );
            }
            let site = &site;
            let name = site_name(site);
            let mut routes = Vec::new();
            for r in &site.routes {
                let target = match &r.handler {
                    Handler::Proxy(p) => {
                        // What the route is called where things are kept
                        // by its name, so that a reload carries them over.
                        let path = r.matcher.named();
                        // The cookie of `sticky` is for the paths of the
                        // route. A prefix is kept as `/api/` and covers
                        // `/api` as well, which a cookie for `/api` does.
                        // A browser sends a cookie for `/app` with `/app`
                        // and `/app/x`, and not with `/apple`, which
                        // `/app*` covers as well: such a prefix is cut
                        // back to its last slash.
                        // A pattern can match anywhere in a site.
                        let cookie_path = match &r.matcher {
                            Matcher::Any | Matcher::Regex(_) => "/",
                            Matcher::Exact(path) => path.as_str(),
                            Matcher::Prefix(path) => match path.rfind('/') {
                                Some(at) if at > 0 => &path[..at],
                                _ => "/",
                            },
                        };
                        // The upstreams of an arm of the route, with the
                        // limit on them and the cookie for them: `arm` is
                        // empty for the route's own, and tells the
                        // canary's from them.
                        let pool_of = async |p: &crate::config::ProxyRoute, arm: &str| {
                            let gate = p.limit.map(|limit| {
                                let gated = format!("{name}|{path}{arm}|{:?}", r.when);
                                crate::gate::of(&gated, &name, &format!("{path}{arm}"), limit)
                            });
                            let mut pool = Pool::new(p, &site.headers, gate).await;
                            if let Some(cookie) = &p.sticky {
                                let scope = format!("{path}{arm}|{:?}", r.when);
                                let sticky =
                                    crate::sticky::Sticky::new(cookie, &name, cookie_path, &scope);
                                pool.stick(sticky);
                            }
                            pool
                        };
                        let mut pool = pool_of(p, "").await;
                        if let Some(canary) = &p.canary {
                            let mut theirs = p.clone();
                            theirs.weights = vec![1; canary.upstreams.len()];
                            theirs.upstreams = canary.upstreams.clone();
                            theirs.canary = None;
                            // The route's mirrors are the same whoever
                            // answers, with one limit on the copies.
                            theirs.mirrors = Vec::new();
                            let mut theirs = pool_of(&theirs, " (canary)").await;
                            theirs.mirrors = pool.mirrors.clone();
                            let theirs = Arc::new(theirs);
                            pools.push(theirs.clone());
                            pool.split(crate::canary::Canary::new(
                                theirs,
                                canary.percent,
                                canary.header.clone(),
                                &format!("{name}|{path}|{:?}", r.when),
                                &name,
                                &path,
                            ));
                        }
                        let pool = Arc::new(pool);
                        pools.push(pool.clone());
                        Target::Proxy(pool)
                    }
                    Handler::Php(p) => Target::Php(Php {
                        address: p.address.clone(),
                        timeout: std::time::Duration::from_secs(p.timeout),
                        max_body: p.max_body,
                        env: p.env.clone(),
                        files: Files {
                            root: p.root.clone(),
                            headers: Edits::new(&[&site.headers]),
                            browse: false,
                            fallback: None,
                            precompressed: false,
                        },
                    }),
                    Handler::Files(f) => Target::Files(Files {
                        root: f.root.clone(),
                        headers: Edits::new(&[&site.headers]),
                        browse: f.browse,
                        fallback: f.fallback.clone(),
                        precompressed: f.precompressed,
                    }),
                    Handler::Redirect(r) => Target::Redirect(r.to.clone(), r.code),
                };
                routes.push(Route {
                    id: format!("{:?}|{:?}", r.matcher, r.when).into(),
                    matcher: r.matcher.clone(),
                    when: r.when.clone(),
                    target,
                });
            }
            // A pass is a cookie that only a site over TLS can keep to
            // itself, so without it a site under attack has only its
            // limits for that time, if any; and a site without a queue is
            // never found to be under attack, so nobody needs a pass for
            // it.
            let tls = site.addresses.iter().any(|a| a.tls.is_some());
            let limits = site.rate_limits.iter().any(|rule| rule.attack);
            let queue = (site.routes.iter())
                .any(|r| matches!(&r.handler, Handler::Proxy(p) if p.limit.is_some()));
            let under_attack = match site.under_attack {
                _ if !tls && !limits => UnderAttack::Off,
                UnderAttack::Auto if !queue => UnderAttack::Off,
                said => said,
            };
            let tasks = tls && under_attack != UnderAttack::Off;
            let attack = crate::attack::of(&name);
            under_attack_said.push((attack.clone(), under_attack));
            let rt = Arc::new(Site {
                index,
                routes,
                compress: site.compress,
                tls13_only: site.tls13_only,
                caches: site.caches.clone(),
                access: Access::new(site),
                mirrors: (site.mirrors.iter())
                    .map(|rule| Arc::new(crate::mirror::Mirror::new(rule)))
                    .collect(),
                rewrites: site.rewrites.clone(),
                plugins: site.plugins.clone(),
                quiet: site.quiet.clone(),
                security: Security::new(&name, site),
                attack,
                under_attack,
                tasks,
                stats: metrics::site(&name),
                name: name.as_str().into(),
                by_path: site.matchers().any(|matcher| *matcher != Matcher::Any),
            });
            for (directive, path) in site.written_otherwise() {
                log::warn!(
                    "{name}: {directive} line for {path} is for that path as it is written, with its \
                     capitals or the slash at its end: the same path in lower case, or without \
                     that slash, is not taken for it, as it is by allow, deny, basic_auth, \
                     client_cert, forward_auth and rate_limit"
                );
            }
            for addr in &site.addresses {
                if addr.tls.is_some() {
                    tls_ports.insert(addr.port);
                }
                let hosts = ports.entry(addr.port).or_default();
                match &addr.host {
                    HostPattern::Any => hosts.any = Some(rt.clone()),
                    HostPattern::Exact(h) => {
                        hosts.exact.insert(h.clone(), rt.clone());
                    }
                    HostPattern::Wildcard(s) => hosts.wildcard.push((s.clone(), rt.clone())),
                }
            }
        }
        for hosts in ports.values_mut() {
            hosts
                .wildcard
                .sort_by_key(|(s, _)| std::cmp::Reverse(s.len()));
        }
        crate::attack::loaded(&under_attack_said);
        let router = Router {
            ports,
            tls_ports,
            http_port: config.global.http_port,
            https_port: config.global.https_port,
            https_redirect_port: config.global.https_redirect_port,
            asks_certs: config.sites.iter().any(|s| !s.client_certs.is_empty()),
        };
        (router, pools)
    }

    pub fn is_tls(&self, port: u16) -> bool {
        self.tls_ports.contains(&port)
    }

    /// `host` must be lowercase and without a port.
    pub fn lookup(&self, port: u16, host: &str) -> Lookup {
        if let Some(site) = self.ports.get(&port).and_then(|h| h.find(host)) {
            return Lookup::Site(site.clone());
        }
        if port == self.http_port
            && self.is_tls(self.https_port)
            && self
                .ports
                .get(&self.https_port)
                .is_some_and(|h| h.find(host).is_some())
        {
            return Lookup::RedirectHttps {
                port: self.https_redirect_port,
            };
        }
        Lookup::NotFound
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(path: &str) -> Parts {
        http::Request::get(path).body(()).unwrap().into_parts().0
    }

    async fn router(src: &str) -> Router {
        Router::new(&Config::parse(src).unwrap()).await.0
    }

    fn files(l: Lookup, path: &str) -> String {
        let Lookup::Site(site) = l else {
            panic!("expected a site")
        };
        let request = request(path);
        let route = site.route(&request, Reading::Plain(path));
        match &route.expect("a route").1.target {
            Target::Files(files) => files.root.display().to_string(),
            Target::Proxy(_) => "proxy".into(),
            Target::Php(php) => php.address.to_string(),
            Target::Redirect(to, _) => to.source().to_string(),
        }
    }

    #[tokio::test]
    async fn host_and_path_matching() {
        let r = router(
            "http://a.com {\n file_server {\n  root /a\n }\n file_server /docs/* {\n  root /docs\n }\n}\n\
             http://*.a.com {\n file_server {\n  root /wild\n }\n}\n\
             http://*.b.a.com {\n file_server {\n  root /deep\n }\n}\n\
             :8080 {\n file_server /only/* {\n  root /any\n }\n}\n",
        )
        .await;
        assert_eq!(files(r.lookup(80, "a.com"), "/"), "/a");
        assert_eq!(files(r.lookup(80, "a.com"), "/docs/x"), "/docs");
        assert_eq!(files(r.lookup(80, "x.a.com"), "/"), "/wild");
        assert_eq!(files(r.lookup(80, "x.b.a.com"), "/"), "/deep");
        assert_eq!(files(r.lookup(8080, "whatever"), "/only/x"), "/any");
        assert!(matches!(r.lookup(80, "other.com"), Lookup::NotFound));
        assert!(matches!(r.lookup(80, ".a.com"), Lookup::NotFound));
        let Lookup::Site(site) = r.lookup(8080, "whatever") else {
            panic!()
        };
        let elsewhere = request("/elsewhere");
        assert!(
            site.route(&elsewhere, Reading::Plain("/elsewhere"))
                .is_none()
        );
    }

    #[tokio::test]
    async fn https_redirect() {
        let r =
            router("a.com {\n tls internal\n file_server\n}\nhttp://b.com {\n file_server\n}\n")
                .await;
        assert!(matches!(
            r.lookup(80, "a.com"),
            Lookup::RedirectHttps { port: 443 }
        ));
        assert!(matches!(r.lookup(443, "a.com"), Lookup::Site(_)));
        assert!(matches!(r.lookup(80, "b.com"), Lookup::Site(_)));
        assert!(matches!(r.lookup(443, "b.com"), Lookup::NotFound));
        assert!(r.is_tls(443) && !r.is_tls(80));
    }

    #[tokio::test]
    async fn https_redirect_port() {
        // Listening on 8443, but clients reach it as 443.
        let r = router(
            "{\n http_port 8080\n https_port 8443\n https_redirect_port 443\n}\na.com {\n tls internal\n file_server\n}\n",
        )
        .await;
        assert!(matches!(
            r.lookup(8080, "a.com"),
            Lookup::RedirectHttps { port: 443 }
        ));
        assert!(matches!(r.lookup(8443, "a.com"), Lookup::Site(_)));
    }
}
