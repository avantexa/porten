//! The running configuration: an immutable snapshot that is replaced as a
//! whole on reload, so a request never sees half of an old and half of a new
//! config.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use arc_swap::ArcSwap;

use crate::client::Net;
use crate::config::{Config, HostPattern, PortSite};
use crate::metrics::SiteStats;
use crate::router::Router;
use crate::tls::storage::Storage;
use crate::tls::store::CertStore;
use crate::upstream::Pool;

pub struct Runtime {
    /// Kept to compare against the next config on reload.
    pub config: Config,
    pub router: Router,
    pub pools: Vec<Arc<Pool>>,
    /// The sites that are a port, by each port they listen on.
    pub ports: HashMap<u16, Arc<PortAt>>,
    /// And by each UDP port whose datagrams they pass on.
    pub udp: HashMap<u16, Arc<Port>>,
    /// The pages of each site, by its place in the config: read again at
    /// a reload that changes nothing else.
    pub pages: ArcSwap<Vec<Arc<crate::pages::Pages>>>,
}

/// A site that is a port, as connections are passed on through it.
pub struct Port {
    pub site: PortSite,
    /// What it is called in the log and counted by.
    pub name: String,
    pub pool: Arc<Pool>,
    pub stats: Arc<SiteStats>,
    /// Where it ends TLS: what a handshake is done with, made when the
    /// first one is.
    pub acceptor: std::sync::OnceLock<Arc<rustls::ServerConfig>>,
}

/// What listens on a TCP port that is passed on: one site that has it
/// whole, or sites that share it by the names clients ask for.
pub struct PortAt {
    /// What a connection is called before its site is known.
    pub name: String,
    pub whole: Option<Arc<Port>>,
    pub named: Vec<(HostPattern, Arc<Port>)>,
    /// Who begins a connection to it with a PROXY header. That comes
    /// before a name does, so it is said for the port: by any of its sites.
    pub proxy_from: Vec<Net>,
}

impl PortAt {
    /// The site for a name: the one that names it, else the one with the
    /// longest wildcard that covers it.
    pub fn site_for(&self, name: &str) -> Option<Arc<Port>> {
        let exact = |(pattern, _): &&(HostPattern, Arc<Port>)| matches!(pattern, HostPattern::Exact(host) if host == name);
        if let Some((_, port)) = self.named.iter().find(exact) {
            return Some(port.clone());
        }
        let covering = self
            .named
            .iter()
            .filter_map(|(pattern, port)| match pattern {
                HostPattern::Wildcard(suffix) if name.ends_with(suffix.as_str()) => {
                    Some((suffix.len(), port))
                }
                _ => None,
            });
        covering
            .max_by_key(|(len, _)| *len)
            .map(|(_, port)| port.clone())
    }
}

impl Runtime {
    pub async fn build(config: Config, pages: Vec<Arc<crate::pages::Pages>>) -> Runtime {
        let (router, mut pools) = Router::new(&config).await;
        // The cache is one for all sites, and as large as the config that
        // is running says.
        if config.sites.iter().any(|site| !site.caches.is_empty()) {
            crate::cache::sized(config.global.cache_size);
        }
        let mut ports: HashMap<u16, PortAt> = HashMap::new();
        let mut udp = HashMap::new();
        for site in &config.ports {
            let pool = Arc::new(Pool::new(&site.proxy, &[], None).await);
            pools.push(pool.clone());
            let name = site.name();
            let port = Arc::new(Port {
                site: site.clone(),
                stats: crate::metrics::site(&name),
                name,
                pool,
                acceptor: std::sync::OnceLock::new(),
            });
            for (_, at, host) in site.listens.iter().filter(|(udp, ..)| !udp) {
                let there = ports.entry(*at).or_insert_with(|| PortAt {
                    name: format!("tcp://:{at}"),
                    whole: None,
                    named: Vec::new(),
                    proxy_from: Vec::new(),
                });
                match host {
                    Some(host) => there.named.push((host.clone(), port.clone())),
                    None => there.whole = Some(port.clone()),
                }
                for net in &site.proxy_from {
                    if !there.proxy_from.contains(net) {
                        there.proxy_from.push(*net);
                    }
                }
            }
            for at in &site.udp_ports {
                udp.insert(*at, port.clone());
            }
        }
        Runtime {
            config,
            router,
            pools,
            ports: (ports.into_iter())
                .map(|(at, there)| (at, Arc::new(there)))
                .collect(),
            udp,
            pages: ArcSwap::from_pointee(pages),
        }
    }
}

pub struct State {
    pub runtime: ArcSwap<Runtime>,
    pub certs: Arc<CertStore>,
    pub storage: Arc<dyn Storage>,
    /// Wakes the ACME task when the set of hosts may have changed.
    pub acme_wake: tokio::sync::Notify,
    /// Set once shutdown has begun.
    pub draining: AtomicBool,
    /// With `replicas`: whether this replica has heard what the others had
    /// to tell it when it started. Until then it is not ready for requests,
    /// which it would count, and let past bans, as if it were alone.
    pub caught_up: std::sync::OnceLock<Arc<AtomicBool>>,
    /// The text of the config that is running.
    pub source: std::sync::Mutex<String>,
}

impl State {
    pub fn new(runtime: Runtime, certs: Arc<CertStore>, storage: Arc<dyn Storage>) -> Arc<State> {
        Arc::new(State {
            runtime: ArcSwap::from_pointee(runtime),
            certs,
            storage,
            acme_wake: tokio::sync::Notify::new(),
            draining: AtomicBool::new(false),
            caught_up: std::sync::OnceLock::new(),
            source: std::sync::Mutex::new(String::new()),
        })
    }
}
