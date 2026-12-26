//! Sites from Kubernetes Ingress resources.
//!
//! The Ingresses of one class are turned into the text of sites, as they
//! could have been written in the Proxyfile, and that text is read after
//! the Proxyfile itself. What an Ingress asks for is therefore checked by
//! the same code as a hand-written site, and `GET /config` shows what the
//! cluster's Ingresses became.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::hash::{Hash, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

use crate::config::{Config, HostPattern, Ingress};
use crate::kube::{Api, unreachable};
use crate::provider::{ConfigProvider, FileProvider};

/// The Ingresses of a part of the cluster: all of it, or `/namespaces/<ns>`.
fn ingresses_in(part: &str) -> String {
    format!("/apis/networking.k8s.io/v1{part}/ingresses")
}

fn services_in(part: &str) -> String {
    format!("/api/v1{part}/services")
}

/// EndpointSlices: the pods behind each Service.
fn slices_in(part: &str) -> String {
    format!("/apis/discovery.k8s.io/v1{part}/endpointslices")
}

/// The parts of the cluster that these namespaces are; all of it if there
/// are none.
fn parts(namespaces: &[String]) -> Vec<String> {
    match namespaces {
        [] => vec![String::new()],
        namespaces => namespaces
            .iter()
            .map(|namespace| format!("/namespaces/{namespace}"))
            .collect(),
    }
}
/// How often the Services and Secrets that sites were made from are looked
/// at again. Ingresses are watched and need no such thing.
const LOOK_AGAIN: Duration = Duration::from_secs(30);
/// How long a watch is left open before it is begun again.
const WATCH: Duration = Duration::from_secs(300);
/// Changes come in bursts: an Ingress and the next one a moment later.
const SETTLE: Duration = Duration::from_millis(300);
const HEADING: &str = "\n# Sites made from Ingress and Gateway resources. They are not in the file, and change\n# with the cluster.\n";

/// A namespace and a name.
pub(crate) type Named = (String, String);

/// Where a site's certificate comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Tls {
    /// Obtained by the proxy, as for a site in the Proxyfile.
    Automatic,
    /// A Secret of type `kubernetes.io/tls`.
    Secret(Named),
}

/// What the cluster asks for on a port that speaks no HTTP.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PortWanted {
    /// What is done with TLS, where the address has a name.
    pub tls: Option<PortTls>,
    /// The upstreams, as a `reverse_proxy` line has them. None: nothing is
    /// served there for now.
    pub upstreams: String,
    /// What it was made from, such as `TCPRoute shop/db`.
    pub from: BTreeSet<String>,
}

/// What a port with a name does with the TLS of its connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PortTls {
    Passthrough,
    Ended(Tls),
}

/// What the cluster asks for under one host.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Site {
    /// `None` is plain HTTP.
    pub tls: Option<Tls>,
    /// Upstreams by matcher, such as `/api/*` or the name of one of
    /// `named`; the empty matcher covers everything else.
    pub routes: BTreeMap<String, String>,
    /// Matchers on more than the path, by name such as `@route1`, each with
    /// its conditions as they are written in a site.
    pub named: BTreeMap<String, Vec<String>>,
    /// Where copies of the requests of a route go, by its matcher.
    pub mirrors: BTreeMap<String, Vec<Mirrored>>,
    /// How long the upstream of a route may say nothing, by its matcher,
    /// where that is not the default.
    pub timeouts: BTreeMap<String, u64>,
    /// The `import` lines of the site: of the snippet that every site
    /// from an Ingress has, and of the one its Ingresses asked for.
    pub imports: Vec<String>,
    /// What it was made from, such as `Ingress shop/web`.
    pub from: BTreeSet<String>,
    /// The namespace whose host this is: that of the oldest Ingress or
    /// Gateway that serves something under it. A host is one tenant's, and
    /// another namespace does not add a path or a certificate to it.
    pub owner: Option<String>,
}

/// Copies of the requests of a route, for its mirror.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mirrored {
    /// The upstreams, as a `mirror` lists them.
    pub upstreams: String,
    /// The share of requests copied, where that is not all of them.
    pub percent: Option<String>,
}

impl Site {
    /// Whether something in `namespace` may add to the site, which it then
    /// belongs to if it was nobody's.
    pub(crate) fn takes(&mut self, namespace: &str) -> bool {
        self.owner.get_or_insert_with(|| namespace.to_string()) == namespace
    }
}

/// Whether `name` can be the name of an object in the cluster: what the
/// API server takes for one (a DNS subdomain). A name is put in the path of
/// a request to the API and in the name of a file, and one from a Gateway
/// has not been held to this by the cluster.
pub(crate) fn object_name(name: &str) -> bool {
    let plain = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    let (first, last) = (name.as_bytes().first(), name.as_bytes().last());
    name.len() <= 253
        && first.is_some_and(|c| plain(*c))
        && last.is_some_and(|c| plain(*c))
        && name.bytes().all(|c| plain(c) || c == b'-' || c == b'.')
}

/// The sites that the cluster asks for, by host; the empty host is the site
/// for requests to any other.
#[derive(Debug, Default)]
pub(crate) struct Wanted {
    pub sites: BTreeMap<String, Site>,
    /// The sites that are a port, by their address as a Proxyfile has it:
    /// `tcp://:5432`, `udp://:53`, `tcp://mqtt.example.com:8883`.
    pub ports: BTreeMap<String, PortWanted>,
    pub services: BTreeSet<Named>,
    /// What was left out, and why.
    pub notes: Vec<String>,
}

pub(crate) fn text<'a>(value: &'a Value, path: &[&str]) -> &'a str {
    path.iter()
        .fold(value, |value, key| &value[*key])
        .as_str()
        .unwrap_or("")
}

fn class_of(ingress: &Value) -> &str {
    match text(ingress, &["spec", "ingressClassName"]) {
        "" => text(
            ingress,
            &["metadata", "annotations", "kubernetes.io/ingress.class"],
        ),
        class => class,
    }
}

/// A host as a site address can hold it: a DNS name, or one under `*.`.
pub(crate) fn valid_host(host: &str) -> bool {
    let name = host.strip_prefix("*.").unwrap_or(host);
    !name.is_empty()
        && host.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

/// The matcher for a path of an Ingress, or `None` for a path that cannot
/// be written in a config. What an Ingress says ends up in the config's
/// text, so nothing with a meaning there may pass.
pub(crate) fn matcher(path: &str, kind: &str) -> Option<String> {
    let plain = path.starts_with('/')
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._~%+:@=,;!&-".contains(c));
    if !plain {
        return None;
    }
    Some(match (kind, path.trim_end_matches('/')) {
        ("Exact", _) => path.to_string(),
        // Everything under the root is everything.
        (_, "") => String::new(),
        // `/api/*` also covers `/api` itself, as a Prefix path does.
        (_, bare) => format!("{bare}/*"),
    })
}

/// What the cluster says about a Service.
#[derive(Debug, Default, Clone)]
pub(crate) struct Service {
    /// The name it stands for, if it is of the kind that only does that.
    pub external: Option<String>,
    /// Its ports, by name; a port may have none.
    pub ports: Vec<(String, u16)>,
    /// The ports behind which HTTP/2 is spoken without TLS, as the
    /// Service says of them (`appProtocol: kubernetes.io/h2c`).
    pub h2c: BTreeSet<u16>,
    /// The pods that are ready behind each port, by the port's name, as
    /// addresses with the port the pod itself listens on.
    pub pods: BTreeMap<String, BTreeSet<String>>,
}

/// The Services of the cluster.
pub(crate) type Services = BTreeMap<Named, Service>;

fn services(list: &Value) -> Services {
    let mut out = Services::new();
    for service in list["items"].as_array().into_iter().flatten() {
        let named = (
            text(service, &["metadata", "namespace"]).to_string(),
            text(service, &["metadata", "name"]).to_string(),
        );
        let external = (text(service, &["spec", "type"]) == "ExternalName")
            .then(|| text(service, &["spec", "externalName"]).to_string());
        let listed = || service["spec"]["ports"].as_array().into_iter().flatten();
        let number = |port: &Value| u16::try_from(port["port"].as_u64()?).ok();
        let ports = listed()
            .filter_map(|port| Some((text(port, &["name"]).to_string(), number(port)?)))
            .collect();
        let h2c = listed()
            .filter(|port| text(port, &["appProtocol"]) == "kubernetes.io/h2c")
            .filter_map(number)
            .collect();
        let known = Service {
            external,
            ports,
            h2c,
            pods: BTreeMap::new(),
        };
        out.insert(named, known);
    }
    out
}

/// The Service that an EndpointSlice lists pods of.
fn service_of(slice: &Value) -> Named {
    (
        text(slice, &["metadata", "namespace"]).to_string(),
        text(slice, &["metadata", "labels", "kubernetes.io/service-name"]).to_string(),
    )
}

/// Adds the pods that the cluster's EndpointSlices list to their Services.
fn add_pods(services: &mut Services, slices: &Value) {
    for slice in slices["items"].as_array().into_iter().flatten() {
        let Some(service) = services.get_mut(&service_of(slice)) else {
            continue;
        };
        // Pods that are not ready, or on their way out, get no requests.
        let ready: Vec<std::net::IpAddr> = slice["endpoints"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|endpoint| endpoint["conditions"]["ready"] != false)
            .flat_map(|endpoint| endpoint["addresses"].as_array().into_iter().flatten())
            // Only addresses: these end up in the config's text.
            .filter_map(|address| address.as_str()?.parse().ok())
            .collect();
        for port in slice["ports"].as_array().into_iter().flatten() {
            let Some(number) = port["port"].as_u64().and_then(|n| u16::try_from(n).ok()) else {
                continue;
            };
            let pods = service
                .pods
                .entry(text(port, &["name"]).to_string())
                .or_default();
            for address in &ready {
                pods.insert(std::net::SocketAddr::new(*address, number).to_string());
            }
        }
    }
}

/// A port of a Service, as a backend names it.
pub(crate) enum Port<'a> {
    Number(u64),
    Name(&'a str),
}

/// The upstream for a backend of an Ingress in `namespace`.
fn upstream(
    backend: &Value,
    namespace: &str,
    services: &Services,
    domain: &str,
    wanted: &mut BTreeSet<Named>,
) -> Result<String, String> {
    let name = text(backend, &["service", "name"]);
    if name.is_empty() {
        return Err("only Services can be backends".into());
    }
    let port = &backend["service"]["port"];
    let port = match port["number"].as_u64() {
        Some(number) => Port::Number(number),
        None => Port::Name(text(port, &["name"])),
    };
    let named = (namespace.to_string(), name.to_string());
    pods_of(&named, port, Spoken::AsSaid, services, domain, wanted)
}

/// What is spoken to the pods behind a Service's port.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Spoken {
    /// HTTP/1.1, or HTTP/2 without TLS where the Service says so of the
    /// port (`appProtocol: kubernetes.io/h2c`).
    AsSaid,
    /// HTTP/2 without TLS: gRPC, which nothing else carries.
    Two,
    /// Nothing the proxy knows of: what a connection carries is passed on.
    Whatever,
}

/// The upstreams for a port of a Service: the pods that are ready behind
/// it, which the proxy then balances between itself, with its own health
/// checks.
pub(crate) fn pods_of(
    named: &Named,
    port: Port,
    spoken: Spoken,
    services: &Services,
    domain: &str,
    wanted: &mut BTreeSet<Named>,
) -> Result<String, String> {
    let (namespace, name) = named;
    wanted.insert(named.clone());
    let Some(service) = services.get(named) else {
        return Err(format!("there is no Service {namespace}/{name}"));
    };
    let (external, ports) = (&service.external, &service.ports);
    let number = match port {
        Port::Number(number) => u16::try_from(number).ok(),
        Port::Name(name) => ports.iter().find(|(n, _)| n == name).map(|(_, p)| *p),
    };
    let listed = |number: &u16| external.is_some() || ports.iter().any(|(_, p)| p == number);
    let Some(number) = number.filter(listed) else {
        return Err(format!(
            "the Service {namespace}/{name} has no port {}",
            match port {
                Port::Number(number) => number.to_string(),
                Port::Name(name) => name.to_string(),
            }
        ));
    };
    let port_name = ports
        .iter()
        .find(|(_, p)| *p == number)
        .map_or("", |(name, _)| name.as_str());
    let pods = service.pods.get(port_name).filter(|pods| !pods.is_empty());
    let scheme = match spoken {
        Spoken::Two => "h2c://",
        Spoken::AsSaid if service.h2c.contains(&number) => "h2c://",
        Spoken::AsSaid | Spoken::Whatever => "",
    };
    Ok(match (external, pods) {
        // A Service of type ExternalName stands for whatever name its owner
        // writes: this machine and its admin port, a Service of another
        // namespace, the address a cloud keeps its credentials at. Whoever
        // may write an Ingress would have the proxy send requests there,
        // from where the proxy stands. What is outside the cluster is the
        // Proxyfile's to name.
        (Some(host), _) => {
            return Err(format!(
                "the Service {namespace}/{name} only names another place ({}), and those are not followed; name it in the Proxyfile",
                match valid_host(host) {
                    true => host.as_str(),
                    false => "which is no host name",
                }
            ));
        }
        (None, Some(pods)) => {
            let pods: Vec<String> = pods.iter().map(|pod| format!("{scheme}{pod}")).collect();
            pods.join(" ")
        }
        // No pod is ready. Through the Service's name, requests fail until
        // one is, instead of going to whatever else the site serves.
        (None, None) => format!("{scheme}{name}.{namespace}.svc.{domain}:{number}"),
    })
}

/// The annotation with which an Ingress asks for a `timeout` on its routes.
const TIMEOUT: &str = "porten/timeout";

/// The annotation with which an Ingress names a snippet for its site, of
/// those that the Proxyfile offers.
const IMPORT: &str = "porten/import";

/// The lengths that a timeout an Ingress asks for is rounded up to. Every
/// length in use costs memory while there is traffic, more the longer it
/// is, and whoever may write an Ingress could otherwise have the proxy keep
/// hundreds of them.
const LENGTHS: [u64; 8] = [10, 30, 60, 120, 300, 600, 1800, 3600];

/// The timeout that `asked` comes to, under `most`: the next of `LENGTHS`,
/// or `most` where that is less or there is none. `None` is the default. The note says what
/// was not done as asked.
fn timeout_of(asked: &Value, most: u64) -> (Option<u64>, Option<String>) {
    let text = asked.as_str().map(str::trim);
    let seconds = text
        .filter(|text| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|text| text.parse::<u64>().ok());
    match seconds {
        _ if asked.is_null() => (None, None),
        Some(seconds) if seconds > most => (
            Some(most),
            Some(format!(
                "{TIMEOUT} {seconds} is more than max_timeout ({most}) allows, so its routes have {most}"
            )),
        ),
        Some(seconds) if seconds > 0 => {
            // Past the longest of them, the most: one length more, and not
            // one for every number up to it.
            let rounded = LENGTHS.into_iter().find(|length| *length >= seconds);
            (Some(rounded.unwrap_or(most).min(most)), None)
        }
        _ => (
            None,
            Some(format!(
                "{TIMEOUT} {asked} is not a number of seconds, so its routes have the default of 60"
            )),
        ),
    }
}

/// Works out the sites that the Ingresses of the class of `options` ask
/// for. Of two Ingresses that want the same thing, the older one gets it.
fn wanted(options: &Ingress, ingresses: &Value, services: &Services, domain: &str) -> Wanted {
    let class = options.class.as_str();
    let mut out = Wanted::default();
    let mut ours: Vec<&Value> = ingresses["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|ingress| class_of(ingress) == class)
        .collect();
    let age = |ingress: &Value| {
        (
            text(ingress, &["metadata", "creationTimestamp"]).to_string(),
            text(ingress, &["metadata", "namespace"]).to_string(),
            text(ingress, &["metadata", "name"]).to_string(),
        )
    };
    ours.sort_by_key(|ingress| age(ingress));

    for ingress in ours {
        let namespace = text(ingress, &["metadata", "namespace"]);
        let id = format!("{namespace}/{}", text(ingress, &["metadata", "name"]));
        // A snippet that is not offered is not served without: the Ingress
        // asked for what it is to have, such as `protect`.
        let asked = &ingress["metadata"]["annotations"][IMPORT];
        let offered = asked
            .as_str()
            .map(str::trim)
            .filter(|name| options.offer.iter().any(|offered| offered == name));
        if !asked.is_null() && offered.is_none() {
            out.notes.push(format!(
                "Ingress {id}: {IMPORT} {asked} is not a snippet that the Proxyfile offers to Ingresses, so the Ingress is left out"
            ));
            continue;
        }
        let imports: Vec<String> = (options.snippet.iter().cloned())
            .chain(offered.map(|name| format!("import {name}")))
            .collect();
        let asked = &ingress["metadata"]["annotations"][TIMEOUT];
        let (timeout, note) = timeout_of(asked, options.max_timeout);
        out.notes
            .extend(note.map(|note| format!("Ingress {id}: {note}")));
        let route = |out: &mut Wanted, host: &str, matcher: String, backend: &Value| match upstream(
            backend,
            namespace,
            services,
            domain,
            &mut out.services,
        ) {
            Err(why) => out.notes.push(format!("Ingress {id}: {why}")),
            Ok(upstream) => {
                use std::collections::btree_map::Entry;
                // A new site for a name under the `*.` of an older one would
                // take that name from it, and with it what it imports.
                let new = !out
                    .sites
                    .get(host)
                    .is_some_and(|site| !site.routes.is_empty());
                let under = |other: &str| {
                    let suffix = other.strip_prefix('*').unwrap_or_default();
                    !suffix.is_empty() && host.len() > suffix.len() && host.ends_with(suffix)
                };
                let wider = (out.sites.iter()).find(|(other, site)| {
                    !site.routes.is_empty() && under(other) && site.imports != imports
                });
                if let (true, Some((other, _))) = (new, wider) {
                    out.notes.push(format!(
                        "Ingress {id}: {host} is under {other}, which has the {IMPORT} of an older Ingress, and this one asks for another, so its paths there are left out"
                    ));
                    return;
                }
                let site = out.sites.entry(host.to_string()).or_default();
                if !site.takes(namespace) {
                    let whose = site.owner.as_deref().unwrap_or_default();
                    let host = if host.is_empty() {
                        "any other host"
                    } else {
                        host
                    };
                    out.notes.push(format!(
                        "Ingress {id}: {host} is served for the namespace {whose}, which had it first"
                    ));
                    return;
                }
                // A site has the snippet of the first Ingress that serves
                // something under it. Another that asks for a different one
                // would have its paths served without what it asked for, or
                // change what the first one's are served with.
                if site.routes.is_empty() {
                    site.imports = imports.clone();
                } else if site.imports != imports {
                    let host = if host.is_empty() {
                        "any other host"
                    } else {
                        host
                    };
                    out.notes.push(format!(
                        "Ingress {id}: {host} has the {IMPORT} of an older Ingress, and this one asks for another, so its paths there are left out"
                    ));
                    return;
                }
                match site.routes.entry(matcher) {
                    Entry::Occupied(taken) => {
                        let path = match taken.key().as_str() {
                            "" => "/*",
                            path => path,
                        };
                        out.notes.push(format!(
                            "Ingress {id}: {host}{path} is already served by an older Ingress"
                        ));
                    }
                    Entry::Vacant(free) => {
                        if let Some(seconds) = timeout {
                            site.timeouts.insert(free.key().clone(), seconds);
                        }
                        free.insert(upstream);
                        site.from.insert(format!("Ingress {id}"));
                    }
                }
            }
        };

        let rules = ingress["spec"]["rules"].as_array();
        for rule in rules.into_iter().flatten() {
            let host = text(rule, &["host"]);
            if !host.is_empty() && !valid_host(host) {
                out.notes
                    .push(format!("Ingress {id}: \"{host}\" is not a host name"));
                continue;
            }
            for path in rule["http"]["paths"].as_array().into_iter().flatten() {
                let asked = match text(path, &["path"]) {
                    "" => "/",
                    asked => asked,
                };
                match matcher(asked, text(path, &["pathType"])) {
                    Some(matcher) => route(&mut out, host, matcher, &path["backend"]),
                    None => out
                        .notes
                        .push(format!("Ingress {id}: the path \"{asked}\" cannot be used")),
                }
            }
        }
        let fallback = &ingress["spec"]["defaultBackend"];
        if !fallback.is_null() {
            route(&mut out, "", String::new(), fallback);
        }

        // A host named under `tls` is served over HTTPS, with the Secret's
        // certificate if one is named and an automatic one otherwise.
        for entry in ingress["spec"]["tls"].as_array().into_iter().flatten() {
            let tls = match text(entry, &["secretName"]) {
                "" => Tls::Automatic,
                secret => Tls::Secret((namespace.to_string(), secret.to_string())),
            };
            for host in entry["hosts"].as_array().into_iter().flatten() {
                let host = host.as_str().unwrap_or("");
                match out.sites.get_mut(host) {
                    // Only for a host of its own namespace: an Ingress does
                    // not say how another's host is served.
                    Some(site) if !host.is_empty() && site.owner.as_deref() == Some(namespace) => {
                        site.tls.get_or_insert_with(|| tls.clone());
                    }
                    _ => {}
                }
            }
        }
    }
    out
}

/// The files that hold a Secret's certificate and key.
fn files(dir: &Path, (namespace, name): &Named) -> (PathBuf, PathBuf) {
    // A namespace has no dot in it, so the two cannot run into each other.
    let mut stem = format!("{namespace}.{name}");
    // A name may be 253 characters long and a file's name only 255: a long
    // one is cut, and told from the others like it by a digest of all of
    // it.
    if stem.len() > 200 {
        let digest = ring::digest::digest(&ring::digest::SHA256, stem.as_bytes());
        let tag: String = (digest.as_ref()[..8].iter())
            .map(|byte| format!("{byte:02x}"))
            .collect();
        stem = format!("{}.{tag}", &stem[..180]);
    }
    (
        dir.join(format!("{stem}.crt")),
        dir.join(format!("{stem}.key")),
    )
}

/// The text of each site, with the host it is for. `have` are the Secrets
/// whose certificates are in files under `dir`.
pub(crate) fn sites(
    wanted: &mut Wanted,
    have: &BTreeSet<Named>,
    dir: &Path,
    http_port: u16,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (host, site) in &wanted.sites {
        // A host that nothing is served under yet.
        if site.routes.is_empty() {
            continue;
        }
        let from = site.from.iter().cloned().collect::<Vec<_>>().join(", ");
        let address = match (host.as_str(), &site.tls) {
            ("", _) => format!(":{http_port}"),
            (host, None) => format!("http://{host}"),
            (host, Some(_)) => host.to_string(),
        };
        let mut text = format!("\n# {from}\n{address} {{\n");
        match &site.tls {
            Some(Tls::Secret(secret)) if have.contains(secret) => {
                let (cert, key) = files(dir, secret);
                text.push_str(&format!(
                    "    tls \"{}\" \"{}\"\n",
                    cert.display(),
                    key.display()
                ));
            }
            // The site is better served with a certificate that clients do
            // not trust than not at all, or with one ordered behind the
            // back of whoever named a Secret.
            Some(Tls::Secret((namespace, name))) => {
                wanted.notes.push(format!(
                    "{from}: the Secret {namespace}/{name} holds no usable certificate, so {host} gets one of the proxy's own"
                ));
                text.push_str("    tls internal\n");
            }
            Some(Tls::Automatic) | None => {}
        }
        for import in &site.imports {
            text.push_str(&format!("    {import}\n"));
        }
        for (name, conditions) in &site.named {
            text.push_str(&format!("    {name} {{\n"));
            for condition in conditions {
                text.push_str(&format!("        {condition}\n"));
            }
            text.push_str("    }\n");
        }
        for (matcher, upstream) in &site.routes {
            match matcher.as_str() {
                "" => text.push_str(&format!("    reverse_proxy {upstream}")),
                matcher => text.push_str(&format!("    reverse_proxy {matcher} {upstream}")),
            }
            let mut inside = String::new();
            if let Some(seconds) = site.timeouts.get(matcher) {
                inside.push_str(&format!("        timeout {seconds}\n"));
            }
            for mirror in site.mirrors.get(matcher).into_iter().flatten() {
                inside.push_str(&format!("        mirror {}", mirror.upstreams));
                match &mirror.percent {
                    Some(percent) => inside
                        .push_str(&format!(" {{\n            percent {percent}\n        }}\n")),
                    None => inside.push('\n'),
                }
            }
            match inside.is_empty() {
                true => text.push('\n'),
                false => text.push_str(&format!(" {{\n{inside}    }}\n")),
            }
        }
        text.push_str("}\n");
        out.push((host.clone(), text));
    }
    for (address, port) in &wanted.ports {
        // A port that has nowhere to go for now.
        if port.upstreams.is_empty() {
            continue;
        }
        let from = port.from.iter().cloned().collect::<Vec<_>>().join(", ");
        let mut text = format!("\n# {from}\n{address} {{\n");
        match &port.tls {
            Some(PortTls::Passthrough) => text.push_str("    tls passthrough\n"),
            Some(PortTls::Ended(Tls::Secret(secret))) if have.contains(secret) => {
                let (cert, key) = files(dir, secret);
                text.push_str(&format!(
                    "    tls \"{}\" \"{}\"\n",
                    cert.display(),
                    key.display()
                ));
            }
            // As for a site: better a certificate that clients do not trust
            // than none, or one ordered behind the back of whoever named a
            // Secret.
            Some(PortTls::Ended(Tls::Secret((namespace, name)))) => {
                wanted.notes.push(format!(
                    "{from}: the Secret {namespace}/{name} holds no usable certificate, so {address} gets one of the proxy's own"
                ));
                text.push_str("    tls internal\n");
            }
            Some(PortTls::Ended(Tls::Automatic)) | None => {}
        }
        text.push_str(&format!("    reverse_proxy {}\n}}\n", port.upstreams));
        out.push((address.clone(), text));
    }
    out
}

/// The Proxyfile's text followed by every site that is valid after it. A
/// site that is not, for example because the Proxyfile has one for the same
/// host, is left out with a note.
fn combine(
    base: &str,
    sites: &[(String, String)],
    notes: &mut Vec<String>,
) -> Result<(String, Config), String> {
    combine_after(base, HEADING, sites, notes)
}

/// As `combine`, with `heading` between the text before and the sites:
/// for sites from elsewhere than the cluster.
pub(crate) fn combine_after(
    base: &str,
    heading: &str,
    sites: &[(String, String)],
    notes: &mut Vec<String>,
) -> Result<(String, Config), String> {
    let parse = |text: &str| Config::parse(text).map_err(|e| e.msg);
    let mut text = format!("{base}{heading}");
    let mut config = parse(&text)?;
    // A host that the Proxyfile has a site for is the Proxyfile's, over
    // HTTP and HTTPS alike and on whatever port, and so is every name
    // under a `*.` of the Proxyfile's. Otherwise whoever may write an
    // Ingress could answer plain HTTP for a site that is served over HTTPS
    // here, the requests of the authority that gives it its certificate
    // among them, or take one name out from under the rules of a site for
    // many.
    let own: Vec<&HostPattern> = (config.sites.iter())
        .flat_map(|site| site.addresses.iter().map(|address| &address.host))
        .collect();
    let theirs = |host: &str| {
        let under = |suffix: &str| host.len() > suffix.len() && host.ends_with(suffix);
        own.iter().find(|own| match (own, host.strip_prefix('*')) {
            (HostPattern::Any, _) => false,
            (HostPattern::Exact(own), None) => own == host,
            (HostPattern::Wildcard(suffix), None) => under(suffix),
            // A site for many names in the cluster, and one of them here.
            (HostPattern::Exact(own), Some(suffix)) => {
                own.len() > suffix.len() && own.ends_with(suffix)
            }
            (HostPattern::Wildcard(own), Some(suffix)) => {
                own.ends_with(suffix) || suffix.ends_with(own.as_str())
            }
        })
    };
    let (sites, kept_out): (Vec<_>, Vec<_>) =
        (sites.iter()).partition(|(host, _)| theirs(host).is_none());
    for (host, _) in kept_out {
        notes.push(format!(
            "the site for {host} was left out: the Proxyfile has a site for {}, and that host is its own",
            theirs(host).map(ToString::to_string).unwrap_or_default()
        ));
    }
    let all: String = sites.iter().map(|(_, site)| site.as_str()).collect();
    if let Ok(config) = parse(&format!("{text}{all}")) {
        return Ok((format!("{text}{all}"), config));
    }
    for (host, site) in sites {
        match parse(&format!("{text}{site}")) {
            Ok(with) => {
                text.push_str(site);
                config = with;
            }
            Err(why) => {
                let host = if host.is_empty() { "any host" } else { host };
                notes.push(format!("the site for {host} was left out: {why}"));
            }
        }
    }
    Ok((text, config))
}

/// Everything of a kind in the given parts of the cluster, as one list, and
/// the path and version of each part's list.
async fn list(
    api: &Api,
    parts: &[String],
    path: fn(&str) -> String,
    what: &str,
) -> io::Result<(Value, Vec<(String, String)>)> {
    let mut items = Vec::new();
    let mut versions = Vec::new();
    for part in parts {
        let path = path(part);
        // Version 0 is answered from the API server's memory.
        let url = format!("{}{path}?resourceVersion=0", api.base);
        let mut list = match api.send(api.client.get(url)).await? {
            (200, list) => list,
            (status, answer) => {
                return Err(api.refused(&format!("list {what}"), status, &answer));
            }
        };
        let version = text(&list, &["metadata", "resourceVersion"]).to_string();
        versions.push((path, version));
        if let Some(found) = list["items"].as_array_mut() {
            items.append(found);
        }
    }
    Ok((serde_json::json!({ "items": items }), versions))
}

/// The certificate and key in a Secret, and the Secret's version, or `None`
/// if it is not there or holds nothing usable.
async fn certificate(api: &Api, secret: &Named) -> io::Result<Option<(Vec<u8>, Vec<u8>, String)>> {
    let (namespace, name) = secret;
    // Not asked for at all under a name that is none: it would be another
    // path of the API than the one meant.
    if !object_name(namespace) || !object_name(name) {
        return Ok(None);
    }
    let url = format!("{}/api/v1/namespaces/{namespace}/secrets/{name}", api.base);
    let secret = match api.send(api.client.get(url)).await? {
        (200, secret) => secret,
        // Not there, or not to be read with the rights the proxy has. That
        // is this one site's trouble, and the rest is served.
        (400..=499, _) => return Ok(None),
        (status, answer) => return Err(api.refused("read a Secret", status, &answer)),
    };
    let field = |name: &str| STANDARD.decode(text(&secret, &["data", name])).ok();
    let (Some(cert), Some(key)) = (field("tls.crt"), field("tls.key")) else {
        return Ok(None);
    };
    // One bad certificate must not keep every other change from loading.
    if crate::tls::store::certified_key(&cert, &key).is_err() {
        return Ok(None);
    }
    let version = text(&secret, &["metadata", "resourceVersion"]).to_string();
    Ok(Some((cert, key, version)))
}

/// Writes `content` to `path` for the owner alone, unless it is there.
fn write(path: &Path, content: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if std::fs::read(path).is_ok_and(|now| now == content) {
        return Ok(());
    }
    let draft = path.with_extension("new");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&draft)?;
    file.write_all(content)?;
    drop(file);
    std::fs::rename(&draft, path)
}

/// The cluster's own domain, from the names this pod looks up under.
fn cluster_domain() -> String {
    std::fs::read_to_string("/etc/resolv.conf")
        .ok()
        .and_then(|conf| {
            conf.lines()
                .filter_map(|line| line.strip_prefix("search"))
                .flat_map(str::split_whitespace)
                .find_map(|name| name.strip_prefix("svc."))
                .map(|domain| domain.trim_end_matches('.').to_string())
        })
        .unwrap_or_else(|| "cluster.local".to_string())
}

/// A list in the cluster that is followed for changes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Watched {
    /// Such as `/apis/networking.k8s.io/v1/ingresses`.
    path: String,
    /// The version of the list when it was read, or of the last change seen
    /// since.
    version: String,
    what: What,
}

/// Which changes in a watched list are a reason to load again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    /// Ingresses of the class, and those that were of it.
    Ingresses,
    /// The pods of the Services that sites send requests to.
    Pods,
    /// GatewayClasses, Gateways and HTTPRoutes: every change.
    Gateways,
}

/// What the last load saw, for `changed` to compare the cluster with.
#[derive(Default, Clone)]
struct Seen {
    /// Whether the config asks for anything of the cluster.
    on: bool,
    /// The class of the Ingresses that are served, if any are.
    class: Option<String>,
    /// The parts of the cluster whose Services are looked at.
    parts: Vec<String>,
    /// The Proxyfile's text and the sites after it.
    text: String,
    /// What is watched in the cluster, and where each watch goes on from.
    watches: Vec<Watched>,
    /// The Ingresses that sites were made from, by uid.
    ours: HashSet<String>,
    services: BTreeSet<Named>,
    secrets: BTreeSet<Named>,
    /// The addresses the config gives for the proxy, if it does.
    configured: Vec<String>,
    /// A digest of those Services and Secrets, and of the proxy's addresses,
    /// as they were.
    relied_on: u64,
    notes: Vec<String>,
    /// The cluster could not be read; try again soon.
    failed: bool,
}

/// A digest of the Services and Secrets that sites were made from, and of
/// the proxy's own addresses.
fn digest(
    services: &Services,
    wanted: &BTreeSet<Named>,
    secrets: &[(Named, Option<String>)],
    addresses: &[String],
) -> u64 {
    let mut hasher = DefaultHasher::new();
    for named in wanted {
        // Not the pods behind them, which are watched.
        let service = services.get(named).map(|s| (&s.external, &s.ports, &s.h2c));
        (named, service).hash(&mut hasher);
    }
    secrets.hash(&mut hasher);
    addresses.hash(&mut hasher);
    hasher.finish()
}

/// The addresses in a `status.loadBalancer` of a Service or an Ingress.
fn addresses_in(status: &Value) -> Vec<String> {
    let mut out: Vec<String> = status["loadBalancer"]["ingress"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| match text(entry, &["ip"]) {
            "" => text(entry, &["hostname"]),
            ip => ip,
        })
        .filter(|address| !address.is_empty())
        .map(str::to_string)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// A Proxyfile, and after it the sites that Ingress resources ask for, if
/// the Proxyfile says `ingress`.
pub struct Provider {
    file: FileProvider,
    api: Mutex<Option<Api>>,
    domain: String,
    look_again: Duration,
    /// The name of the pod this is, to find the Service in front of it.
    pod: Option<String>,
    seen: Mutex<Seen>,
    /// The notes that are in the log already.
    said: Mutex<Vec<String>>,
}

impl Provider {
    pub fn new(file: FileProvider) -> Self {
        Self {
            file,
            api: Mutex::new(None),
            domain: cluster_domain(),
            look_again: LOOK_AGAIN,
            pod: crate::kube::pod_name(),
            seen: Mutex::default(),
            said: Mutex::default(),
        }
    }

    #[cfg(test)]
    fn with(file: FileProvider, api: Api) -> Self {
        Self {
            file,
            api: Mutex::new(Some(api)),
            domain: "cluster.local".to_string(),
            look_again: Duration::from_millis(200),
            pod: Some("porten-abc".to_string()),
            seen: Mutex::default(),
            said: Mutex::default(),
        }
    }

    /// Logs what was left out of the sites: once, not every time the
    /// cluster is looked at, and not before there is a log to write to,
    /// which the first load comes before.
    fn say_notes(&self) {
        if !log::log_enabled!(log::Level::Warn) {
            return;
        }
        let notes = self.seen.lock().unwrap().notes.clone();
        let mut said = self.said.lock().unwrap();
        if *said != notes {
            for note in &notes {
                log::warn!("{note}");
            }
            *said = notes;
        }
    }

    fn api(&self) -> Result<Api, String> {
        let mut api = self.api.lock().unwrap();
        if api.is_none() {
            *api = Some(Api::in_cluster("ingress\" or \"gateway")?);
        }
        Ok(api.clone().expect("it was just made"))
    }

    /// Where clients reach the proxy: what the config says, or else what
    /// load balancers gave the Services in front of this pod. The error is
    /// why that cannot be found out.
    async fn addresses(&self, api: &Api, configured: &[String]) -> Result<Vec<String>, String> {
        if !configured.is_empty() {
            let mut out = configured.to_vec();
            out.sort();
            out.dedup();
            return Ok(out);
        }
        let failed = |e: io::Error| e.to_string();
        let Some(pod) = &self.pod else {
            return Err(
                "the name of this pod is unknown (neither POD_NAME nor HOSTNAME is set)".into(),
            );
        };
        let within = format!("/namespaces/{}", api.namespace);
        let url = format!("{}/api/v1{within}/pods/{pod}", api.base);
        let labels = match api.send(api.client.get(url)).await.map_err(failed)? {
            (200, pod) => pod["metadata"]["labels"].clone(),
            (404, _) => return Err(format!("there is no pod {}/{pod}", api.namespace)),
            (status, answer) => {
                return Err(failed(api.refused("read this pod", status, &answer)));
            }
        };
        let (found, _) = list(api, &[within], services_in, "Services")
            .await
            .map_err(failed)?;
        let mut out = Vec::new();
        for service in found["items"].as_array().into_iter().flatten() {
            let selects = service["spec"]["selector"]
                .as_object()
                .is_some_and(|wanted| {
                    !wanted.is_empty() && wanted.iter().all(|(key, value)| labels[key] == *value)
                });
            if selects {
                out.extend(addresses_in(&service["status"]));
            }
        }
        out.sort();
        out.dedup();
        if out.is_empty() {
            return Err(
                "no Service in front of this pod has an address from a load balancer; set ingress_address if clients reach the proxy another way"
                    .into(),
            );
        }
        Ok(out)
    }

    /// Writes `addresses` into the status of each of `ingresses` that does
    /// not say so already. Every replica does this, and they agree.
    async fn publish(
        &self,
        api: &Api,
        ingresses: &[&Value],
        addresses: &[String],
    ) -> Result<(), String> {
        let entries: Vec<Value> = addresses
            .iter()
            .map(|address| match address.parse::<std::net::IpAddr>() {
                Ok(_) => serde_json::json!({ "ip": address }),
                Err(_) => serde_json::json!({ "hostname": address }),
            })
            .collect();
        let status = serde_json::json!({ "status": { "loadBalancer": { "ingress": entries } } });
        for ingress in ingresses {
            if addresses_in(&ingress["status"]) == addresses {
                continue;
            }
            let url = format!(
                "{}/apis/networking.k8s.io/v1/namespaces/{}/ingresses/{}/status",
                api.base,
                text(ingress, &["metadata", "namespace"]),
                text(ingress, &["metadata", "name"])
            );
            let request = api.client.patch(url).header(
                reqwest::header::CONTENT_TYPE,
                "application/merge-patch+json",
            );
            match api.send(request.body(status.to_string())).await {
                Ok((200, _)) => {}
                Ok((status, answer)) => {
                    return Err(api
                        .refused("write the status of an Ingress", status, &answer)
                        .to_string());
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(())
    }

    /// Reads the cluster and makes the config that the Proxyfile and the
    /// cluster's Ingresses and Gateways add up to.
    async fn with_cluster(&self, base: &Config) -> Result<(Config, Seen), String> {
        let api = self.api()?;
        let failed = |e: io::Error| e.to_string();
        let ingress = base.global.ingress.as_ref();
        // Without `ingress`, a class that no Ingress has.
        let none = Ingress {
            class: String::new(),
            ..Ingress::default()
        };
        let options = ingress.unwrap_or(&none);
        let class = options.class.as_str();
        let ingress_parts = ingress.map(|ingress| parts(&ingress.namespaces));
        let gateway_parts = base.global.gateway.as_ref().map(|within| parts(within));
        // Services and their pods, wherever either is looked for.
        let mut everywhere: Vec<String> = ingress_parts
            .iter()
            .chain(&gateway_parts)
            .flatten()
            .cloned()
            .collect();
        everywhere.sort();
        everywhere.dedup();
        if everywhere.iter().any(String::is_empty) {
            everywhere = vec![String::new()];
        }
        let watched = |lists: Vec<(String, String)>, what: What| {
            lists.into_iter().map(move |(path, version)| Watched {
                path,
                version,
                what,
            })
        };
        let mut watches: Vec<Watched> = Vec::new();
        let mut ingresses = serde_json::json!({ "items": [] });
        if let Some(parts) = &ingress_parts {
            let (found, lists) = list(&api, parts, ingresses_in, "Ingresses")
                .await
                .map_err(failed)?;
            ingresses = found;
            watches.extend(watched(lists, What::Ingresses));
        }
        let (found, _) = list(&api, &everywhere, services_in, "Services")
            .await
            .map_err(failed)?;
        let mut services = services(&found);
        // A proxy that was given its permissions before it followed pods
        // may not read them. It then does what it did before.
        let mut no_pods = None;
        match list(&api, &everywhere, slices_in, "EndpointSlices").await {
            Ok((slices, lists)) => {
                add_pods(&mut services, &slices);
                watches.extend(watched(lists, What::Pods));
            }
            Err(e) if e.to_string().contains(" answered 403") => {
                no_pods = Some(format!(
                    "{e}; requests go to each Service by its name instead of to its pods"
                ));
            }
            Err(e) => return Err(failed(e)),
        }
        let mut wanted = wanted(options, &ingresses, &services, &self.domain);
        wanted.notes.extend(no_pods);

        // Where clients reach the proxy, which what it serves is told.
        let configured = base.global.ingress_address.clone();
        let reached = self.addresses(&api, &configured).await;
        let addresses = reached.clone().unwrap_or_default();

        let mut patches = Vec::new();
        if let Some(parts) = &gateway_parts {
            let missing = |e: io::Error| match e.to_string() {
                said if said.contains(" answered 404") => {
                    format!("{said} (is the Gateway API installed in this cluster?)")
                }
                said => said,
            };
            let whole = [String::new()];
            let classes = |_: &str| crate::gateway::CLASSES.to_string();
            let (classes, lists) = list(&api, &whole, classes, "GatewayClasses")
                .await
                .map_err(missing)?;
            watches.extend(watched(lists, What::Gateways));
            let (gateways, lists) = list(&api, parts, crate::gateway::gateways_in, "Gateways")
                .await
                .map_err(missing)?;
            watches.extend(watched(lists, What::Gateways));
            let (routes, lists) = list(&api, parts, crate::gateway::routes_in, "HTTPRoutes")
                .await
                .map_err(missing)?;
            watches.extend(watched(lists, What::Gateways));
            // The routes of gRPC, a kind that an older Gateway API does
            // not have, and that the proxy's role in a cluster set up
            // before it knew them does not let it read. Neither is a
            // reason to serve nothing else.
            let grpc_routes = crate::gateway::grpc_routes_in;
            let grpc_routes = match list(&api, parts, grpc_routes, "GRPCRoutes").await {
                Ok((found, lists)) => {
                    watches.extend(watched(lists, What::Gateways));
                    found
                }
                Err(e) if e.to_string().contains(" answered 404") => {
                    serde_json::json!({ "items": [] })
                }
                Err(e) if e.to_string().contains(" answered 403") => {
                    wanted.notes.push(
                        "the proxy may not read GRPCRoutes, and serves none: its role in the cluster is from before it knew them (see deploy/kubernetes-gateway.yaml)"
                            .to_string(),
                    );
                    serde_json::json!({ "items": [] })
                }
                Err(e) => return Err(missing(e)),
            };
            // The routes of what speaks no HTTP, which a cluster may not
            // have the kinds of: asked for only where ports are kept for
            // them, and then one that is missing is no route.
            let kept = &base.global.gateway_ports;
            let mut passed_on = Vec::new();
            for (path, what) in [
                (
                    crate::gateway::tcp_routes_in as fn(&str) -> String,
                    "TCPRoutes",
                ),
                (crate::gateway::udp_routes_in, "UDPRoutes"),
                (crate::gateway::tls_routes_in, "TLSRoutes"),
            ] {
                let found = match kept.is_empty() {
                    true => serde_json::json!({ "items": [] }),
                    false => match list(&api, parts, path, what).await {
                        Ok((found, lists)) => {
                            watches.extend(watched(lists, What::Gateways));
                            found
                        }
                        Err(e) if e.to_string().contains(" answered 404") => {
                            wanted.notes.push(format!(
                                "the cluster has no {what}: its Gateway API is older than the kind"
                            ));
                            serde_json::json!({ "items": [] })
                        }
                        Err(e) => return Err(missing(e)),
                    },
                };
                passed_on.push(found);
            }
            let now = humantime::format_rfc3339_seconds(std::time::SystemTime::now()).to_string();
            let cluster = crate::gateway::Cluster {
                classes: &classes,
                gateways: &gateways,
                routes: &routes,
                grpc_routes: &grpc_routes,
                passed_on: crate::gateway::PassedOn {
                    tcp_routes: &passed_on[0],
                    udp_routes: &passed_on[1],
                    tls_routes: &passed_on[2],
                    ports: kept,
                },
                services: &services,
                domain: &self.domain,
                addresses: &addresses,
                now: &now,
            };
            patches = crate::gateway::wanted(&cluster, &mut wanted);
        }

        // The certificates of the Secrets that sites name, as files, which
        // is how a site is given a certificate.
        let dir = base.global.storage.join("ingress");
        let of_ports = wanted.ports.values().filter_map(|port| match &port.tls {
            Some(PortTls::Ended(Tls::Secret(secret))) => Some(secret.clone()),
            _ => None,
        });
        let secrets: BTreeSet<Named> = wanted
            .sites
            .values()
            .filter_map(|site| match &site.tls {
                Some(Tls::Secret(secret)) => Some(secret.clone()),
                _ => None,
            })
            .chain(of_ports)
            .collect();
        let mut have = BTreeSet::new();
        let mut versions = Vec::new();
        let unwritable = |e: io::Error| format!("cannot write to {}: {e}", dir.display());
        if !secrets.is_empty() {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)
                .map_err(unwritable)?;
        }
        for secret in &secrets {
            let found = certificate(&api, secret).await.map_err(failed)?;
            versions.push((secret.clone(), found.as_ref().map(|f| f.2.clone())));
            if let Some((cert, key, _)) = found {
                let (cert_file, key_file) = files(&dir, secret);
                // One certificate that cannot be written does not keep
                // every other change from loading: its site goes without.
                match write(&key_file, &key).and_then(|()| write(&cert_file, &cert)) {
                    Ok(()) => {
                        have.insert(secret.clone());
                    }
                    Err(e) => wanted.notes.push(unwritable(e)),
                }
            }
        }
        // Certificates that no site names any more.
        let kept: HashSet<PathBuf> = have
            .iter()
            .flat_map(|secret| {
                let (cert, key) = files(&dir, secret);
                [cert, key]
            })
            .collect();
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            if !kept.contains(&entry.path()) {
                let _ = std::fs::remove_file(entry.path());
            }
        }

        let sites = sites(&mut wanted, &have, &dir, base.global.http_port);
        let mut notes = std::mem::take(&mut wanted.notes);
        let (text, config) = combine(&self.file.source(), &sites, &mut notes)?;
        let ours: Vec<&Value> = ingresses["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|ingress| class_of(ingress) == class)
            .collect();

        // Tell the cluster where these Ingresses are served, for whatever
        // reads that: `kubectl get ingress`, or a tool that makes DNS
        // records. Not being able to is no reason not to serve them.
        match &reached {
            Ok(addresses) => {
                if let Err(why) = self.publish(&api, &ours, addresses).await {
                    notes.push(why);
                }
            }
            Err(why) => notes.push(format!(
                "what the proxy serves is not told the proxy's address: {why}"
            )),
        }
        // And tell Gateways and their routes what became of them.
        for patch in &patches {
            let request = api
                .client
                .patch(format!("{}{}/status", api.base, patch.path))
                .header(
                    reqwest::header::CONTENT_TYPE,
                    "application/merge-patch+json",
                );
            let body = serde_json::json!({ "status": patch.status }).to_string();
            let written = match api.send(request.body(body)).await {
                Ok((200, _)) => Ok(()),
                Ok((status, answer)) => {
                    Err(api.refused("write a status", status, &answer).to_string())
                }
                Err(e) => Err(e.to_string()),
            };
            if let Err(why) = written {
                notes.push(why);
                break;
            }
        }
        let ours = ours.into_iter().map(text_of_uid).collect();
        let seen = Seen {
            on: true,
            class: ingress.map(|ingress| ingress.class.clone()),
            parts: everywhere,
            text,
            watches,
            ours,
            relied_on: digest(&services, &wanted.services, &versions, &addresses),
            services: wanted.services,
            secrets,
            configured,
            notes,
            failed: false,
        };
        Ok((config, seen))
    }

    /// Completes when the cluster no longer is what the last load saw.
    async fn cluster_changed(&self) {
        let seen = self.seen.lock().unwrap().clone();
        let (true, Ok(api)) = (seen.on, self.api()) else {
            return std::future::pending().await;
        };
        if seen.failed {
            return tokio::time::sleep(self.look_again / 2).await;
        }
        let parts = seen.parts.clone();
        let ingresses = async {
            // One watch for each list; the first to see something ends them
            // all, as does this future being dropped.
            let mut watches = tokio::task::JoinSet::new();
            for (index, watched) in seen.watches.iter().cloned().enumerate() {
                let (to, class) = (api.clone(), seen.class.clone().unwrap_or_default());
                let (ours, services) = (seen.ours.clone(), seen.services.clone());
                watches.spawn(async move {
                    let matters = |object: &Value| match watched.what {
                        What::Ingresses => {
                            class_of(object) == class
                                || ours.contains(text(object, &["metadata", "uid"]))
                        }
                        What::Pods => services.contains(&service_of(object)),
                        What::Gateways => true,
                    };
                    let version = watch(&to, &watched.path, watched.version, matters).await;
                    (index, version)
                });
            }
            if let Some(Ok((index, version))) = watches.join_next().await {
                // Even if the load that follows fails, the watch goes on
                // from here and does not report the same change again.
                if let Some(watched) = self.seen.lock().unwrap().watches.get_mut(index) {
                    watched.version = version;
                }
            }
            tokio::time::sleep(SETTLE).await;
        };
        let rest = async {
            loop {
                tokio::time::sleep(self.look_again).await;
                let Ok((list, _)) = list(&api, &parts, services_in, "Services").await else {
                    continue;
                };
                let mut versions = Vec::new();
                for secret in &seen.secrets {
                    match certificate(&api, secret).await {
                        Ok(found) => versions.push((secret.clone(), found.map(|f| f.2))),
                        Err(_) => break,
                    }
                }
                let addresses = self
                    .addresses(&api, &seen.configured)
                    .await
                    .unwrap_or_default();
                let now = digest(&services(&list), &seen.services, &versions, &addresses);
                if versions.len() == seen.secrets.len() && now != seen.relied_on {
                    return;
                }
            }
        };
        tokio::select! {
            _ = ingresses => {}
            _ = rest => {}
        }
    }
}

fn text_of_uid(ingress: &Value) -> String {
    text(ingress, &["metadata", "uid"]).to_string()
}

/// Follows what the cluster has at `path` from `version` on and completes
/// when something that `matters` is added, changed or removed. Returns the
/// version to go on from.
async fn watch(
    api: &Api,
    path: &str,
    mut version: String,
    matters: impl Fn(&Value) -> bool,
) -> String {
    let mut pause = Duration::from_secs(1);
    loop {
        let url = format!(
            "{}{path}?watch=1&allowWatchBookmarks=true&timeoutSeconds={}&resourceVersion={version}",
            api.base,
            WATCH.as_secs()
        );
        let begun = match api.token.read() {
            Ok(token) => api
                .client
                .get(url)
                .timeout(WATCH + Duration::from_secs(30))
                .bearer_auth(token)
                .send()
                .await
                .map_err(unreachable),
            Err(e) => Err(e),
        };
        let mut response = match begun {
            Ok(response) if response.status() == 200 => response,
            // What we last saw is too long ago to continue from: the caller
            // reads everything again.
            Ok(response) if response.status() == 410 => return String::new(),
            _ => {
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(Duration::from_secs(60));
                continue;
            }
        };
        pause = Duration::from_secs(1);
        let mut unread = Vec::new();
        while let Ok(Some(chunk)) = response.chunk().await {
            unread.extend_from_slice(&chunk);
            while let Some(end) = unread.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = unread.drain(..=end).collect();
                let Ok(event) = serde_json::from_slice::<Value>(&line) else {
                    continue;
                };
                let object = &event["object"];
                match text(&event, &["type"]) {
                    "ERROR" if object["code"] == 410 => return String::new(),
                    "ERROR" => {}
                    kind => {
                        let seen = text(object, &["metadata", "resourceVersion"]);
                        if !seen.is_empty() {
                            version = seen.to_string();
                        }
                        if kind != "BOOKMARK" && matters(object) {
                            return version;
                        }
                    }
                }
            }
        }
    }
}

#[async_trait]
impl ConfigProvider for Provider {
    async fn load(&self) -> Result<Config, String> {
        let base = self.file.load().await?;
        if base.global.ingress.is_none() && base.global.gateway.is_none() {
            *self.seen.lock().unwrap() = Seen::default();
            return Ok(base);
        }
        match self.with_cluster(&base).await {
            Ok((config, seen)) => {
                *self.seen.lock().unwrap() = seen;
                self.say_notes();
                Ok(config)
            }
            Err(e) => {
                let mut last = self.seen.lock().unwrap();
                last.on = true;
                last.failed = true;
                Err(e)
            }
        }
    }

    async fn changed(&self) {
        self.say_notes();
        tokio::select! {
            _ = self.file.changed() => {}
            _ = self.cluster_changed() => {}
        }
    }

    fn source(&self) -> String {
        let seen = self.seen.lock().unwrap();
        match seen.on {
            true if !seen.text.is_empty() => seen.text.clone(),
            _ => self.file.source(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kube::fake::cluster;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    /// An Ingress of class `porten` in namespace `shop`.
    fn ingress(name: &str, spec: Value) -> Value {
        let mut spec = spec;
        if spec["ingressClassName"].is_null() {
            spec["ingressClassName"] = json!("porten");
        }
        json!({
            "metadata": {
                "namespace": "shop",
                "name": name,
                "uid": format!("uid-{name}"),
                "resourceVersion": "5",
                "creationTimestamp": "2026-11-01T10:00:00Z",
            },
            "spec": spec,
        })
    }

    fn service(namespace: &str, name: &str, ports: Value) -> Value {
        json!({ "metadata": { "namespace": namespace, "name": name }, "spec": { "ports": ports } })
    }

    fn to(service: &str, port: Value) -> Value {
        let port = match port {
            Value::String(name) => json!({ "name": name }),
            number => json!({ "number": number }),
        };
        json!({ "service": { "name": service, "port": port } })
    }

    fn path(path: &str, kind: &str, backend: Value) -> Value {
        json!({ "path": path, "pathType": kind, "backend": backend })
    }

    fn rule(host: &str, paths: Value) -> Value {
        json!({ "host": host, "http": { "paths": paths } })
    }

    fn the_services() -> Services {
        services(&json!({ "items": [
            service("shop", "web", json!([{ "name": "http", "port": 80 }])),
            service("shop", "api", json!([{ "port": 8080 }, { "name": "admin", "port": 9000 }])),
            service("other", "web", json!([{ "port": 80 }])),
            { "metadata": { "namespace": "shop", "name": "legacy" },
              "spec": { "type": "ExternalName", "externalName": "old.example.net" } },
        ]}))
    }

    /// The config text that `ingresses` become, and what was left out.
    fn written(ingresses: Value, have: &[(&str, &str)]) -> (String, Vec<String>) {
        let mut wanted = wanted(
            &Ingress::default(),
            &json!({ "items": ingresses }),
            &the_services(),
            "cluster.local",
        );
        let have = have
            .iter()
            .map(|(ns, name)| (ns.to_string(), name.to_string()))
            .collect();
        let sites = sites(&mut wanted, &have, Path::new("/data/porten/ingress"), 8080);
        let text: String = sites.into_iter().map(|(_, site)| site).collect();
        (text, wanted.notes)
    }

    /// An Ingress as `ingress` makes it, with `annotations`.
    fn annotated(name: &str, annotations: Value, spec: Value) -> Value {
        let mut ingress = ingress(name, spec);
        ingress["metadata"]["annotations"] = annotations;
        ingress
    }

    #[test]
    fn a_site_from_an_ingress_has_the_snippets_it_may_have() {
        let options = Ingress {
            snippet: Some("import floor".into()),
            offer: vec!["public".into(), "strict".into()],
            ..Ingress::default()
        };
        let later = |name: &str, import: &str, path_: &str, minute: u32| {
            let mut later = annotated(
                name,
                json!({ "porten/import": import }),
                json!({ "rules": [rule("a.example.com", json!([
                    path(path_, "Prefix", to("api", json!(8080))),
                ]))] }),
            );
            later["metadata"]["creationTimestamp"] =
                json!(format!("2026-11-01T10:{minute:02}:00Z"));
            later
        };
        let one = |host: &str| json!({ "rules": [rule(host, json!([path("/", "Prefix", to("web", json!(80)))]))] });
        let mut wanted = wanted(
            &options,
            &json!({ "items": [
                annotated("open", json!({ "porten/import": "public" }), one("a.example.com")),
                ingress("plain", one("b.example.com")),
                annotated("unknown", json!({ "porten/import": "nope" }), one("c.example.com")),
                annotated("sneaky", json!({ "porten/import": "public\n}\nx.example.com {" }), one("d.example.com")),
                annotated("floorless", json!({ "porten/import": "floor" }), one("e.example.com")),
                later("other", "strict", "/admin", 1),
                later("same", " public ", "/api", 2),
            ] }),
            &the_services(),
            "cluster.local",
        );
        let sites = sites(&mut wanted, &BTreeSet::new(), Path::new("/data"), 8080);
        let text: String = sites.iter().map(|(_, site)| site.as_str()).collect();
        assert_eq!(
            text,
            "\n# Ingress shop/open, Ingress shop/same\nhttp://a.example.com {\n    import floor\n    import public\n    reverse_proxy web.shop.svc.cluster.local:80\n    reverse_proxy /api/* api.shop.svc.cluster.local:8080\n}\n\
             \n# Ingress shop/plain\nhttp://b.example.com {\n    import floor\n    reverse_proxy web.shop.svc.cluster.local:80\n}\n"
        );
        assert_eq!(
            wanted.notes,
            [
                "Ingress shop/floorless: porten/import \"floor\" is not a snippet that the Proxyfile offers to Ingresses, so the Ingress is left out",
                "Ingress shop/sneaky: porten/import \"public\\n}\\nx.example.com {\" is not a snippet that the Proxyfile offers to Ingresses, so the Ingress is left out",
                "Ingress shop/unknown: porten/import \"nope\" is not a snippet that the Proxyfile offers to Ingresses, so the Ingress is left out",
                "Ingress shop/other: a.example.com has the porten/import of an older Ingress, and this one asks for another, so its paths there are left out",
            ]
        );

        // After the Proxyfile, which has the snippets: the sites have what
        // they import.
        let base = "{\n ingress {\n  snippet floor\n  offer public strict\n }\n}\n\
                    (floor) {\n rate_limit 600/min\n}\n(public) {\n protect\n}\n(strict) {\n protect strict\n}\n";
        let mut notes = Vec::new();
        let (_, config) = combine(base, &sites, &mut notes).unwrap();
        assert_eq!(notes, Vec::<String>::new());
        let of = |host: &str| {
            (config.sites.iter())
                .find(|site| site.addresses[0].host == HostPattern::Exact(host.into()))
                .unwrap()
        };
        assert_eq!(of("a.example.com").rate_limits.len(), 1);
        assert_eq!(of("a.example.com").protect.len(), 1);
        assert_eq!(of("b.example.com").rate_limits.len(), 1);
        assert!(of("b.example.com").protect.is_empty());
    }

    #[test]
    fn a_name_under_the_wildcard_of_an_older_ingress_keeps_its_snippet() {
        let options = Ingress {
            offer: vec!["strict".into()],
            ..Ingress::default()
        };
        let one = |name: &str, host: &str, import: Option<&str>, minute: u32| {
            let spec = json!({ "rules": [rule(host, json!([path("/", "Prefix", to("web", json!(80)))]))] });
            let mut made = match import {
                Some(import) => annotated(name, json!({ "porten/import": import }), spec),
                None => ingress(name, spec),
            };
            made["metadata"]["creationTimestamp"] = json!(format!("2026-11-01T10:{minute:02}:00Z"));
            made
        };
        let wanted = wanted(
            &options,
            &json!({ "items": [
                one("wide", "*.example.com", Some("strict"), 0),
                one("lifts", "a.example.com", None, 1),
                one("deeper", "*.b.example.com", None, 2),
                one("same", "c.example.com", Some("strict"), 3),
                one("elsewhere", "example.com", None, 4),
                // Older than the wildcard: its own, as before.
                one("before", "d.example.com", None, 0),
            ] }),
            &the_services(),
            "cluster.local",
        );
        let hosts: Vec<&str> = wanted.sites.keys().map(String::as_str).collect();
        assert_eq!(
            hosts,
            [
                "*.example.com",
                "c.example.com",
                "d.example.com",
                "example.com"
            ]
        );
        assert_eq!(
            wanted.notes,
            [
                "Ingress shop/lifts: a.example.com is under *.example.com, which has the porten/import of an older Ingress, and this one asks for another, so its paths there are left out",
                "Ingress shop/deeper: *.b.example.com is under *.example.com, which has the porten/import of an older Ingress, and this one asks for another, so its paths there are left out",
            ]
        );
    }

    #[test]
    fn a_timeout_is_rounded_up_to_one_of_a_few_lengths_under_the_most() {
        let of = |asked: Value, most| timeout_of(&asked, most);
        assert_eq!(of(Value::Null, 300), (None, None));
        for (asked, then) in [
            ("1", 10),
            ("10", 10),
            ("11", 30),
            ("60", 60),
            ("61", 120),
            ("300", 300),
        ] {
            assert_eq!(of(json!(asked), 300), (Some(then), None), "{asked}");
        }
        assert_eq!(of(json!(" 90 "), 300), (Some(120), None));
        // Under a most that is none of the lengths, that most.
        assert_eq!(of(json!("100"), 100), (Some(100), None));
        assert_eq!(of(json!("3601"), 7200), (Some(7200), None));
        assert_eq!(of(json!("7000"), 7200), (Some(7200), None));
        let (seconds, note) = of(json!("301"), 300);
        assert_eq!(seconds, Some(300));
        assert_eq!(
            note.unwrap(),
            "porten/timeout 301 is more than max_timeout (300) allows, so its routes have 300"
        );
        for asked in [
            json!("0"),
            json!("1m"),
            json!("-5"),
            json!("+5"),
            json!(""),
            json!("99999999999999999999999"),
            json!(30),
            json!("5 }\n"),
        ] {
            let (seconds, note) = of(asked.clone(), 300);
            assert_eq!(seconds, None, "{asked}");
            assert!(
                note.unwrap().contains("is not a number of seconds"),
                "{asked}"
            );
        }
    }

    #[test]
    fn an_ingress_asks_for_a_timeout_on_its_routes() {
        let site = |host: &str| {
            json!({ "rules": [rule(host, json!([
                path("/", "Prefix", to("web", json!(80))),
                path("/api", "Prefix", to("api", json!(8080))),
            ]))] })
        };
        let (text, notes) = written(
            json!([
                annotated(
                    "slow",
                    json!({ "porten/timeout": "100" }),
                    site("slow.example.com")
                ),
                annotated(
                    "long",
                    json!({ "porten/timeout": "5000" }),
                    site("long.example.com")
                ),
                annotated(
                    "odd",
                    json!({ "porten/timeout": "1m" }),
                    site("odd.example.com")
                ),
                ingress("plain", site("plain.example.com")),
            ]),
            &[],
        );
        let api = "api.shop.svc.cluster.local:8080";
        let web = "web.shop.svc.cluster.local:80";
        let with = |seconds: u64| {
            format!(
                "    reverse_proxy {web} {{\n        timeout {seconds}\n    }}\n    reverse_proxy /api/* {api} {{\n        timeout {seconds}\n    }}\n"
            )
        };
        let without = format!("    reverse_proxy {web}\n    reverse_proxy /api/* {api}\n");
        assert!(
            text.contains(&format!("http://slow.example.com {{\n{}}}", with(120))),
            "{text}"
        );
        assert!(
            text.contains(&format!("http://long.example.com {{\n{}}}", with(300))),
            "{text}"
        );
        assert!(
            text.contains(&format!("http://odd.example.com {{\n{without}}}")),
            "{text}"
        );
        assert!(
            text.contains(&format!("http://plain.example.com {{\n{without}}}")),
            "{text}"
        );
        assert_eq!(
            notes,
            [
                "Ingress shop/long: porten/timeout 5000 is more than max_timeout (300) allows, so its routes have 300",
                "Ingress shop/odd: porten/timeout \"1m\" is not a number of seconds, so its routes have the default of 60",
            ]
        );
        // What it becomes is a site the Proxyfile could have.
        Config::parse(&text).unwrap();
    }

    #[test]
    fn a_path_keeps_the_timeout_of_the_ingress_that_has_it() {
        let mut later = annotated(
            "later",
            json!({ "porten/timeout": "3600" }),
            json!({ "rules": [rule("a.example.com", json!([
                path("/", "Prefix", to("web", json!(80))),
                path("/api", "Prefix", to("api", json!(8080))),
            ]))] }),
        );
        later["metadata"]["creationTimestamp"] = json!("2026-11-02T10:00:00Z");
        let options = Ingress {
            max_timeout: 3600,
            ..Ingress::default()
        };
        let mut wanted = wanted(
            &options,
            &json!({ "items": [
                ingress("first", json!({ "rules": [rule("a.example.com", json!([
                    path("/", "Prefix", to("web", json!(80))),
                ]))] })),
                later,
            ] }),
            &the_services(),
            "cluster.local",
        );
        let sites = sites(&mut wanted, &BTreeSet::new(), Path::new("/data"), 8080);
        let text: String = sites.into_iter().map(|(_, site)| site).collect();
        assert!(
            text.contains(
                "    reverse_proxy web.shop.svc.cluster.local:80\n    reverse_proxy /api/* api.shop.svc.cluster.local:8080 {\n        timeout 3600\n    }\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn an_ingress_becomes_a_site() {
        let (text, notes) = written(
            json!([ingress(
                "web",
                json!({
                    "tls": [{ "hosts": ["shop.example.com"], "secretName": "shop-tls" }],
                    "rules": [rule("shop.example.com", json!([
                        path("/api", "Prefix", to("api", json!(8080))),
                        path("/healthz", "Exact", to("api", json!("admin"))),
                        path("/", "Prefix", to("web", json!("http"))),
                    ]))],
                })
            )]),
            &[("shop", "shop-tls")],
        );
        assert_eq!(notes, Vec::<String>::new());
        assert_eq!(
            text,
            r#"
# Ingress shop/web
shop.example.com {
    tls "/data/porten/ingress/shop.shop-tls.crt" "/data/porten/ingress/shop.shop-tls.key"
    reverse_proxy web.shop.svc.cluster.local:80
    reverse_proxy /api/* api.shop.svc.cluster.local:8080
    reverse_proxy /healthz api.shop.svc.cluster.local:9000
}
"#
        );
        // What it becomes is a config like any other.
        let config = Config::parse(&text.replace("tls \"/data/porten/ingress/shop.shop-tls.crt\" \"/data/porten/ingress/shop.shop-tls.key\"", "tls internal")).unwrap();
        assert_eq!(config.sites.len(), 1);
    }

    #[test]
    fn hosts_are_plain_http_unless_tls_names_them() {
        let (text, notes) = written(
            json!([ingress(
                "web",
                json!({
                    "tls": [
                        { "hosts": ["auto.example.com"] },
                        { "hosts": ["late.example.com"], "secretName": "not-there-yet" },
                    ],
                    "rules": [
                        rule("plain.example.com", json!([path("/", "Prefix", to("web", json!(80)))])),
                        rule("auto.example.com", json!([path("/", "Prefix", to("web", json!(80)))])),
                        rule("late.example.com", json!([path("/", "Prefix", to("web", json!(80)))])),
                        rule("*.wild.example.com", json!([path("/", "ImplementationSpecific", to("web", json!(80)))])),
                    ],
                })
            )]),
            &[],
        );
        assert!(
            text.contains("\nhttp://plain.example.com {\n    reverse_proxy web.shop"),
            "{text}"
        );
        // Named under tls without a Secret: the proxy obtains a certificate.
        assert!(
            text.contains("\nauto.example.com {\n    reverse_proxy web.shop"),
            "{text}"
        );
        assert!(
            text.contains("\nlate.example.com {\n    tls internal\n    reverse_proxy"),
            "{text}"
        );
        assert!(text.contains("\nhttp://*.wild.example.com {\n"), "{text}");
        assert_eq!(
            notes,
            [
                "Ingress shop/web: the Secret shop/not-there-yet holds no usable certificate, so late.example.com gets one of the proxy's own"
            ]
        );
    }

    #[test]
    fn what_cannot_be_served_is_left_out_and_said() {
        let (text, notes) = written(
            json!([ingress(
                "web",
                json!({
                    "rules": [
                        rule("a.example.com", json!([
                            path("/ok", "Prefix", to("web", json!(80))),
                            path("/gone", "Prefix", to("missing", json!(80))),
                            path("/port", "Prefix", to("web", json!(81))),
                            path("/name", "Prefix", to("web", json!("metrics"))),
                            path("/else", "Prefix", to("web", json!(80))),
                            path("/old", "Prefix", to("legacy", json!(443))),
                            path("/files", "Prefix", json!({ "resource": { "kind": "Bucket", "name": "x" } })),
                        ])),
                    ],
                })
            )]),
            &[],
        );
        assert_eq!(
            text,
            "\n# Ingress shop/web\nhttp://a.example.com {\n    reverse_proxy /else/* web.shop.svc.cluster.local:80\n    reverse_proxy /ok/* web.shop.svc.cluster.local:80\n}\n"
        );
        assert_eq!(
            notes,
            [
                "Ingress shop/web: there is no Service shop/missing",
                "Ingress shop/web: the Service shop/web has no port 81",
                "Ingress shop/web: the Service shop/web has no port metrics",
                "Ingress shop/web: the Service shop/legacy only names another place (old.example.net), and those are not followed; name it in the Proxyfile",
                "Ingress shop/web: only Services can be backends",
            ]
        );
    }

    #[test]
    fn a_service_that_names_another_place_is_not_followed() {
        // Wherever its owner has it point: this machine, where the admin
        // port takes a request from here for the operator's; a Service of
        // another namespace; the address a cloud keeps credentials at.
        for elsewhere in [
            "localhost",
            "kubernetes.default.svc",
            "db.other.svc.cluster.local",
            "169.254.169.254",
            "partner.example.net",
        ] {
            let services = services(&json!({ "items": [
                { "metadata": { "namespace": "shop", "name": "anywhere" },
                  "spec": { "type": "ExternalName", "externalName": elsewhere } },
            ]}));
            let ingresses = json!({ "items": [ingress("web", json!({
                "rules": [rule("a.example.com", json!([
                    path("/", "Prefix", to("anywhere", json!(9180))),
                ]))],
            }))]});
            let mut asked = wanted(&Ingress::default(), &ingresses, &services, "cluster.local");
            let made = sites(&mut asked, &BTreeSet::new(), Path::new("/data"), 8080);
            assert!(made.is_empty(), "{elsewhere}: {made:?}");
            assert!(
                asked.notes[0].contains("only names another place"),
                "{:?}",
                asked.notes
            );
        }
    }

    #[test]
    fn a_host_is_one_namespaces() {
        let older = ingress(
            "web",
            json!({
                "tls": [{ "hosts": ["shop.example.com"], "secretName": "shop-tls" }],
                "rules": [rule("shop.example.com", json!([path("/", "Prefix", to("web", json!(80)))]))],
            }),
        );
        // Someone else's Ingress, newer, for a path on that host and for a
        // certificate of its own for it; and for a host that is free.
        let mut theirs = ingress(
            "theirs",
            json!({
                "tls": [{ "hosts": ["shop.example.com", "plain.example.com"], "secretName": "mine" }],
                "rules": [
                    rule("shop.example.com", json!([path("/login", "Prefix", to("web", json!(80)))])),
                    rule("free.example.com", json!([path("/", "Prefix", to("web", json!(80)))])),
                ],
            }),
        );
        theirs["metadata"]["namespace"] = json!("other");
        theirs["metadata"]["creationTimestamp"] = json!("2026-11-02T10:00:00Z");
        // One of the same namespace as the first adds to its host as before.
        let mut also = ingress(
            "also",
            json!({
                "rules": [rule("shop.example.com", json!([path("/cart", "Prefix", to("api", json!(8080)))]))],
            }),
        );
        also["metadata"]["creationTimestamp"] = json!("2026-11-03T10:00:00Z");

        let (text, notes) = written(
            json!([also, theirs, older]),
            &[("shop", "shop-tls"), ("other", "mine")],
        );
        assert_eq!(
            text,
            "\n# Ingress other/theirs\nhttp://free.example.com {\n    reverse_proxy web.other.svc.cluster.local:80\n}\n\
             \n# Ingress shop/also, Ingress shop/web\nshop.example.com {\n    tls \"/data/porten/ingress/shop.shop-tls.crt\" \"/data/porten/ingress/shop.shop-tls.key\"\n    \
             reverse_proxy web.shop.svc.cluster.local:80\n    reverse_proxy /cart/* api.shop.svc.cluster.local:8080\n}\n"
        );
        assert_eq!(
            notes,
            [
                "Ingress other/theirs: shop.example.com is served for the namespace shop, which had it first"
            ]
        );
    }

    #[test]
    fn a_name_is_held_to_what_a_name_may_be() {
        for name in ["shop-tls", "a", "a.b-c.1", &"a".repeat(253)] {
            assert!(object_name(name), "{name}");
        }
        for name in [
            "",
            "a/../b",
            "a#b",
            "a\"b",
            "A",
            "a_b",
            "-a",
            "a-",
            ".a",
            "a b",
            &"a".repeat(254),
        ] {
            assert!(!object_name(name), "{name}");
        }
        // The files of a Secret have names that a directory takes, however
        // long the Secret's own is, and two long ones do not share theirs.
        let dir = Path::new("/data");
        let long = |end: &str| ("shop".to_string(), format!("{}{end}", "a".repeat(240)));
        let (cert, key) = files(dir, &long("x"));
        assert!(cert.file_name().unwrap().len() < 255 && key.file_name().unwrap().len() < 255);
        assert_ne!(files(dir, &long("x")), files(dir, &long("y")));
        assert_eq!(
            files(dir, &("shop".into(), "shop-tls".into())).0,
            Path::new("/data/shop.shop-tls.crt")
        );
    }

    /// What an Ingress says ends up in the config's text. Whoever may
    /// create an Ingress must not be able to write config with it.
    #[test]
    fn nothing_in_an_ingress_can_write_config() {
        let hostile_paths = [
            "/a b",
            "/a\n}\n:9 {\nfile_server",
            "/{$HOME}",
            "/x#y",
            "/\"q\"",
            "/a*",
            "/{rest}",
            "no-slash",
            "/a\tb",
            "/a\\b",
        ];
        let paths: Vec<Value> = hostile_paths
            .iter()
            .map(|p| path(p, "Prefix", to("web", json!(80))))
            .collect();
        let hostile_hosts = [
            "a.example.com {\n file_server\n}",
            "a b.example.com",
            "http://x.example.com",
            "x.example.com:99",
            "UPPER.example.com",
            "-a.example.com",
            "a..example.com",
            "*.*.example.com",
            "{$HOST}",
        ];
        let mut rules: Vec<Value> = hostile_hosts
            .iter()
            .map(|h| rule(h, json!([path("/", "Prefix", to("web", json!(80)))])))
            .collect();
        rules.push(rule("fine.example.com", json!(paths)));
        rules.push(rule(
            "fine.example.com",
            json!([path("/ok", "Prefix", to("web", json!(80)))]),
        ));
        let (text, notes) = written(json!([ingress("web", json!({ "rules": rules }))]), &[]);
        assert_eq!(
            text,
            "\n# Ingress shop/web\nhttp://fine.example.com {\n    reverse_proxy /ok/* web.shop.svc.cluster.local:80\n}\n"
        );
        assert_eq!(notes.len(), hostile_paths.len() + hostile_hosts.len());

        // Names of Ingresses, namespaces and Services are held to DNS names
        // by the API itself; a Service's external name is not.
        let odd = services(&json!({ "items": [
            { "metadata": { "namespace": "shop", "name": "odd" },
              "spec": { "type": "ExternalName", "externalName": "x.example.net {\n}" } },
        ]}));
        let wanted = wanted(
            &Ingress::default(),
            &json!({ "items": [ingress("web", json!({ "defaultBackend": to("odd", json!(80)) }))] }),
            &odd,
            "cluster.local",
        );
        assert!(wanted.sites.is_empty());
    }

    #[test]
    fn only_its_own_class_and_the_older_ingress_first() {
        let mut newer = ingress(
            "newer",
            json!({
                "rules": [rule("a.example.com", json!([
                    path("/", "Prefix", to("api", json!(8080))),
                    path("/new", "Prefix", to("api", json!(8080))),
                ]))],
            }),
        );
        newer["metadata"]["creationTimestamp"] = json!("2026-11-02T10:00:00Z");
        let older = ingress(
            "older",
            json!({
                "defaultBackend": to("web", json!(80)),
                "rules": [rule("a.example.com", json!([path("/", "Prefix", to("web", json!(80)))]))],
            }),
        );
        let theirs = ingress(
            "theirs",
            json!({
                "ingressClassName": "nginx",
                "rules": [rule("b.example.com", json!([path("/", "Prefix", to("web", json!(80)))]))],
            }),
        );
        // The class as it was written before Ingresses had a field for it.
        let mut legacy = ingress(
            "legacy",
            json!({
                "rules": [rule("c.example.com", json!([path("/", "Prefix", to("web", json!(80)))]))],
            }),
        );
        legacy["spec"]
            .as_object_mut()
            .unwrap()
            .remove("ingressClassName");
        legacy["metadata"]["annotations"] = json!({ "kubernetes.io/ingress.class": "porten" });
        let mut unclassed = ingress(
            "unclassed",
            json!({
                "rules": [rule("d.example.com", json!([path("/", "Prefix", to("web", json!(80)))]))],
            }),
        );
        unclassed["spec"]
            .as_object_mut()
            .unwrap()
            .remove("ingressClassName");

        let (text, notes) = written(json!([newer, older, theirs, legacy, unclassed]), &[]);
        assert_eq!(
            text,
            r#"
# Ingress shop/older
:8080 {
    reverse_proxy web.shop.svc.cluster.local:80
}

# Ingress shop/newer, Ingress shop/older
http://a.example.com {
    reverse_proxy web.shop.svc.cluster.local:80
    reverse_proxy /new/* api.shop.svc.cluster.local:8080
}

# Ingress shop/legacy
http://c.example.com {
    reverse_proxy web.shop.svc.cluster.local:80
}
"#
        );
        assert_eq!(
            notes,
            ["Ingress shop/newer: a.example.com/* is already served by an older Ingress"]
        );
    }

    #[test]
    fn a_site_the_proxyfile_already_has_is_left_out() {
        let base = "{\n ingress\n}\nhttp://a.example.com {\n file_server\n}\n";
        let (text, _) = written(
            json!([ingress(
                "web",
                json!({
                    "rules": [
                        rule("a.example.com", json!([path("/", "Prefix", to("web", json!(80)))])),
                        rule("b.example.com", json!([path("/", "Prefix", to("web", json!(80)))])),
                    ],
                })
            )]),
            &[],
        );
        let sites: Vec<(String, String)> = text
            .split("\n# Ingress ")
            .skip(1)
            .map(|site| {
                let host = if site.contains("a.example.com") {
                    "a.example.com"
                } else {
                    "b.example.com"
                };
                (host.to_string(), format!("\n# Ingress {site}"))
            })
            .collect();
        let mut notes = Vec::new();
        let (text, config) = combine(base, &sites, &mut notes).unwrap();
        assert_eq!(config.sites.len(), 2);
        assert!(text.contains("http://b.example.com {"));
        assert!(!text.contains("# Ingress shop/web\nhttp://a.example.com"));
        assert_eq!(notes.len(), 1);
        assert!(
            notes[0].starts_with("the site for a.example.com was left out: "),
            "{}",
            notes[0]
        );
    }

    #[test]
    fn a_host_of_the_proxyfile_is_its_own_however_it_is_served() {
        // Served over HTTPS in the Proxyfile, with a site for many names
        // next to it.
        let base = "{\n ingress\n}\nshop.example.com {\n tls internal\n file_server\n}\n\
                    *.apps.example.com {\n tls internal\n basic_auth ada $2b$04$abcdefghijklmnopqrstuuDJbC1vPjPg2mfqXJ3uVUuvO0dDNd42a\n file_server\n}\n";
        let site = |host: &str| {
            (
                host.to_string(),
                format!("\n# Ingress x/y\nhttp://{host} {{\n    reverse_proxy 10.0.0.1:80\n}}\n"),
            )
        };
        let asked = [
            // Plain HTTP for the HTTPS site: its redirect, and the answers
            // to whoever checks that the site may have its certificate.
            site("shop.example.com"),
            // One name out from under the rules of the site for many.
            site("one.apps.example.com"),
            site("deep.one.apps.example.com"),
            // A site for many names that the Proxyfile's is among.
            site("*.example.com"),
            site("*.one.apps.example.com"),
            // Hosts that are nobody's yet.
            site("free.example.com"),
            site("apps.example.com"),
            site("*.other.example.com"),
        ];
        let mut notes = Vec::new();
        let (text, config) = combine(base, &asked, &mut notes).unwrap();
        for free in [
            "http://free.example.com {",
            "http://apps.example.com {",
            "http://*.other.example.com {",
        ] {
            assert!(text.contains(free), "{free} in {text}");
        }
        assert_eq!(config.sites.len(), 5);
        assert_eq!(notes.len(), 5, "{notes:?}");
        for (note, host) in notes.iter().zip([
            "shop.example.com",
            "one.apps.example.com",
            "deep.one.apps.example.com",
            "*.example.com",
            "*.one.apps.example.com",
        ]) {
            assert!(
                note.starts_with(&format!(
                    "the site for {host} was left out: the Proxyfile has a site for "
                )),
                "{note}"
            );
        }
    }

    /// A Proxyfile that asks for Ingresses, a pretend cluster, and the
    /// provider between them.
    async fn provider(
        extra: &str,
    ) -> (
        tempfile::TempDir,
        std::sync::Arc<Mutex<crate::kube::fake::Cluster>>,
        Provider,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("Proxyfile");
        let storage = dir.path().join("data");
        std::fs::write(
            &file,
            format!("{{\n    ingress\n    http_port 8080\n    https_port 8443\n    storage {}\n}}\n{extra}", storage.display()),
        )
        .unwrap();
        let (cluster, address) = cluster().await;
        let provider = Provider::with(FileProvider::new(file, false), Api::at(&address));
        (dir, cluster, provider)
    }

    fn certificate_for(host: &str) -> (String, String) {
        let made = rcgen::generate_simple_self_signed(vec![host.to_string()]).unwrap();
        (made.cert.pem(), made.signing_key.serialize_pem())
    }

    const INGRESS: &str = "/apis/networking.k8s.io/v1/namespaces/shop/ingresses/web";
    const SECRET: &str = "/api/v1/namespaces/shop/secrets/shop-tls";

    fn shop() -> Value {
        ingress(
            "web",
            json!({
                "tls": [{ "hosts": ["shop.example.com"], "secretName": "shop-tls" }],
                "rules": [rule("shop.example.com", json!([path("/", "Prefix", to("web", json!("http")))]))],
            }),
        )
    }

    #[tokio::test]
    async fn loads_the_file_and_the_cluster() {
        let (dir, cluster, provider) =
            provider("http://file.example.com {\n    file_server\n}\n").await;
        // Nothing in the cluster yet: the file alone, on both ports.
        let config = provider.load().await.unwrap();
        assert_eq!(config.sites.len(), 1);
        assert_eq!(
            config.listeners().into_iter().collect::<Vec<_>>(),
            [(8080, false), (8443, true)]
        );

        let (cert, key) = certificate_for("shop.example.com");
        {
            let mut cluster = cluster.lock().unwrap();
            cluster.put(INGRESS, shop());
            cluster.put(
                "/api/v1/namespaces/shop/services/web",
                service("shop", "web", json!([{ "name": "http", "port": 80 }])),
            );
            cluster.put(
                SECRET,
                json!({
                    "metadata": { "resourceVersion": "7" },
                    "data": { "tls.crt": STANDARD.encode(&cert), "tls.key": STANDARD.encode(&key) },
                }),
            );
        }
        let config = provider.load().await.unwrap();
        assert_eq!(config.sites.len(), 2);
        let source = provider.source();
        assert!(source.starts_with("{\n    ingress\n"), "{source}");
        assert!(
            source.contains("# Ingress shop/web\nshop.example.com {\n    tls \""),
            "{source}"
        );
        assert!(
            source.contains("    reverse_proxy web.shop.svc.cluster.local:80\n"),
            "{source}"
        );

        // The certificate is in files that only the proxy can read.
        let files = dir.path().join("data/ingress");
        let key_file = files.join("shop.shop-tls.key");
        assert_eq!(std::fs::read_to_string(&key_file).unwrap(), key);
        assert_eq!(
            std::fs::read_to_string(files.join("shop.shop-tls.crt")).unwrap(),
            cert
        );
        assert_eq!(
            std::fs::metadata(&key_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&files).unwrap().permissions().mode() & 0o777,
            0o700
        );

        // A Secret that holds no certificate does not stop the rest.
        cluster.lock().unwrap().put(
            SECRET,
            json!({
                "metadata": { "resourceVersion": "8" },
                "data": { "tls.crt": STANDARD.encode("junk"), "tls.key": STANDARD.encode(&key) },
            }),
        );
        let config = provider.load().await.unwrap();
        assert_eq!(config.sites.len(), 2);
        assert!(
            provider
                .source()
                .contains("shop.example.com {\n    tls internal\n")
        );
        assert!(!key_file.exists());

        // An API that refuses says what it refused.
        cluster.lock().unwrap().forbidden = vec!["GET"];
        assert_eq!(
            provider.load().await.unwrap_err(),
            "cannot list Ingresses: the Kubernetes API answered 403: secrets is forbidden (the pod's service account needs a Role that allows it)"
        );
    }

    #[tokio::test]
    async fn one_secret_does_not_keep_the_rest_from_loading() {
        let (dir, cluster, provider) = provider("").await;
        // A Secret whose name is as long as a name may be, which is longer
        // than the name of a file may be once the namespace is put before
        // it; and one that is not there at all.
        let long = "a".repeat(253);
        let (cert, key) = certificate_for("long.example.com");
        let site = |name: &str, host: &str, secret: &str| {
            let mut ingress = ingress(
                name,
                json!({
                    "tls": [{ "hosts": [host], "secretName": secret }],
                    "rules": [rule(host, json!([path("/", "Prefix", to("web", json!("http")))]))],
                }),
            );
            ingress["metadata"]["name"] = json!(name);
            ingress
        };
        {
            let mut cluster = cluster.lock().unwrap();
            let at =
                |name: &str| format!("/apis/networking.k8s.io/v1/namespaces/shop/ingresses/{name}");
            cluster.put(&at("long"), site("long", "long.example.com", &long));
            cluster.put(&at("gone"), site("gone", "gone.example.com", "not-there"));
            cluster.put(
                "/api/v1/namespaces/shop/services/web",
                service("shop", "web", json!([{ "name": "http", "port": 80 }])),
            );
            cluster.put(
                &format!("/api/v1/namespaces/shop/secrets/{long}"),
                json!({
                    "metadata": { "resourceVersion": "7" },
                    "data": { "tls.crt": STANDARD.encode(&cert), "tls.key": STANDARD.encode(&key) },
                }),
            );
        }
        // Both sites load: the first with its certificate, in files whose
        // names fit, and the second with one of the proxy's own.
        let config = provider.load().await.unwrap();
        assert_eq!(config.sites.len(), 2);
        let source = provider.source();
        assert!(
            source.contains("long.example.com {\n    tls \""),
            "{source}"
        );
        assert!(
            source.contains("gone.example.com {\n    tls internal\n"),
            "{source}"
        );
        let files: Vec<String> = std::fs::read_dir(dir.path().join("data/ingress"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(files.len(), 2, "{files:?}");
        assert!(files.iter().all(|name| name.len() < 255), "{files:?}");
    }

    #[tokio::test]
    async fn without_the_option_the_cluster_is_never_asked() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("Proxyfile");
        std::fs::write(&file, ":8080 {\n    file_server\n}\n").unwrap();
        let (cluster, address) = cluster().await;
        let provider = Provider::with(FileProvider::new(file, false), Api::at(&address));
        assert_eq!(provider.load().await.unwrap().sites.len(), 1);
        assert_eq!(provider.source(), ":8080 {\n    file_server\n}\n");
        assert!(cluster.lock().unwrap().calls.is_empty());
    }

    #[tokio::test]
    async fn keeps_to_the_namespaces_it_is_given() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("Proxyfile");
        std::fs::write(&file, "{\n    ingress in shop blog\n}\n").unwrap();
        let (cluster, address) = cluster().await;
        let provider = Provider::with(FileProvider::new(file, false), Api::at(&address));
        let simple = |host: &str| {
            json!({
                "rules": [rule(host, json!([path("/", "Prefix", to("web", json!(80)))]))],
            })
        };
        let mut elsewhere = ingress("web", simple("other.example.com"));
        elsewhere["metadata"]["namespace"] = json!("other");
        {
            let mut cluster = cluster.lock().unwrap();
            cluster.put(INGRESS, ingress("web", simple("shop.example.com")));
            cluster.put(
                "/apis/networking.k8s.io/v1/namespaces/other/ingresses/web",
                elsewhere,
            );
            for namespace in ["shop", "other"] {
                cluster.put(
                    &format!("/api/v1/namespaces/{namespace}/services/web"),
                    service(namespace, "web", json!([{ "port": 80 }])),
                );
            }
        }
        let config = provider.load().await.unwrap();
        assert_eq!(config.sites.len(), 1);
        assert!(provider.source().contains("http://shop.example.com {"));
        // Nothing was asked of the cluster as a whole.
        let calls = cluster.lock().unwrap().calls.clone();
        assert_eq!(
            calls,
            [
                "GET /apis/networking.k8s.io/v1/namespaces/shop/ingresses?resourceVersion=0",
                "GET /apis/networking.k8s.io/v1/namespaces/blog/ingresses?resourceVersion=0",
                "GET /api/v1/namespaces/blog/services?resourceVersion=0",
                "GET /api/v1/namespaces/shop/services?resourceVersion=0",
                "GET /apis/discovery.k8s.io/v1/namespaces/blog/endpointslices?resourceVersion=0",
                "GET /apis/discovery.k8s.io/v1/namespaces/shop/endpointslices?resourceVersion=0",
                // For its own address, in its own namespace.
                "GET /api/v1/namespaces/edge/pods/porten-abc",
            ]
        );
        // In each namespace, one watch for Ingresses and one for pods.
        assert!(!changes(&provider).await);
        let calls = cluster.lock().unwrap().calls.clone();
        let watches: Vec<&String> = calls.iter().filter(|c| c.starts_with("WATCH")).collect();
        assert_eq!(watches.len(), 4, "{watches:?}");
        assert!(
            watches
                .iter()
                .any(|w| w.contains("/namespaces/shop/endpointslices?watch=1"))
        );
        assert!(
            watches
                .iter()
                .any(|w| w.contains("/namespaces/blog/ingresses?watch=1"))
        );
    }

    /// The pods of a Service in namespace `shop`, as the cluster lists them.
    fn slice(service: &str, version: &str, ports: Value, endpoints: Value) -> Value {
        json!({
            "metadata": {
                "namespace": "shop",
                "name": format!("{service}-x1"),
                "resourceVersion": version,
                "labels": { "kubernetes.io/service-name": service },
            },
            "addressType": "IPv4",
            "ports": ports,
            "endpoints": endpoints,
        })
    }

    fn pod(address: &str, ready: Value) -> Value {
        match ready {
            Value::Null => json!({ "addresses": [address] }),
            ready => json!({ "addresses": [address], "conditions": { "ready": ready } }),
        }
    }

    #[test]
    fn requests_go_to_the_pods_that_are_ready() {
        let mut services = the_services();
        add_pods(
            &mut services,
            &json!({ "items": [
                // The Service's port 80, named http, is 8080 on the pods.
                slice("web", "1", json!([{ "name": "http", "port": 8080 }]), json!([
                    pod("10.42.0.5", json!(true)),
                    pod("10.42.0.6", json!(false)),
                    pod("10.42.0.7", Value::Null),
                    pod("fd00::5", json!(true)),
                    pod("10.42.0.8 {", json!(true)),
                ])),
                // A second slice of the same Service adds to the first.
                slice("web", "1", json!([{ "name": "http", "port": 8080 }]), json!([pod("10.42.0.9", json!(true))])),
                // Two ports, one without a name.
                slice("api", "1", json!([{ "port": 3000 }, { "name": "admin", "port": 9001 }]), json!([pod("10.42.1.1", json!(true))])),
                // Pods of a Service that is not there.
                slice("ghost", "1", json!([{ "port": 80 }]), json!([pod("10.42.9.9", json!(true))])),
            ]}),
        );
        let ingresses = json!({ "items": [ingress("web", json!({
            "rules": [rule("shop.example.com", json!([
                path("/", "Prefix", to("web", json!("http"))),
                path("/api", "Prefix", to("api", json!(8080))),
                path("/admin", "Prefix", to("api", json!("admin"))),
            ]))],
        }))]});
        let mut asked = wanted(&Ingress::default(), &ingresses, &services, "cluster.local");
        let made = sites(&mut asked, &BTreeSet::new(), Path::new("/data"), 8080);
        assert_eq!(
            made[0].1,
            "\n# Ingress shop/web\nhttp://shop.example.com {\n    reverse_proxy 10.42.0.5:8080 10.42.0.7:8080 10.42.0.9:8080 [fd00::5]:8080\n    reverse_proxy /admin/* 10.42.1.1:9001\n    reverse_proxy /api/* 10.42.1.1:3000\n}\n"
        );
        assert_eq!(Config::parse(&made[0].1).unwrap().sites.len(), 1);

        // Every pod of a Service gone: its name again.
        let mut services = the_services();
        add_pods(
            &mut services,
            &json!({ "items": [
                slice("web", "2", json!([{ "name": "http", "port": 8080 }]), json!([pod("10.42.0.5", json!(false))])),
            ]}),
        );
        let mut none_ready = wanted(&Ingress::default(), &ingresses, &services, "cluster.local");
        let without = sites(&mut none_ready, &BTreeSet::new(), Path::new("/data"), 8080);
        let text = &without[0].1;
        assert!(
            text.contains("    reverse_proxy web.shop.svc.cluster.local:80\n"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn follows_pods_as_they_come_and_go() {
        let (_dir, cluster, provider) = provider("").await;
        const SLICE: &str = "/apis/discovery.k8s.io/v1/namespaces/shop/endpointslices/web-x1";
        let pods = |version: &str, addresses: &[&str]| {
            let endpoints: Vec<Value> = addresses.iter().map(|a| pod(a, json!(true))).collect();
            slice(
                "web",
                version,
                json!([{ "name": "http", "port": 8080 }]),
                json!(endpoints),
            )
        };
        {
            let mut cluster = cluster.lock().unwrap();
            cluster.put(INGRESS, shop());
            cluster.put(
                "/api/v1/namespaces/shop/services/web",
                service("shop", "web", json!([{ "name": "http", "port": 80 }])),
            );
            cluster.put(SLICE, pods("90", &["10.42.0.5"]));
        }
        provider.load().await.unwrap();
        assert!(
            provider
                .source()
                .contains("    reverse_proxy 10.42.0.5:8080\n"),
            "{}",
            provider.source()
        );
        assert!(!changes(&provider).await);

        // A pod of some other Service: nothing to do with these sites.
        let event = |kind: &str, object: &Value| json!({ "type": kind, "object": object });
        let other = slice(
            "other",
            "201",
            json!([{ "port": 80 }]),
            json!([pod("10.42.7.7", json!(true))]),
        );
        cluster.lock().unwrap().events.push(event("ADDED", &other));
        assert!(!changes(&provider).await);

        // A second pod of ours becomes ready.
        let two = pods("202", &["10.42.0.5", "10.42.0.6"]);
        cluster.lock().unwrap().put(SLICE, two.clone());
        cluster.lock().unwrap().events.push(event("MODIFIED", &two));
        assert!(changes(&provider).await);
        assert_eq!(versions(&provider, What::Pods), ["202"]);
        provider.load().await.unwrap();
        assert!(
            provider
                .source()
                .contains("    reverse_proxy 10.42.0.5:8080 10.42.0.6:8080\n"),
            "{}",
            provider.source()
        );
    }

    #[tokio::test]
    async fn without_leave_to_read_pods_it_uses_the_services_name() {
        let (_dir, cluster, provider) = provider("").await;
        {
            let mut cluster = cluster.lock().unwrap();
            cluster.put(INGRESS, shop());
            cluster.put(
                "/api/v1/namespaces/shop/services/web",
                service("shop", "web", json!([{ "name": "http", "port": 80 }])),
            );
            cluster.put(
                "/apis/discovery.k8s.io/v1/namespaces/shop/endpointslices/web-x1",
                slice(
                    "web",
                    "90",
                    json!([{ "name": "http", "port": 8080 }]),
                    json!([pod("10.42.0.5", json!(true))]),
                ),
            );
            cluster.refused = vec!["endpointslices"];
        }
        provider.load().await.unwrap();
        assert!(
            provider
                .source()
                .contains("    reverse_proxy web.shop.svc.cluster.local:80\n"),
            "{}",
            provider.source()
        );
        let notes = provider.seen.lock().unwrap().notes.clone();
        assert!(
            notes.iter().any(|note| note
                .starts_with("cannot list EndpointSlices: the Kubernetes API answered 403")
                && note
                    .ends_with("requests go to each Service by its name instead of to its pods")),
            "{notes:?}"
        );
        // And it does not keep asking for a watch it will not get.
        assert!(!changes(&provider).await);
        let calls = cluster.lock().unwrap().calls.clone();
        assert!(
            !calls
                .iter()
                .any(|call| call.starts_with("WATCH") && call.contains("endpointslices")),
            "{calls:?}"
        );
    }

    const CLASS: &str = "/apis/gateway.networking.k8s.io/v1/gatewayclasses/porten";
    const GATEWAY: &str = "/apis/gateway.networking.k8s.io/v1/namespaces/shop/gateways/main";
    const ROUTE: &str = "/apis/gateway.networking.k8s.io/v1/namespaces/shop/httproutes/web";

    /// A Proxyfile that asks for Gateways, and a cluster with a class, a
    /// Gateway, a route and the Service with one pod that the route names.
    async fn gateways(
        option: &str,
    ) -> (
        tempfile::TempDir,
        std::sync::Arc<Mutex<crate::kube::fake::Cluster>>,
        Provider,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("Proxyfile");
        std::fs::write(
            &file,
            format!("{{\n    {option}\n    ingress_address 192.0.2.10\n    http_port 8080\n    https_port 8443\n    storage {}\n}}\n", dir.path().join("data").display()),
        )
        .unwrap();
        let (cluster, address) = cluster().await;
        let provider = Provider::with(FileProvider::new(file, false), Api::at(&address));
        let meta = |name: &str| json!({ "namespace": "shop", "name": name, "generation": 1, "resourceVersion": "5", "creationTimestamp": "2026-11-01T10:00:00Z" });
        {
            let mut cluster = cluster.lock().unwrap();
            cluster.put(CLASS, json!({ "metadata": { "name": "porten", "generation": 1 }, "spec": { "controllerName": crate::gateway::CONTROLLER } }));
            cluster.put(GATEWAY, json!({
                "metadata": meta("main"),
                "spec": { "gatewayClassName": "porten", "listeners": [{ "name": "web", "port": 80, "protocol": "HTTP", "hostname": "*.example.com" }] },
            }));
            cluster.put(
                ROUTE,
                json!({
                    "metadata": meta("web"),
                    "spec": {
                        "parentRefs": [{ "name": "main" }],
                        "hostnames": ["shop.example.com"],
                        "rules": [{ "backendRefs": [{ "name": "web", "port": 80 }] }],
                    },
                }),
            );
            cluster.put(
                "/api/v1/namespaces/shop/services/web",
                service("shop", "web", json!([{ "name": "http", "port": 80 }])),
            );
            cluster.put(
                "/apis/discovery.k8s.io/v1/namespaces/shop/endpointslices/web-x1",
                slice(
                    "web",
                    "90",
                    json!([{ "name": "http", "port": 8080 }]),
                    json!([pod("10.42.0.5", json!(true))]),
                ),
            );
        }
        (dir, cluster, provider)
    }

    #[tokio::test]
    async fn serves_gateways_and_tells_them_so() {
        let (_dir, cluster, provider) = gateways("gateway").await;
        let config = provider.load().await.unwrap();
        assert_eq!(config.sites.len(), 1);
        assert!(
            provider.source().ends_with("\n# HTTPRoute shop/web\nhttp://shop.example.com {\n    reverse_proxy 10.42.0.5:8080\n}\n"),
            "{}",
            provider.source()
        );
        assert_eq!(provider.seen.lock().unwrap().notes, Vec::<String>::new());

        // The class, the Gateway and the route each have their status.
        let held = |path: &str| cluster.lock().unwrap().objects[path]["status"].clone();
        assert_eq!(held(CLASS)["conditions"][0]["status"], "True");
        assert_eq!(
            held(GATEWAY)["addresses"],
            json!([{ "type": "IPAddress", "value": "192.0.2.10" }])
        );
        assert_eq!(held(GATEWAY)["listeners"][0]["attachedRoutes"], 1);
        assert_eq!(
            held(ROUTE)["parents"][0]["conditions"][0]["reason"],
            "Accepted"
        );
        assert_eq!(patches(&cluster), 3);
        // Loading again writes nothing: all three say what they should.
        provider.load().await.unwrap();
        assert_eq!(patches(&cluster), 3);
        // No Ingress was asked for.
        assert!(
            !cluster
                .lock()
                .unwrap()
                .calls
                .iter()
                .any(|call| call.contains("/ingresses"))
        );

        // The route changes: seen at once, and served.
        assert!(!changes(&provider).await);
        let mut route = cluster.lock().unwrap().objects[ROUTE].clone();
        route["spec"]["hostnames"] = json!(["shop.example.com", "www.example.com"]);
        route["metadata"]["resourceVersion"] = json!("201");
        cluster.lock().unwrap().put(ROUTE, route.clone());
        cluster
            .lock()
            .unwrap()
            .events
            .push(json!({ "type": "MODIFIED", "object": route }));
        assert!(changes(&provider).await);
        assert_eq!(provider.load().await.unwrap().sites.len(), 2);

        // Not being allowed to write a status is said, and nothing else suffers.
        cluster.lock().unwrap().objects.get_mut(GATEWAY).unwrap()["status"] = Value::Null;
        cluster.lock().unwrap().forbidden = vec!["PATCH"];
        assert_eq!(provider.load().await.unwrap().sites.len(), 2);
        let notes = provider.seen.lock().unwrap().notes.clone();
        assert!(
            notes
                .iter()
                .any(|note| note
                    .starts_with("cannot write a status: the Kubernetes API answered 403")),
            "{notes:?}"
        );
    }

    /// Listeners that speak no HTTP, on ports kept for the Gateways, with
    /// a TCPRoute and a UDPRoute: both become sites that are a port, and
    /// both are told so. Without kept ports those kinds are not asked for.
    #[tokio::test]
    async fn serves_what_gateways_pass_on_without_http() {
        const TCP: &str = "/apis/gateway.networking.k8s.io/v1/namespaces/shop/tcproutes/db";
        const UDP: &str = "/apis/gateway.networking.k8s.io/v1/namespaces/shop/udproutes/dns";
        let (_dir, cluster, provider) = gateways("gateway\n    gateway_ports 5432 53/udp").await;
        let meta = |name: &str| json!({ "namespace": "shop", "name": name, "generation": 1, "resourceVersion": "7", "creationTimestamp": "2026-11-01T10:00:00Z" });
        {
            let mut cluster = cluster.lock().unwrap();
            let mut gateway = cluster.objects[GATEWAY].clone();
            let listeners = gateway["spec"]["listeners"].as_array_mut().unwrap();
            listeners.push(json!({ "name": "db", "port": 5432, "protocol": "TCP" }));
            listeners.push(json!({ "name": "dns", "port": 53, "protocol": "UDP" }));
            listeners.push(json!({ "name": "other", "port": 6379, "protocol": "TCP" }));
            cluster.put(GATEWAY, gateway);
            let to_web = json!([{ "backendRefs": [{ "name": "web", "port": 80 }] }]);
            cluster.put(TCP, json!({
                "metadata": meta("db"),
                "spec": { "parentRefs": [{ "name": "main", "sectionName": "db" }], "rules": to_web },
            }));
            cluster.put(UDP, json!({
                "metadata": meta("dns"),
                "spec": { "parentRefs": [{ "name": "main", "sectionName": "dns" }], "rules": to_web },
            }));
        }
        let config = provider.load().await.unwrap();
        let source = provider.source();
        assert!(
            source.contains(
                "\n# TCPRoute shop/db\ntcp://:5432 {\n    reverse_proxy 10.42.0.5:8080\n}\n"
            ),
            "{source}"
        );
        assert!(
            source.contains(
                "\n# UDPRoute shop/dns\nudp://:53 {\n    reverse_proxy 10.42.0.5:8080\n}\n"
            ),
            "{source}"
        );
        assert_eq!((config.sites.len(), config.ports.len()), (1, 2));
        // The ports are the ones that were kept, whatever is served there.
        assert_eq!(config.tcp_ports().into_iter().collect::<Vec<_>>(), [5432]);
        assert_eq!(config.udp_ports().into_iter().collect::<Vec<_>>(), [53]);
        let held = |path: &str| cluster.lock().unwrap().objects[path]["status"].clone();
        for route in [TCP, UDP] {
            let conditions = &held(route)["parents"][0]["conditions"];
            assert_eq!(conditions[0]["reason"], "Accepted", "{route}");
            assert_eq!(conditions[1]["reason"], "ResolvedRefs", "{route}");
        }
        let listeners = held(GATEWAY)["listeners"].clone();
        assert_eq!(listeners[1]["attachedRoutes"], 1);
        assert_eq!(listeners[1]["supportedKinds"][0]["kind"], "TCPRoute");
        assert_eq!(listeners[2]["supportedKinds"][0]["kind"], "UDPRoute");
        // A listener on a port that was not kept is told why it is not served.
        assert_eq!(listeners[3]["conditions"][0]["reason"], "PortUnavailable");
        // Loading again writes nothing more.
        let written = patches(&cluster);
        provider.load().await.unwrap();
        assert_eq!(patches(&cluster), written);

        // A cluster whose Gateway API has no such kind yet serves the rest.
        let (_dir, cluster, provider) = gateways("gateway\n    gateway_ports 5432").await;
        cluster.lock().unwrap().missing.push("/tlsroutes");
        let config = provider.load().await.unwrap();
        assert_eq!(config.sites.len(), 1);
        let notes = provider.seen.lock().unwrap().notes.clone();
        assert!(
            notes.contains(
                &"the cluster has no TLSRoutes: its Gateway API is older than the kind".to_string()
            ),
            "{notes:?}"
        );

        // Without ports kept for them, those kinds are not asked for.
        let (_dir, cluster, provider) = gateways("gateway").await;
        provider.load().await.unwrap();
        let calls = cluster.lock().unwrap().calls.clone();
        assert!(
            !calls.iter().any(|call| call.contains("/tcproutes")
                || call.contains("/udproutes")
                || call.contains("/tlsroutes")),
            "{calls:?}"
        );
    }

    /// A GRPCRoute becomes routes of its host for the calls it names, to
    /// pods that are spoken to over HTTP/2, and is told so. A cluster that
    /// has no such kind, or a role from before the proxy read it, serves
    /// everything else all the same.
    #[tokio::test]
    async fn serves_the_calls_of_a_grpc_route() {
        const CALLS: &str = "/apis/gateway.networking.k8s.io/v1/namespaces/shop/grpcroutes/calls";
        let calls = json!({
            "metadata": { "namespace": "shop", "name": "calls", "generation": 1, "resourceVersion": "7", "creationTimestamp": "2026-11-02T10:00:00Z" },
            "spec": {
                "parentRefs": [{ "name": "main" }],
                "hostnames": ["shop.example.com"],
                "rules": [{
                    "matches": [{ "method": { "service": "shop.Orders" } }],
                    "backendRefs": [{ "name": "web", "port": 80 }],
                }],
            },
        });
        let (_dir, cluster, provider) = gateways("gateway").await;
        cluster.lock().unwrap().put(CALLS, calls.clone());
        let config = provider.load().await.unwrap();
        let source = provider.source();
        assert!(
            source.contains(
                "\n# GRPCRoute shop/calls, HTTPRoute shop/web\nhttp://shop.example.com {\n    reverse_proxy 10.42.0.5:8080\n    reverse_proxy /shop.Orders/* h2c://10.42.0.5:8080\n}\n"
            ),
            "{source}"
        );
        assert_eq!(config.sites.len(), 1);
        let held = cluster.lock().unwrap().objects[CALLS]["status"].clone();
        let conditions = &held["parents"][0]["conditions"];
        assert_eq!(conditions[0]["reason"], "Accepted");
        assert_eq!(conditions[1]["reason"], "ResolvedRefs");
        // Loading again writes nothing more.
        let written = patches(&cluster);
        provider.load().await.unwrap();
        assert_eq!(patches(&cluster), written);

        // A Gateway API from before the kind: nothing is said, since
        // nothing is amiss.
        let (_dir, cluster, provider) = gateways("gateway").await;
        cluster.lock().unwrap().missing.push("/grpcroutes");
        let config = provider.load().await.unwrap();
        assert_eq!(config.sites.len(), 1);
        let notes = provider.seen.lock().unwrap().notes.clone();
        assert!(
            !notes.iter().any(|note| note.contains("GRPCRoute")),
            "{notes:?}"
        );

        // A role that does not let the proxy read them: said, and the rest
        // is served.
        let (_dir, cluster, provider) = gateways("gateway").await;
        {
            let mut cluster = cluster.lock().unwrap();
            cluster.put(CALLS, calls);
            cluster.refused.push("/grpcroutes");
        }
        let config = provider.load().await.unwrap();
        assert_eq!(config.sites.len(), 1);
        assert!(
            !provider.source().contains("GRPCRoute"),
            "{}",
            provider.source()
        );
        let notes = provider.seen.lock().unwrap().notes.clone();
        assert!(
            notes
                .iter()
                .any(|note| note.starts_with("the proxy may not read GRPCRoutes")),
            "{notes:?}"
        );
    }

    /// A Service says of a port that HTTP/2 is spoken behind it without
    /// TLS, and its pods are then spoken to so, by an Ingress as by a route.
    #[test]
    fn a_service_says_that_its_pods_speak_http2() {
        let list = json!({ "items": [service(
            "shop",
            "mixed",
            json!([
                { "name": "web", "port": 80 },
                { "name": "calls", "port": 50051, "appProtocol": "kubernetes.io/h2c" },
                { "name": "other", "port": 9000, "appProtocol": "example.com/custom" },
            ]),
        )] });
        let mut known = services(&list);
        let named = ("shop".to_string(), "mixed".to_string());
        assert_eq!(
            known[&named].h2c.iter().copied().collect::<Vec<_>>(),
            [50051]
        );
        let service = known.get_mut(&named).unwrap();
        for (port, pod) in [
            ("web", "10.42.0.5:8080"),
            ("calls", "10.42.0.5:50051"),
            ("other", "10.42.0.5:9000"),
        ] {
            (service.pods.entry(port.to_string()).or_default()).insert(pod.to_string());
        }
        let mut wanted = BTreeSet::new();
        let mut reached = |port: u64, spoken| {
            pods_of(
                &named,
                Port::Number(port),
                spoken,
                &known,
                "cluster.local",
                &mut wanted,
            )
        };
        assert_eq!(reached(80, Spoken::AsSaid).unwrap(), "10.42.0.5:8080");
        assert_eq!(
            reached(50051, Spoken::AsSaid).unwrap(),
            "h2c://10.42.0.5:50051"
        );
        assert_eq!(reached(9000, Spoken::AsSaid).unwrap(), "10.42.0.5:9000");
        // What a route of gRPC sends to is HTTP/2 whatever is said, and
        // what a port passes on is whatever it is.
        assert_eq!(reached(80, Spoken::Two).unwrap(), "h2c://10.42.0.5:8080");
        assert_eq!(reached(50051, Spoken::Whatever).unwrap(), "10.42.0.5:50051");
    }

    #[tokio::test]
    async fn gateways_and_ingresses_side_by_side_and_in_their_namespaces() {
        // Both kinds, each in its own namespaces.
        let (_dir, cluster, provider) = gateways("gateway in shop\n    ingress in blog").await;
        let mut blog = ingress(
            "blog",
            json!({
                "rules": [rule("blog.example.com", json!([path("/", "Prefix", to("posts", json!(80)))]))],
            }),
        );
        blog["metadata"]["namespace"] = json!("blog");
        cluster.lock().unwrap().put(
            "/apis/networking.k8s.io/v1/namespaces/blog/ingresses/blog",
            blog,
        );
        cluster.lock().unwrap().put(
            "/api/v1/namespaces/blog/services/posts",
            service("blog", "posts", json!([{ "port": 80 }])),
        );
        let config = provider.load().await.unwrap();
        assert_eq!(config.sites.len(), 2);
        let source = provider.source();
        assert!(
            source.contains("# Ingress blog/blog\nhttp://blog.example.com {"),
            "{source}"
        );
        assert!(
            source.contains("# HTTPRoute shop/web\nhttp://shop.example.com {"),
            "{source}"
        );
        let calls = cluster.lock().unwrap().calls.clone();
        let lists: Vec<&str> = calls
            .iter()
            .filter(|call| call.contains("gateway.networking"))
            .map(String::as_str)
            .collect();
        assert_eq!(
            &lists[..3],
            [
                "GET /apis/gateway.networking.k8s.io/v1/gatewayclasses?resourceVersion=0",
                "GET /apis/gateway.networking.k8s.io/v1/namespaces/shop/gateways?resourceVersion=0",
                "GET /apis/gateway.networking.k8s.io/v1/namespaces/shop/httproutes?resourceVersion=0",
            ]
        );
        assert!(
            calls.contains(
                &"GET /apis/networking.k8s.io/v1/namespaces/blog/ingresses?resourceVersion=0"
                    .to_string()
            )
        );
        assert!(
            !calls
                .iter()
                .any(|call| call.contains("/namespaces/shop/ingresses"))
        );

        // A cluster without the Gateway API says so.
        let (_dir, cluster, provider) = gateways("gateway").await;
        cluster.lock().unwrap().objects.clear();
        cluster.lock().unwrap().missing = vec!["gateway.networking.k8s.io"];
        assert_eq!(
            provider.load().await.unwrap_err(),
            "cannot list GatewayClasses: the Kubernetes API answered 404: not found (is the Gateway API installed in this cluster?)"
        );
    }

    const POD: &str = "/api/v1/namespaces/edge/pods/porten-abc";

    /// The status the pretend cluster holds for the test Ingress.
    fn status(cluster: &std::sync::Arc<Mutex<crate::kube::fake::Cluster>>) -> Value {
        cluster.lock().unwrap().objects[INGRESS]["status"]["loadBalancer"]["ingress"].clone()
    }

    fn patches(cluster: &std::sync::Arc<Mutex<crate::kube::fake::Cluster>>) -> usize {
        let cluster = cluster.lock().unwrap();
        cluster
            .calls
            .iter()
            .filter(|call| call.starts_with("PATCH"))
            .count()
    }

    #[tokio::test]
    async fn writes_where_the_proxy_is_reached_into_the_status() {
        let (_dir, cluster, provider) = provider("").await;
        let front = |name: &str, selector: Value, addresses: Value| {
            json!({
                "metadata": { "namespace": "edge", "name": name },
                "spec": { "selector": selector, "ports": [{ "port": 80 }] },
                "status": { "loadBalancer": { "ingress": addresses } },
            })
        };
        {
            let mut cluster = cluster.lock().unwrap();
            cluster.put(INGRESS, shop());
            cluster.put(POD, json!({ "metadata": { "labels": { "app": "porten", "pod-template-hash": "abc" } } }));
            // The Service in front of this pod, with what a load balancer gave it.
            cluster.put(
                "/api/v1/namespaces/edge/services/porten",
                front(
                    "porten",
                    json!({ "app": "porten" }),
                    json!([
                        { "ip": "192.0.2.10", "ipMode": "VIP" },
                        { "hostname": "lb.example.net" },
                        { "ip": "192.0.2.10" },
                    ]),
                ),
            );
            // Services for other pods, for no pods, and without an address.
            cluster.put(
                "/api/v1/namespaces/edge/services/other",
                front(
                    "other",
                    json!({ "app": "other" }),
                    json!([{ "ip": "192.0.2.99" }]),
                ),
            );
            cluster.put(
                "/api/v1/namespaces/edge/services/none",
                front("none", json!({}), json!([{ "ip": "192.0.2.98" }])),
            );
            cluster.put(
                "/api/v1/namespaces/edge/services/inside",
                front("inside", json!({ "app": "porten" }), json!([])),
            );
        }
        provider.load().await.unwrap();
        assert_eq!(
            status(&cluster),
            json!([{ "ip": "192.0.2.10" }, { "hostname": "lb.example.net" }])
        );
        // What is right already is not written again.
        provider.load().await.unwrap();
        assert_eq!(patches(&cluster), 1);
        assert!(!changes(&provider).await);

        // The load balancer gives the Service another address.
        cluster.lock().unwrap().put(
            "/api/v1/namespaces/edge/services/porten",
            front(
                "porten",
                json!({ "app": "porten" }),
                json!([{ "ip": "192.0.2.20" }]),
            ),
        );
        assert!(changes(&provider).await);
        provider.load().await.unwrap();
        assert_eq!(status(&cluster), json!([{ "ip": "192.0.2.20" }]));
    }

    #[tokio::test]
    async fn the_status_can_be_given_and_is_no_reason_to_fail() {
        // No Service has an address: said once, and the sites are served.
        let (_dir, cluster, provider) = provider("").await;
        cluster.lock().unwrap().put(INGRESS, shop());
        cluster.lock().unwrap().put(
            POD,
            json!({ "metadata": { "labels": { "app": "porten" } } }),
        );
        provider.load().await.unwrap();
        assert_eq!(status(&cluster), Value::Null);
        let notes = provider.seen.lock().unwrap().notes.clone();
        assert!(notes.contains(&"what the proxy serves is not told the proxy's address: no Service in front of this pod has an address from a load balancer; set ingress_address if clients reach the proxy another way".to_string()), "{notes:?}");

        // The config says where the proxy is; the cluster is not asked.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("Proxyfile");
        std::fs::write(
            &file,
            "{\n    ingress\n    ingress_address 203.0.113.5 edge.example.com\n}\n",
        )
        .unwrap();
        let (cluster, address) = crate::kube::fake::cluster().await;
        let provider = Provider::with(FileProvider::new(file, false), Api::at(&address));
        cluster.lock().unwrap().put(INGRESS, shop());
        provider.load().await.unwrap();
        assert_eq!(
            status(&cluster),
            json!([{ "ip": "203.0.113.5" }, { "hostname": "edge.example.com" }])
        );
        assert!(
            !cluster
                .lock()
                .unwrap()
                .calls
                .iter()
                .any(|call| call.contains("/pods/"))
        );

        // Not being allowed to write it is said, and nothing else suffers.
        cluster.lock().unwrap().objects.get_mut(INGRESS).unwrap()["status"] = Value::Null;
        cluster.lock().unwrap().forbidden = vec!["PATCH"];
        provider.load().await.unwrap();
        let notes = provider.seen.lock().unwrap().notes.clone();
        assert!(
            notes.iter().any(|note| note.starts_with(
                "cannot write the status of an Ingress: the Kubernetes API answered 403"
            )),
            "{notes:?}"
        );
    }

    /// Against a real API server, limited to one namespace:
    ///
    /// ```sh
    /// KUBE_API=https://host:6443 KUBE_CA=ca.crt KUBE_TOKEN=token KUBE_NAMESPACE=porten-test \\
    ///     cargo test --lib real_ingresses -- --ignored --nocapture
    /// ```
    ///
    /// It prints the sites it finds, then waits a minute for a change in
    /// the cluster and prints them again.
    #[tokio::test]
    #[ignore = "needs a cluster"]
    async fn reads_real_ingresses() {
        let env = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("Proxyfile");
        let namespace = env("KUBE_NAMESPACE");
        std::fs::write(
            &file,
            format!(
                "{{\n    ingress in {namespace}\n    {}\n    http_port 8080\n    https_port 8443\n    storage {}\n}}\n",
                // Such as "ingress_address 192.0.2.10", to see it written.
                std::env::var("KUBE_OPTION").unwrap_or_default(),
                dir.path().join("data").display()
            ),
        )
        .unwrap();
        let api = Api::outside(
            &env("KUBE_API"),
            &env("KUBE_CA"),
            &env("KUBE_TOKEN"),
            &namespace,
        );
        let mut provider = Provider::with(FileProvider::new(file, false), api);
        provider.look_again = Duration::from_secs(5);
        // The pod to look for the Service in front of, if one is named.
        provider.pod = std::env::var("KUBE_POD").ok();
        for round in 0..3 {
            let config = provider.load().await.unwrap();
            let seen = provider.seen.lock().unwrap().clone();
            eprintln!(
                "--- round {round}: {} site(s), versions {:?}, notes {:?}\n{}",
                config.sites.len(),
                seen.watches,
                seen.notes,
                provider
                    .source()
                    .split_once(HEADING)
                    .map_or("", |(_, sites)| sites)
            );
            let waited = std::time::Instant::now();
            if tokio::time::timeout(Duration::from_secs(40), provider.changed())
                .await
                .is_err()
            {
                eprintln!("--- nothing changed in 40s");
                break;
            }
            eprintln!("--- a change after {:?}", waited.elapsed());
        }
    }

    /// Where the watches of one kind go on from.
    fn versions(provider: &Provider, what: What) -> Vec<String> {
        let seen = provider.seen.lock().unwrap();
        let of_kind = seen.watches.iter().filter(|watched| watched.what == what);
        of_kind.map(|watched| watched.version.clone()).collect()
    }

    /// Whether `changed` completes within a moment.
    async fn changes(provider: &Provider) -> bool {
        tokio::time::timeout(Duration::from_millis(1500), provider.changed())
            .await
            .is_ok()
    }

    #[tokio::test]
    async fn notices_what_changes_in_the_cluster() {
        let (_dir, cluster, provider) = provider("").await;
        cluster.lock().unwrap().put(INGRESS, shop());
        // Its Service is not there, so there is nothing to serve yet.
        assert!(provider.load().await.unwrap().sites.is_empty());
        assert!(!changes(&provider).await);

        // The Service the Ingress points at appears.
        cluster.lock().unwrap().put(
            "/api/v1/namespaces/shop/services/web",
            service("shop", "web", json!([{ "name": "http", "port": 80 }])),
        );
        assert!(changes(&provider).await);
        provider.load().await.unwrap();
        assert!(
            provider
                .source()
                .contains("shop.example.com {\n    tls internal\n")
        );
        assert!(!changes(&provider).await);

        // The Secret it names appears.
        let (cert, key) = certificate_for("shop.example.com");
        cluster.lock().unwrap().put(
            SECRET,
            json!({
                "metadata": { "resourceVersion": "7" },
                "data": { "tls.crt": STANDARD.encode(&cert), "tls.key": STANDARD.encode(&key) },
            }),
        );
        assert!(changes(&provider).await);
        provider.load().await.unwrap();
        assert!(provider.source().contains("shop.example.com {\n    tls \""));
        assert!(!changes(&provider).await);

        // Someone else's Ingress changes: not ours to care about.
        let event = |kind: &str, object: &Value| json!({ "type": kind, "object": object });
        let mut theirs = ingress("theirs", json!({ "ingressClassName": "nginx" }));
        theirs["metadata"]["resourceVersion"] = json!("201");
        cluster
            .lock()
            .unwrap()
            .events
            .push(event("MODIFIED", &theirs));
        assert!(!changes(&provider).await);
        // The watch went on from the version the list had, and has moved on.
        let watches: Vec<String> = cluster
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|c| c.starts_with("WATCH"))
            .cloned()
            .collect();
        assert!(watches[0].contains("resourceVersion=100"), "{watches:?}");

        // Ours changes, and then is removed.
        let mut ours = shop();
        ours["metadata"]["resourceVersion"] = json!("202");
        cluster
            .lock()
            .unwrap()
            .events
            .push(event("MODIFIED", &ours));
        assert!(changes(&provider).await);
        assert_eq!(versions(&provider, What::Ingresses), ["202"]);
        cluster.lock().unwrap().objects.remove(INGRESS);
        // Even without a class any more, it was one of ours.
        ours["spec"]["ingressClassName"] = json!("nginx");
        ours["metadata"]["resourceVersion"] = json!("203");
        cluster.lock().unwrap().events.push(event("DELETED", &ours));
        assert!(changes(&provider).await);
        let config = provider.load().await.unwrap();
        assert!(config.sites.is_empty());
    }
}
