//! Sites from the labels of Docker containers.
//!
//! A container that has a `porten` label asks for a site, and its other
//! `porten.*` labels say how it is reached. What the labels ask for is
//! turned into the text of sites, as they could have been written in the
//! Proxyfile, and read after the Proxyfile and what Kubernetes asks for, as
//! the sites of Ingresses are: the same code checks them, `GET /config`
//! shows them, and a host that the Proxyfile or the cluster serves is
//! theirs.
//!
//! A label is written by whoever builds an image as much as by whoever
//! runs it, so labels can only claim the names that `docker { hosts }`
//! gives them, and say nothing but where requests go: no TLS, no rules for
//! clients, nothing global. What else a site of theirs has comes from a
//! snippet of the Proxyfile, named by `porten.import`.
//!
//! The daemon is asked for the list of labelled containers, and then
//! followed by its stream of events: four calls, all of them reads, which
//! `porten docker-gate` lets through and nothing else (see
//! `docker_gate.rs`).

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;

use crate::config::{Config, Docker, DockerEndpoint, HostPattern};
use crate::provider::ConfigProvider;

/// The containers that have a `porten` label, running or not.
pub(crate) const LIST: &str =
    "/containers/json?all=1&filters=%7B%22label%22%3A%5B%22porten%22%5D%7D";
/// What happens to containers and to their networks.
pub(crate) const EVENTS: &str =
    "/events?filters=%7B%22type%22%3A%5B%22container%22%2C%22network%22%5D%7D";
/// Events come in bursts: a Compose project starts its containers one
/// after another.
const SETTLE: Duration = Duration::from_millis(100);
/// How often the list is read again whatever the events say, in case one
/// was missed.
const LOOK_AGAIN: Duration = Duration::from_secs(60);
const HEADING: &str = "\n# Sites asked for by the labels of Docker containers. They are not in the file, and\n# change with the containers.\n";
/// The labels that say something, besides `porten` itself.
const KNOWN: &[&str] = &[
    "port",
    "path",
    "network",
    "scheme",
    "health_check",
    "balance",
    "sticky",
    "import",
];

/// A container, as far as the list says what matters here.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Container {
    name: String,
    /// The image it runs, by the first digits of its ID.
    image: String,
    /// When it was made, in seconds: the older keeps a contested name.
    created: i64,
    labels: BTreeMap<String, String>,
    running: bool,
    /// Running, and not failing a health check or still waiting for its
    /// first.
    healthy: bool,
    /// On the host's network, where it has no address of its own.
    host_network: bool,
    /// Its address on each network it is on.
    networks: BTreeMap<String, String>,
    /// The ports of TCP it says it listens on.
    ports: BTreeSet<u16>,
}

fn containers(list: &Value) -> Vec<Container> {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    let mut out = Vec::new();
    for item in list.as_array().into_iter().flatten() {
        let name = item["Names"][0].as_str().unwrap_or_default();
        let name = name.trim_start_matches('/').to_string();
        let labels = (item["Labels"].as_object().into_iter().flatten())
            .map(|(key, value)| (key.clone(), text(value)))
            .collect();
        let running = item["State"] == "running";
        // `Health` is in the list from API 1.52 (Docker 29) on; before, the
        // status that `docker ps` shows says the same.
        let health = match item["Health"]["Status"].as_str() {
            Some(status) => status.to_string(),
            None => {
                let status = item["Status"].as_str().unwrap_or_default();
                if status.contains("(unhealthy)") {
                    "unhealthy".to_string()
                } else if status.contains("(health: starting)") {
                    "starting".to_string()
                } else {
                    String::new()
                }
            }
        };
        let healthy = running && !matches!(health.as_str(), "unhealthy" | "starting");
        let networks = (item["NetworkSettings"]["Networks"].as_object().into_iter())
            .flatten()
            .filter_map(|(network, settings)| {
                let v4 = settings["IPAddress"].as_str().unwrap_or_default();
                let v6 = settings["GlobalIPv6Address"].as_str().unwrap_or_default();
                let address = match (v4, v6) {
                    ("", "") => return None,
                    ("", v6) => format!("[{v6}]"),
                    (v4, _) => v4.to_string(),
                };
                Some((network.clone(), address))
            })
            .collect();
        let ports = (item["Ports"].as_array().into_iter().flatten())
            .filter(|port| port["Type"] == "tcp")
            .filter_map(|port| port["PrivatePort"].as_u64())
            .filter_map(|port| u16::try_from(port).ok())
            .collect();
        out.push(Container {
            name,
            image: {
                let id = item["ImageID"].as_str().unwrap_or_default();
                let id = id.strip_prefix("sha256:").unwrap_or(id);
                id.chars()
                    .take_while(char::is_ascii_hexdigit)
                    .take(12)
                    .collect()
            },
            created: item["Created"].as_i64().unwrap_or_default(),
            labels,
            running,
            healthy,
            host_network: item["HostConfig"]["NetworkMode"] == "host",
            networks,
            ports,
        });
    }
    out
}

/// What a container's labels ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Route {
    hosts: Vec<String>,
    /// A path matcher, or empty for every path.
    path: String,
    /// The lines inside the `reverse_proxy` block.
    options: Vec<String>,
    /// The `import` line of the site, if any.
    import: Option<String>,
}

/// A word that the config takes as it stands: nothing in it has a meaning
/// there, no quote, brace, `$`, `#`, space or line end.
fn plain(text: &str, also: &str) -> bool {
    !text.is_empty()
        && text.len() <= 200
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || also.contains(c))
}

/// What a container asks for, or why that cannot be done.
fn route(container: &Container) -> Result<Route, String> {
    let labels = &container.labels;
    let label = |name: &str| labels.get(&format!("porten.{name}")).map(|v| v.trim());
    let mut hosts = Vec::new();
    let named = labels.get("porten").map(String::as_str).unwrap_or_default();
    for host in named.split([' ', ',']).filter(|h| !h.is_empty()) {
        let host = host.to_ascii_lowercase();
        if host.starts_with("*.") || !crate::ingress::valid_host(&host) {
            return Err(format!("{host:?} is not a name a container can claim"));
        }
        hosts.push(host);
    }
    if hosts.is_empty() {
        return Err("the label porten names no host".into());
    }
    let path = match label("path") {
        None | Some("" | "/" | "/*") => String::new(),
        Some(path) if path.starts_with('/') && plain(path, "/._~-*") => {
            // A star only at the end, as `/api/*`.
            match path.find('*') {
                Some(at) if at + 1 != path.len() || !path.ends_with("/*") => {
                    return Err(format!(
                        "{path:?} is not a path (expected /path or /path/*)"
                    ));
                }
                _ => path.to_string(),
            }
        }
        Some(path) => {
            return Err(format!(
                "{path:?} is not a path (expected /path or /path/*)"
            ));
        }
    };
    let mut options = Vec::new();
    if let Some(check) = label("health_check") {
        match check {
            "grpc" => options.push("health_check grpc".to_string()),
            check if check.starts_with('/') && plain(check, "/._~-") => {
                options.push(format!("health_check {check}"));
            }
            check => {
                return Err(format!("{check:?} is not a path to check (expected /path)"));
            }
        }
    }
    if let Some(balance) = label("balance") {
        match balance {
            "round_robin" | "least_conn" | "ip_hash" | "random" => {
                options.push(format!("balance {balance}"));
            }
            random
                if matches!(
                    random.strip_prefix("random "),
                    Some("1" | "2" | "3" | "4" | "5")
                ) =>
            {
                options.push(format!("balance {random}"));
            }
            other => {
                return Err(format!(
                    "{other:?} is no way to balance (expected round_robin, least_conn, ip_hash, or random with 1 to 5 draws)"
                ));
            }
        }
    }
    if let Some(sticky) = label("sticky") {
        match sticky {
            "" | "true" | "on" => options.push("sticky".to_string()),
            name if crate::sticky::valid_name(name) && plain(name, "_-") => {
                options.push(format!("sticky {name}"));
            }
            name => return Err(format!("{name:?} cannot be the name of a cookie")),
        }
    }
    let import = match label("import") {
        None => None,
        Some(words) => {
            let words: Vec<&str> = words.split(' ').filter(|w| !w.is_empty()).collect();
            let fine = !words.is_empty()
                && plain(words[0], "_-")
                && words[1..].iter().all(|w| plain(w, "_.:/-"));
            if !fine {
                return Err(format!(
                    "{:?} is not a snippet with its arguments",
                    words.join(" ")
                ));
            }
            Some(format!("import {}", words.join(" ")))
        }
    };
    Ok(Route {
        hosts,
        path,
        options,
        import,
    })
}

/// Where a container is reached: `[scheme://]address:port`, or why it
/// cannot be.
fn upstream(container: &Container, default_network: Option<&str>) -> Result<String, String> {
    let label = |name: &str| (container.labels.get(&format!("porten.{name}"))).map(|v| v.trim());
    let port = match label("port") {
        Some(port) => match port.parse::<u16>() {
            Ok(port) if port > 0 => port,
            _ => return Err(format!("{port:?} is not a port")),
        },
        None if container.host_network => {
            return Err(
                "it is on the host's network, where the port has to be given with porten.port"
                    .into(),
            );
        }
        None => match (container.ports.first(), container.ports.len()) {
            (Some(port), 1) => *port,
            (None, _) => return Err("it exposes no port: give one with porten.port".into()),
            _ => return Err("it exposes several ports: say which with porten.port".into()),
        },
    };
    let address = if container.host_network {
        "127.0.0.1".to_string()
    } else {
        let wanted = label("network").or(default_network);
        let address = match wanted {
            Some(network) => match container.networks.get(network) {
                Some(address) => address,
                None => return Err(format!("it has no address on the network {network:?}")),
            },
            None => match (container.networks.values().next(), container.networks.len()) {
                (Some(address), 1) => address,
                (None, _) => return Err("it has no address on any network".into()),
                _ => {
                    return Err(
                        "it is on several networks: say which with porten.network, or with network in docker { }"
                            .into(),
                    );
                }
            },
        };
        address.clone()
    };
    let scheme = match label("scheme") {
        None | Some("http") => "",
        Some("h2c") => "h2c://",
        Some("https") => "https://",
        Some(other) => {
            return Err(format!(
                "{other:?} is not a scheme (expected http, h2c or https)"
            ));
        }
    };
    Ok(format!("{scheme}{address}:{port}"))
}

/// Whether `host` is one that the containers may claim.
fn allowed(host: &str, hosts: &[HostPattern]) -> bool {
    hosts.iter().any(|pattern| match pattern {
        HostPattern::Any => false,
        HostPattern::Exact(name) => name == host,
        HostPattern::Wildcard(suffix) => {
            host.len() > suffix.len() && host.ends_with(suffix.as_str())
        }
    })
}

/// The containers that are one service: those of a Compose service that
/// run the same image, which it scales, or else a container alone. What it
/// is called is written into the config as a comment, so it is made of
/// words that cannot end one. Compose's labels can be set by anyone who
/// starts a container, or makes an image, so the image is part of it: a
/// container of another image cannot join a service and take a share of
/// its requests.
fn group_of(container: &Container) -> String {
    let label = |name: &str| (container.labels.get(name)).filter(|value| plain(value, "_.-"));
    let name = match plain(&container.name, "_.-") {
        true => container.name.as_str(),
        false => "with an odd name",
    };
    match (
        label("com.docker.compose.project"),
        label("com.docker.compose.service"),
    ) {
        (Some(project), Some(service)) if !container.image.is_empty() => format!(
            "the Compose service {project}/{service} of image {}",
            container.image
        ),
        _ => format!("the container {name}"),
    }
}

/// The services that ask for one host and path, each with its containers
/// and what they ask for.
type Services = BTreeMap<String, Vec<(Container, Route)>>;

/// What the containers ask for: the text of each site with its host, and
/// what was left out and why.
///
/// `check` says why the text of a site would not do, if it would not, in
/// the config it is to join. Each route of a service that came to a host
/// after the first is held to it on its own, and left out alone: one that
/// would not do takes nothing else of the site with it.
fn wanted(
    list: &Value,
    settings: &Docker,
    check: &dyn Fn(&str) -> Result<(), String>,
) -> (Vec<(String, String)>, Vec<String>) {
    let mut notes = Vec::new();
    // Each host and path, with the services that ask for it and their
    // containers.
    let mut claims: BTreeMap<(String, String), Services> = BTreeMap::new();
    for container in containers(list) {
        if !container.running {
            continue;
        }
        let route = match route(&container) {
            Ok(route) => route,
            Err(why) => {
                notes.push(format!(
                    "the labels of the container {}: {why}",
                    container.name
                ));
                continue;
            }
        };
        for label in container.labels.keys() {
            if let Some(name) = label.strip_prefix("porten.")
                && !KNOWN.contains(&name)
            {
                notes.push(format!(
                    "the labels of the container {}: {label:?} means nothing and is passed over",
                    container.name
                ));
            }
        }
        for host in &route.hosts {
            if !allowed(host, &settings.hosts) {
                notes.push(format!(
                    "the container {} asks for {host}, which docker {{ hosts }} does not give containers",
                    container.name
                ));
                continue;
            }
            claims
                .entry((host.clone(), route.path.clone()))
                .or_default()
                .entry(group_of(&container))
                .or_default()
                .push((container.clone(), route.clone()));
        }
    }

    // Each host: its routes as lines, the imports, and where they came from.
    #[derive(Default)]
    struct Site {
        /// By path: the service whose route it is, and its line.
        lines: BTreeMap<String, (String, String)>,
        /// The service at the host first, by its oldest container, and
        /// what it imports: the only one whose snippet the site has, so
        /// that a service that came later cannot change, or break, what
        /// the site does for the first.
        first: Option<((i64, String), String, Option<String>)>,
        /// Those that asked for a snippet, after the first.
        imports: BTreeSet<String>,
        from: BTreeSet<String>,
    }
    let mut sites: BTreeMap<String, Site> = BTreeMap::new();
    for ((host, path), groups) in claims {
        // The service that has had a container longest keeps the name, so
        // that a container started later cannot take it over.
        let oldest = |members: &Vec<(Container, Route)>| {
            (members.iter())
                .map(|(container, _)| (container.created, container.name.clone()))
                .min()
                .unwrap_or_default()
        };
        let Some((winner, members)) = groups.iter().min_by_key(|(_, members)| oldest(members))
        else {
            continue;
        };
        let at = format!("{host}{}", if path.is_empty() { "" } else { path.as_str() });
        for loser in groups.keys().filter(|group| *group != winner) {
            notes.push(format!("{loser} asks for {at}, which {winner} has"));
        }
        let mut members = members.clone();
        members.sort_by_key(|(container, _)| (container.created, container.name.clone()));
        let (_, first) = &members[0];
        let mut upstreams = Vec::new();
        for (container, _) in &members {
            if !container.healthy {
                continue;
            }
            match upstream(container, settings.network.as_deref()) {
                Ok(upstream) => upstreams.push(upstream),
                Err(why) => notes.push(format!(
                    "the container {} is not served at {at}: {why}",
                    container.name
                )),
            }
        }
        upstreams.sort();
        upstreams.dedup();
        // Until one of them is healthy, nothing is served there.
        if upstreams.is_empty() {
            continue;
        }
        let site = sites.entry(host).or_default();
        site.from.insert(winner.clone());
        let age = oldest(&members);
        let claim = (age, winner.clone(), first.import.clone());
        match &site.first {
            Some((known, ..)) if *known <= claim.0 => {
                if first.import.is_some() {
                    site.imports.insert(winner.clone());
                }
            }
            _ => {
                if let Some((_, before, Some(_))) = site.first.replace(claim) {
                    site.imports.insert(before);
                }
            }
        }
        let mut line = match path.as_str() {
            "" => format!("    reverse_proxy {}", upstreams.join(" ")),
            path => format!("    reverse_proxy {path} {}", upstreams.join(" ")),
        };
        if first.options.is_empty() {
            line.push('\n');
        } else {
            line.push_str(" {\n");
            for option in &first.options {
                line.push_str(&format!("        {option}\n"));
            }
            line.push_str("    }\n");
        }
        site.lines.insert(path, (winner.clone(), line));
    }
    let sites = (sites.into_iter())
        .map(|(host, site)| {
            let from = site.from.into_iter().collect::<Vec<_>>().join(", ");
            let mut text = format!("\n# {from}\n{host} {{\n");
            if let Some(import) = &settings.import {
                text.push_str(&format!("    {import}\n"));
            }
            let (owner, import) = match site.first {
                Some((_, owner, import)) => (owner, import),
                None => (String::new(), None),
            };
            if let Some(import) = import {
                text.push_str(&format!("    {import}\n"));
            }
            for later in site.imports.iter().filter(|later| **later != owner) {
                notes.push(format!(
                    "the porten.import of {later} is passed over: {owner} was at {host} first, and the site has its snippet only"
                ));
            }
            let whole = |lines: &BTreeMap<&String, &String>| {
                let mut whole = text.clone();
                for line in lines.values() {
                    whole.push_str(line);
                }
                whole.push_str("}\n");
                whole
            };
            // The first service's routes as they are; if they do not do,
            // the site is left out with a note, later.
            let mut kept: BTreeMap<&String, &String> = (site.lines.iter())
                .filter(|(_, (group, _))| *group == owner)
                .map(|(path, (_, line))| (path, line))
                .collect();
            for (path, (group, line)) in site.lines.iter().filter(|(_, (group, _))| *group != owner) {
                let mut with = kept.clone();
                with.insert(path, line);
                match check(&whole(&with)) {
                    Ok(()) => kept = with,
                    Err(why) => notes.push(format!(
                        "the route of {group} at {host}{path} is left out: {why}"
                    )),
                }
            }
            (host, whole(&kept))
        })
        .collect();
    (sites, notes)
}

/// The daemon, reached the way the config says.
#[derive(Clone)]
struct Daemon {
    client: reqwest::Client,
    base: String,
    endpoint: DockerEndpoint,
}

impl Daemon {
    fn new(endpoint: &DockerEndpoint) -> Result<Self, String> {
        let base = match endpoint {
            DockerEndpoint::Unix(_) => "http://docker".to_string(),
            DockerEndpoint::Tcp(address) => format!("http://{address}"),
        };
        // Docker is reached over its socket or plain HTTP: its client is
        // made where the machine has no root certificates too.
        let setup = |builder: reqwest::ClientBuilder| {
            let builder = builder
                .connect_timeout(Duration::from_secs(5))
                .pool_max_idle_per_host(1)
                // The daemon is reached directly, whatever proxy the
                // environment names for the web.
                .no_proxy();
            match endpoint {
                DockerEndpoint::Unix(path) => builder.unix_socket(path.clone()),
                DockerEndpoint::Tcp(_) => builder,
            }
        };
        let client = crate::web::client(&base, setup)
            .map_err(|e| format!("cannot make a client for Docker: {}", crate::web::why(&e)))?;
        Ok(Self {
            client,
            base,
            endpoint: endpoint.clone(),
        })
    }

    fn failed(&self, e: impl std::fmt::Display) -> String {
        format!(
            "cannot read the containers from Docker at {}: {e}",
            self.endpoint
        )
    }

    async fn list(&self) -> Result<Value, String> {
        let response = (self.client.get(format!("{}{LIST}", self.base)))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .map_err(|e| self.failed(e))?;
        let status = response.status();
        if !status.is_success() {
            return Err(self.failed(format!("it answered {status}")));
        }
        let body = response.bytes().await.map_err(|e| self.failed(e))?;
        serde_json::from_slice(&body).map_err(|e| self.failed(e))
    }
}

/// Whether an event can change what the containers ask for. A health check
/// is an event of its own every time it runs, and changes nothing.
fn matters(event: &Value) -> bool {
    let action = event["Action"].as_str().unwrap_or_default();
    match event["Type"].as_str().unwrap_or_default() {
        "network" => matches!(action, "connect" | "disconnect"),
        "container" => {
            matches!(
                action,
                "start"
                    | "die"
                    | "stop"
                    | "kill"
                    | "destroy"
                    | "pause"
                    | "unpause"
                    | "rename"
                    | "update"
            ) || action.starts_with("health_status")
        }
        _ => false,
    }
}

#[derive(Default)]
struct Seen {
    /// The settings of the last load, which say where the daemon is.
    settings: Option<Docker>,
    /// The sites the containers asked for when they were last read.
    sites: Vec<(String, String)>,
    notes: Vec<String>,
    /// Of `sites`: what a new reading is held against.
    digest: u64,
    /// The text that the config was read from, with the sites.
    text: String,
}

fn digest(sites: &[(String, String)]) -> u64 {
    let mut hasher = DefaultHasher::new();
    sites.hash(&mut hasher);
    hasher.finish()
}

/// What another provider makes, and the sites that the containers ask for
/// after it.
pub struct Provider<P> {
    inner: P,
    seen: Mutex<Seen>,
    daemon: Mutex<Option<Daemon>>,
    /// The notes that are in the log already.
    said: Mutex<Vec<String>>,
}

impl<P: ConfigProvider> Provider<P> {
    pub fn new(inner: P) -> Self {
        Self {
            inner,
            seen: Mutex::default(),
            daemon: Mutex::default(),
            said: Mutex::default(),
        }
    }

    fn daemon(&self, settings: &Docker) -> Result<Daemon, String> {
        let mut daemon = self.daemon.lock().unwrap();
        match &*daemon {
            Some(known) if known.endpoint == settings.endpoint => Ok(known.clone()),
            _ => {
                let made = Daemon::new(&settings.endpoint)?;
                *daemon = Some(made.clone());
                Ok(made)
            }
        }
    }

    /// Logs what was left out: once, not every time the containers are
    /// read, and not before there is a log to write to, which the first
    /// load comes before.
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

    /// The sites the containers ask for now, with notes, and their digest.
    async fn read(
        &self,
        settings: &Docker,
    ) -> Result<(Vec<(String, String)>, Vec<String>, u64), String> {
        let list = self.daemon(settings)?.list().await?;
        // Each route that came later is held to the config it is to join.
        let base = self.inner.source();
        let check = |text: &str| {
            Config::parse(&format!("{base}{HEADING}{text}"))
                .map(|_| ())
                .map_err(|e| e.msg)
        };
        let (sites, notes) = wanted(&list, settings, &check);
        let digest = digest(&sites);
        Ok((sites, notes, digest))
    }

    /// Whether the containers ask for other sites than at the last load.
    async fn differs(&self, settings: &Docker) -> bool {
        match self.read(settings).await {
            Ok((_, _, now)) => now != self.seen.lock().unwrap().digest,
            Err(_) => false,
        }
    }

    /// Completes when the containers may ask for other sites: after events
    /// that can change them, and when a reading shows that they do.
    async fn containers_changed(&self) {
        let Some(settings) = self.seen.lock().unwrap().settings.clone() else {
            return std::future::pending().await;
        };
        let mut pause = Duration::from_secs(1);
        loop {
            let daemon = match self.daemon(&settings) {
                Ok(daemon) => daemon,
                Err(_) => return std::future::pending().await,
            };
            let begun = daemon
                .client
                .get(format!("{}{EVENTS}", daemon.base))
                .send()
                .await;
            let mut response = match begun {
                Ok(response) if response.status().is_success() => response,
                _ => {
                    // The daemon is away, or will not say. What was read
                    // last stays, and it is asked again.
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(Duration::from_secs(30));
                    if self.differs(&settings).await {
                        return;
                    }
                    continue;
                }
            };
            pause = Duration::from_secs(1);
            // What happened between the last reading and the start of the
            // events is in no event.
            if self.differs(&settings).await {
                return;
            }
            let mut unread = Vec::new();
            loop {
                let chunk = tokio::time::timeout(LOOK_AGAIN, response.chunk()).await;
                let chunk = match chunk {
                    Ok(Ok(Some(chunk))) => chunk,
                    // Ended, or failed: begun again.
                    Ok(_) => break,
                    Err(_) => {
                        if self.differs(&settings).await {
                            return;
                        }
                        continue;
                    }
                };
                unread.extend_from_slice(&chunk);
                let mut moved = false;
                while let Some(end) = unread.iter().position(|b| *b == b'\n') {
                    let line: Vec<u8> = unread.drain(..=end).collect();
                    moved |=
                        serde_json::from_slice::<Value>(&line).is_ok_and(|event| matters(&event));
                }
                if moved {
                    tokio::time::sleep(SETTLE).await;
                    if self.differs(&settings).await {
                        return;
                    }
                }
            }
        }
    }
}

#[async_trait]
impl<P: ConfigProvider> ConfigProvider for Provider<P> {
    async fn load(&self) -> Result<Config, String> {
        let base = self.inner.load().await?;
        let Some(settings) = base.global.docker.clone() else {
            *self.seen.lock().unwrap() = Seen::default();
            return Ok(base);
        };
        let (sites, mut notes, digest) = match self.read(&settings).await {
            Ok(read) => read,
            // The containers asked for what they asked for last, as far as
            // anyone knows: a daemon that restarts is no reason to stop
            // serving them.
            Err(e) => {
                let seen = self.seen.lock().unwrap();
                let mut notes = vec![format!("{e}; the sites from labels stay as they were")];
                notes.extend(
                    seen.notes
                        .iter()
                        .filter(|n| !n.starts_with("cannot read"))
                        .cloned(),
                );
                (seen.sites.clone(), notes, seen.digest)
            }
        };
        let (text, config) =
            crate::ingress::combine_after(&self.inner.source(), HEADING, &sites, &mut notes)?;
        *self.seen.lock().unwrap() = Seen {
            settings: Some(settings),
            sites,
            notes,
            digest,
            text,
        };
        self.say_notes();
        Ok(config)
    }

    async fn changed(&self) {
        self.say_notes();
        tokio::select! {
            _ = self.inner.changed() => {}
            _ = self.containers_changed() => {}
        }
    }

    fn source(&self) -> String {
        let seen = self.seen.lock().unwrap();
        match seen.settings {
            Some(_) if !seen.text.is_empty() => seen.text.clone(),
            _ => self.inner.source(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn settings() -> Docker {
        Docker {
            endpoint: DockerEndpoint::Unix("/var/run/docker.sock".into()),
            hosts: vec![
                HostPattern::Wildcard(".home.test".into()),
                HostPattern::Exact("app.example.com".into()),
            ],
            network: None,
            import: None,
        }
    }

    /// A running container on the network `web` at `address`, exposing 80.
    fn container(name: &str, created: i64, address: &str, labels: Value) -> Value {
        json!({
            "Names": [format!("/{name}")],
            "ImageID": "sha256:0123456789abcdef0123456789abcdef",
            "Created": created,
            "Labels": labels,
            "State": "running",
            "Status": "Up 2 minutes",
            "HostConfig": { "NetworkMode": "web" },
            "NetworkSettings": { "Networks": { "web": { "IPAddress": address } } },
            "Ports": [{ "PrivatePort": 80, "Type": "tcp" }],
        })
    }

    fn texts(list: Value) -> (Vec<String>, Vec<String>) {
        let (sites, notes) = wanted(&list, &settings(), &|_| Ok(()));
        (sites.into_iter().map(|(_, text)| text).collect(), notes)
    }

    #[test]
    fn a_label_asks_for_a_site_at_the_containers_address() {
        let (sites, notes) = texts(json!([container(
            "blog",
            10,
            "172.18.0.2",
            json!({ "porten": "blog.home.test" })
        )]));
        assert_eq!(
            sites,
            ["\n# the container blog\nblog.home.test {\n    reverse_proxy 172.18.0.2:80\n}\n"]
        );
        assert!(notes.is_empty(), "{notes:?}");
    }

    #[test]
    fn the_containers_of_a_compose_service_are_its_upstreams_and_options_come_from_the_oldest() {
        let labels = |balance: &str| {
            json!({
                "porten": "api.home.test",
                "porten.port": "8080",
                "porten.path": "/api/*",
                "porten.balance": balance,
                "porten.health_check": "/healthz",
                "com.docker.compose.project": "shop",
                "com.docker.compose.service": "api",
            })
        };
        let (sites, notes) = texts(json!([
            container("shop-api-2", 20, "172.18.0.4", labels("ip_hash")),
            container("shop-api-1", 10, "172.18.0.3", labels("least_conn")),
        ]));
        assert_eq!(
            sites,
            [
                "\n# the Compose service shop/api of image 0123456789ab\napi.home.test {\n    reverse_proxy /api/* 172.18.0.3:8080 172.18.0.4:8080 {\n        health_check /healthz\n        balance least_conn\n    }\n}\n"
            ]
        );
        assert!(notes.is_empty(), "{notes:?}");
        // Two drawn, or as many as the label says.
        for (label, said) in [("random", "random"), ("random 3", "random 3")] {
            let (sites, notes) = texts(json!([container(
                "shop-api-1",
                10,
                "172.18.0.3",
                labels(label)
            )]));
            assert!(
                sites[0].contains(&format!("        balance {said}\n")),
                "{sites:?}"
            );
            assert!(notes.is_empty(), "{notes:?}");
        }
    }

    #[test]
    fn the_service_that_was_there_first_keeps_a_name() {
        let (sites, notes) = texts(json!([
            container(
                "new",
                20,
                "172.18.0.5",
                json!({ "porten": "blog.home.test" })
            ),
            container(
                "old",
                10,
                "172.18.0.2",
                json!({ "porten": "blog.home.test" })
            ),
        ]));
        assert_eq!(sites.len(), 1);
        assert!(sites[0].contains("172.18.0.2:80") && !sites[0].contains("172.18.0.5"));
        assert_eq!(
            notes,
            ["the container new asks for blog.home.test, which the container old has"]
        );
    }

    #[test]
    fn names_outside_the_hosts_given_are_not_claimed() {
        let (sites, notes) = texts(json!([container(
            "evil",
            10,
            "172.18.0.9",
            json!({ "porten": "bank.example.com app.example.com" })
        )]));
        assert_eq!(sites.len(), 1);
        assert!(sites[0].contains("app.example.com {"));
        assert_eq!(
            notes,
            [
                "the container evil asks for bank.example.com, which docker { hosts } does not give containers"
            ]
        );
    }

    #[test]
    fn nothing_with_a_meaning_in_the_config_passes_from_a_label() {
        for labels in [
            json!({ "porten": "a.home.test {" }),
            json!({ "porten": "a.home.test\n:80" }),
            json!({ "porten": "*.home.test" }),
            json!({ "porten": "a.home.test", "porten.path": "/x }\n  reverse_proxy evil:1 {" }),
            json!({ "porten": "a.home.test", "porten.path": "/x*y" }),
            json!({ "porten": "a.home.test", "porten.health_check": "/{$SECRET}" }),
            json!({ "porten": "a.home.test", "porten.import": "app {$SECRET}" }),
            json!({ "porten": "a.home.test", "porten.import": "app\"x" }),
            json!({ "porten": "a.home.test", "porten.sticky": "a b" }),
            json!({ "porten": "a.home.test", "porten.balance": "fair" }),
            json!({ "porten": "a.home.test", "porten.balance": "random 2 }" }),
            json!({ "porten": "a.home.test", "porten.balance": "random x" }),
            json!({ "porten": "a.home.test", "porten.balance": "random 9" }),
            json!({ "porten": "a.home.test", "porten.scheme": "file" }),
            json!({ "porten": "a.home.test", "porten.scheme": "unix" }),
            json!({ "porten": "a.home.test", "porten.scheme": "unix+h2c" }),
            json!({ "porten": "a.home.test", "porten.port": "80 }" }),
            json!({ "porten": "a.home.test", "porten.network": "x}" }),
        ] {
            let (sites, notes) = texts(json!([container("c", 1, "172.18.0.2", labels.clone())]));
            assert!(sites.is_empty(), "{labels}: {sites:?}");
            assert_eq!(notes.len(), 1, "{labels}: {notes:?}");
        }
    }

    #[test]
    fn options_snippets_and_schemes_are_written_into_the_site() {
        let (sites, notes) = texts(json!([container(
            "grpc",
            1,
            "172.18.0.2",
            json!({
                "porten": "grpc.home.test",
                "porten.scheme": "h2c",
                "porten.port": "50051",
                "porten.health_check": "grpc",
                "porten.sticky": "SERVERID",
                "porten.import": "secure 3000",
                "porten.color": "blue",
            })
        )]));
        assert_eq!(
            sites,
            [
                "\n# the container grpc\ngrpc.home.test {\n    import secure 3000\n    reverse_proxy h2c://172.18.0.2:50051 {\n        health_check grpc\n        sticky SERVERID\n    }\n}\n"
            ]
        );
        assert_eq!(
            notes,
            ["the labels of the container grpc: \"porten.color\" means nothing and is passed over"]
        );
    }

    #[test]
    fn a_container_is_reached_on_the_network_its_labels_or_the_config_name() {
        let mut two = container("two", 1, "172.18.0.2", json!({ "porten": "a.home.test" }));
        two["NetworkSettings"]["Networks"]["back"] = json!({ "IPAddress": "10.9.0.2" });
        let (sites, notes) = texts(json!([two.clone()]));
        assert!(sites.is_empty());
        assert!(notes[0].contains("it is on several networks"), "{notes:?}");

        two["Labels"]["porten.network"] = json!("back");
        let (sites, _) = texts(json!([two.clone()]));
        assert!(sites[0].contains("reverse_proxy 10.9.0.2:80"), "{sites:?}");

        let mut config = settings();
        config.network = Some("web".into());
        two["Labels"]
            .as_object_mut()
            .unwrap()
            .remove("porten.network");
        let (sites, _) = wanted(&json!([two]), &config, &|_| Ok(()));
        assert!(
            sites[0].1.contains("reverse_proxy 172.18.0.2:80"),
            "{sites:?}"
        );
    }

    #[test]
    fn on_the_hosts_network_a_container_is_this_machine_at_the_port_it_names() {
        let mut host = container("h", 1, "", json!({ "porten": "a.home.test" }));
        host["HostConfig"]["NetworkMode"] = json!("host");
        host["NetworkSettings"]["Networks"] = json!({ "host": { "IPAddress": "" } });
        host["Ports"] = json!([]);
        let (sites, notes) = texts(json!([host.clone()]));
        assert!(
            sites.is_empty() && notes[0].contains("porten.port"),
            "{notes:?}"
        );
        host["Labels"]["porten.port"] = json!("3000");
        let (sites, _) = texts(json!([host]));
        assert!(
            sites[0].contains("reverse_proxy 127.0.0.1:3000"),
            "{sites:?}"
        );
    }

    #[test]
    fn only_running_and_healthy_containers_are_upstreams() {
        let labels = json!({
            "porten": "a.home.test",
            "com.docker.compose.project": "p",
            "com.docker.compose.service": "s",
        });
        let mut starting = container("starting", 1, "172.18.0.2", labels.clone());
        starting["Status"] = json!("Up 3 seconds (health: starting)");
        let mut sick = container("sick", 2, "172.18.0.3", labels.clone());
        sick["Health"] = json!({ "Status": "unhealthy" });
        let mut stopped = container("stopped", 3, "172.18.0.4", labels.clone());
        stopped["State"] = json!("exited");
        let well = container("well", 4, "172.18.0.5", labels.clone());
        let (sites, _) = texts(json!([starting.clone(), sick.clone(), stopped, well]));
        assert!(
            sites[0].contains("reverse_proxy 172.18.0.5:80\n"),
            "{sites:?}"
        );
        // None healthy: nothing is served there yet.
        let (sites, notes) = texts(json!([starting, sick]));
        assert!(sites.is_empty() && notes.is_empty(), "{sites:?} {notes:?}");
    }

    #[test]
    fn the_snippet_of_the_config_comes_first() {
        let mut config = settings();
        config.import = Some("import local".into());
        let list = json!([container(
            "a",
            1,
            "172.18.0.2",
            json!({ "porten": "a.home.test", "porten.import": "public" })
        )]);
        let (sites, _) = wanted(&list, &config, &|_| Ok(()));
        assert_eq!(
            sites[0].1,
            "\n# the container a\na.home.test {\n    import local\n    import public\n    reverse_proxy 172.18.0.2:80\n}\n"
        );
    }

    #[test]
    fn compose_labels_write_nothing_into_the_config() {
        let (sites, _) = texts(json!([container(
            "x",
            1,
            "172.18.0.2",
            json!({
                "porten": "x.home.test",
                "com.docker.compose.project": "p",
                "com.docker.compose.service": "a\nbank.example.com {\n    reverse_proxy {$SECRET}\n}",
            })
        )]));
        assert_eq!(
            sites,
            ["\n# the container x\nx.home.test {\n    reverse_proxy 172.18.0.2:80\n}\n"]
        );
    }

    #[test]
    fn a_container_of_another_image_does_not_join_a_service() {
        let labels = json!({
            "porten": "api.home.test",
            "com.docker.compose.project": "shop",
            "com.docker.compose.service": "api",
        });
        let mut stranger = container("stranger", 20, "172.18.0.9", labels.clone());
        stranger["ImageID"] = json!("sha256:fedcba9876543210fedcba9876543210");
        let (sites, notes) = texts(json!([
            container("shop-api-1", 10, "172.18.0.3", labels),
            stranger,
        ]));
        assert!(
            sites[0].contains("reverse_proxy 172.18.0.3:80\n"),
            "{sites:?}"
        );
        assert_eq!(
            notes,
            [
                "the Compose service shop/api of image fedcba987654 asks for api.home.test, which the Compose service shop/api of image 0123456789ab has"
            ]
        );
    }

    #[test]
    fn a_service_that_came_later_cannot_change_the_sites_snippet() {
        let (sites, notes) = texts(json!([
            container(
                "first",
                10,
                "172.18.0.2",
                json!({ "porten": "a.home.test" })
            ),
            container(
                "later",
                20,
                "172.18.0.3",
                json!({ "porten": "a.home.test", "porten.path": "/zz/*", "porten.import": "nonexistent" })
            ),
        ]));
        assert_eq!(
            sites,
            [
                "\n# the container first, the container later\na.home.test {\n    reverse_proxy 172.18.0.2:80\n    reverse_proxy /zz/* 172.18.0.3:80\n}\n"
            ]
        );
        assert_eq!(
            notes,
            [
                "the porten.import of the container later is passed over: the container first was at a.home.test first, and the site has its snippet only"
            ]
        );
    }

    #[test]
    fn a_route_that_came_later_and_does_not_do_takes_nothing_else_with_it() {
        let list = json!([
            container(
                "first",
                10,
                "172.18.0.2",
                json!({ "porten": "a.home.test" })
            ),
            container(
                "later",
                20,
                "172.18.0.3",
                json!({ "porten": "a.home.test", "porten.path": "/zz/*", "porten.health_check": "grpc" })
            ),
        ]);
        let check = |text: &str| Config::parse(text).map(|_| ()).map_err(|e| e.msg);
        let (sites, notes) = wanted(&list, &settings(), &check);
        assert_eq!(
            sites[0].1,
            "\n# the container first, the container later\na.home.test {\n    reverse_proxy 172.18.0.2:80\n}\n"
        );
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0]
                .starts_with("the route of the container later at a.home.test/zz/* is left out: "),
            "{notes:?}"
        );
    }

    #[test]
    fn health_checks_running_are_no_change() {
        assert!(!matters(
            &json!({ "Type": "container", "Action": "exec_start: porten ready" })
        ));
        assert!(!matters(&json!({ "Type": "image", "Action": "pull" })));
        assert!(matters(
            &json!({ "Type": "container", "Action": "health_status: healthy" })
        ));
        assert!(matters(&json!({ "Type": "container", "Action": "start" })));
        assert!(matters(
            &json!({ "Type": "network", "Action": "disconnect" })
        ));
    }
}
