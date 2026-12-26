//! Sites from Gateway API resources.
//!
//! A GatewayClass says which Gateways are the proxy's, a Gateway has
//! listeners with a host name and maybe a certificate, and an HTTPRoute
//! attaches to listeners and says where requests go. Together they become
//! sites like the ones Ingresses become, and each of the three is told in
//! its status what became of it.
//!
//! Listeners that speak no HTTP become sites that are a port: a TCPRoute
//! or a UDPRoute says where what arrives on a listener's port goes, and a
//! TLSRoute where the connections for its host names go, whose TLS the
//! listener ends or passes on. The proxy listens only on ports it knew of
//! when it started, so those ports are kept for the Gateways in the
//! Proxyfile (`gateway_ports`), and a listener on any other is refused.

use std::collections::BTreeSet;
use std::collections::btree_map::Entry;

use serde_json::{Value, json};

use crate::ingress::{
    Mirrored, Named, Port, Services, Spoken, Tls, Wanted, matcher, pods_of, text, valid_host,
};

/// What a GatewayClass names as its controller for the proxy to serve it.
pub const CONTROLLER: &str = "porten/gateway";
/// A list of nothing, for a kind of route that a cluster has none of.
#[cfg(test)]
pub(crate) static NONE: Value = Value::Null;

const GROUP: &str = "gateway.networking.k8s.io";
const API: &str = "/apis/gateway.networking.k8s.io/v1";
pub const CLASSES: &str = "/apis/gateway.networking.k8s.io/v1/gatewayclasses";

pub fn gateways_in(part: &str) -> String {
    format!("{API}{part}/gateways")
}

pub fn routes_in(part: &str) -> String {
    format!("{API}{part}/httproutes")
}

pub fn grpc_routes_in(part: &str) -> String {
    format!("{API}{part}/grpcroutes")
}

pub fn tcp_routes_in(part: &str) -> String {
    format!("{API}{part}/tcproutes")
}

pub fn udp_routes_in(part: &str) -> String {
    format!("{API}{part}/udproutes")
}

pub fn tls_routes_in(part: &str) -> String {
    format!("{API}{part}/tlsroutes")
}

/// What the cluster holds of what is passed on without HTTP.
pub struct PassedOn<'a> {
    pub tcp_routes: &'a Value,
    pub udp_routes: &'a Value,
    pub tls_routes: &'a Value,
    /// The ports the proxy keeps for it: whether each is of UDP, and its
    /// number.
    pub ports: &'a [(bool, u16)],
}

impl Default for PassedOn<'_> {
    fn default() -> Self {
        static NONE: Value = Value::Null;
        PassedOn {
            tcp_routes: &NONE,
            udp_routes: &NONE,
            tls_routes: &NONE,
            ports: &[],
        }
    }
}

/// What the cluster holds, as it was listed.
pub struct Cluster<'a> {
    pub classes: &'a Value,
    pub gateways: &'a Value,
    pub routes: &'a Value,
    /// The routes of gRPC, which attach where HTTPRoutes do.
    pub grpc_routes: &'a Value,
    pub passed_on: PassedOn<'a>,
    pub services: &'a Services,
    pub domain: &'a str,
    /// Where clients reach the proxy.
    pub addresses: &'a [String],
    /// The time, for conditions that change.
    pub now: &'a str,
}

/// A status that is not what the cluster holds, to be written.
#[derive(Debug, PartialEq)]
pub struct Patch {
    /// The object's path in the API.
    pub path: String,
    pub status: Value,
}

/// Whether something is as it should be, in the words of a condition.
#[derive(Debug, Clone, PartialEq)]
struct Verdict {
    ok: bool,
    reason: &'static str,
    message: String,
}

fn ok(reason: &'static str) -> Verdict {
    Verdict {
        ok: true,
        reason,
        message: String::new(),
    }
}

fn no(reason: &'static str, message: impl Into<String>) -> Verdict {
    Verdict {
        ok: false,
        reason,
        message: message.into(),
    }
}

/// A condition of `object`. It keeps the time of the one in `old` that
/// says the same, since that is when it became so.
fn condition(kind: &str, verdict: &Verdict, object: &Value, old: &Value, now: &str) -> Value {
    let status = if verdict.ok { "True" } else { "False" };
    let since = old
        .as_array()
        .into_iter()
        .flatten()
        .find(|c| c["type"] == kind && c["status"] == status)
        .and_then(|c| c["lastTransitionTime"].as_str())
        .unwrap_or(now);
    json!({
        "type": kind,
        "status": status,
        "reason": verdict.reason,
        "message": verdict.message,
        "observedGeneration": object["metadata"]["generation"],
        "lastTransitionTime": since,
    })
}

fn items(list: &Value) -> impl Iterator<Item = &Value> {
    list["items"].as_array().into_iter().flatten()
}

/// Oldest first, so that of two that want the same thing the older gets it.
fn by_age(list: &Value) -> Vec<&Value> {
    let mut all: Vec<&Value> = items(list).collect();
    all.sort_by_key(|object| {
        (
            text(object, &["metadata", "creationTimestamp"]).to_string(),
            text(object, &["metadata", "namespace"]).to_string(),
            text(object, &["metadata", "name"]).to_string(),
        )
    });
    all
}

/// What a listener speaks, which says the kind of route it takes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Speaks {
    /// HTTP or HTTPS: HTTPRoutes.
    Http,
    /// Connections that are passed on whole: a TCPRoute.
    Tcp,
    /// Datagrams: a UDPRoute.
    Udp,
    /// TLS that is ended here, or passed on unread (`true`): TLSRoutes.
    Tls(bool),
}

impl Speaks {
    /// The kind of route it takes.
    fn takes(self) -> &'static str {
        match self {
            Speaks::Http => "HTTPRoute",
            Speaks::Tcp => "TCPRoute",
            Speaks::Udp => "UDPRoute",
            Speaks::Tls(_) => "TLSRoute",
        }
    }
}

/// A listener of a Gateway.
struct Listener<'a> {
    name: &'a str,
    speaks: Speaks,
    port: u16,
    /// Empty for any host.
    hostname: &'a str,
    /// `None` is plain HTTP.
    tls: Option<Tls>,
    /// The namespaces routes may attach from: `Same`, `All`, or something
    /// else that is not supported.
    from: &'a str,
    accepted: Verdict,
    refs: Verdict,
    attached: u64,
}

impl Listener<'_> {
    fn usable(&self) -> bool {
        self.accepted.ok && self.refs.ok
    }
}

struct Gate<'a> {
    object: &'a Value,
    namespace: &'a str,
    name: &'a str,
    listeners: Vec<Listener<'a>>,
}

fn listener<'a>(spec: &'a Value, namespace: &str, kept: &[(bool, u16)]) -> Listener<'a> {
    let hostname = text(spec, &["hostname"]);
    let mut accepted = ok("Accepted");
    let mut refs = ok("ResolvedRefs");
    let mut tls = None;
    let mut speaks = Speaks::Http;
    let port = spec["port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok());
    let port = port.unwrap_or(0);
    if !hostname.is_empty() && !valid_host(hostname) {
        accepted = no("Invalid", format!("\"{hostname}\" is not a host name"));
    }
    // What is not HTTP arrives on the listener's own port, which the proxy
    // has to have been listening on since it started.
    let mut on_a_kept_port = |udp: bool| {
        if !kept.contains(&(udp, port)) {
            let kind = if udp { "/udp" } else { "" };
            accepted = no(
                "PortUnavailable",
                format!(
                    "the proxy does not listen on port {port}{kind}: add it to gateway_ports in the Proxyfile and start the proxy again"
                ),
            );
        }
    };
    let passed_through = text(spec, &["tls", "mode"]) == "Passthrough";
    match text(spec, &["protocol"]) {
        "HTTP" => {}
        "TCP" => {
            speaks = Speaks::Tcp;
            on_a_kept_port(false);
        }
        "UDP" => {
            speaks = Speaks::Udp;
            on_a_kept_port(true);
        }
        "TLS" if passed_through => {
            speaks = Speaks::Tls(true);
            on_a_kept_port(false);
        }
        protocol @ ("HTTPS" | "TLS")
            if matches!(text(spec, &["tls", "mode"]), "" | "Terminate") =>
        {
            if protocol == "TLS" {
                speaks = Speaks::Tls(false);
                on_a_kept_port(false);
            }
            tls = Some(match spec["tls"]["certificateRefs"].get(0) {
                // Without a certificate the proxy obtains one itself, as
                // for a site in the Proxyfile.
                None => Tls::Automatic,
                Some(named) => {
                    let secret = matches!(text(named, &["kind"]), "" | "Secret")
                        && matches!(text(named, &["group"]), "" | "core");
                    let within = text(named, &["namespace"]);
                    let elsewhere = !within.is_empty() && within != namespace;
                    if !secret {
                        refs = no(
                            "InvalidCertificateRef",
                            "only a Secret can hold the certificate",
                        );
                    } else if elsewhere {
                        refs = no(
                            "RefNotPermitted",
                            "a certificate in another namespace is not supported",
                        );
                    } else if !crate::ingress::object_name(text(named, &["name"])) {
                        // The cluster holds this name to a length and to
                        // nothing else, and it goes into the path of a
                        // request to the API: `x/../../other/secrets/y`
                        // would be a Secret of another namespace.
                        refs = no("InvalidCertificateRef", "that is not the name of a Secret");
                    }
                    Tls::Secret((namespace.to_string(), text(named, &["name"]).to_string()))
                }
            });
        }
        "HTTPS" => {
            accepted = no(
                "UnsupportedProtocol",
                "only TLS that ends at the proxy is supported",
            )
        }
        other => accepted = no("UnsupportedProtocol", format!("{other} is not supported")),
    }
    Listener {
        name: text(spec, &["name"]),
        speaks,
        port,
        hostname,
        tls,
        from: match text(spec, &["allowedRoutes", "namespaces", "from"]) {
            "" => "Same",
            from => from,
        },
        accepted,
        refs,
        attached: 0,
    }
}

/// The host that a route's host name is served under through a listener's,
/// or `None` if they have nothing in common. An empty name is any host.
fn common(listener: &str, route: &str) -> Option<String> {
    // A wildcard covers the names under it; the narrower of two is served.
    let under = |wild: &str, name: &str| {
        wild.strip_prefix('*')
            .is_some_and(|ending| name.len() > ending.len() && name.ends_with(ending))
    };
    match (listener, route) {
        ("", name) | (name, "") => Some(name.to_string()),
        (l, r) if l == r || under(l, r) => Some(r.to_string()),
        (l, r) if under(r, l) => Some(l.to_string()),
        _ => None,
    }
}

/// A value that can stand in a site as it is. What a route says ends up in
/// the config's text, so nothing with a meaning there may pass.
fn plain(value: &str, also: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || also.contains(c))
}

/// One way a rule matches: a path matcher, empty for every path, and the
/// conditions beyond the path as they are written in a named matcher.
struct Match {
    path: String,
    conditions: Vec<String>,
}

struct Rule {
    matches: Vec<Match>,
    /// `None` if there is nowhere to send requests.
    upstream: Option<String>,
    /// It only sends plain HTTP to HTTPS, which the proxy does by itself.
    to_https: bool,
    /// Where copies of the requests that it serves go.
    mirrors: Vec<Mirrored>,
}

/// The pods of the Service that `backend` names, as upstreams spoken to
/// as `spoken` says, or `None` where it is asked to get no requests; or
/// why it cannot be used, as the route's ResolvedRefs condition says it.
fn backend_pods(
    backend: &Value,
    namespace: &str,
    spoken: Spoken,
    cluster: &Cluster,
    out: &mut Wanted,
) -> Result<Option<String>, Verdict> {
    let name = text(backend, &["name"]);
    let service = matches!(text(backend, &["kind"]), "" | "Service")
        && matches!(text(backend, &["group"]), "" | "core");
    let elsewhere = text(backend, &["namespace"]);
    if !service {
        return Err(no(
            "InvalidKind",
            format!("{name}: only Services can be backends"),
        ));
    }
    if !elsewhere.is_empty() && elsewhere != namespace {
        return Err(no(
            "RefNotPermitted",
            format!("{elsewhere}/{name}: a backend in another namespace is not supported"),
        ));
    }
    if backend["weight"] == 0 {
        return Ok(None);
    }
    let named: Named = (namespace.to_string(), name.to_string());
    let port = Port::Number(backend["port"].as_u64().unwrap_or(0));
    pods_of(
        &named,
        port,
        spoken,
        cluster.services,
        cluster.domain,
        &mut out.services,
    )
    .map(Some)
    .map_err(|why| no("BackendNotFound", why))
}

/// What a RequestMirror filter asks for: copies to the pods of a Service,
/// of a share of the requests. `Ok(None)` where its Service cannot be
/// used, which `refs` then says.
fn mirrored(
    spec: &Value,
    namespace: &str,
    cluster: &Cluster,
    out: &mut Wanted,
    refs: &mut Verdict,
) -> Result<Option<Mirrored>, String> {
    let percent = match (spec.get("percent"), spec.get("fraction")) {
        (Some(_), Some(_)) => return Err("a mirror takes a percent or a fraction, not both".into()),
        (Some(asked), None) => match asked.as_u64().filter(|p| *p <= 100) {
            Some(percent) => Some(percent.to_string()),
            None => return Err(format!("the mirror's percent {asked} is not from 0 to 100")),
        },
        (None, Some(asked)) => {
            let numerator = asked["numerator"].as_u64();
            let denominator = asked.get("denominator").map_or(Some(100), Value::as_u64);
            match (numerator, denominator) {
                (Some(n), Some(d)) if d > 0 && n <= d => Some(share(n, d)),
                _ => return Err(format!("the mirror's fraction {asked} is not a share")),
            }
        }
        (None, None) => None,
    };
    let backend = &spec["backendRef"];
    let upstreams = match backend_pods(backend, namespace, Spoken::AsSaid, cluster, out) {
        Ok(Some(upstreams)) => upstreams,
        // A mirror's Service has no weight.
        Ok(None) => return Ok(None),
        Err(why) => {
            *refs = why;
            return Ok(None);
        }
    };
    // A copy is sent over HTTP/1.1.
    if upstreams.split(' ').any(|up| up.starts_with("h2c://")) {
        *refs = no(
            "UnsupportedProtocol",
            format!(
                "{}: a mirror is sent requests over HTTP/1.1, which this Service's port does not speak",
                text(backend, &["name"])
            ),
        );
        return Ok(None);
    }
    Ok(Some(Mirrored { upstreams, percent }))
}

/// `n` of `d` as a percent, as precise as the proxy keeps one: to a
/// request in a million.
fn share(n: u64, d: u64) -> String {
    // Wide enough for any numbers, as the cluster's checks on them are
    // not this code's.
    let (n, d) = (u128::from(n), u128::from(d));
    let per_million = (n * 1_000_000 + d / 2) / d;
    let (whole, part) = (per_million / 10_000, per_million % 10_000);
    match part {
        0 => whole.to_string(),
        part => format!("{whole}.{part:04}")
            .trim_end_matches('0')
            .to_string(),
    }
}

/// How much what a route's pattern is made into may come to. Every request
/// for the route's host may be held to it, and what a pattern costs a
/// request grows with its size as well as with what it reads: one of 4 KiB
/// takes some 36 ms over a header of 64 KiB, the most that HTTP/2 takes,
/// and some 0.6 s over the 1 MiB that HTTP/1.1 takes. So a tenant of a
/// cluster gets about what Envoy, under Envoy Gateway, allows by default (a
/// program of 100 steps). Patterns as they are written come to 1 or 2 KiB.
const ROUTE_PATTERN: usize = 4 * 1024;

/// A `RegularExpression` of a route as a condition writes it: whole, as
/// Envoy Gateway matches it, quoted, and checked. Nothing of the config's
/// own may come of it: a `{$NAME}` would be the proxy's environment, read
/// into a pattern that anybody's requests can then try.
fn pattern_of(value: &str, path: bool) -> Result<String, String> {
    let cannot = |why: String| format!("the pattern \"{value}\" cannot be used: {why}");
    if value.is_empty() || value.chars().any(char::is_control) || value.contains("{$") {
        return Err(cannot(
            "it is empty, or has what a pattern of the proxy's cannot".into(),
        ));
    }
    let whole = format!("^(?:{value})$");
    crate::config::Pattern::within(&whole, path, ROUTE_PATTERN).map_err(cannot)?;
    Ok(format!(
        "\"{}\"",
        whole.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// A header's condition: a value, or a pattern for it.
fn header_condition(header: &Value) -> Result<String, String> {
    let (name, value) = (text(header, &["name"]), text(header, &["value"]));
    if !plain(name, "-") {
        return Err(format!("the header match {name}: {value} cannot be used"));
    }
    match text(header, &["type"]) {
        "" | "Exact" if plain(value, "._~%+:@=,;!&/-") => Ok(format!("header {name} {value}")),
        "" | "Exact" => Err(format!("the header match {name}: {value} cannot be used")),
        "RegularExpression" => Ok(format!(
            "header_regexp {name} {}",
            pattern_of(value, false)?
        )),
        other => Err(format!("a header match of type {other} is not supported")),
    }
}

fn one_match(spec: &Value) -> Result<Match, String> {
    let asked = match text(spec, &["path", "value"]) {
        "" => "/",
        asked => asked,
    };
    let mut conditions = Vec::new();
    let kind = match text(spec, &["path", "type"]) {
        "" | "PathPrefix" => "Prefix",
        "Exact" => "Exact",
        "RegularExpression" => {
            let value = text(spec, &["path", "value"]);
            conditions.push(format!("path_regexp {}", pattern_of(value, true)?));
            "RegularExpression"
        }
        other => return Err(format!("a path of type {other} is not supported")),
    };
    let path = match kind {
        // The pattern is the path, among the conditions.
        "RegularExpression" => String::new(),
        kind => {
            matcher(asked, kind).ok_or_else(|| format!("the path \"{asked}\" cannot be used"))?
        }
    };
    let method = text(spec, &["method"]);
    if !method.is_empty() {
        // What a site can be written with, and nothing else: a method the
        // config does not know would make the site of its host one that
        // cannot be read, and take every other route under that host down
        // with this one.
        if !crate::config::METHODS.contains(&method) {
            return Err(format!(
                "\"{method}\" is not a method that can be matched on"
            ));
        }
        conditions.push(format!("method {method}"));
    }
    for header in spec["headers"].as_array().into_iter().flatten() {
        conditions.push(header_condition(header)?);
    }
    for query in spec["queryParams"].as_array().into_iter().flatten() {
        let (name, value) = (text(query, &["name"]), text(query, &["value"]));
        let cannot = || format!("the query match {name}={value} cannot be used");
        if !plain(name, "._~-") {
            return Err(cannot());
        }
        conditions.push(match text(query, &["type"]) {
            "" | "Exact" if plain(value, "._~%+:@,;!/-") => format!("query {name}={value}"),
            "" | "Exact" => return Err(cannot()),
            "RegularExpression" => format!("query_regexp {name} {}", pattern_of(value, false)?),
            other => return Err(format!("a query match of type {other} is not supported")),
        });
    }
    Ok(Match { path, conditions })
}

/// How a match of a rule is read: as an HTTPRoute's or a GRPCRoute's.
type Matching = fn(&Value) -> Result<Match, String>;

/// What a rule of a GRPCRoute matches, as what it is to the proxy: a call
/// is a request for `/<service>/<method>`.
fn one_call(spec: &Value) -> Result<Match, String> {
    let method = &spec["method"];
    match text(method, &["type"]) {
        "" | "Exact" => {}
        other => return Err(format!("a method match of type {other} is not supported")),
    }
    let (service, call) = (text(method, &["service"]), text(method, &["method"]));
    // The names of gRPC: a package and a service with dots, a method.
    let named = |name: &str| name.is_empty() || plain(name, "._");
    if !named(service) || !named(call) || call.contains('.') {
        return Err(format!("the call {service}/{call} cannot be matched on"));
    }
    let (asked, kind) = match (service, call) {
        ("", "") => ("/".to_string(), "Prefix"),
        (service, "") => (format!("/{service}"), "Prefix"),
        // Every service's method of that name: the path's second part
        // alone, which a path matcher does not tell.
        ("", _) => {
            return Err("a match on a method without its service is not supported".to_string());
        }
        (service, call) => (format!("/{service}/{call}"), "Exact"),
    };
    let path =
        matcher(&asked, kind).ok_or_else(|| format!("the call {asked} cannot be matched on"))?;
    let mut conditions = Vec::new();
    for header in spec["headers"].as_array().into_iter().flatten() {
        conditions.push(header_condition(header)?);
    }
    Ok(Match { path, conditions })
}

/// The rules of a route. The first error is something the route asks for
/// that the proxy cannot do, which makes the whole route unusable: doing
/// only part of what a route says would be doing something else. The
/// second is a backend that cannot be found; its rule is left out.
fn rules(
    route: &Value,
    grpc: bool,
    cluster: &Cluster,
    out: &mut Wanted,
) -> Result<(Vec<Rule>, Verdict), String> {
    // The pods behind a GRPCRoute are spoken to over HTTP/2 without TLS,
    // which is what a gRPC server in a cluster speaks; those behind an
    // HTTPRoute as their Service says.
    let (one_match, spoken): (Matching, _) = match grpc {
        true => (one_call, crate::ingress::Spoken::Two),
        false => (one_match, crate::ingress::Spoken::AsSaid),
    };
    let namespace = text(route, &["metadata", "namespace"]);
    let mut refs = ok("ResolvedRefs");
    let mut all = Vec::new();
    for spec in route["spec"]["rules"].as_array().into_iter().flatten() {
        let mut to_https = false;
        let mut mirrors = Vec::new();
        for filter in spec["filters"].as_array().into_iter().flatten() {
            let redirect = &filter["requestRedirect"];
            let only_scheme = redirect.as_object().is_some_and(|fields| {
                fields
                    .keys()
                    .all(|key| matches!(key.as_str(), "scheme" | "statusCode"))
            });
            if text(filter, &["type"]) == "RequestRedirect"
                && only_scheme
                && redirect["scheme"] == "https"
            {
                to_https = true;
            } else if text(filter, &["type"]) == "RequestMirror" && grpc {
                return Err("a mirror is not sent gRPC calls".into());
            } else if text(filter, &["type"]) == "RequestMirror" {
                let spec = &filter["requestMirror"];
                mirrors.extend(mirrored(spec, namespace, cluster, out, &mut refs)?);
            } else {
                return Err(format!(
                    "the filter {} is not supported",
                    text(filter, &["type"])
                ));
            }
        }
        // A deadline for the whole request, where the proxy has a limit on
        // how long an upstream may say nothing: not what was asked for.
        let timeouts = spec["timeouts"].as_object();
        if timeouts.is_some_and(|asked| asked.values().any(|value| !value.is_null())) {
            return Err("timeouts are not supported".into());
        }
        let mut matches = Vec::new();
        match spec["matches"].as_array() {
            Some(asked) if !asked.is_empty() => {
                for spec in asked {
                    matches.push(one_match(spec)?);
                }
            }
            _ => matches.push(one_match(&Value::Null)?),
        }
        let mut upstreams = BTreeSet::new();
        for backend in spec["backendRefs"].as_array().into_iter().flatten() {
            match backend_pods(backend, namespace, spoken, cluster, out) {
                Ok(Some(found)) => upstreams.extend(found.split(' ').map(str::to_string)),
                // Asked to get no requests.
                Ok(None) => {}
                Err(why) => refs = why,
            }
        }
        let upstream =
            (!upstreams.is_empty()).then(|| upstreams.into_iter().collect::<Vec<_>>().join(" "));
        all.push(Rule {
            matches,
            upstream,
            to_https,
            mirrors,
        });
    }
    Ok((all, refs))
}

/// Works out the sites that the cluster's Gateways and HTTPRoutes ask for,
/// adds them to `out`, and returns the statuses that need writing.
pub fn wanted(cluster: &Cluster, out: &mut Wanted) -> Vec<Patch> {
    let mut patches = Vec::new();
    let now = cluster.now;

    // The classes that name the proxy as their controller.
    let mut ours = BTreeSet::new();
    for class in items(cluster.classes) {
        if text(class, &["spec", "controllerName"]) != CONTROLLER {
            continue;
        }
        let name = text(class, &["metadata", "name"]);
        ours.insert(name);
        let old = &class["status"]["conditions"];
        let conditions = json!([condition("Accepted", &ok("Accepted"), class, old, now)]);
        if *old != conditions {
            patches.push(Patch {
                path: format!("{CLASSES}/{name}"),
                status: json!({ "conditions": conditions }),
            });
        }
    }

    let mut gates: Vec<Gate> = by_age(cluster.gateways)
        .into_iter()
        .filter(|gateway| ours.contains(text(gateway, &["spec", "gatewayClassName"])))
        .map(|gateway| {
            let namespace = text(gateway, &["metadata", "namespace"]);
            Gate {
                object: gateway,
                namespace,
                name: text(gateway, &["metadata", "name"]),
                listeners: gateway["spec"]["listeners"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|spec| listener(spec, namespace, cluster.passed_on.ports))
                    .collect(),
            }
        })
        .collect();

    let mut attached = BTreeSet::new();
    // HTTPRoutes and GRPCRoutes together, the oldest first whatever its
    // kind: they attach to the same listeners and share their hosts.
    let mut routes: Vec<(&Value, bool)> = (by_age(cluster.routes).into_iter())
        .map(|route| (route, false))
        .chain((by_age(cluster.grpc_routes).into_iter()).map(|route| (route, true)))
        .collect();
    routes.sort_by_key(|(route, grpc)| {
        (
            text(route, &["metadata", "creationTimestamp"]).to_string(),
            *grpc,
        )
    });
    for (route, grpc) in routes {
        let namespace = text(route, &["metadata", "namespace"]);
        let name = text(route, &["metadata", "name"]);
        let kind = if grpc { "GRPCRoute" } else { "HTTPRoute" };
        let id = format!("{kind} {namespace}/{name}");
        let hostnames: Vec<&str> = route["spec"]["hostnames"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let mut parsed = None;
        let mut parents = Vec::new();
        for parent in route["spec"]["parentRefs"].as_array().into_iter().flatten() {
            let gateway = matches!(text(parent, &["kind"]), "" | "Gateway")
                && matches!(text(parent, &["group"]), "" | GROUP);
            let within = match text(parent, &["namespace"]) {
                "" => namespace,
                within => within,
            };
            let gate = gates.iter_mut().find(|gate| {
                gateway && gate.namespace == within && gate.name == text(parent, &["name"])
            });
            // Someone else's Gateway, or none: not for the proxy to judge.
            let Some(gate) = gate else {
                continue;
            };
            // The rules are worked out once, for the first parent.
            let parsed = parsed.get_or_insert_with(|| rules(route, grpc, cluster, out));
            let (rules, refs) = match parsed {
                Ok((rules, refs)) => (Some(&*rules), refs.clone()),
                Err(why) => (None, no("UnsupportedValue", why.clone())),
            };
            let section = text(parent, &["sectionName"]);
            let named: Vec<&mut Listener> = gate
                .listeners
                .iter_mut()
                .filter(|listener| section.is_empty() || listener.name == section)
                .filter(|listener| listener.speaks == Speaks::Http)
                .collect();
            let accepted = if named.is_empty() {
                no(
                    "NoMatchingParent",
                    format!("the Gateway has no listener {section} for HTTP"),
                )
            } else if let Some(rules) = rules {
                let allowed: Vec<&mut Listener> = named
                    .into_iter()
                    .filter(|listener| {
                        listener.usable()
                            && (listener.from == "All"
                                || (listener.from == "Same" && namespace == gate.namespace))
                    })
                    .collect();
                if allowed.is_empty() {
                    no(
                        "NotAllowedByListeners",
                        "no listener of the Gateway takes routes from this namespace",
                    )
                } else if hostnames.iter().any(|host| !valid_host(host)) {
                    no("UnsupportedValue", "one of the host names cannot be used")
                } else {
                    let mut served = false;
                    for listener in allowed {
                        let hosts: Vec<String> = match hostnames.as_slice() {
                            [] => common(listener.hostname, "").into_iter().collect(),
                            names => names
                                .iter()
                                .filter_map(|host| common(listener.hostname, host))
                                .collect(),
                        };
                        // A certificate is for a name.
                        let hosts: Vec<String> = hosts
                            .into_iter()
                            .filter(|host| !host.is_empty() || listener.tls.is_none())
                            .collect();
                        if hosts.is_empty() {
                            continue;
                        }
                        served = true;
                        listener.attached += 1;
                        for host in hosts {
                            // A route on two listeners of one host, plain
                            // and secure, is one set of rules, not two.
                            let again = !attached.insert((host.clone(), id.clone()));
                            attach(out, &host, &listener.tls, rules, &id, again, gate.namespace);
                        }
                    }
                    match served {
                        true => ok("Accepted"),
                        false => no(
                            "NoMatchingListenerHostname",
                            "none of the route's host names is under a listener of the Gateway",
                        ),
                    }
                }
            } else {
                refs.clone()
            };
            // What the proxy cannot do is said under Accepted; a backend
            // that is not there, under ResolvedRefs.
            let refs = match rules {
                Some(_) => refs,
                None => ok("ResolvedRefs"),
            };
            for verdict in [&accepted, &refs] {
                if !verdict.ok {
                    out.notes.push(format!("{id}: {}", verdict.message));
                }
            }
            let mut reference = json!({
                "group": GROUP,
                "kind": "Gateway",
                "namespace": gate.namespace,
                "name": gate.name,
            });
            if !section.is_empty() {
                reference["sectionName"] = json!(section);
            }
            let old = route["status"]["parents"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|entry| {
                    entry["controllerName"] == CONTROLLER && entry["parentRef"] == reference
                })
                .map_or(&Value::Null, |entry| &entry["conditions"]);
            parents.push(json!({
                "parentRef": reference,
                "controllerName": CONTROLLER,
                "conditions": [
                    condition("Accepted", &accepted, route, old, now),
                    condition("ResolvedRefs", &refs, route, old, now),
                ],
            }));
        }
        // What other controllers said of the route stays.
        let before = &route["status"]["parents"];
        let mut all: Vec<Value> = before
            .as_array()
            .into_iter()
            .flatten()
            .filter(|entry| entry["controllerName"] != CONTROLLER)
            .cloned()
            .collect();
        all.extend(parents);
        if before.as_array().map_or(&[][..], Vec::as_slice) != all.as_slice() {
            let within = format!("/namespaces/{namespace}");
            let listed = if grpc {
                grpc_routes_in(&within)
            } else {
                routes_in(&within)
            };
            patches.push(Patch {
                path: format!("{listed}/{name}"),
                status: json!({ "parents": all }),
            });
        }
    }

    let passed_on = [
        (
            "TCPRoute",
            cluster.passed_on.tcp_routes,
            tcp_routes_in as fn(&str) -> String,
        ),
        ("UDPRoute", cluster.passed_on.udp_routes, udp_routes_in),
        ("TLSRoute", cluster.passed_on.tls_routes, tls_routes_in),
    ];
    for (kind, routes, path) in passed_on {
        port_routes(kind, routes, path, &mut gates, cluster, out, &mut patches);
    }

    for gate in &gates {
        let before = &gate.object["status"];
        let listeners: Vec<Value> = gate
            .listeners
            .iter()
            .map(|listener| {
                let old = before["listeners"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|entry| entry["name"] == listener.name)
                    .map_or(&Value::Null, |entry| &entry["conditions"]);
                let programmed = match listener.usable() {
                    true => ok("Programmed"),
                    false => no("Invalid", "the listener cannot be served"),
                };
                json!({
                    "name": listener.name,
                    "supportedKinds": match listener.speaks {
                        // What speaks HTTP carries gRPC as well.
                        Speaks::Http => json!([
                            { "group": GROUP, "kind": "HTTPRoute" },
                            { "group": GROUP, "kind": "GRPCRoute" },
                        ]),
                        other => json!([{ "group": GROUP, "kind": other.takes() }]),
                    },
                    "attachedRoutes": listener.attached,
                    "conditions": [
                        condition("Accepted", &listener.accepted, gate.object, old, now),
                        condition("Programmed", &programmed, gate.object, old, now),
                        condition("ResolvedRefs", &listener.refs, gate.object, old, now),
                    ],
                })
            })
            .collect();
        let programmed = match cluster.addresses {
            [] => no(
                "AddressNotAssigned",
                "where clients reach the proxy is not known; set ingress_address",
            ),
            _ => ok("Programmed"),
        };
        let old = &before["conditions"];
        let addresses: Vec<Value> = cluster
            .addresses
            .iter()
            .map(|address| match address.parse::<std::net::IpAddr>() {
                Ok(_) => json!({ "type": "IPAddress", "value": address }),
                Err(_) => json!({ "type": "Hostname", "value": address }),
            })
            .collect();
        let status = json!({
            "addresses": addresses,
            "conditions": [
                condition("Accepted", &ok("Accepted"), gate.object, old, now),
                condition("Programmed", &programmed, gate.object, old, now),
            ],
            "listeners": listeners,
        });
        let same = ["addresses", "conditions", "listeners"]
            .iter()
            .all(|field| match (&before[*field], &status[*field]) {
                // Nothing there is as good as an empty list.
                (Value::Null, new) => new.as_array().is_some_and(Vec::is_empty),
                (old, new) => old == new,
            });
        if !same {
            patches.push(Patch {
                path: format!(
                    "{}/{}",
                    gateways_in(&format!("/namespaces/{}", gate.namespace)),
                    gate.name
                ),
                status,
            });
        }
    }
    patches
}

/// Works out what the routes of one kind that speak no HTTP ask for: a
/// site that is a port for each listener they attach to, and for a
/// TLSRoute one for each of its host names. Says in each route's status
/// what became of it.
fn port_routes(
    kind: &'static str,
    routes: &Value,
    path: fn(&str) -> String,
    gates: &mut [Gate],
    cluster: &Cluster,
    out: &mut Wanted,
    patches: &mut Vec<Patch>,
) {
    use crate::ingress::{PortTls, PortWanted};
    let now = cluster.now;
    for route in by_age(routes) {
        let namespace = text(route, &["metadata", "namespace"]);
        let name = text(route, &["metadata", "name"]);
        let id = format!("{kind} {namespace}/{name}");
        let hostnames: Vec<&str> = route["spec"]["hostnames"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        // Where it goes: the backends of its rule. There is nothing to
        // tell one connection from another by, so one rule is all there
        // can be.
        let asked = route["spec"]["rules"]
            .as_array()
            .map_or(&[][..], Vec::as_slice);
        let mut refs = ok("ResolvedRefs");
        let mut upstreams = BTreeSet::new();
        for backend in asked
            .iter()
            .flat_map(|rule| rule["backendRefs"].as_array())
            .flatten()
        {
            let service = text(backend, &["name"]);
            let a_service = matches!(text(backend, &["kind"]), "" | "Service")
                && matches!(text(backend, &["group"]), "" | "core");
            let elsewhere = text(backend, &["namespace"]);
            if !a_service {
                refs = no(
                    "InvalidKind",
                    format!("{service}: only Services can be backends"),
                );
            } else if !elsewhere.is_empty() && elsewhere != namespace {
                refs = no(
                    "RefNotPermitted",
                    format!(
                        "{elsewhere}/{service}: a backend in another namespace is not supported"
                    ),
                );
            } else if backend["weight"] == 0 {
                // Asked to get nothing.
            } else {
                let named: Named = (namespace.to_string(), service.to_string());
                let port = Port::Number(backend["port"].as_u64().unwrap_or(0));
                match pods_of(
                    &named,
                    port,
                    crate::ingress::Spoken::Whatever,
                    cluster.services,
                    cluster.domain,
                    &mut out.services,
                ) {
                    Ok(found) => upstreams.extend(found.split(' ').map(str::to_string)),
                    Err(why) => refs = no("BackendNotFound", why),
                }
            }
        }
        let upstreams = upstreams.into_iter().collect::<Vec<_>>().join(" ");
        let mut parents = Vec::new();
        for parent in route["spec"]["parentRefs"].as_array().into_iter().flatten() {
            let gateway = matches!(text(parent, &["kind"]), "" | "Gateway")
                && matches!(text(parent, &["group"]), "" | GROUP);
            let within = match text(parent, &["namespace"]) {
                "" => namespace,
                within => within,
            };
            let gate = gates.iter_mut().find(|gate| {
                gateway && gate.namespace == within && gate.name == text(parent, &["name"])
            });
            // Someone else's Gateway, or none: not for the proxy to judge.
            let Some(gate) = gate else {
                continue;
            };
            let section = text(parent, &["sectionName"]);
            let on_port = parent["port"].as_u64();
            let (gate_namespace, gate_name) = (gate.namespace, gate.name);
            let named: Vec<&mut Listener> = (gate.listeners.iter_mut())
                .filter(|listener| section.is_empty() || listener.name == section)
                .filter(|listener| on_port.is_none_or(|port| port == u64::from(listener.port)))
                .filter(|listener| listener.speaks.takes() == kind)
                .collect();
            let accepted = if named.is_empty() {
                no(
                    "NoMatchingParent",
                    format!("the Gateway has no listener {section} that takes a {kind}"),
                )
            } else if asked.len() > 1 {
                no(
                    "UnsupportedValue",
                    "more than one rule: there is nothing to tell one connection from another by, so a route has one",
                )
            } else if hostnames.iter().any(|host| !valid_host(host)) {
                no("UnsupportedValue", "one of the host names cannot be used")
            } else {
                let allowed: Vec<&mut Listener> = named
                    .into_iter()
                    .filter(|listener| {
                        listener.usable()
                            && (listener.from == "All"
                                || (listener.from == "Same" && namespace == gate_namespace))
                    })
                    .collect();
                if allowed.is_empty() {
                    no(
                        "NotAllowedByListeners",
                        "no listener of the Gateway takes routes from this namespace",
                    )
                } else {
                    let mut verdict = None;
                    for listener in allowed {
                        // What it is a site for: the port, and with TLS each
                        // name of the route that is under the listener's.
                        let addresses: Vec<String> = match listener.speaks {
                            Speaks::Udp => vec![format!("udp://:{}", listener.port)],
                            Speaks::Tls(_) => (hostnames.iter())
                                .filter_map(|host| common(listener.hostname, host))
                                .filter(|host| !host.is_empty())
                                .map(|host| format!("tcp://{host}:{}", listener.port))
                                .collect(),
                            _ => vec![format!("tcp://:{}", listener.port)],
                        };
                        if addresses.is_empty() {
                            verdict.get_or_insert(no(
                                "NoMatchingListenerHostname",
                                "none of the route's host names is under a listener of the Gateway: a TLSRoute names the hosts it is for",
                            ));
                            continue;
                        }
                        let tls = match (listener.speaks, &listener.tls) {
                            (Speaks::Tls(true), _) => Some(PortTls::Passthrough),
                            (Speaks::Tls(false), Some(tls)) => Some(PortTls::Ended(tls.clone())),
                            _ => None,
                        };
                        let mut taken = None;
                        for address in addresses {
                            match out.ports.entry(address) {
                                // An older route has it: a port, or a name
                                // on one, goes to one set of backends.
                                Entry::Occupied(there) if !there.get().from.contains(&id) => {
                                    taken = there.get().from.iter().next().cloned();
                                }
                                Entry::Occupied(_) => {}
                                Entry::Vacant(free) => {
                                    free.insert(PortWanted {
                                        tls: tls.clone(),
                                        upstreams: upstreams.clone(),
                                        from: [id.clone()].into(),
                                    });
                                }
                            }
                        }
                        match taken {
                            Some(other) => {
                                verdict.get_or_insert(no(
                                    "UnsupportedValue",
                                    format!("{other} has the listener {} already: what arrives there goes to one set of backends", listener.name),
                                ));
                            }
                            None => {
                                listener.attached += 1;
                                verdict = Some(ok("Accepted"));
                            }
                        }
                    }
                    verdict.unwrap_or_else(|| ok("Accepted"))
                }
            };
            for verdict in [&accepted, &refs] {
                if !verdict.ok {
                    out.notes.push(format!("{id}: {}", verdict.message));
                }
            }
            let mut reference = json!({
                "group": GROUP,
                "kind": "Gateway",
                "namespace": gate_namespace,
                "name": gate_name,
            });
            if !section.is_empty() {
                reference["sectionName"] = json!(section);
            }
            if let Some(port) = on_port {
                reference["port"] = json!(port);
            }
            let old = route["status"]["parents"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|entry| {
                    entry["controllerName"] == CONTROLLER && entry["parentRef"] == reference
                })
                .map_or(&Value::Null, |entry| &entry["conditions"]);
            parents.push(json!({
                "parentRef": reference,
                "controllerName": CONTROLLER,
                "conditions": [
                    condition("Accepted", &accepted, route, old, now),
                    condition("ResolvedRefs", &refs, route, old, now),
                ],
            }));
        }
        // What other controllers said of the route stays.
        let before = &route["status"]["parents"];
        let mut all: Vec<Value> = before
            .as_array()
            .into_iter()
            .flatten()
            .filter(|entry| entry["controllerName"] != CONTROLLER)
            .cloned()
            .collect();
        all.extend(parents);
        if before.as_array().map_or(&[][..], Vec::as_slice) != all.as_slice() {
            patches.push(Patch {
                path: format!("{}/{name}", path(&format!("/namespaces/{namespace}"))),
                status: json!({ "parents": all }),
            });
        }
    }
}

/// Adds the rules of a route to the site for `host`, unless they are there
/// `again`.
fn attach(
    out: &mut Wanted,
    host: &str,
    tls: &Option<Tls>,
    rules: &[Rule],
    id: &str,
    again: bool,
    namespace: &str,
) {
    let site = out.sites.entry(host.to_string()).or_default();
    // A host is the namespace's whose Ingress or Gateway had it first. The
    // routes of other namespaces come to it through that Gateway, which
    // says whose it takes; another Gateway does not add to it.
    if !site.takes(namespace) {
        let whose = site.owner.as_deref().unwrap_or_default();
        out.notes.push(format!(
            "{id}: {} is served for the namespace {whose}, which had it first",
            if host.is_empty() {
                "any other host"
            } else {
                host
            }
        ));
        return;
    }
    // Served over HTTPS as soon as one listener says so; plain HTTP then
    // redirects there, as for every site of the proxy.
    if site.tls.is_none() {
        site.tls = tls.clone();
    }
    if again {
        return;
    }
    for rule in rules {
        let Some(upstream) = &rule.upstream else {
            continue;
        };
        if rule.to_https {
            continue;
        }
        for matched in &rule.matches {
            let key = if matched.conditions.is_empty() {
                matched.path.clone()
            } else {
                let mut conditions = Vec::new();
                if !matched.path.is_empty() {
                    conditions.push(format!("path {}", matched.path));
                }
                conditions.extend(matched.conditions.iter().cloned());
                // The same conditions twice are one matcher, so that the
                // second route for them is seen to be the second: two
                // routes for the same requests make a site that cannot be
                // read, and nothing under its host would be served.
                let known = (site.named.iter()).find(|(_, known)| **known == conditions);
                match known {
                    Some((name, _)) => name.clone(),
                    None => {
                        let name = format!("@route{}", site.named.len() + 1);
                        site.named.insert(name.clone(), conditions);
                        name
                    }
                }
            };
            match site.routes.entry(key) {
                Entry::Occupied(taken) => {
                    let path = match taken.key().as_str() {
                        "" => "/*",
                        path => path,
                    };
                    out.notes.push(format!(
                        "{id}: {host}{path} is already served by something older"
                    ));
                }
                Entry::Vacant(free) => {
                    if !rule.mirrors.is_empty() {
                        site.mirrors
                            .insert(free.key().clone(), rule.mirrors.clone());
                    }
                    free.insert(upstream.clone());
                    site.from.insert(id.to_string());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingress::{Service, Wanted};
    use std::collections::BTreeMap;

    const NOW: &str = "2026-11-18T12:00:00Z";

    fn meta(namespace: &str, name: &str) -> Value {
        json!({
            "namespace": namespace,
            "name": name,
            "generation": 3,
            "creationTimestamp": "2026-11-01T10:00:00Z",
        })
    }

    fn class(name: &str, controller: &str) -> Value {
        json!({ "metadata": { "name": name, "generation": 1 }, "spec": { "controllerName": controller } })
    }

    fn gateway(name: &str, listeners: Value) -> Value {
        json!({ "metadata": meta("edge", name), "spec": { "gatewayClassName": "porten", "listeners": listeners } })
    }

    fn http(name: &str, hostname: &str) -> Value {
        let mut listener = json!({ "name": name, "port": 80, "protocol": "HTTP" });
        if !hostname.is_empty() {
            listener["hostname"] = json!(hostname);
        }
        listener
    }

    fn https(name: &str, hostname: &str, secret: &str) -> Value {
        let mut listener =
            json!({ "name": name, "port": 443, "protocol": "HTTPS", "hostname": hostname });
        if !secret.is_empty() {
            listener["tls"] = json!({ "certificateRefs": [{ "name": secret }] });
        }
        listener
    }

    /// A route in namespace `edge`, attached to the Gateway `main`.
    fn route(name: &str, hostnames: &[&str], rules: Value) -> Value {
        json!({
            "metadata": meta("edge", name),
            "spec": { "parentRefs": [{ "name": "main" }], "hostnames": hostnames, "rules": rules },
        })
    }

    fn to(service: &str, port: u16) -> Value {
        json!([{ "name": service, "port": port }])
    }

    fn prefix(path: &str) -> Value {
        json!({ "path": { "type": "PathPrefix", "value": path } })
    }

    fn services() -> Services {
        let mut out = Services::new();
        for (name, port, pods) in [
            ("web", 80, vec!["10.42.0.5:8080", "10.42.0.6:8080"]),
            ("api", 8080, vec!["10.42.1.1:3000"]),
            ("empty", 80, vec![]),
            ("calls", 50051, vec!["10.42.2.1:50051"]),
            // Its port says that HTTP/2 is spoken behind it.
            ("two", 9000, vec!["10.42.3.1:9000"]),
        ] {
            let mut by_port = BTreeMap::new();
            by_port.insert(
                String::new(),
                pods.into_iter().map(str::to_string).collect(),
            );
            let service = Service {
                external: None,
                ports: vec![(String::new(), port)],
                h2c: (name == "two").then_some(port).into_iter().collect(),
                pods: by_port,
            };
            out.insert(("edge".to_string(), name.to_string()), service);
        }
        out
    }

    /// The sites, as text, and the patches that Gateways and routes lead to.
    fn made(
        classes: Value,
        gateways: Value,
        routes: Value,
        addresses: &[&str],
    ) -> (String, Vec<Patch>, Vec<String>) {
        made_with(classes, gateways, routes, json!([]), addresses)
    }

    /// The same with routes of gRPC.
    fn made_with(
        classes: Value,
        gateways: Value,
        routes: Value,
        grpc_routes: Value,
        addresses: &[&str],
    ) -> (String, Vec<Patch>, Vec<String>) {
        let (classes, gateways, routes, grpc_routes) = (
            json!({ "items": classes }),
            json!({ "items": gateways }),
            json!({ "items": routes }),
            json!({ "items": grpc_routes }),
        );
        let services = services();
        let addresses: Vec<String> = addresses.iter().map(|a| a.to_string()).collect();
        let cluster = Cluster {
            classes: &classes,
            gateways: &gateways,
            routes: &routes,
            grpc_routes: &grpc_routes,
            passed_on: PassedOn::default(),
            services: &services,
            domain: "cluster.local",
            addresses: &addresses,
            now: NOW,
        };
        let mut out = Wanted::default();
        let patches = wanted(&cluster, &mut out);
        let have = [("edge".to_string(), "shop-tls".to_string())]
            .into_iter()
            .collect();
        let sites = crate::ingress::sites(
            &mut out,
            &have,
            std::path::Path::new("/data/porten/ingress"),
            8080,
        );
        (
            sites.into_iter().map(|(_, site)| site).collect(),
            patches,
            out.notes,
        )
    }

    fn ours() -> Value {
        json!([
            class("porten", CONTROLLER),
            class("other", "example.com/gateway")
        ])
    }

    fn patch<'a>(patches: &'a [Patch], path: &str) -> &'a Value {
        &patches
            .iter()
            .find(|patch| patch.path.ends_with(path))
            .unwrap_or_else(|| panic!("no patch for {path}"))
            .status
    }

    fn conditions(of: &Value) -> Vec<String> {
        of.as_array()
            .unwrap()
            .iter()
            .map(|c| {
                format!(
                    "{}={} {}",
                    text(c, &["type"]),
                    text(c, &["status"]),
                    text(c, &["reason"])
                )
            })
            .collect()
    }

    #[test]
    fn a_gateway_and_its_routes_become_sites() {
        let (text, patches, notes) = made(
            ours(),
            json!([gateway(
                "main",
                json!([
                    http("plain", "shop.example.com"),
                    https("secure", "shop.example.com", "shop-tls"),
                    https("auto", "*.apps.example.com", ""),
                ])
            )]),
            json!([
                route(
                    "web",
                    &["shop.example.com"],
                    json!([
                        { "matches": [prefix("/api"), { "path": { "type": "Exact", "value": "/healthz" } }], "backendRefs": to("api", 8080) },
                        { "backendRefs": to("web", 80) },
                    ])
                ),
                // On plain HTTP, send everything to HTTPS: the proxy does.
                route(
                    "to-https",
                    &["shop.example.com"],
                    json!([
                        { "filters": [{ "type": "RequestRedirect", "requestRedirect": { "scheme": "https", "statusCode": 301 } }] },
                    ])
                ),
                route(
                    "blog",
                    &["blog.apps.example.com"],
                    json!([
                        { "matches": [{ "path": { "value": "/" }, "method": "POST", "headers": [{ "name": "X-Beta", "value": "1" }], "queryParams": [{ "name": "v", "value": "2" }] }], "backendRefs": to("api", 8080) },
                        { "backendRefs": to("web", 80) },
                    ])
                ),
            ]),
            &["192.0.2.10"],
        );
        assert_eq!(notes, Vec::<String>::new());
        assert_eq!(
            text,
            r#"
# HTTPRoute edge/blog
blog.apps.example.com {
    @route1 {
        method POST
        header X-Beta 1
        query v=2
    }
    reverse_proxy 10.42.0.5:8080 10.42.0.6:8080
    reverse_proxy @route1 10.42.1.1:3000
}

# HTTPRoute edge/web
shop.example.com {
    tls "/data/porten/ingress/edge.shop-tls.crt" "/data/porten/ingress/edge.shop-tls.key"
    reverse_proxy 10.42.0.5:8080 10.42.0.6:8080
    reverse_proxy /api/* 10.42.1.1:3000
    reverse_proxy /healthz 10.42.1.1:3000
}
"#
        );
        // What they became is a config like any other.
        let config = crate::config::Config::parse(&text.replace("tls \"/data/porten/ingress/edge.shop-tls.crt\" \"/data/porten/ingress/edge.shop-tls.key\"", "tls internal").replace("blog.apps.example.com {", "blog.apps.example.com {\n    tls internal")).unwrap();
        assert_eq!(config.sites.len(), 2);

        // Each of them is told what became of it.
        let class = patch(&patches, "/gatewayclasses/porten");
        assert_eq!(conditions(&class["conditions"]), ["Accepted=True Accepted"]);
        assert!(
            !patches
                .iter()
                .any(|p| p.path.ends_with("/gatewayclasses/other"))
        );
        let gateway = patch(&patches, "/namespaces/edge/gateways/main");
        assert_eq!(
            gateway["addresses"],
            json!([{ "type": "IPAddress", "value": "192.0.2.10" }])
        );
        assert_eq!(
            conditions(&gateway["conditions"]),
            ["Accepted=True Accepted", "Programmed=True Programmed"]
        );
        let listeners = gateway["listeners"].as_array().unwrap();
        let attached: Vec<(&str, u64)> = listeners
            .iter()
            .map(|l| {
                (
                    l["name"].as_str().unwrap(),
                    l["attachedRoutes"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(attached, [("plain", 2), ("secure", 2), ("auto", 1)]);
        assert_eq!(
            conditions(&listeners[1]["conditions"]),
            [
                "Accepted=True Accepted",
                "Programmed=True Programmed",
                "ResolvedRefs=True ResolvedRefs"
            ]
        );
        assert_eq!(
            listeners[0]["supportedKinds"],
            json!([
                { "group": GROUP, "kind": "HTTPRoute" },
                { "group": GROUP, "kind": "GRPCRoute" },
            ])
        );
        let web = patch(&patches, "/namespaces/edge/httproutes/web");
        assert_eq!(
            web["parents"][0]["parentRef"],
            json!({ "group": GROUP, "kind": "Gateway", "namespace": "edge", "name": "main" })
        );
        assert_eq!(web["parents"][0]["controllerName"], CONTROLLER);
        assert_eq!(
            conditions(&web["parents"][0]["conditions"]),
            ["Accepted=True Accepted", "ResolvedRefs=True ResolvedRefs"]
        );
        assert_eq!(web["parents"][0]["conditions"][0]["observedGeneration"], 3);
        assert_eq!(
            web["parents"][0]["conditions"][0]["lastTransitionTime"],
            NOW
        );
    }

    /// The conditions in the status of the route `name`.
    fn said_of(patches: &[Patch], name: &str) -> Vec<String> {
        conditions(&patch(patches, &format!("/httproutes/{name}"))["parents"][0]["conditions"])
    }

    #[test]
    fn what_a_route_asks_that_cannot_be_done_is_said_in_its_status() {
        let rule = |extra: Value| {
            let mut rule = json!({ "backendRefs": to("web", 80) });
            for (key, value) in extra.as_object().unwrap() {
                rule[key] = value.clone();
            }
            json!([rule])
        };
        let (text, patches, notes) = made(
            ours(),
            json!([gateway(
                "main",
                json!([http("plain", "*.example.com"), { "name": "tcp", "port": 5432, "protocol": "TCP" }])
            )]),
            json!([
                route("fine", &["a.example.com"], rule(json!({}))),
                route(
                    "rewrites",
                    &["b.example.com"],
                    rule(json!({ "filters": [{ "type": "URLRewrite", "urlRewrite": {} }] }))
                ),
                route(
                    "regex",
                    &["c.example.com"],
                    rule(
                        json!({ "matches": [{ "path": { "type": "RegularExpression", "value": "/a{$HOME}" } }] })
                    )
                ),
                route(
                    "far",
                    &["d.example.com"],
                    json!([{ "backendRefs": [{ "name": "web", "namespace": "other", "port": 80 }] }])
                ),
                route(
                    "gone",
                    &["e.example.com"],
                    json!([{ "backendRefs": to("missing", 80) }])
                ),
                route("elsewhere", &["x.example.org"], rule(json!({}))),
                route(
                    "deadline",
                    &["g.example.com"],
                    rule(json!({ "timeouts": { "request": "10s" } }))
                ),
                route(
                    "no-deadline",
                    &["h.example.com"],
                    rule(json!({ "timeouts": {} }))
                ),
                route(
                    "hostile",
                    &["f.example.com"],
                    rule(
                        json!({ "matches": [{ "headers": [{ "name": "X-A", "value": "1 }\n:9 {" }] }] })
                    )
                ),
            ]),
            &[],
        );
        assert_eq!(
            text,
            "\n# HTTPRoute edge/fine\nhttp://a.example.com {\n    reverse_proxy 10.42.0.5:8080 10.42.0.6:8080\n}\n\
             \n# HTTPRoute edge/no-deadline\nhttp://h.example.com {\n    reverse_proxy 10.42.0.5:8080 10.42.0.6:8080\n}\n"
        );
        assert_eq!(
            said_of(&patches, "deadline"),
            [
                "Accepted=False UnsupportedValue",
                "ResolvedRefs=True ResolvedRefs"
            ]
        );
        assert!(
            notes.contains(&"HTTPRoute edge/deadline: timeouts are not supported".to_string()),
            "{notes:?}"
        );
        let said = |name: &str| {
            conditions(&patch(&patches, &format!("/httproutes/{name}"))["parents"][0]["conditions"])
        };
        assert_eq!(
            said("fine"),
            ["Accepted=True Accepted", "ResolvedRefs=True ResolvedRefs"]
        );
        assert_eq!(
            said("rewrites"),
            [
                "Accepted=False UnsupportedValue",
                "ResolvedRefs=True ResolvedRefs"
            ]
        );
        assert_eq!(
            said("regex"),
            [
                "Accepted=False UnsupportedValue",
                "ResolvedRefs=True ResolvedRefs"
            ]
        );
        assert_eq!(
            said("hostile"),
            [
                "Accepted=False UnsupportedValue",
                "ResolvedRefs=True ResolvedRefs"
            ]
        );
        assert_eq!(
            said("far"),
            [
                "Accepted=True Accepted",
                "ResolvedRefs=False RefNotPermitted"
            ]
        );
        assert_eq!(
            said("gone"),
            [
                "Accepted=True Accepted",
                "ResolvedRefs=False BackendNotFound"
            ]
        );
        assert_eq!(
            said("elsewhere"),
            [
                "Accepted=False NoMatchingListenerHostname",
                "ResolvedRefs=True ResolvedRefs"
            ]
        );
        assert!(
            notes.contains(
                &"HTTPRoute edge/rewrites: the filter URLRewrite is not supported".to_string()
            ),
            "{notes:?}"
        );
        assert!(
            notes.contains(&"HTTPRoute edge/gone: there is no Service edge/missing".to_string()),
            "{notes:?}"
        );

        // The Gateway: no address is known, and one listener is not HTTP,
        // on a port that is not kept for the Gateways.
        let gateway = patch(&patches, "/gateways/main");
        assert_eq!(
            conditions(&gateway["conditions"]),
            [
                "Accepted=True Accepted",
                "Programmed=False AddressNotAssigned"
            ]
        );
        assert_eq!(
            conditions(&gateway["listeners"][1]["conditions"]),
            [
                "Accepted=False PortUnavailable",
                "Programmed=False Invalid",
                "ResolvedRefs=True ResolvedRefs"
            ]
        );
    }

    #[test]
    fn who_may_attach_and_to_what() {
        let mut from_all = http("open", "open.example.com");
        from_all["allowedRoutes"] = json!({ "namespaces": { "from": "All" } });
        let mut elsewhere = route("visitor", &[], json!([{ "backendRefs": to("web", 80) }]));
        elsewhere["metadata"]["namespace"] = json!("guests");
        elsewhere["spec"]["parentRefs"] = json!([{ "name": "main", "namespace": "edge" }]);
        let mut named = route("named", &[], json!([{ "backendRefs": to("web", 80) }]));
        named["spec"]["parentRefs"] = json!([{ "name": "main", "sectionName": "nope" }]);
        let mut theirs = route("theirs", &[], json!([{ "backendRefs": to("web", 80) }]));
        theirs["spec"]["parentRefs"] = json!([{ "name": "someone-elses" }]);
        let mut not_ours = gateway(
            "someone-elses",
            json!([http("plain", "theirs.example.com")]),
        );
        not_ours["spec"]["gatewayClassName"] = json!("other");
        let (text, patches, _) = made(
            ours(),
            json!([
                gateway("main", json!([http("same", "same.example.com"), from_all])),
                not_ours
            ]),
            json!([elsewhere, named, theirs]),
            &["lb.example.net"],
        );
        // The visitor's Service is in its own namespace, where there is none.
        assert_eq!(text, "");
        let said = |name: &str| {
            conditions(&patch(&patches, &format!("/httproutes/{name}"))["parents"][0]["conditions"])
        };
        assert_eq!(
            said("visitor"),
            [
                "Accepted=True Accepted",
                "ResolvedRefs=False BackendNotFound"
            ]
        );
        assert_eq!(
            said("named"),
            [
                "Accepted=False NoMatchingParent",
                "ResolvedRefs=True ResolvedRefs"
            ]
        );
        // A route for someone else's Gateway, and that Gateway, are left alone.
        assert!(
            !patches
                .iter()
                .any(|p| p.path.ends_with("/httproutes/theirs")
                    || p.path.ends_with("/gateways/someone-elses"))
        );
        let gateway = patch(&patches, "/gateways/main");
        assert_eq!(
            gateway["addresses"],
            json!([{ "type": "Hostname", "value": "lb.example.net" }])
        );
        assert_eq!(gateway["listeners"][0]["attachedRoutes"], 0);
        assert_eq!(gateway["listeners"][1]["attachedRoutes"], 1);
    }

    #[test]
    fn a_status_that_is_right_is_not_written_again() {
        let classes = ours();
        let gateways = json!([gateway("main", json!([http("plain", "a.example.com")]))]);
        let routes = json!([route("web", &[], json!([{ "backendRefs": to("web", 80) }]))]);
        let (_, patches, _) = made(
            classes.clone(),
            gateways.clone(),
            routes.clone(),
            &["192.0.2.10"],
        );
        assert_eq!(patches.len(), 3);

        // The cluster now holds what was written, and something of another
        // controller's on the route.
        let with = |mut object: Value, path: &str| {
            object["status"] = patch(&patches, path).clone();
            object
        };
        let class = with(classes[0].clone(), "/gatewayclasses/porten");
        let gateway = with(gateways[0].clone(), "/gateways/main");
        let mut route = with(routes[0].clone(), "/httproutes/web");
        let theirs = json!({ "parentRef": { "name": "x" }, "controllerName": "example.com/gateway", "conditions": [] });
        route["status"]["parents"]
            .as_array_mut()
            .unwrap()
            .insert(0, theirs.clone());
        let (classes, gateways, routes) = (
            json!({ "items": [class] }),
            json!({ "items": [gateway] }),
            json!({ "items": [route] }),
        );
        let services = services();
        let addresses = ["192.0.2.10".to_string()];
        let later = Cluster {
            classes: &classes,
            gateways: &gateways,
            routes: &routes,
            grpc_routes: &NONE,
            passed_on: PassedOn::default(),
            services: &services,
            domain: "cluster.local",
            addresses: &addresses,
            now: "2027-01-01T00:00:00Z",
        };
        assert_eq!(wanted(&later, &mut Wanted::default()), Vec::new());

        // The address goes: the Gateway says so, from now, and the rest
        // keeps the time it has been true since.
        let later = Cluster {
            addresses: &[],
            ..later
        };
        let patches = wanted(&later, &mut Wanted::default());
        assert_eq!(patches.len(), 1);
        let conditions = &patches[0].status["conditions"];
        assert_eq!(conditions[0]["lastTransitionTime"], NOW);
        assert_eq!(conditions[1]["status"], "False");
        assert_eq!(conditions[1]["lastTransitionTime"], "2027-01-01T00:00:00Z");

        // The route stops naming the Gateway: what the proxy said of it
        // goes, what the other controller said stays.
        let mut routes = routes.clone();
        routes["items"][0]["spec"]["parentRefs"] = json!([]);
        let later = Cluster {
            routes: &routes,
            grpc_routes: &NONE,
            addresses: &addresses,
            ..later
        };
        let patches = wanted(&later, &mut Wanted::default());
        assert_eq!(
            patch(&patches, "/httproutes/web")["parents"],
            json!([theirs])
        );
    }

    #[test]
    fn one_route_does_not_take_a_host_down() {
        let web = |matches: Value| json!([{ "matches": matches, "backendRefs": to("web", 80) }]);
        let get = json!({ "path": { "type": "PathPrefix", "value": "/a" }, "method": "GET" });
        let (text, patches, notes) = made(
            ours(),
            json!([gateway("main", json!([http("web", "shop.example.com")]))]),
            json!([
                route("good", &[], web(json!([prefix("/")]))),
                // A method that a site cannot be written with.
                route("trace", &[], web(json!([{ "method": "TRACE" }]))),
                route("connect", &[], web(json!([{ "method": "CONNECT" }]))),
                // The same conditions twice, in one route and in another.
                route("twice", &[], web(json!([get.clone(), get.clone()]))),
                route("thrice", &[], web(json!([get]))),
            ]),
            &[],
        );
        // What comes of it is a site that can be read, with the good
        // route in it and one route for the conditions that came thrice.
        let config = crate::config::Config::parse(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        assert_eq!(config.sites.len(), 1);
        assert!(
            text.contains("reverse_proxy 10.42.0.5:8080 10.42.0.6:8080\n"),
            "{text}"
        );
        assert_eq!(text.matches("@route").count(), 2, "{text}");
        assert_eq!(
            notes,
            [
                "HTTPRoute edge/connect: \"CONNECT\" is not a method that can be matched on",
                "HTTPRoute edge/trace: \"TRACE\" is not a method that can be matched on",
                "HTTPRoute edge/twice: shop.example.com@route1 is already served by something older",
                "HTTPRoute edge/twice: shop.example.com@route1 is already served by something older",
            ]
        );
        // The routes that ask for what cannot be done are told so.
        for name in ["trace", "connect"] {
            let status = patch(&patches, &format!("/httproutes/{name}"));
            let said = conditions(&status["parents"][0]["conditions"]).join("; ");
            assert!(said.contains("Accepted=False UnsupportedValue"), "{said}");
        }
    }

    #[test]
    fn patterns_of_routes() {
        let web = |matches: Value| json!([{ "matches": matches, "backendRefs": to("web", 80) }]);
        let path = |kind: &str, value: &str| json!({ "path": { "type": kind, "value": value } });
        let (text, patches, notes) = made(
            ours(),
            json!([gateway("main", json!([http("web", "shop.example.com")]))]),
            json!([
                route("prefix", &[], web(json!([path("PathPrefix", "/users")]))),
                route("exact", &[], web(json!([path("Exact", "/users/7")]))),
                route(
                    "pattern",
                    &[],
                    web(json!([path("RegularExpression", "/users/[0-9]+")]))
                ),
                route(
                    "headers",
                    &[],
                    web(json!([{
                        "path": { "type": "PathPrefix", "value": "/v" },
                        "headers": [{ "type": "RegularExpression", "name": "X-Version", "value": "\"?v\\d+" }],
                        "queryParams": [{ "type": "RegularExpression", "name": "page", "value": "[0-9]{1,3}" }],
                    }])),
                ),
                // What cannot be: the proxy's environment, a line of its
                // own, more than a route's pattern may come to, and no
                // pattern at all.
                route(
                    "environment",
                    &[],
                    web(json!([path("RegularExpression", "/{$HOME}")]))
                ),
                route(
                    "lines",
                    &[],
                    web(json!([path("RegularExpression", "/a\n}\n:9 {")]))
                ),
                route(
                    "large",
                    &[],
                    web(
                        json!([{ "headers": [{ "type": "RegularExpression", "name": "X-A", "value": "[ab]*a[ab]{100}" }] }])
                    ),
                ),
                // What routes are written with fits.
                route(
                    "words",
                    &[],
                    web(json!([path("RegularExpression", r"/(\w+)/(\d+)/[\w.-]+")]))
                ),
                route("broken", &[], web(json!([path("RegularExpression", "/(")]))),
            ]),
            &[],
        );
        let config = crate::config::Config::parse(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        assert!(
            text.contains(r#"path_regexp "^(?:/users/[0-9]+)$""#),
            "{text}"
        );
        assert!(
            text.contains(r#"header_regexp X-Version "^(?:\"?v\\d+)$""#),
            "{text}"
        );
        // Exact, then the pattern, then prefixes, as Envoy Gateway ranks.
        use crate::config::{Matcher, Want};
        let routes = &config.sites[0].routes;
        let kinds: Vec<&str> = (routes.iter())
            .map(|route| match &route.matcher {
                Matcher::Exact(_) => "exact",
                Matcher::Regex(_) => "pattern",
                Matcher::Prefix(_) => "prefix",
                Matcher::Any => "any",
            })
            .collect();
        assert_eq!(
            kinds,
            ["exact", "pattern", "pattern", "prefix", "prefix"],
            "{text}"
        );
        let said = conditions(&patch(&patches, "/httproutes/words")["parents"][0]["conditions"]);
        assert_eq!(said[0], "Accepted=True Accepted", "{notes:?}");
        let headers = routes.iter().find(|route| !route.when.is_empty()).unwrap();
        let Want::Like(version) = &headers.when.headers[0].1 else {
            panic!("{text}");
        };
        assert_eq!(version.source(), r#"^(?:"?v\d+)$"#);
        assert!(version.is_match(br#""v12"#) && !version.is_match(b"v12x"));
        for name in ["environment", "lines", "large", "broken"] {
            let status = patch(&patches, &format!("/httproutes/{name}"));
            let said = conditions(&status["parents"][0]["conditions"]).join("; ");
            assert!(
                said.contains("Accepted=False UnsupportedValue"),
                "{name}: {said}"
            );
        }
        let said = notes.join("\n");
        assert!(said.contains("more than the 4 KiB"), "{said}");
        assert!(said.contains("unclosed group"), "{said}");
    }

    #[test]
    fn a_certificate_is_named_by_a_name() {
        // The cluster holds this to a length only, and it goes into the
        // path of a request to the API.
        for name in ["x/../../other/secrets/theirs", "a#b", "a\"b\n", "A", "a b"] {
            let (text, patches, _) = made(
                ours(),
                json!([gateway(
                    "main",
                    json!([https("web", "shop.example.com", name)])
                )]),
                json!([route("web", &[], json!([{ "backendRefs": to("web", 80) }]))]),
                &[],
            );
            assert!(!text.contains("tls \""), "{name}: {text}");
            let listeners = &patch(&patches, "/gateways/main")["listeners"];
            let said = conditions(&listeners[0]["conditions"]).join("; ");
            assert!(
                said.contains("ResolvedRefs=False InvalidCertificateRef"),
                "{name}: {said}"
            );
        }
    }

    #[test]
    fn host_names_in_common() {
        assert_eq!(
            common("", "a.example.com").as_deref(),
            Some("a.example.com")
        );
        assert_eq!(
            common("a.example.com", "").as_deref(),
            Some("a.example.com")
        );
        assert_eq!(common("", "").as_deref(), Some(""));
        assert_eq!(
            common("a.example.com", "a.example.com").as_deref(),
            Some("a.example.com")
        );
        assert_eq!(
            common("*.example.com", "a.example.com").as_deref(),
            Some("a.example.com")
        );
        assert_eq!(
            common("a.example.com", "*.example.com").as_deref(),
            Some("a.example.com")
        );
        assert_eq!(
            common("*.example.com", "*.a.example.com").as_deref(),
            Some("*.a.example.com")
        );
        assert_eq!(common("*.example.com", "example.com"), None);
        assert_eq!(common("a.example.com", "b.example.com"), None);
        assert_eq!(common("*.example.com", "a.example.org"), None);
    }

    /// What speaks no HTTP: the sites, as text, and the patches, with
    /// these ports kept for the Gateways.
    fn passed(
        listeners: Value,
        routes: [Value; 3],
        kept: &[(bool, u16)],
    ) -> (String, Vec<Patch>, Vec<String>) {
        let classes = json!({ "items": [class("porten", CONTROLLER)] });
        let gateways = json!({ "items": [gateway("main", listeners)] });
        let none = json!({ "items": [] });
        let [tcp, udp, tls] = routes.map(|routes| json!({ "items": routes }));
        let services = services();
        let addresses = ["192.0.2.10".to_string()];
        let cluster = Cluster {
            classes: &classes,
            gateways: &gateways,
            routes: &none,
            grpc_routes: &NONE,
            passed_on: PassedOn {
                tcp_routes: &tcp,
                udp_routes: &udp,
                tls_routes: &tls,
                ports: kept,
            },
            services: &services,
            domain: "cluster.local",
            addresses: &addresses,
            now: NOW,
        };
        let mut out = Wanted::default();
        let patches = wanted(&cluster, &mut out);
        let have = [("edge".to_string(), "shop-tls".to_string())]
            .into_iter()
            .collect();
        let dir = std::path::Path::new("/data/porten/ingress");
        let sites = crate::ingress::sites(&mut out, &have, dir, 8080);
        let text = sites.into_iter().map(|(_, site)| site).collect();
        (text, patches, out.notes)
    }

    fn port_route(name: &str, section: &str, service: &str, port: u16) -> Value {
        json!({
            "metadata": meta("edge", name),
            "spec": {
                "parentRefs": [{ "name": "main", "sectionName": section }],
                "rules": [{ "backendRefs": to(service, port) }],
            },
        })
    }

    /// What a route was told by the proxy under `kind`: its reason.
    fn told(patches: &[Patch], path: &str, kind: &str) -> String {
        let patch = patches.iter().find(|patch| patch.path.ends_with(path));
        let patch = patch.unwrap_or_else(|| panic!("no patch for {path} in {patches:?}"));
        let conditions = patch.status["parents"][0]["conditions"].as_array().unwrap();
        let condition = conditions.iter().find(|c| c["type"] == kind).unwrap();
        format!(
            "{} {}",
            condition["status"].as_str().unwrap(),
            condition["reason"].as_str().unwrap()
        )
    }

    #[test]
    fn connections_and_datagrams_are_passed_on_by_their_routes() {
        let listeners = json!([
            { "name": "db", "port": 5432, "protocol": "TCP" },
            { "name": "dns", "port": 53, "protocol": "UDP" },
            { "name": "web", "port": 80, "protocol": "HTTP" },
        ]);
        let routes = [
            json!([port_route("db", "db", "api", 8080)]),
            json!([port_route("dns", "dns", "web", 80)]),
            json!([]),
        ];
        let (sites, patches, notes) = passed(listeners, routes, &[(false, 5432), (true, 53)]);
        assert_eq!(notes, Vec::<String>::new());
        assert_eq!(
            sites,
            "\n# TCPRoute edge/db\ntcp://:5432 {\n    reverse_proxy 10.42.1.1:3000\n}\n\
             \n# UDPRoute edge/dns\nudp://:53 {\n    reverse_proxy 10.42.0.5:8080 10.42.0.6:8080\n}\n"
        );
        // With the ports kept, a Proxyfile takes them as they are written.
        let whole = format!("{{\n gateway\n gateway_ports 5432 53/udp\n}}\n{sites}");
        let config = crate::config::Config::parse(&whole).unwrap();
        assert_eq!(config.ports.len(), 2);
        assert_eq!(told(&patches, "/tcproutes/db", "Accepted"), "True Accepted");
        assert_eq!(
            told(&patches, "/tcproutes/db", "ResolvedRefs"),
            "True ResolvedRefs"
        );
        assert_eq!(
            told(&patches, "/udproutes/dns", "Accepted"),
            "True Accepted"
        );
        // Each listener says the kind of route it takes, and how many it has.
        let gateway = patches
            .iter()
            .find(|patch| patch.path.ends_with("/gateways/main"));
        let listeners = gateway.unwrap().status["listeners"]
            .as_array()
            .unwrap()
            .clone();
        let said: Vec<(String, u64, String)> = (listeners.iter())
            .map(|l| {
                let kind = l["supportedKinds"][0]["kind"].as_str().unwrap().to_string();
                let accepted = l["conditions"][0]["status"].as_str().unwrap().to_string();
                (kind, l["attachedRoutes"].as_u64().unwrap(), accepted)
            })
            .collect();
        let t = "True".to_string();
        assert_eq!(
            said,
            [
                ("TCPRoute".to_string(), 1, t.clone()),
                ("UDPRoute".to_string(), 1, t.clone()),
                ("HTTPRoute".to_string(), 0, t),
            ]
        );
    }

    #[test]
    fn a_listener_on_a_port_that_is_not_kept_is_refused() {
        let listeners = json!([
            { "name": "db", "port": 5432, "protocol": "TCP" },
            { "name": "dns", "port": 53, "protocol": "UDP" },
        ]);
        let routes = [
            json!([port_route("db", "db", "api", 8080)]),
            json!([port_route("dns", "dns", "web", 80)]),
            json!([]),
        ];
        // 53 is kept for connections, and asked for datagrams.
        let (sites, patches, notes) = passed(listeners, routes, &[(false, 53)]);
        assert_eq!(sites, "");
        let gateway = patches
            .iter()
            .find(|patch| patch.path.ends_with("/gateways/main"));
        for (at, port) in [(0, "5432"), (1, "53/udp")] {
            let accepted = &gateway.unwrap().status["listeners"][at]["conditions"][0];
            assert_eq!(accepted["status"], "False");
            assert_eq!(accepted["reason"], "PortUnavailable");
            let message = accepted["message"].as_str().unwrap();
            assert!(
                message.contains(&format!("does not listen on port {port}:")),
                "{message}"
            );
            assert!(message.contains("gateway_ports"), "{message}");
        }
        assert_eq!(
            told(&patches, "/tcproutes/db", "Accepted"),
            "False NotAllowedByListeners"
        );
        assert_eq!(notes.len(), 2, "{notes:?}");
    }

    #[test]
    fn tls_routes_go_by_their_host_names() {
        let listeners = json!([
            { "name": "through", "port": 8883, "protocol": "TLS", "hostname": "*.shop.example.com", "tls": { "mode": "Passthrough" } },
            { "name": "ended", "port": 8883, "protocol": "TLS", "hostname": "mail.example.com",
              "tls": { "mode": "Terminate", "certificateRefs": [{ "name": "shop-tls" }] } },
        ]);
        let tls_route = |name: &str, section: &str, hosts: Value, service: &str, port: u16| {
            let mut route = port_route(name, section, service, port);
            route["spec"]["hostnames"] = hosts;
            route
        };
        let routes = [
            json!([]),
            json!([]),
            json!([
                tls_route(
                    "mqtt",
                    "through",
                    json!(["mqtt.shop.example.com", "other.example.org"]),
                    "api",
                    8080
                ),
                tls_route("mail", "ended", json!(["mail.example.com"]), "web", 80),
                tls_route("nameless", "through", json!([]), "web", 80),
            ]),
        ];
        let (sites, patches, _) = passed(listeners, routes, &[(false, 8883)]);
        assert_eq!(
            sites,
            "\n# TLSRoute edge/mail\ntcp://mail.example.com:8883 {\n    \
             tls \"/data/porten/ingress/edge.shop-tls.crt\" \"/data/porten/ingress/edge.shop-tls.key\"\n    \
             reverse_proxy 10.42.0.5:8080 10.42.0.6:8080\n}\n\
             \n# TLSRoute edge/mqtt\ntcp://mqtt.shop.example.com:8883 {\n    tls passthrough\n    \
             reverse_proxy 10.42.1.1:3000\n}\n"
        );
        let whole = format!("{{\n gateway\n gateway_ports 8883\n}}\n{sites}");
        let config = crate::config::Config::parse(&whole).unwrap();
        assert_eq!(config.ports.len(), 2);
        assert_eq!(
            told(&patches, "/tlsroutes/mqtt", "Accepted"),
            "True Accepted"
        );
        assert_eq!(
            told(&patches, "/tlsroutes/mail", "Accepted"),
            "True Accepted"
        );
        // A route for TLS says which hosts it is for.
        assert_eq!(
            told(&patches, "/tlsroutes/nameless", "Accepted"),
            "False NoMatchingListenerHostname"
        );
    }

    #[test]
    fn a_port_goes_to_one_route_and_a_route_to_listeners_of_its_kind() {
        let listeners = json!([
            { "name": "db", "port": 5432, "protocol": "TCP" },
            { "name": "web", "port": 80, "protocol": "HTTP" },
        ]);
        let mut second = port_route("second", "db", "web", 80);
        second["metadata"]["creationTimestamp"] = json!("2026-11-02T10:00:00Z");
        let mut two_rules = port_route("two-rules", "db", "web", 80);
        two_rules["spec"]["rules"] =
            json!([{ "backendRefs": to("web", 80) }, { "backendRefs": to("api", 8080) }]);
        two_rules["metadata"]["creationTimestamp"] = json!("2026-10-01T10:00:00Z");
        let routes = [
            json!([
                second,
                port_route("first", "db", "api", 8080),
                port_route("at-http", "web", "api", 8080),
                port_route("nowhere", "db", "missing", 80),
                two_rules,
            ]),
            json!([port_route("datagrams", "db", "api", 8080)]),
            json!([]),
        ];
        let (sites, patches, _) = passed(listeners, routes, &[(false, 5432)]);
        // The oldest that can be served has the port.
        assert_eq!(
            sites,
            "\n# TCPRoute edge/first\ntcp://:5432 {\n    reverse_proxy 10.42.1.1:3000\n}\n"
        );
        assert_eq!(
            told(&patches, "/tcproutes/first", "Accepted"),
            "True Accepted"
        );
        assert_eq!(
            told(&patches, "/tcproutes/second", "Accepted"),
            "False UnsupportedValue"
        );
        assert_eq!(
            told(&patches, "/tcproutes/two-rules", "Accepted"),
            "False UnsupportedValue"
        );
        assert_eq!(
            told(&patches, "/tcproutes/at-http", "Accepted"),
            "False NoMatchingParent"
        );
        assert_eq!(
            told(&patches, "/udproutes/datagrams", "Accepted"),
            "False NoMatchingParent"
        );
        assert_eq!(
            told(&patches, "/tcproutes/nowhere", "ResolvedRefs"),
            "False BackendNotFound"
        );
        // And a route of HTTP does not attach to a listener that speaks none.
        let listeners = json!([{ "name": "db", "port": 5432, "protocol": "TCP" }]);
        let web = route(
            "web",
            &["shop.example.com"],
            json!([{ "backendRefs": to("web", 80) }]),
        );
        let (sites, patches, _) = made(
            json!([class("porten", CONTROLLER)]),
            json!([gateway("main", listeners)]),
            json!([web]),
            &["192.0.2.10"],
        );
        assert_eq!(sites, "");
        assert_eq!(
            told(&patches, "/httproutes/web", "Accepted"),
            "False NoMatchingParent"
        );
    }

    /// A GRPCRoute sends calls by their service and method to pods that are
    /// spoken to over HTTP/2, on the listeners and hosts that HTTPRoutes
    /// attach to. An HTTPRoute's pods are spoken to as their Service says.
    /// A rule's mirrors are sent copies of what the rule serves, and of
    /// nothing that another rule serves, though its path is under theirs.
    #[test]
    fn copies_of_what_a_rule_serves_go_to_its_mirrors() {
        let mirror = |service: &str, port: u16, share: Value| {
            let mut spec = json!({ "backendRef": { "name": service, "port": port } });
            for (key, value) in share.as_object().unwrap() {
                spec[key] = value.clone();
            }
            json!({ "type": "RequestMirror", "requestMirror": spec })
        };
        let mirrored =
            |filters: Value| json!([{ "backendRefs": to("web", 80), "filters": filters }]);
        let (text, patches, notes) = made_with(
            ours(),
            json!([gateway("main", json!([http("plain", "*.example.com")]))]),
            json!([
                route(
                    "shop",
                    &["shop.example.com"],
                    json!([
                        {
                            "matches": [prefix("/")],
                            "backendRefs": to("web", 80),
                            "filters": [
                                mirror("api", 8080, json!({ "fraction": { "numerator": 1, "denominator": 3 } })),
                                mirror("web", 80, json!({})),
                            ],
                        },
                        {
                            "matches": [prefix("/api")],
                            "backendRefs": to("api", 8080),
                            "filters": [mirror("web", 80, json!({ "percent": 1 }))],
                        },
                    ])
                ),
                route(
                    "share",
                    &["share.example.com"],
                    mirrored(json!([mirror("api", 8080, json!({ "percent": 25 }))]))
                ),
                route(
                    "lost",
                    &["lost.example.com"],
                    mirrored(json!([mirror("missing", 80, json!({}))]))
                ),
                route(
                    "two",
                    &["two.example.com"],
                    mirrored(json!([mirror("two", 9000, json!({}))]))
                ),
                route(
                    "both",
                    &["both.example.com"],
                    mirrored(json!([mirror(
                        "api",
                        8080,
                        json!({ "percent": 5, "fraction": { "numerator": 1 } })
                    )]))
                ),
                route(
                    "much",
                    &["much.example.com"],
                    mirrored(json!([mirror(
                        "api",
                        8080,
                        json!({ "fraction": { "numerator": 3, "denominator": 2 } })
                    )]))
                ),
            ]),
            json!([route(
                "calls",
                &["calls.example.com"],
                json!([{
                    "backendRefs": to("calls", 50051),
                    "filters": [mirror("calls", 50051, json!({}))],
                }])
            )]),
            &[],
        );
        assert_eq!(
            notes,
            [
                "HTTPRoute edge/both: a mirror takes a percent or a fraction, not both",
                "HTTPRoute edge/lost: there is no Service edge/missing",
                "HTTPRoute edge/much: the mirror's fraction {\"denominator\":2,\"numerator\":3} is not a share",
                "HTTPRoute edge/two: two: a mirror is sent requests over HTTP/1.1, which this Service's port does not speak",
                "GRPCRoute edge/calls: a mirror is not sent gRPC calls",
            ]
        );
        assert_eq!(
            text,
            "\n# HTTPRoute edge/lost\nhttp://lost.example.com {\n    reverse_proxy 10.42.0.5:8080 10.42.0.6:8080\n}\n\
             \n# HTTPRoute edge/share\nhttp://share.example.com {\n    reverse_proxy 10.42.0.5:8080 10.42.0.6:8080 {\n        mirror 10.42.1.1:3000 {\n            percent 25\n        }\n    }\n}\n\
             \n# HTTPRoute edge/shop\nhttp://shop.example.com {\n    reverse_proxy 10.42.0.5:8080 10.42.0.6:8080 {\n        mirror 10.42.1.1:3000 {\n            percent 33.3333\n        }\n        mirror 10.42.0.5:8080 10.42.0.6:8080\n    }\n    reverse_proxy /api/* 10.42.1.1:3000 {\n        mirror 10.42.0.5:8080 10.42.0.6:8080 {\n            percent 1\n        }\n    }\n}\n\
             \n# HTTPRoute edge/two\nhttp://two.example.com {\n    reverse_proxy 10.42.0.5:8080 10.42.0.6:8080\n}\n"
        );
        // What is written is what the proxy reads.
        for site in text.split("\n# ").filter(|site| !site.is_empty()) {
            let site = site.split_once('\n').unwrap().1;
            crate::config::Config::parse(site).unwrap_or_else(|e| panic!("{e}\n{site}"));
        }
        let said = |kind: &str, name: &str| {
            conditions(&patch(&patches, &format!("/{kind}/{name}"))["parents"][0]["conditions"])
        };
        let fine = ["Accepted=True Accepted", "ResolvedRefs=True ResolvedRefs"];
        assert_eq!(said("httproutes", "shop"), fine);
        assert_eq!(said("httproutes", "share"), fine);
        assert_eq!(
            said("httproutes", "lost"),
            [
                "Accepted=True Accepted",
                "ResolvedRefs=False BackendNotFound"
            ]
        );
        assert_eq!(
            said("httproutes", "two"),
            [
                "Accepted=True Accepted",
                "ResolvedRefs=False UnsupportedProtocol"
            ]
        );
        for refused in ["both", "much"] {
            assert_eq!(
                said("httproutes", refused)[0],
                "Accepted=False UnsupportedValue"
            );
        }
        assert_eq!(
            said("grpcroutes", "calls")[0],
            "Accepted=False UnsupportedValue"
        );
    }

    #[test]
    fn calls_are_routed_by_service_and_method() {
        let call = |service: &str, method: &str| {
            let mut named = json!({});
            if !service.is_empty() {
                named["service"] = json!(service);
            }
            if !method.is_empty() {
                named["method"] = json!(method);
            }
            json!({ "method": named })
        };
        let (text, patches, notes) = made_with(
            ours(),
            json!([gateway("main", json!([http("plain", "api.example.com")]))]),
            json!([route(
                "rest",
                &["api.example.com"],
                json!([
                    { "matches": [prefix("/rest")], "backendRefs": to("web", 80) },
                    { "matches": [prefix("/two")], "backendRefs": to("two", 9000) },
                ])
            )]),
            json!([
                route(
                    "calls",
                    &["api.example.com"],
                    json!([
                        {
                            "matches": [call("shop.Orders", "Place"), call("shop.Users", "")],
                            "backendRefs": to("calls", 50051),
                        },
                        {
                            "matches": [{
                                "method": { "service": "shop.Orders" },
                                "headers": [{ "name": "x-env", "value": "canary" }],
                            }],
                            "backendRefs": to("api", 8080),
                        },
                    ])
                ),
                route(
                    "by-pattern",
                    &["api.example.com"],
                    json!([{
                        "matches": [{ "method": { "type": "RegularExpression", "service": "shop.*" } }],
                        "backendRefs": to("calls", 50051),
                    }])
                ),
                route(
                    "any-service",
                    &["api.example.com"],
                    json!([{ "matches": [call("", "Get")], "backendRefs": to("calls", 50051) }])
                ),
                route(
                    "filtered",
                    &["api.example.com"],
                    json!([{
                        "filters": [{ "type": "RequestHeaderModifier" }],
                        "backendRefs": to("calls", 50051),
                    }])
                ),
            ]),
            &[],
        );
        for line in [
            "    reverse_proxy /shop.Orders/Place h2c://10.42.2.1:50051\n",
            "    reverse_proxy /shop.Users/* h2c://10.42.2.1:50051\n",
            "    reverse_proxy @route1 h2c://10.42.1.1:3000\n",
            "        path /shop.Orders/*\n",
            "        header x-env canary\n",
            "    reverse_proxy /rest/* 10.42.0.5:8080 10.42.0.6:8080\n",
            "    reverse_proxy /two/* h2c://10.42.3.1:9000\n",
            "# GRPCRoute edge/calls, HTTPRoute edge/rest\n",
        ] {
            assert!(text.contains(line), "no {line:?} in:\n{text}");
        }
        let told = |name: &str| {
            conditions(&patch(&patches, &format!("/grpcroutes/{name}"))["parents"][0]["conditions"])
        };
        assert_eq!(
            told("calls"),
            ["Accepted=True Accepted", "ResolvedRefs=True ResolvedRefs"]
        );
        for name in ["by-pattern", "any-service", "filtered"] {
            assert_eq!(told(name)[0], "Accepted=False UnsupportedValue", "{name}");
        }
        for note in [
            "GRPCRoute edge/by-pattern: a method match of type RegularExpression is not supported",
            "GRPCRoute edge/any-service: a match on a method without its service is not supported",
            "GRPCRoute edge/filtered: the filter RequestHeaderModifier is not supported",
        ] {
            assert!(notes.contains(&note.to_string()), "{notes:?}");
        }
        // The listener says that it takes both kinds, and counts both.
        let listener = &patch(&patches, "/gateways/main")["listeners"][0];
        assert_eq!(
            listener["supportedKinds"],
            json!([
                { "group": GROUP, "kind": "HTTPRoute" },
                { "group": GROUP, "kind": "GRPCRoute" },
            ])
        );
        assert_eq!(listener["attachedRoutes"], 2);
    }
}
