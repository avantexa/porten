//! The little of the Kubernetes API that the proxy speaks: plain requests
//! with the pod's service account. The few calls needed do not justify a
//! Kubernetes client library.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;

/// Where a pod finds what it needs to talk to the API.
const ACCOUNT: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub enum Token {
    /// Read for every call: the kubelet replaces it about once an hour.
    File(PathBuf),
    #[cfg(test)]
    Fixed(String),
}

impl Token {
    pub fn read(&self) -> io::Result<String> {
        match self {
            #[cfg(test)]
            Token::Fixed(token) => Ok(token.clone()),
            Token::File(path) => Ok(std::fs::read_to_string(path)
                .map_err(|e| io::Error::other(format!("{}: {e}", path.display())))?
                .trim()
                .to_string()),
        }
    }
}

#[derive(Clone)]
pub struct Api {
    pub client: reqwest::Client,
    /// Such as `https://10.43.0.1:443`.
    pub base: String,
    /// The namespace this pod runs in.
    pub namespace: String,
    pub token: Token,
}

/// The name of the pod this proxy runs in, as far as it is told: by
/// `POD_NAME`, which a manifest fills from the pod's own name, and else by
/// `HOSTNAME`. A pod's host name is its own name, except for a pod on the
/// host's network: that one has the node's, and asking for the pod of that
/// name finds none, or another.
pub fn pod_name() -> Option<String> {
    let env = |name: &str| std::env::var(name).ok();
    pod_named(env("POD_NAME"), env("HOSTNAME"))
}

/// The pod's name where a manifest gave it, and nothing where it did not:
/// what two proxies on one node tell each other apart by. The host's name
/// does not do for that, since on the host's network it is the same for
/// both.
pub fn pod_given() -> Option<String> {
    let given = std::env::var("POD_NAME").ok()?;
    if given.is_empty() {
        return None;
    }
    if !is_name(&given) {
        log::warn!("POD_NAME is not what a pod is called, and is not gone by: {given:?}");
        return None;
    }
    Some(given)
}

/// Whether `name` is something a pod may be called: letters, digits, `-`,
/// `.` and `_`, and no longer than a name in Kubernetes.
pub fn is_name(name: &str) -> bool {
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_');
    (1..=253).contains(&name.len()) && name.chars().all(allowed)
}

fn pod_named(given: Option<String>, host: Option<String>) -> Option<String> {
    [given, host]
        .into_iter()
        .flatten()
        .find(|name| !name.is_empty())
}

impl Api {
    /// The API of the cluster this pod runs in. `what` is the option that
    /// needs it, for the error.
    pub fn in_cluster(what: &str) -> Result<Api, String> {
        let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        let Some(host) = env("KUBERNETES_SERVICE_HOST") else {
            return Err(format!(
                "\"{what}\" only works in a pod: KUBERNETES_SERVICE_HOST is not set"
            ));
        };
        let port = env("KUBERNETES_SERVICE_PORT").unwrap_or_else(|| "443".into());
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        let file = |name: &str| PathBuf::from(ACCOUNT).join(name);
        let failed = |name: &str, e: &dyn std::fmt::Display| {
            format!(
                "\"{what}\" needs the pod's service account: {}: {e}",
                file(name).display()
            )
        };
        let roots = std::fs::read(file("ca.crt")).map_err(|e| failed("ca.crt", &e))?;
        let roots =
            reqwest::Certificate::from_pem_bundle(&roots).map_err(|e| failed("ca.crt", &e))?;
        let namespace =
            std::fs::read_to_string(file("namespace")).map_err(|e| failed("namespace", &e))?;
        // Also used by commands that never start the proxy.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .tls_certs_only(roots)
            .build()
            .map_err(|e| format!("cannot set up the Kubernetes client: {e}"))?;
        Ok(Api {
            client,
            base: format!("https://{host}:{port}"),
            namespace: namespace.trim().to_string(),
            token: Token::File(file("token")),
        })
    }

    /// A pretend API at `base`, for tests.
    #[cfg(test)]
    pub fn at(base: &str) -> Api {
        let _ = rustls::crypto::ring::default_provider().install_default();
        Api {
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            base: base.to_string(),
            namespace: "edge".to_string(),
            token: Token::Fixed("secret-token".to_string()),
        }
    }

    /// A real API reached from outside the cluster, for tests.
    #[cfg(test)]
    pub fn outside(base: &str, ca: &str, token: &str, namespace: &str) -> Api {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let roots = reqwest::Certificate::from_pem_bundle(&std::fs::read(ca).unwrap()).unwrap();
        Api {
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(TIMEOUT)
                .tls_certs_only(roots)
                .build()
                .unwrap(),
            base: base.to_string(),
            namespace: namespace.to_string(),
            token: Token::File(token.into()),
        }
    }

    /// Sends a request and returns the status and what was answered. A
    /// status the caller does not expect is turned into an error with
    /// `refused`.
    pub async fn send(&self, request: reqwest::RequestBuilder) -> io::Result<(u16, Value)> {
        let response = request
            .bearer_auth(self.token.read()?)
            .send()
            .await
            .map_err(unreachable)?;
        let status = response.status().as_u16();
        let body = response.bytes().await.map_err(|e| {
            io::Error::other(format!(
                "cannot read the Kubernetes API's answer: {}",
                e.without_url()
            ))
        })?;
        Ok((status, serde_json::from_slice(&body).unwrap_or(Value::Null)))
    }

    /// The error for an answer that is not one of those expected.
    pub fn refused(&self, doing: &str, status: u16, answer: &Value) -> io::Error {
        let said = answer["message"].as_str().unwrap_or("no reason given");
        let hint = if status == 403 {
            " (the pod's service account needs a Role that allows it)"
        } else {
            ""
        };
        io::Error::other(format!(
            "cannot {doing}: the Kubernetes API answered {status}: {said}{hint}"
        ))
    }
}

pub fn unreachable(e: reqwest::Error) -> io::Error {
    io::Error::other(format!(
        "cannot reach the Kubernetes API: {}",
        e.without_url()
    ))
}

/// A pretend API, for tests.
#[cfg(test)]
pub mod fake {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// What the pretend API holds, and what it was asked.
    #[derive(Default)]
    pub struct Cluster {
        /// By path, such as `/api/v1/namespaces/edge/secrets/<name>`.
        pub objects: HashMap<String, Value>,
        pub calls: Vec<String>,
        uid: u32,
        /// What happened, for watches to tell: as with the real API, a watch
        /// is told everything after the version it asks to go on from, so
        /// nothing is lost between one watch and the next.
        pub events: Vec<Value>,
        /// Verbs that are answered 403.
        pub forbidden: Vec<&'static str>,
        /// Kinds, as they are in paths, that are answered 403.
        pub refused: Vec<&'static str>,
        /// Groups, as they are in paths, that the cluster does not have.
        pub missing: Vec<&'static str>,
    }

    impl Cluster {
        /// Puts an object where the API would keep it.
        pub fn put(&mut self, path: &str, object: Value) {
            self.objects.insert(path.to_string(), object);
        }

        fn answer(&mut self, method: &str, path: &str, token: &str, body: &[u8]) -> (u16, Value) {
            self.calls.push(format!("{method} {path}"));
            let path = path.split('?').next().unwrap();
            let status = |code: u16, message: &str| (code, json!({ "message": message }));
            if token != "Bearer secret-token" {
                return status(401, "Unauthorized");
            }
            if self.missing.iter().any(|group| path.contains(group)) {
                return status(404, "not found");
            }
            if self.refused.iter().any(|kind| path.contains(kind)) {
                return status(403, "that is forbidden");
            }
            if self.forbidden.contains(&method) {
                return status(403, "secrets is forbidden");
            }
            let body: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            match method {
                "GET" => match (self.objects.get(path), path.rsplit_once('/')) {
                    (Some(object), _) => (200, object.clone()),
                    // Everything of a kind, in all namespaces.
                    (None, Some((_, kind)))
                        if matches!(
                            kind,
                            "ingresses"
                                | "services"
                                | "endpointslices"
                                | "gatewayclasses"
                                | "gateways"
                                | "httproutes"
                                | "grpcroutes"
                                | "tcproutes"
                                | "udproutes"
                                | "tlsroutes"
                        ) =>
                    {
                        let ending = format!("/{kind}/");
                        // In one namespace, if the path names one.
                        let within = path.strip_suffix(kind).unwrap();
                        let mut items: Vec<(&String, &Value)> = self
                            .objects
                            .iter()
                            .filter(|(path, _)| path.starts_with(within) && path.contains(&ending))
                            .collect();
                        items.sort_by_key(|(path, _)| path.as_str());
                        let items: Vec<&Value> =
                            items.into_iter().map(|(_, object)| object).collect();
                        (
                            200,
                            json!({ "metadata": { "resourceVersion": "100" }, "items": items }),
                        )
                    }
                    _ => status(404, "not found"),
                },
                "POST" => {
                    let path = format!("{path}/{}", body["metadata"]["name"].as_str().unwrap());
                    if self.objects.contains_key(&path) {
                        return status(409, "already exists");
                    }
                    self.uid += 1;
                    let mut object = body;
                    object["metadata"]["uid"] = json!(format!("uid-{}", self.uid));
                    object["metadata"]["resourceVersion"] = json!("1");
                    self.objects.insert(path, object.clone());
                    (201, object)
                }
                "PATCH" => {
                    // The status of an object is written at a path of its own.
                    if let Some(of) = path.strip_suffix("/status") {
                        let Some(object) = self.objects.get_mut(of) else {
                            return status(404, "not found");
                        };
                        object["status"] = body["status"].clone();
                        return (200, object.clone());
                    }
                    let Some(object) = self.objects.get_mut(path) else {
                        return status(404, "not found");
                    };
                    for (field, value) in body["data"].as_object().unwrap() {
                        let data = object["data"].as_object_mut().unwrap();
                        match value {
                            Value::Null => data.remove(field),
                            value => data.insert(field.clone(), value.clone()),
                        };
                    }
                    (200, object.clone())
                }
                "DELETE" => {
                    let Some(object) = self.objects.get(path) else {
                        return status(404, "not found");
                    };
                    let wanted = &body["preconditions"]["uid"];
                    if !wanted.is_null() && *wanted != object["metadata"]["uid"] {
                        return status(409, "the object was replaced");
                    }
                    self.objects.remove(path);
                    (200, json!({}))
                }
                _ => status(405, "method not allowed"),
            }
        }
    }

    /// Serves `cluster` over HTTP, one request per connection, and returns
    /// its address.
    async fn serve(cluster: Arc<Mutex<Cluster>>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let cluster = cluster.clone();
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let (head, length) = loop {
                        let mut chunk = [0; 4096];
                        let n = stream.read(&mut chunk).await.unwrap();
                        seen.extend_from_slice(&chunk[..n]);
                        if let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&seen[..end]).to_string();
                            let length = head
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse::<usize>().unwrap())
                                })
                                .unwrap_or(0);
                            seen.drain(..end + 4);
                            break (head, length);
                        }
                    };
                    while seen.len() < length {
                        let mut chunk = [0; 4096];
                        let n = stream.read(&mut chunk).await.unwrap();
                        seen.extend_from_slice(&chunk[..n]);
                    }
                    let mut words = head.lines().next().unwrap().split(' ');
                    let (method, path) = (words.next().unwrap(), words.next().unwrap());
                    let token = head
                        .lines()
                        .find_map(|l| l.strip_prefix("authorization: "))
                        .unwrap_or("");
                    if path.contains("watch=1") {
                        cluster.lock().unwrap().calls.push(format!("WATCH {path}"));
                        let head = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n";
                        if stream.write_all(head.as_bytes()).await.is_err() {
                            return;
                        }
                        let version = |text: &str| text.parse::<u64>().unwrap_or(0);
                        let from = path
                            .split(['?', '&'])
                            .find_map(|pair| pair.strip_prefix("resourceVersion="))
                            .map_or(0, version);
                        let mut told = 0;
                        // Until the client goes away.
                        loop {
                            let events: Vec<Value> =
                                cluster.lock().unwrap().events[told..].to_vec();
                            told += events.len();
                            let later = |event: &Value| {
                                let at = &event["object"]["metadata"]["resourceVersion"];
                                version(at.as_str().unwrap_or("")) > from
                            };
                            for event in events.into_iter().filter(later) {
                                if stream
                                    .write_all(format!("{event}\n").as_bytes())
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            let mut said = [0; 64];
                            tokio::select! {
                                _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
                                // It says nothing more; this is it leaving.
                                _ = stream.read(&mut said) => return,
                            }
                        }
                    }
                    let (status, answer) =
                        cluster.lock().unwrap().answer(method, path, token, &seen);
                    let answer = answer.to_string();
                    let response = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                        answer.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        address
    }

    pub async fn cluster() -> (Arc<Mutex<Cluster>>, String) {
        let cluster = Arc::new(Mutex::new(Cluster::default()));
        let address = serve(cluster.clone()).await;
        (cluster, address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pods_name_is_the_one_given_before_the_hosts() {
        let name = |name: &str| Some(name.to_string());
        // On the host's network the host's name is the node's.
        assert_eq!(
            pod_named(name("porten-x7k2p"), name("node-1")),
            name("porten-x7k2p")
        );
        assert_eq!(pod_named(None, name("porten-x7k2p")), name("porten-x7k2p"));
        assert_eq!(
            pod_named(name(""), name("porten-x7k2p")),
            name("porten-x7k2p")
        );
        assert_eq!(pod_named(None, name("")), None);
        assert_eq!(pod_named(None, None), None);
    }

    #[test]
    fn a_pods_name_is_short_and_plain() {
        assert!(is_name("porten-x7k2p"));
        assert!(is_name("porten.internal_2"));
        assert!(!is_name(""));
        assert!(!is_name("two words"));
        assert!(!is_name("line\nbreak"));
        assert!(!is_name(&"a".repeat(254)));
        assert!(is_name(&"a".repeat(253)));
    }
}
