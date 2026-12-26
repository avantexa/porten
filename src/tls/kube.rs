//! Certificate storage in Kubernetes Secrets, for replicas that share
//! nothing else. Keys that differ only in their last part live in one
//! Secret: `certs/<ca>/<host>/cert.pem` and `.../key.pem` are the two fields
//! of the Secret for `certs/<ca>/<host>`. Locks are Leases.
//!
//! The API is spoken to directly, with the pod's service account: the few
//! calls needed here do not justify a Kubernetes client library.

use std::collections::HashMap;
use std::io;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use reqwest::header::CONTENT_TYPE;
use serde_json::{Map, Value, json};

use super::storage::{Holding, Lock, STALE_LOCK, Storage, check};
use crate::config::APP;
use crate::kube::{Api, Token};

/// How long a Secret that was read is used without asking again. Anyone
/// can ask for an ACME challenge that does not exist, and each such request
/// must not become a call to the API.
const FRESH: Duration = Duration::from_secs(1);
const MERGE_PATCH: &str = "application/merge-patch+json";
const JSON: &str = "application/json";

/// The fields of a Secret, still encoded, and when they were asked for.
type Read = (Instant, Option<Map<String, Value>>);

pub struct KubeStorage {
    api: Api,
    /// Names this replica in the locks it holds.
    holder: String,
    fresh: Duration,
    /// Held while a Secret is fetched, so that many requests for the same
    /// one become a single call.
    read: tokio::sync::Mutex<HashMap<String, Read>>,
}

impl KubeStorage {
    /// The storage of the namespace this pod runs in.
    pub fn in_cluster() -> Result<Self, String> {
        let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        Ok(Self {
            api: Api::in_cluster("storage kubernetes")?,
            holder: env("HOSTNAME").unwrap_or_else(|| format!("{APP}-{}", std::process::id())),
            fresh: FRESH,
            read: Default::default(),
        })
    }

    /// Storage behind an API at `api`, for tests.
    #[cfg(test)]
    fn at(api: &str, holder: &str) -> Self {
        Self {
            api: Api::at(api),
            holder: holder.to_string(),
            fresh: Duration::from_millis(400),
            read: Default::default(),
        }
    }

    fn secrets(&self) -> String {
        format!(
            "{}/api/v1/namespaces/{}/secrets",
            self.api.base, self.api.namespace
        )
    }

    /// The error for an answer that is not one of those expected.
    fn refused(&self, doing: &str, status: u16, answer: &Value) -> io::Error {
        let doing = format!("{doing} in namespace {}", self.api.namespace);
        self.api.refused(&doing, status, answer)
    }

    fn leases(&self) -> String {
        format!(
            "{}/apis/coordination.k8s.io/v1/namespaces/{}/leases",
            self.api.base, self.api.namespace
        )
    }

    /// The fields of the Secret `name`, from the API or from the last read
    /// if that was a moment ago.
    async fn secret(&self, name: &str) -> io::Result<Option<Map<String, Value>>> {
        let mut read = self.read.lock().await;
        if let Some((at, data)) = read.get(name)
            && at.elapsed() < self.fresh
        {
            return Ok(data.clone());
        }
        // The time of asking, not of the answer: what a write changed after
        // this moment may be missing from the answer.
        let asked = Instant::now();
        let url = format!("{}/{name}", self.secrets());
        let (status, answer) = self.api.send(self.api.client.get(url)).await?;
        let data = match status {
            200 => Some(answer["data"].as_object().cloned().unwrap_or_default()),
            404 => None,
            _ => return Err(self.refused("read a Secret", status, &answer)),
        };
        read.retain(|_, (at, _)| at.elapsed() < self.fresh);
        read.insert(name.to_string(), (asked, data.clone()));
        Ok(data)
    }

    async fn forget(&self, name: &str) {
        self.read.lock().await.remove(name);
    }
}

/// A name the API accepts for the object that holds `of`, which may contain
/// anything a storage key may. The tag keeps two keys apart that the
/// allowed characters alone would merge.
fn object_name(of: &str) -> String {
    let mut readable: String = of
        .chars()
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() => c.to_ascii_lowercase(),
            _ => '-',
        })
        .collect();
    readable.truncate(180);
    let digest = ring::digest::digest(&ring::digest::SHA256, of.as_bytes());
    let tag: String = digest.as_ref()[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    match readable.trim_matches('-') {
        "" => format!("{APP}-{tag}"),
        readable => format!("{APP}-{readable}-{tag}"),
    }
}

/// The Secret and the field in it that hold `key`, and what the Secret is
/// for.
fn place(key: &str) -> io::Result<(String, &str, &str)> {
    check(key)?;
    let (group, field) = key.rsplit_once('/').unwrap_or(("", key));
    Ok((object_name(group), field, group))
}

fn labels() -> Value {
    json!({ "app.kubernetes.io/managed-by": APP })
}

#[async_trait]
impl Storage for KubeStorage {
    async fn load(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        let (name, field, _) = place(key)?;
        let Some(data) = self.secret(&name).await? else {
            return Ok(None);
        };
        match data.get(field).and_then(Value::as_str) {
            None => Ok(None),
            Some(encoded) => STANDARD.decode(encoded).map(Some).map_err(|_| {
                io::Error::other(format!("the Secret {name} holds something unreadable"))
            }),
        }
    }

    async fn store(&self, key: &str, value: &[u8]) -> io::Result<()> {
        let (name, field, group) = place(key)?;
        let encoded = STANDARD.encode(value);
        let url = format!("{}/{name}", self.secrets());
        let patch = json!({ "data": { field: encoded } }).to_string();
        let mut written = false;
        // Twice: another replica may create the Secret between our two calls.
        for _ in 0..2 {
            let request = self
                .api
                .client
                .patch(&url)
                .header(CONTENT_TYPE, MERGE_PATCH);
            let (status, answer) = self.api.send(request.body(patch.clone())).await?;
            match status {
                200 => {
                    written = true;
                    break;
                }
                404 => {}
                _ => return Err(self.refused("write a Secret", status, &answer)),
            }
            let secret = json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": name,
                    "labels": labels(),
                    "annotations": { format!("{APP}/holds"): group },
                },
                "type": "Opaque",
                "data": { field: encoded },
            });
            let request = self
                .api
                .client
                .post(self.secrets())
                .header(CONTENT_TYPE, JSON);
            let (status, answer) = self.api.send(request.body(secret.to_string())).await?;
            match status {
                201 => {
                    written = true;
                    break;
                }
                409 => {}
                _ => return Err(self.refused("create a Secret", status, &answer)),
            }
        }
        if !written {
            return Err(io::Error::other(format!(
                "cannot write the Secret {name}: it kept appearing and disappearing"
            )));
        }
        self.forget(&name).await;
        // By the time the caller goes on, no replica still believes what it
        // read before this write. An ACME challenge is announced to the
        // authority right after it is stored, and any replica may be asked
        // for it.
        tokio::time::sleep(self.fresh).await;
        Ok(())
    }

    async fn delete(&self, key: &str) -> io::Result<()> {
        let (name, field, _) = place(key)?;
        let url = format!("{}/{name}", self.secrets());
        let patch = json!({ "data": { field: null } }).to_string();
        let request = self.api.client.patch(url).header(CONTENT_TYPE, MERGE_PATCH);
        let (status, answer) = self.api.send(request.body(patch)).await?;
        self.forget(&name).await;
        match status {
            200 | 404 => Ok(()),
            _ => Err(self.refused("write a Secret", status, &answer)),
        }
    }

    async fn list(&self, group: &str) -> io::Result<Vec<(String, Vec<u8>)>> {
        check(group)?;
        let name = object_name(group);
        let Some(data) = self.secret(&name).await? else {
            return Ok(Vec::new());
        };
        // A field that does not decode is not one of ours to return.
        let mut found: Vec<(String, Vec<u8>)> = data
            .iter()
            .filter_map(|(field, value)| {
                let value = STANDARD.decode(value.as_str()?).ok()?;
                Some((field.clone(), value))
            })
            .collect();
        found.sort();
        Ok(found)
    }

    async fn lock(&self, name: &str) -> io::Result<Option<Box<dyn Lock>>> {
        let key = format!("locks/{name}");
        check(&key)?;
        let lease = object_name(&key);
        let url = format!("{}/{lease}", self.leases());
        for _ in 0..2 {
            let now = humantime::format_rfc3339_micros(SystemTime::now()).to_string();
            let wanted = json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": { "name": lease, "labels": labels() },
                "spec": {
                    "holderIdentity": self.holder,
                    "leaseDurationSeconds": STALE_LOCK.as_secs(),
                    "acquireTime": now,
                    "renewTime": now,
                },
            });
            let request = self
                .api
                .client
                .post(self.leases())
                .header(CONTENT_TYPE, JSON);
            let (status, answer) = self.api.send(request.body(wanted.to_string())).await?;
            match status {
                201 => {
                    return Ok(Some(Box::new(Held {
                        client: self.api.client.clone(),
                        token: self.api.token.clone(),
                        url,
                        uid: answer["metadata"]["uid"].as_str().map(str::to_string),
                        released: false,
                        held: Some(Holding::new()),
                    })));
                }
                409 => {}
                _ => return Err(self.refused("take a Lease", status, &answer)),
            }

            // Someone holds it. Since when?
            let (status, held) = self.api.send(self.api.client.get(&url)).await?;
            match status {
                200 => {}
                // Released in the meantime.
                404 => continue,
                _ => return Err(self.refused("read a Lease", status, &held)),
            }
            let age = held["spec"]["renewTime"]
                .as_str()
                .and_then(|at| humantime::parse_rfc3339(at).ok())
                .and_then(|at| at.elapsed().ok());
            if !age.is_some_and(|age| age > STALE_LOCK) {
                return Ok(None);
            }
            // Its holder is gone. Remove exactly the Lease that was read, so
            // that two replicas doing this do not remove each other's.
            let exactly = json!({ "preconditions": {
                "uid": held["metadata"]["uid"],
                "resourceVersion": held["metadata"]["resourceVersion"],
            }});
            let request = self.api.client.delete(&url).header(CONTENT_TYPE, JSON);
            let (status, answer) = self.api.send(request.body(exactly.to_string())).await?;
            match status {
                200 | 404 => {}
                409 => return Ok(None),
                _ => return Err(self.refused("remove a stale Lease", status, &answer)),
            }
        }
        Ok(None)
    }
}

/// A Lease this process holds. If removing it fails, the Lease goes stale
/// and is removed by whoever wants it next.
struct Held {
    client: reqwest::Client,
    token: Token,
    url: String,
    uid: Option<String>,
    released: bool,
    /// In the count of locks held until the Lease is removed, or the request
    /// to remove it has had its answer.
    held: Option<Holding>,
}

impl Held {
    /// The request that removes the Lease.
    fn removal(&self) -> Option<reqwest::RequestBuilder> {
        let token = self.token.read().ok()?;
        // Only the Lease that was taken, not one that replaced it.
        let exactly = json!({ "preconditions": { "uid": self.uid } });
        Some(
            self.client
                .delete(&self.url)
                .bearer_auth(token)
                .header(CONTENT_TYPE, JSON)
                .body(exactly.to_string()),
        )
    }
}

#[async_trait]
impl Lock for Held {
    async fn release(mut self: Box<Self>) {
        self.released = true;
        if let Some(request) = self.removal() {
            let _ = request.send().await;
        }
    }
}

impl Drop for Held {
    /// For a lock whose holder was interrupted. The request is only begun
    /// here, so it is lost if the process, or the runtime, ends right now.
    fn drop(&mut self) {
        if self.released {
            return;
        }
        if let (Some(request), Ok(runtime)) =
            (self.removal(), tokio::runtime::Handle::try_current())
        {
            let held = self.held.take();
            runtime.spawn(async move {
                let _ = request.send().await;
                drop(held);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kube::fake::{Cluster, cluster};
    use std::sync::{Arc, Mutex};

    /// Against a real API server, with a service account that has the Role
    /// in deploy/kubernetes-storage.yaml:
    ///
    /// ```sh
    /// KUBE_API=https://host:6443 KUBE_CA=ca.crt KUBE_TOKEN=token \
    ///     KUBE_NAMESPACE=porten-test cargo test --lib real_cluster -- --ignored
    /// ```
    #[tokio::test]
    #[ignore = "needs a cluster"]
    async fn works_against_a_real_cluster() {
        let env = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
        let storage = |holder: &str| KubeStorage {
            api: Api::outside(
                &env("KUBE_API"),
                &env("KUBE_CA"),
                &env("KUBE_TOKEN"),
                &env("KUBE_NAMESPACE"),
            ),
            holder: holder.to_string(),
            fresh: FRESH,
            read: Default::default(),
        };
        let (here, there) = (storage("pod-a"), storage("pod-b"));
        let run = std::process::id();
        let (cert, key) = (
            format!("selftest/run{run}/cert.pem"),
            format!("selftest/run{run}/key.pem"),
        );

        assert_eq!(here.load(&cert).await.unwrap(), None);
        here.store(&key, b"the key").await.unwrap();
        here.store(&cert, b"the cert\n").await.unwrap();
        assert_eq!(there.load(&cert).await.unwrap().unwrap(), b"the cert\n");
        assert_eq!(there.load(&key).await.unwrap().unwrap(), b"the key");
        there.store(&cert, b"renewed").await.unwrap();
        assert_eq!(here.load(&cert).await.unwrap().unwrap(), b"renewed");
        here.delete(&cert).await.unwrap();
        here.delete(&key).await.unwrap();
        assert_eq!(there.load(&cert).await.unwrap(), None);
        here.delete(&format!("selftest/never{run}/cert.pem"))
            .await
            .unwrap();

        let name = format!("selftest-{run}");
        let held = here.lock(&name).await.unwrap();
        assert!(held.is_some());
        assert!(there.lock(&name).await.unwrap().is_none());
        held.unwrap().release().await;
        let again = there.lock(&name).await.unwrap();
        assert!(again.is_some(), "a released lock was not free");
        again.unwrap().release().await;
    }

    #[test]
    fn names_are_ones_the_api_accepts() {
        let name = object_name("certs/letsencrypt-production/_wildcard.Example.com");
        assert!(name.starts_with("porten-certs-letsencrypt-production--wildcard-example-com-"));
        assert!(
            name.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        );
        // Keys that the allowed characters would merge stay apart.
        assert_ne!(object_name("certs/a_b"), object_name("certs/a-b"));
        assert_ne!(object_name("certs/A"), object_name("certs/a"));
        assert!(object_name(&"x".repeat(400)).len() <= 253);
        assert!(object_name("").starts_with("porten-"));
    }

    #[tokio::test]
    async fn stores_loads_and_deletes() {
        let (cluster, address) = cluster().await;
        let storage = KubeStorage::at(&address, "pod-a");
        let (cert, key) = (
            "certs/staging/example.com/cert.pem",
            "certs/staging/example.com/key.pem",
        );
        assert_eq!(storage.load(cert).await.unwrap(), None);

        storage.store(key, b"the key").await.unwrap();
        storage.store(cert, b"the cert").await.unwrap();
        assert_eq!(storage.load(cert).await.unwrap().unwrap(), b"the cert");
        assert_eq!(storage.load(key).await.unwrap().unwrap(), b"the key");

        // Both are fields of one Secret, labelled as the proxy's.
        {
            let cluster = cluster.lock().unwrap();
            assert_eq!(cluster.objects.len(), 1);
            let (path, secret) = cluster.objects.iter().next().unwrap();
            assert!(
                path.starts_with(
                    "/api/v1/namespaces/edge/secrets/porten-certs-staging-example-com-"
                )
            );
            assert_eq!(secret["data"]["cert.pem"], STANDARD.encode("the cert"));
            assert_eq!(
                secret["metadata"]["labels"]["app.kubernetes.io/managed-by"],
                "porten"
            );
            assert_eq!(
                secret["metadata"]["annotations"]["porten/holds"],
                "certs/staging/example.com"
            );
            assert_eq!(secret["type"], "Opaque");
        }

        // Another replica sees the same, and what it writes is seen here.
        let other = KubeStorage::at(&address, "pod-b");
        assert_eq!(other.load(cert).await.unwrap().unwrap(), b"the cert");
        other.store(cert, b"renewed").await.unwrap();
        assert_eq!(storage.load(cert).await.unwrap().unwrap(), b"renewed");

        storage.delete(cert).await.unwrap();
        assert_eq!(storage.load(cert).await.unwrap(), None);
        assert_eq!(storage.load(key).await.unwrap().unwrap(), b"the key");
        // Deleting what is not there is fine.
        storage
            .delete("certs/staging/other.example/cert.pem")
            .await
            .unwrap();

        assert_eq!(
            storage.load("../etc/passwd").await.unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[tokio::test]
    async fn lists_the_fields_of_a_group() {
        let (cluster, address) = cluster().await;
        let (here, there) = (
            KubeStorage::at(&address, "pod-a"),
            KubeStorage::at(&address, "pod-b"),
        );
        assert!(here.list("replicas").await.unwrap().is_empty());
        here.store("replicas/pod-a.pem", b"of a").await.unwrap();
        there.store("replicas/pod-b.pem", b"of b").await.unwrap();
        here.store("certs/staging/example.com/cert.pem", b"other")
            .await
            .unwrap();
        // One Secret holds the group, and one call reads all of it.
        cluster.lock().unwrap().calls.clear();
        let listed = there.list("replicas").await.unwrap();
        assert_eq!(
            listed,
            [
                ("pod-a.pem".to_string(), b"of a".to_vec()),
                ("pod-b.pem".to_string(), b"of b".to_vec())
            ]
        );
        assert!(cluster.lock().unwrap().calls.len() <= 1);
        there.delete("replicas/pod-a.pem").await.unwrap();
        assert_eq!(there.list("replicas").await.unwrap().len(), 1);
        assert!(here.list("../replicas").await.is_err());
    }

    #[tokio::test]
    async fn many_reads_of_one_secret_are_one_call() {
        let (cluster, address) = cluster().await;
        let storage = KubeStorage::at(&address, "pod-a");
        // The client's first call of all takes long enough to be stale at
        // once, so it is made before the counting starts.
        storage.load("warm/up").await.unwrap();
        cluster.lock().unwrap().calls.clear();
        for token in 0..50 {
            assert_eq!(
                storage
                    .load(&format!("challenges/token{token}"))
                    .await
                    .unwrap(),
                None
            );
        }
        assert_eq!(cluster.lock().unwrap().calls.len(), 1);
        // A moment later the API is asked again.
        tokio::time::sleep(Duration::from_millis(500)).await;
        storage.load("challenges/token0").await.unwrap();
        assert_eq!(cluster.lock().unwrap().calls.len(), 2);
    }

    #[tokio::test]
    async fn a_stored_challenge_is_seen_by_a_replica_that_just_looked() {
        let (_cluster, address) = cluster().await;
        let (here, there) = (
            KubeStorage::at(&address, "pod-a"),
            KubeStorage::at(&address, "pod-b"),
        );
        // The other replica is being asked for challenges all the time, and
        // has just read that this one does not exist.
        there.load("warm/up").await.unwrap();
        tokio::time::sleep(there.fresh).await;
        assert_eq!(there.load("challenges/abc").await.unwrap(), None);
        here.store("challenges/abc", b"abc.thumbprint")
            .await
            .unwrap();
        // Once `store` returns, the authority may ask anyone.
        assert_eq!(
            there.load("challenges/abc").await.unwrap().unwrap(),
            b"abc.thumbprint"
        );
    }

    #[tokio::test]
    async fn locks_are_exclusive_until_dropped() {
        let (cluster, address) = cluster().await;
        let (here, there) = (
            KubeStorage::at(&address, "pod-a"),
            KubeStorage::at(&address, "pod-b"),
        );
        let held = here.lock("issue-example.com").await.unwrap();
        assert!(held.is_some());
        assert!(there.lock("issue-example.com").await.unwrap().is_none());
        // Another name is another lock.
        assert!(there.lock("issue-other.example").await.unwrap().is_some());
        {
            let cluster = cluster.lock().unwrap();
            let (path, lease) = cluster
                .objects
                .iter()
                .find(|(path, _)| path.contains("example-com"))
                .unwrap();
            assert!(path.starts_with("/apis/coordination.k8s.io/v1/namespaces/edge/leases/porten-locks-issue-example-com-"));
            assert_eq!(lease["spec"]["holderIdentity"], "pod-a");
            assert_eq!(lease["spec"]["leaseDurationSeconds"], 600);
        }

        // Released, it is free at once.
        held.unwrap().release().await;
        let again = there.lock("issue-example.com").await.unwrap();
        assert!(again.is_some());

        // One that is only dropped is given back soon after.
        drop(again);
        for _ in 0..50 {
            if let Some(again) = here.lock("issue-example.com").await.unwrap() {
                again.release().await;
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the lock was never released");
    }

    /// `porten root-cert` runs in a runtime that ends as soon as it has its
    /// answer: nothing left for later may be lost.
    #[test]
    fn a_command_that_ends_at_once_leaves_no_lock() {
        let server = tokio::runtime::Runtime::new().unwrap();
        let (cluster, address) = server.block_on(cluster());
        let leases = |cluster: &Arc<Mutex<Cluster>>| {
            let cluster = cluster.lock().unwrap();
            cluster
                .objects
                .keys()
                .filter(|path| path.contains("/leases/"))
                .count()
        };
        for _ in 0..2 {
            let command = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let ca = command.block_on(async {
                let storage = KubeStorage::at(&address, "pod-a");
                crate::tls::local_ca::LocalCa::load_or_create(&storage).await
            });
            drop(command);
            assert!(ca.is_ok());
            assert_eq!(leases(&cluster), 0);
        }
        // The second time the authority was there, and reading it took no
        // lock at all.
        let calls = cluster.lock().unwrap().calls.clone();
        assert_eq!(
            calls
                .iter()
                .filter(|call| call.starts_with("POST") && call.contains("/leases"))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn a_lock_left_by_a_crashed_replica_is_taken_over() {
        let (cluster, address) = cluster().await;
        let storage = KubeStorage::at(&address, "pod-b");
        let lease = format!(
            "/apis/coordination.k8s.io/v1/namespaces/edge/leases/{}",
            object_name("locks/local-ca")
        );
        let left = |at: SystemTime| {
            json!({
                "metadata": { "name": "x", "uid": "uid-old", "resourceVersion": "7" },
                "spec": {
                    "holderIdentity": "pod-gone",
                    "renewTime": humantime::format_rfc3339_micros(at).to_string(),
                },
            })
        };
        // Five minutes old: its holder may still be at work.
        let recent = SystemTime::now() - Duration::from_secs(300);
        cluster
            .lock()
            .unwrap()
            .objects
            .insert(lease.clone(), left(recent));
        assert!(storage.lock("local-ca").await.unwrap().is_none());
        // Eleven minutes old: taken over.
        let old = SystemTime::now() - Duration::from_secs(660);
        cluster
            .lock()
            .unwrap()
            .objects
            .insert(lease.clone(), left(old));
        let held = storage.lock("local-ca").await.unwrap();
        assert!(held.is_some());
        assert_eq!(
            cluster.lock().unwrap().objects[&lease]["spec"]["holderIdentity"],
            "pod-b"
        );
    }

    #[tokio::test]
    async fn says_what_the_service_account_may_not_do() {
        let (cluster, address) = cluster().await;
        let storage = KubeStorage::at(&address, "pod-a");
        cluster.lock().unwrap().forbidden = vec!["GET", "PATCH"];
        let error = storage
            .load("local-ca/root.pem")
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "cannot read a Secret in namespace edge: the Kubernetes API answered 403: secrets is forbidden (the pod's service account needs a Role that allows it)"
        );
        let error = storage
            .store("local-ca/root.pem", b"x")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.starts_with(
                "cannot write a Secret in namespace edge: the Kubernetes API answered 403"
            ),
            "{error}"
        );

        // An API that is not there at all.
        let nowhere = KubeStorage::at("http://127.0.0.1:1", "pod-a");
        let error = nowhere
            .load("local-ca/root.pem")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.starts_with("cannot reach the Kubernetes API"),
            "{error}"
        );
    }
}
