//! Sites from the labels of Docker containers, with a daemon of the test's
//! own on a Unix socket, and `porten docker-gate` in front of it.

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Proxy, Reply, Upstream, eventually, free_port};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::broadcast;

/// What a Docker daemon says, as far as the proxy asks: the list of
/// containers, which the test changes, and events, which it sends.
struct Daemon {
    containers: Arc<Mutex<Value>>,
    events: broadcast::Sender<String>,
    /// The request line of every request it was sent.
    asked: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Daemon {
    fn start(path: &Path, containers: Value) -> Daemon {
        let listener = UnixListener::bind(path).unwrap();
        let containers = Arc::new(Mutex::new(containers));
        let (events, _) = broadcast::channel(16);
        let asked = Arc::new(Mutex::new(Vec::new()));
        let (list, sent, heard) = (containers.clone(), events.clone(), asked.clone());
        let task = tokio::spawn(async move {
            loop {
                let Ok((conn, _)) = listener.accept().await else {
                    return;
                };
                let (list, sent, heard) = (list.clone(), sent.clone(), heard.clone());
                tokio::spawn(answer(conn, list, sent, heard));
            }
        });
        Daemon {
            containers,
            events,
            asked,
            task,
        }
    }

    /// Changes the containers, and says that one has started.
    fn change(&self, containers: Value) {
        *self.containers.lock().unwrap() = containers;
        let _ = (self.events).send(json!({ "Type": "container", "Action": "start" }).to_string());
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn answer(
    mut conn: UnixStream,
    list: Arc<Mutex<Value>>,
    sent: broadcast::Sender<String>,
    heard: Arc<Mutex<Vec<String>>>,
) {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match conn.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    let head = String::from_utf8_lossy(&head).to_string();
    let line = head.lines().next().unwrap_or_default().to_string();
    heard.lock().unwrap().push(line.clone());
    let target = line.split(' ').nth(1).unwrap_or_default();
    let reply = |status: &str, body: &str| {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    // As Docker does, under the version of its API too.
    let target = target.strip_prefix("/v1.47").unwrap_or(target);
    if target.starts_with("/events") {
        let mut events = sent.subscribe();
        let begun = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";
        if conn.write_all(begun.as_bytes()).await.is_err() {
            return;
        }
        while let Ok(event) = events.recv().await {
            let chunk = format!("{:x}\r\n{event}\n\r\n", event.len() + 1);
            if conn.write_all(chunk.as_bytes()).await.is_err() {
                return;
            }
        }
    } else if target.starts_with("/containers/json") {
        let body = list.lock().unwrap().to_string();
        let _ = conn.write_all(reply("200 OK", &body).as_bytes()).await;
    } else if target == "/_ping" {
        let _ = conn.write_all(reply("200 OK", "OK").as_bytes()).await;
    } else {
        let _ = (conn
            .write_all(reply("404 Not Found", "{\"message\":\"page not found\"}").as_bytes()))
        .await;
    }
}

/// A running container on the network `web`, at this machine's address,
/// that listens on `port`.
fn container(name: &str, created: i64, port: u16, labels: Value) -> Value {
    json!({
        "Names": [format!("/{name}")],
        "Created": created,
        "Labels": labels,
        "State": "running",
        "Status": "Up 1 minute",
        "HostConfig": { "NetworkMode": "web" },
        "NetworkSettings": { "Networks": { "web": { "IPAddress": "127.0.0.1" } } },
        "Ports": [{ "PrivatePort": port, "Type": "tcp" }],
    })
}

fn proxyfile(http: u16, https: u16, socket: &Path, own: u16) -> String {
    format!(
        "{{\n    http_port {http}\n    https_port {https}\n    docker unix://{} {{\n        hosts *.docker.internal\n        snippet local\n    }}\n}}\n\n(local) {{\n    tls internal\n}}\n\nown.docker.internal {{\n    import local\n    reverse_proxy 127.0.0.1:{own}\n}}\n",
        socket.display()
    )
}

async fn fetch(https: u16, host: &str, path: &str) -> Reply {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(host, ([127, 0, 0, 1], https).into())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let response = client
        .get(format!("https://{host}:{https}{path}"))
        .send()
        .await;
    match response {
        Ok(response) => Reply {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            body: response.text().await.unwrap_or_default(),
        },
        // No site for the name: no certificate either.
        Err(_) => Reply {
            status: 0,
            headers: Default::default(),
            body: String::new(),
        },
    }
}

/// A directory with a short path: a Unix socket's may be 104 bytes long.
fn short_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("pd")
        .tempdir_in("/tmp")
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn containers_are_served_by_their_labels_and_followed() {
    let blog = Upstream::start("blog").await;
    let api = Upstream::start("api").await;
    let own = Upstream::start("own").await;
    let dir = short_dir();
    let socket = dir.path().join("docker.sock");
    let first = json!([
        container(
            "blog",
            10,
            blog.port,
            json!({ "porten": "blog.docker.internal" })
        ),
        // The Proxyfile's own site is not the containers' to take.
        container(
            "thief",
            5,
            blog.port,
            json!({ "porten": "own.docker.internal" })
        ),
        // Nor a name outside the hosts given them.
        container("far", 5, blog.port, json!({ "porten": "bank.example.com" })),
    ]);
    let daemon = Daemon::start(&socket, first.clone());
    let (http, https) = (free_port(), free_port());
    let proxy = Proxy::start(&proxyfile(http, https, &socket, own.port), https);

    eventually("the container's site", || async {
        fetch(https, "blog.docker.internal", "/").await.upstream() == "blog"
    })
    .await;
    assert_eq!(
        fetch(https, "own.docker.internal", "/").await.upstream(),
        "own"
    );
    assert_eq!(fetch(https, "bank.example.com", "/").await.upstream(), "");

    // A second service under a path of the same name, as one is started.
    let mut second = first.as_array().unwrap().clone();
    second.push(container(
        "api",
        20,
        api.port,
        json!({ "porten": "blog.docker.internal", "porten.path": "/api/*" }),
    ));
    daemon.change(Value::Array(second));
    eventually("the second service's route", || async {
        fetch(https, "blog.docker.internal", "/api/x")
            .await
            .upstream()
            == "api"
    })
    .await;
    assert_eq!(
        fetch(https, "blog.docker.internal", "/").await.upstream(),
        "blog"
    );

    // The first one goes: its route goes with it.
    daemon.change(json!([container(
        "api",
        20,
        api.port,
        json!({ "porten": "blog.docker.internal", "porten.path": "/api/*" }),
    )]));
    eventually("the route of the container that went", || async {
        fetch(https, "blog.docker.internal", "/").await.status == 404
    })
    .await;

    // The daemon goes away: what it last said stays served.
    drop(daemon);
    std::fs::remove_file(&socket).unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        fetch(https, "blog.docker.internal", "/api/x")
            .await
            .upstream(),
        "api"
    );

    let log = proxy.log();
    assert!(
        log.contains("the container far asks for bank.example.com, which docker { hosts } does not give containers"),
        "{log}"
    );
    assert!(
        log.contains("the site for own.docker.internal was left out"),
        "{log}"
    );
    let (_, config) = proxy.cli(&["show-config"]);
    assert!(
        config.contains("# Sites asked for by the labels of Docker containers"),
        "{config}"
    );
    assert!(
        config.contains("# the container api\nblog.docker.internal {"),
        "{config}"
    );
}

/// `porten docker-gate`, stopped when the test ends, as it may by failing.
struct Gate(std::process::Child);

impl Drop for Gate {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts `porten docker-gate` in front of `docker`, listening at `at`.
fn gate(at: &Path, docker: &Path, log: PathBuf) -> Gate {
    let gate = Gate(
        std::process::Command::new(env!("CARGO_BIN_EXE_porten"))
            .arg("docker-gate")
            .arg("--listen")
            .arg(at)
            .arg("--docker")
            .arg(docker)
            .stderr(std::fs::File::create(log).unwrap())
            .spawn()
            .unwrap(),
    );
    for _ in 0..100 {
        if std::os::unix::net::UnixStream::connect(at).is_ok() {
            return gate;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the gate did not listen");
}

/// What the gate answers to `request`, sent on a connection of its own.
async fn through(at: &Path, request: &str) -> String {
    let mut conn = UnixStream::connect(at).await.unwrap();
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut answer)).await;
    String::from_utf8_lossy(&answer).to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_gate_lets_through_what_the_proxy_reads_and_nothing_else() {
    let blog = Upstream::start("blog").await;
    let own = Upstream::start("own").await;
    let dir = short_dir();
    let docker = dir.path().join("docker.sock");
    let at = dir.path().join("gate.sock");
    let daemon = Daemon::start(
        &docker,
        json!([container(
            "blog",
            10,
            blog.port,
            json!({ "porten": "blog.docker.internal" })
        )]),
    );
    let gate = gate(&at, &docker, dir.path().join("gate.log"));

    // The proxy reads the containers through the gate.
    let (http, https) = (free_port(), free_port());
    let _proxy = Proxy::start(&proxyfile(http, https, &at, own.port), https);
    eventually("the container's site, through the gate", || async {
        fetch(https, "blog.docker.internal", "/").await.upstream() == "blog"
    })
    .await;

    // What the proxy does not read is refused, and Docker never hears of it.
    for request in [
        "GET /containers/blog/json HTTP/1.1\r\nHost: docker\r\n\r\n",
        "GET /v1.47/containers/blog/logs HTTP/1.1\r\nHost: docker\r\n\r\n",
        "POST /containers/create HTTP/1.1\r\nHost: docker\r\nContent-Length: 2\r\n\r\n{}",
        "DELETE /containers/blog HTTP/1.1\r\nHost: docker\r\n\r\n",
        "GET /containers/json HTTP/1.1\r\nContent-Length: 40\r\n\r\n",
    ] {
        let answer = through(&at, request).await;
        assert!(answer.starts_with("HTTP/1.1 403"), "{request}: {answer}");
    }
    // A second request after one that is let through is not passed on.
    let answer = through(
        &at,
        "GET /_ping HTTP/1.1\r\nHost: docker\r\n\r\nPOST /containers/create HTTP/1.1\r\nHost: docker\r\n\r\n",
    )
    .await;
    assert!(
        answer.starts_with("HTTP/1.1 200") && answer.ends_with("OK"),
        "{answer}"
    );
    // Clients that stop following the events leave room for others.
    for _ in 0..80 {
        let followed = async {
            let mut conn = UnixStream::connect(&at).await.unwrap();
            // Under a version too, with no query.
            let ask = "GET /v1.47/events HTTP/1.1\r\nHost: docker\r\n\r\n";
            conn.write_all(ask.as_bytes()).await.unwrap();
            let mut begun = [0u8; 12];
            conn.read_exact(&mut begun).await.unwrap();
            begun
        };
        let begun = tokio::time::timeout(Duration::from_secs(5), followed).await;
        assert_eq!(
            &begun.expect("the gate took no more connections"),
            b"HTTP/1.1 200"
        );
    }
    let answer = through(&at, "GET /_ping HTTP/1.1\r\nHost: docker\r\n\r\n").await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let asked = daemon.asked();
    assert!(
        asked.contains(&"GET /_ping HTTP/1.1".to_string()),
        "{asked:?}"
    );
    assert!(
        asked
            .iter()
            .all(|line| line.starts_with("GET /containers/json?")
                || line.starts_with("GET /events")
                || line == "GET /v1.47/events HTTP/1.1"
                || line == "GET /_ping HTTP/1.1"),
        "{asked:?}"
    );
    drop(gate);
    let log = std::fs::read_to_string(dir.path().join("gate.log")).unwrap();
    assert!(
        log.contains("refused a call that is not let through: GET /containers/blog/json HTTP/1.1"),
        "{log}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn containers_are_read_on_a_machine_without_root_certificates() {
    let blog = Upstream::start("blog").await;
    let own = Upstream::start("own").await;
    let dir = short_dir();
    let socket = dir.path().join("docker.sock");
    let _daemon = Daemon::start(
        &socket,
        json!([container(
            "blog",
            10,
            blog.port,
            json!({ "porten": "blog.docker.internal" })
        )]),
    );
    let roots = common::NoRoots::new();
    let (http, https) = (free_port(), free_port());
    let proxy = Proxy::start_as_program(
        PathBuf::from(env!("CARGO_BIN_EXE_porten")),
        tempfile::tempdir().unwrap(),
        &proxyfile(http, https, &socket, own.port),
        https,
        &roots.environment(),
    );
    eventually("the container's site", || async {
        fetch(https, "blog.docker.internal", "/").await.upstream() == "blog"
    })
    .await;
    assert!(!proxy.log().contains("cannot make a client for Docker"));
}
