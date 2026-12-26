//! Upstreams on Unix sockets: `unix//path`, and `unix+h2c//path` for one
//! that speaks HTTP/2 without TLS. Requests, health, WebSockets and their
//! hand-over, mirrors and `forward_auth`.

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

/// A directory for sockets, with a short path: a socket's has room for
/// little more than a hundred bytes.
fn sockets() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("pu")
        .tempdir_in("/tmp")
        .unwrap()
}

/// What an upstream on a socket was asked: the head of each request.
type Heard = Arc<Mutex<Vec<String>>>;

/// An HTTP/1.1 upstream on a socket at `path`, which answers each request
/// with what `answer` makes of its head: a status, and a body that begins
/// with the upstream's name.
fn serve(path: &Path, answer: fn(&str) -> u16, name: &'static str) -> Heard {
    let listener = UnixListener::bind(path).unwrap();
    let heard: Heard = Arc::default();
    let kept = heard.clone();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            tokio::spawn(answer_on(conn, answer, name, kept.clone()));
        }
    });
    heard
}

async fn answer_on(mut conn: UnixStream, answer: fn(&str) -> u16, name: &str, heard: Heard) {
    let mut read = Vec::new();
    let mut some = [0u8; 4096];
    loop {
        let Some(end) = read.windows(4).position(|w| w == b"\r\n\r\n") else {
            match conn.read(&mut some).await {
                Ok(0) | Err(_) => return,
                Ok(n) => read.extend_from_slice(&some[..n]),
            }
            continue;
        };
        let head = String::from_utf8_lossy(&read[..end]).into_owned();
        read.drain(..end + 4);
        let status = answer(&head);
        let path = head.split(' ').nth(1).unwrap_or("").to_string();
        heard.lock().unwrap().push(head);
        let body = format!("{name}\n{path}\n");
        let said = format!(
            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        if conn.write_all(said.as_bytes()).await.is_err() {
            return;
        }
    }
}

/// An upstream on a socket that speaks HTTP/2 without TLS, and says so.
fn serve_h2c(path: &Path) {
    let listener = UnixListener::bind(path).unwrap();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut conn) = h2::server::handshake(conn).await else {
                    return;
                };
                while let Some(Ok((request, mut respond))) = conn.accept().await {
                    let answer = http::Response::builder().status(200).body(()).unwrap();
                    let Ok(mut sending) = respond.send_response(answer, false) else {
                        continue;
                    };
                    let body = format!("h2c\n{:?}\n", request.version());
                    let _ = sending.send_data(bytes::Bytes::from(body), true);
                }
            });
        }
    });
}

/// An upstream on a socket that echoes what a WebSocket sends.
fn serve_websockets(path: &Path) {
    use futures_util::{SinkExt, StreamExt};
    let listener = UnixListener::bind(path).unwrap();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(conn).await else {
                    return;
                };
                while let Some(Ok(message)) = ws.next().await {
                    if message.is_text() && ws.send(message).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
}

fn always_ok(_: &str) -> u16 {
    200
}

fn config(port: u16, global: &str, sites: &str) -> String {
    format!("{{\n bind 127.0.0.1\n http_port {port}\n{global}}}\n{sites}")
}

fn at(dir: &tempfile::TempDir, name: &str) -> PathBuf {
    dir.path().join(name)
}

/// Requests go to an upstream on a socket, over HTTP/1.1 and over HTTP/2
/// without TLS, and the line of each says where they went.
#[tokio::test]
async fn requests_go_to_an_upstream_on_a_socket() {
    let dir = sockets();
    let (app, grpc) = (at(&dir, "app.sock"), at(&dir, "h2.sock"));
    let heard = serve(&app, always_ok, "app");
    serve_h2c(&grpc);
    let port = free_port();
    let proxy = Proxy::start(
        &config(
            port,
            "",
            &format!(
                "http://a.test {{\n reverse_proxy unix/{}\n}}\nhttp://b.test {{\n reverse_proxy unix+h2c/{}\n}}\n",
                app.display(),
                grpc.display()
            ),
        ),
        port,
    );
    for n in 0..3 {
        let reply = get(port, "a.test", &format!("/page/{n}")).await;
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, format!("app\n/page/{n}\n"));
    }
    // The request goes on as it came, with the client's host.
    let heads = heard.lock().unwrap().clone();
    assert!(
        heads[0].contains("\r\nhost: a.test") || heads[0].contains("\r\nHost: a.test"),
        "{heads:?}"
    );
    let reply = get(port, "b.test", "/").await;
    assert_eq!(
        (reply.status, reply.body.as_str()),
        (200, "h2c\nHTTP/2.0\n")
    );
    let shown = format!("upstream=unix/{}", app.display());
    eventually("the lines of the requests", || async {
        proxy.log().contains(&shown)
    })
    .await;
}

/// A socket that nobody listens on is passed over for one that is there,
/// and its health check finds it out, under the name the config gives it.
#[tokio::test]
async fn a_socket_that_nobody_listens_on_is_passed_over() {
    let dir = sockets();
    let (gone, there) = (at(&dir, "gone.sock"), at(&dir, "there.sock"));
    serve(&there, always_ok, "there");
    let (port, admin) = (free_port(), free_port());
    let _proxy = Proxy::start(
        &config(
            port,
            &format!(" admin 127.0.0.1:{admin}\n"),
            &format!(
                "http://a.test {{\n reverse_proxy unix/{} unix/{} {{\n  health_check /up\n }}\n}}\n",
                gone.display(),
                there.display()
            ),
        ),
        port,
    );
    for _ in 0..6 {
        let reply = get(port, "a.test", "/").await;
        assert_eq!((reply.status, reply.upstream()), (200, "there"));
    }
    let (gone, there) = (
        format!("unix/{}", gone.display()),
        format!("unix/{}", there.display()),
    );
    // Two failed checks five seconds apart take an upstream out: given
    // twenty seconds, as the admin API's own test gives them.
    let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let said = client()
            .get(format!("http://127.0.0.1:{admin}/upstreams"))
            .send()
            .await;
        let text = match said {
            Ok(said) => said.text().await.unwrap_or_default(),
            Err(_) => String::new(),
        };
        let listed: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
        let health = |name: &str| {
            (listed.as_array().into_iter().flatten())
                .find(|up| up["address"] == name)
                .map(|up| up["healthy"].clone())
        };
        if health(&gone) == Some(false.into()) && health(&there) == Some(true.into()) {
            break;
        }
        assert!(
            std::time::Instant::now() < until,
            "the health of both: {text}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// A WebSocket to an upstream on a socket: through Pingora, and on Linux
/// also through what carries WebSockets that are handed over.
#[tokio::test]
async fn a_websocket_reaches_an_upstream_on_a_socket() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let dir = sockets();
    let ws = at(&dir, "ws.sock");
    serve_websockets(&ws);
    let ways: &[&str] = match cfg!(target_os = "linux") {
        true => &["", " websocket_handover\n"],
        false => &[""],
    };
    for global in ways {
        let port = free_port();
        let proxy = Proxy::start(
            &config(
                port,
                global,
                &format!(
                    "http://a.test {{\n reverse_proxy unix/{}\n}}\n",
                    ws.display()
                ),
            ),
            port,
        );
        let mut request = format!("ws://127.0.0.1:{port}/chat")
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("Host", "a.test".parse().unwrap());
        let (mut socket, answer) = tokio_tungstenite::connect_async(request).await.unwrap();
        assert_eq!(answer.status(), 101);
        socket.send(Message::text("hello")).await.unwrap();
        let back = socket.next().await.unwrap().unwrap();
        assert_eq!(back.into_text().unwrap().as_str(), "hello", "{global:?}");
        drop(socket);
        let shown = format!("upstream=unix/{}", ws.display());
        eventually("the line of the WebSocket", || async {
            proxy
                .log()
                .lines()
                .any(|line| line.contains("status=101") && line.contains(&shown))
        })
        .await;
    }
}

/// A WebSocket to an upstream on a socket goes on with the proxy that
/// takes over, as one over TCP does.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_websocket_to_a_socket_is_handed_over() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let dir = sockets();
    let ws = at(&dir, "ws.sock");
    serve_websockets(&ws);
    let port = free_port();
    let proxyfile = config(
        port,
        " grace_period 3\n websocket_handover\n",
        &format!(
            "http://a.test {{\n reverse_proxy unix/{}\n}}\n",
            ws.display()
        ),
    );
    let mut proxy = Proxy::start(&proxyfile, port);
    let mut request = format!("ws://127.0.0.1:{port}/chat")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("Host", "a.test".parse().unwrap());
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    socket.send(Message::text("before")).await.unwrap();
    assert_eq!(
        socket
            .next()
            .await
            .unwrap()
            .unwrap()
            .into_text()
            .unwrap()
            .as_str(),
        "before"
    );

    let new = proxy.replacement(&proxyfile);
    eventually("the new proxy to take over", || async {
        new.log().contains("took over")
    })
    .await;
    assert!(
        proxy.wait_exit(std::time::Duration::from_secs(30)),
        "{}",
        proxy.log()
    );
    // The old proxy is gone: what answers is the new one.
    socket.send(Message::text("after")).await.unwrap();
    let back = tokio::time::timeout(std::time::Duration::from_secs(5), socket.next()).await;
    let back = back.expect("an answer").unwrap().unwrap();
    assert_eq!(back.into_text().unwrap().as_str(), "after", "{}", new.log());
    assert!(
        proxy.log().contains("1 WebSockets handed to process"),
        "{}",
        proxy.log()
    );
}

/// A mirror on a socket gets its copies, and an auth service on a socket
/// says who gets through.
#[tokio::test]
async fn a_mirror_and_an_auth_service_on_sockets() {
    let dir = sockets();
    let (app, shadow, auth) = (
        at(&dir, "app.sock"),
        at(&dir, "shadow.sock"),
        at(&dir, "auth.sock"),
    );
    serve(&app, always_ok, "app");
    let copies = serve(&shadow, always_ok, "shadow");
    fn by_cookie(head: &str) -> u16 {
        match head.to_ascii_lowercase().contains("\r\ncookie: ok") {
            true => 200,
            false => 401,
        }
    }
    serve(&auth, by_cookie, "auth");
    let port = free_port();
    let _proxy = Proxy::start(
        &config(
            port,
            "",
            &format!(
                "http://a.test {{\n mirror unix/{}\n forward_auth /private/* unix/{}\n reverse_proxy unix/{}\n}}\n",
                shadow.display(),
                auth.display(),
                app.display()
            ),
        ),
        port,
    );
    assert_eq!(get(port, "a.test", "/open").await.status, 200);
    eventually("the copy of the request", || async {
        copies
            .lock()
            .unwrap()
            .iter()
            .any(|head| head.starts_with("GET /open "))
    })
    .await;
    assert_eq!(get(port, "a.test", "/private/x").await.status, 401);
    let with = client()
        .get(format!("http://127.0.0.1:{port}/private/x"))
        .header("Cookie", "ok");
    let reply = send(with, "a.test").await;
    assert_eq!((reply.status, reply.upstream()), (200, "app"));
}
