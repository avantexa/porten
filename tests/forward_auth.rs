mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A stand-in for a single sign-on service: requests carrying the right
/// cookie are let through as user "ada", the rest are sent to a login page.
struct AuthService {
    port: u16,
    /// The head of every request it received.
    seen: Arc<Mutex<Vec<String>>>,
    connections: Arc<AtomicUsize>,
}

async fn auth_service() -> AuthService {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let (log, count) = (seen.clone(), connections.clone());
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::Relaxed);
            let log = log.clone();
            tokio::spawn(async move {
                // Keeps the connection open, so the proxy can reuse it.
                loop {
                    let mut head = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match conn.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    let head = String::from_utf8_lossy(&head).to_lowercase();
                    let reply = if head.contains("cookie: session=ok") {
                        "HTTP/1.1 200 OK\r\nRemote-User: ada\r\nRemote-Groups: admins\r\nContent-Length: 0\r\n\r\n"
                    } else {
                        "HTTP/1.1 302 Found\r\nLocation: https://login.test/?next=1\r\nSet-Cookie: flow=abc\r\nContent-Length: 15\r\n\r\nlogin required\n"
                    };
                    log.lock().unwrap().push(head);
                    if conn.write_all(reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    AuthService {
        port,
        seen,
        connections,
    }
}

#[tokio::test]
async fn forward_auth_decides_who_gets_through() {
    let app = Upstream::start("app").await;
    let auth = auth_service().await;
    let port = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n}}\n\
             http://a.test {{\n forward_auth /private/* :{} {{\n  uri /api/verify\n  copy_headers Remote-User Remote-Groups\n }}\n reverse_proxy :{}\n}}\n\
             http://broken.test {{\n forward_auth :1\n reverse_proxy :{}\n}}\n",
            auth.port, app.port, app.port
        ),
        port,
    );
    let ask = |path: &'static str, cookie: Option<&'static str>| async move {
        let mut request = client()
            .post(format!("http://127.0.0.1:{port}{path}"))
            .header("Remote-User", "root")
            .body("data");
        if let Some(cookie) = cookie {
            request = request.header("Cookie", cookie);
        }
        send(request, "a.test").await
    };

    // Outside the protected path nobody is asked.
    assert_eq!(ask("/", None).await.upstream(), "app");
    assert!(auth.seen.lock().unwrap().is_empty());

    // Without a session the client gets the auth service's own answer.
    let denied = ask("/private/report?year=2026", None).await;
    assert_eq!(
        (denied.status, denied.body.as_str()),
        (302, "login required\n")
    );
    assert_eq!(denied.header("location"), "https://login.test/?next=1");
    assert_eq!(denied.header("set-cookie"), "flow=abc");
    // What the auth service was told about the request.
    let asked = auth.seen.lock().unwrap()[0].clone();
    assert!(asked.starts_with("get /api/verify http/1.1"), "{asked}");
    for expected in [
        "x-forwarded-method: post",
        "x-forwarded-proto: http",
        "x-forwarded-host: a.test",
        "x-forwarded-uri: /private/report?year=2026",
        "x-forwarded-for: 127.0.0.1",
    ] {
        assert!(asked.contains(expected), "{expected} missing in {asked}");
    }
    assert!(!asked.contains("content-length"), "{asked}");

    // With one, the request goes through and the upstream is told who it
    // is. The name the client claimed for itself is gone.
    for _ in 0..3 {
        let allowed = ask("/private/report", Some("session=ok")).await;
        assert_eq!((allowed.status, allowed.upstream()), (200, "app"));
        let head = allowed.body.to_lowercase();
        assert!(head.contains("remote-user: ada"), "{head}");
        assert!(head.contains("remote-groups: admins"), "{head}");
        assert!(!head.contains("root"), "{head}");
    }
    // Connections to the auth service are reused, per worker thread.
    let workers = std::thread::available_parallelism().unwrap().get();
    assert!(auth.connections.load(Ordering::Relaxed) <= workers);

    // An auth service that cannot be reached fails closed.
    let broken = get(port, "broken.test", "/").await;
    assert_eq!(broken.status, 502);
}
