//! `porten ready`, what a probe of whatever runs containers asks.

mod common;

use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

fn config(port: u16, upstream: u16, grace: u32) -> String {
    format!(
        "{{\n bind 127.0.0.1\n http_port {port}\n grace_period {grace}\n}}\n\
         http://x.test {{\n reverse_proxy :{upstream}\n}}\n"
    )
}

/// It says yes of a proxy that serves, and no where none runs, or one is
/// stopping: with a reason, and an exit status that says it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ready_is_yes_of_a_proxy_that_serves_and_no_otherwise() {
    // An upstream that says when a request has reached it, and answers it
    // when told to: nothing here goes by how long a step takes. The first
    // request of a test took longer than the 300 ms that this one gave it
    // once, on a machine whose disk was busy and that had to read the
    // test's own code from it: the proxy, told to stop with nothing in
    // progress, had left as it should, and the request found nobody.
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", free_port()));
    let listener = listener.await.unwrap();
    let upstream = listener.local_addr().unwrap().port();
    let (reached, at_the_upstream) = oneshot::channel();
    let (answer, told_to_answer) = oneshot::channel::<()>();
    let slow = tokio::spawn(async move {
        // Not every connection brings a request: the proxy checks every
        // few seconds that its upstream is there, with a connection that
        // it closes at once.
        let mut conn = loop {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut buf = [0u8; 4096];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match conn.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
            if head.windows(4).any(|w| w == b"\r\n\r\n") {
                break conn;
            }
        };
        reached.send(()).unwrap();
        told_to_answer.await.unwrap();
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        conn.write_all(answer).await.unwrap();
    });
    let port = free_port();
    // A grace period that no step of the test comes near, however slow the
    // machine: the proxy leaves as soon as nothing is left.
    let proxy = Proxy::start(&config(port, upstream, 60), port);
    let (ok, said) = proxy.cli(&["ready", "--config", "Proxyfile"]);
    assert!(ok, "{said}");
    assert_eq!(said.trim(), "ready");

    // A request in progress keeps the proxy there through its grace period:
    // it is stopping, and not to be sent anyone.
    let asking = tokio::spawn(async move { get(port, "x.test", "/").await });
    let in_progress = tokio::time::timeout(Duration::from_secs(10), at_the_upstream);
    in_progress
        .await
        .expect("the request to reach the upstream")
        .unwrap();
    proxy.signal("TERM");
    // A proxy that stops takes its control socket away, so what the
    // command says of it is that it cannot reach one.
    let ready = || proxy.cli(&["ready", "--config", "Proxyfile"]);
    eventually("the proxy to say that it is not ready", || async {
        !ready().0
    })
    .await;
    // And it is there for its request: a proxy with nothing left has gone
    // after two looks, 100 ms apart, and this one's request is still open
    // long after.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (ok, said) = ready();
    assert!(!ok, "{said}");
    assert!(!asking.is_finished(), "the proxy left its request");
    answer.send(()).unwrap();
    assert_eq!(asking.await.unwrap().status, 200);

    let nobody = tempfile::tempdir().unwrap();
    std::fs::write(
        nobody.path().join("Proxyfile"),
        config(free_port(), upstream, 60),
    )
    .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_porten"))
        .args(["ready", "--config", "Proxyfile"])
        .current_dir(nobody.path())
        .env("XDG_DATA_HOME", nobody.path().join("data"))
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(said.contains("cannot reach a running proxy"), "{said}");
    slow.await.unwrap();
}

/// The file of the control socket is the proxy's for as long as it is its
/// own: removed by someone else, it is made again, so that the commands
/// and the probe of readiness reach the proxy all the same; put there by
/// someone else, as by a proxy that started beside this one, it is left to
/// them when this one stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_control_socket_is_made_again_and_never_taken_from_another() {
    let up = Upstream::start("up").await;
    let port = free_port();
    let mut proxy = Proxy::start(&config(port, up.port, 5), port);
    let socket = proxy.socket();
    std::fs::remove_file(&socket).unwrap();
    eventually("the control socket to be made again", || async {
        proxy.cli(&["ready", "--config", "Proxyfile"]).0
    })
    .await;
    assert!(proxy.log().contains("was removed"), "{}", proxy.log());

    // Another's in its place.
    std::fs::remove_file(&socket).unwrap();
    let _theirs = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    proxy.signal("TERM");
    assert!(proxy.wait_exit(Duration::from_secs(15)));
    assert!(
        socket.exists(),
        "the proxy removed a socket that was not its own"
    );
    up.stop().await;
}
