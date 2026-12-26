//! Requests without a body go to an HTTP/1.1 upstream the direct way, in
//! one loop: what is asked of that way, beyond what every request is.

mod common;

use common::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Reads one request head off a connection; false if it ended first.
async fn read_head(conn: &mut TcpStream) -> bool {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match conn.read(&mut byte).await {
            Ok(1) => head.push(byte[0]),
            _ => return false,
        }
    }
    true
}

/// An upstream that counts the connections it is asked something on, and answers each
/// request on them with `answer(n)`, n counting the requests from 1. An
/// answer that ends in "CUT" is cut there: the connection is closed.
async fn upstream(answer: fn(usize) -> Vec<u8>) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let counted = connections.clone();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let requests = requests.clone();
            let counted = counted.clone();
            tokio::spawn(async move {
                let mut first = true;
                while read_head(&mut conn).await {
                    if std::mem::take(&mut first) {
                        counted.fetch_add(1, Ordering::SeqCst);
                    }
                    let n = requests.fetch_add(1, Ordering::SeqCst) + 1;
                    let reply = answer(n);
                    if let Some(cut) = reply.strip_suffix(b"CUT") {
                        let _ = conn.write_all(cut).await;
                        return;
                    }
                    if conn.write_all(&reply).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, connections)
}

/// Sends a GET on a connection of its own and returns all that came back.
async fn get(port: u16, path: &str) -> Vec<u8> {
    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!("GET {path} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n");
    conn.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = conn.read_to_end(&mut answer).await;
    answer
}

fn start(app: u16) -> (u16, Proxy) {
    let http = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n}}\nhttp://a.test {{\n reverse_proxy :{app}\n}}\n"
        ),
        http,
    );
    (http, proxy)
}

/// Sends a GET on a kept connection and reads its answer, which has a length.
async fn ask(conn: &mut TcpStream) -> String {
    conn.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .await
        .unwrap();
    let mut answer = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if let Some(at) = answer.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&answer[..at]).to_lowercase();
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
                .map_or(0, |n| n.trim().parse().unwrap());
            if answer.len() >= at + 4 + length {
                return String::from_utf8_lossy(&answer).to_string();
            }
        }
        match conn.read(&mut buf).await {
            Ok(0) | Err(_) => return String::from_utf8_lossy(&answer).to_string(),
            Ok(n) => answer.extend_from_slice(&buf[..n]),
        }
    }
}

#[tokio::test]
async fn requests_one_after_another_keep_one_upstream_connection() {
    let (app, connections) =
        upstream(|n| format!("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{:02}", n % 100).into())
            .await;
    let (http, _proxy) = start(app);
    let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    for n in 1..=5 {
        let answer = ask(&mut conn).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.ends_with(&format!("{n:02}")), "{answer}");
    }
    assert_eq!(connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn bytes_past_an_answer_do_not_become_the_next_one() {
    // The first answer is followed by what would read as a second: an
    // upstream connection with it left unread is not to be used again.
    let (app, connections) = upstream(|n| match n {
        1 => b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirstHTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nforged"
            .to_vec(),
        _ => b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nwhole".to_vec(),
    })
    .await;
    let (http, _proxy) = start(app);
    let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    let first = ask(&mut conn).await;
    assert!(first.ends_with("first"), "{first}");
    let second = ask(&mut conn).await;
    assert!(second.ends_with("whole"), "{second}");
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn an_answer_cut_short_does_not_come_as_whole() {
    let (app, _) =
        upstream(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nonly a bitCUT".to_vec()).await;
    let (http, _proxy) = start(app);
    let cut = String::from_utf8_lossy(&get(http, "/").await).to_string();
    let body = cut.split_once("\r\n\r\n").map_or("", |(_, body)| body);
    assert!(body.len() < 100, "a cut answer came as whole: {cut}");
}

#[tokio::test]
async fn a_long_answer_in_many_chunks_comes_whole() {
    fn chunked(_: usize) -> Vec<u8> {
        let mut reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for i in 0..2000u32 {
            let chunk = format!("{i:07}:").repeat(64);
            reply.extend(format!("{:x}\r\n{chunk}\r\n", chunk.len()).as_bytes());
        }
        reply.extend(b"0\r\n\r\n");
        reply
    }
    let (app, _) = upstream(chunked).await;
    let (http, _proxy) = start(app);

    let answer = get(http, "/").await;
    let at = answer.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let (head, body) = answer.split_at(at + 4);
    let head = String::from_utf8_lossy(head).to_lowercase();
    // Without a length, the answer is chunked, or ends with the connection.
    let body = if head.contains("transfer-encoding: chunked") {
        unchunk(body)
    } else {
        body.to_vec()
    };
    let expected: Vec<u8> = (0..2000u32)
        .flat_map(|i| format!("{i:07}:").repeat(64).into_bytes())
        .collect();
    assert_eq!(body.len(), expected.len());
    assert!(body == expected, "the body came changed");
}

fn unchunk(mut rest: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    loop {
        let line = rest.windows(2).position(|w| w == b"\r\n").unwrap();
        let size =
            usize::from_str_radix(std::str::from_utf8(&rest[..line]).unwrap().trim(), 16).unwrap();
        rest = &rest[line + 2..];
        if size == 0 {
            return body;
        }
        body.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}
