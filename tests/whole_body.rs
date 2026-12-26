//! A small request body that has all arrived is read before the request is
//! passed on, and goes with a length; one still arriving, or a large one,
//! is passed on as it comes. Either way the upstream gets it whole.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A body of `n` bytes that tells its order: no two places alike nearby.
fn body(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 % 251) as u8).collect()
}

/// A number for some bytes, that changes when one moves.
fn print(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x100000001b3)
    })
}

/// What an upstream saw of one request.
#[derive(Clone, Debug, PartialEq)]
struct Seen {
    framed: &'static str,
    length: usize,
    print: u64,
}

/// An upstream that reads each request whole and answers with its body's
/// length and print, as `<length> <print>`. With `drop_second`, the second
/// request on a connection is read and the connection closed unanswered,
/// as an upstream does that closes a kept connection as a request comes.
async fn upstream(drop_second: bool) -> (u16, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let noted = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let noted = noted.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = vec![0u8; 64 * 1024];
                let mut n = 0;
                loop {
                    let end = loop {
                        if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                            break at + 4;
                        }
                        match conn.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => got.extend_from_slice(&buf[..read]),
                        }
                    };
                    let head = String::from_utf8_lossy(&got[..end]).to_ascii_lowercase();
                    let mut rest = got.split_off(end);
                    let length = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .map(|length| length.trim().parse::<usize>().unwrap());
                    let chunked = head.contains("transfer-encoding: chunked");
                    let (body, framed) = match (length, chunked) {
                        (Some(length), _) => {
                            while rest.len() < length {
                                match conn.read(&mut buf).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(read) => rest.extend_from_slice(&buf[..read]),
                                }
                            }
                            let tail = rest.split_off(length);
                            (std::mem::replace(&mut rest, tail), "length")
                        }
                        (None, true) => {
                            let mut body = Vec::new();
                            loop {
                                let Some(line) = rest.windows(2).position(|w| w == b"\r\n") else {
                                    match conn.read(&mut buf).await {
                                        Ok(0) | Err(_) => return,
                                        Ok(read) => rest.extend_from_slice(&buf[..read]),
                                    }
                                    continue;
                                };
                                let size = String::from_utf8_lossy(&rest[..line]).to_string();
                                let size = usize::from_str_radix(size.trim(), 16).unwrap();
                                while rest.len() < line + 2 + size + 2 {
                                    match conn.read(&mut buf).await {
                                        Ok(0) | Err(_) => return,
                                        Ok(read) => rest.extend_from_slice(&buf[..read]),
                                    }
                                }
                                body.extend_from_slice(&rest[line + 2..line + 2 + size]);
                                rest.drain(..line + 2 + size + 2);
                                if size == 0 {
                                    break;
                                }
                            }
                            (body, "chunks")
                        }
                        (None, false) => (Vec::new(), "none"),
                    };
                    got = rest;
                    n += 1;
                    if drop_second && n == 2 {
                        return;
                    }
                    let print = print(&body);
                    noted.lock().unwrap().push(Seen {
                        framed,
                        length: body.len(),
                        print,
                    });
                    let said = format!("{} {print}", body.len());
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{said}",
                        said.len()
                    );
                    if conn.write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, seen)
}

fn start(app: u16) -> (u16, Proxy) {
    let http = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n grace_period 1\n}}\n\
             http://a.test {{\n reverse_proxy :{app}\n}}\n"
        ),
        http,
    );
    (http, proxy)
}

/// Reads one answer with a length off a kept connection: its status line
/// and body.
async fn answer(conn: &mut TcpStream) -> (String, String) {
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&got[..at]).to_string();
            let length: usize = head
                .to_ascii_lowercase()
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
                .map_or(0, |n| n.trim().parse().unwrap());
            if got.len() >= at + 4 + length {
                let status = head.lines().next().unwrap_or("").to_string();
                let body = String::from_utf8_lossy(&got[at + 4..at + 4 + length]).to_string();
                got.drain(..at + 4 + length);
                return (status, body);
            }
        }
        match tokio::time::timeout(Duration::from_secs(10), conn.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                return (String::from_utf8_lossy(&got).to_string(), String::new());
            }
            Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
        }
    }
}

fn post(method: &str, sent: &[u8]) -> Vec<u8> {
    let mut request = format!(
        "{method} /up HTTP/1.1\r\nHost: a.test\r\nContent-Length: {}\r\n\r\n",
        sent.len()
    )
    .into_bytes();
    request.extend_from_slice(sent);
    request
}

#[tokio::test]
async fn bodies_up_to_the_limit_and_past_it_arrive_whole() {
    let (app, seen) = upstream(false).await;
    let (http, _proxy) = start(app);
    let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    for n in [1, 1000, 16 * 1024, 64 * 1024, 64 * 1024 + 1, 200_000] {
        let sent = body(n);
        conn.write_all(&post("POST", &sent)).await.unwrap();
        let (status, said) = answer(&mut conn).await;
        assert!(status.starts_with("HTTP/1.1 200"), "{n}: {status}");
        assert_eq!(said, format!("{n} {}", print(&sent)), "{n}");
    }
    // Every one went with its length, none in chunks.
    let seen = seen.lock().unwrap();
    assert!(seen.iter().all(|s| s.framed == "length"), "{seen:?}");
}

#[tokio::test]
async fn a_body_still_arriving_is_passed_on_whole() {
    let (app, seen) = upstream(false).await;
    let (http, _proxy) = start(app);
    let sent = body(4000);
    let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    // The head and a quarter of the body, then the rest a while later.
    let whole = post("POST", &sent);
    let cut = whole.len() - 3000;
    conn.write_all(&whole[..cut]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    conn.write_all(&whole[cut..]).await.unwrap();
    let (status, said) = answer(&mut conn).await;
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
    assert_eq!(said, format!("4000 {}", print(&sent)));
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_request_right_after_a_body_is_answered_too() {
    let (app, _) = upstream(false).await;
    let (http, _proxy) = start(app);
    let sent = body(500);
    let mut both = post("POST", &sent);
    both.extend_from_slice(b"GET /next HTTP/1.1\r\nHost: a.test\r\n\r\n");
    let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    conn.write_all(&both).await.unwrap();
    let (status, said) = answer(&mut conn).await;
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
    assert_eq!(said, format!("500 {}", print(&sent)));
    let (status, said) = answer(&mut conn).await;
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
    assert_eq!(said, format!("0 {}", print(&[])));
}

#[tokio::test]
async fn a_put_tried_again_on_a_new_connection_takes_its_body_along() {
    // The upstream answers the first request of each connection, and closes
    // a kept one when the next comes: the PUT that finds it so is tried
    // again on a new connection, body and all.
    let (app, seen) = upstream(true).await;
    let (http, _proxy) = start(app);
    let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    let first = body(10);
    conn.write_all(&post("PUT", &first)).await.unwrap();
    let (status, _) = answer(&mut conn).await;
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
    let second = body(3000);
    conn.write_all(&post("PUT", &second)).await.unwrap();
    let (status, said) = answer(&mut conn).await;
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
    assert_eq!(said, format!("3000 {}", print(&second)));
    assert_eq!(seen.lock().unwrap().len(), 2);
}

/// One POST over HTTP/2 without TLS, its body sent in the pieces given,
/// with a pause after the first: the status and the answer.
async fn posted_over_http2(port: u16, pieces: &[&[u8]], length: usize) -> (u16, String) {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let mut client = client.ready().await.unwrap();
    let request = http::Request::post("http://a.test/up")
        .header("content-length", length)
        .body(())
        .unwrap();
    let (response, mut sending) = client.send_request(request, false).unwrap();
    for (i, piece) in pieces.iter().enumerate() {
        sending.reserve_capacity(piece.len());
        let last = i + 1 == pieces.len();
        sending
            .send_data(Bytes::copy_from_slice(piece), last)
            .unwrap();
        if !last {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }
    let response = response.await.unwrap();
    let status = response.status().as_u16();
    let mut body = response.into_body();
    let mut all = Vec::new();
    while let Some(piece) = body.data().await {
        let piece = piece.unwrap();
        body.flow_control().release_capacity(piece.len()).unwrap();
        all.extend_from_slice(&piece);
    }
    (status, String::from_utf8_lossy(&all).to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn over_http2_a_body_whole_or_still_arriving_arrives_whole() {
    let (app, seen) = upstream(false).await;
    let (http, _proxy) = start(app);
    // All at once.
    let sent = body(40_000);
    let (status, said) = posted_over_http2(http, &[&sent], sent.len()).await;
    assert_eq!((status, said), (200, format!("40000 {}", print(&sent))));
    // A first piece, then the rest a while later.
    let (status, said) = posted_over_http2(http, &[&sent[..1000], &sent[1000..]], sent.len()).await;
    assert_eq!((status, said), (200, format!("40000 {}", print(&sent))));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|s| s.framed == "length"), "{seen:?}");
}

/// An upstream that answers each request with whether its first read of it
/// held all of it, head and body: `whole` or `in pieces`.
async fn upstream_that_counts_reads() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 256 * 1024];
                loop {
                    let mut got = Vec::new();
                    let mut reads = 0;
                    let whole = loop {
                        match conn.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                        reads += 1;
                        let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(&got[..at]).to_ascii_lowercase();
                        let length: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length: "))
                            .map_or(0, |n| n.trim().parse().unwrap());
                        if got.len() >= at + 4 + length {
                            break reads == 1;
                        }
                    };
                    let said = if whole { "whole" } else { "in pieces" };
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{said}",
                        said.len()
                    );
                    if conn.write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn a_whole_body_reaches_the_upstream_with_its_head_in_one_send() {
    // nginx sends a body it has in hand with its head: one send, and one
    // read for the upstream, not two.
    let app = upstream_that_counts_reads().await;
    let (http, _proxy) = start(app);
    let mut conn = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
    let sent = body(16 * 1024);
    let mut said = Vec::new();
    for _ in 0..20 {
        conn.write_all(&post("POST", &sent)).await.unwrap();
        let (status, answer) = answer(&mut conn).await;
        assert!(status.starts_with("HTTP/1.1 200"), "{status}");
        said.push(answer);
    }
    assert!(said.iter().all(|s| s == "whole"), "{said:?}");
}
