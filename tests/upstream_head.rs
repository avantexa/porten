//! The head of an upstream's answer is read strictly: a space between a
//! header's name and its colon, and a header folded over lines, make the
//! answer a bad one, as other proxies have it.

mod common;

use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// An upstream that gives every request the answer given, and closes.
async fn upstream(answer: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while !got.ends_with(b"\r\n\r\n") {
                    match tokio::time::timeout(Duration::from_secs(10), conn.read(&mut buf)).await {
                        Ok(Ok(n)) if n > 0 => got.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                let _ = conn.write_all(answer).await;
            });
        }
    });
    port
}

async fn status_through_the_proxy(answer: &'static [u8]) -> u16 {
    let app = upstream(answer).await;
    let http = free_port();
    let _proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {http}\n grace_period 1\n}}\n\
             http://a.test {{\n reverse_proxy :{app}\n}}\n"
        ),
        http,
    );
    get(http, "a.test", "/").await.status
}

#[tokio::test]
async fn an_answer_with_a_well_formed_head_is_passed_on() {
    let status = status_through_the_proxy(
        b"HTTP/1.1 200 OK\r\nX-Kind: plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    )
    .await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn a_space_before_a_headers_colon_makes_the_answer_a_bad_one() {
    let status = status_through_the_proxy(
        b"HTTP/1.1 200 OK\r\nContent-Length : 2\r\nConnection: close\r\n\r\nok",
    )
    .await;
    assert_eq!(status, 502);
}

#[tokio::test]
async fn a_header_folded_over_lines_makes_the_answer_a_bad_one() {
    let status = status_through_the_proxy(
        b"HTTP/1.1 200 OK\r\nX-Kind: folded\r\n Content-Length: 9\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    )
    .await;
    assert_eq!(status, 502);
}
