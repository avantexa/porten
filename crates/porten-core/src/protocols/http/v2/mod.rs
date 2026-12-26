// Copyright 2026 Cloudflare, Inc.
// Modifications copyright 2026 the Porten authors: this file is changed from
// Pingora's, see FORK.md at the top of the repository.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! HTTP/2 implementation

use std::time::Duration;

use crate::{Error, ErrorType::*, OrErr, Result};
use porten_timeout::timeout;

use bytes::Bytes;
use h2::SendStream;

pub mod client;
pub mod server;

async fn reserve_and_send(
    writer: &mut SendStream<Bytes>,
    remaining: &mut Bytes,
    end: bool,
) -> Result<()> {
    // reserve remaining bytes then wait
    writer.reserve_capacity(remaining.len());
    let res = std::future::poll_fn(|cx| writer.poll_capacity(cx)).await;

    match res {
        None => Error::e_explain(H2Error, "cannot reserve capacity"),
        Some(ready) => {
            let n = ready.or_err(H2Error, "while waiting for capacity")?;
            let remaining_size = remaining.len();
            let data_to_send = remaining.split_to(std::cmp::min(remaining_size, n));
            writer
                .send_data(data_to_send, remaining.is_empty() && end)
                .or_err(WriteError, "while writing h2 request body")?;
            Ok(())
        }
    }
}

/// A helper function to write the body of h2 streams.
pub async fn write_body(
    writer: &mut SendStream<Bytes>,
    data: Bytes,
    end: bool,
    write_timeout: Option<Duration>,
) -> Result<()> {
    let mut remaining = data;

    // Cannot poll 0 capacity, so send it directly.
    if remaining.is_empty() {
        writer
            .send_data(remaining, end)
            .or_err(WriteError, "while writing h2 request body")?;
        return Ok(());
    }

    loop {
        match write_timeout {
            Some(t) => match timeout(t, reserve_and_send(writer, &mut remaining, end)).await {
                Ok(res) => res?,
                Err(_) => Error::e_explain(
                    WriteTimedout,
                    format!("while writing h2 request body, timeout: {t:?}"),
                )?,
            },
            None => {
                reserve_and_send(writer, &mut remaining, end).await?;
            }
        }
        if remaining.is_empty() {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod test {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::{sync::Arc, time::Duration};

    use bytes::Bytes;
    use futures::SinkExt;
    use h2::frame::*;
    use http::{HeaderMap, Method, Uri};
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::sync::{oneshot, watch};
    use tokio_stream::StreamExt;

    use porten_http::{RequestHeader, ResponseHeader};
    use porten_timeout::sleep;

    use crate::protocols::{
        http::v2::server::{self, handshake, H2Accept, HttpSession},
        Digest,
    };

    #[tokio::test]
    async fn test_client_write_timeout() {
        let mut handles = vec![];

        let (client, mut server) = duplex(65536);

        // Client
        handles.push(tokio::spawn(async move {
            use crate::connectors::http::v2::H2HandshakeSettings;
            let mut settings = H2HandshakeSettings::new();
            settings.max_streams = 500;
            let conn = crate::connectors::http::v2::handshake(Box::new(client), settings)
                .await
                .unwrap();

            let mut h2_stream = conn.spawn_stream().await.unwrap().unwrap();
            h2_stream.write_timeout = Some(Duration::from_millis(100));

            let mut request = RequestHeader::build("GET", b"/", None).unwrap();
            request.insert_header("Host", "one.one.one.one").unwrap();

            h2_stream
                .write_request_header(Box::new(request), false)
                .unwrap();

            h2_stream.read_response_header().await.unwrap();
            assert_eq!(h2_stream.response_header().unwrap().status.as_u16(), 200);

            let err = h2_stream
                .write_request_body(Bytes::from_static(b"client body"), true)
                .await
                .err()
                .unwrap();
            assert_eq!(err.etype(), &porten_error::ErrorType::WriteTimedout);
        }));

        // Server
        handles.push(tokio::spawn(async move {
            // 0. Prepare outbound frames
            let mut outbound: Vec<h2::frame::Frame<Bytes>> = Vec::new();

            let mut settings = Settings::default();

            settings.set_initial_window_size(Some(1));
            settings.set_max_concurrent_streams(Some(1));

            outbound.push(settings.into());
            outbound.push(Settings::ack().into());

            let headers = HeaderMap::new();

            outbound.push(
                Headers::new(1.into(), Pseudo::response(http::StatusCode::OK), headers).into(),
            );

            outbound.push(WindowUpdate::new(1.into(), 10000).into());

            // 1. Read preface from the client
            server.read_exact(&mut [0u8; 24]).await.unwrap();

            let mut server: h2::Codec<DuplexStream, Bytes> = h2::Codec::new(server);

            // 2. Drain client's frames
            for _ in 0..3 {
                _ = server.next().await.unwrap();
            }

            // 3. Send frames
            for (i, frame) in outbound.into_iter().enumerate() {
                if i == 3 {
                    // Delay WindowUpdate to trigger client side write timeout on capacity await
                    sleep(Duration::from_millis(200)).await;
                }
                _ = server.send(frame).await;
            }
        }));

        for handle in handles {
            // ensure no panics
            assert!(handle.await.is_ok());
        }
    }

    #[tokio::test]
    async fn test_server_write_timeout() {
        let mut handles = vec![];

        let (mut client, server) = duplex(65536);

        // Client
        handles.push(tokio::spawn(async move {
            // 0. Prepare outbound frames
            let mut outbound: Vec<h2::frame::Frame<Bytes>> = Vec::new();

            let mut settings = Settings::default();

            settings.set_initial_window_size(Some(1));
            settings.set_max_concurrent_streams(Some(1));
            outbound.push(settings.into());

            outbound.push(Settings::ack().into());

            let mut headers = Headers::new(
                1.into(),
                Pseudo::request(
                    Method::GET,
                    Uri::from_static("https://one.one.one.one"),
                    None,
                ),
                HeaderMap::new(),
            );
            headers.set_end_headers();
            outbound.push(headers.into());

            outbound.push(WindowUpdate::new(1.into(), 10000).into());

            // 1. Write h2 preface
            client
                .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .await
                .unwrap();

            // 2. Send frames
            let mut client: h2::Codec<DuplexStream, Bytes> = h2::Codec::new(client);

            for (i, frame) in outbound.into_iter().enumerate() {
                if i == 3 {
                    // Delay WindowUpdate to trigger server side write timeout on capacity await
                    sleep(Duration::from_millis(200)).await;
                }
                _ = client.send(frame).await;
            }

            // 3. Drain server's frames
            for _ in 0..3 {
                _ = client.next().await.unwrap();
            }
        }));

        // Server
        let mut connection = handshake(Box::new(server), None).await.unwrap();
        let digest = Arc::new(Digest::default());
        while let Some(accepted) = HttpSession::from_h2_conn(&mut connection, digest.clone())
            .await
            .unwrap()
        {
            let H2Accept::Session(mut h2_stream) = accepted else {
                continue;
            };
            handles.push(tokio::spawn(async move {
                h2_stream.set_write_timeout(Some(Duration::from_millis(100)));
                let req = h2_stream.req_header();
                assert_eq!(req.method, Method::GET);

                let response_header = Box::new(ResponseHeader::build(200, None).unwrap());
                assert!(h2_stream
                    .write_response_header(response_header.clone(), false)
                    .is_ok());

                let err = h2_stream
                    .write_body(Bytes::from_static(b"server body"), true)
                    .await
                    .err()
                    .unwrap();
                assert_eq!(err.etype(), &porten_error::ErrorType::WriteTimedout);
            }));
        }

        for handle in handles {
            // ensure no panics
            assert!(handle.await.is_ok());
        }
    }

    #[tokio::test]
    async fn test_graceful_shutdown_processes_inflight_stream() {
        // HEADERS arrive on the server after the shutdown signal
        // fires, but before the client has observed GOAWAY.
        let (mut client, server) = duplex(65536);
        // Use channels for deterministic timing.
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (write_headers_tx, write_headers_rx) = oneshot::channel::<()>();

        let client_handle = tokio::spawn(async move {
            client
                .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .await
                .unwrap();
            let mut codec: h2::Codec<DuplexStream, Bytes> = h2::Codec::new(client);
            codec.send(Settings::default().into()).await.unwrap();
            codec.send(Settings::ack().into()).await.unwrap();

            // Wait until the test has triggered shutdown on the server before
            // sending HEADERS. See the function-level comment for why.
            write_headers_rx.await.unwrap();

            let mut headers = Headers::new(
                1.into(),
                Pseudo::request(
                    Method::GET,
                    Uri::from_static("https://one.one.one.one/"),
                    None,
                ),
                HeaderMap::new(),
            );
            headers.set_end_headers();
            headers.set_end_stream();
            codec.send(headers.into()).await.unwrap();

            let mut saw_response = false;
            let mut saw_goaway = false;
            let _ = porten_timeout::timeout(Duration::from_secs(5), async {
                while let Some(frame) = codec.next().await {
                    match frame.unwrap() {
                        h2::frame::Frame::Headers(_) => {
                            saw_response = true;
                        }
                        h2::frame::Frame::GoAway(_) => {
                            saw_goaway = true;
                        }
                        _ => {}
                    }
                    if saw_response && saw_goaway {
                        break;
                    }
                }
            })
            .await;

            assert!(saw_response, "expected response for stream 1");
            assert!(saw_goaway, "expected at least one GOAWAY frame");
        });

        let connection = handshake(Box::new(server), None).await.unwrap();
        let digest = Arc::new(Digest::default());

        let trigger = tokio::spawn(async move {
            sleep(Duration::from_millis(50)).await;
            shutdown_tx.send(true).unwrap();
            // Wait long enough that the server task is guaranteed to have
            // observed the shutdown signal and committed to its post-shutdown
            // path before putting anything on the wire.
            sleep(Duration::from_millis(50)).await;
            write_headers_tx.send(()).unwrap();
        });

        let mut session_handles = vec![];
        server::accept_downstream_sessions(
            connection,
            digest,
            shutdown_rx,
            None,
            |mut session, _guard| {
                session_handles.push(tokio::spawn(async move {
                    let req = session.req_header();
                    assert_eq!(req.method, Method::GET);
                    let resp = Box::new(ResponseHeader::build(200, None).unwrap());
                    session.write_response_header(resp, true).unwrap();
                }));
            },
        )
        .await;

        trigger.await.unwrap();
        assert_eq!(
            session_handles.len(),
            1,
            "expected stream 1 to be surfaced after shutdown_initiated"
        );
        for h in session_handles {
            h.await.unwrap();
        }
        client_handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_graceful_shutdown_processes_post_goaway_stream() {
        // Client opens stream 1 after it has observed the
        // server's GOAWAY frame. Stream 1 is below the GOAWAY(MAX)
        // last_stream_id, so per RFC 9113 §6.8 the server must still process
        // it.
        let (mut client, server) = duplex(65536);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let client_handle = tokio::spawn(async move {
            client
                .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .await
                .unwrap();
            let mut codec: h2::Codec<DuplexStream, Bytes> = h2::Codec::new(client);
            codec.send(Settings::default().into()).await.unwrap();
            codec.send(Settings::ack().into()).await.unwrap();

            // Block until the server's GOAWAY is observed. HEADERS for
            // stream 1 are sent strictly after this point.
            let mut saw_goaway_before_headers = false;
            while let Some(frame) = codec.next().await {
                if matches!(frame.unwrap(), h2::frame::Frame::GoAway(_)) {
                    saw_goaway_before_headers = true;
                    break;
                }
            }
            assert!(
                saw_goaway_before_headers,
                "expected GOAWAY before sending HEADERS for stream 1"
            );

            let mut headers = Headers::new(
                1.into(),
                Pseudo::request(
                    Method::GET,
                    Uri::from_static("https://one.one.one.one/"),
                    None,
                ),
                HeaderMap::new(),
            );
            headers.set_end_headers();
            headers.set_end_stream();
            codec.send(headers.into()).await.unwrap();

            let mut saw_response_for_stream_1 = false;
            let _ = porten_timeout::timeout(Duration::from_secs(5), async {
                while let Some(frame) = codec.next().await {
                    if let Ok(h2::frame::Frame::Headers(h)) = frame {
                        if h.stream_id() == 1u32 {
                            saw_response_for_stream_1 = true;
                            break;
                        }
                    }
                }
            })
            .await;
            assert!(
                saw_response_for_stream_1,
                "expected response on stream 1 after GOAWAY",
            );
        });

        let connection = handshake(Box::new(server), None).await.unwrap();
        let digest = Arc::new(Digest::default());

        let trigger = tokio::spawn(async move {
            sleep(Duration::from_millis(50)).await;
            shutdown_tx.send(true).unwrap();
        });

        let mut session_handles = vec![];
        server::accept_downstream_sessions(
            connection,
            digest,
            shutdown_rx,
            None,
            |mut session, _guard| {
                session_handles.push(tokio::spawn(async move {
                    let resp = Box::new(ResponseHeader::build(200, None).unwrap());
                    session.write_response_header(resp, true).unwrap();
                }));
            },
        )
        .await;

        trigger.await.unwrap();
        assert_eq!(
            session_handles.len(),
            1,
            "expected exactly one stream surfaced after GOAWAY"
        );
        for h in session_handles {
            h.await.unwrap();
        }
        client_handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_graceful_shutdown_idle_connection_exits_promptly() {
        let (mut client, server) = duplex(65536);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let client_handle = tokio::spawn(async move {
            client
                .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .await
                .unwrap();
            let mut codec: h2::Codec<DuplexStream, Bytes> = h2::Codec::new(client);
            codec.send(Settings::default().into()).await.unwrap();
            codec.send(Settings::ack().into()).await.unwrap();

            // Wait for the server's GOAWAY, then drop the codec to close the
            // connection so the accept loop can exit.
            let mut saw_goaway = false;
            let _ = porten_timeout::timeout(Duration::from_secs(3), async {
                while let Some(frame) = codec.next().await {
                    if matches!(frame.unwrap(), h2::frame::Frame::GoAway(_)) {
                        saw_goaway = true;
                        break;
                    }
                }
            })
            .await;
            assert!(saw_goaway, "expected GOAWAY");
        });

        let connection = handshake(Box::new(server), None).await.unwrap();
        let digest = Arc::new(Digest::default());

        let trigger = tokio::spawn(async move {
            sleep(Duration::from_millis(20)).await;
            shutdown_tx.send(true).unwrap();
        });

        let result = porten_timeout::timeout(
            Duration::from_secs(2),
            server::accept_downstream_sessions(
                connection,
                digest,
                shutdown_rx,
                None,
                |_session, _guard| {
                    panic!("did not expect any sessions on an idle connection");
                },
            ),
        )
        .await;
        assert!(result.is_ok(), "accept loop hung after shutdown");

        trigger.await.unwrap();
        client_handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_h2_idle_timeout_closes_idle_connection() {
        let (mut client, server) = duplex(65536);
        // Keep the sender alive so `shutdown.changed()` stays pending — the only
        // thing that should end the accept loop is the idle timeout.
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        let client_handle = tokio::spawn(async move {
            client
                .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .await
                .unwrap();
            let mut codec: h2::Codec<DuplexStream, Bytes> = h2::Codec::new(client);
            codec.send(Settings::default().into()).await.unwrap();
            codec.send(Settings::ack().into()).await.unwrap();
            // Open no streams; stay connected and drain frames until the server
            // drops the connection on idle timeout (codec returns None on EOF).
            while let Some(frame) = codec.next().await {
                let _ = frame;
            }
        });

        let connection = handshake(Box::new(server), None).await.unwrap();
        let digest = Arc::new(Digest::default());

        // No shutdown is signaled and no stream is opened; a short idle timeout
        // must make the accept loop return on its own.
        let result = porten_timeout::timeout(
            Duration::from_secs(2),
            server::accept_downstream_sessions(
                connection,
                digest,
                shutdown_rx,
                Some(Duration::from_millis(100)),
                |_session, _guard| panic!("did not expect any sessions on an idle connection"),
            ),
        )
        .await;
        assert!(result.is_ok(), "idle timeout did not close the connection");

        client_handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_h2_idle_timeout_starts_after_active_stream_finishes() {
        let (mut client, server) = duplex(65536);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        let client_handle = tokio::spawn(async move {
            client
                .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .await
                .unwrap();
            let mut codec: h2::Codec<DuplexStream, Bytes> = h2::Codec::new(client);
            codec.send(Settings::default().into()).await.unwrap();
            codec.send(Settings::ack().into()).await.unwrap();

            let mut headers = Headers::new(
                1.into(),
                Pseudo::request(
                    Method::GET,
                    Uri::from_static("https://one.one.one.one/"),
                    None,
                ),
                HeaderMap::new(),
            );
            headers.set_end_headers();
            headers.set_end_stream();
            codec.send(headers.into()).await.unwrap();

            while let Some(frame) = codec.next().await {
                let _ = frame;
            }
        });

        let connection = handshake(Box::new(server), None).await.unwrap();
        let digest = Arc::new(Digest::default());
        let (guard_tx, guard_rx) = oneshot::channel();
        let mut guard_tx = Some(guard_tx);
        let idle_timeout = Duration::from_millis(500);

        let accept_handle = tokio::spawn(server::accept_downstream_sessions(
            connection,
            digest,
            shutdown_rx,
            Some(idle_timeout),
            move |session, guard| {
                let sent = guard_tx
                    .take()
                    .expect("only one session should be accepted")
                    .send((session, guard));
                assert!(sent.is_ok(), "test must receive the active session");
            },
        ));

        let active_session = porten_timeout::timeout(Duration::from_secs(1), guard_rx)
            .await
            .expect("session was not accepted")
            .expect("accept loop dropped the active session");

        sleep(idle_timeout + Duration::from_millis(100)).await;
        assert!(
            !accept_handle.is_finished(),
            "active session must prevent the idle timeout"
        );

        drop(active_session);
        sleep(Duration::from_millis(100)).await;
        assert!(
            !accept_handle.is_finished(),
            "a full idle period must elapse after the session finishes"
        );

        porten_timeout::timeout(Duration::from_secs(1), accept_handle)
            .await
            .expect("idle timeout did not close the connection")
            .expect("accept loop panicked");
        client_handle.await.unwrap();
    }

    /// Porten: a connection with nothing in flight goes when it is asked to, so that there
    /// is room for another: told with no error and up to which stream it was served, and
    /// closed. One with a request in flight is not asked.
    #[tokio::test]
    async fn test_h2_idle_connection_goes_when_asked_to() {
        use std::sync::atomic::AtomicBool;
        static GO: tokio::sync::Notify = tokio::sync::Notify::const_new();
        // Whether an idle connection waits to be asked, and whether it had been
        // asked anything when it began to.
        static WAITS: AtomicBool = AtomicBool::new(false);
        static KEPT: AtomicBool = AtomicBool::new(false);
        fn asked_to_go(
            kept: bool,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
            Box::pin(async move {
                KEPT.store(kept, Ordering::Relaxed);
                WAITS.store(true, Ordering::Relaxed);
                GO.notified().await;
            })
        }

        let (mut client, server) = duplex(65536);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let client_handle = tokio::spawn(async move {
            client
                .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .await
                .unwrap();
            let mut codec: h2::Codec<DuplexStream, Bytes> = h2::Codec::new(client);
            codec.send(Settings::default().into()).await.unwrap();
            codec.send(Settings::ack().into()).await.unwrap();
            let (headers, _) = asked(1);
            codec.send(headers.into()).await.unwrap();
            // What it is told, and whether the connection was closed after it.
            let mut told = None;
            while let Some(frame) = codec.next().await {
                if let Ok(h2::frame::Frame::GoAway(frame)) = frame {
                    told = Some((frame.reason(), u32::from(frame.last_stream_id())));
                }
            }
            told
        });

        let connection = handshake(Box::new(server), None).await.unwrap();
        let digest = Arc::new(Digest::default());
        let (guard_tx, guard_rx) = oneshot::channel();
        let mut guard_tx = Some(guard_tx);
        let accept_handle = tokio::spawn(server::accept_downstream_sessions_or_go(
            connection,
            digest,
            shutdown_rx,
            None,
            Some(asked_to_go),
            move |session, guard| {
                let sent = guard_tx.take().expect("one session").send((session, guard));
                assert!(sent.is_ok(), "test must receive the active session");
            },
        ));
        let active_session = porten_timeout::timeout(Duration::from_secs(1), guard_rx)
            .await
            .expect("session was not accepted")
            .expect("accept loop dropped the active session");

        // With a request in flight nothing waits to be asked, and one that is asked for
        // another connection's sake is not this one.
        sleep(Duration::from_millis(100)).await;
        assert!(
            !WAITS.load(Ordering::Relaxed),
            "asked with a request in flight"
        );
        assert!(!accept_handle.is_finished());

        // Idle, it waits, as one that was asked something: and goes when told to.
        drop(active_session);
        sleep(Duration::from_millis(100)).await;
        assert!(
            WAITS.load(Ordering::Relaxed),
            "an idle connection does not wait"
        );
        assert!(KEPT.load(Ordering::Relaxed), "it was asked something");
        assert!(!accept_handle.is_finished(), "it left without being asked");
        GO.notify_one();
        porten_timeout::timeout(Duration::from_secs(3), accept_handle)
            .await
            .expect("the connection was not closed")
            .expect("accept loop panicked");
        let told = porten_timeout::timeout(Duration::from_secs(3), client_handle)
            .await
            .expect("the client was not left")
            .unwrap();
        assert_eq!(told, Some((h2::Reason::NO_ERROR, 1)));
    }

    /// Porten: when the task of a request is over, what it answered may still be on its
    /// way to a slow client, which h2 has. Such a connection is not idle: asked to go, it
    /// stays, and the client gets all of the answer. It goes when asked after that. One
    /// whose client takes nothing of the answer stays for so long, and goes when it is
    /// asked after that.
    #[tokio::test]
    async fn test_h2_connection_with_an_answer_on_its_way_is_not_asked_to_go() {
        answer_on_its_way(true).await;
        answer_on_its_way(false).await;
    }

    /// With a client that reads what it is answered once it has been asked to go, or
    /// one that never does.
    async fn answer_on_its_way(reads: bool) {
        use std::sync::atomic::AtomicUsize;
        static GO: tokio::sync::Notify = tokio::sync::Notify::const_new();
        static READ: tokio::sync::Notify = tokio::sync::Notify::const_new();
        // How often an idle connection began to wait to be asked.
        static WAITS: AtomicUsize = AtomicUsize::new(0);
        fn asked_to_go(_: bool) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
            Box::pin(async move {
                WAITS.fetch_add(1, Ordering::Relaxed);
                GO.notified().await;
            })
        }
        const BODY: usize = 200 * 1024;

        // What is between them holds little: most of the answer waits in h2.
        let (mut client, server) = duplex(1024);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (read_tx, read_rx) = oneshot::channel();
        let client_handle = tokio::spawn(async move {
            client
                .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .await
                .unwrap();
            let mut codec: h2::Codec<DuplexStream, Bytes> = h2::Codec::new(client);
            // It may be sent all of the answer at once, and reads none of it yet.
            let mut settings = Settings::default();
            settings.set_initial_window_size(Some(1 << 20));
            codec.send(settings.into()).await.unwrap();
            codec.send(Settings::ack().into()).await.unwrap();
            let window = WindowUpdate::new(0.into(), 1 << 20);
            codec.send(window.into()).await.unwrap();
            let (headers, _) = asked(1);
            codec.send(headers.into()).await.unwrap();
            READ.notified().await;
            // How much of the answer came, and whether its end did. It takes no
            // notice of anything else it is told.
            let (mut came, mut ended, mut read_tx) = (0, false, Some(read_tx));
            while let Some(frame) = codec.next().await {
                if let Ok(h2::frame::Frame::Data(data)) = frame {
                    came += data.payload().len();
                    ended |= data.is_end_stream();
                }
                if ended {
                    if let Some(read_tx) = read_tx.take() {
                        let _ = read_tx.send(());
                    }
                }
            }
            (came, ended)
        });

        let connection = handshake(Box::new(server), None).await.unwrap();
        let digest = Arc::new(Digest::default());
        let (guard_tx, guard_rx) = oneshot::channel();
        let mut guard_tx = Some(guard_tx);
        let accept_handle = tokio::spawn(server::accept_downstream_sessions_or_go(
            connection,
            digest,
            shutdown_rx,
            None,
            Some(asked_to_go),
            move |session, guard| {
                let sent = guard_tx.take().expect("one session").send((session, guard));
                assert!(sent.is_ok(), "test must receive the active session");
            },
        ));
        let (mut session, guard) = porten_timeout::timeout(Duration::from_secs(1), guard_rx)
            .await
            .expect("session was not accepted")
            .expect("accept loop dropped the active session");

        // The request is answered, and its task is over.
        let header = Box::new(ResponseHeader::build(200, None).unwrap());
        session.write_response_header(header, false).unwrap();
        let body = Bytes::from(vec![b'x'; BODY]);
        porten_timeout::timeout(Duration::from_secs(3), session.write_body(body, true))
            .await
            .expect("the answer was not taken")
            .unwrap();
        drop((session, guard));
        sleep(Duration::from_millis(100)).await;
        let waits = WAITS.load(Ordering::Relaxed);
        assert!(waits >= 1, "it does not wait");

        // Asked to go, it stays: and is asked anew from then.
        GO.notify_one();
        sleep(Duration::from_millis(300)).await;
        assert!(
            !accept_handle.is_finished(),
            "it went with an answer on its way"
        );
        assert_eq!(WAITS.load(Ordering::Relaxed), waits + 1);

        if reads {
            // The client reads, and has all of it.
            READ.notify_one();
            porten_timeout::timeout(Duration::from_secs(3), read_rx)
                .await
                .expect("the answer did not come")
                .unwrap();
            sleep(Duration::from_millis(100)).await;
            assert!(!accept_handle.is_finished(), "it left without being asked");
        } else {
            // It takes nothing. Asked again within the time it has for that, it
            // stays; asked after, it goes.
            GO.notify_one();
            sleep(Duration::from_millis(300)).await;
            assert!(!accept_handle.is_finished(), "it was not given the time");
            assert_eq!(WAITS.load(Ordering::Relaxed), waits + 2, "it is closing");
            sleep(Duration::from_millis(600)).await;
        }
        GO.notify_one();
        porten_timeout::timeout(Duration::from_secs(3), accept_handle)
            .await
            .expect("the connection was not closed")
            .expect("accept loop panicked");
        if !reads {
            READ.notify_one();
        }
        let read = porten_timeout::timeout(Duration::from_secs(3), client_handle)
            .await
            .expect("the client was not left")
            .unwrap();
        match reads {
            true => assert_eq!(read, (BODY, true)),
            false => assert!(read.0 < BODY && !read.1, "{read:?}"),
        }
    }

    /// A GET that ends its stream, and the frame that takes it back.
    fn asked(stream: u32) -> (Headers, h2::frame::Reset) {
        let mut headers = Headers::new(
            stream.into(),
            Pseudo::request(
                Method::GET,
                Uri::from_static("https://one.one.one.one/"),
                None,
            ),
            HeaderMap::new(),
        );
        headers.set_end_headers();
        headers.set_end_stream();
        let reset = h2::frame::Reset::new(stream.into(), h2::Reason::CANCEL);
        (headers, reset)
    }

    // Porten: a stream that its client resets no longer counts as open in h2, and the task
    // that serves it goes on. No more tasks than the connection may have streams all the same.
    #[tokio::test]
    async fn test_h2_sessions_in_flight_are_bounded_though_their_streams_are_reset() {
        let (mut client, server) = duplex(1 << 20);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        let client_handle = tokio::spawn(async move {
            client
                .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .await
                .unwrap();
            let mut codec: h2::Codec<DuplexStream, Bytes> = h2::Codec::new(client);
            codec.send(Settings::default().into()).await.unwrap();
            codec.send(Settings::ack().into()).await.unwrap();
            // Ten at a time, each taken back once the server has it in hand.
            'all: for round in 0..30u32 {
                for n in 0..10 {
                    let (headers, _) = asked(2 * (round * 10 + n) + 1);
                    if codec.send(headers.into()).await.is_err() {
                        break 'all;
                    }
                }
                sleep(Duration::from_millis(20)).await;
                for n in 0..10 {
                    let (_, reset) = asked(2 * (round * 10 + n) + 1);
                    if codec.send(reset.into()).await.is_err() {
                        break 'all;
                    }
                }
            }
            while let Some(frame) = codec.next().await {
                let _ = frame;
            }
        });

        let connection = handshake(Box::new(server), None).await.unwrap();
        let most = connection.max_concurrent_recv_streams();
        assert_eq!(most, 100);
        let digest = Arc::new(Digest::default());
        // What was given out to be served, and never is: nothing ends.
        let held = Arc::new(std::sync::Mutex::new(Vec::new()));
        let given = held.clone();
        let accepting = porten_timeout::timeout(
            Duration::from_secs(3),
            server::accept_downstream_sessions(
                connection,
                digest,
                shutdown_rx,
                None,
                move |session, guard| given.lock().unwrap().push((session, guard)),
            ),
        );
        // It ends when h2 has had enough of resets it is not asked for, or not at all.
        let _ = accepting.await;
        // As many as may be, and no more of the 300. On a machine too busy to take them
        // as they come, some are reset before they are taken, and there are fewer.
        let held_now = held.lock().unwrap().len();
        assert!(held_now > 0 && held_now <= most, "{held_now} in flight");
        held.lock().unwrap().clear();
        client_handle.await.unwrap();
    }

    // Porten: requests taken back as they are made are not served, and when they are half
    // of all that a connection asked, it is told to calm down and closed.
    #[tokio::test]
    async fn test_h2_requests_taken_back_as_they_are_made_end_the_connection() {
        let (mut client, server) = duplex(1 << 20);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        let client_handle = tokio::spawn(async move {
            client
                .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .await
                .unwrap();
            let codec: h2::Codec<DuplexStream, Bytes> = h2::Codec::new(client);
            let (mut to, mut from) = futures::StreamExt::split(codec);
            let sending = async move {
                to.send(Settings::default().into()).await.unwrap();
                to.send(Settings::ack().into()).await.unwrap();
                let mut sent = 0u32;
                // Ten at a time, so that none waits long enough to meet h2's own limit.
                while sent < 2000 {
                    for _ in 0..10 {
                        let (headers, reset) = asked(2 * sent + 1);
                        if to.feed(headers.into()).await.is_err()
                            || to.feed(reset.into()).await.is_err()
                        {
                            return sent;
                        }
                        sent += 1;
                    }
                    if to.flush().await.is_err() {
                        return sent;
                    }
                    sleep(Duration::from_millis(2)).await;
                }
                sent
            };
            let reading = async move {
                while let Some(frame) = from.next().await {
                    if let Ok(h2::frame::Frame::GoAway(told)) = frame {
                        return Some(told.reason());
                    }
                }
                None
            };
            tokio::pin!(sending);
            tokio::select! {
                sent = &mut sending => (sent, None),
                told = reading => (0, told),
            }
        });

        let connection = handshake(Box::new(server), None).await.unwrap();
        let digest = Arc::new(Digest::default());
        let served = Arc::new(AtomicUsize::new(0));
        let counted = served.clone();
        let accepting = porten_timeout::timeout(
            Duration::from_secs(5),
            server::accept_downstream_sessions(
                connection,
                digest,
                shutdown_rx,
                None,
                move |_session, _guard| {
                    counted.fetch_add(1, Ordering::Relaxed);
                },
            ),
        );
        assert!(accepting.await.is_ok(), "the connection was not closed");
        let (sent, told) = client_handle.await.unwrap();
        assert_eq!(told, Some(h2::Reason::ENHANCE_YOUR_CALM), "{sent} sent");
        // A few may be taken before their reset is read; the rest never are.
        let served = served.load(Ordering::Relaxed);
        assert!(served < 50, "{served} were served");
    }

    #[tokio::test]
    async fn test_graceful_shutdown_refuses_stream_above_last_stream_id() {
        // After the server commits to a final last_stream_id and emits the
        // closing GOAWAY, any stream the client tries to open above that id
        // must be refused. The accept loop must not surface it and must exit
        // cleanly via the `Ok(None)` arm of `from_h2_conn`.
        let (mut client, server) = duplex(65536);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let client_handle = tokio::spawn(async move {
            client
                .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .await
                .unwrap();
            let mut codec: h2::Codec<DuplexStream, Bytes> = h2::Codec::new(client);
            codec.send(Settings::default().into()).await.unwrap();
            codec.send(Settings::ack().into()).await.unwrap();

            // Open stream 1 so the server will commit last_stream_id >= 1
            // when it eventually emits its closing GOAWAY.
            let mut headers = Headers::new(
                1.into(),
                Pseudo::request(
                    Method::GET,
                    Uri::from_static("https://one.one.one.one"),
                    None,
                ),
                HeaderMap::new(),
            );
            headers.set_end_headers();
            headers.set_end_stream();
            codec.send(headers.into()).await.unwrap();

            // Drain frames from the server. Break once we've seen the
            // response and at least one GOAWAY so the test doesn't race
            // its own outer timeout while waiting on a quiet codec.
            let mut saw_response = false;
            let mut saw_goaway = false;
            let _ = porten_timeout::timeout(Duration::from_secs(3), async {
                while let Some(frame) = codec.next().await {
                    match frame {
                        Ok(h2::frame::Frame::Headers(h)) if h.stream_id() == 1 => {
                            saw_response = true;
                        }
                        Ok(h2::frame::Frame::GoAway(_)) => {
                            saw_goaway = true;
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                    if saw_response && saw_goaway {
                        break;
                    }
                }
            })
            .await;
            assert!(saw_response, "expected response for stream 1");
            assert!(saw_goaway, "expected at least one GOAWAY frame");

            // Try to open stream 3 (above last_stream_id). The send may
            // succeed locally (duplex buffer) or fail (peer half closed);
            // either way the server-side codec must not surface the stream.
            let mut headers = Headers::new(
                3.into(),
                Pseudo::request(
                    Method::GET,
                    Uri::from_static("https://one.one.one.one"),
                    None,
                ),
                HeaderMap::new(),
            );
            headers.set_end_headers();
            headers.set_end_stream();
            let _ = codec.send(headers.into()).await;
        });

        let connection = handshake(Box::new(server), None).await.unwrap();
        let digest = Arc::new(Digest::default());

        let trigger = tokio::spawn(async move {
            sleep(Duration::from_millis(50)).await;
            shutdown_tx.send(true).unwrap();
        });

        let mut session_handles = vec![];
        let result = porten_timeout::timeout(
            Duration::from_secs(5),
            server::accept_downstream_sessions(
                connection,
                digest,
                shutdown_rx,
                None,
                |mut session, _guard| {
                    session_handles.push(tokio::spawn(async move {
                        let resp = Box::new(ResponseHeader::build(200, None).unwrap());
                        session.write_response_header(resp, true).unwrap();
                    }));
                },
            ),
        )
        .await;
        assert!(result.is_ok(), "accept loop hung after shutdown");
        assert_eq!(
            session_handles.len(),
            1,
            "only stream 1 may be surfaced; streams above last_stream_id must be refused"
        );

        trigger.await.unwrap();
        for h in session_handles {
            h.await.unwrap();
        }
        client_handle.await.unwrap();
    }
}
