//! HTTP/2 without TLS, from a client that begins with it.
//!
//! Over TLS a client and the proxy agree on HTTP/2 in the handshake.
//! Without TLS there is nothing to agree by: a client that knows the server
//! speaks HTTP/2 begins with it, as a gRPC client does that is given an
//! address without TLS. What tells such a connection from one that speaks
//! HTTP/1.1 is how it begins: every HTTP/2 connection starts with the same
//! 24 bytes ([RFC 9113, 3.4]), which are no request that HTTP/1.1 knows.
//!
//! Pingora has a switch for this (`h2c`), and it cannot be used here. It
//! reads 24 bytes before it looks at any of them, with no limit on the time:
//! a client that sends less, as `GET / HTTP/1.0` with an empty line is,
//! waits there for good. And it asks the stream to do the looking, which
//! the streams this proxy wraps a connection in do not, and then it takes
//! every connection without TLS for HTTP/2.
//!
//! So the bytes are looked at here as they arrive, and no further than
//! they are the same as that beginning: a request over HTTP/1.1 differs in
//! its first or second byte and is given back as it came. A connection that
//! begins as HTTP/2 does is passed on as one that has agreed on HTTP/2,
//! which is what Pingora goes by. Until its first byte it waits like any
//! connection with no request on it, and is closed as one (`idle_timeout`,
//! or when room is needed); a beginning that comes in part has the time a
//! request's head has to become whole.
//!
//! The older way to get there, a request over HTTP/1.1 that asks to go on
//! over HTTP/2 (`Upgrade: h2c`), is not taken: [RFC 9113] has dropped it,
//! and it is how requests have been passed unseen through proxies in front.
//!
//! [RFC 9113, 3.4]: https://www.rfc-editor.org/rfc/rfc9113#section-3.4
//! [RFC 9113]: https://www.rfc-editor.org/rfc/rfc9113#section-3.1

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use porten_base::protocols::l4::stream::Stream as Socket;
use porten_base::protocols::raw_connect::ProxyDigest;
use porten_base::protocols::tls::SslDigest;
use porten_base::protocols::{
    ALPN, GetProxyDigest, GetSocketDigest, GetTimingDigest, Peek, Shutdown, SocketDigest, Ssl,
    Stream, UniqueID, UniqueIDType,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// What every HTTP/2 connection begins with.
const BEGINNING: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Looks at how a connection that has just been accepted begins, where it
/// has no TLS. Gives it back with nothing taken from it: as it was, or,
/// where it begins as HTTP/2 does, as a connection that has agreed on
/// HTTP/2. `None` when it is to be closed.
pub async fn begun(stream: Stream) -> Option<Stream> {
    // One with TLS has said what it speaks, and is no plain socket.
    if !stream.as_any().is::<Socket>() {
        return Some(stream);
    }
    let mut socket = stream.into_any().downcast::<Socket>().ok()?;
    let mut seen = [0u8; BEGINNING.len()];
    let mut have = 0;
    // Until something comes, it is a connection with no request on it.
    let idle = crate::limits::Leave::new(|| false, false);
    tokio::pin!(idle);
    let mut by = None;
    loop {
        let whole = async {
            match &mut by {
                Some(by) => tokio::time::sleep_until(*by).await,
                None => std::future::pending().await,
            }
        };
        let read = tokio::select! {
            biased;
            read = socket.read(&mut seen[have..]) => read.ok()?,
            () = &mut idle, if have == 0 => return None,
            () = whole => return None,
        };
        have += read;
        // It has ended, or goes on as something else: for whoever speaks
        // HTTP/1.1 to make of it what there is.
        if read == 0 || seen[..have] != BEGINNING[..have] {
            socket.rewind(&seen[..have]);
            return Some(socket);
        }
        if have == BEGINNING.len() {
            socket.rewind(&seen);
            return Some(Box::new(Two(socket)));
        }
        by.get_or_insert_with(|| tokio::time::Instant::now() + crate::head::LONGEST);
    }
}

/// A connection without TLS that began as HTTP/2 does. It says that
/// HTTP/2 was agreed on, which over TLS the handshake would have said.
struct Two(Box<Socket>);

impl AsyncRead for Two {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Two {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
}

impl std::fmt::Debug for Two {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

#[async_trait]
impl Shutdown for Two {
    async fn shutdown(&mut self) {
        self.0.shutdown().await;
    }
}

impl UniqueID for Two {
    fn id(&self) -> UniqueIDType {
        self.0.id()
    }
}

impl Ssl for Two {
    fn get_ssl_digest(&self) -> Option<Arc<SslDigest>> {
        None
    }

    fn selected_alpn_proto(&self) -> Option<ALPN> {
        Some(ALPN::H2)
    }
}

impl GetTimingDigest for Two {
    fn get_timing_digest(&self) -> porten_base::protocols::Timings {
        self.0.get_timing_digest()
    }

    fn get_read_pending_time(&self) -> Duration {
        self.0.get_read_pending_time()
    }

    fn get_write_pending_time(&self) -> Duration {
        self.0.get_write_pending_time()
    }
}

impl GetProxyDigest for Two {
    fn get_proxy_digest(&self) -> Option<Arc<ProxyDigest>> {
        self.0.get_proxy_digest()
    }

    fn set_proxy_digest(&mut self, digest: ProxyDigest) {
        self.0.set_proxy_digest(digest);
    }
}

impl GetSocketDigest for Two {
    fn get_socket_digest(&self) -> Option<Arc<SocketDigest>> {
        self.0.get_socket_digest()
    }

    fn set_socket_digest(&mut self, digest: SocketDigest) {
        self.0.set_socket_digest(digest);
    }
}

#[async_trait]
impl Peek for Two {}
