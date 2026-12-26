//! gRPC calls on their way through the proxy.
//!
//! A gRPC call is a request over HTTP/2 with a body of messages, each with
//! its length before it, answered with a body of the same kind and, after
//! that, with trailers that say how the call went ([the protocol]). To the
//! proxy it is a request like another, passed on over HTTP/2. What is
//! different is here:
//!
//! - **How it went is said after the body**, or, for a call that fails
//!   before it has answered anything, in the headers of an answer without a
//!   body. The HTTP status is 200 either way. So that a failed call is
//!   logged, counted and held against a client like any failed request, the
//!   status of a call is read where it is said and stands for the HTTP
//!   status that [google.rpc.Code] gives it.
//! - **What the proxy answers itself**, it answers a gRPC call in gRPC's
//!   terms, as Envoy does: a client then says "unavailable" where it would
//!   say that it got text where it expected a call's answer. nginx, Traefik
//!   and Caddy answer with the HTTP status alone, which a client reads by
//!   [a table] that has "unknown" for most of them.
//! - **A call may be a stream** with no end, so the size of its body says
//!   nothing: what a route's `max_body` holds a call to is each message.
//!
//! [the protocol]: https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-HTTP2.md
//! [google.rpc.Code]: https://github.com/googleapis/googleapis/blob/master/google/rpc/code.proto
//! [a table]: https://github.com/grpc/grpc/blob/master/doc/http-grpc-status-mapping.md

use porten_base::http::{RequestHeader, ResponseHeader};
use porten_base::proxy::Session;
use porten_base::{Error, Result};

/// Whether a request is a gRPC call: one over HTTP/2 or later whose content
/// is gRPC's. Over HTTP/1.1 there is no such thing, and what browsers
/// speak in its place (`application/grpc-web`) is another protocol.
pub fn call(request: &RequestHeader) -> bool {
    const KIND: &[u8] = b"application/grpc";
    if request.version < http::Version::HTTP_2 {
        return false;
    }
    let Some(kind) = request.headers.get(http::header::CONTENT_TYPE) else {
        return false;
    };
    let kind = kind.as_bytes();
    kind.get(..KIND.len())
        .is_some_and(|kind| kind.eq_ignore_ascii_case(KIND))
        && matches!(kind.get(KIND.len()), None | Some(b'+' | b';'))
}

/// The status of a call that an answer's headers or trailers give.
pub fn status(headers: &http::HeaderMap) -> Option<u32> {
    headers.get("grpc-status")?.to_str().ok()?.parse().ok()
}

/// The gRPC status that says what an HTTP status of the proxy's own says.
/// Where gRPC has a status with that meaning it is that one; for the rest
/// it is what a client would make of the HTTP status.
fn says(status: u16) -> u8 {
    match status {
        // INTERNAL.
        400 => 13,
        // UNAUTHENTICATED.
        401 => 16,
        // PERMISSION_DENIED.
        403 => 7,
        // UNIMPLEMENTED: nothing here answers this call.
        404 => 12,
        // RESOURCE_EXHAUSTED: a message too large, a limit used up.
        413 | 429 => 8,
        // UNAVAILABLE: no upstream, or none that answered.
        502 | 503 => 14,
        // DEADLINE_EXCEEDED.
        504 => 4,
        // UNKNOWN.
        _ => 2,
    }
}

/// The HTTP status that a gRPC status stands for, as google.rpc.Code has
/// it: what a failed call is logged and counted as.
pub fn stands_for(status: u32) -> u16 {
    match status {
        0 => 200,
        // CANCELLED: the client went away.
        1 => 499,
        // INVALID_ARGUMENT, FAILED_PRECONDITION, OUT_OF_RANGE.
        3 | 9 | 11 => 400,
        // DEADLINE_EXCEEDED.
        4 => 504,
        // NOT_FOUND.
        5 => 404,
        // ALREADY_EXISTS, ABORTED.
        6 | 10 => 409,
        // PERMISSION_DENIED.
        7 => 403,
        // RESOURCE_EXHAUSTED.
        8 => 429,
        // UNIMPLEMENTED.
        12 => 501,
        // UNAVAILABLE.
        14 => 503,
        // UNAUTHENTICATED.
        16 => 401,
        // UNKNOWN, INTERNAL, DATA_LOSS, and what is no status at all.
        _ => 500,
    }
}

/// A message as `grpc-message` carries it: what is not printable ASCII, and
/// the percent sign, as a percent sign and two hex digits.
fn message(said: &str) -> String {
    let mut out = String::with_capacity(said.len());
    for byte in said.bytes() {
        match byte {
            b' '..=b'~' if byte != b'%' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Answers a gRPC call with what the proxy would have answered a request
/// with `status`: no body, and the call's status and a word on it in the
/// headers, which end the answer. Returns the status of the call.
pub async fn answer(
    session: &mut Session,
    status: u16,
    headers: &[(&'static str, String)],
    said: &str,
) -> Result<u32> {
    let said = match said.trim() {
        "" => http::StatusCode::from_u16(status)
            .ok()
            .and_then(|status| status.canonical_reason())
            .unwrap_or("Error"),
        said => said,
    };
    let mut header = ResponseHeader::build(200, Some(headers.len() + 4))?;
    header.insert_header("Content-Type", "application/grpc")?;
    header.insert_header("grpc-status", says(status).to_string())?;
    header.insert_header("grpc-message", message(said))?;
    header.insert_header("Cache-Control", "private, no-store")?;
    for (name, value) in headers {
        header.insert_header(*name, value)?;
    }
    session
        .write_response_header(Box::new(header), true)
        .await?;
    session.write_response_body(None, true).await?;
    Ok(u32::from(says(status)))
}

/// Ends a call that had begun to be answered, with the status that says
/// what `status` says: after what it has been sent, as how the call went.
/// Returns the status of the call.
pub async fn end(session: &mut Session, status: u16) -> Result<u32> {
    let said = http::StatusCode::from_u16(status)
        .ok()
        .and_then(|status| status.canonical_reason())
        .unwrap_or("Error");
    let mut trailers = http::HeaderMap::new();
    trailers.insert("grpc-status", u32::from(says(status)).into());
    if let Ok(said) = message(said).parse() {
        trailers.insert("grpc-message", said);
    }
    session
        .as_downstream_mut()
        .write_response_trailers(trailers)
        .await?;
    Ok(u32::from(says(status)))
}

/// Where the body of a call stands in its messages, each of which comes
/// after five bytes: one that says whether it is compressed, and its
/// length in four.
#[derive(Default)]
pub struct Messages {
    before: [u8; 5],
    have: usize,
    /// Bytes of the message under way that are still to come.
    left: u64,
}

impl Messages {
    /// Takes in the next piece of the body. An error when a message begins
    /// in it that is longer than `most`.
    pub fn take(&mut self, mut piece: &[u8], most: u64) -> Result<()> {
        while !piece.is_empty() {
            if self.left > 0 {
                let of_it = self.left.min(piece.len() as u64);
                self.left -= of_it;
                piece = &piece[of_it as usize..];
                continue;
            }
            let more = (self.before.len() - self.have).min(piece.len());
            self.before[self.have..self.have + more].copy_from_slice(&piece[..more]);
            self.have += more;
            piece = &piece[more..];
            if self.have == self.before.len() {
                self.have = 0;
                let [_, length @ ..] = self.before;
                self.left = u64::from(u32::from_be_bytes(length));
                if self.left > most {
                    // The client's doing, and said to be: see where a
                    // request's body is held to its size.
                    return Err(Error::explain(
                        porten_base::ErrorType::HTTPStatus(413),
                        "a message of the call is over the route's max_body",
                    )
                    .into_down());
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(version: http::Version, kind: Option<&str>) -> RequestHeader {
        let mut request = RequestHeader::build("POST", b"/a.B/C", None).unwrap();
        request.set_version(version);
        if let Some(kind) = kind {
            request.insert_header("Content-Type", kind).unwrap();
        }
        request
    }

    #[test]
    fn a_call_is_told_by_its_content_and_its_protocol() {
        let two = http::Version::HTTP_2;
        for kind in [
            "application/grpc",
            "application/grpc+proto",
            "Application/gRPC+json",
            "application/grpc;charset=utf-8",
        ] {
            assert!(call(&request(two, Some(kind))), "{kind}");
            assert!(call(&request(http::Version::HTTP_3, Some(kind))), "{kind}");
            assert!(
                !call(&request(http::Version::HTTP_11, Some(kind))),
                "{kind}"
            );
        }
        for kind in [
            "application/grpc-web",
            "application/grpc-web+proto",
            "application/grpcx",
            "application/json",
            "application/grp",
        ] {
            assert!(!call(&request(two, Some(kind))), "{kind}");
        }
        assert!(!call(&request(two, None)));
    }

    #[test]
    fn a_status_stands_for_one_of_http() {
        // What the proxy says itself is read back as what it meant, where
        // gRPC has a status of that meaning.
        for status in [401, 403, 429, 503, 504] {
            assert_eq!(stands_for(u32::from(says(status))), status);
        }
        assert_eq!(stands_for(0), 200);
        assert_eq!(stands_for(5), 404);
        assert_eq!(stands_for(2), 500);
        assert_eq!(stands_for(99), 500);
        let mut headers = http::HeaderMap::new();
        assert_eq!(status(&headers), None);
        headers.insert("grpc-status", "14".parse().unwrap());
        assert_eq!(status(&headers), Some(14));
        headers.insert("grpc-status", "x".parse().unwrap());
        assert_eq!(status(&headers), None);
    }

    #[test]
    fn a_message_is_written_in_printable_ascii() {
        assert_eq!(message("Too many requests"), "Too many requests");
        assert_eq!(message("100% é\n"), "100%25 %C3%A9%0A");
    }

    #[test]
    fn messages_are_held_to_a_size_one_by_one() {
        let one = |length: u32| {
            let mut all = vec![0u8];
            all.extend_from_slice(&length.to_be_bytes());
            all.extend(std::iter::repeat_n(7u8, length as usize));
            all
        };
        // Many small ones are no large one, however they are cut up.
        let mut body = Vec::new();
        for length in [0, 1, 100, 99, 100, 5, 0, 100] {
            body.extend(one(length));
        }
        for cut in [1, 2, 3, 5, 7, 64, body.len()] {
            let mut messages = Messages::default();
            for piece in body.chunks(cut) {
                assert!(messages.take(piece, 100).is_ok(), "cut into {cut}");
            }
        }
        // One that is too large is refused where its length is read, with
        // none of it taken in.
        let mut body = one(100);
        body.extend(one(101));
        for cut in [1, 4, 5, 6, body.len()] {
            let mut messages = Messages::default();
            let refused = body
                .chunks(cut)
                .position(|piece| messages.take(piece, 100).is_err());
            assert_eq!(refused, Some(109 / cut), "cut into {cut}");
        }
    }
}
