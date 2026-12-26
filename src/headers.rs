//! Header changes from the config, prepared once so that applying them to a
//! request or response does no parsing. A value with placeholders is filled
//! in for each request.

use std::borrow::Cow;

use bytes::Bytes;
use http::HeaderValue;
use porten_base::http::{RequestHeader, ResponseHeader};
use porten_base::prelude::*;

use crate::config::{HeaderOp, Template, Values};

#[derive(Clone)]
enum Value {
    Fixed(HeaderValue),
    Made(Template),
}

#[derive(Clone)]
struct Edit {
    /// The name as written in the config, which is how HTTP/1 sends it.
    name: Bytes,
    lowercase: String,
    /// `None` removes the header.
    value: Option<Value>,
    /// It tells clients that HTTP/3 is to be had (`Alt-Svc: h3=...`),
    /// which is left unsaid while it is not: see `response`.
    offers_http3: bool,
}

/// An ordered list of headers to set or remove.
#[derive(Default, Clone)]
pub struct Edits(Vec<Edit>);

/// A value with its placeholders filled in, which has to be one a header can
/// have: a capture of a decoded query parameter may hold a line break. One
/// that comes out empty is no header, as in nginx: a capture of a matcher
/// that did not match leaves out the header, rather than send it empty.
fn made(template: &Template, values: &dyn Values) -> Result<Option<HeaderValue>> {
    let value = template.render(values);
    if value.is_empty() {
        return Ok(None);
    }
    let value = HeaderValue::from_str(&value).or_err(
        HTTPStatus(400),
        "a placeholder's value for the request is not one a header can have",
    )?;
    Ok(Some(value))
}

macro_rules! apply {
    ($edits:expr, $header:expr, $values:expr) => {{
        for edit in &$edits.0 {
            // A proxy that has taken over from another has no HTTP/3 port
            // until that one is done with it. A client told otherwise
            // would try, be refused, and remember that for a day.
            if edit.offers_http3 && crate::takeover::http3_awaited() {
                continue;
            }
            match &edit.value {
                Some(Value::Fixed(value)) => {
                    $header.insert_header(edit.name.clone(), value.clone())?;
                }
                Some(Value::Made(template)) => match made(template, $values)? {
                    Some(value) => {
                        $header.insert_header(edit.name.clone(), value)?;
                    }
                    None => {
                        $header.remove_header(edit.lowercase.as_str());
                    }
                },
                None => {
                    $header.remove_header(edit.lowercase.as_str());
                }
            }
        }
        Ok(())
    }};
}

impl Edits {
    /// The operations in each list, in order. The config has validated them.
    pub fn new(lists: &[&[HeaderOp]]) -> Edits {
        let edits = lists.iter().flat_map(|ops| ops.iter()).map(|op| Edit {
            name: Bytes::copy_from_slice(op.name.as_bytes()),
            lowercase: op.name.to_ascii_lowercase(),
            offers_http3: op.name.eq_ignore_ascii_case("alt-svc")
                && (op.value.as_ref()).is_some_and(|v| v.source().contains("h3=")),
            value: op.value.as_ref().map(|v| match v.fixed() {
                Some(fixed) => Value::Fixed(
                    HeaderValue::from_str(&fixed).expect("the config checks header values"),
                ),
                None => Value::Made(v.clone()),
            }),
        });
        Edits(edits.collect())
    }

    /// Applies them, with the placeholders filled in from `values`.
    pub fn request(&self, header: &mut RequestHeader, values: &dyn Values) -> Result<()> {
        apply!(self, header, values)
    }

    pub fn response(&self, header: &mut ResponseHeader, values: &dyn Values) -> Result<()> {
        apply!(self, header, values)
    }

    /// The same with the placeholders filled in from `values`, for a
    /// response made where the request's facts are no longer at hand.
    pub fn resolved(&self, values: &dyn Values) -> Result<Cow<'_, Edits>> {
        if !(self.0.iter()).any(|edit| matches!(edit.value, Some(Value::Made(_)))) {
            return Ok(Cow::Borrowed(self));
        }
        let mut edits = self.clone();
        for edit in &mut edits.0 {
            if let Some(Value::Made(template)) = &edit.value {
                edit.value = made(template, values)?.map(Value::Fixed);
            }
        }
        Ok(Cow::Owned(edits))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(name: &str, value: Option<&str>) -> HeaderOp {
        HeaderOp {
            name: name.into(),
            value: value.map(Template::text),
        }
    }

    #[test]
    fn sets_replaces_and_removes() {
        let site = [op("X-Frame-Options", Some("DENY")), op("X-Old", Some("1"))];
        let route = [op("x-old", Some("2")), op("Server", None)];
        // The second list is applied after the first, so it wins.
        let edits = Edits::new(&[&site, &route]);

        let mut response = ResponseHeader::build(200, None).unwrap();
        response.insert_header("Server", "upstream").unwrap();
        response.append_header("X-Old", "a").unwrap();
        response.append_header("X-Old", "b").unwrap();
        edits.response(&mut response, &()).unwrap();
        assert_eq!(response.headers.get("x-frame-options").unwrap(), "DENY");
        let old: Vec<_> = response.headers.get_all("x-old").iter().collect();
        assert_eq!(old, ["2"]);
        assert!(response.headers.get("server").is_none());

        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        request.insert_header("Server", "client").unwrap();
        edits.request(&mut request, &()).unwrap();
        assert_eq!(request.headers.get("x-old").unwrap(), "2");
        assert!(request.headers.get("server").is_none());
    }
}

/// Whether a header says who the client is or how it came, which a proxy
/// knows and a client can only claim: `Forwarded`, `X-Real-IP`, and all of
/// the `X-Forwarded-` family, of which this proxy writes three itself. An
/// application that is told so by its proxy believes it.
pub fn is_claim(name: &str) -> bool {
    name.starts_with("x-forwarded-") || name == "forwarded" || name == "x-real-ip"
}

/// Whether `name` is the header `ours` written with an underscore for a
/// hyphen somewhere. To an application that gets its headers the way a CGI
/// script does, as those in PHP, Python and Ruby do, `Client_Cert` and
/// `Client-Cert` are one and the same `HTTP_CLIENT_CERT`, so what holds for
/// a header has to hold for its twins. nginx drops every header with an
/// underscore for this reason, and so does gunicorn.
pub fn is_twin(name: &str, ours: &str) -> bool {
    name.len() == ours.len()
        && name.contains('_')
        && (name.bytes().zip(ours.bytes())).all(|(theirs, ours)| theirs == ours || theirs == b'_')
}

/// Removes from a request what its client may not say: the claims of a
/// proxy, unless it came through one that is trusted, and whatever might be
/// taken for a header that this proxy writes or holds back itself. `kept`
/// are the names of those, besides the claims.
pub fn remove_claims<'a>(
    req: &mut RequestHeader,
    via_trusted: bool,
    kept: impl Iterator<Item = &'a str> + Clone,
) {
    const FRAMING: [&str; 4] = ["content-length", "transfer-encoding", "host", "connection"];
    let ours = |name: &str| {
        let hyphened = name.replace('_', "-");
        // The name itself, where it has an underscore of its own, is the
        // proxy's header and not a twin of it.
        let twin = |ours: &str| name != ours && is_twin(name, ours);
        is_claim(&hyphened) || kept.clone().chain(FRAMING).any(twin)
    };
    let removed: Vec<http::HeaderName> = (req.headers.keys())
        .filter(|name| match name.as_str() {
            name if name.contains('_') => ours(name),
            name => !via_trusted && is_claim(name),
        })
        .cloned()
        .collect();
    for name in removed {
        req.remove_header(&name);
    }
}

#[cfg(test)]
mod claims {
    use super::*;

    #[test]
    fn a_client_does_not_say_what_only_a_proxy_knows() {
        let request = || {
            let mut req = RequestHeader::build("GET", b"/", None).unwrap();
            for name in [
                "X-Forwarded-For",
                "X-Forwarded-Proto",
                "X-Forwarded-Host",
                "X-Forwarded-Port",
                "X-Forwarded-Prefix",
                "X-Forwarded-User",
                "Forwarded",
                "X-Real-IP",
                "X_Forwarded_For",
                "X-Forwarded_Proto",
                "x_real_ip",
                "Client_Cert",
                "Client-Cert",
                "Remote_User",
                "Remote-User",
                "Content_Length",
                "Transfer_Encoding",
                "Cookie",
                "X-Api_Key",
                "User-Agent",
            ] {
                req.append_header(name, "x").unwrap();
            }
            req
        };
        let left = |req: &RequestHeader| {
            let mut names: Vec<_> = req.headers.keys().map(|name| name.to_string()).collect();
            names.sort();
            names.join(" ")
        };
        // From anyone: the claims go, and the twins of what the proxy
        // writes or holds back. A header of the application's own stays,
        // underscore or not.
        let mut req = request();
        remove_claims(&mut req, false, ["client-cert", "remote-user"].into_iter());
        assert_eq!(
            left(&req),
            "client-cert cookie remote-user user-agent x-api_key"
        );
        // From a proxy that is trusted the claims stay, the twins do not.
        let mut req = request();
        remove_claims(&mut req, true, ["client-cert", "remote-user"].into_iter());
        assert_eq!(
            left(&req),
            "client-cert cookie forwarded remote-user user-agent x-api_key x-forwarded-for \
             x-forwarded-host x-forwarded-port x-forwarded-prefix x-forwarded-proto \
             x-forwarded-user x-real-ip"
        );
        assert!(is_twin("client_cert", "client-cert"));
        assert!(!is_twin("client-cert", "client-cert"));
        assert!(!is_twin("client_cer", "client-cert"));
    }

    /// A header the proxy holds stays under its own name, underscore and
    /// all: its twins go.
    #[test]
    fn a_kept_name_with_an_underscore_is_not_its_own_twin() {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        for name in ["x_tenant", "x-tenant", "x_user", "x-user", "other_one"] {
            req.insert_header(name, "v").unwrap();
        }
        remove_claims(&mut req, false, ["x_tenant", "x-user"].into_iter());
        let left: Vec<&str> = req.headers.keys().map(|name| name.as_str()).collect();
        for name in ["x_tenant", "x-tenant", "x-user", "other_one"] {
            assert!(left.contains(&name), "{name}: {left:?}");
        }
        assert!(!left.contains(&"x_user"), "{left:?}");
    }
}
