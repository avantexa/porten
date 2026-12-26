//! What a custom build can add to the proxy: site directives that see
//! every request, and DNS providers for certificates.
//!
//! A custom build is a small program that names its additions and then
//! starts the proxy:
//!
//! ```no_run
//! use std::sync::Arc;
//! use porten::plugin::{self, Action, Directive, Handler, Request, async_trait};
//!
//! struct Hello(String);
//!
//! #[async_trait]
//! impl Handler for Hello {
//!     async fn request(&self, request: &mut Request<'_>) -> Action {
//!         let _ = request.set_response_header("X-Hello", &self.0);
//!         Action::Continue
//!     }
//! }
//!
//! fn main() -> std::process::ExitCode {
//!     plugin::directive("hello", |d: &Directive| match d.args.as_slice() {
//!         [name] => Ok(Arc::new(Hello(name.clone())) as Arc<dyn Handler>),
//!         _ => Err("usage: hello <name>".to_string()),
//!     });
//!     porten::main()
//! }
//! ```
//!
//! Everything must be registered before `porten::main()` is called.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, RwLock};

use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use porten_base::http::{RequestHeader, ResponseHeader};
use porten_base::modules::http::{HttpModule, HttpModuleBuilder, Module};

pub use async_trait::async_trait;
pub use bytes::Bytes;

/// Site directives that are part of the proxy; a plugin cannot take their
/// names.
const BUILT_IN: [&str; 20] = [
    "reverse_proxy",
    "cache",
    "file_server",
    "php_fastcgi",
    "redirect",
    "rewrite",
    "tls",
    "header",
    "compress",
    "allow",
    "deny",
    "basic_auth",
    "forward_auth",
    "mirror",
    "rate_limit",
    "ban",
    "protect",
    "exempt",
    "under_attack",
    "import",
];

/// Publishes the TXT records that prove control of a domain to a
/// certificate authority.
#[async_trait]
pub trait DnsProvider: Send + Sync {
    /// Creates a TXT record `name` (such as `_acme-challenge.example.com`)
    /// holding `value`. Returns whatever `remove` needs to find the record
    /// again, and only it: that is kept in the proxy's storage until the
    /// record is removed, also by another process sharing the storage.
    async fn publish(&self, name: &str, value: &str) -> Result<String, String>;

    /// Removes a record that `publish` created. It may be asked again
    /// about a record that is gone already, after a failure, a stop or by
    /// another process: that is no error.
    async fn remove(&self, record: &str) -> Result<(), String>;

    /// Removes every record at `name` that holds `value`: what a `publish`
    /// may have put up without saying so, as it failed or was given up on
    /// after the provider had acted, and what a `publish` of the same value
    /// put up twice. None there is no error, where the provider was asked
    /// for all the records at the name. Each record that holds the value is
    /// one of the proxy's: the value is a digest of the account's key and
    /// of the challenge.
    ///
    /// `None` where the provider cannot find a record so, as is the
    /// default: such a record is left to the user, and said.
    async fn remove_value(&self, name: &str, value: &str) -> Option<Result<(), String>> {
        let _ = (name, value);
        None
    }

    /// What one order at a time puts a record in, for a record at `name`:
    /// the name itself, where the provider keeps as many records at a name
    /// as are put there; otherwise the place that holds one value, such as
    /// a DuckDNS domain.
    fn slot(&self, name: &str) -> String {
        name.to_string()
    }
}

/// A site directive: sees each request that the directive's matcher covers,
/// after the site's access rules and before the request is served.
#[async_trait]
pub trait Handler: Send + Sync {
    async fn request(&self, request: &mut Request<'_>) -> Action;
}

/// What happens to a request after a handler has seen it.
pub enum Action {
    /// The request goes on, to the next directive and then to whatever
    /// serves it.
    Continue,
    /// The handler answers the request itself.
    Respond(Response),
}

/// A directive as written in the config file, without its name's matcher:
/// `name [matcher] args... { block }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive {
    pub name: String,
    pub args: Vec<String>,
    /// The lines between `{` and `}`, if the directive has a block.
    pub block: Vec<Directive>,
}

/// A request on its way through a site.
pub struct Request<'a> {
    head: &'a mut RequestHeader,
    client: Option<IpAddr>,
    host: &'a str,
    tls: bool,
    response_headers: Vec<ResponseHeaderOp>,
    /// The request headers that were set here, see `set_header`.
    set: Vec<HeaderName>,
}

/// A header for the response, and whether it joins (`true`) or replaces
/// the values the response already has under that name.
pub(crate) type ResponseHeaderOp = (HeaderName, HeaderValue, bool);

impl<'a> Request<'a> {
    pub(crate) fn new(
        head: &'a mut RequestHeader,
        client: Option<IpAddr>,
        host: &'a str,
        tls: bool,
    ) -> Self {
        Request {
            head,
            client,
            host,
            tls,
            response_headers: Vec::new(),
            set: Vec::new(),
        }
    }

    /// What is asked of the response, and the request headers that were
    /// set: those are the proxy's word to the upstream from here on, which
    /// the client can neither take away nor say beside it.
    pub(crate) fn into_parts(self) -> (Vec<ResponseHeaderOp>, Vec<HeaderName>) {
        (self.response_headers, self.set)
    }

    pub fn method(&self) -> &Method {
        &self.head.method
    }

    pub fn uri(&self) -> &Uri {
        &self.head.uri
    }

    pub fn path(&self) -> &str {
        self.head.uri.path()
    }

    pub fn query(&self) -> Option<&str> {
        self.head.uri.query()
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.head.headers
    }

    /// The first value of a header, if it is there and is text.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.head.headers.get(name)?.to_str().ok()
    }

    /// The host the client asked for: lowercase, without a port.
    pub fn host(&self) -> &str {
        self.host
    }

    /// Who the request is from, looking past trusted proxies.
    pub fn client(&self) -> Option<IpAddr> {
        self.client
    }

    /// Whether the client connected over HTTPS.
    pub fn tls(&self) -> bool {
        self.tls
    }

    /// Sets a request header, replacing any value it had. An upstream sees
    /// the change, and so do the directives that run later. The client has
    /// no say over it: naming the header in `Connection` does not keep it
    /// from the upstream, and the same name written with underscores is
    /// not passed on.
    pub fn set_header(&mut self, name: &str, value: &str) -> Result<(), String> {
        let (name, value) = header(name, value)?;
        if !self.set.contains(&name) {
            self.set.push(name.clone());
        }
        self.head
            .insert_header(name, value)
            .map_err(|e| e.to_string())
    }

    pub fn remove_header(&mut self, name: &str) {
        self.head.remove_header(name);
    }

    /// Sets a header on the response this request gets, whoever writes
    /// it, replacing any value the response has for it.
    pub fn set_response_header(&mut self, name: &str, value: &str) -> Result<(), String> {
        let (name, value) = header(name, value)?;
        self.response_headers.push((name, value, false));
        Ok(())
    }

    /// Like `set_response_header`, but keeps the values the response
    /// already has for the header. For headers that list things, such as
    /// `Vary`.
    pub fn add_response_header(&mut self, name: &str, value: &str) -> Result<(), String> {
        let (name, value) = header(name, value)?;
        self.response_headers.push((name, value, true));
        Ok(())
    }
}

fn header(name: &str, value: &str) -> Result<(HeaderName, HeaderValue), String> {
    let header_name = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| format!("\"{name}\" is not a header name"))?;
    let value = HeaderValue::from_str(value)
        .map_err(|_| format!("the value for {name} is not valid in a header"))?;
    Ok((header_name, value))
}

/// A complete response from a handler.
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

impl Response {
    /// A response with no headers and no body.
    pub fn new(status: u16) -> Response {
        Response {
            status,
            headers: Vec::new(),
            body: Bytes::new(),
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Response {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    /// Sets the body. It is sent as plain text unless a `Content-Type`
    /// header says otherwise.
    pub fn body(mut self, body: impl Into<Bytes>) -> Response {
        self.body = body.into();
        self
    }

    pub(crate) fn head(&self) -> porten_base::Result<ResponseHeader> {
        let mut head = ResponseHeader::build(self.status, Some(self.headers.len() + 2))?;
        for (name, value) in &self.headers {
            head.append_header(name.clone(), value)?;
        }
        if self.bodiless() {
            return Ok(head);
        }
        head.insert_header("Content-Length", self.body.len().to_string())?;
        if !self.body.is_empty() && !head.headers.contains_key(http::header::CONTENT_TYPE) {
            head.insert_header("Content-Type", "text/plain; charset=utf-8")?;
        }
        Ok(head)
    }

    /// Statuses that never carry a body; one that was set is not sent.
    pub(crate) fn bodiless(&self) -> bool {
        matches!(self.status, 100..=199 | 204 | 304)
    }
}

type DnsFactory = Box<dyn Fn(&[String]) -> Result<Arc<dyn DnsProvider>, String> + Send + Sync>;
type HandlerFactory = Box<dyn Fn(&Directive) -> Result<Arc<dyn Handler>, String> + Send + Sync>;

struct Registry {
    dns: BTreeMap<String, DnsFactory>,
    directives: BTreeMap<String, HandlerFactory>,
}

static REGISTRY: LazyLock<RwLock<Registry>> = LazyLock::new(|| {
    let mut dns: BTreeMap<String, DnsFactory> = BTreeMap::new();
    for (name, create) in crate::tls::dns::BUILT_IN {
        dns.insert(name.to_string(), Box::new(create));
    }
    RwLock::new(Registry {
        dns,
        directives: BTreeMap::new(),
    })
});

fn check_name(what: &str, name: &str) {
    let valid = name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    assert!(
        valid,
        "\"{name}\" cannot name a {what}: use lowercase letters, digits and '_', starting with a letter"
    );
}

/// Adds a DNS provider, chosen in the config file with
/// `acme_dns <name> <settings>...`. `create` gets the settings.
///
/// `create` runs every time the config file is read, also just to check
/// it, so it should only look at its settings and build the provider.
///
/// # Panics
/// If the name is taken or is not a plain word.
pub fn dns_provider(
    name: &str,
    create: impl Fn(&[String]) -> Result<Arc<dyn DnsProvider>, String> + Send + Sync + 'static,
) {
    check_name("DNS provider", name);
    // The lock is let go before a panic, which would poison it.
    let taken = {
        let mut registry = REGISTRY.write().unwrap();
        let taken = registry.dns.contains_key(name);
        if !taken {
            registry.dns.insert(name.to_string(), Box::new(create));
        }
        taken
    };
    assert!(!taken, "there is already a DNS provider \"{name}\"");
}

/// Adds a site directive, written in a site as
/// `<name> [matcher] <arguments>... { <block> }`. `create` gets the
/// arguments and the block, and makes the handler for that line.
///
/// Directives from plugins run in the order they are written.
///
/// `create` runs every time the config file is read, also just to check
/// it, so it should only look at the directive and build the handler.
///
/// # Panics
/// If the name is taken or is not a plain word.
pub fn directive(
    name: &str,
    create: impl Fn(&Directive) -> Result<Arc<dyn Handler>, String> + Send + Sync + 'static,
) {
    check_name("directive", name);
    assert!(
        !BUILT_IN.contains(&name),
        "\"{name}\" is a directive of the proxy itself"
    );
    let taken = {
        let mut registry = REGISTRY.write().unwrap();
        let taken = registry.directives.contains_key(name);
        if !taken {
            registry
                .directives
                .insert(name.to_string(), Box::new(create));
        }
        taken
    };
    assert!(!taken, "there is already a directive \"{name}\"");
}

/// The provider `name` set up with `settings`, or `None` if this build has
/// no such provider.
pub(crate) fn dns(name: &str, settings: &[String]) -> Option<Result<Arc<dyn DnsProvider>, String>> {
    let registry = REGISTRY.read().unwrap();
    registry.dns.get(name).map(|create| create(settings))
}

pub(crate) fn dns_names() -> Vec<String> {
    REGISTRY.read().unwrap().dns.keys().cloned().collect()
}

/// The handler for a directive that a plugin registered.
pub(crate) fn handler(directive: &Directive) -> Result<Arc<dyn Handler>, String> {
    let registry = REGISTRY.read().unwrap();
    match registry.directives.get(&directive.name) {
        Some(create) => create(directive),
        None => Err(format!("no plugin has a directive \"{}\"", directive.name)),
    }
}

pub(crate) fn directive_names() -> Vec<String> {
    REGISTRY
        .read()
        .unwrap()
        .directives
        .keys()
        .cloned()
        .collect()
}

/// The response headers that handlers asked for, kept with the request
/// until its response is written.
pub(crate) struct ResponseHeaders(Vec<ResponseHeaderOp>);

impl ResponseHeaders {
    pub(crate) fn add(&mut self, headers: Vec<ResponseHeaderOp>) {
        self.0.extend(headers);
    }
}

impl HttpModule for ResponseHeaders {
    fn response_header_filter(
        &mut self,
        response: &mut ResponseHeader,
        _end_of_stream: bool,
    ) -> porten_base::Result<()> {
        // Not on "100 Continue" and the like, which come before the answer.
        let interim = response.status.is_informational()
            && response.status != http::StatusCode::SWITCHING_PROTOCOLS;
        if !interim {
            for (name, value, join) in &self.0 {
                if *join {
                    response.append_header(name.clone(), value.clone())?;
                } else {
                    response.insert_header(name.clone(), value.clone())?;
                }
            }
        }
        Ok(())
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

pub(crate) struct ResponseHeadersBuilder;

impl HttpModuleBuilder for ResponseHeadersBuilder {
    fn init(&self) -> Module {
        Box::new(ResponseHeaders(Vec::new()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responses_get_a_length_and_a_type() {
        let head = Response::new(403).body("no\n").head().unwrap();
        assert_eq!(head.status, 403);
        assert_eq!(head.headers["content-length"], "3");
        assert_eq!(head.headers["content-type"], "text/plain; charset=utf-8");

        let json = Response::new(200)
            .header("Content-Type", "application/json")
            .body("{}")
            .head()
            .unwrap();
        assert_eq!(json.headers["content-type"], "application/json");

        let empty = Response::new(404).head().unwrap();
        assert_eq!(empty.headers["content-length"], "0");
        assert!(!empty.headers.contains_key("content-type"));
        let no_content = Response::new(204).body("ignored").head().unwrap();
        assert!(!no_content.headers.contains_key("content-length"));
        assert!(Response::new(204).header("bad name", "x").head().is_err());
    }

    #[test]
    #[should_panic(expected = "is a directive of the proxy itself")]
    fn built_in_names_are_taken() {
        directive("reverse_proxy", |_| Err(String::new()));
    }

    #[test]
    #[should_panic(expected = "cannot name a directive")]
    fn names_are_plain_words() {
        directive("Not-Plain", |_| Err(String::new()));
    }

    #[test]
    #[should_panic(expected = "already a DNS provider \"cloudflare\"")]
    fn provider_names_are_unique() {
        dns_provider("cloudflare", |_| Err(String::new()));
    }
}
