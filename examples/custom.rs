//! A custom build of the proxy: everything the stock one does, plus two
//! site directives. Build it with `cargo build --release --example custom`,
//! or copy it into a crate of its own that depends on `porten`.
//!
//! ```text
//! example.com {
//!     request_id
//!     cors /api/* https://app.example.com {
//!         methods GET POST
//!     }
//!     reverse_proxy localhost:3000
//! }
//! ```

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use porten::plugin::{self, Action, Directive, Handler, Request, Response, async_trait};

/// `request_id`: gives every request an `X-Request-Id`, unless it came
/// with one, and repeats it on the response.
struct RequestId {
    /// When the proxy started, so that numbers are not used twice.
    started: u64,
    next: AtomicU64,
}

#[async_trait]
impl Handler for RequestId {
    async fn request(&self, request: &mut Request<'_>) -> Action {
        let id = match request.header("x-request-id") {
            Some(id) => id.to_string(),
            None => {
                let n = self.next.fetch_add(1, Ordering::Relaxed);
                format!("{:x}-{n:x}", self.started)
            }
        };
        // Neither can fail: the value was a header already, or is hex.
        let _ = request.set_header("X-Request-Id", &id);
        let _ = request.set_response_header("X-Request-Id", &id);
        Action::Continue
    }
}

fn request_id(d: &Directive) -> Result<Arc<dyn Handler>, String> {
    if !d.args.is_empty() || !d.block.is_empty() {
        return Err("\"request_id\" takes no arguments".into());
    }
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |t| t.as_millis() as u64);
    Ok(Arc::new(RequestId {
        started,
        next: AtomicU64::new(0),
    }))
}

/// `cors <origin>... | any`: lets pages from other origins read the
/// responses, and answers the browser's preflight requests.
struct Cors {
    /// Empty for `any`.
    origins: Vec<String>,
    methods: String,
}

#[async_trait]
impl Handler for Cors {
    async fn request(&self, request: &mut Request<'_>) -> Action {
        let Some(origin) = request.header("origin").map(str::to_string) else {
            return Action::Continue;
        };
        if !self.origins.is_empty() && !self.origins.contains(&origin) {
            return Action::Continue;
        }
        let preflight = request.method() == "OPTIONS"
            && request.header("access-control-request-method").is_some();
        if preflight {
            return Action::Respond(
                Response::new(204)
                    .header("Access-Control-Allow-Origin", &origin)
                    .header("Access-Control-Allow-Methods", &self.methods)
                    .header("Access-Control-Max-Age", "600")
                    .header("Vary", "Origin"),
            );
        }
        let _ = request.set_response_header("Access-Control-Allow-Origin", &origin);
        let _ = request.add_response_header("Vary", "Origin");
        Action::Continue
    }
}

fn cors(d: &Directive) -> Result<Arc<dyn Handler>, String> {
    // Not "*", which in first place is a matcher for every path.
    let usage = "usage: cors [matcher] <origin>... | any";
    let origins = match d.args.as_slice() {
        [] => return Err(usage.into()),
        [all] if all == "any" => Vec::new(),
        origins => origins.to_vec(),
    };
    if let Some(bad) = origins.iter().find(|o| !o.contains("://")) {
        return Err(format!(
            "\"{bad}\" is not an origin (expected something like https://app.example.com)"
        ));
    }
    let mut methods = "GET, POST, PUT, PATCH, DELETE".to_string();
    for line in &d.block {
        match line.name.as_str() {
            "methods" if !line.args.is_empty() => methods = line.args.join(", "),
            "methods" => return Err("usage: methods <method>...".into()),
            other => {
                return Err(format!(
                    "unknown cors option \"{other}\" (expected: methods)"
                ));
            }
        }
    }
    Ok(Arc::new(Cors { origins, methods }))
}

fn main() -> ExitCode {
    plugin::directive("request_id", request_id);
    plugin::directive("cors", cors);
    porten::main()
}
