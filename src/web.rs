//! Clients for the services that Porten itself calls over HTTP: a tracing
//! collector, Docker, the service that says which names may have a
//! certificate on demand, a DNS provider.
//!
//! A client that may speak TLS looks for the machine's root certificates
//! when it is made, and is not made where there are none, as in a small
//! container. A service named by `http://`, or reached over a Unix socket,
//! needs none of them: where they are missing, its client is made without,
//! and where they are there, it is the client it always was, which follows
//! the service to `https://` if sent there, or goes by a proxy over TLS.

/// A client for the service at `url`, as `setup` has it: one without root
/// certificates where the machine has none and the URL is not `https://`.
pub fn client(
    url: &str,
    setup: impl Fn(reqwest::ClientBuilder) -> reqwest::ClientBuilder,
) -> Result<reqwest::Client, reqwest::Error> {
    match setup(reqwest::Client::builder()).build() {
        Err(_) if !secure(url) => {
            // It trusts no certificate at all: TLS it is led to fails.
            setup(reqwest::Client::builder().tls_certs_only(Vec::new())).build()
        }
        made => made,
    }
}

/// Whether the URL is `https://`, as a client sees it: in any case.
pub fn secure(url: &str) -> bool {
    url.get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
}

/// What went wrong in making or using a client, with all of its causes:
/// by itself, a client that could not be made says only "builder error".
pub fn why(e: &reqwest::Error) -> String {
    let mut said = e.to_string();
    let mut cause = std::error::Error::source(e);
    while let Some(next) = cause {
        let next_said = next.to_string();
        if !said.contains(&next_said) {
            said = format!("{said}: {next_said}");
        }
        cause = next.source();
    }
    if !said.contains("No CA certificates") {
        return said;
    }
    format!(
        "{said} (this machine has no root certificates to check the service's with: install them, often the package ca-certificates)"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_is_secure() {
        assert!(secure("https://collector:4318/v1/traces"));
        assert!(secure("HTTPS://collector"));
        assert!(!secure("http://collector:4318"));
        assert!(!secure("http://https://"));
        assert!(!secure("http"));
    }

    #[test]
    fn a_client_is_made_for_plain_http_and_for_tls() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        assert!(client("http://127.0.0.1:1", |builder| builder).is_ok());
        assert!(client("https://127.0.0.1:1", |builder| builder).is_ok());
    }
}
