//! DuckDNS: `acme_dns duckdns <token>`. DuckDNS keeps one TXT value for
//! each of its domains, whatever the name under it: a wildcard and the
//! name it hangs under, both validated at one name, are proven one after
//! the other, as the proxy obtains its certificates.

use std::sync::Arc;

use async_trait::async_trait;

use super::{Api, header_safe};
use crate::plugin::DnsProvider;

const API: &str = "https://www.duckdns.org/update";

pub struct DuckDns {
    api: String,
    token: String,
}

pub fn create(settings: &[String]) -> Result<Arc<dyn DnsProvider>, String> {
    let [token] = settings else {
        return Err("usage: acme_dns duckdns <token>".into());
    };
    header_safe(token, "a token")?;
    // It goes into a URL.
    if !token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err("this is not a DuckDNS token".into());
    }
    Ok(Arc::new(DuckDns {
        api: API.to_string(),
        token: token.clone(),
    }))
}

impl DuckDns {
    /// Sets the TXT value of the DuckDNS domain that `name` is under, or
    /// clears it.
    async fn set(&self, name: &str, value: &str, clear: bool) -> Result<(), String> {
        let domain = name
            .strip_suffix(".duckdns.org")
            .and_then(|under| under.rsplit('.').next())
            .ok_or_else(|| format!("{name} is not a DuckDNS name"))?;
        let api = Api::new("DuckDNS")?;
        let url = format!(
            "{}?domains={domain}&token={}&txt={value}&clear={clear}",
            self.api, self.token
        );
        let (status, body) = api.send(api.client.get(url)).await?;
        if status.is_success() && body.starts_with(b"OK") {
            return Ok(());
        }
        Err(format!(
            "DuckDNS answered {status}: it does not know the token, or the domain {domain} is not the token's"
        ))
    }
}

#[async_trait]
impl DnsProvider for DuckDns {
    /// The record is remembered as `<name> <value>`.
    async fn publish(&self, name: &str, value: &str) -> Result<String, String> {
        self.set(name, value, false).await?;
        Ok(format!("{name} {value}"))
    }

    async fn remove(&self, record: &str) -> Result<(), String> {
        let (name, value) = record
            .split_once(' ')
            .ok_or("this is not a record that was published here")?;
        self.set(name, value, true).await
    }

    async fn remove_value(&self, name: &str, value: &str) -> Option<Result<(), String>> {
        Some(self.remove(&format!("{name} {value}")).await)
    }

    /// One value for each DuckDNS domain, whatever the name under it.
    fn slot(&self, name: &str) -> String {
        let domain = (name.strip_suffix(".duckdns.org")).and_then(|under| under.rsplit('.').next());
        match domain {
            Some(domain) => format!("{domain}.duckdns.org"),
            None => name.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{fake_api, lines};
    use super::*;

    #[tokio::test]
    async fn sets_and_clears_the_value_of_the_domain() {
        let (api, seen) = fake_api(|asked| match asked.line.contains("token=secret") {
            true => (200, "OK".into()),
            false => (200, "KO".into()),
        })
        .await;
        let provider = DuckDns {
            api: format!("{api}/update"),
            token: "secret".into(),
        };
        let record = provider
            .publish("_acme-challenge.www.mine.duckdns.org", "proof")
            .await
            .unwrap();
        provider.remove(&record).await.unwrap();
        assert_eq!(
            lines(&seen),
            [
                "GET /update?domains=mine&token=secret&txt=proof&clear=false",
                "GET /update?domains=mine&token=secret&txt=proof&clear=true",
            ]
        );
        let err = provider
            .publish("_acme-challenge.example.com", "x")
            .await
            .unwrap_err();
        assert_eq!(err, "_acme-challenge.example.com is not a DuckDNS name");
        let wrong = DuckDns {
            api: format!("{api}/update"),
            token: "wrong".into(),
        };
        let err = wrong
            .publish("_acme-challenge.mine.duckdns.org", "x")
            .await
            .unwrap_err();
        assert!(
            err.starts_with("DuckDNS answered 200 OK: it does not know the token"),
            "{err}"
        );
        assert!(!err.contains("wrong"));
    }
}
