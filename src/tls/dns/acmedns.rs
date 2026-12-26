//! acme-dns (github.com/joohoi/acme-dns), a DNS server made for the
//! challenge alone, to which `_acme-challenge` of each name is a CNAME:
//! `acme_dns acmedns <server URL> <username> <password> <subdomain>`, as
//! the server gave them when the account was registered.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::json;

use super::{Api, header_safe, with_json};
use crate::plugin::DnsProvider;

pub struct AcmeDns {
    server: String,
    username: String,
    password: String,
    subdomain: String,
}

pub fn create(settings: &[String]) -> Result<Arc<dyn DnsProvider>, String> {
    let [server, username, password, subdomain] = settings else {
        return Err(
            "usage: acme_dns acmedns <server URL> <username> <password> <subdomain>".into(),
        );
    };
    let server = server.trim_end_matches('/');
    if !(server.starts_with("https://") || server.starts_with("http://"))
        || reqwest::Url::parse(server).is_err()
    {
        return Err("the server is not the URL of an acme-dns server".into());
    }
    header_safe(username, "a username")?;
    header_safe(password, "a password")?;
    Ok(Arc::new(AcmeDns {
        server: server.to_string(),
        username: username.clone(),
        password: password.clone(),
        subdomain: subdomain.clone(),
    }))
}

#[async_trait]
impl DnsProvider for AcmeDns {
    /// The value goes to the account's own name, whatever `name` is: the
    /// CNAME at `name` leads there.
    async fn publish(&self, _name: &str, value: &str) -> Result<String, String> {
        let api = Api::new("acme-dns")?;
        let request = (api.client.post(format!("{}/update", self.server)))
            .header("X-Api-User", &self.username)
            .header("X-Api-Key", &self.password);
        let body = json!({"subdomain": self.subdomain, "txt": value});
        let (status, body) = api.send(with_json(request, &body)).await?;
        if !status.is_success() {
            let said = serde_json::from_slice::<serde_json::Value>(&body).ok();
            let said = said.as_ref().and_then(|v| v["error"].as_str());
            return Err(super::refusal("acme-dns", status, said));
        }
        Ok(self.subdomain.clone())
    }

    /// acme-dns has no way to remove a value: it keeps the last two, which
    /// the next ones replace.
    async fn remove(&self, _record: &str) -> Result<(), String> {
        Ok(())
    }

    /// Nothing to remove: the account's two values take turns.
    async fn remove_value(&self, _name: &str, _value: &str) -> Option<Result<(), String>> {
        Some(Ok(()))
    }

    /// Every value goes to the account's one name.
    fn slot(&self, _name: &str) -> String {
        format!("{}.acme-dns", self.subdomain)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{fake_api, lines};
    use super::*;

    #[tokio::test]
    async fn sends_the_value_to_the_accounts_name() {
        let (api, seen) = fake_api(|asked| {
            match asked.head.contains("x-api-user: user") && asked.head.contains("x-api-key: pass")
            {
                true => (200, r#"{"txt":"proof"}"#.into()),
                false => (401, r#"{"error":"forbidden"}"#.into()),
            }
        })
        .await;
        let settings = [
            format!("{api}/"),
            "user".into(),
            "pass".into(),
            "d420c923".into(),
        ];
        let provider = create(&settings).unwrap();
        provider
            .publish("_acme-challenge.example.com", "proof")
            .await
            .unwrap();
        assert_eq!(lines(&seen), ["POST /update"]);
        assert_eq!(
            seen.lock().unwrap()[0].json(),
            json!({"subdomain": "d420c923", "txt": "proof"})
        );
        let settings = [api, "user".into(), "wrong".into(), "d420c923".into()];
        let err = create(&settings)
            .unwrap()
            .publish("_acme-challenge.example.com", "x")
            .await;
        assert_eq!(
            err.unwrap_err(),
            "acme-dns answered 401 Unauthorized: forbidden"
        );
    }
}
