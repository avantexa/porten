//! A service of one's own that changes the records, as lego's `httpreq`
//! provider calls it: `acme_dns httpreq <URL> [<username> <password>]`.
//! It gets `POST <URL>/present` and `POST <URL>/cleanup` with
//! `{"fqdn": "_acme-challenge.example.com.", "value": "..."}`.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::json;

use super::{Api, header_safe, with_json};
use crate::plugin::DnsProvider;

pub struct HttpReq {
    url: String,
    login: Option<(String, String)>,
}

pub fn create(settings: &[String]) -> Result<Arc<dyn DnsProvider>, String> {
    let (url, login) = match settings {
        [url] => (url, None),
        [url, username, password] => {
            header_safe(username, "a username")?;
            header_safe(password, "a password")?;
            (url, Some((username.clone(), password.clone())))
        }
        _ => return Err("usage: acme_dns httpreq <URL> [<username> <password>]".into()),
    };
    let url = url.trim_end_matches('/');
    let parsed = reqwest::Url::parse(url).ok();
    if !parsed.is_some_and(|u| matches!(u.scheme(), "http" | "https") && u.query().is_none()) {
        // Not repeated: it may hold a password.
        return Err(
            "the URL is not that of a service (http:// or https://, without a query)".into(),
        );
    }
    Ok(Arc::new(HttpReq {
        url: url.to_string(),
        login,
    }))
}

impl HttpReq {
    async fn call(&self, what: &str, name: &str, value: &str) -> Result<(), String> {
        let api = Api::new("the httpreq service")?;
        let mut request = api.client.post(format!("{}/{what}", self.url));
        if let Some((username, password)) = &self.login {
            request = request.basic_auth(username, Some(password));
        }
        let body = json!({"fqdn": format!("{name}."), "value": value});
        let (status, _) = api.send(with_json(request, &body)).await?;
        if !status.is_success() {
            return Err(format!("the httpreq service answered {status} to /{what}"));
        }
        Ok(())
    }
}

#[async_trait]
impl DnsProvider for HttpReq {
    /// The record is remembered as `<name> <value>`.
    async fn publish(&self, name: &str, value: &str) -> Result<String, String> {
        self.call("present", name, value).await?;
        Ok(format!("{name} {value}"))
    }

    async fn remove(&self, record: &str) -> Result<(), String> {
        let (name, value) = record
            .split_once(' ')
            .ok_or("this is not a record that was published here")?;
        self.call("cleanup", name, value).await
    }

    async fn remove_value(&self, name: &str, value: &str) -> Option<Result<(), String>> {
        Some(self.remove(&format!("{name} {value}")).await)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{fake_api, lines};
    use super::*;

    #[tokio::test]
    async fn presents_and_cleans_up() {
        let (api, seen) =
            fake_api(
                |asked| match asked.head.contains("authorization: basic dxnlcjpwyxnz") {
                    true => (200, String::new()),
                    false => (401, String::new()),
                },
            )
            .await;
        let provider = create(&[format!("{api}/dns"), "user".into(), "pass".into()]).unwrap();
        let record = provider
            .publish("_acme-challenge.example.com", "proof")
            .await
            .unwrap();
        provider.remove(&record).await.unwrap();
        assert_eq!(lines(&seen), ["POST /dns/present", "POST /dns/cleanup"]);
        for asked in seen.lock().unwrap().iter() {
            assert_eq!(
                asked.json(),
                json!({"fqdn": "_acme-challenge.example.com.", "value": "proof"})
            );
        }
        let err = create(&[api])
            .unwrap()
            .publish("_acme-challenge.example.com", "x")
            .await;
        assert_eq!(
            err.unwrap_err(),
            "the httpreq service answered 401 Unauthorized to /present"
        );
        assert!(create(&["ftp://x".into()]).is_err());
    }
}
