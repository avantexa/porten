//! Hetzner, through the Hetzner Cloud API that DNS moved to in 2025:
//! `acme_dns hetzner <API token>`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::StatusCode;
use serde_json::{Value, json};

use super::{Api, header_safe, quoted, refusal, with_json, within, zones_of};
use crate::plugin::DnsProvider;

const API: &str = "https://api.hetzner.cloud/v1";

/// How often a change is looked at until it is done, and for how long.
const EVERY: Duration = Duration::from_secs(1);
const TRIES: usize = 60;

pub struct Hetzner {
    api: String,
    token: String,
    every: Duration,
}

pub fn create(settings: &[String]) -> Result<Arc<dyn DnsProvider>, String> {
    let [token] = settings else {
        return Err("usage: acme_dns hetzner <API token>".into());
    };
    header_safe(token, "an API token")?;
    Ok(Arc::new(Hetzner {
        api: API.to_string(),
        token: token.clone(),
        every: EVERY,
    }))
}

impl Hetzner {
    /// Sends a request; `None` for an answer that there is no such thing.
    async fn call(
        &self,
        api: &Api,
        request: reqwest::RequestBuilder,
    ) -> Result<Option<Value>, String> {
        let (status, body) = api.send(request.bearer_auth(&self.token)).await?;
        match status {
            StatusCode::NOT_FOUND => Ok(None),
            _ if status.is_success() => api.json(status, &body).map(Some),
            _ => {
                let said = serde_json::from_slice::<Value>(&body).ok();
                let said = said.as_ref().and_then(|v| v["error"]["message"].as_str());
                Err(refusal("Hetzner", status, said))
            }
        }
    }

    /// The zone of the project that `name` is in.
    async fn zone(&self, api: &Api, name: &str) -> Result<String, String> {
        // A zone at Hetzner is a domain, never `_acme-challenge.` anything,
        // and what Hetzner says of a name such as that is not written down.
        for candidate in zones_of(name).filter(|candidate| !candidate.starts_with('_')) {
            let request = api.client.get(format!("{}/zones/{candidate}", self.api));
            if self.call(api, request).await?.is_some() {
                return Ok(candidate.to_string());
            }
        }
        Err(format!("the Hetzner token sees no zone for {name}"))
    }

    /// Changes the TXT records at `name` in `zone` with `action`
    /// (`add_records` or `remove_records`), and waits until that is done.
    async fn change(
        &self,
        api: &Api,
        zone: &str,
        name: &str,
        action: &str,
        body: Value,
    ) -> Result<(), String> {
        let url = format!(
            "{}/zones/{zone}/rrsets/{}/TXT/actions/{action}",
            self.api,
            within(name, zone, "@")
        );
        let Some(mut answer) = self
            .call(api, with_json(api.client.post(url), &body))
            .await?
        else {
            // Records to remove that are gone already; or to add, where
            // the zone is.
            return match action {
                "remove_records" => Ok(()),
                _ => Err(format!("Hetzner has no zone {zone} for the token")),
            };
        };
        for _ in 0..TRIES {
            match answer["action"]["status"].as_str() {
                Some("success") => return Ok(()),
                Some("error") => {
                    let said = answer["action"]["error"]["message"].as_str();
                    return Err(format!(
                        "Hetzner could not change the records: {}",
                        said.unwrap_or("no reason given")
                    ));
                }
                _ => {}
            }
            let id = answer["action"]["id"]
                .as_u64()
                .ok_or("Hetzner answered a change without saying how it went")?;
            tokio::time::sleep(self.every).await;
            let request = api.client.get(format!("{}/actions/{id}", self.api));
            answer = self.call(api, request).await?.unwrap_or_default();
        }
        Err("Hetzner did not finish the change in a minute".into())
    }
}

#[async_trait]
impl DnsProvider for Hetzner {
    /// The record is remembered as `<zone> <name> <value>`.
    async fn publish(&self, name: &str, value: &str) -> Result<String, String> {
        let api = Api::new("Hetzner")?;
        let zone = self.zone(&api, name).await?;
        let body = json!({"ttl": 60, "records": [{"value": quoted(value)}]});
        self.change(&api, &zone, name, "add_records", body).await?;
        Ok(format!("{zone} {name} {value}"))
    }

    async fn remove(&self, record: &str) -> Result<(), String> {
        let [zone, name, value] = record.split(' ').collect::<Vec<_>>()[..] else {
            return Err("this is not a record that was published here".into());
        };
        let api = Api::new("Hetzner")?;
        let body = json!({"records": [{"value": quoted(value)}]});
        self.change(&api, zone, name, "remove_records", body).await
    }

    async fn remove_value(&self, name: &str, value: &str) -> Option<Result<(), String>> {
        let removed = async {
            let api = Api::new("Hetzner")?;
            let zone = self.zone(&api, name).await?;
            self.remove(&format!("{zone} {name} {value}")).await
        };
        Some(removed.await)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::super::tests::{fake_api, lines};
    use super::*;

    /// A record that cannot be added, as its zone is gone in the meantime,
    /// is not taken for added; one that cannot be removed, as it is gone,
    /// is as good as removed.
    #[tokio::test]
    async fn a_zone_that_is_gone_is_said() {
        let (api, _) = fake_api(|asked| match asked.line.as_str() {
            "GET /zones/example.com" => (200, r#"{"zone":{"id":42,"name":"example.com"}}"#.into()),
            _ => (
                404,
                r#"{"error":{"code":"not_found","message":"not found"}}"#.into(),
            ),
        })
        .await;
        let provider = Hetzner {
            api,
            token: "secret".into(),
            every: Duration::from_millis(10),
        };
        let e = provider
            .publish("_acme-challenge.www.example.com", "proof")
            .await
            .unwrap_err();
        assert!(e.contains("no zone example.com"), "{e}");
        provider
            .remove("example.com _acme-challenge.www.example.com proof")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn publishes_and_removes_a_record_once_the_change_is_done() {
        let looked = Arc::new(Mutex::new(0));
        let counted = looked.clone();
        let (api, seen) = fake_api(move |asked| {
            if !asked.head.contains("authorization: bearer secret") {
                return (401, r#"{"error":{"code":"unauthorized","message":"unable to authenticate"}}"#.into());
            }
            match asked.line.as_str() {
                "GET /zones/example.com" => (200, r#"{"zone":{"id":42,"name":"example.com"}}"#.into()),
                "POST /zones/example.com/rrsets/_acme-challenge.www/TXT/actions/add_records" => {
                    (201, r#"{"action":{"id":7,"status":"running"}}"#.into())
                }
                "GET /actions/7" => {
                    let mut looked = counted.lock().unwrap();
                    *looked += 1;
                    let status = if *looked < 2 { "running" } else { "success" };
                    (200, format!(r#"{{"action":{{"id":7,"status":"{status}"}}}}"#))
                }
                "POST /zones/example.com/rrsets/_acme-challenge.www/TXT/actions/remove_records" => {
                    (201, r#"{"action":{"id":8,"status":"error","error":{"code":"x","message":"it broke"}}}"#.into())
                }
                _ => (404, r#"{"error":{"code":"not_found","message":"zone not found"}}"#.into()),
            }
        })
        .await;
        let provider = Hetzner {
            api,
            token: "secret".into(),
            every: Duration::from_millis(10),
        };
        let record = provider
            .publish("_acme-challenge.www.example.com", "proof")
            .await
            .unwrap();
        let err = provider.remove(&record).await.unwrap_err();
        assert_eq!(err, "Hetzner could not change the records: it broke");
        assert_eq!(
            lines(&seen),
            [
                "GET /zones/www.example.com",
                "GET /zones/example.com",
                "POST /zones/example.com/rrsets/_acme-challenge.www/TXT/actions/add_records",
                "GET /actions/7",
                "GET /actions/7",
                "POST /zones/example.com/rrsets/_acme-challenge.www/TXT/actions/remove_records",
            ]
        );
        let seen = seen.lock().unwrap();
        assert_eq!(
            seen[2].json(),
            json!({"ttl": 60, "records": [{"value": "\"proof\""}]})
        );
        assert_eq!(seen[5].json(), json!({"records": [{"value": "\"proof\""}]}));
    }
}
