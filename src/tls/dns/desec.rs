//! deSEC: `acme_dns desec <API token>`.

use std::sync::Arc;

use async_trait::async_trait;
use reqwest::StatusCode;
use serde_json::{Value, json};

use super::{Api, header_safe, quoted, refusal, with_json, within};
use crate::plugin::DnsProvider;

const API: &str = "https://desec.io/api/v1";

pub struct Desec {
    api: String,
    token: String,
}

pub fn create(settings: &[String]) -> Result<Arc<dyn DnsProvider>, String> {
    let [token] = settings else {
        return Err("usage: acme_dns desec <API token>".into());
    };
    header_safe(token, "an API token")?;
    Ok(Arc::new(Desec {
        api: API.to_string(),
        token: token.clone(),
    }))
}

impl Desec {
    /// Sends a request; `None` for an answer that there is no such thing.
    async fn call(
        &self,
        api: &Api,
        request: reqwest::RequestBuilder,
    ) -> Result<Option<Value>, String> {
        let request = request.header("Authorization", format!("Token {}", self.token));
        let (status, body) = api.send(request).await?;
        match status {
            StatusCode::NOT_FOUND => Ok(None),
            _ if status.is_success() && body.is_empty() => Ok(Some(Value::Null)),
            _ if status.is_success() => api.json(status, &body).map(Some),
            _ => {
                let said = serde_json::from_slice::<Value>(&body).ok();
                let said = match &said {
                    Some(Value::Object(o)) => {
                        o.get("detail").and_then(Value::as_str).map(str::to_string)
                    }
                    // The reasons of a bulk change, one for each RRset.
                    Some(other) => Some(other.to_string()),
                    None => None,
                };
                Err(refusal("deSEC", status, said.as_deref()))
            }
        }
    }

    /// The domain of the account that `name` is in, and the shortest TTL
    /// it takes.
    async fn zone(&self, api: &Api, name: &str) -> Result<(String, u64), String> {
        // A host name needs no escaping in a query.
        let request = api
            .client
            .get(format!("{}/domains/?owns_qname={name}", self.api));
        let found = self.call(api, request).await?.unwrap_or_default();
        let Some(domain) = found.get(0) else {
            return Err(format!("the deSEC token sees no domain for {name}"));
        };
        let zone = domain["name"].as_str().ok_or("deSEC named no domain")?;
        Ok((
            zone.to_string(),
            domain["minimum_ttl"].as_u64().unwrap_or(3600),
        ))
    }

    /// Sets the TXT records at `name` to those that are there with `value`
    /// added or taken out. deSEC changes a set of records as a whole; the
    /// lock that the proxy holds on the name keeps another replica from
    /// changing it meanwhile.
    async fn change(&self, name: &str, value: &str, add: bool) -> Result<(), String> {
        let api = Api::new("deSEC")?;
        let (zone, ttl) = self.zone(&api, name).await?;
        let sub = within(name, &zone, "");
        let url = format!(
            "{}/domains/{zone}/rrsets/{}/TXT/",
            self.api,
            if sub.is_empty() { "@" } else { sub }
        );
        let there = self
            .call(&api, api.client.get(url))
            .await?
            .unwrap_or_default();
        let mut records: Vec<String> = (there["records"].as_array().into_iter().flatten())
            .filter_map(|r| Some(r.as_str()?.to_string()))
            .collect();
        let value = quoted(value);
        let had = records.contains(&value);
        if had == add {
            return Ok(());
        }
        records.retain(|r| *r != value);
        if add {
            records.push(value);
        }
        let ttl = there["ttl"].as_u64().unwrap_or(ttl);
        let change = json!([{"subname": sub, "type": "TXT", "ttl": ttl, "records": records}]);
        let url = format!("{}/domains/{zone}/rrsets/", self.api);
        let changed = (self.call(&api, with_json(api.client.patch(url), &change))).await?;
        // A record to add where the domain is gone is not added.
        if changed.is_none() && add {
            return Err(format!("deSEC has no domain {zone} for the token"));
        }
        Ok(())
    }
}

#[async_trait]
impl DnsProvider for Desec {
    /// The record is remembered as `<name> <value>`.
    async fn publish(&self, name: &str, value: &str) -> Result<String, String> {
        self.change(name, value, true).await?;
        Ok(format!("{name} {value}"))
    }

    async fn remove(&self, record: &str) -> Result<(), String> {
        let (name, value) = record
            .split_once(' ')
            .ok_or("this is not a record that was published here")?;
        self.change(name, value, false).await
    }

    async fn remove_value(&self, name: &str, value: &str) -> Option<Result<(), String>> {
        Some(self.remove(&format!("{name} {value}")).await)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::super::tests::{fake_api, lines};
    use super::*;

    /// A record that cannot be added, as its domain is gone in the
    /// meantime, is not taken for added.
    #[tokio::test]
    async fn a_domain_that_is_gone_is_said() {
        let (api, _) = fake_api(|asked| match asked.line.as_str() {
            "GET /domains/?owns_qname=_acme-challenge.www.example.com" => {
                (200, r#"[{"name":"example.com","minimum_ttl":3600}]"#.into())
            }
            _ => (404, r#"{"detail":"Not found."}"#.into()),
        })
        .await;
        let provider = Desec {
            api,
            token: "secret".into(),
        };
        let e = provider
            .publish("_acme-challenge.www.example.com", "proof")
            .await
            .unwrap_err();
        assert!(e.contains("no domain example.com"), "{e}");
    }

    #[tokio::test]
    async fn adds_a_record_to_those_at_the_name_and_takes_it_out_again() {
        // What is at _acme-challenge.www.example.com.
        let records = Arc::new(Mutex::new(vec!["\"other\"".to_string()]));
        let kept = records.clone();
        let (api, seen) = fake_api(move |asked| {
            if !asked.head.contains("authorization: token secret") {
                return (401, r#"{"detail":"Invalid token."}"#.into());
            }
            let mut records = kept.lock().unwrap();
            match asked.line.as_str() {
                "GET /domains/?owns_qname=_acme-challenge.www.example.com" => {
                    (200, r#"[{"name":"example.com","minimum_ttl":3600}]"#.into())
                }
                "GET /domains/?owns_qname=_acme-challenge.other.org" => (200, "[]".into()),
                "GET /domains/example.com/rrsets/_acme-challenge.www/TXT/"
                    if records.is_empty() =>
                {
                    (404, r#"{"detail":"Not found."}"#.into())
                }
                "GET /domains/example.com/rrsets/_acme-challenge.www/TXT/" => (
                    200,
                    json!({"subname": "_acme-challenge.www", "ttl": 3600, "records": *records})
                        .to_string(),
                ),
                "PATCH /domains/example.com/rrsets/" => {
                    let change = asked.json();
                    *records = serde_json::from_value(change[0]["records"].clone()).unwrap();
                    (200, "[]".into())
                }
                _ => (404, r#"{"detail":"Not found."}"#.into()),
            }
        })
        .await;
        let provider = Desec {
            api,
            token: "secret".into(),
        };
        let name = "_acme-challenge.www.example.com";
        let record = provider.publish(name, "proof").await.unwrap();
        assert_eq!(*records.lock().unwrap(), ["\"other\"", "\"proof\""]);
        provider.remove(&record).await.unwrap();
        assert_eq!(*records.lock().unwrap(), ["\"other\""]);
        provider.remove(&format!("{name} other")).await.unwrap();
        assert!(records.lock().unwrap().is_empty());
        // Nothing to take out: nothing is changed.
        provider.remove(&record).await.unwrap();
        let all = lines(&seen);
        assert_eq!(
            all.iter().filter(|l| l.starts_with("PATCH")).count(),
            3,
            "{all:?}"
        );
        assert_eq!(
            seen.lock().unwrap()[2].json(),
            json!([{"subname": "_acme-challenge.www", "type": "TXT", "ttl": 3600, "records": ["\"other\"", "\"proof\""]}])
        );

        let err = provider
            .publish("_acme-challenge.other.org", "x")
            .await
            .unwrap_err();
        assert_eq!(
            err,
            "the deSEC token sees no domain for _acme-challenge.other.org"
        );
    }
}
