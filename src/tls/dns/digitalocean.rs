//! DigitalOcean: `acme_dns digitalocean <API token>`.

use std::sync::Arc;

use async_trait::async_trait;
use reqwest::StatusCode;
use serde_json::{Value, json};

use super::{Api, header_safe, refusal, same_name, unquoted, with_json, within, zones_of};
use crate::plugin::DnsProvider;

const API: &str = "https://api.digitalocean.com/v2";
/// Records asked for at a time: the most that DigitalOcean gives.
const PAGE: usize = 200;

pub struct DigitalOcean {
    api: String,
    token: String,
}

pub fn create(settings: &[String]) -> Result<Arc<dyn DnsProvider>, String> {
    let [token] = settings else {
        return Err("usage: acme_dns digitalocean <API token>".into());
    };
    header_safe(token, "an API token")?;
    Ok(Arc::new(DigitalOcean {
        api: API.to_string(),
        token: token.clone(),
    }))
}

impl DigitalOcean {
    /// Sends a request; `None` for an answer that there is no such thing.
    async fn call(
        &self,
        api: &Api,
        request: reqwest::RequestBuilder,
    ) -> Result<Option<Value>, String> {
        let (status, body) = api.send(request.bearer_auth(&self.token)).await?;
        match status {
            StatusCode::NOT_FOUND => Ok(None),
            _ if status.is_success() && body.is_empty() => Ok(Some(Value::Null)),
            _ if status.is_success() => api.json(status, &body).map(Some),
            _ => {
                let said = serde_json::from_slice::<Value>(&body).ok();
                let said = said.as_ref().and_then(|v| v["message"].as_str());
                Err(refusal("DigitalOcean", status, said))
            }
        }
    }

    /// The domain of the account that `name` is in.
    async fn zone(&self, api: &Api, name: &str) -> Result<String, String> {
        // A domain at DigitalOcean is never `_acme-challenge.` anything,
        // and what it says of a name such as that is not written down.
        for candidate in zones_of(name).filter(|candidate| !candidate.starts_with('_')) {
            let request = api.client.get(format!("{}/domains/{candidate}", self.api));
            if self.call(api, request).await?.is_some() {
                return Ok(candidate.to_string());
            }
        }
        Err(format!("the DigitalOcean token sees no domain for {name}"))
    }

    /// The ids of the TXT records at `name` in `zone` that hold `value`,
    /// from every page of the list.
    async fn holding(
        &self,
        api: &Api,
        zone: &str,
        name: &str,
        value: &str,
    ) -> Result<Vec<u64>, String> {
        let own = within(name, zone, "@");
        let mut ids = Vec::new();
        for page in 1.. {
            // Asked for by the name in full, and listed as in the domain.
            let url = format!(
                "{}/domains/{zone}/records?type=TXT&name={name}&per_page={PAGE}&page={page}",
                self.api
            );
            let Some(answer) = self.call(api, api.client.get(url)).await? else {
                // The domain is gone, and its records with it.
                return Ok(ids);
            };
            let records =
                (answer["domain_records"].as_array()).ok_or("DigitalOcean listed no records")?;
            for record in records {
                let (Some(listed), Some(data)) = (record["name"].as_str(), record["data"].as_str())
                else {
                    continue;
                };
                if (same_name(listed, own) || same_name(listed, name)) && unquoted(data) == value {
                    let id = record["id"].as_u64();
                    ids.push(id.ok_or("DigitalOcean listed a record without an id")?);
                }
            }
            let more = answer["links"]["pages"]["next"].is_string() || records.len() == PAGE;
            if !more {
                break;
            }
        }
        Ok(ids)
    }
}

#[async_trait]
impl DnsProvider for DigitalOcean {
    /// The record is remembered as `<domain>/<record id>`.
    async fn publish(&self, name: &str, value: &str) -> Result<String, String> {
        let api = Api::new("DigitalOcean")?;
        let zone = self.zone(&api, name).await?;
        let record = json!({
            "type": "TXT",
            "name": within(name, &zone, "@"),
            "data": value,
            // The shortest that DigitalOcean takes.
            "ttl": 30,
        });
        let url = format!("{}/domains/{zone}/records", self.api);
        let created = self
            .call(&api, with_json(api.client.post(url), &record))
            .await?;
        let id = created
            .as_ref()
            .and_then(|c| c["domain_record"]["id"].as_u64());
        let id = id.ok_or("DigitalOcean created a record without an id")?;
        Ok(format!("{zone}/{id}"))
    }

    async fn remove(&self, record: &str) -> Result<(), String> {
        let (zone, id) = record
            .split_once('/')
            .ok_or("this is not a record that was published here")?;
        let api = Api::new("DigitalOcean")?;
        let url = format!("{}/domains/{zone}/records/{id}", self.api);
        // One that is gone already is as good as removed.
        self.call(&api, api.client.delete(url)).await.map(|_| ())
    }

    async fn remove_value(&self, name: &str, value: &str) -> Option<Result<(), String>> {
        let removed = async {
            let api = Api::new("DigitalOcean")?;
            let zone = self.zone(&api, name).await?;
            for id in self.holding(&api, &zone, name, value).await? {
                self.remove(&format!("{zone}/{id}")).await?;
            }
            Ok(())
        };
        Some(removed.await)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{fake_api, lines};
    use super::*;

    #[tokio::test]
    async fn publishes_and_removes_a_record() {
        let (api, seen) = fake_api(|asked| {
            if !asked.head.contains("authorization: bearer secret") {
                return (401, r#"{"id":"unauthorized","message":"Unable to authenticate you"}"#.into());
            }
            match asked.line.as_str() {
                "GET /domains/example.com" => (200, r#"{"domain":{"name":"example.com"}}"#.into()),
                "POST /domains/example.com/records" => {
                    (201, r#"{"domain_record":{"id":28448433,"type":"TXT"}}"#.into())
                }
                "DELETE /domains/example.com/records/28448433" => (204, String::new()),
                _ => (404, r#"{"id":"not_found","message":"The resource you were accessing could not be found."}"#.into()),
            }
        })
        .await;
        let provider = DigitalOcean {
            api: api.clone(),
            token: "secret".into(),
        };
        let record = provider
            .publish("_acme-challenge.www.example.com", "proof")
            .await
            .unwrap();
        assert_eq!(record, "example.com/28448433");
        provider.remove(&record).await.unwrap();
        assert_eq!(
            lines(&seen),
            [
                "GET /domains/www.example.com",
                "GET /domains/example.com",
                "POST /domains/example.com/records",
                "DELETE /domains/example.com/records/28448433",
            ]
        );
        assert_eq!(
            seen.lock().unwrap()[2].json(),
            json!({"type": "TXT", "name": "_acme-challenge.www", "data": "proof", "ttl": 30})
        );

        let err = provider
            .publish("_acme-challenge.other.org", "x")
            .await
            .unwrap_err();
        assert_eq!(
            err,
            "the DigitalOcean token sees no domain for _acme-challenge.other.org"
        );
        let wrong = DigitalOcean {
            api,
            token: "wrong".into(),
        };
        let err = wrong
            .publish("_acme-challenge.example.com", "x")
            .await
            .unwrap_err();
        assert_eq!(
            err,
            "DigitalOcean answered 401 Unauthorized: Unable to authenticate you"
        );
    }

    /// Records that a publish put up without saying so are found by their
    /// value, on every page of the list, and each is removed: not the
    /// same value in another case. DigitalOcean lists their names as in
    /// the domain.
    #[tokio::test]
    async fn records_are_found_by_their_value() {
        let (api, seen) = fake_api(|asked| {
            let record =
                |id: u64, name: &str, data: &str| json!({"id": id, "type": "TXT", "name": name, "data": data});
            let page = |records: Value, next: Value| {
                let answer = json!({"domain_records": records, "links": {"pages": next}, "meta": {"total": 3}});
                (200, answer.to_string())
            };
            let list = "GET /domains/example.com/records?type=TXT&name=_acme-challenge.www.example.com&per_page=200&page=";
            match asked.line.as_str() {
                "GET /domains/example.com" => (200, r#"{"domain":{"name":"example.com"}}"#.into()),
                line if line == format!("{list}1") => page(
                    json!([record(1, "_acme-challenge.www", "proof"), record(2, "_acme-challenge.www", "Proof")]),
                    json!({"next": "https://api.digitalocean.com/v2/domains/example.com/records?page=2"}),
                ),
                line if line == format!("{list}2") => {
                    page(json!([record(3, "_ACME-challenge.www", "\"proof\"")]), json!({}))
                }
                line if line.starts_with("DELETE /domains/example.com/records/") => (204, String::new()),
                _ => (404, r#"{"id":"not_found","message":"The resource you were accessing could not be found."}"#.into()),
            }
        })
        .await;
        let provider = DigitalOcean {
            api,
            token: "secret".into(),
        };
        let name = "_acme-challenge.www.example.com";
        provider.remove_value(name, "proof").await.unwrap().unwrap();
        let deleted: Vec<String> = (lines(&seen).into_iter())
            .filter(|line| line.starts_with("DELETE"))
            .collect();
        assert_eq!(
            deleted,
            [
                "DELETE /domains/example.com/records/1",
                "DELETE /domains/example.com/records/3"
            ]
        );
    }
}
