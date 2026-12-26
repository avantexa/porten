//! Porkbun: `acme_dns porkbun <API key> <secret API key>`.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};

use super::{Api, header_safe, refusal, same_name, unquoted, with_json, within, zones_of};
use crate::plugin::DnsProvider;

const API: &str = "https://api.porkbun.com/api/json/v3";

pub struct Porkbun {
    api: String,
    key: String,
    secret: String,
}

pub fn create(settings: &[String]) -> Result<Arc<dyn DnsProvider>, String> {
    let [key, secret] = settings else {
        return Err("usage: acme_dns porkbun <API key> <secret API key>".into());
    };
    header_safe(key, "an API key")?;
    header_safe(secret, "a secret API key")?;
    Ok(Arc::new(Porkbun {
        api: API.to_string(),
        key: key.clone(),
        secret: secret.clone(),
    }))
}

/// A record's id, which Porkbun gives as a number or as a string.
fn id_of(record: &Value) -> Option<String> {
    match &record["id"] {
        Value::Number(id) => Some(id.to_string()),
        Value::String(id) => Some(id.clone()),
        _ => None,
    }
}

/// What Porkbun says of a domain that is not in the account.
const NOT_HERE: [&str; 2] = ["INVALID_DOMAIN", "DOMAIN_NOT_FOUND"];

impl Porkbun {
    /// Sends `body`, with the keys, to `path`. Porkbun's answer, or the
    /// code of its refusal with what it said.
    async fn call(
        &self,
        api: &Api,
        path: &str,
        mut body: Value,
    ) -> Result<Value, (Option<String>, String)> {
        body["apikey"] = self.key.clone().into();
        body["secretapikey"] = self.secret.clone().into();
        let request = with_json(api.client.post(format!("{}{path}", self.api)), &body);
        let (status, body) = api.send(request).await.map_err(|e| (None, e))?;
        let answer = api.json(status, &body).map_err(|e| (None, e))?;
        if answer["status"] == "SUCCESS" {
            return Ok(answer);
        }
        let code = answer["code"].as_str().map(str::to_string);
        Err((code, refusal("Porkbun", status, answer["message"].as_str())))
    }

    /// The domain of the account that `name` is in.
    async fn zone(&self, api: &Api, name: &str) -> Result<String, String> {
        for candidate in zones_of(name) {
            let path = format!(
                "/dns/retrieveByNameType/{candidate}/TXT/{}",
                within(name, candidate, "")
            );
            match self.call(api, &path, json!({})).await {
                Ok(_) => return Ok(candidate.to_string()),
                Err((Some(code), _)) if NOT_HERE.contains(&code.as_str()) => {}
                Err((_, e)) => return Err(e),
            }
        }
        Err(format!(
            "the Porkbun keys see no domain for {name} (API access has to be on for the domain)"
        ))
    }
}

#[async_trait]
impl DnsProvider for Porkbun {
    /// The record is remembered as `<domain>/<record id>`.
    async fn publish(&self, name: &str, value: &str) -> Result<String, String> {
        let api = Api::new("Porkbun")?;
        let zone = self.zone(&api, name).await?;
        let record = json!({
            "name": within(name, &zone, ""),
            "type": "TXT",
            "content": value,
            // The shortest that Porkbun takes.
            "ttl": 600,
        });
        let created = (self
            .call(&api, &format!("/dns/create/{zone}"), record)
            .await)
            .map_err(|(_, e)| e)?;
        let id = id_of(&created).ok_or("Porkbun created a record without an id")?;
        Ok(format!("{zone}/{id}"))
    }

    async fn remove(&self, record: &str) -> Result<(), String> {
        let (zone, id) = record
            .split_once('/')
            .ok_or("this is not a record that was published here")?;
        let api = Api::new("Porkbun")?;
        let path = format!("/dns/delete/{zone}/{id}");
        match self.call(&api, &path, json!({})).await {
            Ok(_) => Ok(()),
            // Gone already: removed by another process, or by hand.
            Err((Some(code), _)) if code == "INVALID_RECORD_ID" => Ok(()),
            Err((_, e)) => Err(e),
        }
    }

    /// Each record that holds the value, by its id: Porkbun's removal by
    /// name and type would take those of other orders at the name too.
    async fn remove_value(&self, name: &str, value: &str) -> Option<Result<(), String>> {
        let removed = async {
            let api = Api::new("Porkbun")?;
            let zone = self.zone(&api, name).await?;
            let path = format!(
                "/dns/retrieveByNameType/{zone}/TXT/{}",
                within(name, &zone, "")
            );
            let listed = (self.call(&api, &path, json!({})).await).map_err(|(_, e)| e)?;
            let records = listed["records"]
                .as_array()
                .ok_or("Porkbun listed no records")?;
            for record in records {
                let (Some(at), Some(content)) =
                    (record["name"].as_str(), record["content"].as_str())
                else {
                    continue;
                };
                if same_name(at, name) && unquoted(content) == value {
                    let id = id_of(record).ok_or("Porkbun listed a record without an id")?;
                    self.remove(&format!("{zone}/{id}")).await?;
                }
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

    /// A record that is gone already is as good as removed.
    #[tokio::test]
    async fn a_record_that_is_gone_is_as_good_as_removed() {
        let (api, _) = fake_api(|asked| match asked.line.as_str() {
            "POST /dns/delete/example.com/1" => (
                400,
                r#"{"status":"ERROR","code":"INVALID_RECORD_ID","message":"DNS record ID was not found."}"#.into(),
            ),
            _ => (
                403,
                r#"{"status":"ERROR","code":"DOMAIN_NOT_ALLOWED","message":"Not allowed."}"#.into(),
            ),
        })
        .await;
        let provider = Porkbun {
            api,
            key: "pk1".into(),
            secret: "sk1".into(),
        };
        provider.remove("example.com/1").await.unwrap();
        let e = provider.remove("example.org/1").await.unwrap_err();
        assert!(e.contains("Not allowed"), "{e}");
    }

    #[tokio::test]
    async fn publishes_and_removes_a_record() {
        let (api, seen) = fake_api(|asked| {
            let body = asked.json();
            if body["apikey"] != "pk1" || body["secretapikey"] != "sk1" {
                return (
                    403,
                    r#"{"status":"ERROR","message":"Invalid API key."}"#.into(),
                );
            }
            match asked.line.as_str() {
                "POST /dns/retrieveByNameType/example.com/TXT/_acme-challenge.www" => {
                    (200, r#"{"status":"SUCCESS","records":[]}"#.into())
                }
                "POST /dns/create/example.com" => {
                    (200, r#"{"status":"SUCCESS","id":106926659}"#.into())
                }
                "POST /dns/delete/example.com/106926659" => (200, r#"{"status":"SUCCESS"}"#.into()),
                _ => (
                    400,
                    r#"{"status":"ERROR","code":"INVALID_DOMAIN","message":"Invalid domain."}"#
                        .into(),
                ),
            }
        })
        .await;
        let provider = Porkbun {
            api: api.clone(),
            key: "pk1".into(),
            secret: "sk1".into(),
        };
        let record = provider
            .publish("_acme-challenge.www.example.com", "proof")
            .await
            .unwrap();
        assert_eq!(record, "example.com/106926659");
        provider.remove(&record).await.unwrap();
        assert_eq!(
            lines(&seen),
            [
                "POST /dns/retrieveByNameType/_acme-challenge.www.example.com/TXT/",
                "POST /dns/retrieveByNameType/www.example.com/TXT/_acme-challenge",
                "POST /dns/retrieveByNameType/example.com/TXT/_acme-challenge.www",
                "POST /dns/create/example.com",
                "POST /dns/delete/example.com/106926659",
            ]
        );
        assert_eq!(
            seen.lock().unwrap()[3].json(),
            json!({"apikey": "pk1", "secretapikey": "sk1", "name": "_acme-challenge.www", "type": "TXT", "content": "proof", "ttl": 600})
        );

        let wrong = Porkbun {
            api,
            key: "pk1".into(),
            secret: "wrong".into(),
        };
        let err = wrong
            .publish("_acme-challenge.example.com", "x")
            .await
            .unwrap_err();
        assert_eq!(err, "Porkbun answered 403 Forbidden: Invalid API key.");
    }

    /// Records that a publish put up without saying so are found by their
    /// value, and each is removed by its id: not another value at the name.
    #[tokio::test]
    async fn records_are_found_by_their_value() {
        let (api, seen) = fake_api(|asked| match asked.line.as_str() {
            "POST /dns/retrieveByNameType/example.com/TXT/_acme-challenge" => (
                200,
                json!({"status": "SUCCESS", "records": [
                    {"id": "11", "name": "_acme-challenge.example.com", "type": "TXT", "content": "proof"},
                    {"id": 12, "name": "_acme-challenge.example.com", "type": "TXT", "content": "other"},
                    {"id": 13, "name": "_ACME-challenge.example.com", "type": "TXT", "content": "\"proof\""},
                ]})
                .to_string(),
            ),
            line if line.starts_with("POST /dns/delete/example.com/") => {
                (200, r#"{"status":"SUCCESS"}"#.into())
            }
            _ => (
                400,
                r#"{"status":"ERROR","code":"DOMAIN_NOT_FOUND","message":"Not here."}"#.into(),
            ),
        })
        .await;
        let provider = Porkbun {
            api,
            key: "pk1".into(),
            secret: "sk1".into(),
        };
        let name = "_acme-challenge.example.com";
        provider.remove_value(name, "proof").await.unwrap().unwrap();
        let deleted: Vec<String> = (lines(&seen).into_iter())
            .filter(|line| line.starts_with("POST /dns/delete"))
            .collect();
        assert_eq!(
            deleted,
            [
                "POST /dns/delete/example.com/11",
                "POST /dns/delete/example.com/13"
            ]
        );
    }
}
