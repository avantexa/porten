//! Cloudflare: `acme_dns cloudflare <API token>`.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{Value, json};

use super::{Api, header_safe, same_name, unquoted, with_json, zones_of};
use crate::plugin::DnsProvider;

const API: &str = "https://api.cloudflare.com/client/v4";

pub struct Cloudflare {
    api: String,
    token: String,
}

pub fn create(settings: &[String]) -> Result<Arc<dyn DnsProvider>, String> {
    let [token] = settings else {
        return Err("usage: acme_dns cloudflare <API token>".into());
    };
    header_safe(token, "an API token")?;
    Ok(Arc::new(Cloudflare::with_api(API, token)))
}

/// Cloudflare's code for a record that does not exist.
const RECORD_GONE: u64 = 81044;
/// Cloudflare's codes for a record that is there already, as one that a
/// try before put up and was not told so: "An identical record already
/// exists", and "The record already exists" of older answers.
const RECORD_THERE: [u64; 2] = [81058, 81057];
/// Records asked for at a time.
const PAGE: usize = 100;

/// The codes of the errors that an answer gives.
fn codes(body: &[u8]) -> Vec<u64> {
    let answer: Value = serde_json::from_slice(body).unwrap_or_default();
    let errors = answer["errors"].as_array().into_iter().flatten();
    errors.filter_map(|e| e["code"].as_u64()).collect()
}

impl Cloudflare {
    fn with_api(api: &str, token: &str) -> Cloudflare {
        Cloudflare {
            api: api.to_string(),
            token: token.to_string(),
        }
    }

    /// Sends a request and returns the `result` of a successful answer.
    async fn call(&self, api: &Api, request: reqwest::RequestBuilder) -> Result<Value, String> {
        let (status, body) = api.send(request.bearer_auth(&self.token)).await?;
        Self::read(api, status, &body)
    }

    /// The `result` of a successful answer.
    fn read(api: &Api, status: reqwest::StatusCode, body: &[u8]) -> Result<Value, String> {
        Self::whole(api, status, body).map(|mut answer| answer["result"].take())
    }

    /// A successful answer.
    fn whole(api: &Api, status: reqwest::StatusCode, body: &[u8]) -> Result<Value, String> {
        let answer = api.json(status, body)?;
        if answer["success"] != true {
            let errors: Vec<&str> = (answer["errors"].as_array().into_iter().flatten())
                .filter_map(|e| e["message"].as_str())
                .collect();
            return Err(format!(
                "Cloudflare answered {status}: {}",
                if errors.is_empty() {
                    "no reason given".to_string()
                } else {
                    errors.join("; ")
                }
            ));
        }
        Ok(answer)
    }

    /// The ids of the TXT records at `name` in `zone` that hold `value`,
    /// from every page of the list. Compared here: Cloudflare's filter of
    /// content takes no heed of case, which the value does, and the
    /// content is listed with the quotes it was given.
    async fn holding(
        &self,
        api: &Api,
        zone: &str,
        name: &str,
        value: &str,
    ) -> Result<Vec<String>, String> {
        let mut ids = Vec::new();
        for page in 1.. {
            let url = format!(
                "{}/zones/{zone}/dns_records?type=TXT&name.exact={name}&per_page={PAGE}&page={page}",
                self.api
            );
            let (status, body) = api
                .send(api.client.get(url).bearer_auth(&self.token))
                .await?;
            let answer = Self::whole(api, status, &body)?;
            let records = (answer["result"].as_array()).ok_or("Cloudflare listed no records")?;
            for record in records {
                let (Some(listed), Some(content)) =
                    (record["name"].as_str(), record["content"].as_str())
                else {
                    continue;
                };
                if same_name(listed, name) && unquoted(content) == value {
                    let id = (record["id"].as_str())
                        .ok_or("Cloudflare listed a record without an id")?;
                    ids.push(id.to_string());
                }
            }
            let last = match answer["result_info"]["total_pages"].as_u64() {
                Some(pages) => page >= pages,
                None => records.len() < PAGE,
            };
            if last {
                break;
            }
        }
        Ok(ids)
    }

    /// The zone that `name` belongs to: the longest parent domain the token
    /// can see.
    async fn zone(&self, api: &Api, name: &str) -> Result<String, String> {
        for candidate in zones_of(name) {
            // Host names need no escaping in a query.
            let request = api
                .client
                .get(format!("{}/zones?name={candidate}", self.api));
            if let Some(id) = self.call(api, request).await?[0]["id"].as_str() {
                return Ok(id.to_string());
            }
        }
        Err(format!(
            "the Cloudflare token sees no zone for {name} (it needs Zone:Read and DNS:Edit on the domain)"
        ))
    }
}

#[async_trait]
impl DnsProvider for Cloudflare {
    /// The record is remembered as `<zone id>/<record id>`.
    async fn publish(&self, name: &str, value: &str) -> Result<String, String> {
        let api = Api::new("Cloudflare")?;
        let zone = self.zone(&api, name).await?;
        let record = json!({
            "type": "TXT",
            "name": name,
            "content": format!("\"{value}\""),
            "ttl": 60,
        });
        let request = with_json(
            api.client
                .post(format!("{}/zones/{zone}/dns_records", self.api)),
            &record,
        );
        let (status, body) = api.send(request.bearer_auth(&self.token)).await?;
        if codes(&body).iter().any(|code| RECORD_THERE.contains(code)) {
            let ids = self.holding(&api, &zone, name, value).await?;
            let id = (ids.into_iter().next())
                .ok_or("Cloudflare says that the record is there, and does not list it")?;
            return Ok(format!("{zone}/{id}"));
        }
        let created = Self::read(&api, status, &body)?;
        let id = created["id"]
            .as_str()
            .ok_or("Cloudflare created a record without an id")?;
        Ok(format!("{zone}/{id}"))
    }

    async fn remove(&self, record: &str) -> Result<(), String> {
        let (zone, id) = record
            .split_once('/')
            .ok_or("this is not a record that was published here")?;
        let api = Api::new("Cloudflare")?;
        let request = (api.client).delete(format!("{}/zones/{zone}/dns_records/{id}", self.api));
        let (status, body) = api.send(request.bearer_auth(&self.token)).await?;
        // Gone already, removed by another process or by hand: "Record
        // does not exist." A zone that is not there is another error.
        if status == reqwest::StatusCode::NOT_FOUND && codes(&body).contains(&RECORD_GONE) {
            return Ok(());
        }
        Self::read(&api, status, &body).map(|_| ())
    }

    async fn remove_value(&self, name: &str, value: &str) -> Option<Result<(), String>> {
        let removed = async {
            let api = Api::new("Cloudflare")?;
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
    use super::super::challenge_name;
    use super::super::tests::{fake_api, lines};
    use super::*;

    /// Knows the zone `example.com`, for the token `secret`.
    async fn cloudflare() -> (String, super::super::tests::Seen) {
        fake_api(|asked| {
            let (status, answer) = if !asked.head.contains("authorization: bearer secret") {
                (
                    403,
                    r#"{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}],"result":null}"#,
                )
            } else if asked.line == "GET /zones?name=example.com" {
                (
                    200,
                    r#"{"success":true,"errors":[],"result":[{"id":"zone1","name":"example.com"}]}"#,
                )
            } else if asked.line.starts_with("GET /zones?") {
                (200, r#"{"success":true,"errors":[],"result":[]}"#)
            } else if asked.line == "POST /zones/zone1/dns_records"
                || asked.line == "DELETE /zones/zone1/dns_records/rec1"
            {
                (200, r#"{"success":true,"errors":[],"result":{"id":"rec1"}}"#)
            } else {
                (
                    404,
                    r#"{"success":false,"errors":[{"code":1,"message":"unexpected request"}]}"#,
                )
            };
            (status, answer.to_string())
        })
        .await
    }

    #[tokio::test]
    async fn publishes_and_removes_a_record() {
        let (api, seen) = cloudflare().await;
        let cloudflare = Cloudflare::with_api(&api, "secret");

        let name = challenge_name("*.app.example.com");
        let record = cloudflare.publish(&name, "proof").await.unwrap();
        cloudflare.remove(&record).await.unwrap();

        // The zone is found by walking up from the record's name.
        assert_eq!(
            lines(&seen),
            [
                "GET /zones?name=_acme-challenge.app.example.com",
                "GET /zones?name=app.example.com",
                "GET /zones?name=example.com",
                "POST /zones/zone1/dns_records",
                "DELETE /zones/zone1/dns_records/rec1",
            ]
        );
        assert_eq!(
            seen.lock().unwrap()[3].json(),
            json!({"type": "TXT", "name": name, "content": "\"proof\"", "ttl": 60})
        );
    }

    /// A record that is gone already is as good as removed; a zone that is
    /// not there is still an error.
    #[tokio::test]
    async fn a_record_that_is_gone_is_as_good_as_removed() {
        let (api, _) = fake_api(|asked| match asked.line.as_str() {
            "DELETE /zones/zone1/dns_records/gone" => (
                404,
                r#"{"success":false,"errors":[{"code":81044,"message":"Record does not exist."}],"result":null}"#.into(),
            ),
            _ => (
                404,
                r#"{"success":false,"errors":[{"code":7003,"message":"Could not route to the zone"}],"result":null}"#.into(),
            ),
        })
        .await;
        let cloudflare = Cloudflare::with_api(&api, "secret");
        cloudflare.remove("zone1/gone").await.unwrap();
        let e = cloudflare.remove("nozone/rec1").await.unwrap_err();
        assert!(e.contains("Could not route"), "{e}");
    }

    #[tokio::test]
    async fn explains_failures() {
        let (api, _) = cloudflare().await;
        let wrong = Cloudflare::with_api(&api, "wrong");
        let err = wrong
            .publish("_acme-challenge.example.com", "x")
            .await
            .err()
            .unwrap();
        assert_eq!(
            err,
            "Cloudflare answered 403 Forbidden: Invalid access token"
        );
        assert!(!err.contains("wrong"));

        let right = Cloudflare::with_api(&api, "secret");
        let err = right
            .publish("_acme-challenge.other.org", "x")
            .await
            .err()
            .unwrap();
        assert!(
            err.contains("sees no zone for _acme-challenge.other.org"),
            "{err}"
        );
    }

    /// Records that a publish put up without saying so are found by their
    /// value, on every page of the list, and each is removed: not another
    /// value at the name, nor the same in another case. A publish that
    /// finds its record there already takes that one.
    #[tokio::test]
    async fn records_are_found_by_their_value() {
        let (api, seen) = fake_api(|asked| {
            let ok = |result: Value, info: Value| {
                let answer = json!({"success": true, "errors": [], "result": result, "result_info": info});
                (200, answer.to_string())
            };
            let record = |id: &str, name: &str, content: &str| {
                json!({"id": id, "type": "TXT", "name": name, "content": content})
            };
            let list = "GET /zones/zone1/dns_records?type=TXT&name.exact=_acme-challenge.example.com&per_page=100&page=";
            match asked.line.as_str() {
                "GET /zones?name=example.com" => ok(json!([{"id": "zone1"}]), json!({})),
                line if line.starts_with("GET /zones?") => ok(json!([]), json!({})),
                line if line == format!("{list}1") => ok(
                    json!([
                        record("a", "_acme-challenge.example.com", "\"proof\""),
                        record("b", "_acme-challenge.example.com", "\"other\""),
                        record("c", "_acme-challenge.example.com", "\"PROOF\""),
                    ]),
                    json!({"page": 1, "total_pages": 2}),
                ),
                line if line == format!("{list}2") => ok(
                    json!([record("d", "_ACME-Challenge.example.com.", "proof")]),
                    json!({"page": 2, "total_pages": 2}),
                ),
                "POST /zones/zone1/dns_records" => (
                    400,
                    r#"{"success":false,"errors":[{"code":81058,"message":"An identical record already exists."}],"result":null}"#.into(),
                ),
                line if line.starts_with("DELETE /zones/zone1/dns_records/") => {
                    ok(json!({"id": "x"}), json!({}))
                }
                _ => (
                    404,
                    r#"{"success":false,"errors":[{"code":1,"message":"unexpected request"}]}"#.into(),
                ),
            }
        })
        .await;
        let cloudflare = Cloudflare::with_api(&api, "secret");
        let name = "_acme-challenge.example.com";
        cloudflare
            .remove_value(name, "proof")
            .await
            .unwrap()
            .unwrap();
        let deleted: Vec<String> = (lines(&seen).into_iter())
            .filter(|line| line.starts_with("DELETE"))
            .collect();
        assert_eq!(
            deleted,
            [
                "DELETE /zones/zone1/dns_records/a",
                "DELETE /zones/zone1/dns_records/d"
            ]
        );
        assert_eq!(cloudflare.publish(name, "proof").await.unwrap(), "zone1/a");
    }
}
