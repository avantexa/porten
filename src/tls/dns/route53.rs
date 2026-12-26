//! Amazon Route 53: `acme_dns route53 <access key id> <secret access key>`.
//! The key needs `route53:ListHostedZonesByName`, and
//! `route53:ListResourceRecordSets` and `route53:ChangeResourceRecordSets`
//! on the zones.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ring::{digest, hmac};

use super::{Api, header_safe, quoted, zones_of};
use crate::plugin::DnsProvider;

const API: &str = "https://route53.amazonaws.com";
const VERSION: &str = "2013-04-01";
/// Route 53 is the same in every region, and signed for this one.
const REGION: &str = "us-east-1";
/// How often a change that met another, or came too soon after one, is
/// tried again.
const TRIES: usize = 5;

pub struct Route53 {
    api: String,
    key_id: String,
    secret: String,
}

pub fn create(settings: &[String]) -> Result<Arc<dyn DnsProvider>, String> {
    let [key_id, secret] = settings else {
        return Err("usage: acme_dns route53 <access key id> <secret access key>".into());
    };
    header_safe(key_id, "an access key id")?;
    header_safe(secret, "a secret access key")?;
    Ok(Arc::new(Route53 {
        api: API.to_string(),
        key_id: key_id.clone(),
        secret: secret.clone(),
    }))
}

/// The TXT records at a name: their TTL and values, as Route 53 writes
/// them (in quotes).
#[derive(Clone, Debug, Default, PartialEq)]
struct Set {
    ttl: u64,
    values: Vec<String>,
}

impl Route53 {
    /// Sends a request signed with the key (AWS Signature Version 4), and
    /// returns the answer's body, or Route 53's code and message for one
    /// that failed.
    async fn call(
        &self,
        api: &Api,
        method: &str,
        path: &str,
        query: &str,
        body: &str,
    ) -> Result<String, (String, String)> {
        let url = match query {
            "" => format!("{}{path}", self.api),
            _ => format!("{}{path}?{query}", self.api),
        };
        let parsed = reqwest::Url::parse(&url).map_err(|e| (String::new(), e.to_string()))?;
        let host = match parsed.port() {
            Some(port) => format!("{}:{port}", parsed.host_str().unwrap_or_default()),
            None => parsed.host_str().unwrap_or_default().to_string(),
        };
        let date = amz_date(time::OffsetDateTime::now_utc());
        let headers = [("host", host.as_str()), ("x-amz-date", date.as_str())];
        let authorization = sign(
            &self.key_id,
            &self.secret,
            "route53",
            method,
            path,
            query,
            &headers,
            body.as_bytes(),
        );
        let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap_or_default();
        let request = (api.client.request(method, url))
            .header("X-Amz-Date", &date)
            .header("Authorization", authorization)
            .header("Content-Type", "text/xml")
            .body(body.to_string());
        let (status, answer) = api.send(request).await.map_err(|e| (String::new(), e))?;
        let answer = String::from_utf8_lossy(&answer).to_string();
        if status.is_success() {
            return Ok(answer);
        }
        let code = first(&answer, "Code").unwrap_or_default();
        let message = first(&answer, "Message").filter(|m| !m.is_empty());
        let said = format!(
            "Route 53 answered {status}: {}",
            message.unwrap_or_else(|| "no reason given".to_string())
        );
        Err((code, said))
    }

    /// The public hosted zone that `name` is in.
    async fn zone(&self, api: &Api, name: &str) -> Result<String, String> {
        for candidate in zones_of(name) {
            let path = format!("/{VERSION}/hostedzonesbyname");
            let query = format!("dnsname={candidate}&maxitems=10");
            let answer = (self.call(api, "GET", &path, &query, "").await).map_err(|(_, e)| e)?;
            for zone in all(&answer, "HostedZone") {
                let named = first(&zone, "Name")
                    .is_some_and(|n| n.eq_ignore_ascii_case(&format!("{candidate}.")));
                let private = first(&zone, "PrivateZone").is_some_and(|p| p == "true");
                if named
                    && !private
                    && let Some(id) = first(&zone, "Id")
                {
                    return Ok(id.trim_start_matches("/hostedzone/").to_string());
                }
            }
        }
        Err(format!(
            "the Route 53 key sees no public hosted zone for {name}"
        ))
    }

    /// The TXT records at `name` in `zone`.
    async fn records(&self, api: &Api, zone: &str, name: &str) -> Result<Set, (String, String)> {
        let path = format!("/{VERSION}/hostedzone/{zone}/rrset");
        let query = format!("maxitems=1&name={name}&type=TXT");
        let answer = self.call(api, "GET", &path, &query, "").await?;
        // The list starts at the name, and has the next one if it is not
        // there.
        let Some(set) = all(&answer, "ResourceRecordSet").into_iter().next() else {
            return Ok(Set::default());
        };
        let named =
            first(&set, "Name").is_some_and(|n| n.eq_ignore_ascii_case(&format!("{name}.")));
        if !named || first(&set, "Type").as_deref() != Some("TXT") {
            return Ok(Set::default());
        }
        Ok(Set {
            ttl: first(&set, "TTL")
                .and_then(|t| t.parse().ok())
                .unwrap_or(60),
            values: all(&set, "Value"),
        })
    }

    /// Adds `value` to the TXT records at `name`, or takes it out. Route 53
    /// changes a set of records as a whole: the old set is deleted and the
    /// new one created in one change, which fails if the set is no longer
    /// the one that was read, and is then tried again.
    async fn change(&self, zone: &str, name: &str, value: &str, add: bool) -> Result<(), String> {
        let api = Api::new("Route 53")?;
        let value = quoted(value);
        let mut failed = String::new();
        for attempt in 0..TRIES {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
            }
            let old = match self.records(&api, zone, name).await {
                Ok(old) => old,
                Err((code, e)) if again(&code) => {
                    failed = e;
                    continue;
                }
                Err((_, e)) => return Err(e),
            };
            if old.values.contains(&value) == add {
                return Ok(());
            }
            let mut new = old.clone();
            new.values.retain(|v| *v != value);
            if add {
                new.ttl = if old.values.is_empty() { 60 } else { old.ttl };
                new.values.push(value.clone());
            }
            let mut changes = String::new();
            for (action, set) in [("DELETE", &old), ("CREATE", &new)] {
                if !set.values.is_empty() {
                    changes += &change_xml(action, name, set);
                }
            }
            let body = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/{VERSION}/\"><ChangeBatch><Changes>{changes}</Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"
            );
            let path = format!("/{VERSION}/hostedzone/{zone}/rrset/");
            match self.call(&api, "POST", &path, "", &body).await {
                Ok(_) => return Ok(()),
                // The set changed since it was read.
                Err((code, e)) if again(&code) || code == "InvalidChangeBatch" => failed = e,
                Err((_, e)) => return Err(e),
            }
        }
        Err(failed)
    }
}

/// An answer that says to try again later.
fn again(code: &str) -> bool {
    matches!(code, "Throttling" | "PriorRequestNotComplete")
}

fn change_xml(action: &str, name: &str, set: &Set) -> String {
    let records: String = (set.values.iter())
        .map(|v| {
            format!(
                "<ResourceRecord><Value>{}</Value></ResourceRecord>",
                escape(v)
            )
        })
        .collect();
    format!(
        "<Change><Action>{action}</Action><ResourceRecordSet><Name>{name}.</Name><Type>TXT</Type><TTL>{}</TTL><ResourceRecords>{records}</ResourceRecords></ResourceRecordSet></Change>",
        set.ttl
    )
}

/// The text of each `<tag>` element in `xml`, with what the elements hold.
fn all(xml: &str, tag: &str) -> Vec<String> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut found = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let inside = &rest[start + open.len()..];
        let Some(end) = inside.find(&close) else {
            break;
        };
        found.push(unescape(&inside[..end]));
        rest = &inside[end + close.len()..];
    }
    found
}

fn first(xml: &str, tag: &str) -> Option<String> {
    all(xml, tag).into_iter().next()
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn unescape(text: &str) -> String {
    (text
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">"))
    .replace("&amp;", "&")
}

/// The time as AWS writes it in a signature: `20150830T123600Z`.
fn amz_date(now: time::OffsetDateTime) -> String {
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        now.month() as u8,
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The `Authorization` header of a request signed with AWS Signature
/// Version 4, for `headers` (lower case, in order; `x-amz-date` among
/// them) and a query whose names and values need no escaping, in order.
#[allow(clippy::too_many_arguments)]
fn sign(
    key_id: &str,
    secret: &str,
    service: &str,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> String {
    let date = (headers.iter())
        .find(|(name, _)| *name == "x-amz-date")
        .map_or("", |(_, value)| value);
    let day = &date[..date.len().min(8)];
    let canonical_headers: String = (headers.iter())
        .map(|(name, value)| format!("{name}:{}\n", value.trim()))
        .collect();
    let signed: Vec<&str> = headers.iter().map(|(name, _)| *name).collect();
    let signed = signed.join(";");
    let canonical = format!(
        "{method}\n{path}\n{query}\n{canonical_headers}\n{signed}\n{}",
        hex(digest::digest(&digest::SHA256, body).as_ref())
    );
    let scope = format!("{day}/{REGION}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",
        hex(digest::digest(&digest::SHA256, canonical.as_bytes()).as_ref())
    );
    let mac = |key: &[u8], data: &str| {
        let key = hmac::Key::new(hmac::HMAC_SHA256, key);
        hmac::sign(&key, data.as_bytes()).as_ref().to_vec()
    };
    let mut key = mac(format!("AWS4{secret}").as_bytes(), day);
    for part in [REGION, service, "aws4_request"] {
        key = mac(&key, part);
    }
    let signature = hex(&mac(&key, &to_sign));
    format!(
        "AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={signed}, Signature={signature}"
    )
}

#[async_trait]
impl DnsProvider for Route53 {
    /// The record is remembered as `<zone id> <name> <value>`.
    async fn publish(&self, name: &str, value: &str) -> Result<String, String> {
        let zone = self.zone(&Api::new("Route 53")?, name).await?;
        self.change(&zone, name, value, true).await?;
        Ok(format!("{zone} {name} {value}"))
    }

    async fn remove(&self, record: &str) -> Result<(), String> {
        let [zone, name, value] = record.split(' ').collect::<Vec<_>>()[..] else {
            return Err("this is not a record that was published here".into());
        };
        self.change(zone, name, value, false).await
    }

    async fn remove_value(&self, name: &str, value: &str) -> Option<Result<(), String>> {
        let removed = async {
            let api = Api::new("Route 53")?;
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

    /// The example that AWS gives with its description of the signature.
    #[test]
    fn signs_as_aws_does() {
        let authorization = sign(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "iam",
            "GET",
            "/",
            "Action=ListUsers&Version=2010-05-08",
            &[
                (
                    "content-type",
                    "application/x-www-form-urlencoded; charset=utf-8",
                ),
                ("host", "iam.amazonaws.com"),
                ("x-amz-date", "20150830T123600Z"),
            ],
            b"",
        );
        assert_eq!(
            authorization,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
        let at = time::macros::datetime!(2015-08-30 12:36:00 UTC);
        assert_eq!(amz_date(at), "20150830T123600Z");
    }

    #[tokio::test]
    async fn adds_a_value_to_the_set_at_the_name_and_takes_it_out_again() {
        // The values at _acme-challenge.www.example.com, and whether the
        // next change is to find them changed meanwhile.
        let values = Arc::new(Mutex::new((vec!["\"other\"".to_string()], true)));
        let kept = values.clone();
        let (api, seen) = fake_api(move |asked| {
            if !asked.head.contains("authorization: aws4-hmac-sha256 credential=akid/") {
                return (403, "<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code><Message>bad</Message></Error></ErrorResponse>".into());
            }
            let mut values = kept.lock().unwrap();
            let line = asked.line.as_str();
            if line == "GET /2013-04-01/hostedzonesbyname?dnsname=example.com&maxitems=10" {
                let zones = "<HostedZone><Id>/hostedzone/ZPRIVATE</Id><Name>example.com.</Name><Config><PrivateZone>true</PrivateZone></Config></HostedZone><HostedZone><Id>/hostedzone/Z1</Id><Name>example.com.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone>";
                (200, format!("<ListHostedZonesByNameResponse><HostedZones>{zones}</HostedZones></ListHostedZonesByNameResponse>"))
            } else if line.starts_with("GET /2013-04-01/hostedzonesbyname?") {
                (200, "<ListHostedZonesByNameResponse><HostedZones><HostedZone><Id>/hostedzone/Z9</Id><Name>zzz.com.</Name></HostedZone></HostedZones></ListHostedZonesByNameResponse>".into())
            } else if line == "GET /2013-04-01/hostedzone/Z1/rrset?maxitems=1&name=_acme-challenge.www.example.com&type=TXT" {
                let set = match values.0.is_empty() {
                    true => "<ResourceRecordSet><Name>www.example.com.</Name><Type>A</Type></ResourceRecordSet>".to_string(),
                    false => format!(
                        "<ResourceRecordSet><Name>_acme-challenge.www.example.com.</Name><Type>TXT</Type><TTL>300</TTL><ResourceRecords>{}</ResourceRecords></ResourceRecordSet>",
                        values.0.iter().map(|v| format!("<ResourceRecord><Value>{v}</Value></ResourceRecord>")).collect::<String>()
                    ),
                };
                (200, format!("<ListResourceRecordSetsResponse><ResourceRecordSets>{set}</ResourceRecordSets></ListResourceRecordSetsResponse>"))
            } else if line == "POST /2013-04-01/hostedzone/Z1/rrset/" {
                if std::mem::replace(&mut values.1, false) {
                    return (400, "<ErrorResponse><Error><Code>InvalidChangeBatch</Code><Message>it changed</Message></Error></ErrorResponse>".into());
                }
                let created = asked.body.split("<Action>CREATE</Action>").nth(1).unwrap_or_default();
                values.0 = all(created, "Value");
                (200, "<ChangeResourceRecordSetsResponse><ChangeInfo><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>".into())
            } else {
                (404, "<ErrorResponse><Error><Code>NoSuchHostedZone</Code><Message>none</Message></Error></ErrorResponse>".into())
            }
        })
        .await;
        let provider = Route53 {
            api: api.clone(),
            key_id: "AKID".into(),
            secret: "secret".into(),
        };
        let name = "_acme-challenge.www.example.com";
        let record = provider.publish(name, "proof").await.unwrap();
        assert_eq!(record, format!("Z1 {name} proof"));
        assert_eq!(values.lock().unwrap().0, ["\"other\"", "\"proof\""]);
        let all_lines = lines(&seen);
        assert_eq!(
            all_lines.iter().filter(|l| l.starts_with("POST")).count(),
            2,
            "{all_lines:?}"
        );
        let change = seen.lock().unwrap().last().unwrap().body.clone();
        assert!(change.contains("<Change><Action>DELETE</Action><ResourceRecordSet><Name>_acme-challenge.www.example.com.</Name><Type>TXT</Type><TTL>300</TTL><ResourceRecords><ResourceRecord><Value>\"other\"</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></Change><Change><Action>CREATE</Action>"), "{change}");

        provider.remove(&record).await.unwrap();
        assert_eq!(values.lock().unwrap().0, ["\"other\""]);
        provider.remove(&format!("Z1 {name} other")).await.unwrap();
        assert!(values.lock().unwrap().0.is_empty());
        let change = seen.lock().unwrap().last().unwrap().body.clone();
        assert!(!change.contains("CREATE"), "{change}");

        let err = provider
            .publish("_acme-challenge.other.org", "x")
            .await
            .unwrap_err();
        assert_eq!(
            err,
            "the Route 53 key sees no public hosted zone for _acme-challenge.other.org"
        );
        let wrong = Route53 {
            api,
            key_id: "other".into(),
            secret: "secret".into(),
        };
        let err = wrong.publish(name, "x").await.unwrap_err();
        assert_eq!(err, "Route 53 answered 403 Forbidden: bad");
    }
}
