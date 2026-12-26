//! RFC 2136: the zone's own nameserver is told to add the record and to
//! remove it again (DNS UPDATE), each message signed with a TSIG key
//! (RFC 8945), as BIND, Knot, PowerDNS and Technitium take it.
//!
//! `acme_dns rfc2136 <server> [<key name> <algorithm> <secret>]`: the
//! server as a name or address, with its port if it is not 53; the key as
//! the server knows it, with `hmac-sha256`, `hmac-sha384` or `hmac-sha512`
//! and its secret in base64, as `tsig-keygen` writes them. Without a key
//! the updates go unsigned, for a server that lets them in by address.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine;
use hickory_proto::op::{Message, ResponseCode, update_message};
use hickory_proto::rr::rdata::TXT;
use hickory_proto::rr::rdata::tsig::TsigAlgorithm;
use hickory_proto::rr::{Name, RData, Record, RecordSet, RecordType, TSigner};

use super::lookup;
use crate::plugin::DnsProvider;

/// How long resolvers may keep the record: it is there for a minute or two.
const TTL: u32 = 60;

/// How far apart the clocks of the proxy and the server may be, as BIND
/// has it.
const FUDGE: u16 = 300;

struct Rfc2136 {
    /// `host:port`, looked up whenever it is used.
    server: String,
    key: Option<TSigner>,
}

pub fn create(settings: &[String]) -> Result<Arc<dyn DnsProvider>, String> {
    let (server, key) = match settings {
        [server] => (server, None),
        [server, name, algorithm, secret] => (server, Some(signer(name, algorithm, secret)?)),
        _ => {
            return Err(
                "rfc2136 takes the server, and the name, algorithm and secret of its key, \
                        if it has one"
                    .to_string(),
            );
        }
    };
    Ok(Arc::new(Rfc2136 {
        server: with_port(server)?,
        key,
    }))
}

/// The server as `host:port`, port 53 where none is said.
fn with_port(server: &str) -> Result<String, String> {
    if server.is_empty() || server.contains(['/', ' ']) {
        return Err(format!("\"{server}\" is not a nameserver"));
    }
    if server.parse::<std::net::SocketAddr>().is_ok() {
        return Ok(server.to_string());
    }
    // An IPv6 address without brackets has colons of its own.
    if let Ok(address) = server.parse::<std::net::IpAddr>() {
        return Ok(std::net::SocketAddr::new(address, 53).to_string());
    }
    match server.rsplit_once(':') {
        Some((_, port)) if port.parse::<u16>().is_err() => {
            Err(format!("\"{server}\" does not end with a port"))
        }
        Some(_) => Ok(server.to_string()),
        None => Ok(format!("{server}:53")),
    }
}

fn signer(name: &str, algorithm: &str, secret: &str) -> Result<TSigner, String> {
    let algorithm = match algorithm
        .trim_end_matches('.')
        .to_ascii_lowercase()
        .as_str()
    {
        "hmac-sha256" => TsigAlgorithm::HmacSha256,
        "hmac-sha384" => TsigAlgorithm::HmacSha384,
        "hmac-sha512" => TsigAlgorithm::HmacSha512,
        // Not repeated: written in the wrong place, it is the secret.
        _ => return Err("the algorithm is not hmac-sha256, hmac-sha384 or hmac-sha512".into()),
    };
    let secret = base64::engine::general_purpose::STANDARD
        .decode(secret)
        .map_err(|_| "the secret of the key is not in base64".to_string())?;
    if secret.is_empty() {
        return Err("the secret of the key is empty".to_string());
    }
    let name = lookup::name(name)?;
    TSigner::new(secret, algorithm, name, FUDGE).map_err(|e| e.to_string())
}

impl Rfc2136 {
    async fn address(&self) -> Result<std::net::SocketAddr, String> {
        let mut found = tokio::net::lookup_host(&self.server)
            .await
            .map_err(|e| format!("cannot find {}: {e}", self.server))?;
        found
            .next()
            .ok_or_else(|| format!("cannot find {}", self.server))
    }

    /// The zone `name` is in, as the server says: the owner of the SOA
    /// record it answers with, for the zone's own name or for a name in it.
    async fn zone(&self, server: std::net::SocketAddr, name: &Name) -> Result<Name, String> {
        let answer = lookup::ask(server, name, RecordType::SOA, false).await?;
        let records = answer.answers.iter().chain(&answer.authorities);
        let soa = records
            .into_iter()
            .find(|record| record.record_type() == RecordType::SOA && record.name.zone_of(name));
        soa.map(|soa| soa.name.clone()).ok_or_else(|| {
            let name = lookup::text(name);
            match answer.metadata.response_code {
                ResponseCode::NoError | ResponseCode::NXDomain => {
                    format!("{server} does not say which of its zones {name} is in")
                }
                code => format!("{server} answered {code} when asked which zone {name} is in"),
            }
        })
    }

    /// Sends an update, signed where there is a key, and reads what the
    /// server said of it: signed by the same key, where there is one.
    async fn send(&self, server: std::net::SocketAddr, mut update: Message) -> Result<(), String> {
        let mut verifier = match &self.key {
            Some(key) => {
                let now = SystemTime::now().duration_since(UNIX_EPOCH);
                let now = now.map_or(0, |now| now.as_secs());
                (update.finalize(key, now)).map_err(|e| format!("cannot sign the update: {e}"))?
            }
            None => None,
        };
        let answer = lookup::exchange(server, &update).await?;
        let said = Message::from_vec(&answer)
            .map_err(|e| format!("{server} answered something unreadable: {e}"))?;
        match said.metadata.response_code {
            ResponseCode::NoError => {}
            ResponseCode::NotAuth => {
                return Err(format!(
                    "{server} did not take the key: its name, algorithm or secret is not the \
                     server's, or the clocks are more than five minutes apart"
                ));
            }
            ResponseCode::Refused => {
                return Err(format!(
                    "{server} refused the update: it does not let this key, or updates from \
                     here, change the zone"
                ));
            }
            code => return Err(format!("{server} answered the update with {code}")),
        }
        if let Some(verifier) = &mut verifier {
            verifier
                .verify(&answer)
                .map_err(|e| format!("{server}'s answer is not signed with the key: {e}"))?;
        }
        Ok(())
    }

    /// The record at `name` that holds `value`, alone.
    fn record(name: Name, value: &str) -> Result<RecordSet, String> {
        let data = TXT::try_from(value.to_string())
            .map_err(|_| format!("\"{value}\" cannot be a TXT record"))?;
        Ok(RecordSet::from(Record::from_rdata(
            name,
            TTL,
            RData::TXT(data),
        )))
    }
}

#[async_trait]
impl DnsProvider for Rfc2136 {
    async fn publish(&self, name: &str, value: &str) -> Result<String, String> {
        let server = self.address().await?;
        let at = lookup::name(name)?;
        let zone = self.zone(server, &at).await?;
        let record = format!("{} {} {value}", lookup::text(&zone), lookup::text(&at));
        // Added beside any other at the name, as for a wildcard and its
        // domain at once.
        let update = update_message::append(Self::record(at, value)?, zone, false, false);
        self.send(server, update).await?;
        Ok(record)
    }

    async fn remove(&self, record: &str) -> Result<(), String> {
        let mut parts = record.split(' ');
        let (Some(zone), Some(name), Some(value), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(format!("\"{record}\" is not a record that rfc2136 made"));
        };
        let server = self.address().await?;
        let (zone, at) = (lookup::name(zone)?, lookup::name(name)?);
        // That one record, and no other at the name.
        let update = update_message::delete_by_rdata(Self::record(at, value)?, zone, false);
        self.send(server, update).await
    }

    async fn remove_value(&self, name: &str, value: &str) -> Option<Result<(), String>> {
        let removed = async {
            let server = self.address().await?;
            let at = lookup::name(name)?;
            let zone = self.zone(server, &at).await?;
            let update = update_message::delete_by_rdata(Self::record(at, value)?, zone, false);
            self.send(server, update).await
        };
        Some(removed.await)
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Mutex;

    use hickory_proto::op::{MessageType, OpCode};
    use hickory_proto::rr::{DNSClass, TSigResponseContext};

    use super::*;
    use crate::tls::dns::lookup::tests::soa;

    const SECRET: &str = "c2VjcmV0IG9mIGF0IGxlYXN0IHRoaXJ0eS10d28gYnl0ZXMhISE=";

    /// How the fake primary signs its answers to updates.
    #[derive(Clone)]
    enum Signs {
        /// With the key the update was signed with.
        AsAsked,
        /// Not at all.
        Not,
        /// With another.
        With(TSigner),
    }

    /// A primary nameserver of `example.com` that takes updates signed with
    /// `key` (and unsigned ones where there is none), answers them signed,
    /// and keeps what it was told: `+name value` for each record added,
    /// `-name value` for each removed.
    async fn primary(key: Option<TSigner>) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
        primary_signing(key, Signs::AsAsked).await
    }

    /// The same, signing its answers as `signs` says.
    async fn primary_signing(
        key: Option<TSigner>,
        signs: Signs,
    ) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let told = Arc::new(Mutex::new(Vec::new()));
        let log = told.clone();
        tokio::spawn(async move {
            let mut buf = vec![0; 65535];
            let zone = lookup::name("example.com").unwrap();
            loop {
                let (n, from) = socket.recv_from(&mut buf).await.unwrap();
                let bytes = buf[..n].to_vec();
                let asked = Message::from_vec(&bytes).unwrap();
                let id = asked.metadata.id;
                let op = asked.metadata.op_code;
                let mut answer = Message::new(id, MessageType::Response, op);
                answer.queries = asked.queries.clone();
                let mut mac = None;
                if op == OpCode::Query {
                    let soa = Record::from_rdata(zone.clone(), 60, soa("example.com"));
                    answer.authorities.push(soa);
                } else {
                    match &key {
                        Some(key) => match key.verify_message_byte(&bytes, None, true) {
                            Ok((signed, _, _)) => mac = Some(signed),
                            Err(_) => answer.metadata.response_code = ResponseCode::NotAuth,
                        },
                        None if asked.signature.is_some() => {
                            answer.metadata.response_code = ResponseCode::NotAuth;
                        }
                        None => {}
                    }
                    if answer.metadata.response_code == ResponseCode::NoError {
                        for record in &asked.authorities {
                            let RData::TXT(txt) = &record.data else {
                                continue;
                            };
                            let value = String::from_utf8_lossy(&txt.txt_data[0]).to_string();
                            let sign = match record.dns_class {
                                DNSClass::NONE => '-',
                                _ => '+',
                            };
                            let name = lookup::text(&record.name);
                            log.lock().unwrap().push(format!("{sign}{name} {value}"));
                        }
                    }
                }
                let mut sent = answer.to_vec().unwrap();
                let key = match &signs {
                    Signs::AsAsked => key.clone(),
                    Signs::Not => None,
                    Signs::With(other) => Some(other.clone()),
                };
                if let (Some(key), Some(mac)) = (&key, mac) {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let context = TSigResponseContext::new(id, now, key.clone(), mac, None);
                    answer.signature = Some(context.sign(&sent).unwrap());
                    sent = answer.to_vec().unwrap();
                }
                socket.send_to(&sent, from).await.unwrap();
            }
        });
        (address, told)
    }

    fn settings(server: SocketAddr, key: &[&str]) -> Vec<String> {
        let mut all = vec![server.to_string()];
        all.extend(key.iter().map(|s| s.to_string()));
        all
    }

    /// An answer to a signed update that is not signed with its key could
    /// be anyone's: it is not taken for the server's.
    #[tokio::test]
    async fn an_answer_not_signed_with_the_key_is_not_believed() {
        const OTHER: &str = "YW5vdGhlciBzZWNyZXQgb2YgdGhpcnR5LXR3byBieXRlcyE=";
        let key = signer("porten-key", "hmac-sha256", SECRET).unwrap();
        let other = signer("porten-key", "hmac-sha256", OTHER).unwrap();
        for signs in [Signs::Not, Signs::With(other)] {
            let (server, _) = primary_signing(Some(key.clone()), signs).await;
            let provider =
                create(&settings(server, &["porten-key", "hmac-sha256", SECRET])).unwrap();
            let at = "_acme-challenge.www.example.com";
            let e = provider.publish(at, "proof").await.unwrap_err();
            assert!(e.contains("answer is not signed with the key"), "{e}");
        }
    }

    #[tokio::test]
    async fn a_record_is_added_and_removed_with_a_signed_update() {
        let key = signer("porten-key", "hmac-sha256", SECRET).unwrap();
        let (server, told) = primary(Some(key)).await;
        let provider = create(&settings(server, &["porten-key", "HMAC-SHA256", SECRET])).unwrap();
        let at = "_acme-challenge.www.example.com";
        let record = provider.publish(at, "proof").await.unwrap();
        assert_eq!(record, "example.com _acme-challenge.www.example.com proof");
        let other = provider.publish(at, "other").await.unwrap();
        provider.remove(&record).await.unwrap();
        provider.remove(&other).await.unwrap();
        assert_eq!(
            *told.lock().unwrap(),
            [
                format!("+{at} proof"),
                format!("+{at} other"),
                format!("-{at} proof"),
                format!("-{at} other"),
            ]
        );
    }

    #[tokio::test]
    async fn an_update_with_another_key_is_told_why_it_was_turned_away() {
        let key = signer("porten-key", "hmac-sha256", SECRET).unwrap();
        let (server, told) = primary(Some(key)).await;
        let wrong = "d3Jvbmcgc2VjcmV0IG9mIGF0IGxlYXN0IHRoaXJ0eS10d28h";
        let provider = create(&settings(server, &["porten-key", "hmac-sha256", wrong])).unwrap();
        let said = provider
            .publish("_acme-challenge.example.com", "proof")
            .await
            .unwrap_err();
        assert!(said.contains("did not take the key"), "{said}");
        assert!(told.lock().unwrap().is_empty());
        // Without a key, for a server that lets updates in by address.
        let (server, told) = primary(None).await;
        let provider = create(&settings(server, &[])).unwrap();
        provider
            .publish("_acme-challenge.example.com", "proof")
            .await
            .unwrap();
        assert_eq!(
            *told.lock().unwrap(),
            ["+_acme-challenge.example.com proof"]
        );
    }

    #[test]
    fn what_is_wrong_in_the_settings_is_said() {
        let wrong = |settings: &[&str]| {
            let settings: Vec<String> = settings.iter().map(|s| s.to_string()).collect();
            create(&settings).err().unwrap()
        };
        assert!(wrong(&[]).contains("takes the server"));
        assert!(wrong(&["ns1.example.com", "key"]).contains("takes the server"));
        let said = wrong(&["ns1.example.com", "key", "hmac-md5", SECRET]);
        assert!(said.contains("is not hmac-sha256"), "{said}");
        assert!(wrong(&["ns1.example.com", "key", "hmac-sha256", "%%%"]).contains("base64"));
        assert!(wrong(&["ns1.example.com:x"]).contains("port"));
        assert_eq!(with_port("ns1.example.com").unwrap(), "ns1.example.com:53");
        assert_eq!(with_port("2001:db8::1").unwrap(), "[2001:db8::1]:53");
        assert_eq!(with_port("192.0.2.1:5353").unwrap(), "192.0.2.1:5353");
    }
}
