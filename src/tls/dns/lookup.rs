//! DNS questions, asked over UDP (and TCP for an answer too large for a
//! datagram): to see that a record has reached each nameserver of its
//! zone before the authority is asked to look, and for `rfc2136`.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout};

/// How long a server has for one answer.
const ANSWER: Duration = Duration::from_secs(3);

/// Sends a DNS message to `server` and returns the answer to it, as it
/// came, for a signature to be checked on.
pub async fn exchange(server: SocketAddr, message: &Message) -> Result<Vec<u8>, String> {
    let sent = message.to_vec().map_err(|e| e.to_string())?;
    let id = message.metadata.id;
    let unreachable = |e: std::io::Error| format!("cannot reach {server}: {e}");
    let local: SocketAddr = match server {
        SocketAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
        SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = tokio::net::UdpSocket::bind(local)
        .await
        .map_err(unreachable)?;
    // Only the server's datagrams are taken.
    socket.connect(server).await.map_err(unreachable)?;
    socket.send(&sent).await.map_err(unreachable)?;
    let mut buf = vec![0; 65535];
    let started = Instant::now();
    let answer = loop {
        let left = ANSWER.saturating_sub(started.elapsed());
        let n = match timeout(left, socket.recv(&mut buf)).await {
            Ok(n) => n.map_err(unreachable)?,
            Err(_) => return Err(format!("{server} did not answer")),
        };
        // One for another question, as one that came late, is not this one's.
        if n >= 12 && buf[..2] == id.to_be_bytes() {
            break &buf[..n];
        }
    };
    // Truncated: asked again over TCP.
    if answer[2] & 0x02 == 0 {
        return Ok(answer.to_vec());
    }
    let tcp = async {
        let mut stream = tokio::net::TcpStream::connect(server).await?;
        let length = u16::try_from(sent.len()).unwrap_or(u16::MAX);
        stream
            .write_all(&[&length.to_be_bytes()[..], &sent].concat())
            .await?;
        let mut length = [0; 2];
        stream.read_exact(&mut length).await?;
        let mut answer = vec![0; u16::from_be_bytes(length).into()];
        stream.read_exact(&mut answer).await?;
        Ok::<_, std::io::Error>(answer)
    };
    match timeout(ANSWER, tcp).await {
        Ok(answer) => answer.map_err(unreachable),
        Err(_) => Err(format!("{server} did not answer")),
    }
}

/// Asks `server` for the records of `kind` at `name`; `recursive` for a
/// resolver, which looks for them, and not for a nameserver of the zone,
/// which says what it has.
pub async fn ask(
    server: SocketAddr,
    name: &Name,
    kind: RecordType,
    recursive: bool,
) -> Result<Message, String> {
    let mut message = Message::query();
    message.add_query(Query::query(name.clone(), kind));
    message.metadata.recursion_desired = recursive;
    let answer = exchange(server, &message).await?;
    Message::from_vec(&answer).map_err(|e| format!("{server} answered something unreadable: {e}"))
}

/// The resolvers this machine uses, from `/etc/resolv.conf`.
pub fn system_resolvers() -> Vec<SocketAddr> {
    let conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    conf.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("nameserver")).then_some(())?;
            // A scope (`fe80::1%eth0`) is not kept.
            let address = words.next()?.split('%').next()?;
            Some(SocketAddr::new(address.parse().ok()?, 53))
        })
        .collect()
}

/// `name` as hickory has it, from a name as written, with or without its
/// final dot.
pub fn name(text: &str) -> Result<Name, String> {
    let mut parsed = Name::from_ascii(text).map_err(|_| format!("\"{text}\" is not a DNS name"))?;
    parsed.set_fqdn(true);
    Ok(parsed)
}

/// A name as written, without its final dot, in lower case.
pub fn text(name: &Name) -> String {
    let text = name.to_lowercase().to_ascii();
    text.trim_end_matches('.').to_string()
}

/// How long finding the nameservers of a record's zone may take.
const FIND: Duration = Duration::from_secs(30);

/// How the wait for a record to reach the nameservers of its zone goes.
#[derive(Clone, Debug, PartialEq)]
pub struct Propagation {
    /// Resolvers to find the zone's nameservers with.
    pub resolvers: Vec<SocketAddr>,
    /// The port of the zone's nameservers.
    pub port: u16,
    /// How often they are asked.
    pub every: Duration,
    /// How long the record has to reach all of them.
    pub within: Duration,
    /// How long to wait instead, where the nameservers cannot be found or
    /// none of them answers.
    pub otherwise: Duration,
}

impl Propagation {
    /// Every 2 seconds, for 2 minutes at most, as lego and Caddy do.
    pub fn new(resolvers: Vec<SocketAddr>) -> Propagation {
        Propagation {
            resolvers,
            port: 53,
            every: Duration::from_secs(2),
            within: Duration::from_secs(120),
            otherwise: Duration::from_secs(20),
        }
    }

    /// Waits until each nameserver of the zone that `name` is in has the
    /// TXT record `value` at it. A name that is a CNAME (to delegate the
    /// challenge) is followed to where it leads.
    pub async fn wait(&self, name: &str, value: &str) -> Result<(), String> {
        // Each question has a time limit, and there may be many: all of
        // them are held to one too, as the order is (`acme`).
        let found = tokio::time::timeout(FIND, self.nameservers(name)).await;
        let found = found
            .unwrap_or_else(|_| Err(format!("no answer in {}", humantime::format_duration(FIND))));
        let (target, zone, servers) = match found {
            Ok(found) => found,
            Err(e) => {
                log::warn!(
                    "cannot see whether the DNS record {name} has reached its nameservers ({e}); waiting {} instead",
                    humantime::format_duration(self.otherwise)
                );
                tokio::time::sleep(self.otherwise).await;
                return Ok(());
            }
        };
        self.poll(&target, &zone, servers, value).await
    }

    /// Asks each server for the TXT records at `target` until all of them
    /// have `value`.
    pub async fn poll(
        &self,
        target: &Name,
        zone: &str,
        servers: Vec<(String, SocketAddr)>,
        value: &str,
    ) -> Result<(), String> {
        let started = Instant::now();
        let mut missing = servers;
        let mut heard = false;
        loop {
            let asked = missing
                .iter()
                .map(|(_, address)| ask(*address, target, RecordType::TXT, false));
            let answers = futures_util::future::join_all(asked).await;
            let mut still = Vec::new();
            for ((server, address), answer) in missing.into_iter().zip(answers) {
                let has = match answer {
                    Ok(answer) => {
                        heard = true;
                        holds(&answer, target, value)
                    }
                    Err(_) => false,
                };
                if !has {
                    still.push((server, address));
                }
            }
            if still.is_empty() {
                return Ok(());
            }
            let waited = started.elapsed();
            if !heard && waited + self.every >= self.otherwise {
                log::warn!(
                    "no nameserver of {zone} answers here; waiting {} for the DNS record {} instead",
                    humantime::format_duration(self.otherwise),
                    text(target)
                );
                tokio::time::sleep(self.otherwise.saturating_sub(waited)).await;
                return Ok(());
            }
            if waited + self.every > self.within {
                let names: Vec<&str> = still.iter().map(|(server, _)| server.as_str()).collect();
                return Err(format!(
                    "the DNS record {} has not reached {} of the nameservers of {zone} in {}",
                    text(target),
                    names.join(", "),
                    humantime::format_duration(self.within)
                ));
            }
            missing = still;
            tokio::time::sleep(self.every).await;
        }
    }

    /// Where the record at `name` is (`name`, or where its CNAMEs lead),
    /// the zone that is in, and that zone's nameservers.
    async fn nameservers(
        &self,
        name: &str,
    ) -> Result<(Name, String, Vec<(String, SocketAddr)>), String> {
        if self.resolvers.is_empty() {
            return Err("there is no resolver to ask".into());
        }
        let mut target = self::name(name)?;
        // The answer to the question for the SOA record at a name leads
        // through its CNAMEs, and has the SOA record of the zone the name
        // is in, in its answer if the name is the zone's own or else with
        // it. A server that gives none is asked about the name above.
        let mut asked = target.clone();
        let zone = loop {
            let answer = self.resolve(&asked, RecordType::SOA).await?;
            if asked == target {
                target = followed(&answer, &target);
                asked = target.clone();
            }
            let soa = (answer.answers.iter().chain(&answer.authorities))
                .find(|r| r.record_type() == RecordType::SOA && r.name.zone_of(&target));
            if let Some(soa) = soa {
                break soa.name.clone();
            }
            if asked.num_labels() <= 1 {
                return Err(format!("no zone was found for {name}"));
            }
            asked = asked.base_name();
        };
        let answer = self.resolve(&zone, RecordType::NS).await?;
        let mut servers = Vec::new();
        for record in &answer.answers {
            let RData::NS(ns) = &record.data else {
                continue;
            };
            let host = &ns.0;
            // The address that came with the answer, or asked for.
            let mut address = glue(&answer, host);
            for kind in [RecordType::A, RecordType::AAAA] {
                if address.is_none() {
                    address = (self.resolve(host, kind).await.ok()).and_then(|a| glue(&a, host));
                }
            }
            if let Some(address) = address {
                servers.push((text(host), SocketAddr::new(address, self.port)));
            }
        }
        if servers.is_empty() {
            return Err(format!("no nameserver was found for {}", text(&zone)));
        }
        Ok((target, text(&zone), servers))
    }

    /// The answer of the first resolver that gives one.
    async fn resolve(&self, name: &Name, kind: RecordType) -> Result<Message, String> {
        let mut failed = String::new();
        for resolver in &self.resolvers {
            match ask(*resolver, name, kind, true).await {
                Ok(answer)
                    if matches!(
                        answer.metadata.response_code,
                        ResponseCode::NoError | ResponseCode::NXDomain
                    ) =>
                {
                    return Ok(answer);
                }
                Ok(answer) => {
                    failed = format!("{resolver} answered {}", answer.metadata.response_code)
                }
                Err(e) => failed = e,
            }
        }
        Err(failed)
    }
}

/// Where the CNAMEs in `answer` lead from `name`.
fn followed(answer: &Message, name: &Name) -> Name {
    let mut name = name.clone();
    // A chain is not followed further than it could be long.
    for _ in 0..answer.answers.len() {
        let next = answer.answers.iter().find_map(|r| match &r.data {
            RData::CNAME(to) if r.name == name => Some(to.0.clone()),
            _ => None,
        });
        match next {
            Some(next) => name = next,
            None => break,
        }
    }
    name
}

/// An address of `host` in `answer`, IPv4 first.
fn glue(answer: &Message, host: &Name) -> Option<IpAddr> {
    let records = || (answer.answers.iter().chain(&answer.additionals)).filter(|r| r.name == *host);
    let v4 = records().find_map(|r| match r.data {
        RData::A(a) => Some(IpAddr::V4(a.0)),
        _ => None,
    });
    v4.or_else(|| {
        records().find_map(|r| match r.data {
            RData::AAAA(a) => Some(IpAddr::V6(a.0)),
            _ => None,
        })
    })
}

/// Whether `answer` has the TXT record `value` at `name`.
fn holds(answer: &Message, name: &Name, value: &str) -> bool {
    answer.answers.iter().any(|r| {
        r.name == *name
            && matches!(&r.data, RData::TXT(txt) if txt.txt_data.concat() == value.as_bytes())
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use hickory_proto::op::{MessageType, OpCode};
    use hickory_proto::rr::Record;
    use hickory_proto::rr::rdata::{A, CNAME, NS, SOA, TXT};

    use super::*;

    /// What a fake server has: the records at each name, by type.
    pub type Zone = Arc<Mutex<HashMap<(Name, RecordType), Vec<RData>>>>;

    pub fn rr(zone: &Zone, at: &str, data: RData) {
        let kind = data.record_type();
        zone.lock()
            .unwrap()
            .entry((name(at).unwrap(), kind))
            .or_default()
            .push(data);
    }

    pub fn soa(zone: &str) -> RData {
        RData::SOA(SOA::new(
            name(&format!("ns1.{zone}")).unwrap(),
            name(&format!("admin.{zone}")).unwrap(),
            1,
            3600,
            600,
            86400,
            60,
        ))
    }

    /// A DNS server on 127.0.0.1 that answers from `zone`, as a resolver
    /// would: CNAMEs followed, and the SOA record of the zone a name is
    /// in, for a name without records of the type asked, where `zones`
    /// has one for it. Its address, and the questions it got.
    pub async fn fake_server(
        zone: Zone,
        zones: Vec<&'static str>,
    ) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = asked.clone();
        tokio::spawn(async move {
            let mut buf = vec![0; 65535];
            loop {
                let (n, from) = socket.recv_from(&mut buf).await.unwrap();
                let question = Message::from_vec(&buf[..n]).unwrap();
                let query = question.queries[0].clone();
                log.lock()
                    .unwrap()
                    .push(format!("{} {}", query.query_type(), text(query.name())));
                let mut answer =
                    Message::new(question.metadata.id, MessageType::Response, OpCode::Query);
                answer.add_query(query.clone());
                let records = zone.lock().unwrap().clone();
                let mut at = query.name().clone();
                for _ in 0..8 {
                    if let Some(found) = records.get(&(at.clone(), query.query_type())) {
                        for data in found {
                            answer
                                .answers
                                .push(Record::from_rdata(at.clone(), 60, data.clone()));
                        }
                        break;
                    }
                    match records.get(&(at.clone(), RecordType::CNAME)) {
                        Some(to) => {
                            answer
                                .answers
                                .push(Record::from_rdata(at.clone(), 60, to[0].clone()));
                            let RData::CNAME(to) = &to[0] else {
                                unreachable!()
                            };
                            at = to.0.clone();
                        }
                        None => {
                            let parent = zones
                                .iter()
                                .map(|z| name(z).unwrap())
                                .find(|z| z.zone_of(&at));
                            if let Some(parent) = parent {
                                answer.authorities.push(Record::from_rdata(
                                    parent.clone(),
                                    60,
                                    soa(&text(&parent)),
                                ));
                            }
                            break;
                        }
                    }
                }
                socket
                    .send_to(&answer.to_vec().unwrap(), from)
                    .await
                    .unwrap();
            }
        });
        (address, asked)
    }

    fn quick(resolver: SocketAddr, port: u16) -> Propagation {
        Propagation {
            resolvers: vec![resolver],
            port,
            every: Duration::from_millis(20),
            within: Duration::from_millis(500),
            otherwise: Duration::from_millis(200),
        }
    }

    #[tokio::test]
    async fn finds_the_nameservers_of_where_a_delegated_name_leads() {
        let zone = Zone::default();
        rr(
            &zone,
            "_acme-challenge.www.example.com",
            RData::CNAME(CNAME(name("www.auth.example.net").unwrap())),
        );
        rr(
            &zone,
            "auth.example.net",
            RData::NS(NS(name("ns1.example.net").unwrap())),
        );
        rr(
            &zone,
            "auth.example.net",
            RData::NS(NS(name("ns2.example.net").unwrap())),
        );
        rr(&zone, "ns1.example.net", RData::A(A([127, 0, 0, 1].into())));
        rr(&zone, "ns2.example.net", RData::A(A([127, 0, 0, 1].into())));
        let (resolver, asked) =
            fake_server(zone.clone(), vec!["auth.example.net", "example.com"]).await;
        let propagation = quick(resolver, 5353);
        let (target, found, servers) = propagation
            .nameservers("_acme-challenge.www.example.com")
            .await
            .unwrap();
        assert_eq!(text(&target), "www.auth.example.net");
        assert_eq!(found, "auth.example.net");
        let address: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        assert_eq!(
            servers,
            [
                ("ns1.example.net".to_string(), address),
                ("ns2.example.net".to_string(), address)
            ]
        );
        assert_eq!(
            *asked.lock().unwrap(),
            [
                "SOA _acme-challenge.www.example.com",
                "NS auth.example.net",
                "A ns1.example.net",
                "A ns2.example.net"
            ]
        );
    }

    #[tokio::test]
    async fn waits_until_each_nameserver_has_the_record() {
        let (first, second) = (Zone::default(), Zone::default());
        let at = "_acme-challenge.example.com";
        rr(
            &first,
            at,
            RData::TXT(TXT::try_from("proof".to_string()).unwrap()),
        );
        let (one, _) = fake_server(first, vec![]).await;
        let (two, asked) = fake_server(second.clone(), vec![]).await;
        let propagation = quick(one, 53);
        let servers = vec![("ns1".to_string(), one), ("ns2".to_string(), two)];
        let target = name(at).unwrap();

        // The second never has it.
        let err = propagation
            .poll(&target, "example.com", servers.clone(), "proof")
            .await
            .unwrap_err();
        assert_eq!(
            err,
            "the DNS record _acme-challenge.example.com has not reached ns2 of the nameservers of example.com in 500ms"
        );
        // Then it does, a moment after it is first asked.
        let asked_before = asked.lock().unwrap().len();
        let later = second.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            rr(
                &later,
                at,
                RData::TXT(TXT::try_new(["pro", "of"].into_iter().map(|s| s.as_bytes())).unwrap()),
            );
        });
        propagation
            .poll(&target, "example.com", servers, "proof")
            .await
            .unwrap();
        assert!(asked.lock().unwrap().len() - asked_before >= 2);
    }

    /// Nameservers that are found but none of which answers from here,
    /// as behind a firewall: the record is waited for a while, and the
    /// order goes on, as it did before the proxy looked.
    #[tokio::test]
    async fn waits_a_while_where_no_nameserver_answers() {
        // A port where nobody is, which a port that a test was given and
        // let go of could not be: another test might be given it next. A
        // port below 1024 is never given out so, and nothing has discard.
        let address: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let propagation = quick(address, address.port());
        let started = Instant::now();
        let target = name("_acme-challenge.example.com").unwrap();
        let servers = vec![("ns1.example.com".to_string(), address)];
        propagation
            .poll(&target, "example.com", servers, "proof")
            .await
            .unwrap();
        let waited = started.elapsed();
        assert!(waited >= propagation.otherwise, "{waited:?}");
        assert!(waited < propagation.within, "{waited:?}");
    }

    #[tokio::test]
    async fn waits_a_while_where_no_nameserver_can_be_asked() {
        let started = Instant::now();
        let propagation = Propagation {
            resolvers: vec![],
            ..quick("127.0.0.1:9".parse().unwrap(), 53)
        };
        propagation
            .wait("_acme-challenge.example.com", "proof")
            .await
            .unwrap();
        assert!(started.elapsed() >= Duration::from_millis(200));
    }
}
