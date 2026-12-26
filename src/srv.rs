//! Upstreams named by DNS SRV records (RFC 2782): `_http._tcp.app.example.com`
//! says where an application's servers are, ports and all, as Consul,
//! Kubernetes' headless services and others publish them.
//!
//! Only the records of the lowest priority are taken, which the RFC says a
//! client must try first; the next priority's are taken when DNS no longer
//! has those. Their weights become each target's share of the name's.

use std::net::{IpAddr, SocketAddr};

use hickory_proto::op::ResponseCode;
use hickory_proto::rr::{Name, RData, RecordType};

use crate::tls::dns::lookup;

/// The most addresses taken from one name: an answer that names more is
/// cut, so that no answer makes the turns of a round without end.
const MOST: usize = 256;

/// An address that a name's records lead to, and its share beside the
/// others: 100 on average.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub addr: SocketAddr,
    pub weight: u32,
}

/// The most records whose targets are asked for: an answer can hold
/// thousands, and each is a question.
const MOST_RECORDS: usize = 64;

/// How long a lookup has, all of it: it is waited on before the pools are
/// looked after again.
const WITHIN: std::time::Duration = std::time::Duration::from_secs(5);

/// What `resolvers` say of the SRV records at `name`: the addresses that
/// its records of the lowest priority lead to, with their shares. None
/// where the name has no records, or no such name, or its targets have no
/// addresses: the targets found before stay a while. An empty list where
/// a record's target is ".", which says that there is no such service. An
/// Err where no resolver answered, or where one answered with an error,
/// or where the addresses of a target could not be learned, all within 5
/// seconds: what was found before is then still what there is.
///
/// `known` has the addresses each target had: one whose addresses cannot
/// be learned this time keeps those, and the rest of the answer is taken.
/// It is given what was learned this time.
pub async fn lookup(
    resolvers: &[SocketAddr],
    name: &str,
    known: &mut Known,
) -> Result<Option<Vec<Target>>, String> {
    if resolvers.is_empty() {
        return Err("no resolvers to ask: /etc/resolv.conf names none, and the route names none with \"resolvers\"".into());
    }
    match tokio::time::timeout(WITHIN, looked_up(resolvers, name, known)).await {
        Ok(found) => found,
        Err(_) => Err(format!("no answer within {}s", WITHIN.as_secs())),
    }
}

/// The addresses of each target, by its name, as last learned.
pub type Known = std::collections::HashMap<Name, Vec<IpAddr>>;

async fn looked_up(
    resolvers: &[SocketAddr],
    name: &str,
    known: &mut Known,
) -> Result<Option<Vec<Target>>, String> {
    let name = lookup::name(name)?;
    let mut failed = Vec::new();
    for (at, resolver) in resolvers.iter().enumerate() {
        let answer = match lookup::ask(*resolver, &name, RecordType::SRV, true).await {
            Ok(answer) => answer,
            Err(e) => {
                failed.push(e);
                continue;
            }
        };
        match answer.metadata.response_code {
            ResponseCode::NoError => {}
            ResponseCode::NXDomain => return Ok(None),
            code => {
                failed.push(format!("{resolver} answered {code}"));
                continue;
            }
        }
        let records: Vec<_> = (answer.answers.iter())
            .filter_map(|record| match &record.data {
                RData::SRV(srv) => Some(srv.clone()),
                _ => None,
            })
            .collect();
        if records.is_empty() {
            return Ok(None);
        }
        // A target of "." says that there is no such service, there.
        let records: Vec<_> = (records.into_iter())
            .filter(|srv| !srv.target.is_root())
            .collect();
        let Some(first) = records.iter().map(|srv| srv.priority).min() else {
            return Ok(Some(Vec::new()));
        };
        let mut tier: Vec<_> = records
            .into_iter()
            .filter(|srv| srv.priority == first)
            .collect();
        // The same ones every time, whatever order a resolver gives them in.
        tier.sort_by(|a, b| (a.target.cmp(&b.target)).then(a.port.cmp(&b.port)));
        tier.dedup_by(|a, b| a.target == b.target && a.port == b.port);
        tier.truncate(MOST_RECORDS);
        // The resolver that answered first, then the others.
        let order: Vec<SocketAddr> = std::iter::once(*resolver)
            .chain(
                resolvers
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != at)
                    .map(|(_, r)| *r),
            )
            .collect();
        let addresses = futures_util::future::join_all(tier.iter().map(|srv| {
            let carried = carried(&answer, &srv.target);
            let order = &order;
            async move {
                match carried.is_empty() {
                    true => asked(order, &srv.target).await,
                    false => Ok(carried),
                }
            }
        }))
        .await;
        let mut found = Vec::new();
        let mut learned = Known::new();
        let mut unknown = Vec::new();
        for (srv, addresses) in tier.iter().zip(addresses) {
            let addresses = match addresses {
                Ok(addresses) => {
                    learned.insert(srv.target.clone(), addresses.clone());
                    addresses
                }
                Err(e) => match known.get(&srv.target) {
                    Some(before) => {
                        learned.insert(srv.target.clone(), before.clone());
                        before.clone()
                    }
                    None => {
                        unknown.push(format!(
                            "the addresses of {}: {e}",
                            lookup::text(&srv.target)
                        ));
                        continue;
                    }
                },
            };
            found.extend(
                (addresses.into_iter()).map(|ip| (SocketAddr::new(ip, srv.port), srv.weight)),
            );
        }
        // Not one learned, nor known before: nothing is said.
        if learned.is_empty() && !unknown.is_empty() {
            return Err(unknown.join("; "));
        }
        for unknown in &unknown {
            log::warn!("SRV records of {}: {unknown}", lookup::text(&name));
        }
        *known = learned;
        return Ok(shared(found));
    }
    Err(failed.join("; "))
}

/// Each address with its share: as many as an address of a name gets on
/// average, 100, times what its record's weight is beside the others'. So
/// the records' weights move requests between their targets and not away
/// from the route's other upstreams, and a weight of 0 beside others gets
/// the least there is, as RFC 2782 gives it a small chance. An address that
/// two records lead to has the larger weight. None where there is none.
fn shared(mut found: Vec<(SocketAddr, u16)>) -> Option<Vec<Target>> {
    found.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    found.dedup_by_key(|(addr, _)| *addr);
    found.truncate(MOST);
    if found.is_empty() {
        return None;
    }
    let all: u64 = found.iter().map(|(_, weight)| u64::from(*weight)).sum();
    let n = found.len() as u64;
    let share = |weight: u16| match all {
        // All of weight 0: each as likely.
        0 => 100,
        all => ((100 * n * u64::from(weight) + all / 2) / all).max(1) as u32,
    };
    Some(
        (found.into_iter())
            .map(|(addr, weight)| Target {
                addr,
                weight: share(weight),
            })
            .collect(),
    )
}

/// The addresses of `host` that came with the answer.
fn carried(answer: &hickory_proto::op::Message, host: &Name) -> Vec<IpAddr> {
    (answer.answers.iter().chain(&answer.additionals))
        .filter(|record| record.name == *host)
        .filter_map(|record| match record.data {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            RData::AAAA(a) => Some(IpAddr::V6(a.0)),
            _ => None,
        })
        .collect()
}

/// The addresses of `host`, IPv4 and IPv6, asked together, from the first
/// of `resolvers` that answers either without an error. None where it has
/// none. An Err where none does.
async fn asked(resolvers: &[SocketAddr], host: &Name) -> Result<Vec<IpAddr>, String> {
    let mut failed = Vec::new();
    for resolver in resolvers {
        let (v4, v6) = tokio::join!(
            lookup::ask(*resolver, host, RecordType::A, true),
            lookup::ask(*resolver, host, RecordType::AAAA, true)
        );
        let mut found = Vec::new();
        let mut answered = false;
        for answer in [v4, v6] {
            match answer {
                Ok(answer)
                    if matches!(
                        answer.metadata.response_code,
                        ResponseCode::NoError | ResponseCode::NXDomain
                    ) =>
                {
                    answered = true;
                    // Where a CNAME leads, its addresses are under its name.
                    found.extend(
                        answer
                            .answers
                            .iter()
                            .filter_map(|record| match record.data {
                                RData::A(a) => Some(IpAddr::V4(a.0)),
                                RData::AAAA(a) => Some(IpAddr::V6(a.0)),
                                _ => None,
                            }),
                    );
                }
                Ok(answer) => failed.push(format!(
                    "{resolver} answered {}",
                    answer.metadata.response_code
                )),
                Err(e) => failed.push(e),
            }
        }
        // Either is enough: a server that cannot say what IPv6 address a
        // name has, as some cannot, still says the IPv4 one.
        if answered {
            return Ok(found);
        }
    }
    Err(failed.join("; "))
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::rdata::{A, AAAA, SRV};

    use super::*;
    use crate::tls::dns::lookup::tests::{Zone, fake_server, rr};

    fn srv(priority: u16, weight: u16, port: u16, target: &str) -> RData {
        RData::SRV(SRV::new(
            priority,
            weight,
            port,
            lookup::name(target).unwrap(),
        ))
    }

    #[tokio::test]
    async fn finds_the_targets_of_the_lowest_priority_with_their_shares() {
        let zone = Zone::default();
        let name = "_http._tcp.app.test";
        rr(&zone, name, srv(10, 60, 8080, "a.app.test"));
        rr(&zone, name, srv(10, 20, 8081, "b.app.test"));
        rr(&zone, name, srv(10, 0, 8082, "c.app.test"));
        rr(&zone, name, srv(20, 100, 9000, "backup.app.test"));
        rr(&zone, "a.app.test", RData::A(A([10, 0, 0, 1].into())));
        rr(
            &zone,
            "a.app.test",
            RData::AAAA(AAAA("fd00::1".parse().unwrap())),
        );
        rr(&zone, "b.app.test", RData::A(A([10, 0, 0, 2].into())));
        rr(&zone, "c.app.test", RData::A(A([10, 0, 0, 3].into())));
        rr(&zone, "backup.app.test", RData::A(A([10, 0, 0, 9].into())));
        let (server, _) = fake_server(zone.clone(), vec!["app.test"]).await;
        let found = lookup(&[server], name, &mut Known::new())
            .await
            .unwrap()
            .unwrap();
        let shown: Vec<(String, u32)> = found
            .iter()
            .map(|t| (t.addr.to_string(), t.weight))
            .collect();
        assert_eq!(
            shown,
            [
                // Of 400 for four addresses: 60, 20, 0 and 60 of 140.
                ("10.0.0.1:8080".to_string(), 171),
                ("10.0.0.2:8081".to_string(), 57),
                ("10.0.0.3:8082".to_string(), 1),
                ("[fd00::1]:8080".to_string(), 171),
            ]
        );

        // When the first priority's records are gone, the next's are taken.
        zone.lock().unwrap().insert(
            (lookup::name(name).unwrap(), RecordType::SRV),
            vec![srv(20, 0, 9000, "backup.app.test")],
        );
        let found = lookup(&[server], name, &mut Known::new())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            found,
            [Target {
                addr: "10.0.0.9:9000".parse().unwrap(),
                weight: 100
            }]
        );

        // No records: none, which is not a failure to find them.
        assert_eq!(
            lookup(&[server], "_http._tcp.none.app.test", &mut Known::new()).await,
            Ok(None)
        );
        // "." for a target: there is no such service.
        zone.lock().unwrap().insert(
            (lookup::name(name).unwrap(), RecordType::SRV),
            vec![srv(0, 0, 0, ".")],
        );
        assert_eq!(
            lookup(&[server], name, &mut Known::new()).await,
            Ok(Some(Vec::new()))
        );
        // Targets without addresses: none, as no records.
        zone.lock().unwrap().insert(
            (lookup::name(name).unwrap(), RecordType::SRV),
            vec![srv(0, 0, 80, "gone.app.test")],
        );
        assert_eq!(lookup(&[server], name, &mut Known::new()).await, Ok(None));
    }

    #[tokio::test]
    async fn a_resolver_that_does_not_answer_is_a_failure_and_the_next_is_asked() {
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let quiet = silent.local_addr().unwrap();
        assert!(
            lookup(&[quiet], "_http._tcp.app.test", &mut Known::new())
                .await
                .is_err()
        );

        let zone = Zone::default();
        rr(&zone, "_http._tcp.app.test", srv(0, 5, 80, "a.app.test"));
        rr(&zone, "a.app.test", RData::A(A([10, 0, 0, 1].into())));
        let (server, _) = fake_server(zone, vec!["app.test"]).await;
        let found = lookup(&[quiet, server], "_http._tcp.app.test", &mut Known::new())
            .await
            .unwrap();
        assert_eq!(
            found,
            Some(vec![Target {
                addr: "10.0.0.1:80".parse().unwrap(),
                weight: 100
            }])
        );
    }

    /// A resolver that answers SRV questions with a record for `a.app.test`,
    /// and A questions with 10.0.0.1 where `v4`, and no other question.
    async fn answers_only_srv(v4: bool) -> SocketAddr {
        use hickory_proto::op::{Message, MessageType, OpCode};
        use hickory_proto::rr::Record;
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0; 65535];
            loop {
                let (n, from) = socket.recv_from(&mut buf).await.unwrap();
                let question = Message::from_vec(&buf[..n]).unwrap();
                let query = question.queries[0].clone();
                let data = match query.query_type() {
                    RecordType::SRV => srv(0, 1, 80, "a.app.test"),
                    RecordType::A if v4 => {
                        RData::A(hickory_proto::rr::rdata::A([10, 0, 0, 1].into()))
                    }
                    _ => continue,
                };
                let mut answer =
                    Message::new(question.metadata.id, MessageType::Response, OpCode::Query);
                answer.add_query(query.clone());
                answer
                    .answers
                    .push(Record::from_rdata(query.name().clone(), 60, data));
                socket
                    .send_to(&answer.to_vec().unwrap(), from)
                    .await
                    .unwrap();
            }
        });
        address
    }

    /// Where the addresses of a target cannot be learned, nothing is said:
    /// not that the name has none, which would let its upstreams go.
    #[tokio::test]
    async fn a_target_whose_addresses_are_not_learned_is_a_failure() {
        let server = answers_only_srv(false).await;
        let found = lookup(&[server], "_http._tcp.app.test", &mut Known::new()).await;
        assert!(
            found
                .as_ref()
                .is_err_and(|e| e.contains("the addresses of a.app.test")),
            "{found:?}"
        );
        // Nor is anything waited on for longer than a lookup has.
        let began = std::time::Instant::now();
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let quiet = silent.local_addr().unwrap();
        let resolvers = [quiet, quiet, quiet, server];
        let _ = &silent;
        assert!(
            lookup(&resolvers, "_http._tcp.app.test", &mut Known::new())
                .await
                .is_err()
        );
        assert!(began.elapsed() < WITHIN + std::time::Duration::from_millis(500));
        assert!(
            lookup(&[], "_http._tcp.app.test", &mut Known::new())
                .await
                .is_err_and(|e| e.contains("no resolvers"))
        );
    }

    /// A target whose IPv6 addresses a server cannot say still has its
    /// IPv4 ones; one whose addresses cannot be learned at all keeps those
    /// it had.
    #[tokio::test]
    async fn a_target_keeps_what_can_be_known_of_it() {
        let server = answers_only_srv(true).await;
        let mut known = Known::new();
        let found = lookup(&[server], "_http._tcp.app.test", &mut known).await;
        let at = |ip: [u8; 4]| Target {
            addr: SocketAddr::new(ip.into(), 80),
            weight: 100,
        };
        assert_eq!(found, Ok(Some(vec![at([10, 0, 0, 1])])));
        assert_eq!(known.len(), 1);

        let server = answers_only_srv(false).await;
        let mut known = Known::from([(
            lookup::name("a.app.test").unwrap(),
            vec![[10, 0, 0, 7].into()],
        )]);
        let found = lookup(&[server], "_http._tcp.app.test", &mut known).await;
        assert_eq!(found, Ok(Some(vec![at([10, 0, 0, 7])])));
    }

    /// Of more records than are looked at, the same ones each time, in
    /// whatever order they come.
    #[tokio::test]
    async fn the_records_looked_at_do_not_change_with_their_order() {
        let zone = Zone::default();
        let name = "_http._tcp.many.test";
        for n in (0..70).rev() {
            let target = format!("t{n:03}.many.test");
            rr(&zone, name, srv(0, 1, 80, &target));
            rr(&zone, &target, RData::A(A([10, 0, 0, n as u8].into())));
        }
        let (server, _) = fake_server(zone, vec!["many.test"]).await;
        let found = lookup(&[server], name, &mut Known::new())
            .await
            .unwrap()
            .unwrap();
        let last: Vec<String> = found.iter().map(|t| t.addr.ip().to_string()).collect();
        assert_eq!(found.len(), MOST_RECORDS);
        assert!(last.contains(&"10.0.0.0".to_string()) && !last.contains(&"10.0.0.64".to_string()));
    }
}
