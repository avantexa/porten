mod common;

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use hickory_proto::op::{Message, MessageType, OpCode};
use hickory_proto::rr::rdata::{A, SRV};
use hickory_proto::rr::{Name, RData, Record, RecordType};

/// SRV records: priority, weight, port, target.
type Records = Arc<Mutex<Vec<(u16, u16, u16, &'static str)>>>;

/// A resolver on 127.0.0.1 that answers SRV questions from `records`, and
/// A questions for every name with 127.0.0.1.
async fn resolver(records: Records) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0; 65535];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let question = Message::from_vec(&buf[..n]).unwrap();
            let query = question.queries[0].clone();
            let mut answer =
                Message::new(question.metadata.id, MessageType::Response, OpCode::Query);
            answer.add_query(query.clone());
            let at = query.name().clone();
            match query.query_type() {
                RecordType::SRV => {
                    for (priority, weight, port, target) in records.lock().unwrap().iter() {
                        let target = Name::from_ascii(format!("{target}.")).unwrap();
                        let srv = SRV::new(*priority, *weight, *port, target);
                        answer
                            .answers
                            .push(Record::from_rdata(at.clone(), 5, RData::SRV(srv)));
                    }
                }
                RecordType::A => {
                    answer
                        .answers
                        .push(Record::from_rdata(at, 5, RData::A(A(Ipv4Addr::LOCALHOST))))
                }
                _ => {}
            }
            socket
                .send_to(&answer.to_vec().unwrap(), from)
                .await
                .unwrap();
        }
    });
    address
}

/// An upstream named by SRV records is the targets of those of the lowest
/// priority, on their ports; when DNS no longer has those, the next
/// priority's are taken.
// Two threads: the resolver answers while the proxy is being started,
// which waits without giving way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstreams_are_where_srv_records_say() {
    let upstreams = [
        Upstream::start("one").await,
        Upstream::start("two").await,
        Upstream::start("three").await,
    ];
    let records = Records::default();
    *records.lock().unwrap() = vec![
        (10, 50, upstreams[0].port, "one.app.test"),
        (10, 50, upstreams[1].port, "two.app.test"),
        (20, 100, upstreams[2].port, "three.app.test"),
    ];
    let dns = resolver(records.clone()).await;
    let port = free_port();
    let proxy = Proxy::start(
        &format!(
            "{{\n bind 127.0.0.1\n http_port {port}\n grace_period 1\n}}\n\
             :{port} {{\n reverse_proxy _http._tcp.app.test {{\n  resolvers {dns}\n }}\n}}\n"
        ),
        port,
    );
    let mut seen = HashSet::new();
    for _ in 0..12 {
        let reply = get(port, "x", "/").await;
        assert_eq!(reply.status, 200, "{}", proxy.log());
        seen.insert(reply.upstream().to_string());
    }
    assert_eq!(seen, HashSet::from(["one".to_string(), "two".to_string()]));

    // The first priority's records are gone: within a lookup or two, the
    // next priority's target answers everything.
    records
        .lock()
        .unwrap()
        .retain(|(priority, ..)| *priority == 20);
    let mut moved = false;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if get(port, "x", "/").await.upstream() == "three" {
            moved = true;
            break;
        }
    }
    assert!(moved, "the records that are left were not taken");
    for _ in 0..6 {
        assert_eq!(get(port, "x", "/").await.upstream(), "three");
    }
}
