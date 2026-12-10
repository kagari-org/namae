use std::{collections::HashMap, net::SocketAddr, str::FromStr, sync::Arc, time::Duration};

use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RData, RecordType},
    serialize::binary::BinEncodable,
};
use hickory_server::ServerFuture;
use namae::{
    dns::DnsService,
    metrics::Metrics,
    store::{RecordData, RecordTarget, ResolvedRecord, Store},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::timeout,
};

fn record(name: &str, data: RecordData, ttl: u32) -> ResolvedRecord {
    ResolvedRecord {
        name: Name::from_str(name).unwrap(),
        rtype: data.rtype(),
        target: RecordTarget::Value(data),
        ttl: Some(ttl),
        priority: 100,
        publish: true,
        rdns: true,
    }
}

fn cname(name: &str, target: &str) -> ResolvedRecord {
    record(
        name,
        RecordData::Cname(Name::from_str(target).unwrap()),
        120,
    )
}

fn store(records: &[ResolvedRecord]) -> Store {
    let mut store = Store::new(Name::from_str("namae.").unwrap(), 1, 1);
    store
        .set_local_records(records, &HashMap::new(), 60)
        .unwrap();
    store
}

struct Server {
    addr: SocketAddr,
    service: DnsService,
    task: JoinHandle<()>,
}

impl Server {
    async fn start(records: Vec<ResolvedRecord>) -> Self {
        Self::start_zone("namae.", records).await
    }

    async fn start_zone(zone: &str, records: Vec<ResolvedRecord>) -> Self {
        let mut store = Store::new(Name::from_str(zone).unwrap(), 1, 1);
        store
            .set_local_records(&records, &HashMap::new(), 60)
            .unwrap();
        let service = DnsService::new(
            store.zone().clone(),
            &store,
            30,
            Arc::new(Metrics::default()),
        )
        .unwrap();
        let mut server = ServerFuture::new(service.handler());
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(addr).await.unwrap();
        server.register_socket(udp);
        server.register_listener(tcp, Duration::from_secs(5));
        let task = tokio::spawn(async move { server.block_until_done().await.unwrap() });
        Self {
            addr,
            service,
            task,
        }
    }

    async fn ask(&self, name: &str, rtype: RecordType, tcp: bool, edns: bool) -> Message {
        let mut query = Message::new();
        query
            .set_id(0x3456)
            .set_message_type(MessageType::Query)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .add_query(Query::query(Name::from_str(name).unwrap(), rtype));
        if edns {
            let mut options = Edns::new();
            options.set_max_payload(1232).set_dnssec_ok(true);
            query.set_edns(options);
        }
        self.exchange(query, tcp).await
    }

    async fn exchange(&self, query: Message, tcp: bool) -> Message {
        timeout(Duration::from_secs(2), async {
            let bytes = query.to_bytes().unwrap();
            let response = if tcp {
                let mut client = TcpStream::connect(self.addr).await.unwrap();
                client.write_u16(bytes.len() as u16).await.unwrap();
                client.write_all(&bytes).await.unwrap();
                let length = client.read_u16().await.unwrap();
                let mut response = vec![0; length as usize];
                client.read_exact(&mut response).await.unwrap();
                response
            } else {
                let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                client.send_to(&bytes, self.addr).await.unwrap();
                let mut response = vec![0; 4096];
                let (length, _) = client.recv_from(&mut response).await.unwrap();
                response.truncate(length);
                response
            };
            Message::from_vec(&response).unwrap()
        })
        .await
        .expect("DNS query timed out")
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn assert_soa(response: &Message) {
    assert!(response.name_servers().iter().any(|record| {
        record.name().to_string() == "namae."
            && record.ttl() == 30
            && matches!(record.data(), RData::SOA(soa) if soa.minimum() == 30)
    }));
}

#[tokio::test]
async fn cname_chain_answers_include_requested_rrset() {
    let server = Server::start(vec![
        cname("alias.namae.", "middle.namae."),
        cname("middle.namae.", "target.namae."),
        record(
            "target.namae.",
            RecordData::A("10.0.0.1".parse().unwrap()),
            60,
        ),
        record(
            "target.namae.",
            RecordData::A("10.0.0.2".parse().unwrap()),
            60,
        ),
        record(
            "target.namae.",
            RecordData::Aaaa("fd00::1".parse().unwrap()),
            60,
        ),
        record("target.namae.", RecordData::Txt("hello".into()), 60),
    ])
    .await;

    for tcp in [false, true] {
        for edns in [false, true] {
            for (rtype, count) in [
                (RecordType::A, 2),
                (RecordType::AAAA, 1),
                (RecordType::TXT, 1),
            ] {
                let response = server.ask("alias.namae.", rtype, tcp, edns).await;
                assert_eq!(response.id(), 0x3456);
                assert_eq!(response.response_code(), ResponseCode::NoError);
                assert!(response.authoritative());
                assert!(response.recursion_desired());
                assert!(!response.recursion_available());
                assert_eq!(response.extensions().is_some(), edns);
                if let Some(options) = response.extensions() {
                    assert!(options.flags().dnssec_ok);
                    assert_eq!(options.max_payload(), 1232);
                }
                assert_eq!(response.answers().len(), 2 + count);
                assert_eq!(response.answers()[0].name().to_string(), "alias.namae.");
                assert_eq!(response.answers()[0].ttl(), 120);
                assert!(
                    matches!(response.answers()[0].data(), RData::CNAME(target) if target.0.to_string() == "middle.namae.")
                );
                assert_eq!(response.answers()[1].name().to_string(), "middle.namae.");
                assert!(
                    matches!(response.answers()[1].data(), RData::CNAME(target) if target.0.to_string() == "target.namae.")
                );
                assert!(response.answers()[2..].iter().all(|record| {
                    record.name().to_string() == "target.namae."
                        && record.record_type() == rtype
                        && record.ttl() == 60
                }));
                assert!(response.additionals().is_empty());
            }
        }
    }

    for rtype in [RecordType::CNAME, RecordType::ANY] {
        let response = server.ask("alias.namae.", rtype, false, false).await;
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert_eq!(response.answers().len(), 1);
        assert!(
            matches!(response.answers()[0].data(), RData::CNAME(target) if target.0.to_string() == "middle.namae.")
        );
        assert!(response.additionals().is_empty());
    }
}

#[tokio::test]
async fn cname_negative_answers_describe_the_terminal_name() {
    let server = Server::start(vec![
        cname("alias.namae.", "middle.namae."),
        cname("middle.namae.", "target.namae."),
        record(
            "target.namae.",
            RecordData::A("10.0.0.1".parse().unwrap()),
            60,
        ),
        cname("dangling.namae.", "missing.namae."),
        cname("empty.namae.", "branch.namae."),
        record(
            "leaf.branch.namae.",
            RecordData::A("10.0.0.2".parse().unwrap()),
            60,
        ),
    ])
    .await;

    let response = server
        .ask("alias.namae.", RecordType::AAAA, false, false)
        .await;
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert_eq!(response.answers().len(), 2);
    assert!(
        response
            .answers()
            .iter()
            .all(|record| record.record_type() == RecordType::CNAME)
    );
    assert_soa(&response);

    let response = server
        .ask("dangling.namae.", RecordType::A, false, false)
        .await;
    assert_eq!(response.response_code(), ResponseCode::NXDomain);
    assert_eq!(response.answers().len(), 1);
    assert_soa(&response);

    let response = server
        .ask("empty.namae.", RecordType::A, false, false)
        .await;
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert_eq!(response.answers().len(), 1);
    assert_soa(&response);
}

#[tokio::test]
async fn cname_external_targets_stop_without_recursion() {
    let server = Server::start(vec![
        cname("alias.namae.", "middle.namae."),
        cname("middle.namae.", "www.example.org."),
    ])
    .await;
    let response = server
        .ask("alias.namae.", RecordType::A, false, false)
        .await;
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert_eq!(response.answers().len(), 2);
    assert!(response.authoritative());
    assert!(!response.recursion_available());
    assert!(response.name_servers().is_empty());
    assert!(response.additionals().is_empty());
}

#[tokio::test]
async fn cname_cycles_and_excessive_chains_return_servfail() {
    let mut records = vec![
        cname("self.namae.", "self.namae."),
        cname("loop1.namae.", "loop2.namae."),
        cname("loop2.namae.", "loop1.namae."),
        record(
            "target.namae.",
            RecordData::A("10.0.0.1".parse().unwrap()),
            60,
        ),
    ];
    for index in 0..65 {
        records.push(cname(
            &format!("long{index}.namae."),
            &format!("long{}.namae.", index + 1),
        ));
    }
    records.push(record(
        "long65.namae.",
        RecordData::A("10.0.0.2".parse().unwrap()),
        60,
    ));
    let server = Server::start(records).await;
    for name in ["self.namae.", "loop1.namae.", "long0.namae."] {
        let response = server.ask(name, RecordType::A, false, true).await;
        assert_eq!(response.response_code(), ResponseCode::ServFail, "{name}");
        assert!(response.answers().is_empty());
        assert!(response.additionals().is_empty());
    }
    let response = server.ask("long1.namae.", RecordType::A, true, true).await;
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert_eq!(response.answers().len(), 65);
    let response = server
        .ask("self.namae.", RecordType::CNAME, false, false)
        .await;
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert_eq!(response.answers().len(), 1);
}

#[tokio::test]
async fn cname_wildcards_use_query_and_target_names() {
    let server = Server::start(vec![
        cname("*.aliases.namae.", "target.namae."),
        record(
            "target.namae.",
            RecordData::A("10.0.0.1".parse().unwrap()),
            60,
        ),
        cname("alias.namae.", "host.addresses.namae."),
        record(
            "*.addresses.namae.",
            RecordData::A("10.0.0.2".parse().unwrap()),
            60,
        ),
        cname("blocked.namae.", "missing.branch.addresses.namae."),
        record(
            "leaf.branch.addresses.namae.",
            RecordData::A("10.0.0.3".parse().unwrap()),
            60,
        ),
    ])
    .await;
    for (query, target) in [
        ("host.aliases.namae.", "target.namae."),
        ("alias.namae.", "host.addresses.namae."),
    ] {
        let response = server.ask(query, RecordType::A, false, false).await;
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert_eq!(response.answers().len(), 2);
        assert_eq!(response.answers()[0].name().to_string(), query);
        assert_eq!(response.answers()[1].name().to_string(), target);
        assert_eq!(response.answers()[1].record_type(), RecordType::A);
    }
    let response = server
        .ask("blocked.namae.", RecordType::A, false, false)
        .await;
    assert_eq!(response.response_code(), ResponseCode::NXDomain);
    assert_eq!(response.answers().len(), 1);
    assert_soa(&response);
}

#[tokio::test]
async fn cname_responses_follow_catalog_updates() {
    let server = Server::start(vec![
        cname("alias.namae.", "target.namae."),
        record(
            "target.namae.",
            RecordData::A("10.0.0.1".parse().unwrap()),
            60,
        ),
    ])
    .await;
    let updated = store(&[
        cname("alias.namae.", "new.namae."),
        record("new.namae.", RecordData::A("10.0.0.2".parse().unwrap()), 60),
    ]);
    server.service.update(&updated).unwrap();
    let response = server
        .ask("alias.namae.", RecordType::A, false, false)
        .await;
    assert_eq!(response.answers().len(), 2);
    assert!(
        matches!(response.answers()[0].data(), RData::CNAME(target) if target.0.to_string() == "new.namae.")
    );
    assert!(
        matches!(response.answers()[1].data(), RData::A(address) if address.0.to_string() == "10.0.0.2")
    );
}

#[tokio::test]
async fn cname_targets_without_trailing_dots_match_wire_names() {
    let server = Server::start(vec![
        cname("alias.namae.", "target.namae"),
        record(
            "target.namae.",
            RecordData::A("10.0.0.1".parse().unwrap()),
            60,
        ),
    ])
    .await;
    let response = server
        .ask("ALIAS.NAMAE.", RecordType::A, false, false)
        .await;
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert_eq!(response.answers().len(), 2);
    assert_eq!(response.answers()[1].name().to_string(), "target.namae.");
}

#[tokio::test]
async fn existing_names_block_wildcard_cnames() {
    let server = Server::start(vec![
        cname("*.namae.", "target.namae."),
        record(
            "target.namae.",
            RecordData::A("10.0.0.1".parse().unwrap()),
            60,
        ),
        record(
            "host.namae.",
            RecordData::A("10.0.0.2".parse().unwrap()),
            60,
        ),
        record(
            "leaf.branch.namae.",
            RecordData::A("10.0.0.3".parse().unwrap()),
            60,
        ),
    ])
    .await;
    for name in ["host.namae.", "branch.namae."] {
        let response = server.ask(name, RecordType::AAAA, false, false).await;
        assert_eq!(response.response_code(), ResponseCode::NoError, "{name}");
        assert!(response.answers().is_empty(), "{name}");
        assert_soa(&response);
    }
    let response = server
        .ask("missing.branch.namae.", RecordType::A, false, false)
        .await;
    assert_eq!(response.response_code(), ResponseCode::NXDomain);
    assert!(response.answers().is_empty());
    assert_soa(&response);
}

#[tokio::test]
async fn empty_wildcard_sources_return_nodata() {
    let server = Server::start(vec![
        record(
            "leaf.*.namae.",
            RecordData::A("10.0.0.1".parse().unwrap()),
            60,
        ),
        cname("alias.namae.", "missing.namae."),
    ])
    .await;
    for (name, count) in [("missing.namae.", 0), ("alias.namae.", 1)] {
        let response = server.ask(name, RecordType::A, false, false).await;
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert_eq!(response.answers().len(), count);
        assert_soa(&response);
    }
}

#[tokio::test]
async fn long_cname_answers_truncate_udp_and_complete_over_tcp() {
    let mut records = Vec::new();
    for index in 0..40 {
        records.push(cname(
            &format!("long{index}.namae."),
            &format!("long{}.namae.", index + 1),
        ));
    }
    records.push(record(
        "long40.namae.",
        RecordData::A("10.0.0.1".parse().unwrap()),
        60,
    ));
    let server = Server::start(records).await;
    let response = server
        .ask("long0.namae.", RecordType::A, false, false)
        .await;
    assert!(response.truncated());
    assert!(response.extensions().is_none());
    assert!(response.to_bytes().unwrap().len() <= 512);
    let mut query = Message::new();
    query.add_query(Query::query(
        Name::from_str("long0.namae.").unwrap(),
        RecordType::A,
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(512).set_dnssec_ok(true);
    query.set_edns(edns);
    let response = server.exchange(query, false).await;
    assert!(response.truncated());
    assert!(response.extensions().as_ref().unwrap().flags().dnssec_ok);
    assert!(response.to_bytes().unwrap().len() <= 512);
    let response = server.ask("long0.namae.", RecordType::A, true, false).await;
    assert!(!response.truncated());
    assert_eq!(response.answers().len(), 41);
}

#[tokio::test]
async fn forward_zone_does_not_override_more_specific_reverse_authorities() {
    let server = Server::start_zone(
        ".",
        vec![record(
            "host.namae.",
            RecordData::A("10.0.0.1".parse().unwrap()),
            60,
        )],
    )
    .await;
    let response = server
        .ask("1.0.0.10.in-addr.arpa.", RecordType::PTR, false, false)
        .await;
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert!(response.answers().iter().any(|record| matches!(record.data(), RData::PTR(target) if target.0.to_string() == "host.namae.")));
}
