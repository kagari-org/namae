use std::{
    collections::{BTreeMap, HashSet},
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use hickory_proto::{
    op::{Edns, Header, MessageType, OpCode, ResponseCode},
    rr::{
        DNSClass, LowerName, Name, RData, Record, RecordType,
        rdata::{A, AAAA, CNAME, NS, PTR, SOA, TXT},
    },
    serialize::binary::BinEncoder,
    xfer::Protocol,
};
use hickory_server::{
    ServerFuture,
    authority::{AuthorityObject, Catalog, MessageResponseBuilder, ZoneType},
    server::{Request, RequestHandler, ResponseHandler, ResponseInfo},
    store::in_memory::InMemoryAuthority,
};
use tokio::net::{TcpListener, UdpSocket};
use tracing::error;

use crate::{
    metrics::{DnsProtocol, Metrics},
    store::{RecordData, Store},
};

#[derive(Clone)]
pub struct DnsHandler {
    catalog: Arc<ArcSwap<DnsCatalog>>,
    metrics: Arc<Metrics>,
}

#[async_trait::async_trait]
impl RequestHandler for DnsHandler {
    async fn handle_request<R: ResponseHandler>(
        &self,
        request: &Request,
        mut response_handle: R,
    ) -> ResponseInfo {
        let protocol = DnsProtocol::from_hickory(request.protocol());
        let rtype = request
            .request_info()
            .map_or(RecordType::Unknown(0), |info| info.query.query_type());
        let catalog = self.catalog.load_full();
        if request.message_type() == MessageType::Query
            && request.op_code() == OpCode::Query
            && request.edns().is_none_or(|edns| edns.version() == 0)
            && let Ok(info) = request.request_info()
            && info.query.query_class() == DNSClass::IN
            && !matches!(info.query.query_type(), RecordType::AXFR | RecordType::IXFR)
            && let Some(answer) = catalog.answer(info.query.name(), info.query.query_type())
        {
            let mut header = Header::response_from_request(request.header());
            header.set_authoritative(true);
            header.set_response_code(answer.code);
            let response_edns = request.edns().map(|edns| {
                let mut response = Edns::new();
                response.set_max_payload(edns.max_payload().max(512));
                response.set_dnssec_ok(edns.flags().dnssec_ok);
                response
            });
            let mut answer = answer;
            if request.protocol() == Protocol::Udp {
                let max_size = response_edns.as_ref().map_or(512, Edns::max_payload);
                let mut bytes = Vec::with_capacity(512);
                let mut encoder = BinEncoder::new(&mut bytes);
                encoder.set_max_size(max_size);
                let mut probe = MessageResponseBuilder::from_message_request(request);
                if let Some(edns) = &response_edns {
                    probe.edns(edns.clone());
                }
                let encoded = probe
                    .build(header, answer.records.iter(), &[], answer.soa.iter(), &[])
                    .destructive_emit(&mut encoder);
                if encoded.is_err() || encoded.is_ok_and(|info| info.truncated()) {
                    header.set_truncated(true);
                    answer.records.clear();
                    answer.soa = None;
                }
            }
            let mut builder = MessageResponseBuilder::from_message_request(request);
            if let Some(edns) = response_edns {
                builder.edns(edns);
            }
            let response =
                builder.build(header, answer.records.iter(), &[], answer.soa.iter(), &[]);
            let info = response_handle
                .send_response(response)
                .await
                .unwrap_or_else(|error| {
                    error!("sending DNS response: {error}");
                    let mut header = Header::response_from_request(request.header());
                    header.set_response_code(ResponseCode::ServFail);
                    header.into()
                });
            self.metrics
                .observe_dns(protocol, rtype, info.response_code());
            return info;
        }
        let info = catalog
            .catalog
            .handle_request(request, response_handle)
            .await;
        self.metrics
            .observe_dns(protocol, rtype, info.response_code());
        info
    }
}

const MAX_CNAME_CHAIN: usize = 64;

struct DnsCatalog {
    catalog: Catalog,
    forward: Arc<dyn AuthorityObject>,
    zone: LowerName,
    records: BTreeMap<LowerName, Vec<Record>>,
    names: HashSet<LowerName>,
    soa: Record,
}

struct ForwardAnswer {
    records: Vec<Record>,
    code: ResponseCode,
    soa: Option<Record>,
}

impl DnsCatalog {
    fn records_at(&self, name: &LowerName) -> Option<&[Record]> {
        if let Some(records) = self.records.get(name) {
            return Some(records);
        }
        if self.names.contains(name) {
            return Some(&[]);
        }
        let mut parent = name.base_name();
        while self.zone.zone_of(&parent) {
            if self.names.contains(&parent) {
                let wildcard = Name::from(parent)
                    .prepend_label("*")
                    .expect("wildcard below a query ancestor is valid");
                let wildcard = LowerName::from(wildcard);
                return self
                    .records
                    .get(&wildcard)
                    .map(Vec::as_slice)
                    .or_else(|| self.names.contains(&wildcard).then_some(&[]));
            }
            if parent == self.zone {
                break;
            }
            parent = parent.base_name();
        }
        None
    }

    fn is_forward(&self, name: &LowerName) -> bool {
        self.catalog
            .find(name)
            .and_then(|authorities| authorities.first())
            .is_some_and(|authority| Arc::ptr_eq(authority, &self.forward))
    }

    fn answer(&self, name: &LowerName, rtype: RecordType) -> Option<ForwardAnswer> {
        if !self.is_forward(name) {
            return None;
        }
        let mut answer = ForwardAnswer {
            records: Vec::new(),
            code: ResponseCode::NoError,
            soa: None,
        };
        let mut name = name.clone();
        let mut visited = HashSet::new();
        loop {
            if !self.is_forward(&name) {
                return Some(answer);
            }
            if !visited.insert(name.clone()) {
                answer.records.clear();
                answer.code = ResponseCode::ServFail;
                return Some(answer);
            }
            let records = match self.records_at(&name) {
                Some(records) => records,
                None => {
                    answer.code = ResponseCode::NXDomain;
                    answer.soa = Some(self.soa.clone());
                    return Some(answer);
                }
            };
            if rtype != RecordType::ANY
                && let Some(cname) = records
                    .iter()
                    .find(|record| record.record_type() == RecordType::CNAME)
            {
                if answer.records.len() == MAX_CNAME_CHAIN {
                    answer.records.clear();
                    answer.code = ResponseCode::ServFail;
                    return Some(answer);
                }
                let mut record = cname.clone();
                record.set_name(Name::from(&name));
                answer.records.push(record);
                if rtype == RecordType::CNAME {
                    return Some(answer);
                }
                let RData::CNAME(target) = cname.data() else {
                    unreachable!();
                };
                let mut target = target.0.clone();
                target.set_fqdn(true);
                name = LowerName::from(target);
                continue;
            }
            let before = answer.records.len();
            answer.records.extend(
                records
                    .iter()
                    .filter(|record| rtype == RecordType::ANY || record.record_type() == rtype)
                    .cloned()
                    .map(|mut record| {
                        record.set_name(Name::from(&name));
                        record
                    }),
            );
            if answer.records.len() == before {
                answer.soa = Some(self.soa.clone());
            }
            return Some(answer);
        }
    }
}

pub struct DnsService {
    catalog: Arc<ArcSwap<DnsCatalog>>,
    zone: Name,
    negative_ttl: u32,
    metrics: Arc<Metrics>,
}

impl DnsService {
    pub fn new(
        zone: Name,
        store: &Store,
        negative_ttl: u32,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        let catalog = build_catalog(&zone, store, negative_ttl)?;
        Ok(Self {
            catalog: Arc::new(ArcSwap::from_pointee(catalog)),
            zone,
            negative_ttl,
            metrics,
        })
    }

    pub fn update(&self, store: &Store) -> Result<()> {
        let catalog = build_catalog(&self.zone, store, self.negative_ttl)?;
        self.catalog.store(Arc::new(catalog));
        Ok(())
    }

    pub fn handler(&self) -> DnsHandler {
        DnsHandler {
            catalog: self.catalog.clone(),
            metrics: self.metrics.clone(),
        }
    }

    pub async fn serve(self: Arc<Self>, listen: &[SocketAddr]) -> Result<()> {
        let mut server = ServerFuture::new(self.handler());
        for addr in listen {
            let udp = UdpSocket::bind(addr)
                .await
                .with_context(|| format!("binding UDP {addr}"))?;
            server.register_socket(udp);
            let tcp = TcpListener::bind(addr)
                .await
                .with_context(|| format!("binding TCP {addr}"))?;
            server.register_listener(tcp, Duration::from_secs(30));
        }
        server.block_until_done().await.context("DNS server failed")
    }
}

fn rdata(record: &RecordData) -> RData {
    match record {
        RecordData::A(ip) => RData::A(A(*ip)),
        RecordData::Aaaa(ip) => RData::AAAA(AAAA(*ip)),
        RecordData::Cname(name) => RData::CNAME(CNAME(name.clone())),
        RecordData::Txt(text) => RData::TXT(TXT::new(vec![text.clone()])),
    }
}

fn build_catalog(zone: &Name, store: &Store, negative_ttl: u32) -> Result<DnsCatalog> {
    let mut authority = authority_for(zone, negative_ttl)?;
    let mut reverse = BTreeMap::new();
    for origin in ["in-addr.arpa.", "ip6.arpa."] {
        let origin = Name::from_str(origin).expect("static reverse zone");
        reverse.insert(origin.clone(), authority_for(&origin, negative_ttl)?);
    }
    for (name, entry) in store.resolved_entries() {
        for rr in &entry.records {
            authority.upsert_mut(
                Record::from_rdata(name.clone(), entry.ttl, rdata(&rr.data)),
                entry.version as u32,
            );
            let Some(address) = rr.data.address() else {
                continue;
            };
            if !entry.rdns {
                continue;
            }
            if name.to_string().starts_with("*.") {
                continue;
            }
            let reverse_name = reverse_name(address);
            let target = reverse
                .iter_mut()
                .filter(|(zone, _)| zone.zone_of(&reverse_name))
                .max_by_key(|(zone, _)| zone.num_labels());
            if let Some((_, authority)) = target {
                authority.upsert_mut(
                    Record::from_rdata(reverse_name, entry.ttl, RData::PTR(PTR(name.clone()))),
                    entry.version as u32,
                );
            }
        }
    }

    let zone = LowerName::from(zone.clone());
    let mut records = BTreeMap::<_, Vec<_>>::new();
    for (key, rrset) in authority.records_get_mut().iter() {
        records
            .entry(key.name().clone())
            .or_default()
            .extend(rrset.records_without_rrsigs().cloned());
    }
    let soa = records[&zone]
        .iter()
        .find(|record| record.record_type() == RecordType::SOA)
        .expect("authority contains an SOA")
        .clone();
    let mut names = HashSet::new();
    for name in records.keys() {
        let mut name = name.clone();
        loop {
            names.insert(name.clone());
            if name == zone {
                break;
            }
            name = name.base_name();
        }
    }
    let forward: Arc<dyn AuthorityObject> = Arc::new(authority);
    let mut catalog = Catalog::new();
    catalog.upsert(zone.clone(), vec![forward.clone()]);
    for (zone, authority) in reverse {
        catalog.upsert(LowerName::from(zone), vec![Arc::new(authority)]);
    }
    Ok(DnsCatalog {
        catalog,
        forward,
        zone,
        records,
        names,
        soa,
    })
}

fn authority_for(origin: &Name, negative_ttl: u32) -> Result<InMemoryAuthority> {
    let mut authority = InMemoryAuthority::empty(origin.clone(), ZoneType::Primary, false);
    let ns_name = Name::from_str("ns").unwrap().append_domain(origin)?;
    let hostmaster = Name::from_str("hostmaster")
        .unwrap()
        .append_domain(origin)?;
    let soa = SOA::new(
        ns_name.clone(),
        hostmaster,
        1,
        3600,
        600,
        86400,
        negative_ttl,
    );
    authority.upsert_mut(
        Record::from_rdata(origin.clone(), negative_ttl, RData::SOA(soa)),
        1,
    );
    authority.upsert_mut(
        Record::from_rdata(origin.clone(), negative_ttl, RData::NS(NS(ns_name))),
        1,
    );
    Ok(authority)
}

fn reverse_name(address: IpAddr) -> Name {
    let text = match address {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            format!(
                "{}.{}.{}.{}.in-addr.arpa.",
                octets[3], octets[2], octets[1], octets[0]
            )
        }
        IpAddr::V6(ip) => {
            let mut labels = Vec::with_capacity(32);
            for byte in ip.octets().iter().rev() {
                labels.push(format!("{:x}", byte & 0x0f));
                labels.push(format!("{:x}", byte >> 4));
            }
            format!("{}.ip6.arpa.", labels.join("."))
        }
    };
    Name::from_str(&text).expect("generated reverse name is valid")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        metrics::Metrics,
        store::{RecordData, RecordTarget, ResolvedRecord},
    };
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query},
        rr::RecordType,
        serialize::binary::BinEncodable,
    };
    use std::{collections::HashMap, net::SocketAddr};

    #[tokio::test]
    async fn serves_a_record() {
        let zone = Name::from_str("namae.").unwrap();
        let mut store = Store::new(zone.clone(), 1, 1);
        let name = Name::from_str("a.namae.").unwrap();
        store
            .set_local_records(
                &[ResolvedRecord {
                    name: name.clone(),
                    rtype: RecordType::A,
                    target: RecordTarget::Value(RecordData::A("10.0.0.1".parse().unwrap())),
                    ttl: Some(60),
                    priority: 100,
                    publish: true,
                    rdns: true,
                }],
                &HashMap::new(),
                60,
            )
            .unwrap();
        let service =
            Arc::new(DnsService::new(zone, &store, 30, Arc::new(Metrics::default())).unwrap());
        let addr: SocketAddr = "127.0.0.1:15354".parse().unwrap();
        let handle = tokio::spawn(async move { service.serve(&[addr]).await });
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut query = Message::new();
        query.set_id(0x1234);
        query.set_message_type(MessageType::Query);
        query.set_op_code(OpCode::Query);
        query.set_recursion_desired(false);
        query.add_query(Query::query(name, RecordType::A));
        let bytes = query.to_bytes().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&bytes, addr).await.unwrap();
        let mut buffer = [0u8; 2048];
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let response = Message::from_vec(&buffer[..len]).unwrap();
        assert_eq!(
            response.response_code(),
            hickory_proto::op::ResponseCode::NoError
        );
        assert_eq!(response.answers().len(), 1);
        handle.abort();
    }
}

#[cfg(test)]
mod semantics_tests {
    use super::*;
    use crate::{
        gossip::GossipStats,
        metrics::Metrics,
        store::{RecordData, RecordTarget, ResolvedRecord},
    };
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query, ResponseCode},
        rr::RecordType,
        serialize::binary::BinEncodable,
    };
    use std::{collections::HashMap, net::SocketAddr, time::Instant};
    use tokio::task::JoinHandle;

    fn record(name: &str, rtype: RecordType, data: RecordData) -> ResolvedRecord {
        ResolvedRecord {
            name: Name::from_str(name).unwrap(),
            rtype,
            target: RecordTarget::Value(data),
            ttl: Some(60),
            priority: 100,
            publish: true,
            rdns: true,
        }
    }

    async fn start_with_metrics(
        zone: Name,
        records: Vec<ResolvedRecord>,
        port: u16,
        metrics: Arc<Metrics>,
    ) -> JoinHandle<Result<()>> {
        let mut store = Store::new(zone.clone(), 1, 1);
        store
            .set_local_records(&records, &HashMap::new(), 60)
            .unwrap();
        let service = Arc::new(DnsService::new(zone, &store, 30, metrics).unwrap());
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let handle = tokio::spawn(async move { service.serve(&[addr]).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        handle
    }

    async fn start(zone: Name, records: Vec<ResolvedRecord>, port: u16) -> JoinHandle<Result<()>> {
        start_with_metrics(zone, records, port, Arc::new(Metrics::default())).await
    }

    async fn ask(port: u16, name: &str, rtype: RecordType) -> Message {
        let mut query = Message::new();
        query.set_id(0x2345);
        query.set_message_type(MessageType::Query);
        query.set_op_code(OpCode::Query);
        query.set_recursion_desired(false);
        query.add_query(Query::query(Name::from_str(name).unwrap(), rtype));
        let bytes = query.to_bytes().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        client.send_to(&bytes, addr).await.unwrap();
        let mut buffer = [0u8; 4096];
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        Message::from_vec(&buffer[..len]).unwrap()
    }

    #[tokio::test]
    async fn cname_any_wildcard_and_nxdomain() {
        let zone = Name::from_str("namae.").unwrap();
        let records = vec![
            record(
                "target.namae.",
                RecordType::A,
                RecordData::A("10.0.0.2".parse().unwrap()),
            ),
            record(
                "alias.namae.",
                RecordType::CNAME,
                RecordData::Cname(Name::from_str("target.namae.").unwrap()),
            ),
            record(
                "*.namae.",
                RecordType::A,
                RecordData::A("10.0.0.9".parse().unwrap()),
            ),
        ];
        let handle = start(zone.clone(), records.clone(), 15356).await;
        let without_wildcard = start(zone, records[..2].to_vec(), 15358).await;

        let response = ask(15356, "alias.namae.", RecordType::A).await;
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert!(response.answers().iter().any(|record| {
            matches!(record.data(), RData::CNAME(cname) if cname.0.to_string() == "target.namae.")
        }));
        assert!(response.answers().iter().any(|record| {
            matches!(record.data(), RData::A(a) if a.0.to_string() == "10.0.0.2")
        }));

        let response = ask(15356, "target.namae.", RecordType::ANY).await;
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert!(response.answers().iter().any(|record| {
            matches!(record.data(), RData::A(a) if a.0.to_string() == "10.0.0.2")
        }));

        let response = ask(15356, "target.namae.", RecordType::AAAA).await;
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert!(response.answers().is_empty());
        assert!(
            response
                .name_servers()
                .iter()
                .any(|record| { matches!(record.data(), RData::SOA(_)) })
        );

        let response = ask(15356, "foo.namae.", RecordType::A).await;
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert!(response.answers().iter().any(|record| {
            matches!(record.data(), RData::A(a) if a.0.to_string() == "10.0.0.9")
        }));

        let response = ask(15358, "missing.sub.namae.", RecordType::A).await;
        assert_eq!(response.response_code(), ResponseCode::NXDomain);
        assert!(
            response
                .name_servers()
                .iter()
                .any(|record| { matches!(record.data(), RData::SOA(soa) if soa.minimum() == 30) })
        );
        without_wildcard.abort();
        handle.abort();
    }

    #[tokio::test]
    async fn ptr_from_address_records() {
        let zone = Name::from_str("namae.").unwrap();
        let records = vec![record(
            "host.namae.",
            RecordType::A,
            RecordData::A("10.0.0.1".parse().unwrap()),
        )];
        let handle = start(zone, records, 15357).await;

        let response = ask(15357, "1.0.0.10.in-addr.arpa.", RecordType::PTR).await;
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert!(response.answers().iter().any(|record| {
            matches!(record.data(), RData::PTR(ptr) if ptr.0.to_string() == "host.namae.")
        }));
        handle.abort();
    }

    #[tokio::test]
    async fn rdns_false_suppresses_ptr() {
        let zone = Name::from_str("namae.").unwrap();
        let mut address = record(
            "host.namae.",
            RecordType::A,
            RecordData::A("10.0.0.1".parse().unwrap()),
        );
        address.rdns = false;
        let handle = start(zone, vec![address], 15359).await;

        let response = ask(15359, "1.0.0.10.in-addr.arpa.", RecordType::PTR).await;
        assert_eq!(response.response_code(), ResponseCode::NXDomain);
        handle.abort();
    }

    #[tokio::test]
    async fn dns_queries_are_counted() {
        let zone = Name::from_str("namae.").unwrap();
        let metrics = Arc::new(Metrics::default());
        let records = vec![record(
            "host.namae.",
            RecordType::A,
            RecordData::A("10.0.0.1".parse().unwrap()),
        )];
        let handle = start_with_metrics(zone.clone(), records, 15360, metrics.clone()).await;
        let response = ask(15360, "host.namae.", RecordType::A).await;
        assert_eq!(response.response_code(), ResponseCode::NoError);

        let store = Store::new(zone, 1, 1);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let text = metrics.render(&store, &GossipStats::default(), Instant::now());
            if text.contains("namae_dns_queries_total{protocol=\"udp\",type=\"A\"} 1")
                && text.contains("namae_dns_responses_total{protocol=\"udp\",rcode=\"NOERROR\"} 1")
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "DNS metrics were not recorded:\n{text}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        handle.abort();
    }

    #[test]
    fn reverse_names() {
        assert_eq!(
            reverse_name("10.0.0.1".parse().unwrap()).to_string(),
            "1.0.0.10.in-addr.arpa."
        );
        let v6 = reverse_name("2001:db8::1".parse().unwrap()).to_string();
        assert!(v6.ends_with(".ip6.arpa."));
        assert!(v6.starts_with("1.0."));
    }
}
