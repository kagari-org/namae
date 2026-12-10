use std::{
    fmt::{Display, Write as _},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use hickory_proto::{op::ResponseCode, rr::RecordType};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    sync::RwLock,
    task::JoinSet,
    time::timeout,
};
use tracing::{debug, info, warn};

use crate::{
    gossip::{GossipHandle, GossipStats},
    store::Store,
};

const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";
const MAX_REQUEST_HEAD: usize = 16 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

const DNS_PROTOCOLS: [&str; 2] = ["udp", "tcp"];
const DNS_TYPES: [&str; 6] = ["A", "AAAA", "CNAME", "TXT", "ANY", "OTHER"];
const DNS_PROTOCOL_COUNT: usize = DNS_PROTOCOLS.len();
const DNS_TYPE_COUNT: usize = DNS_TYPES.len();

const RESPONSE_CODES: [&str; 25] = [
    "NOERROR",
    "FORMERR",
    "SERVFAIL",
    "NXDOMAIN",
    "NOTIMP",
    "REFUSED",
    "YXDOMAIN",
    "YXRRSET",
    "NXRRSET",
    "NOTAUTH",
    "NOTZONE",
    "RCODE11",
    "RCODE12",
    "RCODE13",
    "RCODE14",
    "RCODE15",
    "BADVERS",
    "BADKEY",
    "BADTIME",
    "BADMODE",
    "BADNAME",
    "BADALG",
    "BADTRUNC",
    "BADCOOKIE",
    "OTHER",
];
const RESPONSE_CODE_COUNT: usize = RESPONSE_CODES.len();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsProtocol {
    Udp,
    Tcp,
}

impl DnsProtocol {
    pub fn from_hickory(protocol: hickory_proto::xfer::Protocol) -> Self {
        if protocol == hickory_proto::xfer::Protocol::Udp {
            Self::Udp
        } else {
            Self::Tcp
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Udp => 0,
            Self::Tcp => 1,
        }
    }
}

pub struct Metrics {
    dns_queries: [AtomicU64; DNS_PROTOCOL_COUNT * DNS_TYPE_COUNT],
    dns_responses: [AtomicU64; DNS_PROTOCOL_COUNT * RESPONSE_CODE_COUNT],
    reload_success: AtomicU64,
    reload_failure: AtomicU64,
    scrapes: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            dns_queries: std::array::from_fn(|_| AtomicU64::new(0)),
            dns_responses: std::array::from_fn(|_| AtomicU64::new(0)),
            reload_success: AtomicU64::new(0),
            reload_failure: AtomicU64::new(0),
            scrapes: AtomicU64::new(0),
        }
    }
}

impl Metrics {
    pub fn observe_dns(&self, protocol: DnsProtocol, rtype: RecordType, rcode: ResponseCode) {
        let protocol = protocol.index();
        let query_type = record_type_index(rtype);
        self.dns_queries[protocol * DNS_TYPE_COUNT + query_type].fetch_add(1, Ordering::Relaxed);
        let response_code = response_code_index(rcode);
        self.dns_responses[protocol * RESPONSE_CODE_COUNT + response_code]
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_reload(&self, success: bool) {
        if success {
            self.reload_success.fetch_add(1, Ordering::Relaxed);
        } else {
            self.reload_failure.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_scrape(&self) {
        self.scrapes.fetch_add(1, Ordering::Relaxed);
    }

    pub fn render(&self, store: &Store, gossip: &GossipStats, started: Instant) -> String {
        let stats = store.stats();
        let mut out = String::with_capacity(4096);

        describe(
            &mut out,
            "namae_build_info",
            "Build information about the namae process.",
            "gauge",
        );
        let _ = writeln!(
            out,
            "namae_build_info{{version=\"{}\"}} 1",
            escape_label(env!("CARGO_PKG_VERSION"))
        );

        describe(
            &mut out,
            "namae_node_info",
            "Identity and zone of this namae node.",
            "gauge",
        );
        let _ = writeln!(
            out,
            "namae_node_info{{node_id=\"{:x}\",zone=\"{}\"}} 1",
            store.local_id(),
            escape_label(&store.zone().to_string())
        );

        gauge(
            &mut out,
            "namae_uptime_seconds",
            "Seconds since the namae daemon started.",
            format_args!("{:.3}", started.elapsed().as_secs_f64()),
        );

        gauge(
            &mut out,
            "namae_names_local",
            "Number of names with local records.",
            stats.local_names,
        );
        gauge(
            &mut out,
            "namae_records_local",
            "Number of local resource records.",
            stats.local_records,
        );
        gauge(
            &mut out,
            "namae_names_published",
            "Number of local names published to peers.",
            stats.published_names,
        );
        gauge(
            &mut out,
            "namae_origins_remote",
            "Number of remote origins currently known.",
            stats.remote_origins,
        );
        gauge(
            &mut out,
            "namae_names_remote",
            "Number of names learned from remote origins.",
            stats.remote_names,
        );
        gauge(
            &mut out,
            "namae_names_resolved",
            "Number of names resolvable after conflict resolution.",
            stats.resolved_names,
        );
        gauge(
            &mut out,
            "namae_tombstones",
            "Number of remembered deletion tombstones.",
            stats.tombstones,
        );
        gauge(
            &mut out,
            "namae_conflicts",
            "Number of names with more than one candidate entry.",
            stats.conflicts,
        );
        gauge(
            &mut out,
            "namae_local_seq",
            "Current local sequence number.",
            store.local_seq(),
        );
        gauge(
            &mut out,
            "namae_gossip_peers",
            "Number of connected gossip peers.",
            gossip.peer_count.load(Ordering::Relaxed),
        );

        counter(
            &mut out,
            "namae_gossip_frames_in_total",
            "Gossip frames received.",
            gossip.frames_in.load(Ordering::Relaxed),
        );
        counter(
            &mut out,
            "namae_gossip_frames_out_total",
            "Gossip frames queued for sending.",
            gossip.frames_out.load(Ordering::Relaxed),
        );
        counter(
            &mut out,
            "namae_gossip_frames_dropped_total",
            "Gossip frames dropped because a peer queue was full or closed.",
            gossip.frames_dropped.load(Ordering::Relaxed),
        );
        counter(
            &mut out,
            "namae_gossip_snapshots_in_total",
            "Snapshot frames received.",
            gossip.snapshots_in.load(Ordering::Relaxed),
        );
        counter(
            &mut out,
            "namae_gossip_deltas_in_total",
            "Delta frames received.",
            gossip.deltas_in.load(Ordering::Relaxed),
        );
        counter(
            &mut out,
            "namae_gossip_heartbeats_in_total",
            "Heartbeat frames received.",
            gossip.heartbeats_in.load(Ordering::Relaxed),
        );
        counter(
            &mut out,
            "namae_gossip_errors_total",
            "Gossip frame and handshake errors.",
            gossip.errors.load(Ordering::Relaxed),
        );

        describe(
            &mut out,
            "namae_dns_queries_total",
            "DNS queries received, by transport and query type.",
            "counter",
        );
        for (protocol_index, protocol) in DNS_PROTOCOLS.iter().enumerate() {
            for (type_index, rtype) in DNS_TYPES.iter().enumerate() {
                let value = self.dns_queries[protocol_index * DNS_TYPE_COUNT + type_index]
                    .load(Ordering::Relaxed);
                let _ = writeln!(
                    out,
                    "namae_dns_queries_total{{protocol=\"{protocol}\",type=\"{rtype}\"}} {value}"
                );
            }
        }

        describe(
            &mut out,
            "namae_dns_responses_total",
            "DNS responses sent, by transport and response code.",
            "counter",
        );
        for (protocol_index, protocol) in DNS_PROTOCOLS.iter().enumerate() {
            for (code_index, code) in RESPONSE_CODES.iter().enumerate() {
                let value = self.dns_responses[protocol_index * RESPONSE_CODE_COUNT + code_index]
                    .load(Ordering::Relaxed);
                let _ = writeln!(
                    out,
                    "namae_dns_responses_total{{protocol=\"{protocol}\",rcode=\"{code}\"}} {value}"
                );
            }
        }

        describe(
            &mut out,
            "namae_config_reloads_total",
            "Configuration reload attempts, by result.",
            "counter",
        );
        let _ = writeln!(
            out,
            "namae_config_reloads_total{{result=\"success\"}} {}",
            self.reload_success.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "namae_config_reloads_total{{result=\"failure\"}} {}",
            self.reload_failure.load(Ordering::Relaxed)
        );

        describe(
            &mut out,
            "namae_metrics_scrapes_total",
            "Metrics endpoint scrapes.",
            "counter",
        );
        sample(
            &mut out,
            "namae_metrics_scrapes_total",
            self.scrapes.load(Ordering::Relaxed),
        );

        out
    }
}

fn describe(out: &mut String, name: &str, help: &str, kind: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

fn sample(out: &mut String, name: &str, value: impl Display) {
    let _ = writeln!(out, "{name} {value}");
}

fn gauge(out: &mut String, name: &str, help: &str, value: impl Display) {
    describe(out, name, help, "gauge");
    sample(out, name, value);
}

fn counter(out: &mut String, name: &str, help: &str, value: u64) {
    describe(out, name, help, "counter");
    sample(out, name, value);
}

fn record_type_index(rtype: RecordType) -> usize {
    match rtype {
        RecordType::A => 0,
        RecordType::AAAA => 1,
        RecordType::CNAME => 2,
        RecordType::TXT => 3,
        RecordType::ANY => 4,
        _ => 5,
    }
}

fn response_code_index(code: ResponseCode) -> usize {
    (u16::from(code) as usize).min(RESPONSE_CODE_COUNT - 1)
}

fn escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

#[derive(Clone)]
pub struct MetricsState {
    metrics: Arc<Metrics>,
    store: Arc<RwLock<Store>>,
    gossip: GossipHandle,
    started: Instant,
}

impl MetricsState {
    pub fn new(
        metrics: Arc<Metrics>,
        store: Arc<RwLock<Store>>,
        gossip: GossipHandle,
        started: Instant,
    ) -> Self {
        Self {
            metrics,
            store,
            gossip,
            started,
        }
    }

    async fn exposition(&self) -> String {
        let store = self.store.read().await;
        self.metrics.record_scrape();
        self.metrics
            .render(&store, &self.gossip.stats(), self.started)
    }
}

pub async fn serve(listen: &[SocketAddr], state: MetricsState) -> Result<()> {
    let mut tasks = JoinSet::new();
    for addr in listen {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding metrics listener {addr}"))?;
        let local = listener
            .local_addr()
            .with_context(|| format!("resolving metrics listener {addr}"))?;
        info!("serving Prometheus metrics on http://{local}/metrics");
        let state = state.clone();
        tasks.spawn(async move { accept_loop(listener, state).await });
    }
    if tasks.is_empty() {
        return Ok(());
    }
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tasks.abort_all();
                return Err(error);
            }
            Err(error) => {
                tasks.abort_all();
                return Err(anyhow::anyhow!("metrics accept task failed: {error}"));
            }
        }
    }
    Ok(())
}

async fn accept_loop(listener: TcpListener, state: MetricsState) -> Result<()> {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let state = state.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle_connection(stream, &state).await {
                        debug!("metrics connection from {peer} failed: {error:?}");
                    }
                });
            }
            Err(error) => {
                warn!("metrics accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn handle_connection<S>(mut stream: S, state: &MetricsState) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let head = match read_request_head(&mut stream).await {
        Ok(Some(head)) => head,
        Ok(None) => return Ok(()),
        Err(error) => {
            let _ = respond(
                &mut stream,
                400,
                "Bad Request",
                "text/plain; charset=utf-8",
                b"bad request\n",
                true,
                false,
            )
            .await;
            return Err(error);
        }
    };

    let request = String::from_utf8_lossy(&head);
    let mut parts = request
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if method.is_empty() || target.is_empty() || !version.starts_with("HTTP/") {
        respond(
            &mut stream,
            400,
            "Bad Request",
            "text/plain; charset=utf-8",
            b"bad request\n",
            true,
            false,
        )
        .await?;
        return Ok(());
    }

    let path = target.split('?').next().unwrap_or(target);
    let include_body = method != "HEAD";
    match (method, path) {
        ("GET" | "HEAD", "/metrics") => {
            let body = state.exposition().await;
            respond(
                &mut stream,
                200,
                "OK",
                CONTENT_TYPE,
                body.as_bytes(),
                include_body,
                false,
            )
            .await?;
        }
        ("GET" | "HEAD", _) => {
            respond(
                &mut stream,
                404,
                "Not Found",
                "text/plain; charset=utf-8",
                b"not found\n",
                include_body,
                false,
            )
            .await?;
        }
        _ => {
            respond(
                &mut stream,
                405,
                "Method Not Allowed",
                "text/plain; charset=utf-8",
                b"method not allowed\n",
                true,
                true,
            )
            .await?;
        }
    }
    Ok(())
}

async fn read_request_head<S>(stream: &mut S) -> Result<Option<Vec<u8>>>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let read = timeout(REQUEST_TIMEOUT, stream.read(&mut chunk))
            .await
            .context("reading metrics request timed out")??;
        if read == 0 {
            if buffer.is_empty() {
                return Ok(None);
            }
            bail!("connection closed before request headers completed");
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > MAX_REQUEST_HEAD {
            bail!("request headers exceed {MAX_REQUEST_HEAD} bytes");
        }
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            return Ok(Some(buffer));
        }
    }
}

async fn respond<S>(
    stream: &mut S,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    include_body: bool,
    allow: bool,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        body.len()
    );
    if allow {
        head.push_str("Allow: GET, HEAD\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if include_body {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render() -> String {
        let store = Store::new("namae.".parse().unwrap(), 0xabc, 42);
        let gossip = GossipStats::default();
        Metrics::default().render(&store, &gossip, Instant::now())
    }

    #[test]
    fn render_has_core_metrics() {
        let text = render();
        assert!(text.contains("# TYPE namae_build_info gauge"));
        assert!(text.contains(&format!(
            "namae_build_info{{version=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(text.contains("namae_node_info{node_id=\"abc\",zone=\"namae.\"} 1"));
        assert!(text.contains("namae_names_local 0"));
        assert!(text.contains("namae_gossip_peers 0"));
        assert!(text.contains("namae_dns_queries_total{protocol=\"udp\",type=\"A\"} 0"));
        assert!(text.contains("namae_dns_responses_total{protocol=\"tcp\",rcode=\"NXDOMAIN\"} 0"));
        assert!(text.contains("namae_config_reloads_total{result=\"success\"} 0"));
        assert!(text.contains("namae_metrics_scrapes_total 0"));
    }

    #[test]
    fn dns_counters_are_recorded() {
        let metrics = Metrics::default();
        metrics.observe_dns(DnsProtocol::Udp, RecordType::A, ResponseCode::NoError);
        metrics.observe_dns(DnsProtocol::Tcp, RecordType::AAAA, ResponseCode::NXDomain);
        let store = Store::new("namae.".parse().unwrap(), 0xabc, 42);
        let text = metrics.render(&store, &GossipStats::default(), Instant::now());
        assert!(text.contains("namae_dns_queries_total{protocol=\"udp\",type=\"A\"} 1"));
        assert!(text.contains("namae_dns_queries_total{protocol=\"tcp\",type=\"AAAA\"} 1"));
        assert!(text.contains("namae_dns_responses_total{protocol=\"udp\",rcode=\"NOERROR\"} 1"));
        assert!(text.contains("namae_dns_responses_total{protocol=\"tcp\",rcode=\"NXDOMAIN\"} 1"));
    }

    #[test]
    fn reload_and_scrape_counters_are_recorded() {
        let metrics = Metrics::default();
        metrics.record_reload(true);
        metrics.record_reload(false);
        metrics.record_scrape();
        let store = Store::new("namae.".parse().unwrap(), 0xabc, 42);
        let text = metrics.render(&store, &GossipStats::default(), Instant::now());
        assert!(text.contains("namae_config_reloads_total{result=\"success\"} 1"));
        assert!(text.contains("namae_config_reloads_total{result=\"failure\"} 1"));
        assert!(text.contains("namae_metrics_scrapes_total 1"));
    }

    #[test]
    fn label_values_are_escaped() {
        assert_eq!(escape_label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }

    #[test]
    fn response_code_index_is_bounded() {
        assert_eq!(response_code_index(ResponseCode::NoError), 0);
        assert_eq!(response_code_index(ResponseCode::NXDomain), 3);
        assert_eq!(response_code_index(ResponseCode::Unknown(100)), 24);
    }
}
