use std::{
    fs,
    net::SocketAddr,
    process::Stdio,
    str::FromStr,
    time::{Duration, Instant},
};

use hickory_proto::{
    op::{Message, MessageType, OpCode, Query},
    rr::{Name, RecordType},
    serialize::binary::BinEncodable,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket, UnixStream},
    process::{Child, Command},
    time::{sleep, timeout},
};

async fn wait_for_socket(socket: &std::path::Path) {
    timeout(Duration::from_secs(5), async {
        loop {
            if UnixStream::connect(socket).await.is_ok() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("control socket did not become ready");
}

async fn wait_for_addr(addr: SocketAddr) {
    timeout(Duration::from_secs(5), async {
        loop {
            if TcpStream::connect(addr).await.is_ok() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("metrics listener did not become ready");
}

fn start_daemon(dir: &std::path::Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_namae"))
        .arg("daemon")
        .arg("--config")
        .arg(dir.join("namae.toml"))
        .arg("--config-dir")
        .arg(dir.join("d"))
        .arg("--ctl-path")
        .arg(dir.join("ctl.sock"))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn config_text(dns: SocketAddr, metrics: SocketAddr) -> String {
    format!(
        "zone = \"namae.\"\nsecret = \"test-secret\"\nid = 1\nport = 0\ndns_listen = [\"{dns}\"]\nmetrics_listen = [\"{metrics}\"]\n\n[[records]]\nname = \"host\"\ntype = \"A\"\nvalue = \"10.0.0.1\"\n"
    )
}

async fn http(addr: SocketAddr, method: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut response = String::new();
    timeout(Duration::from_secs(5), stream.read_to_string(&mut response))
        .await
        .expect("metrics response timed out")
        .unwrap();
    response
}

fn split(response: &str) -> (&str, &str) {
    response
        .split_once("\r\n\r\n")
        .expect("response has no header terminator")
}

async fn ask(addr: SocketAddr, name: &str) {
    let mut query = Message::new();
    query.set_id(0x1234);
    query.set_message_type(MessageType::Query);
    query.set_op_code(OpCode::Query);
    query.set_recursion_desired(false);
    query.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
    let bytes = query.to_bytes().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(&bytes, addr).await.unwrap();
    let mut buffer = [0u8; 2048];
    timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
        .await
        .expect("DNS response timed out")
        .unwrap();
}

#[tokio::test]
async fn serves_prometheus_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let dns_port = free_port();
    let mut metrics_port = free_port();
    while metrics_port == dns_port {
        metrics_port = free_port();
    }
    let dns_addr: SocketAddr = format!("127.0.0.1:{dns_port}").parse().unwrap();
    let metrics_addr: SocketAddr = format!("127.0.0.1:{metrics_port}").parse().unwrap();
    let socket = dir.path().join("ctl.sock");
    fs::write(
        dir.path().join("namae.toml"),
        config_text(dns_addr, metrics_addr),
    )
    .unwrap();

    let mut daemon = start_daemon(dir.path());
    wait_for_socket(&socket).await;
    wait_for_addr(metrics_addr).await;
    wait_for_addr(dns_addr).await;
    ask(dns_addr, "host.namae.").await;

    let deadline = Instant::now() + Duration::from_secs(5);
    let body = loop {
        let response = http(metrics_addr, "GET", "/metrics").await;
        let (head, body) = split(&response);
        assert!(
            head.starts_with("HTTP/1.1 200 OK"),
            "unexpected metrics response: {head}"
        );
        if body.contains("namae_dns_queries_total{protocol=\"udp\",type=\"A\"} 1") {
            break body.to_owned();
        }
        assert!(
            Instant::now() < deadline,
            "DNS metrics were not recorded:\n{body}"
        );
        sleep(Duration::from_millis(10)).await;
    };

    assert!(body.contains("# TYPE namae_build_info gauge"));
    assert!(body.contains(&format!(
        "namae_build_info{{version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(body.contains("namae_node_info{node_id=\"1\",zone=\"namae.\"} 1"));
    assert!(body.contains("namae_names_local 1"));
    assert!(body.contains("namae_records_local 1"));
    assert!(body.contains("namae_names_published 1"));
    assert!(body.contains("namae_names_resolved 1"));
    assert!(body.contains("namae_gossip_peers 0"));
    assert!(body.contains("namae_dns_queries_total{protocol=\"udp\",type=\"A\"} 1"));
    assert!(body.contains("namae_dns_responses_total{protocol=\"udp\",rcode=\"NOERROR\"} 1"));
    assert!(body.contains("namae_config_reloads_total{result=\"success\"} 0"));
    assert!(body.contains("namae_metrics_scrapes_total"));

    let response = http(metrics_addr, "GET", "/metrics").await;
    let (head, _) = split(&response);
    assert!(
        head.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8"),
        "unexpected content type: {head}"
    );

    let response = http(metrics_addr, "GET", "/nope").await;
    let (head, body) = split(&response);
    assert!(head.starts_with("HTTP/1.1 404 Not Found"), "{head}");
    assert_eq!(body, "not found\n");

    let response = http(metrics_addr, "POST", "/metrics").await;
    let (head, body) = split(&response);
    assert!(
        head.starts_with("HTTP/1.1 405 Method Not Allowed"),
        "{head}"
    );
    assert!(head.contains("Allow: GET, HEAD"), "{head}");
    assert_eq!(body, "method not allowed\n");

    let response = http(metrics_addr, "HEAD", "/metrics").await;
    let (head, body) = split(&response);
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
    assert!(body.is_empty(), "HEAD response included a body: {body}");

    daemon.kill().await.unwrap();
}
