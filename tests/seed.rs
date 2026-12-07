use std::{
    fs,
    net::{SocketAddr, TcpListener},
    process::{Output, Stdio},
    time::Duration,
};

use serde_json::Value;
use tokio::{
    net::UnixStream,
    process::{Child, Command},
    time::{sleep, timeout},
};

async fn cli(socket: &std::path::Path, command: &str) -> Output {
    timeout(
        Duration::from_secs(5),
        Command::new(env!("CARGO_BIN_EXE_namae"))
            .arg("ctl")
            .arg("--socket")
            .arg(socket)
            .arg(command)
            .output(),
    )
    .await
    .expect("control command timed out")
    .unwrap()
}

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
    TcpListener::bind(("0.0.0.0", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn config_text(id: u64, port: u16, seeds: &[SocketAddr]) -> String {
    let seeds = seeds
        .iter()
        .map(|seed| format!("\"{seed}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "zone = \"namae.\"\nsecret = \"test-secret\"\nid = {id}\nport = {port}\ndns_listen = [\"127.0.0.1:0\"]\nseeds = [{seeds}]\n"
    )
}

async fn peers(socket: &std::path::Path) -> Value {
    let output = cli(socket, "peers").await;
    serde_json::from_slice(&output.stdout).unwrap()
}

async fn wait_for_peer_count(socket: &std::path::Path, expected: usize) {
    timeout(Duration::from_secs(10), async {
        loop {
            if peers(socket).await["peers"]
                .as_array()
                .is_some_and(|peers| peers.len() == expected)
            {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("peer count did not reach expected value");
}

#[tokio::test]
async fn seed_connects_and_reload_removes_it() {
    let dir = tempfile::tempdir().unwrap();
    let a_dir = dir.path().join("a");
    let b_dir = dir.path().join("b");
    fs::create_dir_all(&a_dir).unwrap();
    fs::create_dir_all(&b_dir).unwrap();

    let b_port = free_port();
    let seed = SocketAddr::from(([127, 0, 0, 1], b_port));

    fs::write(b_dir.join("namae.toml"), config_text(2, b_port, &[])).unwrap();
    fs::write(a_dir.join("namae.toml"), config_text(1, 0, &[seed])).unwrap();

    let b_sock = b_dir.join("ctl.sock");
    let a_sock = a_dir.join("ctl.sock");

    let mut b = start_daemon(&b_dir);
    let mut a = start_daemon(&a_dir);
    wait_for_socket(&b_sock).await;
    wait_for_socket(&a_sock).await;

    wait_for_peer_count(&a_sock, 1).await;
    let connected = peers(&a_sock).await;
    assert_eq!(
        connected["peers"][0]["addr"].as_str().unwrap(),
        seed.to_string()
    );

    fs::write(a_dir.join("namae.toml"), config_text(1, 0, &[])).unwrap();
    let output = cli(&a_sock, "reload").await;
    assert!(output.status.success(), "{output:?}");
    wait_for_peer_count(&a_sock, 0).await;

    fs::write(a_dir.join("namae.toml"), config_text(1, 0, &[seed])).unwrap();
    let output = cli(&a_sock, "reload").await;
    assert!(output.status.success(), "{output:?}");
    wait_for_peer_count(&a_sock, 1).await;

    a.kill().await.unwrap();
    b.kill().await.unwrap();
}
