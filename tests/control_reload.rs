use std::{
    fs,
    process::{Output, Stdio},
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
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

fn config_text(zone: &str, address: &str) -> String {
    format!(
        "zone = \"{zone}\"\nsecret = \"test-secret\"\nid = 1\nport = 0\ndns_listen = [\"127.0.0.1:0\"]\n\n[[records]]\nname = \"host\"\ntype = \"A\"\nvalue = \"{address}\"\n"
    )
}

async fn resolve(socket: &std::path::Path) -> Value {
    let stream = UnixStream::connect(socket).await.unwrap();
    let mut reader = BufReader::new(stream);
    reader
        .get_mut()
        .write_all(b"{\"cmd\":\"resolve\",\"name\":\"host\"}\n")
        .await
        .unwrap();
    let mut line = String::new();
    timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    serde_json::from_str(&line).unwrap()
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

#[tokio::test]
async fn daemon_reload_returns_actual_result() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("namae.toml");
    let socket = dir.path().join("ctl.sock");
    fs::write(&config_path, config_text("namae.", "10.0.0.1")).unwrap();
    let mut daemon = start_daemon(dir.path());
    wait_for_socket(&socket).await;

    fs::write(&config_path, config_text("namae.", "10.0.0.2")).unwrap();
    let output = cli(&socket, "reload").await;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        json!({"ok": true})
    );
    assert_eq!(
        resolve(&socket).await["entry"]["records"][0]["value"],
        "10.0.0.2"
    );

    fs::write(&config_path, config_text("other.", "10.0.0.3")).unwrap();
    let output = cli(&socket, "reload").await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        json!({"ok": false, "error": "changing zone requires a restart"})
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("changing zone requires a restart"));
    assert_eq!(
        resolve(&socket).await["entry"]["records"][0]["value"],
        "10.0.0.2"
    );

    fs::write(&config_path, "zone = [").unwrap();
    let output = cli(&socket, "reload").await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let response: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["ok"], false);
    let error = response["error"].as_str().unwrap();
    assert!(error.contains("parsing"), "{error}");
    assert!(error.contains("TOML parse error"), "{error}");
    assert_eq!(
        resolve(&socket).await["entry"]["records"][0]["value"],
        "10.0.0.2"
    );

    daemon.kill().await.unwrap();
}
