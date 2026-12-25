use assert_cmd::Command;
use fileshare_core::{
    engine::{Event, NodeBuilder, NodeConfig, TransferSummary},
    manifest::TransferId,
    Identity,
};
use fileshare_ipc::{ledger, EmbeddedBackend, Endpoint, IpcServer, Ledger};
use predicates::prelude::*;
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::{broadcast, watch};

fn cli_cmd(bin: &str, state: &Path, dl: &Path, sock: &Path) -> Command {
    let mut cmd = Command::cargo_bin(bin).unwrap();
    cmd.arg("--one-shot")
        .arg("--state-dir")
        .arg(state)
        .arg("--download-dir")
        .arg(dl)
        .arg("--socket")
        .arg(sock);
    cmd
}

#[test]
fn fileshare_and_fsh_one_shot_json_commands() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let dl = dir.path().join("downloads");
    let sock = dir.path().join("daemon.sock");

    // 1. status --json on both `fileshare` and `fsh` yield the exact same identity.
    let out1 = cli_cmd("fileshare", &state, &dl, &sock)
        .args(["status", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let st1: Value = serde_json::from_slice(&out1).unwrap();

    let out2 = cli_cmd("fsh", &state, &dl, &sock)
        .args(["status", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let st2: Value = serde_json::from_slice(&out2).unwrap();

    assert_eq!(st1["peer_id"], st2["peer_id"]);
    assert_eq!(st1["fingerprint"], st2["fingerprint"]);
    assert!(!st1["listen"].as_array().unwrap().is_empty());

    // 2. qr mine --json + qr import --json + peers list --json + trust --json.
    let qr_out = cli_cmd("fsh", &state, &dl, &sock)
        .args(["qr", "mine", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let qr_val: Value = serde_json::from_slice(&qr_out).unwrap();
    let uri = qr_val["uri"].as_str().unwrap();
    assert!(uri.starts_with(&format!(
        "fileshare://peer/{}",
        st1["peer_id"].as_str().unwrap()
    )));

    // Its own isn't someone to send to.
    cli_cmd("fsh", &state, &dl, &sock)
        .args(["qr", "import", uri])
        .assert()
        .failure()
        .stderr(predicate::str::contains("this device itself"));

    // Import another peer's QR URI.
    let remote = Identity::generate().peer_id();
    let remote_uri = format!("fileshare://peer/{remote}?a=tcp%3A%2F%2F127.0.0.1%3A9999&n=Bob");
    let imp_out = cli_cmd("fileshare", &state, &dl, &sock)
        .args(["qr", "import", &remote_uri, "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let imp_val: Value = serde_json::from_slice(&imp_out).unwrap();
    assert_eq!(imp_val["peer"], remote.to_string());

    // Trust with auto-accept & custom dir.
    let custom_dir = dir.path().join("trusted-bob");
    cli_cmd("fsh", &state, &dl, &sock)
        .args([
            "trust",
            &remote.to_string(),
            "--auto-accept",
            "--dir",
            custom_dir.to_str().unwrap(),
            "--json",
        ])
        .assert()
        .success();

    let peers_out = cli_cmd("fileshare", &state, &dl, &sock)
        .args(["peers", "list", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let peers: Vec<Value> = serde_json::from_slice(&peers_out).unwrap();
    let bob = peers
        .iter()
        .find(|p| p["peer"].as_str() == Some(&remote.to_string()))
        .expect("imported peer persisted");
    assert_eq!(bob["verified"], true);
    assert_eq!(bob["auto_accept"], true);
    assert_eq!(bob["name"], "Bob");

    // 3. code create --json.
    let code_out = cli_cmd("fileshare", &state, &dl, &sock)
        .args(["code", "create", "--ttl", "120", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let code_val: Value = serde_json::from_slice(&code_out).unwrap();
    assert!(!code_val["code"].as_str().unwrap().is_empty());
    assert!(code_val["qr_uri"]
        .as_str()
        .unwrap()
        .starts_with("fileshare://code/"));

    // 4. send --no-wait --json -> ls --json -> show --json -> pause -> resume -> cancel -> rm.
    let payload = dir.path().join("hello.txt");
    std::fs::write(&payload, b"hello fileshare cli").unwrap();

    let send_out = cli_cmd("fileshare", &state, &dl, &sock)
        .args([
            "send",
            payload.to_str().unwrap(),
            "--to",
            &remote.to_string(),
            "--message",
            "hi bob",
            "--no-wait",
            "--json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let send_val: Value = serde_json::from_slice(&send_out).unwrap();
    let tid = send_val["id"].as_str().unwrap();

    let ls_out = cli_cmd("fsh", &state, &dl, &sock)
        .args(["ls", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let list: Vec<Value> = serde_json::from_slice(&ls_out).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["id"], tid);

    let show_out = cli_cmd("fsh", &state, &dl, &sock)
        .args(["show", tid, "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let shown: Value = serde_json::from_slice(&show_out).unwrap();
    assert_eq!(shown["message"], "hi bob");
    assert_eq!(shown["files"].as_array().unwrap().len(), 1);

    cli_cmd("fileshare", &state, &dl, &sock)
        .args(["pause", tid, "--json"])
        .assert()
        .success();
    cli_cmd("fileshare", &state, &dl, &sock)
        .args(["resume", tid, "--no-wait", "--json"])
        .assert()
        .success();
    cli_cmd("fileshare", &state, &dl, &sock)
        .args(["cancel", tid, "--reason", "done testing", "--json"])
        .assert()
        .success();

    let show_cancelled = cli_cmd("fsh", &state, &dl, &sock)
        .args(["show", tid, "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let cancelled_val: Value = serde_json::from_slice(&show_cancelled).unwrap();
    assert!(cancelled_val["status"].get("Cancelled").is_some());

    // Also while the other device doesn't know of it yet.
    cli_cmd("fileshare", &state, &dl, &sock)
        .args(["rm", tid, "--json"])
        .assert()
        .success();
    cli_cmd("fsh", &state, &dl, &sock)
        .args(["show", tid, "--json"])
        .assert()
        .failure();
}

#[test]
fn daemon_status_when_not_running_and_accept_requires_yes_in_json() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let dl = dir.path().join("downloads");
    let sock = dir.path().join("missing.sock");

    let out = Command::cargo_bin("fileshare")
        .unwrap()
        .args([
            "--socket",
            sock.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "daemon",
            "status",
            "--json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let val: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(val["running"], false);

    // `accept --json` without `--yes` must refuse when an offer exists (or fail cleanly).
    let tid = "01010101010101010101010101010101";
    cli_cmd("fileshare", &state, &dl, &sock)
        .args(["accept", tid, "--json"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("error"));
}

/// Another kind of transfer, as the modules' are, and a module that asks for
/// text.
struct Mock(fileshare_ipc::Ledger, std::sync::Mutex<Vec<Value>>);

#[async_trait::async_trait]
impl fileshare_ipc::TransferBridge for Mock {
    fn name(&self) -> &'static str {
        "Mock"
    }
    fn handles(&self, to: &str) -> bool {
        to.starts_with("mock://")
    }
    fn owns(&self, id: TransferId) -> bool {
        self.0.owns(id)
    }
    fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.0.subscribe()
    }
    async fn list(&self) -> fileshare_ipc::Result<Vec<TransferSummary>> {
        Ok(self.0.list())
    }
    async fn get(&self, id: TransferId) -> fileshare_ipc::Result<TransferSummary> {
        self.0.get(id)
    }
    async fn send(&self, to: String, paths: Vec<PathBuf>) -> fileshare_ipc::Result<TransferId> {
        let id = TransferId([0x77; 16]);
        let to = to.trim_start_matches("mock://").to_string();
        let files = vec![ledger::file(0, "hello.txt", 5, None)];
        let _ = self.0.sending(id, &to, None, files, (to.clone(), paths));
        Ok(id)
    }
    async fn accept(&self, id: TransferId, dest: Option<PathBuf>) -> fileshare_ipc::Result<()> {
        let _ = self.0.accepted(id, dest.unwrap_or_default());
        Ok(())
    }
    async fn reject(&self, id: TransferId) -> fileshare_ipc::Result<()> {
        self.0.cancel(id)
    }
    async fn pause(&self, id: TransferId) -> fileshare_ipc::Result<()> {
        self.0.update(id, |s| s.paused_local = true);
        Ok(())
    }
    async fn resume(&self, id: TransferId) -> fileshare_ipc::Result<()> {
        self.0.update(id, |s| s.paused_local = false);
        Ok(())
    }
    async fn cancel(&self, id: TransferId) -> fileshare_ipc::Result<()> {
        self.0.finish(id, ledger::cancelled());
        Ok(())
    }
    async fn remove(&self, id: TransferId) -> fileshare_ipc::Result<()> {
        self.0.remove(id)
    }
}

#[async_trait::async_trait]
impl fileshare_ipc::MethodHandler for Mock {
    async fn call(&self, method: &str, params: Value) -> fileshare_ipc::Result<Value> {
        if method == "module.act" {
            self.1.lock().unwrap().push(params);
            return Ok(Value::Null);
        }
        let code = json!({ "id": "code", "title": "Sign in", "input": { "hint": "Code" } });
        Ok(json!([{ "id": "mock", "name": "Mock", "version": "1", "view": { "actions": [code] } }]))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fsh_controls_a_module_and_its_transfers() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = NodeConfig::new(dir.path().join("state"), dir.path().join("dl"));
    let node = NodeBuilder::new(Identity::generate(), cfg)
        .start()
        .await
        .unwrap();
    let mock = Arc::new(Mock(Ledger::new("mock://"), Default::default()));
    let files = vec![ledger::file(0, "doc.txt", 100, None)];
    let (incoming, _answer) = mock.0.offer("alice/phone", Some("Alice"), None, files);
    let backend = EmbeddedBackend::new(node)
        .with_transfer_bridge(mock.clone())
        .with_method_handler("module.", mock.clone());
    let backend = Arc::new(backend);
    // A socket path on Unix, a pipe name on Windows (as `--socket` reads it).
    let sock_str = if cfg!(windows) {
        format!(
            "fileshare-test-{}-{}",
            std::process::id(),
            dir.path().file_name().unwrap().to_string_lossy()
        )
    } else {
        dir.path().join("ipc.sock").to_str().unwrap().to_string()
    };
    let (shut_tx, shut_rx) = watch::channel(false);
    let server = IpcServer::bind(Endpoint::from_user_arg(&sock_str), backend)
        .await
        .unwrap();
    let srv_task = tokio::spawn(async move {
        server.serve(shut_rx).await.unwrap();
    });

    let send_file = dir.path().join("hello.txt");
    std::fs::write(&send_file, b"hello").unwrap();
    let incoming_tid = incoming.to_string();

    // Run blocking `assert_cmd` invocations off the async driver threads.
    let result = tokio::task::spawn_blocking(move || {
        let incoming_tid = incoming_tid.as_str();
        // What an action needs is asked for: a code isn't for the command line.
        Command::cargo_bin("fsh")
            .unwrap()
            .args(["--socket", &sock_str, "module", "use", "mock", "code"])
            .write_stdin("654321\n")
            .assert()
            .success()
            .stdout(predicate::str::contains("Code: "));

        let send_out = Command::cargo_bin("fsh")
            .unwrap()
            .args([
                "--socket",
                &sock_str,
                "send",
                send_file.to_str().unwrap(),
                "--to",
                "mock://alice",
                "--no-wait",
                "--json",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let send_json: Value = serde_json::from_slice(&send_out).unwrap();
        assert_eq!(send_json["id"], "77777777777777777777777777777777");

        // `fsh ls --json` says which kind a transfer is.
        let ls_out = Command::cargo_bin("fsh")
            .unwrap()
            .args(["--socket", &sock_str, "ls", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let list: Vec<Value> = serde_json::from_slice(&ls_out).unwrap();
        assert!(list
            .iter()
            .any(|t| t["id"] == incoming_tid && t["protocol"] == "mock"));

        // There are no safety words with another protocol.
        Command::cargo_bin("fsh")
            .unwrap()
            .args(["--socket", &sock_str, "show", incoming_tid])
            .assert()
            .success()
            .stdout(predicate::str::contains("Protocol:    mock"))
            .stdout(predicate::str::contains("mock://alice/phone"));

        Command::cargo_bin("fsh")
            .unwrap()
            .args([
                "--socket",
                &sock_str,
                "accept",
                incoming_tid,
                "--yes",
                "--json",
            ])
            .assert()
            .success();
        Command::cargo_bin("fsh")
            .unwrap()
            .args(["--socket", &sock_str, "pause", incoming_tid, "--json"])
            .assert()
            .success();
        Command::cargo_bin("fsh")
            .unwrap()
            .args([
                "--socket",
                &sock_str,
                "resume",
                incoming_tid,
                "--no-wait",
                "--json",
            ])
            .assert()
            .success();
        Command::cargo_bin("fsh")
            .unwrap()
            .args(["--socket", &sock_str, "cancel", incoming_tid, "--json"])
            .assert()
            .success();
    })
    .await;

    let _ = shut_tx.send(true);
    let _ = srv_task.await;
    result.unwrap();
    let act = json!([{ "id": "mock", "action": "code", "on": null, "text": "654321" }]);
    assert_eq!(json!(*mock.1.lock().unwrap()), act);
}
