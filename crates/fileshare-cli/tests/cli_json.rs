use assert_cmd::Command;
use fileshare_core::Identity;
use predicates::prelude::*;
use serde_json::Value;
use std::path::Path;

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

    // `rm` refuses while the peer hasn't been notified of cancellation (`notify_pending`).
    cli_cmd("fileshare", &state, &dl, &sock)
        .args(["rm", tid, "--json"])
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

    // One-shot `fsh blip status --json` reports available=false, level=off.
    let blip_st_out = cli_cmd("fsh", &state, &dl, &sock)
        .args(["blip", "status", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let blip_st: Value = serde_json::from_slice(&blip_st_out).unwrap();
    assert_eq!(blip_st["available"], false);
    assert_eq!(blip_st["level"], "off");

    // `fsh blip login --code` must be rejected (code is interactive, never a CLI arg).
    Command::cargo_bin("fsh")
        .unwrap()
        .args([
            "blip",
            "login",
            "--email",
            "bob@mock.invalid",
            "--code",
            "123456",
        ])
        .assert()
        .failure();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fsh_blip_commands_over_ipc_socket() {
    use fileshare_core::{
        engine::{Event, FileSummary, NodeBuilder, NodeConfig, TransferSummary},
        id::PeerId,
        manifest::TransferId,
        store::Status,
        wire::Role,
    };
    use fileshare_ipc::{
        BlipDeviceInfo, BlipHandler, BlipInteropLevel, BlipLoginResult, BlipRequestCodeResult,
        BlipStatus, BlipTransferSummary, EmbeddedBackend, Endpoint, IpcError, IpcServer,
    };
    use std::{
        collections::HashMap,
        path::PathBuf,
        sync::{Arc, Mutex},
    };
    use tokio::sync::{broadcast, watch};

    struct MockBlipHandler {
        level: Mutex<BlipInteropLevel>,
        logged_in: Mutex<bool>,
        transfers: Mutex<HashMap<TransferId, BlipTransferSummary>>,
        events: broadcast::Sender<Event>,
    }

    impl MockBlipHandler {
        fn new() -> Self {
            let (events, _) = broadcast::channel(64);
            let tid = TransferId([0x42; 16]);
            let mut map = HashMap::new();
            map.insert(
                tid,
                BlipTransferSummary {
                    protocol: "blip".into(),
                    blip_user_id: "alice".into(),
                    blip_device_id: "alice-dev".into(),
                    summary: TransferSummary {
                        id: tid,
                        role: Role::Receiver,
                        peer: PeerId([0x11; 32]),
                        peer_name: Some("Alice".into()),
                        peer_fingerprint: "blip://alice/alice-dev".into(),
                        peer_verified: false,
                        sas: String::new(),
                        status: Status::AwaitingDecision,
                        paused_local: false,
                        paused_remote: false,
                        remote_pause: None,
                        message: None,
                        files: vec![FileSummary {
                            index: 0,
                            path: "doc.txt".into(),
                            size: 100,
                            root: String::new(),
                            mime: None,
                            accepted: false,
                            bytes_done: 0,
                            destination: None,
                            complete: false,
                            failed: None,
                            priority: Default::default(),
                        }],
                        bytes_total: 100,
                        bytes_done: 0,
                        dest_dir: None,
                        paths: Vec::new(),
                        created_at: 1,
                        paused_reason: None,
                        waiting_for_unmetered: false,
                        allow_metered: false,
                        rate_limit: None,
                        checking: false,
                        checking_progress: None,
                        preparing: None,
                    },
                },
            );
            Self {
                level: Mutex::new(BlipInteropLevel::Signaling),
                logged_in: Mutex::new(false),
                transfers: Mutex::new(map),
                events,
            }
        }
    }

    #[async_trait::async_trait]
    impl BlipHandler for MockBlipHandler {
        fn subscribe(&self) -> broadcast::Receiver<Event> {
            self.events.subscribe()
        }
        fn transfer_meta(&self, id: TransferId) -> Option<(String, String)> {
            self.transfers
                .lock()
                .unwrap()
                .get(&id)
                .map(|t| (t.blip_user_id.clone(), t.blip_device_id.clone()))
        }
        async fn transfers_list(&self) -> fileshare_ipc::Result<Vec<BlipTransferSummary>> {
            Ok(self.transfers.lock().unwrap().values().cloned().collect())
        }
        async fn transfer_get(&self, id: TransferId) -> fileshare_ipc::Result<BlipTransferSummary> {
            self.transfers
                .lock()
                .unwrap()
                .get(&id)
                .cloned()
                .ok_or_else(|| IpcError::NotFound("not found".into()))
        }
        async fn status(&self) -> fileshare_ipc::Result<BlipStatus> {
            let logged = *self.logged_in.lock().unwrap();
            let level = *self.level.lock().unwrap();
            Ok(BlipStatus {
                available: true,
                enabled: level != BlipInteropLevel::Off,
                level,
                logged_in: logged,
                connected: logged && level != BlipInteropLevel::Off,
                user_id: logged.then(|| "bob".into()),
                email: logged.then(|| "bob@mock.invalid".into()),
                device_id: logged.then(|| "bob-dev".into()),
                origin: Some("https://127.0.0.1:0/".into()),
                last_error: None,
            })
        }
        async fn login_request_code(
            &self,
            _email: String,
            _device_name: Option<String>,
        ) -> fileshare_ipc::Result<BlipRequestCodeResult> {
            Ok(BlipRequestCodeResult {
                sent: true,
                expires_at: None,
            })
        }
        async fn login_complete(&self, code: String) -> fileshare_ipc::Result<BlipLoginResult> {
            assert_eq!(code, "654321");
            *self.logged_in.lock().unwrap() = true;
            Ok(BlipLoginResult {
                user_id: "bob".into(),
                email: "bob@mock.invalid".into(),
                device_id: "bob-dev".into(),
            })
        }
        async fn logout(&self) -> fileshare_ipc::Result<()> {
            *self.logged_in.lock().unwrap() = false;
            Ok(())
        }
        async fn contacts(&self) -> fileshare_ipc::Result<Vec<BlipDeviceInfo>> {
            Ok(vec![BlipDeviceInfo {
                user_id: "alice".into(),
                device_id: "alice-dev".into(),
                handle: "blip:alice".into(),
                address: "blip://alice/alice-dev".into(),
                contact_name: "Alice".into(),
                device_name: "Alice Desktop".into(),
                online: true,
                pushable: true,
                is_contact: true,
                fileshare_peer: None,
                is_self: false,
            }])
        }
        async fn search(
            &self,
            _query: String,
            _limit: Option<u32>,
        ) -> fileshare_ipc::Result<Vec<BlipDeviceInfo>> {
            self.contacts().await
        }
        async fn send(
            &self,
            to: String,
            _paths: Vec<PathBuf>,
        ) -> fileshare_ipc::Result<TransferId> {
            assert_eq!(to, "blip:alice@mock.invalid");
            let tid = TransferId([0x77; 16]);
            self.transfers.lock().unwrap().insert(
                tid,
                BlipTransferSummary {
                    protocol: "blip".into(),
                    blip_user_id: "alice".into(),
                    blip_device_id: "alice-dev".into(),
                    summary: TransferSummary {
                        id: tid,
                        role: Role::Sender,
                        peer: PeerId([0x11; 32]),
                        peer_name: Some("Alice".into()),
                        peer_fingerprint: "blip://alice/alice-dev".into(),
                        peer_verified: false,
                        sas: String::new(),
                        status: Status::Offered,
                        paused_local: false,
                        paused_remote: false,
                        remote_pause: None,
                        message: None,
                        files: vec![],
                        bytes_total: 5,
                        bytes_done: 0,
                        dest_dir: None,
                        paths: vec![],
                        created_at: 2,
                        paused_reason: None,
                        waiting_for_unmetered: false,
                        allow_metered: false,
                        rate_limit: None,
                        checking: false,
                        checking_progress: None,
                        preparing: None,
                    },
                },
            );
            Ok(tid)
        }
        async fn accept(&self, id: TransferId, dest: Option<PathBuf>) -> fileshare_ipc::Result<()> {
            let mut map = self.transfers.lock().unwrap();
            let t = map.get_mut(&id).unwrap();
            t.summary.status = Status::Active;
            t.summary.dest_dir = dest;
            Ok(())
        }
        async fn reject(&self, id: TransferId) -> fileshare_ipc::Result<()> {
            self.transfers
                .lock()
                .unwrap()
                .get_mut(&id)
                .unwrap()
                .summary
                .status = Status::Rejected {
                reason: "Declined".into(),
            };
            Ok(())
        }
        async fn pause(&self, id: TransferId) -> fileshare_ipc::Result<()> {
            self.transfers
                .lock()
                .unwrap()
                .get_mut(&id)
                .unwrap()
                .summary
                .paused_local = true;
            Ok(())
        }
        async fn resume(&self, id: TransferId) -> fileshare_ipc::Result<()> {
            self.transfers
                .lock()
                .unwrap()
                .get_mut(&id)
                .unwrap()
                .summary
                .paused_local = false;
            Ok(())
        }
        async fn cancel(&self, id: TransferId) -> fileshare_ipc::Result<()> {
            self.transfers
                .lock()
                .unwrap()
                .get_mut(&id)
                .unwrap()
                .summary
                .status = Status::Cancelled {
                by_local: true,
                reason: "Cancelled".into(),
            };
            Ok(())
        }
        async fn remove(&self, id: TransferId) -> fileshare_ipc::Result<()> {
            self.transfers.lock().unwrap().remove(&id);
            Ok(())
        }
        async fn set_level(&self, level: BlipInteropLevel) -> fileshare_ipc::Result<BlipStatus> {
            *self.level.lock().unwrap() = level;
            self.status().await
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let cfg = NodeConfig::new(dir.path().join("state"), dir.path().join("dl"));
    let node = NodeBuilder::new(Identity::generate(), cfg)
        .start()
        .await
        .unwrap();
    let handler = Arc::new(MockBlipHandler::new());
    let backend = Arc::new(EmbeddedBackend::new(node).with_blip_handler(handler));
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
    let incoming_tid = "42424242424242424242424242424242";

    // Run blocking `assert_cmd` invocations off the async driver threads.
    let result = tokio::task::spawn_blocking(move || {
        // Login with code provided via stdin (never CLI arg).
        let login_out = Command::cargo_bin("fsh")
            .unwrap()
            .args([
                "--socket",
                &sock_str,
                "blip",
                "login",
                "--email",
                "bob@mock.invalid",
                "--json",
            ])
            .write_stdin("654321\n")
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let login_json: Value = serde_json::from_slice(&login_out).unwrap();
        assert_eq!(login_json["user_id"], "bob");

        // Contacts & Search.
        let contacts_out = Command::cargo_bin("fsh")
            .unwrap()
            .args(["--socket", &sock_str, "blip", "contacts", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let contacts: Vec<Value> = serde_json::from_slice(&contacts_out).unwrap();
        assert_eq!(contacts[0]["handle"], "blip:alice");

        Command::cargo_bin("fsh")
            .unwrap()
            .args(["--socket", &sock_str, "blip", "search", "alice"])
            .assert()
            .success()
            .stdout(predicate::str::contains("blip:alice"));

        // Level.
        let lvl_out = Command::cargo_bin("fsh")
            .unwrap()
            .args(["--socket", &sock_str, "blip", "level", "full", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let lvl_json: Value = serde_json::from_slice(&lvl_out).unwrap();
        assert_eq!(lvl_json["level"], "full");

        // Send --to blip:<email>.
        let send_out = Command::cargo_bin("fsh")
            .unwrap()
            .args([
                "--socket",
                &sock_str,
                "send",
                send_file.to_str().unwrap(),
                "--to",
                "blip:alice@mock.invalid",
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

        // `fsh ls --json` includes Blip transfers with `"protocol": "blip"`.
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
            .any(|t| t["id"] == incoming_tid && t["protocol"] == "blip"));

        // `fsh show` displays Blip peer identity and no fake SAS.
        Command::cargo_bin("fsh")
            .unwrap()
            .args(["--socket", &sock_str, "show", incoming_tid])
            .assert()
            .success()
            .stdout(predicate::str::contains("Protocol:    blip"))
            .stdout(predicate::str::contains("blip://alice/alice-dev"));

        // `fsh accept`, `pause`, `resume`, `cancel` work for Blip transfer IDs.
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

        // Logout.
        Command::cargo_bin("fsh")
            .unwrap()
            .args(["--socket", &sock_str, "blip", "logout", "--json"])
            .assert()
            .success();
    })
    .await;

    let _ = shut_tx.send(true);
    let _ = srv_task.await;
    result.unwrap();
}
