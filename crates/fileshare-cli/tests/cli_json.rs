use assert_cmd::Command;
use fileshare_core::{
    crypto::PakeCode,
    engine::{
        AcceptOptions, Event, Node, NodeBuilder, NodeConfig, Reason, SendOptions, Status,
        TransferSummary, Wait,
    },
    manifest::TransferId,
    transport::tcp::TcpTransport,
    Identity,
};
use fileshare_ipc::{ledger, lock::InstanceLock, EmbeddedBackend, Endpoint, IpcServer, Ledger};
use predicates::prelude::*;
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{
    io::AsyncBufReadExt,
    sync::{broadcast, watch},
};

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
        .args(["cancel", tid, "--json"])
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
    assert_eq!(cancelled_val["status"]["state"], "cancelled");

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
        .code(3)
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
        let files = vec![ledger::file(0, "hello.txt", 5)];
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
        self.0.update(id, |s| {
            s.waits = vec![Wait {
                mine: true,
                reason: Reason::Paused,
                text: String::new(),
            }]
        });
        Ok(())
    }
    async fn resume(&self, id: TransferId) -> fileshare_ipc::Result<()> {
        self.0.update(id, |s| s.waits.clear());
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
        if method.starts_with("people.") && method != "people.list" {
            self.1.lock().unwrap().push(json!([method, params]));
            return Ok(true.into());
        }
        if method == "people.list" {
            // Bob is reached here, with a phone or a laptop. There are two Anns.
            let way = |(to, name): (&str, &str)| json!({ "to": to, "name": name, "sure": to != "laptop" });
            let bob = [("mock://bob", "Bob"), ("phone", "Bob"), ("laptop", "Work")].map(way);
            return Ok(json!([
                { "name": "Bob", "accepts": true, "ways": bob },
                { "name": "Ann", "accepts": false, "ways": [way(("mock://ann", "Ann"))] },
                { "name": "Ann", "accepts": false, "ways": [way(("ann2", "Ann"))] },
            ]));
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
    let files = vec![ledger::file(0, "doc.txt", 100)];
    let (incoming, _answer) = mock.0.offer("alice/phone", Some("Alice"), None, files);
    let backend = EmbeddedBackend::new(node)
        .with_transfer_bridge(mock.clone())
        .with_method_handler("people.", mock.clone())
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

        let fsh = |args: &[&str]| {
            let mut fsh = Command::cargo_bin("fsh").unwrap();
            fsh.args(["--socket", &sock_str]).args(args).assert()
        };
        let file = send_file.to_str().unwrap();
        let sent = fsh(&["send", file, "--to", "mock://bob", "--no-wait"]).success();
        sent.stdout(predicate::str::contains("Transfer created"));
        let sent = fsh(&["send", file, "--to", "Eve", "--no-wait"]).failure();
        sent.stderr(predicate::str::contains("cannot resolve"));
        fsh(&["peers", "people"]).success().stdout(
            "Bob  mock://bob  [auto-accept]\n    or: Bob  phone  [auto-accept]\n    \
                 or: Work  laptop\nAnn  mock://ann\nAnn  ann2\n",
        );
        fsh(&["peers", "join", "Work", "mock://bob"]).success();
        fsh(&["peers", "split", "Work"]).success();
        fsh(&["peers", "accept", "mock://ann", "on"]).success();
        let which = fsh(&["peers", "split", "Bob"]).failure();
        which.stderr(predicate::str::contains("mock://bob, phone"));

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
    let act = json!([
        { "id": "mock", "action": "code", "on": null, "text": "654321" },
        ["people.join", { "ways": ["laptop", "mock://bob"] }],
        ["people.split", { "way": "laptop" }],
        ["people.accept", { "way": "mock://ann", "accept": true }],
    ]);
    assert_eq!(json!(*mock.1.lock().unwrap()), act);
}

/// A socket path on Unix, a pipe name on Windows (as `--socket` reads it).
fn socket(dir: &Path) -> String {
    let name = dir.file_name().unwrap().to_string_lossy();
    match cfg!(windows) {
        true => format!("fileshare-test-{}-{name}", std::process::id()),
        false => dir.join("ipc.sock").to_str().unwrap().to_string(),
    }
}

async fn node(dir: &Path, name: &str) -> Node {
    let cfg = NodeConfig::new(dir.join(name), dir.join(name).join("got"));
    let bind = "127.0.0.1:0".parse().unwrap();
    NodeBuilder::new(Identity::generate(), cfg)
        .transport(Arc::new(TcpTransport {
            bind,
            port_in: None,
        }))
        .start()
        .await
        .unwrap()
}

/// The service with this node. It ends when it's told to.
async fn serve(node: &Node, socket: &str) -> (watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let (stop, stopped) = watch::channel(false);
    let backend = Arc::new(EmbeddedBackend::new(node.clone()));
    let server = IpcServer::bind(Endpoint::from_user_arg(socket), backend);
    let server = server.await.unwrap();
    (
        stop,
        tokio::spawn(async move { server.serve(stopped).await.unwrap() }),
    )
}

fn fsh(socket: &str, args: &[&str]) -> tokio::process::Child {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_fsh"))
        .args(["--socket", socket])
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap()
}

/// Press Ctrl-C once it would listen to that.
#[cfg(unix)]
async fn interrupt(it: &tokio::process::Child) {
    let id = it.id().unwrap();
    if cfg!(target_os = "linux") {
        let listens = || {
            let about = std::fs::read_to_string(format!("/proc/{id}/status")).unwrap();
            let caught = about.lines().find_map(|l| l.strip_prefix("SigCgt:"));
            let caught = u64::from_str_radix(caught.unwrap().trim(), 16).unwrap();
            caught >> (libc::SIGINT - 1) & 1 == 1
        };
        until("it never listens", listens).await;
    } else {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    // SAFETY: it's a child of ours, and nobody waited for it yet.
    unsafe { libc::kill(id as i32, libc::SIGINT) };
}

/// Wait until it's so.
async fn until(what: &str, so: impl Fn() -> bool) {
    let start = std::time::Instant::now();
    while !so() {
        assert!(start.elapsed().as_secs() < 20, "{what}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// What's sent with a code is received, whatever others offer meanwhile. And
/// nobody says no where there's nobody to ask.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fsh_receives_from_who_used_its_code() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let (me, friend, other) = (
        node(dir, "me").await,
        node(dir, "friend").await,
        node(dir, "other").await,
    );
    let socket = socket(dir);
    let _service = serve(&me, &socket).await;
    let here = me.listen_addresses();
    let send = async |from: &Node, name: &str| {
        let file = dir.join(name);
        std::fs::write(&file, name).unwrap();
        for at in &here {
            from.add_peer_address(me.peer_id(), at.clone());
        }
        let sent = from.send(me.peer_id(), vec![file], SendOptions::default());
        let id = sent.await.unwrap();
        until("no offer", || me.transfer(&id).is_some()).await;
        id
    };
    let not_mine = send(&other, "not-mine").await;

    let got = dir.join("in");
    let to = got.to_str().unwrap();
    let mut fsh1 = fsh(
        &socket,
        &["receive", "--code", "--yes", "--json", "--dir", to],
    );
    let mut says = tokio::io::BufReader::new(fsh1.stdout.take().unwrap());
    let mut first = String::new();
    while !first.trim_end().ends_with('}') {
        says.read_line(&mut first).await.unwrap();
    }
    let code: Value = serde_json::from_str(&first).unwrap();
    let code = PakeCode::parse(code["code"].as_str().unwrap()).unwrap();
    friend.pair_with_code(&code, &here).await.unwrap();
    send(&friend, "mine").await;
    let done = tokio::time::timeout(std::time::Duration::from_secs(20), fsh1.wait());
    assert!(done.await.unwrap().unwrap().success());
    assert_eq!(std::fs::read(got.join("mine")).unwrap(), b"mine");
    let waits = || me.transfer(&not_mine).unwrap().status == Status::AwaitingDecision;
    assert!(waits());

    let asks = fsh(&socket, &["receive"]).wait_with_output().await.unwrap();
    assert!(!asks.status.success());
    assert!(waits());
}

/// The service can be updated while something is on its way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fsh_goes_on_after_a_restart_of_the_service() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let (me, friend) = (node(dir, "me").await, node(dir, "friend").await);
    let socket = socket(dir);
    let (stop, service) = serve(&me, &socket).await;
    let to = friend.peer_id().to_string();
    let at = friend.listen_addresses()[0].to_string();
    for args in [&["peers", "add", &to, &at][..]] {
        let added = fsh(&socket, args).wait_with_output().await.unwrap();
        assert!(added.status.success(), "{added:?}");
    }
    let file = dir.join("file");
    std::fs::write(&file, "file").unwrap();
    let send = || {
        fsh(
            &socket,
            &["send", "--to", &to, "--json", file.to_str().unwrap()],
        )
    };
    let (sent, removed) = (send(), send());
    until("no offers", || friend.transfers().len() == 2).await;
    stop.send(true).unwrap();
    service.await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    let _service = serve(&me, &socket).await;
    let ids: Vec<_> = friend.transfers().iter().map(|t| t.id).collect();
    me.cancel(ids[0], false).unwrap();
    me.remove(ids[0]).unwrap();
    friend.accept(ids[1], AcceptOptions::default()).unwrap();
    let both = async { tokio::join!(sent.wait_with_output(), removed.wait_with_output()) };
    let both = tokio::time::timeout(std::time::Duration::from_secs(20), both);
    let (a, b) = both.await.unwrap();
    let ends = [a.unwrap().status.success(), b.unwrap().status.success()];
    assert_ne!(ends[0], ends[1]);
}

/// Where FileShare runs, `fsh` talks to it, wherever that listens. It never
/// runs a second one on the same files.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fsh_finds_the_one_that_runs() {
    let dir = tempfile::tempdir().unwrap();
    let (state, dir) = (dir.path().join("me"), dir.path());
    let lock = InstanceLock::acquire(&state).unwrap();
    let me = node(dir, "me").await;
    let socket = socket(dir);
    let (stop, service) = serve(&me, &socket).await;
    lock.listens_at(&Endpoint::from_user_arg(&socket));
    let fsh = async |args: &[&str]| {
        let mut fsh = tokio::process::Command::new(env!("CARGO_BIN_EXE_fsh"));
        fsh.arg("--state-dir").arg(&state).args(args);
        fsh.output().await.unwrap()
    };
    let says = fsh(&["status", "--json"]).await;
    let says: Value = serde_json::from_slice(&says.stdout).unwrap();
    assert_eq!(says["peer_id"], me.peer_id().to_string());
    let second = fsh(&["--one-shot", "status"]).await;
    assert!(!second.status.success(), "{second:?}");
    // It doesn't answer, but it's still there.
    stop.send(true).unwrap();
    service.await.unwrap();
    assert!(!fsh(&["status"]).await.status.success());
    let runs = fsh(&["daemon", "status"]).await;
    assert_eq!(runs.status.code(), Some(3));
    drop(lock);
    // Nobody could find it without the service, so it doesn't pretend.
    let says = fsh(&["status"]).await;
    let says = String::from_utf8(says.stderr).unwrap();
    assert!(says.contains("fsh daemon start"), "{says}");
    assert!(fsh(&["--one-shot", "status"]).await.status.success());
    // It's someone else for a moment, but never a new device.
    let list = state.join("identities.json");
    std::fs::write(list, r#"{"default": "work"}"#).unwrap();
    assert!(!fsh(&["--one-shot", "status"]).await.status.success());
}

/// A script goes on after `fsh` as if it's done only if it is.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fsh_ends_with_0_only_if_its_done() {
    use tokio::io::AsyncWriteExt;
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let (me, friend) = (node(dir, "me").await, node(dir, "friend").await);
    let socket = socket(dir);
    let _service = serve(&me, &socket).await;
    let file = dir.join("file");
    std::fs::write(&file, "file").unwrap();

    for at in me.listen_addresses() {
        friend.add_peer_address(me.peer_id(), at);
    }
    let sent = friend.send(me.peer_id(), vec![file.clone()], SendOptions::default());
    let id = sent.await.unwrap();
    until("no offer", || me.transfer(&id).is_some()).await;
    // A script says so if it wants everything.
    for ask in [
        &["accept", &id.to_string(), "--json"][..],
        &["receive", "--json"],
    ] {
        let ends = fsh(&socket, ask).wait_with_output().await.unwrap();
        let why = String::from_utf8_lossy(&ends.stderr);
        assert!(!ends.status.success() && why.contains("--yes"), "{why}");
        let status = me.transfer(&id).unwrap().status;
        assert_eq!(status, Status::AwaitingDecision, "{ask:?}");
    }
    let asks = |ask: &[&str]| {
        let mut asks = tokio::process::Command::new(env!("CARGO_BIN_EXE_fsh"));
        asks.args(["--socket", &socket]).args(ask);
        asks.stdin(std::process::Stdio::piped()).kill_on_drop(true);
        asks.spawn().unwrap()
    };
    for ask in [&["accept", &id.to_string()][..], &["receive"]] {
        // Who presses Ctrl-C instead of answering can still answer later.
        let mut stops = asks(ask);
        // To wait for it would close this.
        let _open = stops.stdin.take();
        interrupt(&stops).await;
        assert_eq!(stops.wait().await.unwrap().code(), Some(130), "{ask:?}");
        let status = me.transfer(&id).unwrap().status;
        assert_eq!(status, Status::AwaitingDecision, "{ask:?}");
        let mut asks = asks(ask);
        asks.stdin.take().unwrap().write_all(b"n\n").await.unwrap();
        assert_eq!(asks.wait().await.unwrap().code(), Some(1), "{ask:?}");
    }
    assert!(matches!(
        me.transfer(&id).unwrap().status,
        Status::Rejected { .. }
    ));

    let to = friend.peer_id().to_string();
    let sends = fsh(
        &socket,
        &["send", "--to", &to, "--json", file.to_str().unwrap()],
    );
    let sending = || me.transfers().iter().any(|t| t.status == Status::Offered);
    until("nothing is sent", sending).await;
    interrupt(&sends).await;
    let ends = sends.wait_with_output().await.unwrap();
    assert_eq!(ends.status.code(), Some(130), "{ends:?}");
    // And it goes on.
    assert!(sending());
}

/// Stopping it takes until it has stopped, so it can be started right after.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stop_and_start() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("me");
    let me = node(dir.path(), "me").await;
    let socket = socket(dir.path());
    for _ in 0..3 {
        let lock = InstanceLock::acquire(&state).unwrap();
        let (stop, stopped) = watch::channel(false);
        let ends = stop.clone();
        let backend = EmbeddedBackend::new(me.clone());
        let backend = backend.with_shutdown_hook(move || ends.send(true).unwrap());
        let server = IpcServer::bind(Endpoint::from_user_arg(&socket), Arc::new(backend));
        let server = server.await.unwrap();
        lock.listens_at(&Endpoint::from_user_arg(&socket));
        let service = tokio::spawn(async move {
            server.serve(stopped).await.unwrap();
            // It has something to save yet.
            tokio::time::sleep(std::time::Duration::from_millis(700)).await;
            drop(lock);
        });
        let state = state.to_str().unwrap();
        let stops = fsh(&socket, &["--state-dir", state, "daemon", "stop"]);
        let stops = stops.wait_with_output().await.unwrap();
        assert!(stops.status.success(), "{stops:?}");
        assert!(service.is_finished() || InstanceLock::acquire(Path::new(state)).is_ok());
    }
}

/// The service says where it's reached once it's up, and that can be somewhere
/// else each time. The user's own may be running as well.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fsh_finds_what_it_starts() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    // It starts the one next to it.
    let (fsh, service) = (bin.join("fsh"), bin.join("fileshared"));
    std::fs::copy(env!("CARGO_BIN_EXE_fsh"), &fsh).unwrap();
    std::fs::write(&service, "#!/bin/sh\n: > \"$0-started\"; exec sleep 20\n").unwrap();
    std::fs::set_permissions(&service, PermissionsExt::from_mode(0o755)).unwrap();
    let up = async |name: &str, state: &Path| {
        let lock = InstanceLock::acquire(state).unwrap();
        let at = dir
            .path()
            .join(format!("{name}.sock"))
            .display()
            .to_string();
        let served = serve(&node(dir.path(), name).await, &at).await;
        lock.listens_at(&Endpoint::from_user_arg(&at));
        (at, lock, served)
    };
    let _usual = up("usual", &dir.path().join("states/fileshare")).await;
    let state = dir.path().join("me");
    let config = dir.path().join("other.toml");
    std::fs::write(&config, format!("[node]\nstate_dir = {state:?}")).unwrap();
    let ways = [("--state-dir", &state), ("--config", &config)];
    for (i, (how, what)) in ways.into_iter().enumerate() {
        let mut start = tokio::process::Command::new(&fsh);
        start.env("XDG_STATE_HOME", dir.path().join("states"));
        start.env("XDG_CONFIG_HOME", dir.path().join("none"));
        start.args(["--json", "daemon", "start"]).arg(how).arg(what);
        start.stdout(std::process::Stdio::piped());
        let start = start.spawn().unwrap();
        let started = bin.join("fileshared-started");
        until("it's started", || started.exists()).await;
        std::fs::remove_file(started).unwrap();
        let (at, _lock, _served) = up(&format!("me{i}"), &state).await;
        let out = start.wait_with_output().await.unwrap();
        assert!(out.status.success(), "{out:?}");
        let said: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(said["endpoint"], at);
        let pid = said["pid"].to_string();
        let _ = std::process::Command::new("kill").arg(pid).status();
    }
}
