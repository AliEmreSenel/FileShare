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
    assert!(st1["listen"].as_array().unwrap().len() >= 1);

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
    assert!(uri.starts_with(&format!("fileshare://peer/{}", st1["peer_id"].as_str().unwrap())));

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
}
