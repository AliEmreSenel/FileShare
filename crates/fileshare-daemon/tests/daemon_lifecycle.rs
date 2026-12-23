use fileshare_daemon::lock::InstanceLock;
use fileshare_ipc::{Backend, Endpoint, IpcBackend};
use std::{
    process::{Command, Stdio},
    time::Duration,
};

#[tokio::test]
async fn daemon_binary_serves_ipc_persists_config_and_shuts_down_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let dl = dir.path().join("downloads");
    let cfg = dir.path().join("daemon.toml");
    // A socket path on Unix, a pipe name on Windows (as `--socket` reads it).
    let sock = if cfg!(windows) {
        format!("fileshare-daemon-test-{}", std::process::id())
    } else {
        dir.path().join("daemon.sock").to_str().unwrap().to_string()
    };
    // Keep the test offline: no default public server, no LAN traffic.
    std::fs::write(
        &cfg,
        "[discovery]\nrendezvous = false\nlan = false\nbluetooth = false\n\n[transports]\nrelay = false\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_fileshared");
    let mut child = Command::new(bin)
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "--download-dir",
            dl.to_str().unwrap(),
            "--socket",
            &sock,
            "--listen",
            "127.0.0.1:0",
            "--name",
            "TestDaemon",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn fileshared");

    let endpoint = Endpoint::from_user_arg(&sock);

    // Wait up to 5s for IPC socket to come up.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let client = loop {
        match IpcBackend::connect(endpoint.clone()).await {
            Ok(c) => break c,
            Err(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => {
                let _ = child.kill();
                panic!("daemon did not start IPC in time: {e}");
            }
        }
    };

    let st = client.status().await.unwrap();
    assert_eq!(st.name.as_deref(), Some("TestDaemon"));
    assert!(st
        .listen
        .iter()
        .any(|a| a.as_str().starts_with("tcp://127.0.0.1:")));

    // Identity file created with 0600 on Unix.
    let id_path = state.join("identity.key");
    assert!(id_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&id_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Single-instance lock is held while daemon is running.
    assert!(InstanceLock::acquire(&state).is_err());

    // Config get & set persists to TOML.
    let cfg_val = client.config_get(None).await.unwrap();
    assert_eq!(cfg_val["transports"]["tcp"], true);
    let updated = client
        .config_set(
            "node.display_name".into(),
            serde_json::json!("RenamedDaemon"),
        )
        .await
        .unwrap();
    assert_eq!(updated["node"]["display_name"], "RenamedDaemon");
    assert!(cfg.exists());

    // Shutdown cleanly via IPC.
    client.shutdown().await.unwrap();
    drop(client);

    let exit_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if tokio::time::Instant::now() >= exit_deadline {
            let _ = child.kill();
            panic!("daemon did not exit after IPC shutdown");
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    };
    assert!(status.success(), "fileshared exit status: {status}");
}

/// A daemon run inside an app (a computer without `fileshared`, or a phone)
/// serves the same methods as `fileshared`, relays included, and with
/// `serve_ipc` the CLI and other app windows reach it over IPC.
#[tokio::test]
async fn daemon_in_an_app_serves_relay_methods_and_ipc() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("daemon.toml");
    std::fs::write(
        &cfg,
        "[discovery]\nrendezvous = false\nlan = false\nbluetooth = false\n\n[transports]\nrelay = false\n",
    )
    .unwrap();
    let sock = if cfg!(windows) {
        format!("fileshare-daemon-app-test-{}", std::process::id())
    } else {
        dir.path().join("daemon.sock").to_str().unwrap().to_string()
    };
    let daemon = fileshare_daemon::start_embedded(fileshare_daemon::DaemonOptions {
        config_path: cfg,
        state_dir: Some(dir.path().join("state")),
        download_dir: Some(dir.path().join("downloads")),
        socket: Some(sock.clone()),
        tcp_bind: Some("127.0.0.1:0".into()),
        display_name: Some("InApp".into()),
        keychain: false,
    })
    .await
    .unwrap();

    let listed = daemon
        .backend
        .call_ext("relay.list", serde_json::json!({}))
        .await
        .unwrap();
    assert!(listed.is_object(), "relay.list: {listed}");

    daemon.serve_ipc().await.unwrap();
    let client = IpcBackend::connect(Endpoint::from_user_arg(&sock))
        .await
        .unwrap();
    assert_eq!(
        client.status().await.unwrap().name.as_deref(),
        Some("InApp")
    );
    let listed = client
        .call_ext("relay.list", serde_json::json!({}))
        .await
        .unwrap();
    assert!(listed.is_object(), "relay.list over IPC: {listed}");
    // Bluetooth answers whether or not this machine has any: off by default.
    let bt = client
        .call_ext("bluetooth.status", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(bt["discovering"], false, "bluetooth.status: {bt}");
    assert_eq!(bt["receiving"], false, "bluetooth.status: {bt}");
    daemon.shutdown();
}

/// A plugin that says it sent whatever it's given, then dies when asked to.
#[cfg(unix)]
const ECHO: &str = r#"#!/bin/sh
summary='"role":"Sender","peer":"PEER","peer_name":"Me","peer_fingerprint":"echo://me","peer_verified":false,"sas":"","paused_local":false,"paused_remote":false,"message":null,"files":[],"bytes_total":1,"bytes_done":0,"dest_dir":null,"paths":[],"created_at":1'
while read -r line; do
  id=$(echo "$line" | sed 's/^[^,]*,"id":\([0-9]*\).*/\1/')
  case "$line" in
    *plugin.view*) r='{"note":"'$(ls "$FILESHARE_PLUGIN_DATA" | wc -l | tr -d ' ')' runs","people":[{"to":"echo://me","name":"Me"}]}' ;;
    *plugin.act*) exit 3 ;;
    *plugin.configure*) touch "$FILESHARE_PLUGIN_DATA/$$"; r=true ;;
    *'"send"'*) r='{"id":"000102030405060708090a0b0c0d0e0f","status":"Active",'$summary'}' ;;
    *) r=true ;;
  esac
  echo '{"jsonrpc":"2.0","id":'$id',"result":'$r'}'
done
"#;

#[cfg(unix)]
#[tokio::test]
async fn plugins_are_installed_run_restarted_and_removed() {
    use fileshare_core::store::Status;
    use serde_json::json;

    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("daemon.toml");
    std::fs::write(
        &cfg,
        "[discovery]\nrendezvous = false\nlan = false\nbluetooth = false\n\n[transports]\nrelay = false\n",
    )
    .unwrap();
    let daemon = fileshare_daemon::start_embedded(fileshare_daemon::DaemonOptions {
        config_path: cfg,
        state_dir: Some(dir.path().join("state")),
        download_dir: Some(dir.path().join("downloads")),
        socket: Some(dir.path().join("s").to_str().unwrap().to_string()),
        tcp_bind: Some("127.0.0.1:0".into()),
        display_name: Some("Laptop".into()),
        keychain: false,
    })
    .await
    .unwrap();
    let b = &daemon.backend;
    let me = b.status().await.unwrap().peer_id.to_string();

    // The package.
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut tar = tar::Builder::new(gz);
    let manifest =
        json!({"id": "echo", "name": "Echo", "version": "1.0", "program": "echo.sh"}).to_string();
    let script = ECHO.replace("PEER", &me);
    for (name, text) in [("plugin.json", &manifest), ("echo.sh", &script)] {
        let mut h = tar::Header::new_gnu();
        h.set_size(text.len() as u64);
        h.set_mode(0o755);
        tar.append_data(&mut h, name, text.as_bytes()).unwrap();
    }
    let package = dir.path().join("echo.tar.gz");
    std::fs::write(&package, tar.into_inner().unwrap().finish().unwrap()).unwrap();

    let call = |method: &'static str, params| b.call_ext(method, params);
    // Wait for the plugin to show `note`.
    let shows = |note: &'static str| async move {
        for _ in 0..200 {
            let list = call("plugin.list", json!({})).await.unwrap();
            if list[0]["view"]["note"] == note {
                return list;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{:?}", call("plugin.list", json!({})).await);
    };
    let send = || b.send("echo://me".into(), vec!["/etc/hosts".into()], None);

    let e = send().await.unwrap_err().to_string();
    assert!(e.contains("plugin"), "{e}");
    let offer = call("plugin.fetch", json!({ "from": package }))
        .await
        .unwrap();
    assert_eq!(offer["name"], "Echo");
    assert_eq!(offer["installed"], json!(null));
    assert_eq!(call("plugin.list", json!({})).await.unwrap(), json!([]));

    call("plugin.install", json!({ "token": offer["token"] }))
        .await
        .unwrap();
    let list = shows("1 runs").await;
    assert_eq!(list[0]["view"]["people"][0]["name"], "Me");

    let id = send().await.unwrap();
    assert_eq!(b.transfers_get(id).await.unwrap().status, Status::Active);

    // It dies: so does the transfer, and it's back a second later.
    let died = call("plugin.act", json!({"id": "echo", "action": "die"})).await;
    assert!(died.is_err());
    shows("2 runs").await;
    let gone = b.transfers_get(id).await.unwrap().status;
    let reason = "Echo stopped.".to_string();
    assert_eq!(gone, Status::Failed { reason });
    b.remove(id).await.unwrap();
    assert!(b.transfers_get(id).await.is_err());

    // Installing again replaces it.
    let offer = call("plugin.fetch", json!({ "from": package }))
        .await
        .unwrap();
    assert_eq!(offer["installed"], "1.0");
    call("plugin.install", json!({ "token": offer["token"] }))
        .await
        .unwrap();
    shows("3 runs").await;

    call("plugin.remove", json!({"id": "echo"})).await.unwrap();
    assert_eq!(call("plugin.list", json!({})).await.unwrap(), json!([]));
    let left = std::fs::read_dir(dir.path().join("state/plugins")).unwrap();
    assert_eq!(left.count(), 0);
    daemon.shutdown();
}
