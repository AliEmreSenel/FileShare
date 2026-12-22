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
