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
        bundled_modules: None,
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
    // Bluetooth is built in, whether or not this machine has any. It's off
    // here.
    let modules = client
        .call_ext("module.list", serde_json::json!({}))
        .await
        .unwrap();
    let bt = &modules[0];
    assert_eq!(bt["id"], "bluetooth", "module.list: {modules}");
    assert_eq!(bt["built_in"], true);
    let actions = bt["view"]["actions"].as_array().unwrap();
    assert!(actions.iter().all(|a| a["on"] != true), "{bt}");
    daemon.shutdown();
}

/// `crates/fileshare-module/examples/echo.rs`, as it was built when version 1
/// of the interface for modules came out. It isn't built again: it stands for
/// every module that's out there, which have to go on working.
const ECHO: &[u8] = include_bytes!("modules/echo-1.wasm");

#[tokio::test(flavor = "multi_thread")]
async fn modules_are_added_run_restarted_and_removed() {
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
        bundled_modules: None,
    })
    .await
    .unwrap();
    let b = &daemon.backend;

    // The package.
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut tar = tar::Builder::new(gz);
    let manifest = json!({"id": "echo", "name": "Echo", "version": "1.0", "interface": 1,
        "needs": ["internet", "fileshare"]})
    .to_string();
    for (name, data) in [("module.json", manifest.as_bytes()), ("module.wasm", ECHO)] {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        tar.append_data(&mut h, name, data).unwrap();
    }
    let package = dir.path().join("echo.tar.gz");
    std::fs::write(&package, tar.into_inner().unwrap().finish().unwrap()).unwrap();

    let call = |method: &'static str, params| b.call_ext(method, params);
    // The added ones.
    let list = || async {
        let mut all = call("module.list", json!({})).await.unwrap();
        let added = |p: &serde_json::Value| p["built_in"] == false;
        all.as_array_mut().unwrap().retain(added);
        all
    };
    // Wait for the module to show `note`.
    let shows = |note: &'static str| async move {
        for _ in 0..1200 {
            let list = list().await;
            if list[0]["view"]["note"] == note {
                return list;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{:?}", list().await);
    };
    let file = dir.path().join("a file.txt");
    std::fs::write(&file, "hello").unwrap();
    let send = || b.send("echo://me".into(), vec![file.clone()], None);

    let e = send().await.unwrap_err().to_string();
    assert!(e.contains("module"), "{e}");
    let offer = call("module.fetch", json!({ "from": package }))
        .await
        .unwrap();
    assert_eq!(offer["name"], "Echo");
    assert_eq!(offer["needs"], json!(["internet", "fileshare"]));
    assert_eq!(offer["asks"].as_array().unwrap().len(), 2);
    assert_eq!(offer["installed"], json!(null));
    assert_eq!(list().await, json!([]));

    call("module.install", json!({ "token": offer["token"] }))
        .await
        .unwrap();
    shows("1 runs").await;

    // It has the files it's told to send, the folder for received ones, and
    // nothing else.
    let act = |action: &'static str, text: String| {
        call(
            "module.act",
            json!({"id": "echo", "action": action, "text": text}),
        )
    };
    let path = |p: &std::path::Path| p.to_str().unwrap().to_string();
    assert!(act("look", path(&file)).await.is_err());
    let id = send().await.unwrap();
    assert_eq!(b.transfers_get(id).await.unwrap().status, Status::Completed);
    let copy = dir.path().join("downloads/a file.txt");
    assert_eq!(std::fs::read_to_string(copy).unwrap(), "hello");
    act("look", path(&file)).await.unwrap();
    for hidden in [&package, dir.path(), &dir.path().join("state")] {
        assert!(act("look", path(hidden)).await.is_err(), "{hidden:?}");
    }

    // What it keeps is nobody else's business.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let data = std::fs::metadata(dir.path().join("state/modules/echo.data")).unwrap();
        assert_eq!(data.permissions().mode() & 0o777, 0o700);
    }

    // It reaches no service of this computer, nor the local network, as it
    // didn't ask for that.
    let service = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = service.local_addr().unwrap().port();
    for at in [format!("127.0.0.1:{port}"), "192.168.0.1:80".into()] {
        let e = act("reach", at).await.unwrap_err().to_string();
        assert!(e.to_lowercase().contains("permission"), "{e}");
    }

    // Of FileShare it has what sending takes.
    act("ask", "status".into()).await.unwrap();
    for no in ["config.get", "module.install", "module.sign"] {
        let e = act("ask", no.into()).await.unwrap_err().to_string();
        assert!(e.contains("not for modules"), "{e}");
    }

    // It ends: it's back a second later.
    assert!(act("exit", String::new()).await.is_err());
    shows("2 runs").await;
    b.remove(id).await.unwrap();
    assert!(b.transfers_get(id).await.is_err());

    // Installing again replaces it, and leaves its data.
    let offer = call("module.fetch", json!({ "from": package }))
        .await
        .unwrap();
    assert_eq!(offer["installed"], "1.0");
    assert_eq!(offer["asks"], json!([]));
    call("module.install", json!({ "token": offer["token"] }))
        .await
        .unwrap();
    shows("3 runs").await;

    // One that's stuck can be removed too.
    let stuck = act("hang", String::new());
    let removed = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let removing = call("module.remove", json!({"id": "echo"}));
        tokio::time::timeout(Duration::from_secs(15), removing).await
    };
    let (stuck, removed) = tokio::join!(stuck, removed);
    assert!(stuck.is_err());
    removed.expect("removed in time").unwrap();
    assert_eq!(list().await, json!([]));
    let left = || {
        let all = std::fs::read_dir(dir.path().join("state/modules")).unwrap();
        all.map(|e| e.unwrap().file_name()).collect::<Vec<_>>()
    };
    assert!(left().is_empty(), "{:?}", left());

    // So can one that's still starting.
    let offer = call("module.fetch", json!({ "from": package }))
        .await
        .unwrap();
    call("module.install", json!({ "token": offer["token"] }))
        .await
        .unwrap();
    call("module.remove", json!({"id": "echo"})).await.unwrap();
    assert!(left().is_empty(), "{:?}", left());
    daemon.shutdown();
}

/// Two daemons joined by a module that connects FileShare devices.
mod joined {
    use async_trait::async_trait;
    use fileshare_core::{
        engine::{Event, TransferSummary},
        manifest::TransferId,
        transport::{Link, LinkInfo},
    };
    use fileshare_daemon::module::{BackendSlot, BuiltIn, Module, Setup};
    use fileshare_ipc::{
        module::{hand_over, Act, Guest, ModuleSettings, View},
        Backend, IpcError, Result, TransferBridge,
    };
    use std::{path::PathBuf, sync::Arc};
    use tokio::sync::broadcast;

    /// Reaches the daemon at the other end, whatever address it's given.
    #[derive(Clone)]
    pub struct Tube {
        pub here: BackendSlot,
        pub there: BackendSlot,
        pub events: broadcast::Sender<Event>,
    }

    pub struct Joined(pub Tube);

    #[async_trait]
    impl Module for Joined {
        async fn register(&self, setup: &mut Setup) -> fileshare_core::Result<()> {
            setup.module(BuiltIn {
                id: "tube",
                name: "Tube",
                description: "",
                pauses: false,
                module: Arc::new(self.0.clone()),
            });
            Ok(())
        }
    }

    fn none<T>() -> Result<T> {
        Err(IpcError::Protocol("no transfers of its own".into()))
    }

    #[async_trait]
    impl TransferBridge for Tube {
        fn name(&self) -> &'static str {
            "Tube"
        }
        fn handles(&self, _: &str) -> bool {
            false
        }
        fn owns(&self, _: TransferId) -> bool {
            false
        }
        fn subscribe(&self) -> broadcast::Receiver<Event> {
            self.events.subscribe()
        }
        async fn list(&self) -> Result<Vec<TransferSummary>> {
            none()
        }
        async fn get(&self, _: TransferId) -> Result<TransferSummary> {
            none()
        }
        async fn send(&self, _: String, _: Vec<PathBuf>) -> Result<TransferId> {
            none()
        }
        async fn accept(&self, _: TransferId, _: Option<PathBuf>) -> Result<()> {
            none()
        }
        async fn reject(&self, _: TransferId) -> Result<()> {
            none()
        }
        async fn cancel(&self, _: TransferId) -> Result<()> {
            none()
        }
        async fn remove(&self, _: TransferId) -> Result<()> {
            none()
        }
    }

    #[async_trait]
    impl Guest for Tube {
        fn configure(&self, _: ModuleSettings) {}
        async fn view(&self) -> View {
            View::default()
        }
        async fn act(&self, _: Act) -> Result<()> {
            none()
        }
        async fn dial(&self, to: &str) -> Result<Link> {
            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            let info = LinkInfo {
                transport: "tube".into(),
                remote: to.into(),
                relayed: false,
                via: None,
            };
            let link = Link {
                io: Box::new(theirs),
                info: info.clone(),
            };
            let there: Arc<dyn Backend> = self.there.get().unwrap().upgrade().unwrap();
            tokio::spawn(async move { hand_over(&*there, "tube", "someone", link).await });
            let io = Box::new(ours);
            Ok(Link { io, info })
        }
    }
}

#[tokio::test]
async fn modules_connect_fileshare_devices_and_sign_for_this_one() {
    use fileshare_core::{store::Status, transport::Address};
    use fileshare_ipc::module::{signed, Sign, SIGN};
    use joined::{Joined, Tube};
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let tube = Tube {
        here: Default::default(),
        there: Default::default(),
        events: tokio::sync::broadcast::channel(4).0,
    };
    let back = Tube {
        here: tube.there.clone(),
        there: tube.here.clone(),
        events: tube.events.clone(),
    };
    let mut daemons = Vec::new();
    for (name, tube) in [("here", tube), ("there", back)] {
        let home = dir.path().join(name);
        std::fs::create_dir(&home).unwrap();
        let cfg = home.join("daemon.toml");
        let offline = "[discovery]\nrendezvous = false\nlan = false\nbluetooth = false\n\n\
                       [transports]\nrelay = false\ntcp = false\nquic = false\n";
        std::fs::write(&cfg, offline).unwrap();
        let slot = tube.here.clone();
        let opts = fileshare_daemon::DaemonOptions {
            config_path: cfg,
            state_dir: Some(home.join("state")),
            download_dir: Some(home.join("downloads")),
            socket: Some(home.join("s").to_str().unwrap().to_string()),
            tcp_bind: None,
            display_name: Some(name.into()),
            keychain: false,
            bundled_modules: None,
        };
        let daemon = fileshare_daemon::start_embedded_with(opts, vec![Arc::new(Joined(tube))])
            .await
            .unwrap();
        let backend: Arc<dyn Backend> = daemon.backend.clone();
        assert!(slot.set(Arc::downgrade(&backend)).is_ok());
        daemons.push(daemon);
    }
    let [here, there] = &daemons[..] else {
        unreachable!()
    };

    let peer = there.backend.status().await.unwrap().peer_id;
    let address = Address::new("module://tube/there").unwrap();
    (here.backend.peers_add(peer, vec![address], None))
        .await
        .unwrap();
    let file = dir.path().join("hello.txt");
    std::fs::write(&file, "hello").unwrap();
    (here.backend.send(peer.to_string(), vec![file], None))
        .await
        .unwrap();
    let mut sent = None;
    for _ in 0..200 {
        sent = there.backend.transfers_list().await.unwrap().pop();
        match &sent {
            Some(t) if t.status == Status::AwaitingDecision => {
                there.backend.accept(t.id, None, None).await.unwrap()
            }
            Some(t) if t.status == Status::Completed => break,
            _ => {}
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(sent.unwrap().status, Status::Completed);
    let got = std::fs::read_to_string(dir.path().join("there/downloads/hello.txt"));
    assert_eq!(got.unwrap(), "hello");

    let ask = Sign {
        id: "tube".into(),
        data: b"me".to_vec(),
    };
    let sig = there
        .backend
        .call_ext(SIGN, serde_json::to_value(ask).unwrap());
    let sig: Vec<u8> = serde_json::from_value(sig.await.unwrap()).unwrap();
    let sig: [u8; 64] = sig.try_into().unwrap();
    assert!(peer.verify(&signed("tube", b"me"), &sig).is_ok());
    assert!(peer.verify(b"me", &sig).is_err());
    daemons.iter().for_each(|d| d.shutdown());
}
