//! FileShare without any server: neither ours nor one that somebody runs for
//! it. Devices find each other, and a relay among them, by themselves.
#![cfg(all(feature = "discovery-mainline", feature = "rendezvous"))]

use fileshare_core::{manifest::TransferId, store::Status};
use fileshare_daemon::{start_embedded, DaemonOptions, EmbeddedDaemon};
use fileshare_ipc::Backend;
use serde_json::json;
use std::{path::Path, time::Duration};

async fn device(dir: &Path, name: &str, dht: &[String], settings: &str) -> EmbeddedDaemon {
    let dir = dir.join(name);
    std::fs::create_dir_all(dir.join("got")).unwrap();
    let config = dir.join("daemon.toml");
    let all = format!(
        "[discovery]
        rendezvous = false
        rendezvous_servers = []
        lan = false
        bluetooth = false
        mainline = true
        [discovery.backends.mainline]
        bootstrap = {dht:?}
        bind_address = \"127.0.0.1\"
        [node]
        display_name = {name:?}
        {settings}"
    );
    std::fs::write(&config, all).unwrap();
    let options = DaemonOptions {
        config_path: config,
        state_dir: Some(dir.join("state")),
        download_dir: Some(dir.join("got")),
        socket: Some(dir.join("socket").to_str().unwrap().into()),
        tcp_bind: None,
        display_name: None,
        keychain: false,
        bundled_modules: None,
    };
    start_embedded(options).await.unwrap()
}

async fn status(b: &dyn Backend, id: TransferId) -> Option<Status> {
    let all = b.transfers_list().await.unwrap();
    all.into_iter().find(|t| t.id == id).map(|t| t.status)
}

/// Two devices that can't reach each other in any way, and know nothing but
/// each other's key. A third one offers to relay, to whoever finds it.
#[tokio::test(flavor = "multi_thread")]
async fn devices_and_relays_are_found_by_themselves() {
    let net = mainline::Testnet::builder(5).build().unwrap();
    let dht = &net.bootstrap;
    let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).try_init(); // TMP
    let tmp = tempfile::tempdir().unwrap();
    let relay = "[transports]
        tcp = false
        webrtc = false
        [relay]
        serve = \"on\"
        listen = \"127.0.0.1:0\"
        [relay.policy]
        access = \"open\"";
    let alone = "[transports]
        tcp = false
        webrtc = false
        [relay]
        find_relays = true";
    let relay = device(tmp.path(), "relay", dht, relay).await;
    let from = device(tmp.path(), "from", dht, alone).await;
    let to = device(tmp.path(), "to", dht, alone).await;

    let file = tmp.path().join("hello.txt");
    std::fs::write(&file, "without a server").unwrap();
    let whom = to.backend.status().await.unwrap().peer_id.to_string();
    let id = from.backend.send(whom, vec![file], None).await.unwrap();
    let done = async {
        while status(&*to.backend, id).await != Some(Status::AwaitingDecision) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        to.backend.accept(id, None, None).await.unwrap();
        while status(&*from.backend, id).await != Some(Status::Completed) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let done = tokio::time::timeout(Duration::from_secs(90), done).await;
    let seen = |d: &EmbeddedDaemon| {
        let b = d.backend.clone();
        async move { b.call_ext("relay.status", json!({})).await.unwrap()["serving"].clone() }
    };
    let (relay_is, to_is) = (seen(&relay).await, seen(&to).await);
    assert!(done.is_ok(), "relay: {relay_is:#}\nto: {to_is:#}");
    let got = tmp.path().join("to/got/hello.txt");
    assert_eq!(std::fs::read_to_string(got).unwrap(), "without a server");
    assert_eq!(
        to_is["using"][0].as_str().map(|u| &u[..16]),
        Some("wss://127.0.0.1:")
    );
    for d in [relay, from, to] {
        d.shutdown();
    }
}
