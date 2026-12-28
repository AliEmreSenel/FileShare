//! FileShare without any server: neither ours nor one that somebody runs for
//! it. Devices find each other, and a relay among them, by themselves.
#![cfg(all(feature = "discovery-mainline", feature = "rendezvous"))]

use fileshare_core::{
    engine::{Status, TransferSummary},
    manifest::TransferId,
    store::RateLimits,
};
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
        kad = false
        nostr = false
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

async fn transfer(b: &dyn Backend, id: TransferId) -> Option<TransferSummary> {
    let all = b.transfers_list().await.unwrap();
    all.into_iter().find(|t| t.id == id)
}

/// Two devices that know nothing but each other's key, and no address where
/// they'd be reached. A third one offers to relay, to whoever finds it. Once
/// they're connected through it, they agree on a direct connection.
#[tokio::test(flavor = "multi_thread")]
async fn devices_and_relays_are_found_by_themselves() {
    let net = mainline::Testnet::builder(5).build().unwrap();
    // Each joins somewhere else, so that each has a node of its own.
    let dht = |i: usize| &net.bootstrap[i..=i];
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
        [relay]
        find_relays = true";
    let relay = device(tmp.path(), "relay", dht(0), relay).await;
    let from = device(tmp.path(), "from", dht(1), alone).await;
    let to = device(tmp.path(), "to", dht(2), alone).await;

    // Slowly until they've agreed on another way.
    let limit = |upload| {
        from.node.set_rate_limits(RateLimits {
            upload,
            download: None,
        })
    };
    limit(Some(100_000));
    let number = |n: u32| n.wrapping_mul(0x9e37_79b9).to_le_bytes();
    let data: Vec<u8> = (0..1 << 20).flat_map(number).collect();
    let file = tmp.path().join("hello");
    std::fs::write(&file, &data).unwrap();
    let whom = to.backend.status().await.unwrap().peer_id.to_string();
    let id = from.backend.send(whom, vec![file], None).await.unwrap();
    let mut ways = Vec::new();
    let done = async {
        while transfer(&*to.backend, id).await.is_none() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        to.backend.accept(id, None, None).await.unwrap();
        loop {
            let t = transfer(&*from.backend, id).await.unwrap();
            for p in t.paths.iter().map(|p| (p.transport.clone(), p.relayed)) {
                if !ways.contains(&p) {
                    ways.push(p);
                }
            }
            if ways.contains(&("webrtc".into(), false)) {
                limit(None);
            }
            if t.status == Status::Completed {
                return;
            }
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
    let got = std::fs::read(tmp.path().join("to/got/hello")).unwrap();
    assert!(got == data);
    assert!(ways[0].1, "{ways:?}");
    assert!(ways.contains(&("webrtc".into(), false)), "{ways:?}");
    assert_eq!(
        to_is["using"][0].as_str().map(|u| &u[..16]),
        Some("wss://127.0.0.1:")
    );
    for d in [relay, from, to] {
        d.shutdown();
    }
}
