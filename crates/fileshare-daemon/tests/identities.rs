//! Each identity goes on with its own transfers, whichever is the default.

use fileshare_core::{manifest::TransferId, Identity};
use fileshare_daemon::{start_embedded, DaemonOptions, EmbeddedDaemon};
use fileshare_ipc::Backend;
use serde_json::json;
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

async fn start(dir: &Path) -> EmbeddedDaemon {
    let config = dir.join("config.toml");
    let alone = "[discovery]
        lan = false
        bluetooth = false
        rendezvous = false
        [transports]
        relay = false
        webrtc = false
        tcp_bind = \"127.0.0.1:0\"";
    std::fs::write(&config, alone).unwrap();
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

fn stop(daemon: EmbeddedDaemon) {
    daemon.shutdown();
}

async fn call(daemon: &EmbeddedDaemon, what: &str, of: serde_json::Value) -> serde_json::Value {
    let what = format!("identities.{what}");
    daemon.backend.call_ext(&what, of).await.unwrap()
}

/// All of these are listed within a moment: the others start by themselves.
async fn there(daemon: &EmbeddedDaemon, which: &[TransferId]) {
    let mut has = Vec::new();
    for _ in 0..600 {
        has = daemon.backend.transfers_list().await.unwrap();
        if has.len() == which.len() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut has: Vec<_> = has.iter().map(|t| t.id).collect();
    let mut which = which.to_vec();
    has.sort();
    which.sort();
    assert_eq!(has, which);
}

#[tokio::test(flavor = "multi_thread")]
async fn each_goes_on_with_its_own_transfers() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let file = tmp.path().join("file");
    std::fs::write(&file, "something").unwrap();
    let ann = Identity::generate().peer_id();
    let send = async |daemon: &EmbeddedDaemon, by: &str| -> TransferId {
        let what = json!({"from_identity": by, "to": ann, "paths": [&file]});
        let what = serde_json::from_value(what).unwrap();
        let id = daemon.backend.send_as(what).await.unwrap();
        // Until it's read, only what was asked for is on disk.
        for _ in 0..200 {
            let dirs = ["", "identities/work/state"].map(|dir| state.join(dir));
            let record = |dir: &PathBuf| dir.join("transfers").join(id.to_string());
            let made = |dir: &PathBuf| record(dir).join("record.json").exists();
            if dirs.iter().any(made) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        id
    };

    let daemon = start(tmp.path()).await;
    call(&daemon, "create", json!({"slug": "work", "label": "Work"})).await;
    let mine = send(&daemon, "default").await;
    let works = send(&daemon, "work").await;
    there(&daemon, &[mine, works]).await;
    call(&daemon, "set_default", json!({"slug": "work"})).await;
    let later = send(&daemon, "work").await;
    stop(daemon);

    // Whoever it is that starts, all are there, each with its owner.
    let owner = |id: &TransferId| {
        let at = |dir: &str| {
            state
                .join(dir)
                .join("transfers")
                .join(id.to_string())
                .exists()
        };
        (at(""), at("identities/work/state"))
    };
    let as_they_were = || {
        assert_eq!(owner(&mine), (true, false));
        assert_eq!([owner(&works), owner(&later)], [(false, true); 2]);
    };
    let daemon = start(tmp.path()).await;
    there(&daemon, &[mine, works, later]).await;
    as_they_were();
    call(&daemon, "set_default", json!({"slug": "default"})).await;
    stop(daemon);

    // An older version had kept one in the other's folder.
    let [from, to] = ["identities/work/state", ""].map(|dir| {
        let dir = state.join(dir).join("transfers");
        dir.join(works.to_string())
    });
    std::fs::rename(from, to).unwrap();
    let daemon = start(tmp.path()).await;
    there(&daemon, &[mine, works, later]).await;
    as_they_were();

    // With an identity go its transfers, and no others.
    let as_me = json!({"peer": ann, "preferred_identity": "default"});
    let as_me = serde_json::from_value(as_me).unwrap();
    daemon.backend.peers_update(as_me).await.unwrap();
    call(&daemon, "set_default", json!({"slug": "work"})).await;
    stop(daemon);
    let daemon = start(tmp.path()).await;
    there(&daemon, &[mine, works, later]).await;
    call(&daemon, "delete", json!({"slug": "default"})).await;
    there(&daemon, &[works, later]).await;
    let known = daemon.backend.peers_list().await.unwrap();
    assert!(known.iter().all(|p| p.preferred_identity.is_none()));
    stop(daemon);
    assert_eq!(owner(&mine), (false, false));
    let daemon = start(tmp.path()).await;
    there(&daemon, &[works, later]).await;
    stop(daemon);
}
