mod common;

use fileshare_core::{
    crypto::noise::{NoiseXxAesGcm, SUITE_AESGCM},
    crypto::PakeCode,
    engine::{events::Event, AcceptOptions, NodeBuilder, NodeConfig, SendOptions},
    store::Status,
    Identity, PeerId,
};
use fileshare_rendezvous::client::RendezvousClient;
use serde_json::Value;
use std::{path::PathBuf, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
    time::{sleep, timeout},
};

fn live_peer_script() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web/test/live_peer.mjs")
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.start_kill();
        }
    }
}

fn spawn_js_peer(args: &[&str]) -> ChildGuard {
    let script = live_peer_script();
    assert!(script.exists(), "missing script {}", script.display());
    let mut cmd = Command::new("node");
    cmd.arg(&script)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    ChildGuard(Some(cmd.spawn().expect("node must be available in PATH")))
}

async fn next_json_line(reader: &mut BufReader<tokio::process::ChildStdout>) -> Value {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await.unwrap();
    assert!(n > 0, "JS peer exited before emitting expected JSON event");
    serde_json::from_str(line.trim()).unwrap()
}

#[tokio::test]
async fn rust_node_sends_files_and_folder_to_js_client() {
    timeout(Duration::from_secs(30), async {
        let (url, hub) = common::hub().await;
        let tmp = tempfile::tempdir().unwrap();
        let js_out = tmp.path().join("js-out");
        std::fs::create_dir_all(&js_out).unwrap();

        let rust_id = Identity::generate();
        let client = RendezvousClient::connect(&url, rust_id.clone())
            .await
            .unwrap();
        let mut cfg = NodeConfig::new(tmp.path().join("rust-state"), tmp.path().join("rust-dl"));
        cfg.tick = Duration::from_millis(50);
        cfg.reconnect_base = Duration::from_millis(50);
        let node = NodeBuilder::new(rust_id, cfg)
            .transport(std::sync::Arc::new(client.clone()))
            .discovery(std::sync::Arc::new(client.clone()))
            .advertise(client.relay_address())
            .suite(std::sync::Arc::new(NoiseXxAesGcm))
            .start()
            .await
            .unwrap();
        let mut events = node.subscribe();

        let mut child =
            spawn_js_peer(&["receive", "--url", &url, "--out", js_out.to_str().unwrap()]);
        let stdout = child.0.as_mut().unwrap().stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);

        let ready = next_json_line(&mut reader).await;
        assert_eq!(ready["event"], "ready");
        let code_str = ready["code"].as_str().unwrap().to_string();
        let js_peer_str = ready["peer"].as_str().unwrap().to_string();

        let code = PakeCode::parse(&code_str).unwrap();
        let paired_peer = node.pair_with_code(&code, &[]).await.unwrap();
        assert_eq!(paired_peer.to_string(), js_peer_str);

        let big_payload: Vec<u8> = (0..140_000u32)
            .map(|i| (i.wrapping_mul(29) % 251) as u8)
            .collect();
        let folder = tmp.path().join("bundle");
        std::fs::create_dir_all(folder.join("nested")).unwrap();
        std::fs::write(folder.join("big.bin"), &big_payload).unwrap();
        std::fs::write(folder.join("nested/note.txt"), b"hello from native rust").unwrap();
        std::fs::write(folder.join("empty.bin"), b"").unwrap();

        let tid = node
            .send(
                paired_peer,
                vec![folder],
                SendOptions {
                    message: Some("rust to browser".into()),
                    chunk_size: Some(4096),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let offer_ev = next_json_line(&mut reader).await;
        assert_eq!(offer_ev["event"], "offer");
        assert_eq!(offer_ev["message"], "rust to browser");
        assert_eq!(offer_ev["sas"], PeerId::sas(&node.peer_id(), &paired_peer));

        let completed_ev = next_json_line(&mut reader).await;
        assert_eq!(completed_ev["event"], "completed");

        loop {
            if let Some(summary) = node.transfer(&tid) {
                if summary.status == Status::Completed {
                    break;
                }
                assert!(!matches!(summary.status, Status::Failed { .. }));
            }
            sleep(Duration::from_millis(20)).await;
        }

        let status = child.0.as_mut().unwrap().wait().await.unwrap();
        assert!(status.success(), "JS receiver exited with {status}");
        child.0.take();

        assert_eq!(
            std::fs::read(js_out.join("bundle/big.bin")).unwrap(),
            big_payload
        );
        assert_eq!(
            std::fs::read(js_out.join("bundle/nested/note.txt")).unwrap(),
            b"hello from native rust"
        );
        assert_eq!(std::fs::read(js_out.join("bundle/empty.bin")).unwrap(), b"");

        let mut saw_aesgcm = false;
        while let Ok(ev) = events.try_recv() {
            if let Event::SessionUp { suite, .. } = ev {
                assert_eq!(suite, SUITE_AESGCM);
                saw_aesgcm = true;
            }
        }
        assert!(saw_aesgcm);

        node.shutdown();
        client.shutdown();
        hub.abort();
    })
    .await
    .expect("rust -> js interop transfer timed out");
}

#[tokio::test]
async fn js_client_sends_folder_to_rust_node_with_pause_and_resume() {
    timeout(Duration::from_secs(30), async {
        let (url, hub) = common::hub().await;
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("js-src");
        std::fs::create_dir_all(&src_dir).unwrap();

        let big_payload: Vec<u8> = (0..180_000u32)
            .map(|i| (i.wrapping_mul(41) % 253) as u8)
            .collect();
        let p1 = src_dir.join("large.bin");
        let p2 = src_dir.join("readme.txt");
        std::fs::write(&p1, &big_payload).unwrap();
        std::fs::write(&p2, b"from js client to native rust").unwrap();

        let files_json = serde_json::json!([
            { "diskPath": p1, "relPath": "jsbundle/large.bin" },
            { "diskPath": p2, "relPath": "jsbundle/sub/readme.txt" },
        ])
        .to_string();

        let rust_id = Identity::generate();
        let client = RendezvousClient::connect(&url, rust_id.clone())
            .await
            .unwrap();
        let mut cfg = NodeConfig::new(tmp.path().join("rust-state"), tmp.path().join("rust-dl"));
        cfg.tick = Duration::from_millis(50);
        cfg.reconnect_base = Duration::from_millis(50);
        cfg.max_inflight = 2;
        let node = NodeBuilder::new(rust_id, cfg)
            .transport(std::sync::Arc::new(client.clone()))
            .discovery(std::sync::Arc::new(client.clone()))
            .advertise(client.relay_address())
            .suite(std::sync::Arc::new(NoiseXxAesGcm))
            .start()
            .await
            .unwrap();
        node.announce().await;

        let code = node
            .create_code(Duration::from_secs(60))
            .await
            .unwrap()
            .to_string();
        let mut child = spawn_js_peer(&[
            "send",
            "--url",
            &url,
            "--code",
            &code,
            "--files",
            &files_json,
            "--message",
            "js to rust",
        ]);
        let stdout = child.0.as_mut().unwrap().stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);

        let paired_ev = next_json_line(&mut reader).await;
        assert_eq!(paired_ev["event"], "paired");
        let offered_ev = next_json_line(&mut reader).await;
        assert_eq!(offered_ev["event"], "offered");
        let tid: fileshare_core::manifest::TransferId =
            offered_ev["id"].as_str().unwrap().parse().unwrap();

        while node.transfer(&tid).is_none() {
            sleep(Duration::from_millis(20)).await;
        }
        let offer = node.transfer(&tid).unwrap();
        assert_eq!(offer.message.as_deref(), Some("js to rust"));
        assert_eq!(offer.files.len(), 2);

        node.accept(tid, AcceptOptions::default()).unwrap();
        node.pause(tid).unwrap();
        sleep(Duration::from_millis(50)).await;
        node.resume(tid).unwrap();

        let completed_ev = next_json_line(&mut reader).await;
        assert_eq!(completed_ev["event"], "completed");
        assert_eq!(completed_ev["sas"], offer.sas);

        let status = child.0.as_mut().unwrap().wait().await.unwrap();
        assert!(status.success(), "JS sender exited with {status}");
        child.0.take();

        let finished = node.transfer(&tid).unwrap();
        assert_eq!(finished.status, Status::Completed);
        assert_eq!(
            std::fs::read(finished.files[0].destination.as_ref().unwrap()).unwrap(),
            big_payload
        );
        assert_eq!(
            std::fs::read(finished.files[1].destination.as_ref().unwrap()).unwrap(),
            b"from js client to native rust"
        );

        node.shutdown();
        client.shutdown();
        hub.abort();
    })
    .await
    .expect("js -> rust interop transfer timed out");
}
