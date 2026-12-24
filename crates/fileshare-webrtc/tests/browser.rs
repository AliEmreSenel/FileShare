//! Browser interop over WebRTC. The real v2 browser client (WebRTC enabled)
//! runs in headless Chromium and talks data channels to a native `Node`.
//!
//! Needs a Chromium binary: set `FILESHARE_CHROMIUM=/path/to/chromium`, or put
//! `chromium`, `chromium-browser`, `google-chrome` or `google-chrome-stable` on
//! PATH. Without one each test prints a SKIP line and passes.
//!
//! Run with: `cargo test -p fileshare-webrtc --test browser -- --nocapture`

use axum::{
    extract::Path,
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use fileshare_core::{
    crypto::{
        noise::{NoiseXxAesGcm, SUITE_AESGCM},
        PakeCode,
    },
    engine::{events::Event, AcceptOptions, NodeBuilder, NodeConfig, SendOptions},
    manifest::TransferId,
    store::Status,
    Identity, PeerId,
};
use fileshare_rendezvous::{
    client::RendezvousClient,
    server::{axum_handler, Hub, HubConfig},
};
use fileshare_webrtc::{Config, WebRtcTransport};
use serde_json::Value;
use std::{
    net::SocketAddr,
    path::{Path as FsPath, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::mpsc,
    task::JoinHandle,
    time::{sleep, timeout},
};

const TEST_TIMEOUT: Duration = Duration::from_secs(90);

/// Must match `payload()` in web/test/browser_peer.mjs.
fn browser_payload(seed: u32, size: u32) -> Vec<u8> {
    (0..size)
        .map(|i| (i.wrapping_mul(seed) >> 5) as u8)
        .collect()
}

fn chromium() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("FILESHARE_CHROMIUM") {
        return Some(path.into());
    }
    let path = std::env::var_os("PATH")?;
    let names = [
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
    ];
    std::env::split_paths(&path)
        .flat_map(|dir| names.map(|name| dir.join(name)))
        .find(|candidate| candidate.is_file())
}

/// Kills the browser when the test ends, including on panic, and prints its
/// log, which the test harness shows only for a failed test.
struct Browser {
    process: Child,
    log: PathBuf,
}

impl Drop for Browser {
    fn drop(&mut self) {
        let exited = self.process.try_wait();
        let _ = self.process.kill();
        let _ = self.process.wait();
        let log = std::fs::read_to_string(&self.log).unwrap_or_default();
        eprintln!("Chromium (exited early: {exited:?}):\n{log}");
    }
}

fn launch(binary: &FsPath, profile: &FsPath, url: &str) -> Browser {
    let log = profile.with_extension("log");
    let process = Command::new(binary)
        .args([
            "--headless=new",
            // Ubuntu 24.04 runners block the user-namespace sandbox through
            // AppArmor, and Chromium then exits at start. The page is local.
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--disable-extensions",
            "--disable-background-networking",
            "--no-first-run",
            "--no-default-browser-check",
            "--enable-logging=stderr",
            // Advertise real interface addresses instead of mDNS names, which
            // a native peer cannot resolve.
            "--disable-features=WebRtcHideLocalIpsWithMdns",
        ])
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&log).unwrap())
        .spawn()
        .expect("failed to start Chromium");
    Browser { process, log }
}

async fn static_v2(Path(file): Path<String>) -> Response {
    let body = match file.as_str() {
        "app.js" => include_str!("../../fileshare-server/static/v2/app.js"),
        "bytes.js" => include_str!("../../fileshare-server/static/v2/bytes.js"),
        "client.js" => include_str!("../../fileshare-server/static/v2/client.js"),
        "identity.js" => include_str!("../../fileshare-server/static/v2/identity.js"),
        "noise.js" => include_str!("../../fileshare-server/static/v2/noise.js"),
        "pool.js" => include_str!("../../fileshare-server/static/v2/pool.js"),
        "rendezvous.js" => include_str!("../../fileshare-server/static/v2/rendezvous.js"),
        "vendor.js" => include_str!("../../fileshare-server/static/v2/vendor.js"),
        "wire.js" => include_str!("../../fileshare-server/static/v2/wire.js"),
        "words.js" => include_str!("../../fileshare-server/static/v2/words.js"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        body,
    )
        .into_response()
}

/// One origin serves the hub WebSocket, the test page, the v2 modules and a
/// `/report` sink for the browser's progress events.
async fn serve(
    hub: Arc<Hub>,
) -> (
    SocketAddr,
    mpsc::UnboundedReceiver<Value>,
    JoinHandle<std::io::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    let app = Router::new()
        .route(
            "/",
            get(|| async { Html(include_str!("../../../web/test/browser_peer.html")) }),
        )
        .route(
            "/peer.mjs",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../web/test/browser_peer.mjs"),
                )
            }),
        )
        .route("/static/v2/{file}", get(static_v2))
        .route(
            "/report",
            post(move |Json(value): Json<Value>| {
                let tx = tx.clone();
                async move {
                    let _ = tx.send(value);
                }
            }),
        )
        .route("/v2/ws", axum_handler(hub));
    let task = tokio::spawn(async move { axum::serve(listener, app).await });
    (addr, rx, task)
}

/// Waits for the browser's next `want` event. Any browser-side failure fails
/// the test immediately with the browser's own message.
async fn next_report(reports: &mut mpsc::UnboundedReceiver<Value>, want: &str) -> Value {
    loop {
        let value = reports.recv().await.expect("browser report channel closed");
        match value["event"].as_str() {
            Some("error") | Some("failed") => panic!("browser reported a failure: {value}"),
            Some(event) if event == want => return value,
            _ => {}
        }
    }
}

fn webrtc_node(
    tmp: &FsPath,
    name: &str,
    identity: Identity,
    client: &RendezvousClient,
) -> (WebRtcTransport, NodeConfig) {
    let rtc =
        WebRtcTransport::new(identity.peer_id(), vec![client.clone()], Config::default()).unwrap();
    let mut cfg = NodeConfig::new(
        tmp.join(format!("{name}-state")),
        tmp.join(format!("{name}-dl")),
    );
    cfg.tick = Duration::from_millis(50);
    cfg.reconnect_base = Duration::from_millis(50);
    cfg.max_inflight = 2;
    (rtc, cfg)
}

/// Starts a hub, a native WebRTC-only node and a browser profile. The browser
/// is the only route for files, so every transfer must use WebRTC.
#[tokio::test]
async fn browser_sends_files_to_native_over_webrtc() {
    let Some(binary) = chromium() else {
        eprintln!(
            "SKIP browser_sends_files_to_native_over_webrtc: no Chromium (set FILESHARE_CHROMIUM)"
        );
        return;
    };
    timeout(TEST_TIMEOUT, async {
        let hub = Hub::new(Identity::generate(), HubConfig::default());
        let (addr, mut reports, server) = serve(hub).await;
        let url = format!("ws://{addr}/v2/ws");
        let tmp = tempfile::tempdir().unwrap();

        let rust_id = Identity::generate();
        let client = RendezvousClient::connect(&url, rust_id.clone())
            .await
            .unwrap();
        let (rtc, cfg) = webrtc_node(tmp.path(), "rust", rust_id.clone(), &client);
        let addresses = rtc.addresses();
        assert!(!addresses.is_empty());
        let mut builder = NodeBuilder::new(rust_id, cfg)
            .transport(Arc::new(rtc))
            .discovery(Arc::new(client.clone()));
        for address in addresses {
            builder = builder.advertise(address);
        }
        let node = builder
            .suite(Arc::new(NoiseXxAesGcm))
            .start()
            .await
            .unwrap();
        let mut events = node.subscribe();
        node.announce().await;

        let code = node
            .create_code(Duration::from_secs(60))
            .await
            .unwrap()
            .to_string();
        let _browser = launch(
            &binary,
            &tmp.path().join("chrome-send"),
            &format!("http://{addr}/#mode=send&code={code}"),
        );

        let paired = next_report(&mut reports, "paired").await;
        let browser_peer: PeerId = paired["self"].as_str().unwrap().parse().unwrap();
        assert_eq!(paired["peer"].as_str().unwrap(), node.peer_id().to_string());

        let offered = next_report(&mut reports, "offered").await;
        let tid: TransferId = offered["id"].as_str().unwrap().parse().unwrap();
        while node.transfer(&tid).is_none() {
            sleep(Duration::from_millis(20)).await;
        }
        let offer = node.transfer(&tid).unwrap();
        assert_eq!(offer.message.as_deref(), Some("browser to native"));
        assert_eq!(offer.files.len(), 2);
        assert_eq!(offer.sas, PeerId::sas(&node.peer_id(), &browser_peer));
        node.accept(tid, AcceptOptions::default()).unwrap();

        loop {
            let summary = node.transfer(&tid).unwrap();
            assert!(
                !matches!(summary.status, Status::Failed { .. }),
                "native receive failed: {:?}",
                summary.status
            );
            if summary.status == Status::Completed {
                let big = summary
                    .files
                    .iter()
                    .find(|f| f.path == "bundle/big.bin")
                    .unwrap();
                assert_eq!(
                    std::fs::read(big.destination.as_ref().unwrap()).unwrap(),
                    browser_payload(29, 150_000)
                );
                let note = summary
                    .files
                    .iter()
                    .find(|f| f.path == "bundle/nested/note.txt")
                    .unwrap();
                assert_eq!(
                    std::fs::read(note.destination.as_ref().unwrap()).unwrap(),
                    b"hello from the browser"
                );
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        next_report(&mut reports, "completed").await;

        let mut sessions = 0;
        while let Ok(event) = events.try_recv() {
            if let Event::SessionUp { info, suite, .. } = event {
                assert_eq!(info.transport, "webrtc");
                assert!(!info.relayed, "browser transfer must not use the relay");
                assert_eq!(suite, SUITE_AESGCM);
                sessions += 1;
            }
        }
        assert!(sessions >= 1, "no WebRTC session was established");

        node.shutdown();
        client.shutdown();
        server.abort();
    })
    .await
    .expect("browser -> native WebRTC transfer timed out");
}

/// Native node sends a folder to a browser client that is waiting for a code.
#[tokio::test]
async fn native_sends_folder_to_browser_over_webrtc() {
    let Some(binary) = chromium() else {
        eprintln!(
            "SKIP native_sends_folder_to_browser_over_webrtc: no Chromium (set FILESHARE_CHROMIUM)"
        );
        return;
    };
    timeout(TEST_TIMEOUT, async {
        let hub = Hub::new(Identity::generate(), HubConfig::default());
        let (addr, mut reports, server) = serve(hub).await;
        let url = format!("ws://{addr}/v2/ws");
        let tmp = tempfile::tempdir().unwrap();

        let rust_id = Identity::generate();
        let client = RendezvousClient::connect(&url, rust_id.clone())
            .await
            .unwrap();
        let (rtc, cfg) = webrtc_node(tmp.path(), "rust", rust_id.clone(), &client);
        let node = NodeBuilder::new(rust_id, cfg)
            .transport(Arc::new(rtc))
            .discovery(Arc::new(client.clone()))
            .suite(Arc::new(NoiseXxAesGcm))
            .start()
            .await
            .unwrap();
        let mut events = node.subscribe();
        node.announce().await;

        let _browser = launch(
            &binary,
            &tmp.path().join("chrome-recv"),
            &format!("http://{addr}/#mode=receive"),
        );
        let ready = next_report(&mut reports, "ready").await;
        let browser_peer: PeerId = ready["peer"].as_str().unwrap().parse().unwrap();
        let code = PakeCode::parse(ready["code"].as_str().unwrap()).unwrap();
        assert_eq!(node.pair_with_code(&code, &[]).await.unwrap(), browser_peer);

        let folder = tmp.path().join("bundle");
        std::fs::create_dir_all(folder.join("nested")).unwrap();
        let big = browser_payload(41, 140_000);
        std::fs::write(folder.join("big.bin"), &big).unwrap();
        std::fs::write(folder.join("nested/note.txt"), b"hello from native rust").unwrap();
        let tid = node
            .send(
                browser_peer,
                vec![folder],
                SendOptions {
                    message: Some("native to browser".into()),
                    chunk_size: Some(4096),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let offer = next_report(&mut reports, "offer").await;
        assert_eq!(offer["message"], "native to browser");
        assert_eq!(offer["sas"], PeerId::sas(&node.peer_id(), &browser_peer));

        let completed = next_report(&mut reports, "completed").await;
        let files = completed["files"].as_array().unwrap();
        let received = |path: &str| -> Vec<u8> {
            let entry = files
                .iter()
                .find(|f| f["path"] == path)
                .unwrap_or_else(|| panic!("missing {path}"));
            hex::decode(entry["hex"].as_str().unwrap()).unwrap()
        };
        assert_eq!(received("bundle/big.bin"), big);
        assert_eq!(
            received("bundle/nested/note.txt"),
            b"hello from native rust"
        );

        loop {
            let summary = node.transfer(&tid).unwrap();
            assert!(
                !matches!(summary.status, Status::Failed { .. }),
                "native send failed: {:?}",
                summary.status
            );
            if summary.status == Status::Completed {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }

        let mut webrtc_sessions = 0;
        while let Ok(event) = events.try_recv() {
            if let Event::SessionUp { info, suite, .. } = event {
                assert_eq!(info.transport, "webrtc");
                assert!(!info.relayed, "browser transfer must not use the relay");
                assert_eq!(suite, SUITE_AESGCM);
                webrtc_sessions += 1;
            }
        }
        assert!(webrtc_sessions >= 1, "no WebRTC session was established");

        node.shutdown();
        client.shutdown();
        server.abort();
    })
    .await
    .expect("native -> browser WebRTC transfer timed out");
}

/// A native node that reaches peers only through the rendezvous relay.
async fn relay_node(tmp: &FsPath, url: &str) -> (fileshare_core::engine::Node, RendezvousClient) {
    let id = Identity::generate();
    let client = RendezvousClient::connect(url, id.clone()).await.unwrap();
    let mut cfg = NodeConfig::new(tmp.join("relay-state"), tmp.join("relay-dl"));
    cfg.tick = Duration::from_millis(50);
    cfg.reconnect_base = Duration::from_millis(50);
    cfg.reconnect_max = Duration::from_millis(400);
    cfg.max_inflight = 2;
    let node = NodeBuilder::new(id, cfg)
        .transport(Arc::new(client.clone()))
        .discovery(Arc::new(client.clone()))
        .suite(Arc::new(NoiseXxAesGcm))
        .start()
        .await
        .unwrap();
    node.announce().await;
    (node, client)
}

/// With WebRTC off in the browser, files still flow through the server relay.
#[tokio::test]
async fn browser_sends_to_native_through_the_relay_without_webrtc() {
    let Some(binary) = chromium() else {
        eprintln!("SKIP browser_sends_to_native_through_the_relay_without_webrtc: no Chromium (set FILESHARE_CHROMIUM)");
        return;
    };
    timeout(TEST_TIMEOUT, async {
        let hub = Hub::new(Identity::generate(), HubConfig::default());
        let (addr, mut reports, server) = serve(hub).await;
        let tmp = tempfile::tempdir().unwrap();
        let (node, client) = relay_node(tmp.path(), &format!("ws://{addr}/v2/ws")).await;
        let mut events = node.subscribe();

        let code = node
            .create_code(Duration::from_secs(60))
            .await
            .unwrap()
            .to_string();
        let _browser = launch(
            &binary,
            &tmp.path().join("chrome-relay"),
            &format!("http://{addr}/#mode=send&rtc=0&code={code}"),
        );
        next_report(&mut reports, "paired").await;
        let offered = next_report(&mut reports, "offered").await;
        let tid: TransferId = offered["id"].as_str().unwrap().parse().unwrap();
        while node.transfer(&tid).is_none() {
            sleep(Duration::from_millis(20)).await;
        }
        node.accept(tid, AcceptOptions::default()).unwrap();
        loop {
            let summary = node.transfer(&tid).unwrap();
            assert!(
                !matches!(summary.status, Status::Failed { .. }),
                "native receive failed: {:?}",
                summary.status
            );
            if summary.status == Status::Completed {
                let big = summary
                    .files
                    .iter()
                    .find(|f| f.path == "bundle/big.bin")
                    .unwrap();
                assert_eq!(
                    std::fs::read(big.destination.as_ref().unwrap()).unwrap(),
                    browser_payload(29, 150_000)
                );
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        next_report(&mut reports, "completed").await;

        let mut relayed = 0;
        while let Ok(event) = events.try_recv() {
            if let Event::SessionUp { info, .. } = event {
                assert!(
                    info.relayed,
                    "without WebRTC the only path is the relay: {info:?}"
                );
                relayed += 1;
            }
        }
        assert!(relayed >= 1, "no relayed session was established");

        node.shutdown();
        client.shutdown();
        server.abort();
    })
    .await
    .expect("browser -> native relay transfer timed out");
}

/// The browser's links drop in the middle of a download; the transfer comes
/// back on a new session and finishes with the right bytes.
#[tokio::test]
async fn browser_download_resumes_after_its_link_drops() {
    let Some(binary) = chromium() else {
        eprintln!("SKIP browser_download_resumes_after_its_link_drops: no Chromium (set FILESHARE_CHROMIUM)");
        return;
    };
    timeout(TEST_TIMEOUT, async {
        let hub = Hub::new(Identity::generate(), HubConfig::default());
        let (addr, mut reports, server) = serve(hub).await;
        let tmp = tempfile::tempdir().unwrap();
        let (node, client) = relay_node(tmp.path(), &format!("ws://{addr}/v2/ws")).await;
        let mut events = node.subscribe();

        let _browser = launch(
            &binary,
            &tmp.path().join("chrome-drop"),
            &format!("http://{addr}/#mode=receive&rtc=0&dropAt=60000"),
        );
        let ready = next_report(&mut reports, "ready").await;
        let browser_peer: PeerId = ready["peer"].as_str().unwrap().parse().unwrap();
        let code = PakeCode::parse(ready["code"].as_str().unwrap()).unwrap();
        assert_eq!(node.pair_with_code(&code, &[]).await.unwrap(), browser_peer);

        let file = tmp.path().join("big.bin");
        let big = browser_payload(53, 400_000);
        std::fs::write(&file, &big).unwrap();
        let tid = node
            .send(
                browser_peer,
                vec![file],
                SendOptions {
                    message: None,
                    chunk_size: Some(4096),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let dropped = next_report(&mut reports, "dropped").await;
        let dropped_at = std::time::Instant::now();
        assert!(dropped["bytesDone"].as_u64().unwrap() < big.len() as u64);
        let completed = next_report(&mut reports, "completed").await;
        // Lost requests would only be re-sent after the 20 s request timeout.
        assert!(
            dropped_at.elapsed() < Duration::from_secs(15),
            "the download stalled for {:?} after the drop",
            dropped_at.elapsed()
        );
        assert_eq!(completed["drops"], 1);
        let got = completed["files"].as_array().unwrap()[0]["hex"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(hex::decode(got).unwrap(), big);

        loop {
            let summary = node.transfer(&tid).unwrap();
            assert!(
                !matches!(summary.status, Status::Failed { .. }),
                "native send failed: {:?}",
                summary.status
            );
            if summary.status == Status::Completed {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        let mut ups = 0;
        while let Ok(event) = events.try_recv() {
            if matches!(event, Event::SessionUp { .. }) {
                ups += 1;
            }
        }
        assert!(
            ups >= 2,
            "the transfer should have continued on a new session (saw {ups})"
        );

        node.shutdown();
        client.shutdown();
        server.abort();
    })
    .await
    .expect("browser resume after a dropped link timed out");
}
