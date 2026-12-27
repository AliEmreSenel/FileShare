use async_trait::async_trait;
use fileshare_core::{
    cdc::How,
    discovery::{Discovery, DiscoverySet, MemDiscovery, PeerRecord, SignedPeerRecord},
    engine::{Event, NodeBuilder, NodeConfig, Ranges, Status},
    id::PeerId,
    transport::{Address, MemNetwork},
    Identity,
};
use fileshare_ipc::{
    codes, Backend, EmbeddedBackend, Endpoint, IpcBackend, IpcClientConfig, IpcError, IpcServer,
    PeersUpdateParams,
};
use std::{path::Path, sync::Arc, time::Duration};
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::watch;

fn test_cfg(dir: &Path, name: &str) -> NodeConfig {
    let mut c = NodeConfig::new(dir.join("state"), dir.join("downloads"));
    c.display_name = Some(name.to_string());
    c.cut = How::Each(4096);
    c.max_inflight = 16;
    c.request_timeout = Duration::from_millis(1500);
    c.idle_timeout = Duration::from_secs(5);
    c.keepalive = Duration::from_secs(1);
    c.dial_timeout = Duration::from_secs(2);
    c.handshake_timeout = Duration::from_secs(3);
    c.reconnect_base = Duration::from_millis(20);
    c.reconnect_max = Duration::from_millis(200);
    c.tick = Duration::from_millis(25);
    c.flush_every = 32 << 10;
    c
}

struct MockNearbyDiscovery {
    record: SignedPeerRecord,
}

#[async_trait]
impl Discovery for MockNearbyDiscovery {
    fn name(&self) -> &'static str {
        "mock-lan"
    }
    async fn publish(&self, _record: &SignedPeerRecord) -> fileshare_core::Result<()> {
        Ok(())
    }
    async fn lookup(&self, _peer: &PeerId) -> fileshare_core::Result<Vec<SignedPeerRecord>> {
        Ok(vec![])
    }
    async fn nearby(&self) -> fileshare_core::Result<Vec<SignedPeerRecord>> {
        Ok(vec![self.record.clone()])
    }
}

fn test_endpoint(dir: &Path, name: &str) -> Endpoint {
    #[cfg(unix)]
    let endpoint = {
        let _ = name;
        Endpoint::unix(dir.join("daemon.sock"))
    };
    #[cfg(windows)]
    let endpoint = {
        let _ = dir;
        // Tests run in parallel in one process and reuse names: number each pipe.
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Endpoint::pipe(format!(
            r"\\.\pipe\fileshare-test-{name}-{}-{n}",
            std::process::id()
        ))
    };
    endpoint
}

async fn spawn_node_with_ipc(
    net: &MemNetwork,
    disc: &MemDiscovery,
    name: &str,
    dir: &Path,
) -> (
    IpcBackend,
    watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
    Endpoint,
) {
    serve_node(net, disc, name, dir, test_endpoint(dir, name)).await
}

async fn serve_node(
    net: &MemNetwork,
    disc: &MemDiscovery,
    name: &str,
    dir: &Path,
    endpoint: Endpoint,
) -> (
    IpcBackend,
    watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
    Endpoint,
) {
    let id = Identity::generate();
    let node = NodeBuilder::new(id, test_cfg(dir, name))
        .transport(Arc::new(net.transport(name)))
        .discovery(Arc::new(disc.clone()))
        .start()
        .await
        .unwrap();
    node.announce().await;

    let mut dset = DiscoverySet::default();
    dset.add(Arc::new(disc.clone()));

    let (shut_tx, shut_rx) = watch::channel(false);
    let shut_tx_hook = shut_tx.clone();
    let embedded = Arc::new(
        EmbeddedBackend::new(node)
            .with_discovery(dset)
            .with_shutdown_hook(move || {
                let _ = shut_tx_hook.send(true);
            }),
    );

    let server = IpcServer::bind(endpoint.clone(), embedded).await.unwrap();
    let srv_handle = tokio::spawn(async move {
        server.serve(shut_rx).await.unwrap();
    });

    let client = IpcBackend::connect(endpoint.clone()).await.unwrap();
    (client, shut_tx, srv_handle, endpoint)
}

/// Anyone can make a link that says it's someone. Only what the user's own
/// camera saw verifies.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_verifies_nobody() {
    let (net, disc) = (MemNetwork::new(), MemDiscovery::default());
    let dir = |_| tempfile::tempdir().unwrap();
    let dirs = [0; 5].map(dir);
    let (a, _s, _h, _e) = spawn_node_with_ipc(&net, &disc, "Ann", dirs[0].path()).await;
    let mut others = Vec::new();
    for (name, dir) in ["Bob", "Eve", "Zoe", "Mia"].iter().zip(&dirs[1..]) {
        others.push(spawn_node_with_ipc(&net, &disc, name, dir.path()).await);
    }
    let mut cards = Vec::new();
    for (b, ..) in &others {
        cards.push((
            b.status().await.unwrap().peer_id,
            b.qr_mine().await.unwrap(),
        ));
    }
    let entry = |peer| {
        let a = &a;
        async move {
            let all = a.peers_list().await.unwrap();
            let it = all.into_iter().find(|p| p.peer == Some(peer));
            it.expect("a contact")
        }
    };
    let file = dirs[0].path().join("note");
    std::fs::write(&file, "note").unwrap();

    let link = |uri: &str| serde_json::json!({ "uri": uri });
    a.call_ext("link.open", link(&cards[0].1)).await.unwrap();
    assert_eq!(a.code_pair(cards[1].1.clone()).await.unwrap(), cards[1].0);
    let to = cards[2].1.clone();
    a.send(to, vec![file], None).await.unwrap();
    for (peer, _) in &cards[..3] {
        let p = entry(*peer).await;
        assert!(!p.verified && !p.is_stranger(), "{p:?}");
    }
    a.qr_import(cards[3].1.clone()).await.unwrap();
    assert!(entry(cards[3].0).await.verified);
    // Nor does one take it back.
    a.call_ext("link.open", link(&cards[3].1)).await.unwrap();
    assert!(entry(cards[3].0).await.verified);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_transfer_and_methods_over_ipc() {
    let net = MemNetwork::new();
    let disc = MemDiscovery::default();
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();

    #[cfg_attr(not(unix), allow(unused_variables))]
    let (a, _shut_a, srv_a, ep_a) = spawn_node_with_ipc(&net, &disc, "Alice", dir_a.path()).await;
    let (b, _shut_b, srv_b, _ep_b) = spawn_node_with_ipc(&net, &disc, "Bob", dir_b.path()).await;

    // Check socket permissions 0600 on Unix.
    #[cfg(unix)]
    if let Endpoint::Unix(ref p) = ep_a {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Status & QR exchange.
    let st_a = a.status().await.unwrap();
    let st_b = b.status().await.unwrap();
    assert_eq!(st_a.name.as_deref(), Some("Alice"));
    assert_eq!(st_b.name.as_deref(), Some("Bob"));
    assert!(st_a.discovery.contains(&"mem".to_string()));

    let qr_b = b.qr_mine().await.unwrap();
    assert!(qr_b.starts_with(&format!("fileshare://peer/{}", st_b.peer_id)));
    let imported = a.qr_import(qr_b).await.unwrap();
    assert_eq!(imported, st_b.peer_id);

    let peers_a = a.peers_list().await.unwrap();
    assert!(peers_a
        .iter()
        .any(|p| p.peer == Some(st_b.peer_id) && p.verified));

    // Update peer settings via IPC.
    a.peers_update(PeersUpdateParams {
        peer: st_b.peer_id,
        name: Some("Bobby".into()),
        verified: Some(true),
        auto_accept: Some(false),
        dest_dir: None,
        limits: None,
        asks: None,
    })
    .await
    .unwrap();
    let peers_a = a.peers_list().await.unwrap();
    assert_eq!(
        peers_a
            .iter()
            .find(|p| p.peer == Some(st_b.peer_id))
            .unwrap()
            .name
            .as_deref(),
        Some("Bobby")
    );

    // Subscribe on both sides before sending.
    let mut ev_a = a.subscribe().await.unwrap();
    let mut ev_b = b.subscribe().await.unwrap();

    // Prepare source files.
    let src_dir = dir_a.path().join("payload");
    std::fs::create_dir_all(&src_dir).unwrap();
    let data0: Vec<u8> = (0..120_000u32).map(|i| (i % 251) as u8).collect();
    let data1 = b"hello world over ipc".to_vec();
    std::fs::write(src_dir.join("big.bin"), &data0).unwrap();
    std::fs::write(src_dir.join("small.txt"), &data1).unwrap();

    let tid = a
        .send(
            st_b.peer_id.to_string(),
            vec![src_dir.clone()],
            Some("test ipc transfer".into()),
        )
        .await
        .unwrap();

    // Wait for OfferReceived on B purely via IPC event stream.
    let offer = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(Event::OfferReceived { transfer }) = ev_b.recv().await {
                if transfer.id == tid {
                    return transfer;
                }
            }
        }
    })
    .await
    .expect("offer not received over IPC");

    assert_eq!(offer.message.as_deref(), Some("test ipc transfer"));
    assert_eq!(offer.files.len(), 2);

    // Query transfers.list and transfers.get via IPC.
    let list_b = b.transfers_list().await.unwrap();
    assert_eq!(list_b.len(), 1);
    let got_b = b.transfers_get(tid).await.unwrap();
    assert_eq!(got_b.status, Status::AwaitingDecision);

    // Accept into a custom destination directory via IPC.
    let custom_dest = dir_b.path().join("custom_recv");
    b.accept(tid, None, Some(custom_dest.clone()))
        .await
        .unwrap();

    // Pause and resume via IPC.
    b.pause(tid).await.unwrap();
    let paused = b.transfers_get(tid).await.unwrap();
    assert!(paused.is_paused());
    b.resume(tid).await.unwrap();

    // Wait for completion event on B and A over IPC.
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let t = b.transfers_get(tid).await.unwrap();
            if t.status == Status::Completed {
                break;
            }
            let _ = ev_b.recv().await;
        }
    })
    .await
    .expect("receiver completion timeout");

    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let t = a.transfers_get(tid).await.unwrap();
            if t.status == Status::Completed {
                break;
            }
            let _ = ev_a.recv().await;
        }
    })
    .await
    .expect("sender completion timeout");

    assert_eq!(
        std::fs::read(custom_dest.join("payload/big.bin")).unwrap(),
        data0
    );
    assert_eq!(
        std::fs::read(custom_dest.join("payload/small.txt")).unwrap(),
        data1
    );

    // Remove finished transfer via IPC.
    b.remove(tid).await.unwrap();
    assert!(b.transfers_list().await.unwrap().is_empty());

    // Code pairing via IPC.
    let code_res = b.code_create(Some(60)).await.unwrap();
    assert!(code_res.qr_uri.starts_with("fileshare://code/"));
    let paired_peer = a.code_pair(code_res.code).await.unwrap();
    assert_eq!(paired_peer, st_b.peer_id);

    // Config get via IPC.
    let cfg = a.config_get(None).await.unwrap();
    assert_eq!(cfg["display_name"], "Alice");

    // Reject & cancel via IPC.
    let tid2 = a
        .send(
            st_b.peer_id.to_string(),
            vec![src_dir.join("small.txt")],
            None,
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(t) = b.transfers_get(tid2).await {
                if t.status == Status::AwaitingDecision {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    b.reject(tid2).await.unwrap();
    assert!(matches!(
        b.transfers_get(tid2).await.unwrap().status,
        Status::Rejected { .. }
    ));

    // Shutdown via IPC terminates server cleanly.
    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), srv_a)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), srv_b)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn peers_nearby_and_jsonrpc_error_handling() {
    let net = MemNetwork::new();
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::generate();
    let nearby_id = Identity::generate();
    let nearby_rec = PeerRecord {
        peer: nearby_id.peer_id(),
        seq: 1,
        expires_at: u64::MAX,
        name: Some("NearbyDevice".into()),
        handle: None,
        addresses: vec![Address::new("tcp://127.0.0.1:12345").unwrap()],
    }
    .sign(&nearby_id)
    .unwrap();
    let mock_disc = Arc::new(MockNearbyDiscovery { record: nearby_rec });

    let node = NodeBuilder::new(id, test_cfg(dir.path(), "Tester"))
        .transport(Arc::new(net.transport("tester")))
        .discovery(mock_disc.clone())
        .start()
        .await
        .unwrap();
    let mut dset = DiscoverySet::default();
    dset.add(mock_disc);
    let embedded = Arc::new(EmbeddedBackend::new(node).with_discovery(dset));

    let (shut_tx, shut_rx) = watch::channel(false);
    #[cfg(unix)]
    let endpoint = Endpoint::unix(dir.path().join("daemon.sock"));
    #[cfg(windows)]
    let endpoint = Endpoint::pipe(format!(r"\\.\pipe\fileshare-err-{}", std::process::id()));

    let server = IpcServer::bind(endpoint.clone(), embedded).await.unwrap();
    let srv = tokio::spawn(async move {
        server.serve(shut_rx).await.unwrap();
    });

    let client = IpcBackend::connect(endpoint.clone()).await.unwrap();
    let nearby = client.peers_nearby().await.unwrap();
    assert_eq!(nearby.len(), 1);
    assert_eq!(nearby[0].peer, nearby_id.peer_id());
    assert_eq!(nearby[0].name.as_deref(), Some("NearbyDevice"));

    // Not-found error returns RPC code NOT_FOUND.
    let err = client
        .transfers_get(fileshare_core::manifest::TransferId([9; 16]))
        .await
        .unwrap_err();
    assert!(matches!(err, IpcError::Rpc { code, .. } if code == codes::NOT_FOUND));

    // Raw JSON-RPC error cases on Unix socket.
    #[cfg(unix)]
    if let Endpoint::Unix(ref sock) = endpoint {
        let stream = tokio::net::UnixStream::connect(sock).await.unwrap();
        let (rd, mut wr) = tokio::io::split(stream);
        let mut reader = BufReader::new(rd);
        let mut line = String::new();

        // Malformed JSON.
        wr.write_all(b"{not json\n").await.unwrap();
        wr.flush().await.unwrap();
        reader.read_line(&mut line).await.unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["error"]["code"], codes::PARSE_ERROR);

        // Unknown method.
        line.clear();
        wr.write_all(br#"{"jsonrpc":"2.0","id":42,"method":"no.such.method","params":{}}"#)
            .await
            .unwrap();
        wr.write_all(b"\n").await.unwrap();
        wr.flush().await.unwrap();
        reader.read_line(&mut line).await.unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["id"], 42);
        assert_eq!(v["error"]["code"], codes::METHOD_NOT_FOUND);

        // Invalid params.
        line.clear();
        wr.write_all(br#"{"jsonrpc":"2.0","id":"abc","method":"send","params":{"to":123}}"#)
            .await
            .unwrap();
        wr.write_all(b"\n").await.unwrap();
        wr.flush().await.unwrap();
        reader.read_line(&mut line).await.unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["id"], "abc");
        assert_eq!(v["error"]["code"], codes::INVALID_PARAMS);
    }

    let _ = shut_tx.send(true);
    let _ = srv.await;
}

/// Speed limits, priorities and the metered rule are reachable over IPC and
/// show up in what the UI reads back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transfer_controls_over_ipc() {
    use fileshare_core::store::{FilePriority, RateLimits};
    let net = MemNetwork::new();
    let disc = MemDiscovery::default();
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let (a, _sa, _ha, _ea) = spawn_node_with_ipc(&net, &disc, "Alice", dir_a.path()).await;
    let (b, _sb, _hb, _eb) = spawn_node_with_ipc(&net, &disc, "Bob", dir_b.path()).await;
    let b_id = b.status().await.unwrap().peer_id;
    a.qr_import(b.qr_mine().await.unwrap()).await.unwrap();
    let a_id = a.status().await.unwrap().peer_id;
    let src = dir_a.path().join("files");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("one.bin"), vec![1u8; 50_000]).unwrap();
    std::fs::write(src.join("two.bin"), vec![2u8; 50_000]).unwrap();

    let mut ev = b.subscribe().await.unwrap();
    let id = a
        .send(b_id.to_string(), vec![src.clone()], None)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(Event::OfferReceived { transfer }) = ev.recv().await {
                if transfer.id == id {
                    return;
                }
            }
        }
    })
    .await
    .unwrap();

    a.pause(id).await.unwrap();
    b.accept(id, None, None).await.unwrap();
    let one = |file| Ranges::from_iter([file..file + 1]);
    b.transfers_set_priority(id, one(1), FilePriority::High)
        .await
        .unwrap();
    b.transfers_set_limit(id, Some(1_000_000)).await.unwrap();
    b.transfers_allow_metered(id, true).await.unwrap();
    let t = b.transfers_get(id).await.unwrap();
    assert_eq!(t.files[1].priority, FilePriority::High);
    assert_eq!(t.files[0].priority, FilePriority::Normal);
    assert_eq!(t.rate_limit, Some(1_000_000));
    assert!(t.allow_metered);
    // Only the receiver orders files; the sender is told why not.
    let err = a
        .transfers_set_priority(id, one(0), FilePriority::Low)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("being received"), "{err}");

    b.peers_update(PeersUpdateParams {
        peer: a_id,
        name: None,
        verified: None,
        auto_accept: None,
        dest_dir: None,
        limits: Some(RateLimits {
            upload: Some(64_000),
            download: None,
        }),
        asks: None,
    })
    .await
    .unwrap();
    let entry = b
        .peers_list()
        .await
        .unwrap()
        .into_iter()
        .find(|p| p.peer == Some(a_id))
        .unwrap();
    assert_eq!(entry.limits.upload, Some(64_000));

    // All there is to see of its files.
    let files = b.transfers_files(id, 1, 10).await.unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, "files/two.bin");
    let top = b.transfers_browse(id, String::new(), 0, 10).await.unwrap();
    assert_eq!((top.len(), top[0].files), (1, 2));
    let within = b.transfers_browse(id, "files".into(), 0, 1).await.unwrap();
    assert_eq!((within.len(), &within[0].name[..]), (1, "one.bin"));

    a.resume(id).await.unwrap();
    for _ in 0..500 {
        if b.transfers_get(id).await.unwrap().status == Status::Completed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(b.transfers_get(id).await.unwrap().status, Status::Completed);
    let st = b.status().await.unwrap();
    assert!(!st.metered);
    assert_eq!(st.limits, RateLimits::default());
}

/// A restarted daemon: a client that reconnects says it lost the daemon,
/// comes back on its own, and keeps receiving events without subscribing again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_reconnects_when_the_daemon_restarts() {
    let net = MemNetwork::new();
    let disc = MemDiscovery::default();
    let dir = tempfile::tempdir().unwrap();
    let endpoint = test_endpoint(dir.path(), "restart");
    let (_first, shut, srv, _) = serve_node(
        &net,
        &disc,
        "First",
        &dir.path().join("a"),
        endpoint.clone(),
    )
    .await;

    let cfg = IpcClientConfig {
        reconnect: true,
        ..Default::default()
    };
    let app = IpcBackend::connect_with_config(endpoint.clone(), cfg)
        .await
        .unwrap();
    let mut up = app
        .connection_state()
        .expect("a reconnecting client reports its connection");
    let mut events = app.subscribe().await.unwrap();
    assert_eq!(app.status().await.unwrap().name.as_deref(), Some("First"));

    shut.send(true).unwrap();
    srv.await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), up.wait_for(|u| !*u))
        .await
        .unwrap()
        .unwrap();

    let (second, shut2, srv2, _) =
        serve_node(&net, &disc, "Second", &dir.path().join("b"), endpoint).await;
    tokio::time::timeout(Duration::from_secs(10), up.wait_for(|u| *u))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(app.status().await.unwrap().name.as_deref(), Some("Second"));

    // Events from the new daemon reach the old subscription.
    let stranger = Identity::generate().peer_id();
    let trusts = serde_json::json!({ "peer": stranger, "verified": true });
    let trusts = serde_json::from_value(trusts).unwrap();
    second.peers_update(trusts).await.unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(Event::PeerUpdated { peer }) = events.recv().await {
                break peer;
            }
        }
    })
    .await
    .expect("events flow after the reconnect");
    assert_eq!(ev, stranger);
    assert!(
        second.connection_state().is_none(),
        "plain clients don't reconnect"
    );

    // For them it's the end.
    let mut events = second.subscribe().await.unwrap();
    shut2.send(true).unwrap();
    srv2.await.unwrap();
    let end = async { while events.recv().await.is_ok() {} };
    let end = tokio::time::timeout(Duration::from_secs(2), end).await;
    assert!(end.is_ok(), "they wait for more");
}
