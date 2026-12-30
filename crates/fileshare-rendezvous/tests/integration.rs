use axum::Router;
use fileshare_core::{
    cdc::How,
    crypto::PakeCode,
    discovery::{Discovery, PeerRecord},
    engine::{AcceptOptions, Event, Node, NodeBuilder, NodeConfig, SendOptions, Status},
    transport::{Address, Transport},
    Identity, Purpose,
};
use fileshare_rendezvous::{
    client::{ClientConfig, RendezvousClient},
    proto::{B64Bytes, ClientMsg, Limits, ServerMsg, MAX_TEXT_FRAME_BYTES},
    server::{axum_handler, Hub, HubConfig},
};
use futures::{SinkExt, StreamExt};
use serde_json::json;
use std::{
    future::Future,
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_tungstenite::{connect_async, tungstenite::Message, WebSocketStream};

struct ServerGuard {
    addr: SocketAddr,
    hub: Arc<Hub>,
    shut_tx: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl ServerGuard {
    async fn start(config: HubConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        Self::start_on_listener(listener, addr, config).await
    }

    async fn start_on_addr(addr: SocketAddr, config: HubConfig) -> Self {
        let listener = TcpListener::bind(addr).await.unwrap();
        Self::start_on_listener(listener, addr, config).await
    }

    async fn start_on_listener(listener: TcpListener, addr: SocketAddr, config: HubConfig) -> Self {
        let hub = Hub::new(Identity::generate(), config);
        let app = Router::new().route("/v2/ws", axum_handler(hub.clone()));
        let (shut_tx, shut_rx) = oneshot::channel::<()>();
        let hub_for_shut = hub.clone();
        let join = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = shut_rx.await;
                hub_for_shut.shutdown();
            })
            .await
            .unwrap();
        });
        Self {
            addr,
            hub,
            shut_tx: Some(shut_tx),
            join: Some(join),
        }
    }

    fn ws_url(&self) -> String {
        format!("ws://{}/v2/ws", self.addr)
    }

    async fn stop(mut self) {
        self.hub.shutdown();
        if let Some(tx) = self.shut_tx.take() {
            let _ = tx.send(());
        }
        if let Some(j) = self.join.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), j).await;
        }
    }
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        self.hub.shutdown();
        if let Some(tx) = self.shut_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn make_relay_only_node(
    ws_url: &str,
    dir: &TempDir,
    chunk_size: u32,
) -> (Node, RendezvousClient) {
    let id = Identity::generate();
    let mut cfg = ClientConfig::new(ws_url);
    cfg.reconnect_base = Duration::from_millis(80);
    cfg.reconnect_max = Duration::from_millis(400);
    let client = RendezvousClient::connect_with_config(cfg, id.clone())
        .await
        .unwrap();
    let arc_client = Arc::new(client.clone());

    let mut ncfg = NodeConfig::new(dir.path().join("state"), dir.path().join("dl"));
    ncfg.cut = How::Each(chunk_size);
    ncfg.reconnect_base = Duration::from_millis(100);
    ncfg.reconnect_max = Duration::from_millis(500);
    ncfg.tick = Duration::from_millis(80);
    ncfg.flush_every = 64 << 10;

    let node = NodeBuilder::new(id, ncfg)
        .transport(arc_client.clone())
        .discovery(arc_client)
        .start()
        .await
        .unwrap();

    (node, client)
}

#[tokio::test]
async fn e2e_file_transfer_only_via_rendezvous_and_relay() {
    let srv = ServerGuard::start(HubConfig::default()).await;
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();

    let (node_a, client_a) = make_relay_only_node(&srv.ws_url(), &dir_a, 16 * 1024).await;
    let (node_b, client_b) = make_relay_only_node(&srv.ws_url(), &dir_b, 16 * 1024).await;

    // Only rendezvous discovery & relay+ws addresses exist.
    assert!(node_b
        .listen_addresses()
        .iter()
        .all(|a| a.scheme() == "relay+ws"));
    node_b.announce().await;

    // Create a test payload spanning multiple chunks.
    let src_path = dir_a.path().join("payload.bin");
    let payload: Vec<u8> = (0..(150 * 1024u32)).map(|i| (i % 251) as u8).collect();
    std::fs::write(&src_path, &payload).unwrap();

    let mut rx_b = node_b.subscribe();
    let tid = node_a
        .send(node_b.peer_id(), vec![src_path], SendOptions::default())
        .await
        .unwrap();

    // Receiver waits for offer and accepts it.
    let offer = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match rx_b.recv().await.unwrap() {
                Event::OfferReceived { transfer } if transfer.id == tid => break transfer,
                _ => {}
            }
        }
    })
    .await
    .unwrap();

    assert!(offer.paths.iter().all(|p| p.relayed));
    node_b.accept(tid, AcceptOptions::default()).unwrap();

    // Wait for completion on receiver.
    let completed = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match rx_b.recv().await.unwrap() {
                Event::TransferUpdated { transfer }
                    if transfer.id == tid && transfer.status == Status::Completed =>
                {
                    break transfer
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap();

    let dest = completed.files[0].destination.as_ref().unwrap();
    assert_eq!(std::fs::read(dest).unwrap(), payload);
    assert!(completed.paths.iter().any(|p| p.relayed));

    node_a.shutdown();
    node_b.shutdown();
    client_a.shutdown();
    client_b.shutdown();
    srv.stop().await;
}

#[tokio::test]
async fn auth_rejection_bad_sig_and_wrong_peer_publish() {
    let srv = ServerGuard::start(HubConfig::default()).await;

    // 1. Bad signature during auth must fail and close connection.
    let (mut ws, _) = connect_async(srv.ws_url()).await.unwrap();
    let challenge = match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => ServerMsg::decode_json(&t, MAX_TEXT_FRAME_BYTES).unwrap(),
        other => panic!("unexpected frame: {other:?}"),
    };
    let (nonce, server) = match challenge {
        ServerMsg::Challenge { nonce, server, .. } => (nonce.0, server),
        other => panic!("expected challenge, got {other:?}"),
    };
    let claimed_id = Identity::generate();
    let wrong_signer = Identity::generate();
    let bad_sig = wrong_signer.sign(Purpose::LoginByKey, &[&nonce, &server.0]);
    let auth_msg = ClientMsg::Auth {
        peer: claimed_id.peer_id(),
        sig: B64Bytes(bad_sig.to_vec()),
        passes: Vec::new(),
    }
    .encode_json()
    .unwrap();
    ws.send(Message::Text(auth_msg.into())).await.unwrap();

    let resp = match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => ServerMsg::decode_json(&t, MAX_TEXT_FRAME_BYTES).unwrap(),
        other => panic!("unexpected frame: {other:?}"),
    };
    assert!(matches!(resp, ServerMsg::Error { ref code, .. } if code == "auth_failed"));
    // Server closes connection afterward.
    let closed = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .unwrap();
    assert!(matches!(
        closed,
        None | Some(Ok(Message::Close(_))) | Some(Err(_))
    ));

    // 2. Authenticated peer A cannot publish a valid record belonging to peer B.
    let id_a = Identity::generate();
    let id_b = Identity::generate();
    let client_a = RendezvousClient::connect(srv.ws_url(), id_a.clone())
        .await
        .unwrap();
    let rec_b = PeerRecord {
        peer: id_b.peer_id(),
        seq: 100,
        expires_at: u64::MAX / 2,
        name: Some("spoofed".into()),
        handle: None,
        addresses: vec![],
    }
    .sign(&id_b)
    .unwrap();

    client_a.publish(&rec_b).await.unwrap();
    // Give server a moment to reject the publish, then check lookup(B) is empty.
    tokio::time::sleep(Duration::from_millis(80)).await;
    let found = client_a.lookup(&id_b.peer_id()).await.unwrap();
    assert!(
        found.is_empty(),
        "server must not store record for another peer"
    );

    client_a.shutdown();
    srv.stop().await;
}

#[tokio::test]
async fn record_signature_enforcement() {
    let srv = ServerGuard::start(HubConfig::default()).await;
    let id_a = Identity::generate();
    let client_a = RendezvousClient::connect(srv.ws_url(), id_a.clone())
        .await
        .unwrap();

    // Tampered signature must be rejected.
    let mut rec = PeerRecord {
        peer: id_a.peer_id(),
        seq: 1,
        expires_at: u64::MAX / 2,
        name: Some("alice".into()),
        handle: None,
        addresses: vec![Address::new("tcp://127.0.0.1:9000").unwrap()],
    }
    .sign(&id_a)
    .unwrap();
    rec.sig[0] ^= 0xff;
    client_a.publish(&rec).await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(client_a.lookup(&id_a.peer_id()).await.unwrap().is_empty());

    // What it says of itself counts, even if its clock is years behind.
    let behind = PeerRecord {
        peer: id_a.peer_id(),
        seq: 2,
        expires_at: 1,
        name: None,
        handle: None,
        addresses: vec![],
    }
    .sign(&id_a)
    .unwrap();
    client_a.publish(&behind).await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    let looked_up = client_a.lookup(&id_a.peer_id()).await.unwrap();
    assert_eq!(looked_up, [behind]);

    // What it says last counts, also after its clock went back.
    let valid = PeerRecord {
        peer: id_a.peer_id(),
        seq: 1,
        expires_at: u64::MAX / 2,
        name: Some("alice".into()),
        handle: None,
        addresses: vec![client_a.relay_address()],
    }
    .sign(&id_a)
    .unwrap();
    client_a.publish(&valid).await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    let looked_up = client_a.lookup(&id_a.peer_id()).await.unwrap();
    assert_eq!(looked_up.len(), 1);
    assert_eq!(looked_up[0], valid);

    client_a.shutdown();
    srv.stop().await;
}

#[tokio::test]
async fn nameplate_pairing_via_node_create_code_and_pair_with_code() {
    let srv = ServerGuard::start(HubConfig::default()).await;
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();

    let (node_a, client_a) = make_relay_only_node(&srv.ws_url(), &dir_a, 16 * 1024).await;
    let (node_b, client_b) = make_relay_only_node(&srv.ws_url(), &dir_b, 16 * 1024).await;

    // Receiver creates a PAKE code; no hint addresses are given to the sender!
    let code = node_b.create_code(Duration::from_secs(60)).await.unwrap();

    // Wrong secret word must fail PAKE.
    let wrong_code = PakeCode {
        nameplate: code.nameplate.clone(),
        secret: format!("{}-wrong", code.secret),
    };
    assert!(node_a.pair_with_code(&wrong_code, &[]).await.is_err());

    // Correct code pairs via rendezvous nameplate lookup + relay + SPAKE2!
    let paired = node_a.pair_with_code(&code, &[]).await.unwrap();
    assert_eq!(paired, node_b.peer_id());
    assert!(node_a.is_connected(&node_b.peer_id()));

    // A used code is withdrawn from the server: nobody else can find it.
    let mut gone = false;
    for _ in 0..50 {
        if client_a
            .lookup_nameplate(&code.nameplate)
            .await
            .unwrap()
            .is_empty()
        {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(gone, "used code still listed on the server");

    // Also verify server-allocated nameplate API directly.
    let allocated = client_b.claim_nameplate().await.unwrap();
    assert_eq!(allocated.len(), 6);
    assert!(allocated.chars().all(|c| c.is_ascii_digit()));
    let recs = client_a.lookup_nameplate(&allocated).await.unwrap();
    assert_eq!(recs.len(), 1);
    client_b.release_nameplate(&allocated).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(client_a
        .lookup_nameplate(&allocated)
        .await
        .unwrap()
        .is_empty());

    node_a.shutdown();
    node_b.shutdown();
    client_a.shutdown();
    client_b.shutdown();
    srv.stop().await;
}

#[tokio::test]
async fn sweeping_codes_is_rate_limited_per_address() {
    let cfg = HubConfig {
        nameplate_misses_per_ip: 5,
        ..HubConfig::default()
    };
    let srv = ServerGuard::start(cfg).await;
    let (id_a, id_b) = (Identity::generate(), Identity::generate());
    let holder = RendezvousClient::connect(srv.ws_url(), id_b.clone())
        .await
        .unwrap();
    let rec = PeerRecord {
        peer: id_b.peer_id(),
        seq: 1,
        expires_at: u64::MAX / 2,
        name: None,
        handle: None,
        addresses: vec![holder.relay_address()],
    }
    .sign(&id_b)
    .unwrap();
    holder.publish(&rec).await.unwrap();
    let real = holder.claim_nameplate().await.unwrap();

    let sweeper = RendezvousClient::connect(srv.ws_url(), id_a.clone())
        .await
        .unwrap();
    // Finding a code doesn't count against the limit.
    for _ in 0..10 {
        assert_eq!(sweeper.lookup_nameplate(&real).await.unwrap().len(), 1);
    }
    let miss = |i: u32| format!("{:06}", (real.parse::<u32>().unwrap() + 1 + i) % 1_000_000);
    for i in 0..5 {
        assert!(sweeper.lookup_nameplate(&miss(i)).await.unwrap().is_empty());
    }
    // Over the limit: refused, even for the real code, from this address.
    assert!(sweeper.lookup_nameplate(&miss(5)).await.is_err());
    assert!(sweeper.lookup_nameplate(&real).await.is_err());
    // A new connection from the same address doesn't reset it.
    let again = RendezvousClient::connect(srv.ws_url(), Identity::generate())
        .await
        .unwrap();
    assert!(again.lookup_nameplate(&real).await.is_err());

    sweeper.shutdown();
    again.shutdown();
    holder.shutdown();
    srv.stop().await;
}

#[tokio::test]
async fn claiming_nameplates_cannot_bypass_sweep_limit() {
    async fn send_msg(
        ws: &mut WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
        msg: ClientMsg,
    ) {
        ws.send(Message::Text(msg.encode_json().unwrap().into()))
            .await
            .unwrap();
    }
    async fn recv_msg(
        ws: &mut WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    ) -> ServerMsg {
        match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => ServerMsg::decode_json(&t, MAX_TEXT_FRAME_BYTES).unwrap(),
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    let cfg = HubConfig {
        nameplate_misses_per_ip: 5,
        max_nameplates_per_conn: 2,
        ..HubConfig::default()
    };
    let srv = ServerGuard::start(cfg).await;
    let id_b = Identity::generate();
    let holder = RendezvousClient::connect(srv.ws_url(), id_b.clone())
        .await
        .unwrap();
    let rec_b = PeerRecord {
        peer: id_b.peer_id(),
        seq: 1,
        expires_at: u64::MAX / 2,
        name: None,
        handle: None,
        addresses: vec![holder.relay_address()],
    }
    .sign(&id_b)
    .unwrap();
    holder.publish(&rec_b).await.unwrap();
    let real = holder.claim_nameplate().await.unwrap();

    // 1. At max_nameplates_per_conn, claiming another peer's nameplate must
    // fail with nameplate_limit (not nameplate_taken), leaking nothing.
    let id_a = Identity::generate();
    let (mut ws, _) = connect_async(srv.ws_url()).await.unwrap();
    let (nonce, server) = match recv_msg(&mut ws).await {
        ServerMsg::Challenge { nonce, server, .. } => (nonce.0, server),
        other => panic!("expected challenge, got {other:?}"),
    };
    let sig = id_a.sign(Purpose::LoginByKey, &[&nonce, &server.0]);
    send_msg(
        &mut ws,
        ClientMsg::Auth {
            peer: id_a.peer_id(),
            sig: B64Bytes(sig.to_vec()),
            passes: Vec::new(),
        },
    )
    .await;
    let _welcome = recv_msg(&mut ws).await;

    let mut held = Vec::new();
    for id in 1..=2u64 {
        send_msg(
            &mut ws,
            ClientMsg::ClaimNameplate {
                id,
                nameplate: None,
            },
        )
        .await;
        match recv_msg(&mut ws).await {
            ServerMsg::Nameplate { nameplate, .. } => held.push(nameplate),
            other => panic!("expected nameplate, got {other:?}"),
        }
    }

    send_msg(
        &mut ws,
        ClientMsg::ClaimNameplate {
            id: 3,
            nameplate: Some(real.clone()),
        },
    )
    .await;
    match recv_msg(&mut ws).await {
        ServerMsg::Error { code, .. } => assert_eq!(code, "nameplate_limit"),
        other => panic!("expected nameplate_limit error, got {other:?}"),
    }

    // Release one slot, then sweep via ClaimNameplate(Some) + ReleaseNameplate.
    send_msg(
        &mut ws,
        ClientMsg::ReleaseNameplate {
            nameplate: held.pop().unwrap(),
        },
    )
    .await;
    let probe = |i: u32| format!("{:06}", (real.parse::<u32>().unwrap() + 1 + i) % 1_000_000);
    let mut hit_limit = false;
    for i in 0..16u32 {
        let np = probe(i);
        send_msg(
            &mut ws,
            ClientMsg::ClaimNameplate {
                id: 10 + u64::from(i),
                nameplate: Some(np.clone()),
            },
        )
        .await;
        match recv_msg(&mut ws).await {
            ServerMsg::Nameplate { .. } => {
                send_msg(&mut ws, ClientMsg::ReleaseNameplate { nameplate: np }).await;
            }
            ServerMsg::Error { code, .. } if code == "rate_limited" => {
                hit_limit = true;
                break;
            }
            other => panic!("unexpected response on probe {i}: {other:?}"),
        }
    }
    assert!(hit_limit, "claim+release sweep was not rate limited");

    // Once rate-limited, even looking up the real nameplate is refused.
    send_msg(
        &mut ws,
        ClientMsg::LookupNameplate {
            id: 99,
            nameplate: real.clone(),
        },
    )
    .await;
    match recv_msg(&mut ws).await {
        ServerMsg::Error { code, .. } => assert_eq!(code, "rate_limited"),
        other => panic!("expected rate_limited lookup, got {other:?}"),
    }

    drop(ws);
    holder.shutdown();
    srv.stop().await;

    // 2. Normal usage: creating server-allocated codes and reconnecting with
    // explicit nameplates stays under nameplate_misses_per_ip.
    let cfg = HubConfig {
        nameplate_misses_per_ip: 5,
        ..HubConfig::default()
    };
    let srv = ServerGuard::start(cfg).await;
    let id_c = Identity::generate();
    let normal = RendezvousClient::connect(srv.ws_url(), id_c.clone())
        .await
        .unwrap();
    let rec_c = PeerRecord {
        peer: id_c.peer_id(),
        seq: 1,
        expires_at: u64::MAX / 2,
        name: None,
        handle: None,
        addresses: vec![normal.relay_address()],
    }
    .sign(&id_c)
    .unwrap();
    normal.publish(&rec_c).await.unwrap();
    for _ in 0..8 {
        let np = normal.claim_nameplate().await.unwrap();
        normal.release_nameplate(&np).await.unwrap();
    }
    let mine = normal.claim_nameplate().await.unwrap();
    normal.shutdown();
    for i in 0..8 {
        let re = RendezvousClient::connect(srv.ws_url(), id_c.clone())
            .await
            .unwrap();
        re.publish_nameplate(&mine, &rec_c).await.unwrap();
        re.publish_nameplate(&format!("90000{i}"), &rec_c)
            .await
            .unwrap();
        re.shutdown();
    }
    srv.stop().await;
}

#[tokio::test]
async fn rejected_nameplate_is_not_reclaimed_and_release_works_across_sessions() {
    let srv = ServerGuard::start(HubConfig::default()).await;
    let make_rec = |id: &Identity, client: &RendezvousClient| {
        PeerRecord {
            peer: id.peer_id(),
            seq: 1,
            expires_at: u64::MAX / 2,
            name: None,
            handle: None,
            addresses: vec![client.relay_address()],
        }
        .sign(id)
        .unwrap()
    };
    async fn wait_lookup(client: &RendezvousClient, np: &str, expect_present: bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let present = !client.lookup_nameplate(np).await.unwrap().is_empty();
            if present == expect_present {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "nameplate {np} expected present={expect_present}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    // 1. Releasing a nameplate from a newer connection of the same peer while
    // the older connection is still open must remove it on the server.
    let id_owner = Identity::generate();
    let conn1 = RendezvousClient::connect(srv.ws_url(), id_owner.clone())
        .await
        .unwrap();
    let conn2 = RendezvousClient::connect(srv.ws_url(), id_owner.clone())
        .await
        .unwrap();
    conn1.publish(&make_rec(&id_owner, &conn1)).await.unwrap();
    let np = conn1.claim_nameplate().await.unwrap();
    assert_eq!(conn2.lookup_nameplate(&np).await.unwrap().len(), 1);
    conn2.release_nameplate(&np).await.unwrap();
    wait_lookup(&conn2, &np, false).await;

    // 2. A rejected publish_nameplate (nameplate_taken) must not stay in
    // active_nameplates and get re-claimed on reconnect.
    let taken = conn1.claim_nameplate().await.unwrap();
    let way = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v2/ws", way.local_addr().unwrap());
    let hub = srv.addr;
    let (cut_tx, mut cut_rx) = tokio::sync::watch::channel(false);
    let (reconn_tx, reconn_rx) = oneshot::channel::<()>();
    let proxy = tokio::spawn(async move {
        let (mut first, _) = way.accept().await.unwrap();
        let mut to = TcpStream::connect(hub).await.unwrap();
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut first, &mut to) => {}
            _ = cut_rx.changed() => {}
        }
        drop(first);
        drop(to);
        if let Ok((mut second, _)) = way.accept().await {
            if let Ok(mut to) = TcpStream::connect(hub).await {
                let _ = reconn_tx.send(());
                let _ = tokio::io::copy_bidirectional(&mut second, &mut to).await;
            }
        }
    });

    let id_other = Identity::generate();
    let mut cfg = ClientConfig::new(url);
    cfg.reconnect_base = Duration::from_millis(20);
    cfg.reconnect_max = Duration::from_millis(50);
    let other = RendezvousClient::start(cfg, id_other.clone()).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !other.is_connected() {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let rec_other = make_rec(&id_other, &other);
    // Keep one valid nameplate so we can observe when reconnect re-claiming has run.
    let sentinel = other.claim_nameplate().await.unwrap();
    other.publish(&rec_other).await.unwrap();
    assert!(
        other.publish_nameplate(&taken, &rec_other).await.is_err(),
        "claiming another peer's nameplate must fail"
    );
    // Original holder releases `taken`, then `other` reconnects.
    conn1.release_nameplate(&taken).await.unwrap();
    wait_lookup(&conn1, &taken, false).await;
    cut_tx.send_replace(true);
    tokio::time::timeout(Duration::from_secs(3), reconn_rx)
        .await
        .expect("other reconnected through proxy")
        .unwrap();
    wait_lookup(&conn1, &sentinel, true).await;
    // One extra roundtrip on `other` confirms session tasks are caught up.
    let _ = other.lookup_nameplate(&sentinel).await.unwrap();
    assert!(
        conn1.lookup_nameplate(&taken).await.unwrap().is_empty(),
        "rejected nameplate was re-claimed on reconnect"
    );

    proxy.abort();
    other.shutdown();
    conn1.shutdown();
    conn2.shutdown();
    srv.stop().await;
}

#[tokio::test]
async fn relay_limits_channels_and_bandwidth() {
    let cfg = HubConfig {
        limits: Limits {
            relay_max_channels: 2,
            relay_bytes_per_sec: 16 * 1024, // 16 KiB/s
            ..Limits::default()
        },
        ..Default::default()
    };
    let srv = ServerGuard::start(cfg).await;

    let id_a = Identity::generate();
    let id_b = Identity::generate();
    let client_a = RendezvousClient::connect(srv.ws_url(), id_a.clone())
        .await
        .unwrap();
    let client_b = RendezvousClient::connect(srv.ws_url(), id_b.clone())
        .await
        .unwrap();

    let mut listener_b = client_b.listen().await.unwrap();
    let addr_b = client_b.relay_address();

    // Channel limit: 2 allowed, 3rd rejected.
    let mut link1 = client_a.dial(&addr_b).await.unwrap();
    let mut in1 = listener_b.accept().await.unwrap();
    let link2 = client_a.dial(&addr_b).await.unwrap();
    let _in2 = listener_b.accept().await.unwrap();

    assert!(
        client_a.dial(&addr_b).await.is_err(),
        "3rd channel should exceed relay_max_channels=2"
    );

    // Bandwidth limit: 64 KiB at 16 KiB/s with 16 KiB initial burst should take >= ~2.5s.
    let payload = vec![0x5a_u8; 64 * 1024];
    let expected = payload.clone();
    let start = tokio::time::Instant::now();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        in1.io.read_exact(&mut buf).await.unwrap();
        buf
    });
    link1.io.write_all(&payload).await.unwrap();
    link1.io.flush().await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(10), reader)
        .await
        .unwrap()
        .unwrap();
    let elapsed = start.elapsed();
    assert_eq!(got, expected);
    assert!(
        elapsed >= Duration::from_millis(2000),
        "expected token bucket throttling >= 2s, got {elapsed:?}"
    );

    drop(link2);
    drop(link1);
    client_a.shutdown();
    client_b.shutdown();
    srv.stop().await;
}

#[tokio::test]
async fn server_restart_mid_transfer_resumes() {
    let mut cfg = HubConfig::default();
    cfg.limits.relay_bytes_per_sec = 96 * 1024; // 96 KiB/s so ~384 KiB takes ~3-4s
    let srv = ServerGuard::start(cfg.clone()).await;
    let addr = srv.addr;
    let ws_url = srv.ws_url();

    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let (node_a, client_a) = make_relay_only_node(&ws_url, &dir_a, 4 * 1024).await;
    let (node_b, client_b) = make_relay_only_node(&ws_url, &dir_b, 4 * 1024).await;

    node_b.announce().await;

    let src_path = dir_a.path().join("resume.bin");
    let payload: Vec<u8> = (0..(384 * 1024u32)).map(|i| (i * 7 % 251) as u8).collect();
    std::fs::write(&src_path, &payload).unwrap();

    let mut rx_b = node_b.subscribe();
    let tid = node_a
        .send(node_b.peer_id(), vec![src_path], SendOptions::default())
        .await
        .unwrap();

    // Accept offer.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match rx_b.recv().await.unwrap() {
                Event::OfferReceived { transfer } if transfer.id == tid => break,
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    node_b.accept(tid, AcceptOptions::default()).unwrap();

    // Wait until some partial progress has arrived, then kill the server mid-transfer.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match rx_b.recv().await.unwrap() {
                Event::Progress {
                    id,
                    bytes_done,
                    bytes_total,
                } if id == tid && bytes_done > 0 && bytes_done < bytes_total => break,
                _ => {}
            }
        }
    })
    .await
    .unwrap();

    srv.stop().await;
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Restart a brand-new Hub on the exact same port!
    let srv2 = ServerGuard::start_on_addr(addr, cfg).await;

    let completed = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match rx_b.recv().await.unwrap() {
                Event::TransferUpdated { transfer }
                    if transfer.id == tid && transfer.status == Status::Completed =>
                {
                    break transfer
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap();

    let dest = completed.files[0].destination.as_ref().unwrap();
    assert_eq!(std::fs::read(dest).unwrap(), payload);

    node_a.shutdown();
    node_b.shutdown();
    client_a.shutdown();
    client_b.shutdown();
    srv2.stop().await;
}

#[tokio::test]
async fn signalling_delivers_to_all_peer_connections_and_enforces_size() {
    let mut cfg = HubConfig::default();
    cfg.limits.max_signal_bytes = 256;
    let srv = ServerGuard::start(cfg).await;

    let id_a = Identity::generate();
    let id_b = Identity::generate();

    let client_a = RendezvousClient::connect(srv.ws_url(), id_a.clone())
        .await
        .unwrap();
    let client_b1 = RendezvousClient::connect(srv.ws_url(), id_b.clone())
        .await
        .unwrap();
    let client_b2 = RendezvousClient::connect(srv.ws_url(), id_b.clone())
        .await
        .unwrap();

    let mut sigs1 = client_b1.signals();
    let mut sigs2 = client_b2.signals();

    let payload = serde_json::json!({"sdp": "offer-123"});
    client_a
        .send_signal(id_b.peer_id(), payload.clone())
        .await
        .unwrap();

    let r1 = tokio::time::timeout(Duration::from_secs(3), sigs1.recv())
        .await
        .unwrap()
        .unwrap();
    let r2 = tokio::time::timeout(Duration::from_secs(3), sigs2.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r1, (id_a.peer_id(), payload.clone()));
    assert_eq!(r2, (id_a.peer_id(), payload));

    // Oversized signal rejected client-side and server-side.
    let huge = serde_json::json!({"blob": "x".repeat(512)});
    assert!(client_a.send_signal(id_b.peer_id(), huge).await.is_err());

    client_a.shutdown();
    client_b1.shutdown();
    client_b2.shutdown();
    srv.stop().await;
}

#[tokio::test]
async fn relay_stream_eof_on_shutdown_and_transport_agnostic_hub() {
    let srv = ServerGuard::start(HubConfig::default()).await;
    let id_a = Identity::generate();
    let id_b = Identity::generate();
    let client_a = RendezvousClient::connect(srv.ws_url(), id_a.clone())
        .await
        .unwrap();
    let client_b = RendezvousClient::connect(srv.ws_url(), id_b.clone())
        .await
        .unwrap();

    let mut listener_b = client_b.listen().await.unwrap();
    let mut link_a = client_a.dial(&client_b.relay_address()).await.unwrap();
    let mut link_b = listener_b.accept().await.unwrap();
    assert!(link_a.info.relayed);
    assert!(link_b.info.relayed);

    let msg = b"hello through relay";
    link_a.io.write_all(msg).await.unwrap();
    link_a.io.shutdown().await.unwrap();

    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), link_b.io.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, msg);

    client_a.shutdown();
    client_b.shutdown();
    srv.stop().await;
}

/// One whose disk is busy for a while slows the other down. That's all: it
/// gets everything, and stays connected.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_device_gets_everything() {
    let srv = ServerGuard::start(HubConfig::default()).await;
    let mut clients = Vec::new();
    for _ in 0..2 {
        let mut cfg = ClientConfig::new(srv.ws_url());
        // It asks whether the server is still there while it can't listen.
        cfg.request_timeout = Duration::from_millis(1500);
        let client = RendezvousClient::connect_with_config(cfg, Identity::generate());
        clients.push(client.await.unwrap());
    }
    let mut listener = clients[1].listen().await.unwrap();
    let there = clients[1].relay_address();
    let mut from = clients[0].dial(&there).await.unwrap();
    let mut to = listener.accept().await.unwrap();

    // Far more than what fits in between.
    let all: Vec<u8> = (0..24usize << 20).map(|i| (i / 1000) as u8).collect();
    let sent = all.clone();
    let sends = tokio::spawn(async move {
        from.io.write_all(&sent).await.unwrap();
        from.io.shutdown().await.unwrap();
        from
    });
    let mut got = vec![0; 1 << 20];
    to.io.read_exact(&mut got).await.unwrap();
    tokio::time::sleep(Duration::from_secs(4)).await;
    to.io.read_to_end(&mut got).await.unwrap();
    assert!(got == all, "{} of {} bytes came", got.len(), all.len());
    sends.await.unwrap();
}

/// A server that lets everyone in, and from then on does what the test says.
async fn odd_server<F: Future<Output = ()> + Send>(
    then: impl Fn(WebSocketStream<TcpStream>) -> F + Send + 'static,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v2/ws", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let key = Identity::generate().peer_id();
        while let Ok((tcp, _)) = listener.accept().await {
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let hello = ServerMsg::Challenge {
                nonce: B64Bytes(vec![0; 32]),
                server: key,
                limits: Limits::default(),
                login: 0,
            };
            say(&mut ws, hello).await;
            ws.next().await.unwrap().unwrap();
            let (observed, turn) = (String::new(), Vec::new());
            say(&mut ws, ServerMsg::Welcome { observed, turn }).await;
            then(ws).await;
        }
    });
    url
}

async fn say(ws: &mut WebSocketStream<TcpStream>, msg: ServerMsg) {
    let msg = Message::Text(msg.encode_json().unwrap().into());
    ws.send(msg).await.unwrap();
}

/// A server that throws everyone out again gets its rest.
#[tokio::test]
async fn an_unfriendly_server_is_left_alone() {
    let times = Arc::new(AtomicUsize::new(0));
    let count = times.clone();
    let url = odd_server(move |ws| {
        count.fetch_add(1, Ordering::Relaxed);
        async move { drop(ws) }
    });
    let mut cfg = ClientConfig::new(url.await);
    cfg.reconnect_base = Duration::from_millis(10);
    cfg.reconnect_max = Duration::from_millis(800);
    let client = RendezvousClient::start(cfg, Identity::generate()).unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let times = times.load(Ordering::Relaxed);
    assert!((5..15).contains(&times), "{times} times");
    client.shutdown();
}

/// Nothing waits forever for a server that's there, but takes nothing.
#[tokio::test]
async fn a_server_that_does_not_listen() {
    let url = odd_server(|ws| async move {
        std::future::pending::<()>().await;
        drop(ws);
    });
    let mut cfg = ClientConfig::new(url.await);
    cfg.request_timeout = Duration::from_millis(500);
    let client = RendezvousClient::connect_with_config(cfg, Identity::generate());
    let client = client.await.unwrap();
    let to = Identity::generate().peer_id();
    let limit = Duration::from_secs(20);
    let full = tokio::time::timeout(limit, async {
        let long = json!("x".repeat(60_000));
        while client.send_signal(to, long.clone()).await.is_ok() {}
    });
    full.await.expect("it says that it can't");
    let asked = tokio::time::timeout(limit, client.lookup(&to)).await;
    assert!(asked.expect("nor does this wait").is_err());

    // Neither does what comes after the end.
    client.shutdown();
    let brief = Duration::from_millis(100);
    let there = client.relay_address();
    let dialled = tokio::time::timeout(brief, client.dial(&there)).await;
    assert!(dialled.expect("it's over").is_err());
}

/// A connection that nobody has any more, nor a link through it, is over: also
/// if whoever made it stopped waiting for something.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn what_nobody_has_ends() {
    let (open, count) = tokio::sync::watch::channel(0);
    let open = Arc::new(open);
    let url = odd_server(move |mut ws| {
        let open = open.clone();
        open.send_modify(|n| *n += 1);
        // It takes everything, and answers nothing.
        async move {
            tokio::spawn(async move {
                while let Some(Ok(_)) = ws.next().await {}
                open.send_modify(|n| *n -= 1);
            });
        }
    });
    let url = url.await;
    let are = |n: usize| {
        let mut count = count.clone();
        async move {
            let limit = Duration::from_secs(3);
            let there = tokio::time::timeout(limit, count.wait_for(|open| *open == n));
            there.await.expect("how many there are").unwrap();
        }
    };
    let cfg = ClientConfig::new(&url);
    let client = RendezvousClient::start(cfg.clone(), Identity::generate()).unwrap();
    let mut listener = client.listen().await.unwrap();
    are(1).await;
    drop(client);
    are(0).await;
    assert!(listener.accept().await.is_err());

    let pool = fileshare_rendezvous::pool::RelayPool::new(Identity::generate(), cfg);
    let relay = url.strip_suffix("/v2/ws").unwrap();
    let to = Address::new(format!("relay+{relay}/{}", Identity::generate().peer_id())).unwrap();
    let lo = fileshare_core::interface::Interface {
        name: "lo".into(),
        index: None,
        ips: vec![[127, 0, 0, 1].into()],
        metered: false,
    };
    tokio::select! {
        link = pool.dial_from(&to, &lo) => panic!("{link:?}"),
        _ = are(1) => {}
    }
    are(0).await;
}

/// The server numbers the channels it opens anew on every connection. What's
/// left of one doesn't take the other's with it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_channel_ends_only_itself() {
    let (next, wait) = tokio::sync::watch::channel(());
    let url = odd_server(move |mut ws| {
        let mut wait = wait.clone();
        async move {
            wait.mark_unchanged();
            let from = Identity::generate().peer_id();
            say(&mut ws, ServerMsg::RelayIncoming { from, chan: 2 }).await;
            wait.changed().await.unwrap();
            let frame = [&2u32.to_be_bytes()[..], b"hello"].concat();
            ws.send(Message::Binary(frame.into())).await.ok();
            wait.changed().await.ok();
        }
    });
    let mut cfg = ClientConfig::new(url.await);
    cfg.interface = Some(fileshare_core::interface::Interface {
        name: "lo".into(),
        index: None,
        ips: vec![[127, 0, 0, 1].into()],
        metered: false,
    });
    let client = RendezvousClient::start(cfg, Identity::generate()).unwrap();
    let mut listener = client.listen().await.unwrap();
    let old = listener.accept().await.unwrap();
    next.send_replace(());
    tokio::time::sleep(Duration::from_millis(50)).await;
    next.send_replace(());
    let mut new = listener.accept().await.unwrap();
    drop(old);
    tokio::time::sleep(Duration::from_millis(50)).await;
    next.send_replace(());
    let mut got = [0; 5];
    new.io.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"hello");
}

/// Whoever opened a channel hears that it was taken before anything comes over it: what comes
/// sooner is lost at the relay.
#[tokio::test]
async fn a_channel_is_taken_before_it_is_used() {
    let (next, wait) = tokio::sync::watch::channel(());
    let url = odd_server(move |mut ws| {
        let mut wait = wait.clone();
        async move {
            wait.mark_unchanged();
            wait.changed().await.unwrap();
            let from = Identity::generate().peer_id();
            say(&mut ws, ServerMsg::RelayIncoming { from, chan: 2 }).await;
            wait.changed().await.ok();
        }
    });
    let mut cfg = ClientConfig::new(url.await);
    cfg.request_timeout = Duration::from_millis(300);
    let client = RendezvousClient::connect_with_config(cfg, Identity::generate());
    let client = client.await.unwrap();
    let mut listener = client.listen().await.unwrap();
    // The server takes nothing, so there's no room to say that it's taken.
    let to = Identity::generate().peer_id();
    let long = json!("x".repeat(16_000));
    while client.send_signal(to, long.clone()).await.is_ok() {}
    next.send_replace(());
    let link = tokio::time::timeout(Duration::from_secs(1), listener.accept()).await;
    assert!(link.is_err(), "it can be used, and the relay doesn't know");
}

/// A daemon may start while the server is unreachable: `start` must not
/// fail and must connect, publish and serve lookups once the server is up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn start_while_server_offline_then_connects() {
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let id = Identity::generate();
    let mut cfg = ClientConfig::new(format!("ws://{addr}/v2/ws"));
    cfg.reconnect_base = Duration::from_millis(50);
    cfg.reconnect_max = Duration::from_millis(200);
    let client = RendezvousClient::start(cfg, id.clone()).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let server = ServerGuard::start_on_addr(addr, HubConfig::default()).await;
    let rec = PeerRecord {
        peer: id.peer_id(),
        seq: 1,
        expires_at: fileshare_core::store::now_secs() + 600,
        name: Some("late".into()),
        handle: None,
        addresses: vec![client.relay_address()],
    }
    .sign(&id)
    .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if client.publish(&rec).await.is_ok() {
            if let Ok(found) = client.lookup(&id.peer_id()).await {
                if !found.is_empty() {
                    break;
                }
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "client never connected"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Server-allocated nameplate through the Discovery trait.
    let np = Discovery::claim_nameplate(&client, &rec).await.unwrap();
    assert!(!np.is_empty());
    client.shutdown();
    server.stop().await;
}

/// Whatever it's doing when it's shut down: nothing is left of it after that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn it_ends_while_it_connects() {
    let server = ServerGuard::start(HubConfig::default()).await;
    let mut all = Vec::new();
    for n in 0..200 {
        let cfg = ClientConfig::new(server.ws_url());
        let client = RendezvousClient::start(cfg, Identity::generate()).unwrap();
        tokio::time::sleep(Duration::from_micros(25 * n)).await;
        client.shutdown();
        all.push(client);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(all.iter().filter(|c| c.is_connected()).count(), 0);
    server.stop().await;
}

/// A scanned code opens the app or wakes the phone, so it's asked for before
/// there's a connection, or over one that died while nobody looked.
#[tokio::test]
async fn a_code_is_found_before_connecting_and_after_the_connection_died() {
    let server = ServerGuard::start(HubConfig::default()).await;
    let record = |id: &Identity, client: &RendezvousClient| {
        let record = PeerRecord {
            peer: id.peer_id(),
            seq: 1,
            expires_at: fileshare_core::store::now_secs() + 600,
            name: None,
            handle: None,
            addresses: vec![client.relay_address()],
        };
        record.sign(id).unwrap()
    };
    let id = Identity::generate();
    let laptop = RendezvousClient::connect(server.ws_url(), id.clone())
        .await
        .unwrap();
    laptop
        .publish_nameplate("4242", &record(&id, &laptop))
        .await
        .unwrap();

    // What the phone's first connection goes through ends up swallowing all.
    let (hub, way) = (server.addr, TcpListener::bind("127.0.0.1:0").await.unwrap());
    let url = format!("ws://{}/v2/ws", way.local_addr().unwrap());
    let (dead, _) = tokio::sync::watch::channel(false);
    let mut died = dead.subscribe();
    tokio::spawn(async move {
        let (mut first, _) = way.accept().await.unwrap();
        let mut to = tokio::net::TcpStream::connect(hub).await.unwrap();
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut first, &mut to) => {}
            _ = died.changed() => {}
        }
        let (mut second, _) = way.accept().await.unwrap();
        let mut to = tokio::net::TcpStream::connect(hub).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut second, &mut to).await;
        drop(first);
    });
    let id = Identity::generate();
    let mut cfg = ClientConfig::new(url);
    cfg.reconnect_base = Duration::from_secs(60);
    cfg.reconnect_max = Duration::from_secs(60);
    cfg.request_timeout = Duration::from_secs(3);
    let phone = RendezvousClient::start(cfg, id.clone()).unwrap();
    assert_eq!(phone.lookup_nameplate("4242").await.unwrap().len(), 1);

    dead.send_replace(true);
    // What the node does when it notices it slept.
    let _ = phone.publish(&record(&id, &phone)).await;
    assert_eq!(phone.lookup_nameplate("4242").await.unwrap().len(), 1);
    phone.shutdown();
    laptop.shutdown();
    server.stop().await;
}

#[tokio::test]
async fn record_published_while_offline_reaches_the_server_on_first_connect() {
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let id = Identity::generate();
    let mut cfg = ClientConfig::new(format!("ws://{addr}/v2/ws"));
    cfg.reconnect_base = Duration::from_millis(50);
    cfg.reconnect_max = Duration::from_millis(200);
    let client = RendezvousClient::start(cfg, id.clone()).unwrap();
    let rec = PeerRecord {
        peer: id.peer_id(),
        seq: 1,
        expires_at: fileshare_core::store::now_secs() + 600,
        name: Some("early".into()),
        handle: None,
        addresses: vec![client.relay_address()],
    }
    .sign(&id)
    .unwrap();
    // The node publishes once at startup, before the server is up. So may a
    // code be.
    assert!(client.publish(&rec).await.is_err());
    assert!(client.publish_nameplate("4242", &rec).await.is_err());

    let server = ServerGuard::start_on_addr(addr, HubConfig::default()).await;
    let other = RendezvousClient::connect(server.ws_url(), Identity::generate())
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let found = other.lookup(&id.peer_id()).await.unwrap();
        let by_code = other.lookup_nameplate("4242").await.unwrap_or_default();
        if !found.is_empty() && !by_code.is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "they never reached the server: {found:?} {by_code:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    client.shutdown();
    other.shutdown();
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_relay_and_cross_transport_transfer() {
    use fileshare_rendezvous::quic::{bind_quic_server, serve_quic};
    use tokio::sync::watch;

    let hub_id = Identity::generate();
    let hub = Hub::new(hub_id.clone(), HubConfig::default());

    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let app = Router::new().route("/v2/ws", axum_handler(hub.clone()));
    let (shut_tx, mut shut_rx) = watch::channel(false);
    let hub_ws = hub.clone();
    let ws_task = tokio::spawn(async move {
        let _ = axum::serve(
            ws_listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = shut_rx.changed().await;
            hub_ws.shutdown();
        })
        .await;
    });

    let quic_ep = bind_quic_server(
        "127.0.0.1:0".parse().unwrap(),
        &hub_id,
        &["127.0.0.1".into()],
    )
    .unwrap();
    let quic_addr = quic_ep.local_addr().unwrap();
    let quic_task = tokio::spawn(serve_quic(quic_ep, hub.clone(), shut_tx.subscribe()));

    let id_a = Identity::generate();
    let id_b = Identity::generate();
    let mut cfg_a = ClientConfig::new(format!("quic://{quic_addr}"));
    cfg_a.expected_server = Some(hub_id.peer_id());
    let mut cfg_b = ClientConfig::new(format!("quic://{quic_addr}"));
    cfg_b.expected_server = None; // self-signed cert SPKI verified against Challenge.server

    let client_a = RendezvousClient::connect_with_config(cfg_a, id_a.clone())
        .await
        .unwrap();
    let client_b = RendezvousClient::connect_with_config(cfg_b, id_b.clone())
        .await
        .unwrap();

    let mut listener_b = client_b.listen().await.unwrap();
    let addr_b = client_b.relay_address();
    assert_eq!(addr_b.scheme(), "relay+quic");

    let (mut link_a, link_b) =
        tokio::try_join!(client_a.dial(&addr_b), listener_b.accept()).unwrap();
    let payload = b"hello across quic relay";
    link_a.io.write_all(payload).await.unwrap();
    link_a.io.shutdown().await.unwrap();
    let mut got = Vec::new();
    let mut link_b = link_b;
    tokio::time::timeout(Duration::from_secs(3), link_b.io.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, payload);

    // Cross-transport: ws:// client dials relay+ws address of a QUIC-connected peer? Wait:
    // Both share the same Hub peer table, so a ws client can dial peer A via relay+ws://<ws_addr>/<A>
    // while A listens on QUIC!
    let mut listener_a = client_a.listen().await.unwrap();
    let id_c = Identity::generate();
    let client_c = RendezvousClient::connect(format!("ws://{ws_addr}/v2/ws"), id_c)
        .await
        .unwrap();
    let addr_a_via_ws = Address::new(format!("relay+ws://{ws_addr}/{}", id_a.peer_id())).unwrap();
    let (mut link_c, mut link_a_in) =
        tokio::try_join!(client_c.dial(&addr_a_via_ws), listener_a.accept()).unwrap();
    let cross_msg = b"ws to quic via shared hub";
    link_c.io.write_all(cross_msg).await.unwrap();
    link_c.io.shutdown().await.unwrap();
    let mut cross_got = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        link_a_in.io.read_to_end(&mut cross_got),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(cross_got, cross_msg);

    client_a.shutdown();
    client_b.shutdown();
    client_c.shutdown();
    hub.shutdown();
    shut_tx.send_replace(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), ws_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), quic_task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pinned_tls_and_quic_rejects_wrong_server_key() {
    use fileshare_rendezvous::{
        pool::describe_relay_pinned,
        quic::{bind_quic_server, serve_quic, serve_tls_ws_listener, server_tls_config},
    };
    use tokio::sync::watch;

    let hub_id = Identity::generate();
    let wrong_id = Identity::generate();
    let hub = Hub::new(hub_id.clone(), HubConfig::default());
    let (shut_tx, shut_rx) = watch::channel(false);

    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let tls_cfg = server_tls_config(&hub_id, &["127.0.0.1".into()], None).unwrap();
    let wss_task = tokio::spawn(serve_tls_ws_listener(
        tls_listener,
        tls_cfg,
        hub.clone(),
        shut_rx.clone(),
    ));

    let quic_ep = bind_quic_server(
        "127.0.0.1:0".parse().unwrap(),
        &hub_id,
        &["127.0.0.1".into()],
    )
    .unwrap();
    let quic_addr = quic_ep.local_addr().unwrap();
    let quic_task = tokio::spawn(serve_quic(quic_ep, hub.clone(), shut_rx));

    let wss_url = format!("wss://{tls_addr}/v2/ws");
    let quic_url = format!("quic://{quic_addr}");

    // Unpinned probe succeeds and learns authentic server PeerId via SPKI == Challenge.server.
    let (got_wss, _) = describe_relay_pinned(&wss_url, None, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(got_wss, hub_id.peer_id());
    let (got_quic, _) = describe_relay_pinned(&quic_url, None, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(got_quic, hub_id.peer_id());

    // Correct pin succeeds.
    assert_eq!(
        describe_relay_pinned(&wss_url, Some(hub_id.peer_id()), Duration::from_secs(3))
            .await
            .unwrap()
            .0,
        hub_id.peer_id()
    );

    // Wrong pin must fail for both describe_relay_pinned and RendezvousClient::connect.
    assert!(
        describe_relay_pinned(&wss_url, Some(wrong_id.peer_id()), Duration::from_secs(3))
            .await
            .is_err()
    );
    assert!(
        describe_relay_pinned(&quic_url, Some(wrong_id.peer_id()), Duration::from_secs(3))
            .await
            .is_err()
    );

    let mut bad_cfg = ClientConfig::new(&wss_url);
    bad_cfg.expected_server = Some(wrong_id.peer_id());
    assert!(
        RendezvousClient::connect_with_config(bad_cfg, Identity::generate())
            .await
            .is_err()
    );

    hub.shutdown();
    shut_tx.send_replace(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), wss_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), quic_task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_relay_failover_switches_to_backup_hub() {
    use fileshare_core::transport::Transport;
    use fileshare_rendezvous::pool::RelayPool;

    let hub1 = ServerGuard::start(HubConfig::default()).await;
    let hub2 = ServerGuard::start(HubConfig::default()).await;
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();

    async fn build_multi_relay_node(ws1: &str, ws2: &str, dir: &TempDir) -> (Node, RelayPool) {
        let id = Identity::generate();
        let mut tpl = ClientConfig::new(ws1);
        tpl.reconnect_base = Duration::from_millis(60);
        tpl.reconnect_max = Duration::from_millis(250);
        let pool = RelayPool::new(id.clone(), tpl);
        let c1 = pool.add_home(ws1, None).unwrap();
        let c2 = pool.add_home(ws2, None).unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !(c1.is_connected() && c2.is_connected()) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "relay clients did not connect"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let mut ncfg = NodeConfig::new(dir.path().join("state"), dir.path().join("dl"));
        ncfg.cut = How::Each(16 * 1024);
        ncfg.reconnect_base = Duration::from_millis(80);
        ncfg.reconnect_max = Duration::from_millis(300);
        ncfg.tick = Duration::from_millis(60);
        let node = NodeBuilder::new(id, ncfg)
            .transport(Arc::new(pool.clone()))
            .discovery(Arc::new(c1))
            .discovery(Arc::new(c2))
            .start()
            .await
            .unwrap();
        (node, pool)
    }

    let (node_a, pool_a) = build_multi_relay_node(&hub1.ws_url(), &hub2.ws_url(), &dir_a).await;
    let (node_b, _pool_b) = build_multi_relay_node(&hub1.ws_url(), &hub2.ws_url(), &dir_b).await;

    let snap = pool_a.health_snapshot();
    assert_eq!(snap.len(), 2);

    node_b.announce().await;
    let hub1_ws = hub1.ws_url();
    let hub1_host = hub1.addr;
    hub1.stop().await;

    // Wait briefly until client 1 observes hub1 shutdown.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while pool_a
        .home_clients()
        .into_iter()
        .any(|c| c.url() == hub1_ws && c.is_connected())
    {
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let src = dir_a.path().join("failover.bin");
    let payload: Vec<u8> = (0..(96 * 1024u32)).map(|i| (i % 241) as u8).collect();
    std::fs::write(&src, &payload).unwrap();

    let mut rx_b = node_b.subscribe();
    let tid = node_a
        .send(node_b.peer_id(), vec![src], SendOptions::default())
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Event::OfferReceived { transfer } = rx_b.recv().await.unwrap() {
                if transfer.id == tid {
                    break;
                }
            }
        }
    })
    .await
    .unwrap();
    node_b.accept(tid, AcceptOptions::default()).unwrap();

    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Event::TransferUpdated { transfer } = rx_b.recv().await.unwrap() {
                if transfer.id == tid && transfer.status == Status::Completed {
                    break;
                }
            }
        }
    })
    .await
    .unwrap();

    assert_eq!(
        std::fs::read(dir_b.path().join("dl/failover.bin")).unwrap(),
        payload
    );

    // Repeated dial failures quarantine hub1 while hub2 stays healthy.
    let hub1_addr = Address::new(format!("relay+ws://{hub1_host}/{}", node_b.peer_id())).unwrap();
    let (one, two) = tokio::join!(pool_a.dial(&hub1_addr), pool_a.dial(&hub1_addr));
    assert!(one.is_err() && two.is_err());
    let after = pool_a.health_snapshot();
    let h1 = after.iter().find(|s| s.url == hub1_ws).unwrap();
    let h2 = after.iter().find(|s| s.url != hub1_ws).unwrap();
    assert!(h1.quarantined && h1.priority < 0);
    assert!(!h2.quarantined && h2.connected && h2.priority > 0);

    node_a.shutdown();
    node_b.shutdown();
    hub2.stop().await;
}
