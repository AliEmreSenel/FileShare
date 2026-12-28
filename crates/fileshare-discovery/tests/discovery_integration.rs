use fileshare_core::{
    discovery::{Discovery, PeerRecord, SignedPeerRecord},
    hidden::{weeks, Circle, Disguise},
    store::now_secs,
    transport::Address,
    Identity,
};
use std::{sync::Arc, time::Duration};

fn signed_record(id: &Identity, addr: &str, expires_in: u64) -> SignedPeerRecord {
    let now = now_secs();
    PeerRecord {
        peer: id.peer_id(),
        seq: now.saturating_mul(1000).max(1),
        expires_at: now + expires_in,
        name: Some("test-peer".to_string()),
        handle: None,
        addresses: vec![Address::new(addr).unwrap()],
    }
    .sign(id)
    .unwrap()
}

#[cfg(feature = "lan")]
#[tokio::test]
async fn lan_two_instances_loopback_multicast_and_nameplate() {
    use fileshare_discovery::{LanConfig, LanDiscovery};

    // Where one program's packets to a group don't reach another, there's nothing to test.
    let group = std::net::Ipv4Addr::new(239, 255, 70, 83);
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    let wait = Some(Duration::from_secs(2));
    probe.set_read_timeout(wait).unwrap();
    let any = std::net::Ipv4Addr::UNSPECIFIED;
    let arrives = (probe.join_multicast_v4(&group, &any))
        .and_then(|()| std::net::UdpSocket::bind("0.0.0.0:0"))
        .and_then(|from| from.send_to(b"?", (group, port)))
        .and_then(|_| probe.recv(&mut [0]));
    if let Err(e) = arrives {
        eprintln!("skipped: no multicast here: {e}");
        return;
    }
    // Both take its port.
    drop(probe);

    let cfg = LanConfig {
        enabled: true,
        enable_mdns: false, // Test deterministic UDP multicast beacon path on loopback.
        enable_beacon: true,
        beacon_port: port,
        multicast_addr: group.to_string(),
        broadcast: false,
        multicast_loopback: true,
        announce_interval_secs: 1,
        peer_ttl_secs: 30,
        nameplate_ttl_secs: 60,
        lookup_wait_ms: 800,
        min_query_reply_interval_ms: 50,
        max_cached_peers: 64,
    };

    let id_a = Identity::generate();
    let id_b = Identity::generate();

    let circle_a = Arc::<Circle>::default();
    let lan_a = LanDiscovery::new(cfg.clone(), &id_a, circle_a.clone()).unwrap();
    let lan_b = LanDiscovery::new(cfg, &id_b, Arc::default()).unwrap();

    let rec_a = signed_record(&id_a, "tcp://127.0.0.1:7101", 600);
    let sees = || async { lan_b.nearby().await.unwrap().contains(&rec_a) };
    // Strangers see it only if it's discoverable.
    lan_a.publish(&rec_a).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!sees().await);
    circle_a.set_open(true);
    for _ in 0..100 {
        if sees().await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(sees().await);
    circle_a.set_open(false);
    lan_a.publish_nameplate("482913", &rec_a).await.unwrap();

    let mut found = Vec::new();
    for _ in 0..100 {
        found = lan_b.lookup(&id_a.peer_id()).await.unwrap();
        if !found.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    assert_eq!(found, vec![rec_a.clone()]);
    let nearby = lan_b.nearby().await.unwrap();
    assert!(nearby.iter().any(|r| r == &rec_a));

    let np_found = lan_b.lookup_nameplate("482913").await.unwrap();
    assert_eq!(np_found, vec![rec_a]);
}

#[cfg(feature = "mainline")]
fn mainline_config() -> fileshare_discovery::MainlineConfig {
    fileshare_discovery::MainlineConfig {
        bind_address: Some("127.0.0.1".to_string()),
        request_timeout_secs: 1,
        lookup_timeout_secs: 5,
        publish_timeout_secs: 5,
        ..Default::default()
    }
}

/// A device that starts before its network is up joins once it is, and the
/// next start doesn't need the nodes everyone starts with.
#[cfg(feature = "mainline")]
#[tokio::test]
async fn mainline_joins_once_there_is_a_network() {
    use fileshare_discovery::MainlineDiscovery;

    let dir = tempfile::tempdir().unwrap();
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .unwrap()
        .port();
    let mut cfg = mainline_config();
    cfg.bootstrap = vec![format!("127.0.0.1:{port}")];
    cfg.known_nodes = Some(dir.path().join("dht-nodes"));

    let id = Identity::generate();
    let record = signed_record(&id, "quic://127.0.0.1:4433", 3600);
    let node = MainlineDiscovery::new(cfg.clone(), &id).unwrap();
    assert!(node.publish(&record).await.is_err());
    assert_eq!(node.lookup(&id.peer_id()).await.unwrap_or_default(), []);

    let localhost = std::net::Ipv4Addr::LOCALHOST;
    let mut first = mainline::Dht::builder();
    first.no_bootstrap().bind_address(localhost).port(port);
    let _first = first.server_mode().build().unwrap();
    node.publish(&record).await.unwrap();

    drop(node);
    cfg.bootstrap = vec!["nowhere.invalid:1".into()];
    let later = MainlineDiscovery::new(cfg, &id).unwrap();
    assert_eq!(later.lookup(&id.peer_id()).await.unwrap(), [record]);
}

#[cfg(feature = "mainline")]
#[tokio::test]
async fn mainline_local_testnet_publish_lookup_and_nameplate() {
    use fileshare_discovery::{MainlineConfig, MainlineDiscovery};

    // Each device joins at another node: they'd share one otherwise.
    let testnet = mainline::Testnet::builder(4).build().unwrap();
    let at = |i: usize| MainlineConfig {
        bootstrap: vec![testnet.bootstrap[i].clone()],
        ..mainline_config()
    };

    let id_a = Identity::generate();
    let id_b = Identity::generate();
    let node_a = MainlineDiscovery::new(at(0), &id_a).unwrap();
    let node_b = MainlineDiscovery::new(at(1), &id_b).unwrap();

    let rec_a = signed_record(&id_a, "quic://127.0.0.1:4433", 3600);
    node_a.publish(&rec_a).await.unwrap();

    let found = node_b.lookup(&id_a.peer_id()).await.unwrap();
    assert_eq!(found, vec![rec_a.clone()]);

    node_a.publish_nameplate("739104", &rec_a).await.unwrap();
    let np_found = node_b.lookup_nameplate("739104").await.unwrap();
    assert_eq!(np_found, vec![rec_a]);
}

#[cfg(feature = "kad")]
#[tokio::test]
async fn kad_two_local_nodes_put_and_get() {
    use fileshare_discovery::{KadConfig, KadDiscovery};

    let id_a = Identity::generate();
    let id_b = Identity::generate();

    let cfg_a = KadConfig {
        enabled: true,
        protocol_name: "/fileshare/kad/test/1.0.0".to_string(),
        bootstrap_peers: Vec::new(),
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".to_string()],
        server_mode: true,
        query_timeout_secs: 5,
        max_records: 64,
        max_connections: 16,
    };
    let cfg_b = cfg_a.clone();

    let kad_a = KadDiscovery::new(cfg_a, &id_a).unwrap();
    let kad_b = KadDiscovery::new(cfg_b, &id_b).unwrap();

    // Wait for both swarms to bind loopback listeners.
    let mut info_a = kad_a.swarm_info().await.unwrap();
    let mut info_b = kad_b.swarm_info().await.unwrap();
    for _ in 0..20 {
        if !info_a.listen_addrs.is_empty() && !info_b.listen_addrs.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        info_a = kad_a.swarm_info().await.unwrap();
        info_b = kad_b.swarm_info().await.unwrap();
    }
    assert!(!info_a.listen_addrs.is_empty());
    assert!(!info_b.listen_addrs.is_empty());

    kad_a
        .add_peer(info_b.local_peer_id, info_b.listen_addrs[0].clone())
        .await
        .unwrap();
    kad_b
        .add_peer(info_a.local_peer_id, info_a.listen_addrs[0].clone())
        .await
        .unwrap();

    // It works once they know each other.
    let rec_a = signed_record(&id_a, "tcp://127.0.0.1:7200", 3600);
    let mut tries = 0;
    while let Err(e) = kad_a.publish(&rec_a).await {
        tries += 1;
        assert!(tries < 100, "{e}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let found = kad_b.lookup(&id_a.peer_id()).await.unwrap();
    assert_eq!(found, vec![rec_a]);
}

#[cfg(feature = "nostr")]
#[tokio::test]
async fn nostr_local_mock_relay_publish_and_lookup() {
    use fileshare_discovery::{
        nostr::{build_peer_event, NostrEvent},
        NostrConfig, NostrDiscovery,
    };
    use futures::{SinkExt, StreamExt};
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
    };
    use tokio::net::TcpListener;
    use tokio_tungstenite::{accept_async, tungstenite::Message};

    // Tiny in-process NIP-01 mock relay storing events by `d` tag.
    let stored: Arc<Mutex<HashMap<String, Vec<NostrEvent>>>> = Arc::new(Mutex::new(HashMap::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let stored_srv = stored.clone();
    let server_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let db = stored_srv.clone();
            tokio::spawn(async move {
                let Ok(mut ws) = accept_async(stream).await else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    let Message::Text(txt) = msg else { continue };
                    let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&txt) else {
                        continue;
                    };
                    match arr.first().and_then(|v| v.as_str()) {
                        Some("EVENT") => {
                            if let Some(ev_val) = arr.get(1) {
                                if let Ok(ev) = serde_json::from_value::<NostrEvent>(ev_val.clone())
                                {
                                    let d = ev
                                        .tags
                                        .iter()
                                        .find(|t| t.len() >= 2 && t[0] == "d")
                                        .map(|t| t[1].clone())
                                        .unwrap_or_default();
                                    let id = ev.id.clone();
                                    db.lock().unwrap().entry(d).or_default().push(ev);
                                    let ok_msg = serde_json::json!(["OK", id, true, ""]);
                                    let _ = ws.send(Message::Text(ok_msg.to_string().into())).await;
                                }
                            }
                        }
                        Some("REQ") => {
                            let sub_id = arr
                                .get(1)
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let d_filter = arr
                                .get(2)
                                .and_then(|f| f.get("#d"))
                                .and_then(|v| v.as_array())
                                .and_then(|a| a.first())
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let matches = db
                                .lock()
                                .unwrap()
                                .get(&d_filter)
                                .cloned()
                                .unwrap_or_default();
                            let limit = arr[2]["limit"].as_u64().unwrap();
                            for ev in matches.into_iter().take(limit as usize) {
                                let msg = serde_json::json!(["EVENT", sub_id, ev]);
                                let _ = ws.send(Message::Text(msg.to_string().into())).await;
                            }
                            let eose = serde_json::json!(["EOSE", sub_id]);
                            let _ = ws.send(Message::Text(eose.to_string().into())).await;
                        }
                        Some("CLOSE") => break,
                        _ => {}
                    }
                }
            });
        }
    });

    let id_a = Identity::generate();
    let id_b = Identity::generate();
    // Include one dead/closed port relay plus the live mock relay to verify fallback resilience.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let cfg = NostrConfig {
        enabled: true,
        relays: vec![format!("ws://{dead_addr}"), format!("ws://{addr}")],
        kind: 34250,
        connect_timeout_secs: 2,
        request_timeout_secs: 3,
        publish_min_relays: 1,
        max_events_per_lookup: 16,
    };

    let nostr_a = NostrDiscovery::new(cfg.clone(), &id_a).unwrap();
    let nostr_b = NostrDiscovery::new(cfg, &id_b).unwrap();

    let rec_a = signed_record(&id_a, "quic://203.0.113.5:4433", 3600);
    nostr_a.publish(&rec_a).await.unwrap();

    // Inject a forged Nostr event (wrong Schnorr signature) and an expired event under id_a's d tag.
    {
        let week = weeks(now_secs()).next().unwrap();
        let as_a = Disguise::new(&id_a, week).unwrap();
        let mut forged = build_peer_event(&as_a, &rec_a, 34250, now_secs()).unwrap();
        forged.sig = "00".repeat(64);
        let expired_rec = PeerRecord {
            peer: id_a.peer_id(),
            seq: 1,
            expires_at: 1,
            name: None,
            handle: None,
            addresses: vec![],
        }
        .sign(&id_a)
        .unwrap();
        let expired_ev = build_peer_event(&as_a, &expired_rec, 34250, now_secs()).unwrap();
        let mut g = stored.lock().unwrap();
        let list = g.entry(as_a.hidden.name.to_string()).or_default();
        // Newer ones come first, and anyone can publish some about it.
        let mut false_ones = vec![forged, expired_ev];
        for _ in 0..100 {
            let of_someone = Disguise::new(&Identity::generate(), week).unwrap();
            let mut event = build_peer_event(&of_someone, &rec_a, 34250, now_secs()).unwrap();
            event.content = "nothing".into();
            false_ones.push(event);
        }
        list.splice(0..0, false_ones);
    }

    let found = nostr_b.lookup(&id_a.peer_id()).await.unwrap();
    assert_eq!(found, vec![rec_a]);

    server_task.abort();
}

#[cfg(feature = "mainline")]
#[ignore = "requires public internet access to Mainline DHT bootstrap nodes"]
#[tokio::test]
async fn mainline_public_dht_smoke() {
    use fileshare_discovery::{MainlineConfig, MainlineDiscovery};

    let id = Identity::generate();
    let d = MainlineDiscovery::new(MainlineConfig::default(), &id).unwrap();
    let rec = signed_record(&id, "quic://127.0.0.1:4433", 600);
    d.publish(&rec).await.unwrap();
    let got = d.lookup(&id.peer_id()).await.unwrap();
    assert!(!got.is_empty());
}

#[cfg(feature = "kad")]
#[ignore = "requires public internet access to IPFS bootstrap nodes"]
#[tokio::test]
async fn kad_public_ipfs_smoke() {
    use fileshare_discovery::{KadConfig, KadDiscovery};

    let id = Identity::generate();
    let d = KadDiscovery::new(KadConfig::default(), &id).unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let rec = signed_record(&id, "quic://127.0.0.1:4433", 600);
    let _ = d.publish(&rec).await;
    let _ = d.lookup(&id.peer_id()).await;
}

#[cfg(feature = "nostr")]
#[ignore = "requires public internet access to Nostr relays"]
#[tokio::test]
async fn nostr_public_relay_smoke() {
    use fileshare_discovery::{NostrConfig, NostrDiscovery};

    let id = Identity::generate();
    let d = NostrDiscovery::new(NostrConfig::default(), &id).unwrap();
    let rec = signed_record(&id, "quic://127.0.0.1:4433", 600);
    d.publish(&rec).await.unwrap();
    let got = d.lookup(&id.peer_id()).await.unwrap();
    assert!(!got.is_empty());
}
