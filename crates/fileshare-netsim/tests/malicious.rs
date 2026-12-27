//! Malicious-actor chaos tests:
//! - Packet-level MITM (drop, replay, flip, inject, reorder).
//! - Stream-level MITM on Noise XX handshake & AEAD records.
//! - Old-session byte-transcript replay attack.
//! - Malicious relay/server substituting manifests, tampering signatures,
//!   sending path-traversal manifests, substituting chunk hashes, and forging
//!   chunk payloads.

mod common;

use common::{
    assert_received_tree_exact, assert_terminal_completed, fast_node_config, make_quic_pair,
    replay_seed, send_and_accept, spawn_custom_peer, wait_status, write_compact_tree,
    write_standard_tree, DEFAULT_CHUNK_SIZE,
};
use fileshare_core::{
    discovery::MemDiscovery,
    engine::{AcceptOptions, Event},
    store::Status,
    transport::Transport,
    Identity,
};
use fileshare_netsim::{
    v4, LinkProfile, MaliciousAttack, MaliciousServerPeer, MitmController, MitmStreamPolicy,
    MitmTransport, PacketMitmConfig, SimNet, SimQuicConfig, SimQuicTransport,
};
use std::{net::SocketAddr, time::Duration};

#[tokio::test(start_paused = true)]
async fn packet_level_mitm_drop_replay_flip_inject_reorder() {
    let seed = replay_seed(6001);
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile::lan());

    let (ip_a, ip_b) = common::ipv4_pair();
    let (a, b, _) = make_quic_pair(&net, ip_a, ip_b, SimQuicConfig::default(), |_| {}).await;

    // Install active packet-level MITM in both directions.
    net.set_packet_mitm(
        a.host,
        b.host,
        Some(PacketMitmConfig {
            drop_prob: 0.15,
            replay_prob: 0.15,
            flip_prob: 0.10,
            inject_prob: 0.10,
            reorder_prob: 0.20,
            reorder_delay: Duration::from_millis(30),
            max_captured: 32,
        }),
    );
    net.set_packet_mitm(
        b.host,
        a.host,
        Some(PacketMitmConfig {
            drop_prob: 0.10,
            replay_prob: 0.10,
            flip_prob: 0.08,
            inject_prob: 0.08,
            reorder_prob: 0.15,
            reorder_delay: Duration::from_millis(25),
            max_captured: 32,
        }),
    );

    let rng = net.fork_rng();
    let (src_path, expected) = write_standard_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(60)).await;

    wait_status(
        &b.node,
        id,
        Duration::from_secs(600),
        "complete under packet MITM",
        |t| t.status == Status::Completed,
    )
    .await;
    wait_status(
        &a.node,
        id,
        Duration::from_secs(60),
        "sender complete",
        |t| t.status == Status::Completed,
    )
    .await;

    assert_terminal_completed(&a.node, &b.node, id);
    assert_received_tree_exact(&b.download_dir(), &expected);
    a.assert_outside_untouched();
    b.assert_outside_untouched();

    let st = net.stats();
    assert!(st.packets_dropped_mitm > 0);
    assert!(st.packets_replayed > 0);
    assert!(st.packets_injected > 0);
}

#[tokio::test(start_paused = true)]
async fn stream_level_mitm_tampering_never_corrupts_destination_and_recovers() {
    let seed = replay_seed(6002);
    let net = SimNet::new(seed);
    let ip_a = v4(10, 7, 0, 1);
    let ip_b = v4(10, 7, 0, 2);
    let ha = net.add_host("alice", ip_a);
    let hb = net.add_host("bob", ip_b);

    let qa = SimQuicTransport::bind(
        net.clone(),
        ha,
        SocketAddr::new(ip_a, 4433),
        SimQuicConfig::default(),
    )
    .unwrap();
    let qb = SimQuicTransport::bind(
        net.clone(),
        hb,
        SocketAddr::new(ip_b, 4433),
        SimQuicConfig::default(),
    )
    .unwrap();

    // Wrap Alice's transport in an active stream-level MITM that flips, injects,
    // replays, reorders, and drops bytes inside Noise XX records!
    let mitm_ctl = MitmController::new(
        MitmStreamPolicy {
            active: true,
            drop_prob: 0.10,
            replay_prob: 0.15,
            reorder_prob: 0.15,
            flip_prob: 0.25,
            inject_prob: 0.15,
            after_bytes: 0,
            max_recorded_chunks: 16,
        },
        seed,
    );
    let ma = MitmTransport::wrap(qa.clone(), mitm_ctl.clone());

    let disc = MemDiscovery::default();
    let rng = net.fork_rng();
    let sa: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let sb: [u8; 32] = rng.random_bytes(32).try_into().unwrap();

    let tmp_a = tempfile::tempdir().unwrap();
    let tmp_b = tempfile::tempdir().unwrap();
    let a = spawn_custom_peer(
        "alice",
        ha,
        disc.clone(),
        fast_node_config(tmp_a.path()),
        sa,
        vec![(ma, qa.advertised_addresses())],
    )
    .await;
    let b = spawn_custom_peer(
        "bob",
        hb,
        disc.clone(),
        fast_node_config(tmp_b.path()),
        sb,
        vec![(qb.clone(), qb.advertised_addresses())],
    )
    .await;

    let (src_path, expected) = write_compact_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id = a
        .node
        .send(b.node.peer_id(), vec![src_path], Default::default())
        .await
        .unwrap();

    // Let the MITM attack several connection attempts; nothing unverified may appear in Bob's dest.
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_received_tree_exact(&b.download_dir(), &[]);
    let stats = mitm_ctl.stats();
    assert!(
        stats.flipped + stats.injected + stats.replayed + stats.dropped > 0,
        "MITM must have fired attacks"
    );

    // Now MITM loses active interception (or peer switches off compromised link):
    // transfer recovers cleanly and completes byte-exact.
    mitm_ctl.set_active(false);
    wait_status(
        &b.node,
        id,
        Duration::from_secs(60),
        "offer arrives post-mitm",
        |t| t.status == Status::AwaitingDecision,
    )
    .await;
    b.node.accept(id, AcceptOptions::default()).unwrap();

    wait_status(
        &b.node,
        id,
        Duration::from_secs(120),
        "complete post-mitm",
        |t| t.status == Status::Completed,
    )
    .await;
    wait_status(
        &a.node,
        id,
        Duration::from_secs(30),
        "sender complete",
        |t| t.status == Status::Completed,
    )
    .await;

    assert_terminal_completed(&a.node, &b.node, id);
    assert_received_tree_exact(&b.download_dir(), &expected);
    a.assert_outside_untouched();
    b.assert_outside_untouched();
}

#[tokio::test(start_paused = true)]
async fn session_replay_attack_is_rejected() {
    let seed = replay_seed(6003);
    let net = SimNet::new(seed);
    let ip_a = v4(10, 8, 0, 1);
    let ip_b = v4(10, 8, 0, 2);
    let ha = net.add_host("alice", ip_a);
    let hb = net.add_host("bob", ip_b);

    let qa = SimQuicTransport::bind(
        net.clone(),
        ha,
        SocketAddr::new(ip_a, 4433),
        SimQuicConfig::default(),
    )
    .unwrap();
    let qb = SimQuicTransport::bind(
        net.clone(),
        hb,
        SocketAddr::new(ip_b, 4433),
        SimQuicConfig::default(),
    )
    .unwrap();

    let mitm_ctl = MitmController::new(
        MitmStreamPolicy {
            active: false,
            ..Default::default()
        },
        seed,
    );
    let ma = MitmTransport::wrap(qa.clone(), mitm_ctl.clone());

    let disc = MemDiscovery::default();
    let rng = net.fork_rng();
    let sa: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let sb: [u8; 32] = rng.random_bytes(32).try_into().unwrap();

    let tmp_a = tempfile::tempdir().unwrap();
    let tmp_b = tempfile::tempdir().unwrap();
    let a = spawn_custom_peer(
        "alice",
        ha,
        disc.clone(),
        fast_node_config(tmp_a.path()),
        sa,
        vec![(ma.clone(), qa.advertised_addresses())],
    )
    .await;
    let b = spawn_custom_peer(
        "bob",
        hb,
        disc.clone(),
        fast_node_config(tmp_b.path()),
        sb,
        vec![(qb.clone(), qb.advertised_addresses())],
    )
    .await;

    // Session 1: legitimate transfer, recorded by MitmTransport.
    let (src_path, expected) = write_compact_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(30)).await;
    wait_status(
        &b.node,
        id,
        Duration::from_secs(60),
        "session 1 complete",
        |t| t.status == Status::Completed,
    )
    .await;
    assert_received_tree_exact(&b.download_dir(), &expected);

    // Tear down Alice's active session cleanly so a new dial happens.
    a.node.shutdown();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(mitm_ctl.recorded_transcript_count() >= 1);

    // Session 2: MITM dials Bob and replays the recorded bytes of Session 1!
    let mut b_ev = b.node.subscribe();
    mitm_ctl.set_replay_next_session(true);
    let replay_res = ma.dial(&qb.advertised_addresses()[0]).await;
    assert!(replay_res.is_ok());
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(mitm_ctl.stats().replayed > 0, "nothing was sent again");

    // Bob must NOT accept any new transfer or emit OfferReceived from the replay.
    assert_eq!(
        b.node.transfers().len(),
        1,
        "replayed session must not create a transfer"
    );
    while let Ok(ev) = b_ev.try_recv() {
        assert!(
            !matches!(ev, Event::OfferReceived { .. }),
            "replayed session triggered OfferReceived"
        );
    }
    assert_received_tree_exact(&b.download_dir(), &expected);
    b.assert_outside_untouched();
}

#[tokio::test(start_paused = true)]
async fn malicious_server_manifest_and_hash_and_chunk_substitution() {
    let seed = replay_seed(6004);
    let net = SimNet::new(seed);
    let ip_v = v4(10, 9, 0, 1);
    let ip_m = v4(10, 9, 0, 2);
    let hv = net.add_host("victim", ip_v);
    let hm = net.add_host("malice", ip_m);

    let qv = SimQuicTransport::bind(
        net.clone(),
        hv,
        SocketAddr::new(ip_v, 4433),
        SimQuicConfig::default(),
    )
    .unwrap();
    let qm = SimQuicTransport::bind(
        net.clone(),
        hm,
        SocketAddr::new(ip_m, 4433),
        SimQuicConfig::default(),
    )
    .unwrap();

    let disc = MemDiscovery::default();
    let rng = net.fork_rng();
    let sv: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let tmp_v = tempfile::tempdir().unwrap();
    let victim = spawn_custom_peer(
        "victim",
        hv,
        disc,
        fast_node_config(tmp_v.path()),
        sv,
        vec![(qv.clone(), qv.advertised_addresses())],
    )
    .await;
    let victim_addr = qv.advertised_addresses()[0].clone();
    let victim_pid = victim.node.peer_id();

    let malice_id = Identity::from_seed([0x42; 32]);
    let other_id = Identity::from_seed([0x99; 32]);
    let malice = MaliciousServerPeer::new(malice_id);
    let malice_pid = malice.peer_id();

    // 1. Wrong sender signed manifest -> rejected at auth check, no transfer stored.
    let (tid1, _) = malice
        .run_attack(
            qm.clone(),
            &victim_addr,
            victim_pid,
            MaliciousAttack::WrongSenderSignedManifest {
                other_sender: other_id,
            },
        )
        .await
        .unwrap();
    assert!(victim.node.transfer(&tid1).is_none());

    // 2. Tampered manifest bytes -> signature verification fails, no transfer stored.
    let (tid2, _) = malice
        .run_attack(
            qm.clone(),
            &victim_addr,
            victim_pid,
            MaliciousAttack::TamperedManifestBytes,
        )
        .await
        .unwrap();
    assert!(victim.node.transfer(&tid2).is_none());

    // 3. Path traversal manifest (`../escaped.bin`) -> validation rejects, canary untouched.
    let (tid3, _) = malice
        .run_attack(
            qm.clone(),
            &victim_addr,
            victim_pid,
            MaliciousAttack::PathTraversalManifest,
        )
        .await
        .unwrap();
    assert!(victim.node.transfer(&tid3).is_none());
    victim.assert_outside_untouched();

    // 4. Malicious server sends valid signed manifest, user accepts, server substitutes chunk hashes.
    let v_clone = victim.node.clone();
    let accept_task = tokio::spawn(async move {
        let mut ev = v_clone.subscribe();
        loop {
            if let Ok(Event::OfferReceived { transfer }) = ev.recv().await {
                if transfer.peer == malice_pid {
                    let _ = v_clone.accept(transfer.id, AcceptOptions::default());
                    return transfer.id;
                }
            }
        }
    });
    let (tid4, _) = malice
        .run_attack(
            qm.clone(),
            &victim_addr,
            victim_pid,
            MaliciousAttack::SubstituteChunkHashes,
        )
        .await
        .unwrap();
    let accepted_id = accept_task.await.unwrap();
    assert_eq!(accepted_id, tid4);
    let summary4 = wait_status(
        &victim.node,
        tid4,
        Duration::from_secs(10),
        "fails on bogus hashes",
        |t| matches!(t.status, Status::Failed { .. }),
    )
    .await;
    assert!(
        matches!(summary4.status, Status::Failed { ref reason } if reason.contains("doesn't match what they offered")),
        "expected clear hash mismatch error, got: {:?}",
        summary4.status
    );
    assert!(!victim.download_dir().join("payload.bin").exists());

    // 5. Malicious server sends valid hashes, then substitutes forged chunk data!
    let v_clone2 = victim.node.clone();
    let accept_task2 = tokio::spawn(async move {
        let mut ev = v_clone2.subscribe();
        loop {
            if let Ok(Event::OfferReceived { transfer }) = ev.recv().await {
                if transfer.peer == malice_pid && transfer.id != tid4 {
                    let _ = v_clone2.accept(transfer.id, AcceptOptions::default());
                    return transfer.id;
                }
            }
        }
    });
    let (tid5, _) = malice
        .run_attack(
            qm.clone(),
            &victim_addr,
            victim_pid,
            MaliciousAttack::SubstituteChunkData,
        )
        .await
        .unwrap();
    let _ = accept_task2.await.unwrap();
    let t5 = victim.node.transfer(&tid5).unwrap();
    assert_ne!(
        t5.status,
        Status::Completed,
        "forged chunk must never complete"
    );
    assert_eq!(
        t5.bytes_done, 0,
        "forged chunk must never count as verified progress"
    );
    assert!(!victim.download_dir().join("payload.bin").exists());
    victim.assert_outside_untouched();
}

#[tokio::test(start_paused = true)]
async fn pake_pairing_over_quic_defeats_mitm_and_wrong_codes() {
    let seed = replay_seed(6005);
    let net = SimNet::new(seed);
    let ip_a = v4(10, 11, 0, 1);
    let ip_b = v4(10, 11, 0, 2);
    let ip_e = v4(10, 11, 0, 3);
    let ha = net.add_host("alice", ip_a);
    let hb = net.add_host("bob", ip_b);
    let he = net.add_host("evil", ip_e);

    let qa = SimQuicTransport::bind(
        net.clone(),
        ha,
        SocketAddr::new(ip_a, 4433),
        SimQuicConfig::default(),
    )
    .unwrap();
    let qb = SimQuicTransport::bind(
        net.clone(),
        hb,
        SocketAddr::new(ip_b, 4433),
        SimQuicConfig::default(),
    )
    .unwrap();
    let qe = SimQuicTransport::bind(
        net.clone(),
        he,
        SocketAddr::new(ip_e, 4433),
        SimQuicConfig::default(),
    )
    .unwrap();

    let disc = MemDiscovery::default();
    let rng = net.fork_rng();
    let sa: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let sb: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let se: [u8; 32] = rng.random_bytes(32).try_into().unwrap();

    let ta = tempfile::tempdir().unwrap();
    let tb = tempfile::tempdir().unwrap();
    let te = tempfile::tempdir().unwrap();
    let a = spawn_custom_peer(
        "alice",
        ha,
        disc.clone(),
        fast_node_config(ta.path()),
        sa,
        vec![(qa.clone(), qa.advertised_addresses())],
    )
    .await;
    let b = spawn_custom_peer(
        "bob",
        hb,
        disc.clone(),
        fast_node_config(tb.path()),
        sb,
        vec![(qb.clone(), qb.advertised_addresses())],
    )
    .await;
    let _evil = spawn_custom_peer(
        "evil",
        he,
        disc.clone(),
        fast_node_config(te.path()),
        se,
        vec![(qe.clone(), qe.advertised_addresses())],
    )
    .await;

    // 3 wrong code guesses burn the code over real QUIC + Noise XXpsk3.
    let code = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    let mut wrong = code.clone();
    wrong.secret = "wrong-secret-phrase".into();
    for _ in 0..3 {
        assert!(a.node.pair_with_code(&wrong, &[]).await.is_err());
    }
    assert!(
        a.node.pair_with_code(&code, &[]).await.is_err(),
        "code should be burned"
    );

    // Valid code pairing succeeds and pins Bob's PeerId.
    let code2 = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    let paired = a.node.pair_with_code(&code2, &[]).await.unwrap();
    assert_eq!(paired, b.node.peer_id());

    // An impostor address injected for Bob's PeerId is rejected at Noise identity verification.
    let evil_addr = qe.advertised_addresses()[0].clone();
    a.node.add_peer_address(b.node.peer_id(), evil_addr);
    let (src_path, expected) = write_compact_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(30)).await;
    wait_status(
        &b.node,
        id,
        Duration::from_secs(60),
        "paired transfer complete",
        |t| t.status == Status::Completed,
    )
    .await;
    assert_received_tree_exact(&b.download_dir(), &expected);
}
