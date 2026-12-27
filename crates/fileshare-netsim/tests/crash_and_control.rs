//! Chaos tests for crash/restart of sender, receiver, and relay at random
//! points (restarting Nodes from the same state dir), plus pause/resume and
//! cancel from either side during network impairments.

mod common;

use common::{
    assert_received_tree_exact, assert_terminal_completed, make_quic_pair, replay_seed,
    send_and_accept, spawn_peer_with_config, wait_status, write_standard_tree, DEFAULT_CHUNK_SIZE,
};
use fileshare_core::{
    discovery::MemDiscovery,
    engine::{Reason, Status},
    store::RateLimits,
};
use fileshare_netsim::{v4, LinkProfile, LossModel, SimNet, SimQuicConfig, SimRelayServer};
use std::{net::SocketAddr, time::Duration};

#[tokio::test(start_paused = true)]
async fn crash_and_restart_sender_and_receiver_randomly() {
    let seed = replay_seed(5001);
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile {
        latency: Duration::from_millis(12),
        jitter: Duration::from_millis(5),
        loss: LossModel::Iid(0.05),
        ..Default::default()
    });

    let (ip_a, ip_b) = common::ipv4_pair();
    let (mut a, mut b, _) =
        make_quic_pair(&net, ip_a, ip_b, SimQuicConfig::default(), |_| {}).await;
    let rng = net.fork_rng();
    let (src_path, expected) = write_standard_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);

    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(30)).await;

    // Repeatedly crash and restart sender and receiver at seeded random intervals.
    for round in 0..4 {
        a.node.set_rate_limits(RateLimits {
            upload: Some(300_000),
            ..Default::default()
        });
        let wait_ms = rng.gen_range_usize(150, 600) as u64;
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        let t = b.node.transfer(&id).unwrap();
        assert_eq!(t.status, Status::Active, "it's over before the end");
        if round % 2 == 0 {
            b.restart_node(
                &net,
                Some(SocketAddr::new(ip_b, 4433)),
                SimQuicConfig::default(),
                None,
            )
            .await;
            let restored = b
                .node
                .transfer(&id)
                .expect("receiver lost transfer after restart");
            assert!(matches!(
                restored.status,
                Status::Active | Status::Completed
            ));
        } else {
            a.restart_node(
                &net,
                Some(SocketAddr::new(ip_a, 4433)),
                SimQuicConfig::default(),
                None,
            )
            .await;
            let restored = a
                .node
                .transfer(&id)
                .expect("sender lost transfer after restart");
            assert!(matches!(
                restored.status,
                Status::Active | Status::Offered | Status::Completed
            ));
        }
    }

    a.node.set_rate_limits(RateLimits::default());
    wait_status(
        &b.node,
        id,
        Duration::from_secs(300),
        "receiver complete after crashes",
        |t| t.status == Status::Completed,
    )
    .await;
    wait_status(
        &a.node,
        id,
        Duration::from_secs(120),
        "sender complete after crashes",
        |t| t.status == Status::Completed,
    )
    .await;

    assert_terminal_completed(&a.node, &b.node, id);
    assert_received_tree_exact(&b.download_dir(), &expected);
    a.assert_outside_untouched();
    b.assert_outside_untouched();
}

#[tokio::test(start_paused = true)]
async fn crash_and_restart_relay_server_mid_transfer() {
    let seed = replay_seed(5002);
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile {
        latency: Duration::from_millis(15),
        loss: LossModel::Iid(0.05),
        ..Default::default()
    });

    let ip_a = v4(10, 6, 0, 1);
    let ip_b = v4(10, 6, 0, 2);
    let ip_r = v4(198, 51, 100, 1);
    let ha = net.add_host("alice", ip_a);
    let hb = net.add_host("bob", ip_b);
    let hr = net.add_host("relay", ip_r);
    let srv = SimRelayServer::start(net.clone(), hr, SocketAddr::new(ip_r, 443)).unwrap();

    let disc = MemDiscovery::default();
    let rng = net.fork_rng();
    let sa: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let sb: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let a = spawn_peer_with_config(
        "alice",
        &net,
        ha,
        disc.clone(),
        |_| {},
        None,
        SimQuicConfig::default(),
        Some(&srv),
        sa,
    )
    .await;
    let b = spawn_peer_with_config(
        "bob",
        &net,
        hb,
        disc.clone(),
        |_| {},
        None,
        SimQuicConfig::default(),
        Some(&srv),
        sb,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let (src_path, expected) = write_standard_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(30)).await;

    wait_status(
        &b.node,
        id,
        Duration::from_secs(60),
        "relay progress",
        |t| t.bytes_done > 120_000,
    )
    .await;

    // Crash relay twice for random outages, then restart on same address.
    for _ in 0..2 {
        srv.crash();
        let down_ms = rng.gen_range_usize(400, 1500) as u64;
        tokio::time::sleep(Duration::from_millis(down_ms)).await;
        srv.restart().unwrap();
        tokio::time::sleep(Duration::from_millis(800)).await;
    }

    wait_status(
        &b.node,
        id,
        Duration::from_secs(300),
        "relay complete after crashes",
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
}

#[tokio::test(start_paused = true)]
async fn pause_resume_both_sides_during_chaos() {
    let seed = replay_seed(5003);
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile {
        latency: Duration::from_millis(15),
        jitter: Duration::from_millis(8),
        loss: LossModel::Iid(0.15),
        reorder_prob: 0.25,
        ..Default::default()
    });

    let (ip_a, ip_b) = common::ipv4_pair();
    let (a, b, _) = make_quic_pair(&net, ip_a, ip_b, SimQuicConfig::default(), |_| {}).await;
    let rng = net.fork_rng();
    let (src_path, expected) = write_standard_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);

    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(30)).await;
    wait_status(
        &b.node,
        id,
        Duration::from_secs(60),
        "initial progress",
        |t| t.bytes_done > 0,
    )
    .await;

    // Receiver pauses; the sender must hear of it and after in-flight
    // chunks drain, progress must halt completely.
    b.node.pause(id).unwrap();
    wait_status(
        &a.node,
        id,
        Duration::from_secs(30),
        "sender observes remote pause",
        |t| t.waits_for(Reason::Paused),
    )
    .await;
    // Allow already-dispatched in-flight QUIC chunks (up to max_inflight) to finish draining.
    tokio::time::sleep(Duration::from_secs(8)).await;
    let snap1 = b.node.transfer(&id).unwrap().bytes_done;
    assert!(
        snap1 < b.node.transfer(&id).unwrap().bytes_total,
        "transfer finished before pause check"
    );
    tokio::time::sleep(Duration::from_secs(4)).await;
    let snap2 = b.node.transfer(&id).unwrap().bytes_done;
    assert_eq!(snap1, snap2, "bytes moved while paused");

    // Sender also pauses; receiver resuming alone must stay paused.
    a.node.pause(id).unwrap();
    wait_status(
        &b.node,
        id,
        Duration::from_secs(30),
        "receiver observes sender pause",
        |t| t.waits_for(Reason::Paused),
    )
    .await;
    b.node.resume(id).unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(b.node.transfer(&id).unwrap().bytes_done, snap2);

    // Sender resumes: transfer proceeds to completion despite loss/reordering.
    a.node.resume(id).unwrap();
    wait_status(
        &b.node,
        id,
        Duration::from_secs(300),
        "complete after resume",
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
}

#[tokio::test(start_paused = true)]
async fn cancel_from_either_side_during_chaos_cleans_staging() {
    let seed = replay_seed(5004);
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile {
        latency: Duration::from_millis(20),
        loss: LossModel::Iid(0.20),
        reorder_prob: 0.25,
        ..Default::default()
    });

    let (ip_a, ip_b) = common::ipv4_pair();
    let (a, b, _) = make_quic_pair(&net, ip_a, ip_b, SimQuicConfig::default(), |_| {}).await;
    let rng = net.fork_rng();
    let (src_path, _) = write_standard_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let big_only = src_path.join("big/multi_mb.bin");

    // Case 1: Sender cancels mid-transfer during loss.
    let id1 = send_and_accept(&a, &b, &big_only, Duration::from_secs(60)).await;
    wait_status(
        &b.node,
        id1,
        Duration::from_secs(60),
        "some progress 1",
        |t| t.bytes_done > 0,
    )
    .await;
    a.node.cancel(id1, false).unwrap();
    let rb1 = wait_status(
        &b.node,
        id1,
        Duration::from_secs(60),
        "receiver cancelled",
        |t| matches!(t.status, Status::Cancelled { .. }),
    )
    .await;
    assert!(matches!(
        rb1.status,
        Status::Cancelled { by_local: false, ref reason } if reason.is_empty()
    ));
    common::assert_nothing_left(&b.download_dir());

    // Case 2: Receiver cancels mid-transfer while partitioned, then heals!
    let id2 = send_and_accept(&a, &b, &big_only, Duration::from_secs(60)).await;
    wait_status(
        &b.node,
        id2,
        Duration::from_secs(60),
        "some progress 2",
        |t| t.bytes_done > 0,
    )
    .await;
    net.partition(a.host, b.host);
    b.node.cancel(id2, false).unwrap();
    common::assert_nothing_left(&b.download_dir());
    tokio::time::sleep(Duration::from_secs(5)).await;
    net.heal(a.host, b.host);

    let sa2 = wait_status(
        &a.node,
        id2,
        Duration::from_secs(60),
        "sender sees cancel after heal",
        |t| matches!(t.status, Status::Cancelled { .. }),
    )
    .await;
    assert!(
        matches!(
            sa2.status,
            Status::Cancelled { by_local: false, ref reason } if reason.is_empty()
        ),
        "sender status after heal: {:?}",
        sa2.status
    );
    assert_received_tree_exact(&b.download_dir(), &[]);
    a.assert_outside_untouched();
    b.assert_outside_untouched();
}
