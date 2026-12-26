//! Chaos tests for packet loss (1%, 10%, 50%, 90%, 99%), Gilbert-Elliott
//! bursty loss, heavy reordering, duplication, corruption/truncation, tiny MTU,
//! bandwidth/queue congestion, and multi-node concurrent transfers.

mod common;

use common::{
    assert_received_tree_exact, assert_terminal_completed, fast_node_config, make_quic_pair,
    replay_seed, send_and_accept, spawn_peer_with_config, wait_status, write_compact_tree,
    write_standard_tree, DEFAULT_CHUNK_SIZE,
};
use fileshare_core::{
    cdc::How,
    discovery::MemDiscovery,
    engine::{NodeConfig, TransferSummary},
    store::Status,
};
use fileshare_netsim::{
    v4, LinkProfile, LossModel, SimInterface, SimNet, SimQuicConfig, SimRelayServer,
    SimRelayTransport, SimTcpConfig, VpnTunnel,
};
use std::{net::SocketAddr, time::Duration};

async fn run_quic_loss_test(loss_rate: f64, seed: u64, compact: bool, timeout_secs: u64) {
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile {
        latency: Duration::from_millis(10),
        jitter: Duration::from_millis(5),
        loss: LossModel::Iid(loss_rate),
        ..Default::default()
    });

    let qcfg = if loss_rate >= 0.90 {
        SimQuicConfig {
            initial_rtt: Duration::from_millis(5),
            max_idle_timeout: Some(Duration::from_secs(180)),
            keep_alive_interval: Some(Duration::from_millis(250)),
            ..Default::default()
        }
    } else {
        SimQuicConfig::default()
    };

    let (ip_a, ip_b) = common::ipv4_pair();
    let (a, b, _) = make_quic_pair(&net, ip_a, ip_b, qcfg, |c| {
        if loss_rate >= 0.90 {
            c.dial_timeout = Duration::from_secs(30);
            c.handshake_timeout = Duration::from_secs(90);
            c.request_timeout = Duration::from_secs(45);
            c.idle_timeout = Duration::from_secs(120);
            c.keepalive = Duration::from_millis(500);
            c.reconnect_base = Duration::from_millis(10);
            c.reconnect_max = Duration::from_millis(50);
            c.tick = Duration::from_millis(50);
            c.max_inflight = 8;
        }
    })
    .await;

    let rng = net.fork_rng();
    let (src_path, expected) = if compact {
        write_compact_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng)
    } else {
        write_standard_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng)
    };

    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(timeout_secs)).await;
    wait_status(
        &b.node,
        id,
        Duration::from_secs(timeout_secs),
        "receiver complete",
        |t| t.status == Status::Completed,
    )
    .await;
    wait_status(
        &a.node,
        id,
        Duration::from_secs(120),
        "sender complete",
        |t| t.status == Status::Completed,
    )
    .await;

    assert_terminal_completed(&a.node, &b.node, id);
    assert_received_tree_exact(&b.download_dir(), &expected);
    a.assert_outside_untouched();
    b.assert_outside_untouched();
    if loss_rate > 0.0 {
        assert!(net.stats().packets_dropped_loss > 0);
    }
}

#[tokio::test(start_paused = true)]
async fn loss_1_percent_quic() {
    run_quic_loss_test(0.01, replay_seed(1001), false, 120).await;
}

#[tokio::test(start_paused = true)]
async fn loss_10_percent_quic() {
    run_quic_loss_test(0.10, replay_seed(1010), false, 240).await;
}

#[tokio::test(start_paused = true)]
async fn loss_50_percent_quic() {
    // Virtual time. At 50% loss sessions keep dropping and redialling;
    // completion takes 650-930 s across runs, so 900 s failed now and then.
    run_quic_loss_test(0.50, replay_seed(1050), false, 1800).await;
}

async fn run_extreme_loss_test(loss_rate: f64, seed: u64, compact: bool, timeout_secs: u64) {
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile {
        latency: Duration::from_millis(5),
        jitter: Duration::from_millis(2),
        loss: LossModel::Iid(loss_rate),
        ..Default::default()
    });

    let tcp_cfg = SimTcpConfig {
        mss: 1024,
        initial_rto: Duration::from_millis(15),
        max_rto: Duration::from_millis(150),
        idle_timeout: Duration::from_secs(180),
    };

    let disc = MemDiscovery::default();
    let ha = net.add_host("alice", v4(10, 0, 0, 1));
    let hb = net.add_host("bob", v4(10, 0, 0, 2));
    let hr = net.add_host("relay", v4(198, 51, 100, 1));
    let srv = SimRelayServer::start_with_tcp_config(
        net.clone(),
        hr,
        SocketAddr::new(v4(198, 51, 100, 1), 443),
        tcp_cfg.clone(),
    )
    .unwrap();

    let rt_a =
        SimRelayTransport::with_tcp_config(net.clone(), ha, "alice", srv.addr(), tcp_cfg.clone());
    let rt_b = SimRelayTransport::with_tcp_config(net.clone(), hb, "bob", srv.addr(), tcp_cfg);

    let rng = net.fork_rng();
    let sa: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let sb: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let tmp_a = tempfile::tempdir().unwrap();
    let tmp_b = tempfile::tempdir().unwrap();
    let mut cfg_a = fast_node_config(tmp_a.path());
    let mut cfg_b = fast_node_config(tmp_b.path());
    let chunk = if loss_rate >= 0.99 {
        4096
    } else {
        DEFAULT_CHUNK_SIZE
    };
    for c in [&mut cfg_a, &mut cfg_b] {
        c.cut = How::Each(chunk);
        c.dial_timeout = Duration::from_secs(600);
        c.handshake_timeout = Duration::from_secs(600);
        c.request_timeout = Duration::from_secs(120);
        c.idle_timeout = Duration::from_secs(600);
        c.keepalive = Duration::from_secs(15);
        c.reconnect_base = Duration::from_millis(50);
        c.reconnect_max = Duration::from_secs(2);
        c.tick = Duration::from_millis(200);
        c.max_inflight = 8;
    }

    let a = common::spawn_custom_peer(
        "alice",
        ha,
        disc.clone(),
        cfg_a,
        sa,
        vec![(rt_a.clone(), vec![rt_a.address()])],
    )
    .await;
    let b = common::spawn_custom_peer(
        "bob",
        hb,
        disc.clone(),
        cfg_b,
        sb,
        vec![(rt_b.clone(), vec![rt_b.address()])],
    )
    .await;

    // Allow control channels to register under extreme loss.
    tokio::time::sleep(Duration::from_secs(60)).await;

    let (src_path, expected) = if compact {
        write_compact_tree(&a.src_dir(), chunk as usize, &rng)
    } else {
        write_standard_tree(&a.src_dir(), chunk as usize, &rng)
    };

    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(timeout_secs)).await;
    wait_status(
        &b.node,
        id,
        Duration::from_secs(timeout_secs),
        "extreme loss completion",
        |t| t.status == Status::Completed,
    )
    .await;
    wait_status(
        &a.node,
        id,
        Duration::from_secs(3600),
        "extreme loss sender complete",
        |t| t.status == Status::Completed,
    )
    .await;

    assert_terminal_completed(&a.node, &b.node, id);
    assert_received_tree_exact(&b.download_dir(), &expected);
    a.assert_outside_untouched();
    b.assert_outside_untouched();
    assert!(net.stats().packets_dropped_loss > 500);
    srv.crash();
}

#[tokio::test(start_paused = true)]
async fn loss_90_percent_completion() {
    run_extreme_loss_test(0.90, replay_seed(1090), false, 36_000).await;
}

#[tokio::test(start_paused = true)]
async fn loss_99_percent_completion() {
    run_extreme_loss_test(0.99, replay_seed(1099), true, 86_400).await;
}

#[tokio::test(start_paused = true)]
async fn bursty_loss_gilbert_elliott_quic() {
    let seed = replay_seed(2001);
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile {
        latency: Duration::from_millis(15),
        jitter: Duration::from_millis(8),
        loss: LossModel::GilbertElliott {
            p_good_to_bad: 0.08,
            p_bad_to_good: 0.20,
            loss_good: 0.01,
            loss_bad: 0.85,
        },
        ..Default::default()
    });

    let (ip_a, ip_b) = common::ipv4_pair();
    let (a, b, _) = make_quic_pair(&net, ip_a, ip_b, SimQuicConfig::default(), |_| {}).await;
    let rng = net.fork_rng();
    let (src_path, expected) = write_standard_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);

    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(120)).await;
    wait_status(
        &b.node,
        id,
        Duration::from_secs(600),
        "receiver complete",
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
    assert!(net.stats().packets_dropped_loss > 0);
}

#[tokio::test(start_paused = true)]
async fn heavy_reordering_and_duplication_quic() {
    let seed = replay_seed(2002);
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile {
        latency: Duration::from_millis(10),
        jitter: Duration::from_millis(20),
        reorder_prob: 0.65,
        reorder_delay: Duration::from_millis(75),
        duplicate_prob: 0.50,
        ..Default::default()
    });

    let (ip_a, ip_b) = common::ipv4_pair();
    let (a, b, _) = make_quic_pair(&net, ip_a, ip_b, SimQuicConfig::default(), |_| {}).await;
    let rng = net.fork_rng();
    let (src_path, expected) = write_standard_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);

    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(60)).await;
    wait_status(
        &b.node,
        id,
        Duration::from_secs(1800),
        "receiver complete",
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
    let st = net.stats();
    assert!(st.packets_reordered > 0);
    assert!(st.packets_duplicated > 0);
}

#[tokio::test(start_paused = true)]
async fn corruption_and_truncation_quic() {
    let seed = replay_seed(2003);
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile {
        latency: Duration::from_millis(8),
        jitter: Duration::from_millis(3),
        corrupt_prob: 0.20,
        corrupt_max_bits: 4,
        truncate_prob: 0.15,
        ..Default::default()
    });

    let (ip_a, ip_b) = common::ipv4_pair();
    let (a, b, _) = make_quic_pair(&net, ip_a, ip_b, SimQuicConfig::default(), |_| {}).await;
    let rng = net.fork_rng();
    let (src_path, expected) = write_standard_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);

    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(120)).await;
    wait_status(
        &b.node,
        id,
        Duration::from_secs(600),
        "receiver complete",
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
    let st = net.stats();
    assert!(st.packets_corrupted > 0);
    assert!(st.packets_truncated > 0);
}

#[tokio::test(start_paused = true)]
async fn tiny_mtu_and_vpn_encapsulation() {
    let seed = replay_seed(2004);
    let net = SimNet::new(seed);

    // Part 1: QUIC over VPN tunnel with tight MTU (1280 - 80 = 1200 effective MTU)
    // and link MTU 1200 (QUIC PMTU blackhole / minimum MTU).
    net.set_default_profile(LinkProfile {
        latency: Duration::from_millis(12),
        mtu: Some(1200),
        ..Default::default()
    });

    let disc = MemDiscovery::default();
    let ip_a = v4(10, 2, 0, 1);
    let ip_b = v4(10, 2, 0, 2);
    let mut iface_a = SimInterface::new("tun0", vec![ip_a]);
    iface_a.mtu = 1280;
    iface_a.vpn = Some(VpnTunnel {
        overhead_bytes: 80,
        extra_latency: Duration::from_millis(25),
        extra_jitter: Duration::from_millis(5),
    });
    let ha = net.add_host_with_interfaces("alice", vec![iface_a]);
    let hb = net.add_host("bob", ip_b);

    let qcfg = SimQuicConfig {
        initial_mtu: 1200,
        min_mtu: 1200,
        enable_mtu_discovery: true,
        ..Default::default()
    };
    let rng = net.fork_rng();
    let sa: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let sb: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let a = spawn_peer_with_config(
        "alice",
        &net,
        ha,
        disc.clone(),
        |_| {},
        Some(SocketAddr::new(ip_a, 4433)),
        qcfg.clone(),
        None,
        sa,
    )
    .await;
    let b = spawn_peer_with_config(
        "bob",
        &net,
        hb,
        disc.clone(),
        |_| {},
        Some(SocketAddr::new(ip_b, 4433)),
        qcfg,
        None,
        sb,
    )
    .await;

    let (src_path, expected) = write_standard_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(60)).await;
    wait_status(
        &b.node,
        id,
        Duration::from_secs(300),
        "vpn tiny mtu quic complete",
        |t| t.status == Status::Completed,
    )
    .await;
    assert_received_tree_exact(&b.download_dir(), &expected);

    // Part 2: Ultra-tiny MTU (300 bytes) over simulated reliable relay (MSS = 240).
    let net2 = SimNet::new(seed + 1);
    net2.set_default_profile(LinkProfile {
        latency: Duration::from_millis(5),
        mtu: Some(300),
        ..Default::default()
    });
    let disc2 = MemDiscovery::default();
    let h2a = net2.add_host("a2", v4(10, 3, 0, 1));
    let h2b = net2.add_host("b2", v4(10, 3, 0, 2));
    let h2r = net2.add_host("r2", v4(198, 51, 100, 1));
    let srv = SimRelayServer::start_with_mss(
        net2.clone(),
        h2r,
        SocketAddr::new(v4(198, 51, 100, 1), 443),
        240,
    )
    .unwrap();
    let rt_a =
        fileshare_netsim::SimRelayTransport::with_mss(net2.clone(), h2a, "a2", srv.addr(), 240);
    let rt_b =
        fileshare_netsim::SimRelayTransport::with_mss(net2.clone(), h2b, "b2", srv.addr(), 240);

    let tmp_a = tempfile::tempdir().unwrap();
    let a2 = common::spawn_custom_peer(
        "a2",
        h2a,
        disc2.clone(),
        fast_node_config(tmp_a.path()),
        sa,
        vec![(rt_a.clone(), vec![rt_a.address()])],
    )
    .await;
    let tmp_b = tempfile::tempdir().unwrap();
    let b2 = common::spawn_custom_peer(
        "b2",
        h2b,
        disc2.clone(),
        fast_node_config(tmp_b.path()),
        sb,
        vec![(rt_b.clone(), vec![rt_b.address()])],
    )
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let (src2, exp2) = write_compact_tree(&a2.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id2 = send_and_accept(&a2, &b2, &src2, Duration::from_secs(60)).await;
    wait_status(
        &b2.node,
        id2,
        Duration::from_secs(300),
        "tiny mtu 300B relay",
        |t| t.status == Status::Completed,
    )
    .await;
    assert_received_tree_exact(&b2.download_dir(), &exp2);
}

#[tokio::test(start_paused = true)]
async fn bandwidth_throttled_and_congested_queue() {
    let seed = replay_seed(2005);
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile {
        latency: Duration::from_millis(20),
        jitter: Duration::from_millis(4),
        bandwidth_bps: Some(1_000_000), // 1 Mbps
        max_queue_packets: Some(12),
        ..Default::default()
    });

    let (ip_a, ip_b) = common::ipv4_pair();
    let (a, b, _) = make_quic_pair(&net, ip_a, ip_b, SimQuicConfig::default(), |_| {}).await;
    let rng = net.fork_rng();
    let (src_path, expected) = write_standard_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);

    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(60)).await;
    wait_status(
        &b.node,
        id,
        Duration::from_secs(600),
        "congested transfer complete",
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

/// Over a slow connection a large transfer leaves room for small ones from the
/// same device, which are done as soon as they'd be alone.
#[tokio::test(start_paused = true)]
async fn a_large_transfer_shares_a_slow_connection() {
    let net = SimNet::new(replay_seed(2007));
    net.set_default_profile(LinkProfile {
        latency: Duration::from_millis(20),
        bandwidth_bps: Some(8_000_000),
        max_queue_packets: Some(100),
        ..Default::default()
    });
    let (ip_a, ip_b) = common::ipv4_pair();
    let usual = |c: &mut NodeConfig| {
        c.cut = How::BySize;
        c.max_inflight = 64;
    };
    let (a, b, _) = make_quic_pair(&net, ip_a, ip_b, SimQuicConfig::default(), usual).await;
    let rng = net.fork_rng();
    let send = async |name: &str, size: usize| {
        let file = a.src_dir().join(name);
        std::fs::write(&file, rng.random_bytes(size)).unwrap();
        send_and_accept(&a, &b, &file, Duration::from_secs(60)).await
    };
    let large = send("large", 60 << 20).await;
    let (soon, begun) = (Duration::from_secs(20), "the large one has begun");
    wait_status(&b.node, large, soon, begun, |t| t.bytes_done > 4 << 20).await;
    // Several, as it could be chance for one.
    for n in 0..4 {
        let small = send(&format!("small{n}"), 800_000).await;
        let done = |t: &TransferSummary| t.status == Status::Completed;
        wait_status(&b.node, small, Duration::from_secs(12), "a small one", done).await;
    }
    let large = b.node.transfer(&large).unwrap();
    assert_eq!(large.status, Status::Active);
}

#[tokio::test(start_paused = true)]
async fn multi_node_concurrent_transfers() {
    let seed = replay_seed(2006);
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile {
        latency: Duration::from_millis(12),
        jitter: Duration::from_millis(5),
        loss: LossModel::Iid(0.05),
        reorder_prob: 0.10,
        ..Default::default()
    });

    let disc = MemDiscovery::default();
    let ha = net.add_host("alice", v4(10, 4, 0, 1));
    let hb = net.add_host("bob", v4(10, 4, 0, 2));
    let hc = net.add_host("carol", v4(10, 4, 0, 3));
    let rng = net.fork_rng();
    let sa: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let sb: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let sc: [u8; 32] = rng.random_bytes(32).try_into().unwrap();

    let a = spawn_peer_with_config(
        "alice",
        &net,
        ha,
        disc.clone(),
        |_| {},
        Some(SocketAddr::new(v4(10, 4, 0, 1), 4433)),
        SimQuicConfig::default(),
        None,
        sa,
    )
    .await;
    let b = spawn_peer_with_config(
        "bob",
        &net,
        hb,
        disc.clone(),
        |_| {},
        Some(SocketAddr::new(v4(10, 4, 0, 2), 4433)),
        SimQuicConfig::default(),
        None,
        sb,
    )
    .await;
    let c = spawn_peer_with_config(
        "carol",
        &net,
        hc,
        disc.clone(),
        |_| {},
        Some(SocketAddr::new(v4(10, 4, 0, 3), 4433)),
        SimQuicConfig::default(),
        None,
        sc,
    )
    .await;

    let (src_ab, exp_ab) = write_compact_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let (src_cb, exp_cb) = write_compact_tree(&c.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);

    // Rename Carol's bundle dir so both can land in Bob's downloads without filename collision.
    let cb_dir = c.src_dir().join("carol_bundle");
    std::fs::rename(&src_cb, &cb_dir).unwrap();
    let exp_cb_renamed: Vec<(String, Vec<u8>)> = exp_cb
        .into_iter()
        .map(|(rel, d)| (rel.replacen("compact/", "carol_bundle/", 1), d))
        .collect();

    let (id_ab, id_cb) = tokio::join!(
        send_and_accept(&a, &b, &src_ab, Duration::from_secs(60)),
        send_and_accept(&c, &b, &cb_dir, Duration::from_secs(60))
    );

    wait_status(
        &b.node,
        id_ab,
        Duration::from_secs(300),
        "A->B complete",
        |t| t.status == Status::Completed,
    )
    .await;
    wait_status(
        &b.node,
        id_cb,
        Duration::from_secs(300),
        "C->B complete",
        |t| t.status == Status::Completed,
    )
    .await;

    let mut all_expected = exp_ab;
    all_expected.extend(exp_cb_renamed);
    assert_received_tree_exact(&b.download_dir(), &all_expected);
    a.assert_outside_untouched();
    b.assert_outside_untouched();
    c.assert_outside_untouched();
}

/// A slow, buffering path: what the sender has written runs far ahead of
/// what arrived. Its progress is what arrived, from the first chunk on.
#[tokio::test(start_paused = true)]
async fn sender_progress_never_runs_ahead_of_the_receiver() {
    let net = SimNet::new(replay_seed(5108));
    net.set_default_profile(LinkProfile {
        latency: Duration::from_millis(400),
        ..Default::default()
    });
    let (ip_a, ip_b) = common::ipv4_pair();
    let (a, b, _) = make_quic_pair(&net, ip_a, ip_b, SimQuicConfig::default(), |_| {}).await;
    let src = a.src_dir().join("big.bin");
    std::fs::write(&src, vec![7u8; 200 * DEFAULT_CHUNK_SIZE as usize]).unwrap();
    let id = send_and_accept(&a, &b, &src, Duration::from_secs(30)).await;
    loop {
        let sent = a.node.transfer(&id).unwrap();
        let got = b.node.transfer(&id).unwrap();
        assert!(
            sent.bytes_done <= got.bytes_done,
            "sender shows {} of {}, receiver has {}",
            sent.bytes_done,
            sent.bytes_total,
            got.bytes_done
        );
        if sent.status == Status::Completed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
