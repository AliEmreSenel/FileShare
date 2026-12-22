//! Tests for IP address changes (Wi-Fi -> cellular handover), multi-interface
//! IPv4/IPv6 failover, rapid interface flaps, and network partitions lasting
//! 1 minute, 1 hour, and 1 week of virtual time.

mod common;

use common::{
    assert_received_tree_exact, assert_terminal_completed, make_quic_pair, replay_seed,
    send_and_accept, spawn_custom_peer, wait_status, write_standard_tree, DEFAULT_CHUNK_SIZE,
};
use fileshare_core::{discovery::MemDiscovery, store::Status, transport::Address};
use fileshare_netsim::{
    v4, v6, LinkProfile, LossModel, SimInterface, SimNet, SimQuicConfig, SimQuicTransport,
};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

#[tokio::test(start_paused = true)]
async fn address_change_mid_transfer_handover() {
    let seed = replay_seed(4001);
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile::wan());

    let ip_a1 = v4(10, 10, 0, 1);
    let ip_a2 = v4(172, 20, 10, 5);
    let ip_b = v4(10, 10, 0, 2);

    let (a, b, _) = make_quic_pair(&net, ip_a1, ip_b, SimQuicConfig::default(), |_| {}).await;
    let rng = net.fork_rng();
    let (src_path, expected) = write_standard_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);

    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(30)).await;
    wait_status(
        &b.node,
        id,
        Duration::from_secs(60),
        "initial progress",
        |t| t.bytes_done > 150_000,
    )
    .await;

    // Simulate Wi-Fi -> Cellular handover: renumber Alice's interface and rebind QUIC socket.
    net.renumber_interface(a.host, "eth0", vec![ip_a2]);
    let new_local = a
        .quic
        .as_ref()
        .unwrap()
        .rebind(SocketAddr::new(ip_a2, 5500))
        .unwrap();
    let new_addr = Address::new(format!("quic://{new_local}")).unwrap();
    a.node.add_advertised_address(new_addr.clone());
    b.node.add_peer_address(a.node.peer_id(), new_addr);
    a.node.announce().await;

    wait_status(
        &b.node,
        id,
        Duration::from_secs(180),
        "complete after handover",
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
async fn multi_interface_ipv4_ipv6_failover() {
    let seed = replay_seed(4002);
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile::wan());

    let a_v4 = v4(10, 20, 0, 1);
    let a_v6 = v6(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 1));
    let b_v4 = v4(10, 20, 0, 2);
    let b_v6 = v6(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 2));
    let b_alt = v4(10, 21, 0, 2);

    let ha = net.add_host_with_interfaces(
        "alice",
        vec![
            SimInterface::new("eth0", vec![a_v4]),
            SimInterface::new("ip6", vec![a_v6]),
        ],
    );
    let hb = net.add_host_with_interfaces(
        "bob",
        vec![
            SimInterface::new("eth0", vec![b_v4]),
            SimInterface::new("eth1", vec![b_alt]),
            SimInterface::new("ip6", vec![b_v6]),
        ],
    );

    let disc = MemDiscovery::default();
    let rng = net.fork_rng();
    let sa: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let sb: [u8; 32] = rng.random_bytes(32).try_into().unwrap();

    // Dual-stack wildcard QUIC socket on both hosts (`[::]:4433`? We bind separate v4 + v6
    // or v6 wildcard; here bind `[::]:4433` which SimNet accepts for both v4 and v6!).
    let qa = SimQuicTransport::bind(
        net.clone(),
        ha,
        SocketAddr::new(v6(Ipv6Addr::UNSPECIFIED), 4433),
        SimQuicConfig::default(),
    )
    .unwrap();
    let qb = SimQuicTransport::bind(
        net.clone(),
        hb,
        SocketAddr::new(v6(Ipv6Addr::UNSPECIFIED), 4433),
        SimQuicConfig::default(),
    )
    .unwrap();

    let tmp_a = tempfile::tempdir().unwrap();
    let tmp_b = tempfile::tempdir().unwrap();
    let a = spawn_custom_peer(
        "alice",
        ha,
        disc.clone(),
        common::fast_node_config(tmp_a.path()),
        sa,
        vec![(qa.clone(), qa.advertised_addresses())],
    )
    .await;
    let b = spawn_custom_peer(
        "bob",
        hb,
        disc.clone(),
        common::fast_node_config(tmp_b.path()),
        sb,
        vec![(qb.clone(), qb.advertised_addresses())],
    )
    .await;

    let (src_path, expected) = write_standard_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(30)).await;
    wait_status(
        &b.node,
        id,
        Duration::from_secs(60),
        "initial progress",
        |t| t.bytes_done > 100_000,
    )
    .await;

    // Bring down Bob's primary IPv4 interface; traffic must fail over to IPv6/alt interface!
    net.set_interface_up(hb, "eth0", false);

    wait_status(
        &b.node,
        id,
        Duration::from_secs(240),
        "failover complete",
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
}

#[tokio::test(start_paused = true)]
async fn interface_flaps_mid_transfer() {
    let seed = replay_seed(4003);
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile {
        latency: Duration::from_millis(12),
        loss: LossModel::Iid(0.05),
        ..Default::default()
    });

    let (ip_a, ip_b) = (IpAddr::V4(Ipv4Addr::new(10, 30, 0, 1)), v4(10, 30, 0, 2));
    let (a, b, _) = make_quic_pair(&net, ip_a, ip_b, SimQuicConfig::default(), |_| {}).await;
    let rng = net.fork_rng();
    let (src_path, expected) = write_standard_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);

    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(30)).await;
    wait_status(&b.node, id, Duration::from_secs(60), "some progress", |t| {
        t.bytes_done > 0
    })
    .await;

    // Flap Bob's interface up and down 8 times mid-transfer.
    for cycle in 0..8 {
        net.set_interface_up(b.host, "eth0", false);
        tokio::time::sleep(Duration::from_millis(400 + (cycle % 3) * 200)).await;
        net.set_interface_up(b.host, "eth0", true);
        tokio::time::sleep(Duration::from_millis(600)).await;
    }

    wait_status(
        &b.node,
        id,
        Duration::from_secs(240),
        "complete after flaps",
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
}

use std::net::IpAddr;

async fn run_partition_duration_test(duration: Duration, seed: u64) {
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile::wan());

    let (ip_a, ip_b) = common::ipv4_pair();
    let (a, b, _) = make_quic_pair(&net, ip_a, ip_b, SimQuicConfig::default(), |c| {
        // Use realistic ticker/backoff for multi-day virtual outages so 1 week
        // advances in milliseconds of wall time.
        c.tick = Duration::from_secs(2);
        c.reconnect_base = Duration::from_millis(200);
        c.reconnect_max = Duration::from_secs(60);
        c.dial_timeout = Duration::from_secs(3);
    })
    .await;

    let rng = net.fork_rng();
    let (src_path, expected) = write_standard_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(30)).await;

    wait_status(
        &b.node,
        id,
        Duration::from_secs(60),
        "pre-partition progress",
        |t| t.bytes_done > 80_000,
    )
    .await;

    // Partition completely for `duration` of virtual time.
    net.partition(a.host, b.host);
    tokio::time::sleep(duration).await;

    let mid_b = b.node.transfer(&id).unwrap();
    let mid_a = a.node.transfer(&id).unwrap();
    assert_eq!(
        mid_b.status,
        Status::Active,
        "receiver gave up during {duration:?} partition"
    );
    assert_eq!(
        mid_a.status,
        Status::Active,
        "sender gave up during {duration:?} partition"
    );
    assert!(net.stats().packets_dropped_partition > 0);

    // Heal and verify transfer resumes cleanly from persisted progress!
    net.heal(a.host, b.host);
    wait_status(
        &b.node,
        id,
        Duration::from_secs(300),
        "post-heal complete",
        |t| t.status == Status::Completed,
    )
    .await;
    wait_status(
        &a.node,
        id,
        Duration::from_secs(120),
        "sender post-heal complete",
        |t| t.status == Status::Completed,
    )
    .await;

    assert_terminal_completed(&a.node, &b.node, id);
    assert_received_tree_exact(&b.download_dir(), &expected);
    a.assert_outside_untouched();
    b.assert_outside_untouched();
}

#[tokio::test(start_paused = true)]
async fn partition_1_minute_then_heal() {
    run_partition_duration_test(Duration::from_secs(60), replay_seed(4010)).await;
}

#[tokio::test(start_paused = true)]
async fn partition_1_hour_then_heal() {
    run_partition_duration_test(Duration::from_secs(3600), replay_seed(4011)).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "slow (>60s wall time in debug due to ~20k QUIC dial attempts over 1 week of virtual time); run with -- --ignored"]
async fn partition_1_week_then_heal() {
    run_partition_duration_test(Duration::from_secs(7 * 86_400), replay_seed(4012)).await;
}
