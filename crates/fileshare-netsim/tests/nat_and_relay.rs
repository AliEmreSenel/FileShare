//! Exhaustive NAT matrix tests:
//! - All 5x5 = 25 `(NatKind, NatKind)` pairs via relay and direct/hole-punched paths.
//! - Hairpinning ON vs OFF for single NAT and shared CGNAT.
//! - CGNAT (two NAT layers).
//! - Firewall blocking all UDP forcing relay fallback.

mod common;

use common::{
    assert_received_tree_exact, assert_terminal_completed, replay_seed, send_and_accept,
    spawn_peer_with_config, wait_status, write_compact_tree, DEFAULT_CHUNK_SIZE,
};
use fileshare_core::{discovery::MemDiscovery, engine::Status, transport::Address};
use fileshare_netsim::{
    v4, FirewallPolicy, LinkProfile, NatConfig, NatKind, PacketProto, SimNet, SimQuicConfig,
    SimRelayServer,
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

#[tokio::test(start_paused = true)]
async fn every_nat_pair_via_relay_and_direct_hole_punch() {
    let seed = replay_seed(3001);
    let base_net = SimNet::new(seed);
    let root_rng = base_net.fork_rng();

    // Test all 25 (NatKind, NatKind) combinations!
    // When both sides are behind NAT, direct hole-punching over UDP works for
    // compatible endpoint-independent/cone pairs when ports are punched, while
    // symmetric-to-symmetric or symmetric-to-port-restricted must fall back cleanly
    // to the relay transport registered on the same Nodes.
    for (i, &kind_a) in NatKind::ALL.iter().enumerate() {
        for (j, &kind_b) in NatKind::ALL.iter().enumerate() {
            let pair_seed = root_rng.next_u64();
            let net = SimNet::new(pair_seed);
            net.set_default_profile(LinkProfile::lan());

            let nat_a = net.add_nat(NatConfig::new(kind_a, v4(203, 0, 113, (10 + i) as u8)));
            let nat_b = net.add_nat(NatConfig::new(kind_b, v4(203, 0, 114, (10 + j) as u8)));

            let ip_a = v4(192, 168, 1, 10);
            let ip_b = v4(192, 168, 2, 10);
            let ip_r = v4(198, 51, 100, 1);

            let ha = net.add_host("alice", ip_a);
            let hb = net.add_host("bob", ip_b);
            let hr = net.add_host("relay", ip_r);
            net.set_nat_chain(ha, vec![nat_a]);
            net.set_nat_chain(hb, vec![nat_b]);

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
                Some(SocketAddr::new(ip_a, 4433)),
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
                Some(SocketAddr::new(ip_b, 4433)),
                SimQuicConfig::default(),
                Some(&srv),
                sb,
            )
            .await;

            // Give relay listener registration a moment to settle.
            tokio::time::sleep(Duration::from_millis(50)).await;

            // If neither side is Symmetric, simulate STUN mapping discovery +
            // simultaneous UDP hole-punching so direct QUIC succeeds too!
            if !kind_a.is_symmetric() && !kind_b.is_symmetric() {
                let pub_a = net
                    .stun_probe(
                        ha,
                        PacketProto::Udp,
                        SocketAddr::new(ip_a, 4433),
                        SocketAddr::new(ip_r, 3478),
                    )
                    .unwrap();
                let pub_b = net
                    .stun_probe(
                        hb,
                        PacketProto::Udp,
                        SocketAddr::new(ip_b, 4433),
                        SocketAddr::new(ip_r, 3478),
                    )
                    .unwrap();
                // Punch holes in each NAT toward the peer's public mapped address.
                let _ = net.stun_probe(ha, PacketProto::Udp, SocketAddr::new(ip_a, 4433), pub_b);
                let _ = net.stun_probe(hb, PacketProto::Udp, SocketAddr::new(ip_b, 4433), pub_a);
                a.node.add_peer_address(
                    b.node.peer_id(),
                    Address::new(format!("quic://{pub_b}")).unwrap(),
                );
                b.node.add_peer_address(
                    a.node.peer_id(),
                    Address::new(format!("quic://{pub_a}")).unwrap(),
                );
            }

            let (src_path, expected) =
                write_compact_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
            let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(30)).await;
            wait_status(
                &b.node,
                id,
                Duration::from_secs(120),
                "nat pair complete",
                |t| t.status == Status::Completed,
            )
            .await;
            wait_status(
                &a.node,
                id,
                Duration::from_secs(30),
                "nat pair sender",
                |t| t.status == Status::Completed,
            )
            .await;

            assert_terminal_completed(&a.node, &b.node, id);
            assert_received_tree_exact(&b.download_dir(), &expected);
            a.assert_outside_untouched();
            b.assert_outside_untouched();
            // The relay would hide that they don't get through to each other.
            let direct = !kind_a.is_symmetric() && !kind_b.is_symmetric();
            let paths = b.node.transfer(&id).unwrap().paths;
            assert_eq!(
                paths.iter().any(|p| !p.relayed),
                direct,
                "{kind_a:?} and {kind_b:?}: {paths:?}"
            );
            srv.crash();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn direct_hole_punch_without_relay_between_cone_nats() {
    let seed = replay_seed(3002);
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile::wan());

    let nat_a = net.add_nat(NatConfig::new(NatKind::PortRestricted, v4(203, 0, 113, 1)));
    let nat_b = net.add_nat(NatConfig::new(
        NatKind::AddressRestricted,
        v4(203, 0, 114, 1),
    ));

    let ip_a = v4(192, 168, 10, 2);
    let ip_b = v4(192, 168, 20, 2);
    let ha = net.add_host("alice", ip_a);
    let hb = net.add_host("bob", ip_b);
    net.set_nat_chain(ha, vec![nat_a]);
    net.set_nat_chain(hb, vec![nat_b]);

    let disc = MemDiscovery::default();
    let rng = net.fork_rng();
    let sa: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let sb: [u8; 32] = rng.random_bytes(32).try_into().unwrap();

    // No relay configured at all — must succeed purely over direct QUIC via NAT hole punch!
    let a = spawn_peer_with_config(
        "alice",
        &net,
        ha,
        disc.clone(),
        |_| {},
        Some(SocketAddr::new(ip_a, 4433)),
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
        Some(SocketAddr::new(ip_b, 4433)),
        SimQuicConfig::default(),
        None,
        sb,
    )
    .await;

    let stun = SocketAddr::new(v4(198, 51, 100, 99), 3478);
    let pub_a = net
        .stun_probe(ha, PacketProto::Udp, SocketAddr::new(ip_a, 4433), stun)
        .unwrap();
    let pub_b = net
        .stun_probe(hb, PacketProto::Udp, SocketAddr::new(ip_b, 4433), stun)
        .unwrap();
    let _ = net.stun_probe(ha, PacketProto::Udp, SocketAddr::new(ip_a, 4433), pub_b);
    let _ = net.stun_probe(hb, PacketProto::Udp, SocketAddr::new(ip_b, 4433), pub_a);

    a.node.add_peer_address(
        b.node.peer_id(),
        Address::new(format!("quic://{pub_b}")).unwrap(),
    );
    b.node.add_peer_address(
        a.node.peer_id(),
        Address::new(format!("quic://{pub_a}")).unwrap(),
    );

    let (src_path, expected) = write_compact_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(30)).await;
    wait_status(
        &b.node,
        id,
        Duration::from_secs(120),
        "direct NAT punch complete",
        |t| t.status == Status::Completed,
    )
    .await;
    assert_received_tree_exact(&b.download_dir(), &expected);
}

#[tokio::test(start_paused = true)]
async fn hairpinning_on_vs_off_and_cgnat_hairpin() {
    // 1. Hairpin ON: two peers behind the same FullCone NAT communicate directly
    // via its public IP without any relay.
    let seed = replay_seed(3003);
    let net = SimNet::new(seed);
    let mut cfg = NatConfig::new(NatKind::FullCone, v4(203, 0, 113, 50));
    cfg.hairpinning = true;
    let shared_nat = net.add_nat(cfg);

    let ip_a = v4(192, 168, 1, 10);
    let ip_b = v4(192, 168, 1, 11);
    let ha = net.add_host("alice", ip_a);
    let hb = net.add_host("bob", ip_b);
    net.set_nat_chain(ha, vec![shared_nat]);
    net.set_nat_chain(hb, vec![shared_nat]);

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
        Some(SocketAddr::new(ip_a, 4433)),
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
        Some(SocketAddr::new(ip_b, 4434)),
        SimQuicConfig::default(),
        None,
        sb,
    )
    .await;

    let stun = SocketAddr::new(v4(198, 51, 100, 99), 3478);
    let pub_b = net
        .stun_probe(hb, PacketProto::Udp, SocketAddr::new(ip_b, 4434), stun)
        .unwrap();
    assert_eq!(pub_b.ip(), v4(203, 0, 113, 50));
    a.node.add_peer_address(
        b.node.peer_id(),
        Address::new(format!("quic://{pub_b}")).unwrap(),
    );

    let (src, exp) = write_compact_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id = send_and_accept(&a, &b, &src, Duration::from_secs(30)).await;
    wait_status(
        &b.node,
        id,
        Duration::from_secs(120),
        "hairpin direct complete",
        |t| t.status == Status::Completed,
    )
    .await;
    assert_received_tree_exact(&b.download_dir(), &exp);

    // 2. Hairpin OFF + CGNAT: direct hairpin packets are dropped, so Nodes fall back to relay.
    let net2 = SimNet::new(seed + 10);
    let home1 = net2.add_nat(NatConfig::new(NatKind::PortRestricted, v4(100, 64, 0, 1)));
    let home2 = net2.add_nat(NatConfig::new(NatKind::PortRestricted, v4(100, 64, 0, 2)));
    let mut cgnat_cfg = NatConfig::new(NatKind::FullCone, v4(203, 0, 113, 77));
    cgnat_cfg.hairpinning = false;
    let cgnat = net2.add_nat(cgnat_cfg);

    let h2a = net2.add_host("a", v4(192, 168, 1, 2));
    let h2b = net2.add_host("b", v4(192, 168, 1, 2)); // overlapping private RFC1918 IP!
    let h2r = net2.add_host("r", v4(198, 51, 100, 1));
    net2.set_nat_chain(h2a, vec![home1, cgnat]);
    net2.set_nat_chain(h2b, vec![home2, cgnat]);

    let srv = SimRelayServer::start(net2.clone(), h2r, SocketAddr::new(v4(198, 51, 100, 1), 443))
        .unwrap();
    let disc2 = MemDiscovery::default();
    let a2 = spawn_peer_with_config(
        "a",
        &net2,
        h2a,
        disc2.clone(),
        |_| {},
        Some(SocketAddr::new(v4(192, 168, 1, 2), 4433)),
        SimQuicConfig::default(),
        Some(&srv),
        sa,
    )
    .await;
    let b2 = spawn_peer_with_config(
        "b",
        &net2,
        h2b,
        disc2.clone(),
        |_| {},
        Some(SocketAddr::new(v4(192, 168, 1, 2), 4433)),
        SimQuicConfig::default(),
        Some(&srv),
        sb,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let pub_b2 = net2
        .stun_probe(
            h2b,
            PacketProto::Udp,
            SocketAddr::new(v4(192, 168, 1, 2), 4433),
            stun,
        )
        .unwrap();
    a2.node.add_peer_address(
        b2.node.peer_id(),
        Address::new(format!("quic://{pub_b2}")).unwrap(),
    );

    let (src2, exp2) = write_compact_tree(&a2.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id2 = send_and_accept(&a2, &b2, &src2, Duration::from_secs(30)).await;
    wait_status(
        &b2.node,
        id2,
        Duration::from_secs(120),
        "no-hairpin cgnat relay fallback",
        |t| t.status == Status::Completed,
    )
    .await;
    assert_received_tree_exact(&b2.download_dir(), &exp2);
    assert!(net2.stats().packets_dropped_nat > 0);
}

#[tokio::test(start_paused = true)]
async fn udp_blocked_firewall_forces_relay_fallback() {
    let seed = replay_seed(3004);
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile::wan());

    let ip_a = IpAddr::V4(Ipv4Addr::new(10, 5, 0, 1));
    let ip_b = IpAddr::V4(Ipv4Addr::new(10, 5, 0, 2));
    let ip_r = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let ha = net.add_host("alice", ip_a);
    let hb = net.add_host("bob", ip_b);
    let hr = net.add_host("relay", ip_r);

    // Block ALL UDP on Alice!
    net.set_firewall(
        ha,
        FirewallPolicy {
            block_all_udp: true,
            ..Default::default()
        },
    );

    let srv = SimRelayServer::start(net.clone(), hr, SocketAddr::new(ip_r, 443)).unwrap();
    let disc = MemDiscovery::default();
    let rng = net.fork_rng();
    let sa: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let sb: [u8; 32] = rng.random_bytes(32).try_into().unwrap();

    // Both nodes register BOTH QUIC and Relay transports; QUIC is blocked by firewall.
    let a = spawn_peer_with_config(
        "alice",
        &net,
        ha,
        disc.clone(),
        |_| {},
        Some(SocketAddr::new(ip_a, 4433)),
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
        Some(SocketAddr::new(ip_b, 4433)),
        SimQuicConfig::default(),
        Some(&srv),
        sb,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let (src_path, expected) = write_compact_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(30)).await;
    let summary = wait_status(
        &b.node,
        id,
        Duration::from_secs(120),
        "relay fallback complete",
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
    assert!(
        net.stats().packets_dropped_firewall > 0,
        "UDP attempts must hit firewall"
    );
    assert!(
        summary.paths.is_empty() || summary.paths.iter().all(|p| p.relayed),
        "active path should be relayed"
    );
}
