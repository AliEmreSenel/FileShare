//! Property-based / seeded chaos schedule fuzzing.
//!
//! Runs random sequences of packet loss, bursty loss, reordering, duplication,
//! corruption, truncation, interface flaps, IP handovers, partitions, UDP
//! firewall blocks, pause/resume, and node/relay crash/restarts.
//!
//! Any failure prints the exact `u64` seed so it can be replayed via:
//! `FILESHARE_NETSIM_SEED=<seed> cargo test -p fileshare-netsim --test chaos_fuzz`

mod common;

use common::{
    assert_received_tree_exact, assert_terminal_completed, send_and_accept, spawn_peer_with_config,
    wait_status, write_compact_tree, DEFAULT_CHUNK_SIZE,
};
use fileshare_core::{
    discovery::MemDiscovery,
    engine::Node,
    store::{RateLimits, Status},
    transport::Address,
};
use fileshare_netsim::{
    v4, FirewallPolicy, LinkProfile, LossModel, NatConfig, NatKind, SimNet, SimQuicConfig,
    SimRelayServer, SimRng,
};
use std::{net::SocketAddr, time::Duration};

/// How much happened while it ran, and in all.
async fn run_fuzz_schedule(seed: u64) -> [usize; 2] {
    if std::env::var_os("RUST_LOG").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
    }
    let rng = SimRng::new(seed);
    let net = SimNet::new(rng.next_u64());
    net.set_default_profile(LinkProfile::wan());

    let use_nat = rng.chance(0.5);
    let ip_a = v4(10, 40, 0, 1);
    let ip_b = v4(10, 40, 0, 2);
    let ip_r = v4(198, 51, 100, 1);
    let ha = net.add_host("alice", ip_a);
    let hb = net.add_host("bob", ip_b);
    let hr = net.add_host("relay", ip_r);

    if use_nat {
        let ka = NatKind::ALL[rng.choose_index(NatKind::ALL.len())];
        let kb = NatKind::ALL[rng.choose_index(NatKind::ALL.len())];
        let na = net.add_nat(NatConfig::new(ka, v4(203, 0, 113, 10)));
        let nb = net.add_nat(NatConfig::new(kb, v4(203, 0, 113, 20)));
        net.set_nat_chain(ha, vec![na]);
        net.set_nat_chain(hb, vec![nb]);
    }

    let srv = SimRelayServer::start(net.clone(), hr, SocketAddr::new(ip_r, 443)).unwrap();
    let disc = MemDiscovery::default();
    let sa: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let sb: [u8; 32] = rng.random_bytes(32).try_into().unwrap();

    let bind_a = if use_nat {
        None
    } else {
        Some(SocketAddr::new(ip_a, 4433))
    };
    let bind_b = if use_nat {
        None
    } else {
        Some(SocketAddr::new(ip_b, 4433))
    };
    let mut current_ip_a = ip_a;
    let mut current_port_a = 4433u16;

    let mut a = spawn_peer_with_config(
        "alice",
        &net,
        ha,
        disc.clone(),
        |_| {},
        bind_a,
        SimQuicConfig::default(),
        Some(&srv),
        sa,
    )
    .await;
    let mut b = spawn_peer_with_config(
        "bob",
        &net,
        hb,
        disc.clone(),
        |_| {},
        bind_b,
        SimQuicConfig::default(),
        Some(&srv),
        sb,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(60)).await;

    let (src_path, expected) = write_compact_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(60)).await;

    // So slow that it isn't over before most of this.
    let slowly = |node: &Node| {
        node.set_rate_limits(RateLimits {
            upload: Some(5_000),
            ..Default::default()
        })
    };
    slowly(&a.node);
    let steps = rng.gen_range_usize(6, 11);
    let mut running = 0;
    for _step in 0..steps {
        let t = b.node.transfer(&id);
        running += usize::from(t.is_some_and(|t| t.status == Status::Active));
        let action = rng.gen_range_usize(0, 10);
        match action {
            0 => {
                // Random IID loss + jitter.
                let loss = (rng.gen_range_usize(5, 45) as f64) / 100.0;
                net.set_default_profile(LinkProfile {
                    latency: Duration::from_millis(rng.gen_range_usize(5, 40) as u64),
                    jitter: Duration::from_millis(rng.gen_range_usize(0, 20) as u64),
                    loss: LossModel::Iid(loss),
                    ..Default::default()
                });
            }
            1 => {
                // Gilbert-Elliott bursty loss.
                net.set_default_profile(LinkProfile {
                    latency: Duration::from_millis(15),
                    loss: LossModel::GilbertElliott {
                        p_good_to_bad: 0.1,
                        p_bad_to_good: 0.25,
                        loss_good: 0.02,
                        loss_bad: 0.80,
                    },
                    ..Default::default()
                });
            }
            2 => {
                // Reordering + duplication + bit corruption.
                net.set_default_profile(LinkProfile {
                    latency: Duration::from_millis(10),
                    reorder_prob: 0.4,
                    reorder_delay: Duration::from_millis(50),
                    duplicate_prob: 0.35,
                    corrupt_prob: 0.12,
                    truncate_prob: 0.05,
                    ..Default::default()
                });
            }
            3 => {
                // Interface flap on sender or receiver.
                let target = if rng.chance(0.5) { ha } else { hb };
                net.set_interface_up(target, "eth0", false);
                tokio::time::sleep(Duration::from_millis(rng.gen_range_usize(150, 500) as u64))
                    .await;
                net.set_interface_up(target, "eth0", true);
            }
            4 => {
                // Partition for 5s..180s virtual time, then heal.
                net.partition(ha, hb);
                let dur = Duration::from_secs(rng.gen_range_usize(5, 180) as u64);
                tokio::time::sleep(dur).await;
                net.heal_all();
            }
            5 => {
                // Crash & restart sender or receiver from same state dir.
                if rng.chance(0.5) {
                    a.restart_node(
                        &net,
                        bind_a.map(|_| SocketAddr::new(current_ip_a, current_port_a)),
                        SimQuicConfig::default(),
                        Some(&srv),
                    )
                    .await;
                    slowly(&a.node);
                } else {
                    b.restart_node(&net, bind_b, SimQuicConfig::default(), Some(&srv))
                        .await;
                }
            }
            6 => {
                // Crash & restart relay server.
                srv.crash();
                tokio::time::sleep(Duration::from_millis(rng.gen_range_usize(200, 800) as u64))
                    .await;
                srv.restart().unwrap();
            }
            7 => {
                // Pause then resume on a random side.
                let side = if rng.chance(0.5) { &a } else { &b };
                let _ = side.node.pause(id);
                tokio::time::sleep(Duration::from_millis(300)).await;
                let _ = side.node.resume(id);
            }
            8 => {
                // Block UDP temporarily to force relay fallback.
                net.set_firewall(
                    ha,
                    FirewallPolicy {
                        block_all_udp: true,
                        ..Default::default()
                    },
                );
                tokio::time::sleep(Duration::from_millis(400)).await;
                net.set_firewall(ha, FirewallPolicy::default());
            }
            _ => {
                // IP handover if direct QUIC is active.
                if !use_nat {
                    let octet = rng.gen_range_usize(10, 200) as u8;
                    current_ip_a = v4(172, 16, 0, octet);
                    current_port_a = rng.gen_range_u16_inclusive(4500, 9000);
                    net.renumber_interface(ha, "eth0", vec![current_ip_a]);
                    if let Some(q) = &a.quic {
                        if let Ok(new_sock) =
                            q.rebind(SocketAddr::new(current_ip_a, current_port_a))
                        {
                            let addr = Address::new(format!("quic://{new_sock}")).unwrap();
                            a.node.add_advertised_address(addr.clone());
                            b.node.add_peer_address(a.node.peer_id(), addr);
                            a.node.announce().await;
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(rng.gen_range_usize(100, 400) as u64)).await;
    }

    // Heal transient network outages & faults so transfer can finish cleanly.
    a.node.set_rate_limits(RateLimits::default());
    net.heal_all();
    net.set_interface_up(ha, "eth0", true);
    net.set_interface_up(hb, "eth0", true);
    net.set_firewall(ha, FirewallPolicy::default());
    net.set_firewall(hb, FirewallPolicy::default());
    net.set_default_profile(LinkProfile::wan());

    wait_status(
        &b.node,
        id,
        Duration::from_secs(600),
        "fuzz receiver complete",
        |t| t.status == Status::Completed,
    )
    .await;
    wait_status(
        &a.node,
        id,
        Duration::from_secs(120),
        "fuzz sender complete",
        |t| t.status == Status::Completed,
    )
    .await;

    assert_terminal_completed(&a.node, &b.node, id);
    assert_received_tree_exact(&b.download_dir(), &expected);
    a.assert_outside_untouched();
    b.assert_outside_untouched();
    [running, steps]
}

struct SeedGuard(u64);
impl Drop for SeedGuard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "\n==========================================================\n\
                 CHAOS FUZZ FAILED — replay with:\n\
                 FILESHARE_NETSIM_SEED={} cargo test -p fileshare-netsim --test chaos_fuzz\n\
                 ==========================================================\n",
                self.0
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn chaos_schedule_fuzz_suite() {
    if let Ok(s) = std::env::var("FILESHARE_NETSIM_SEED") {
        let seed: u64 = s.parse().expect("invalid FILESHARE_NETSIM_SEED");
        let _guard = SeedGuard(seed);
        run_fuzz_schedule(seed).await;
        return;
    }

    let known = [
        0x1111_2222_3333_4444,
        0xABCD_EF01_2345_6789,
        0xCAFE_BABE_0000_0001,
        0xDEAD_BEEF_9988_7766,
        0x0000_0000_0000_002A,
        0x5555_AAAA_1234_5678,
        0x7777_8888_9999_AAAA,
        0xFEED_FACE_B00C_0007,
        0x3141_5926_5358_9793,
        0x2718_2818_2845_9045,
        // This one failed once.
        0xE04D_3F09_37D4_A8DD,
    ];
    let new = std::iter::repeat_with(rand::random::<u64>).take(5);
    let mut all = [0; 2];
    for seed in known.into_iter().chain(new) {
        let _guard = SeedGuard(seed);
        let [running, steps] = run_fuzz_schedule(seed).await;
        eprintln!("{running} of {steps}");
        all = [all[0] + running, all[1] + steps];
    }
    assert!(
        all[0] * 2 > all[1],
        "too much happened when it was over: {all:?}"
    );
}
