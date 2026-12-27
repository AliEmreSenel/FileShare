//! Unit and component verification for `SimNet`, NAT models, IPv4/IPv6,
//! VPN encapsulation, `SimQuicTransport`, and `SimRelayServer`.

mod common;

use fileshare_core::transport::Transport;
use fileshare_netsim::{
    v4, v6, FirewallPolicy, LinkProfile, LossModel, NatConfig, NatKind, PacketProto, SimInterface,
    SimNet, SimQuicConfig, SimQuicTransport, SimRelayServer, SimRelayTransport, VpnTunnel,
};
use std::{
    net::{Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test(start_paused = true)]
async fn determinism_same_seed_produces_identical_stats() {
    async fn run_once(seed: u64) -> (u64, u64, u64, u64, u64) {
        let net = SimNet::new(seed);
        net.set_default_profile(LinkProfile {
            latency: Duration::from_millis(15),
            jitter: Duration::from_millis(10),
            loss: LossModel::Iid(0.25),
            duplicate_prob: 0.15,
            reorder_prob: 0.2,
            corrupt_prob: 0.1,
            truncate_prob: 0.05,
            ..Default::default()
        });
        let a = net.add_host("a", v4(10, 1, 0, 1));
        let b = net.add_host("b", v4(10, 1, 0, 2));
        let srv =
            SimRelayServer::start(net.clone(), b, SocketAddr::new(v4(10, 1, 0, 2), 9000)).unwrap();
        let ta = SimRelayTransport::new(net.clone(), a, "a", srv.addr());
        let tb = SimRelayTransport::new(net.clone(), b, "b", srv.addr());
        let mut lb = tb.listen().await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let accept_fut = tokio::spawn(async move {
            let mut link = lb.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let mut got = Vec::new();
            while got.len() < 4096 {
                let n = link.io.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            got
        });

        let mut link_a = ta.dial(&tb.address()).await.unwrap();
        let payload = vec![0x5Au8; 4096];
        link_a.io.write_all(&payload).await.unwrap();
        link_a.io.flush().await.unwrap();
        let got = accept_fut.await.unwrap();
        assert_eq!(got, payload);
        let st = net.stats();
        (
            st.packets_sent,
            st.packets_delivered,
            st.packets_dropped_loss,
            st.packets_corrupted,
            st.packets_duplicated,
        )
    }

    let r1 = run_once(0xDEAD_BEEF_CAFE_0001).await;
    let r2 = run_once(0xDEAD_BEEF_CAFE_0001).await;
    assert_eq!(r1, r2, "identical seed must produce identical packet trace");
}

#[tokio::test(start_paused = true)]
async fn quic_over_ipv6_and_vpn_encapsulation() {
    let net = SimNet::new(101);
    let ip_a = v6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1));
    let ip_b = v6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 2));

    let mut if_a = SimInterface::new("tun0", vec![ip_a]);
    if_a.mtu = 1400;
    if_a.vpn = Some(VpnTunnel {
        overhead_bytes: 80,
        extra_latency: Duration::from_millis(30),
        extra_jitter: Duration::from_millis(5),
    });
    let ha = net.add_host_with_interfaces("a", vec![if_a]);
    let hb = net.add_host("b", ip_b);

    // QUIC initial_mtu 1200 fits inside 1400 - 80 = 1320 VPN MTU.
    let qcfg = SimQuicConfig::default();
    let qa =
        SimQuicTransport::bind(net.clone(), ha, SocketAddr::new(ip_a, 4433), qcfg.clone()).unwrap();
    let qb = SimQuicTransport::bind(net.clone(), hb, SocketAddr::new(ip_b, 4433), qcfg).unwrap();
    let mut lb = qb.listen().await.unwrap();

    let server_task = tokio::spawn(async move {
        let mut link = lb.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let n = link.io.read(&mut buf).await.unwrap();
        link.io.write_all(&buf[..n]).await.unwrap();
        link.io.flush().await.unwrap();
        // Wait for client to close stream cleanly before dropping Connection.
        let _ = link.io.read(&mut buf).await;
    });

    let mut link = qa.dial(&qb.advertised_addresses()[0]).await.unwrap();
    link.io.write_all(b"hello-ipv6-vpn").await.unwrap();
    link.io.flush().await.unwrap();
    let mut reply = vec![0u8; 14];
    link.io.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"hello-ipv6-vpn");
    drop(link);
    server_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn nat_timeout_and_cgnat_and_udp_firewall() {
    let net = SimNet::new(202);
    let mut nat_cfg = NatConfig::new(NatKind::PortRestricted, v4(100, 64, 0, 10));
    nat_cfg.mapping_timeout = Duration::from_secs(10);
    let home_nat = net.add_nat(nat_cfg);
    let cgnat = net.add_nat(NatConfig::new(
        NatKind::SymmetricSequential,
        v4(203, 0, 113, 5),
    ));

    let client = net.add_host("client", v4(192, 168, 1, 2));
    net.set_nat_chain(client, vec![home_nat, cgnat]);
    let srv = net.add_host("srv", v4(198, 51, 100, 1));

    let mapped = net
        .stun_probe(
            client,
            PacketProto::Udp,
            SocketAddr::new(v4(192, 168, 1, 2), 5000),
            SocketAddr::new(v4(198, 51, 100, 1), 3478),
        )
        .unwrap();
    assert_eq!(mapped.ip(), v4(203, 0, 113, 5));
    assert_eq!(net.nat_mapping_count(home_nat), 1);
    assert_eq!(net.nat_mapping_count(cgnat), 1);

    // Advance past home NAT mapping timeout (10s).
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_eq!(net.nat_mapping_count(home_nat), 0);

    // UDP-blocking firewall drops QUIC dials while allowing relay TCP.
    net.set_firewall(
        client,
        FirewallPolicy {
            block_all_udp: true,
            ..Default::default()
        },
    );
    let quic = |host, ip| {
        let at = SocketAddr::new(ip, 4433);
        SimQuicTransport::bind(net.clone(), host, at, SimQuicConfig::default()).unwrap()
    };
    let (from, to) = (
        quic(client, v4(192, 168, 1, 2)),
        quic(srv, v4(198, 51, 100, 1)),
    );
    let _listens = to.listen().await.unwrap();
    let at = to.advertised_addresses().remove(0);
    let dial = tokio::time::timeout(Duration::from_secs(60), from.dial(&at)).await;
    assert!(!matches!(dial, Ok(Ok(_))), "it got through");
    let dropped = net.stats().packets_dropped_firewall;
    assert!(dropped > 0);
    drop(from);
    let relay_srv =
        SimRelayServer::start(net.clone(), srv, SocketAddr::new(v4(198, 51, 100, 1), 443)).unwrap();
    let rt_srv = SimRelayTransport::new(net.clone(), srv, "srv", relay_srv.addr());
    let rt_cli = SimRelayTransport::new(net.clone(), client, "cli", relay_srv.addr());
    let mut l = rt_srv.listen().await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    let srv_task = tokio::spawn(async move {
        let mut link = l.accept().await.unwrap();
        let mut b = [0u8; 4];
        link.io.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ping");
    });
    let mut c_link = rt_cli.dial(&rt_srv.address()).await.unwrap();
    c_link.io.write_all(b"ping").await.unwrap();
    c_link.io.flush().await.unwrap();
    srv_task.await.unwrap();
}
