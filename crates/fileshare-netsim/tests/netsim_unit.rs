//! Unit and component verification for `SimNet`, NAT models, IPv4/IPv6,
//! VPN encapsulation, `SimQuicTransport`, and `SimRelayServer`.

mod common;

use fileshare_core::transport::Transport;
use fileshare_netsim::{v4, LinkProfile, LossModel, SimNet, SimRelayServer, SimRelayTransport};
use std::{net::SocketAddr, time::Duration};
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
