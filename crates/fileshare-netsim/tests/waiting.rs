//! On a slow line, what's new doesn't wait behind all that's being sent.

mod common;

use common::{make_quic_pair, send_and_accept, wait_status};
use fileshare_core::{
    engine::{NodeConfig, TransferSummary},
    store::Status,
};
use fileshare_netsim::{LinkProfile, SimNet, SimQuicConfig};
use std::time::Duration;
use tokio::time::Instant;

#[tokio::test(start_paused = true)]
async fn what_is_new_comes_soon() {
    let net = SimNet::new(3);
    net.set_default_profile(LinkProfile {
        latency: Duration::from_millis(25),
        bandwidth_bps: Some(8_000_000),
        max_queue_packets: Some(200),
        ..Default::default()
    });
    let normal = |c: &mut NodeConfig| {
        *c = NodeConfig::new(c.state_dir.clone(), c.download_dir.clone());
    };
    let wide = SimQuicConfig {
        stream_receive_window: Some(16 << 20),
        ..Default::default()
    };
    let (ip_a, ip_b) = common::ipv4_pair();
    let (a, b, _) = make_quic_pair(&net, ip_a, ip_b, wide, normal).await;
    let make = |name: &str, len| {
        let at = a.src_dir().join(name);
        std::fs::write(&at, net.fork_rng().random_bytes(len)).unwrap();
        at
    };
    let (large, small) = (make("large", 40_000_000), make("small", 5_000));
    let minute = Duration::from_secs(60);
    let long = send_and_accept(&a, &b, &large, minute).await;
    tokio::time::sleep(Duration::from_secs(20)).await;

    let began = Instant::now();
    let id = send_and_accept(&a, &b, &small, minute).await;
    let offered = began.elapsed();
    let done = |t: &TransferSummary| t.status == Status::Completed;
    wait_status(&b.node, id, minute, "the small one", done).await;
    let there = began.elapsed();
    assert_eq!(b.node.transfer(&long).unwrap().status, Status::Active);
    assert!(
        offered < Duration::from_secs(2),
        "offered after {offered:?}"
    );
    assert!(there < Duration::from_secs(5), "there after {there:?}");
}
