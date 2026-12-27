//! How fast QUIC sends (`fileshare_core::quic`) on lines that lose something,
//! and what it does to a line that's full.

use fileshare_core::transport::{Address, Transport};
use fileshare_netsim::{
    v4, LinkProfile, LossModel, NetStats, SimNet, SimQuicConfig, SimQuicTransport,
};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::Instant,
};

const LINE: u64 = 40_000_000;

/// How much of a line of 40 Mbit/s it uses to send 25 MB, where an answer takes
/// 100 ms and so many packets wait before more are lost.
async fn uses(loss: f64, queue: usize) -> (f64, NetStats) {
    let net = SimNet::new(7);
    net.set_default_profile(LinkProfile {
        latency: Duration::from_millis(50),
        bandwidth_bps: Some(LINE),
        max_queue_packets: Some(queue),
        loss: LossModel::Iid(loss),
        ..Default::default()
    });
    let end = |name, n| {
        let (host, ip) = (net.add_host(name, v4(10, 0, 0, n)), v4(10, 0, 0, n));
        let at = SocketAddr::new(ip, 4433);
        SimQuicTransport::bind(net.clone(), host, at, SimQuicConfig::default()).unwrap()
    };
    let (from, to) = (end("from", 1), end("to", 2));
    let mut comes = to.listen().await.unwrap();
    let all = 25_000_000;
    let gets = tokio::spawn(async move {
        let mut link = comes.accept().await.unwrap();
        let mut got = 0;
        let mut buf = vec![0; 1 << 16];
        while got < all {
            got += link.io.read(&mut buf).await.unwrap();
        }
    });
    let at = Address::new(format!("quic://{}", to.local_addr().unwrap())).unwrap();
    let mut link = from.dial(&at).await.unwrap();
    let began = Instant::now();
    link.io.write_all(&vec![0; all]).await.unwrap();
    gets.await.unwrap();
    let pace = all as f64 * 8. / began.elapsed().as_secs_f64();
    (pace / LINE as f64, net.stats())
}

#[tokio::test(start_paused = true)]
async fn a_few_lost_packets_dont_slow_it_down() {
    for loss in [0.001, 0.01] {
        let (part, _) = uses(loss, 400).await;
        assert!(part > 0.6, "{part:.2} with {loss} lost");
    }
}

/// Where more is lost, that's because of what it sends itself.
#[tokio::test(start_paused = true)]
async fn it_leaves_a_full_line_alone() {
    for queue in [80, 400, 4000] {
        let (part, net) = uses(0., queue).await;
        let lost = net.packets_dropped_queue as f64 / net.packets_sent as f64;
        assert!(part > 0.7, "{part:.2} with a queue of {queue}");
        assert!(lost < 0.03, "{lost:.3} lost with a queue of {queue}");
    }
}
