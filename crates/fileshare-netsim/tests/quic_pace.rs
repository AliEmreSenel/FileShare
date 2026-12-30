//! How fast QUIC sends (`fileshare_core::quic`) on lines that lose something,
//! and what it does to a line that's full.

use fileshare_core::transport::{Address, Transport};
use fileshare_netsim::{
    v4, LinkProfile, LossModel, NetStats, SimNet, SimQuicConfig, SimQuicTransport,
};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::watch,
    time::Instant,
};

const LINE: u64 = 40_000_000;

/// Where an answer takes twice `latency`, and so many packets wait before more
/// are lost.
fn line(latency: u64, loss: f64, queue: usize) -> LinkProfile {
    LinkProfile {
        latency: Duration::from_millis(latency),
        bandwidth_bps: Some(LINE),
        max_queue_packets: Some(queue),
        loss: LossModel::Iid(loss),
        ..Default::default()
    }
}

/// How long it takes until each of these is there, with a pause after it. Each of
/// them can be on another line.
async fn takes(parts: &[(LinkProfile, usize, Duration)]) -> (Vec<Duration>, NetStats) {
    let net = SimNet::new(7);
    net.set_default_profile(parts[0].0.clone());
    let end = |name, n| {
        let (host, ip) = (net.add_host(name, v4(10, 0, 0, n)), v4(10, 0, 0, n));
        let at = SocketAddr::new(ip, 4433);
        SimQuicTransport::bind(net.clone(), host, at, SimQuicConfig::default()).unwrap()
    };
    let (from, to) = (end("from", 1), end("to", 2));
    let mut comes = to.listen().await.unwrap();
    let (got, mut gets) = watch::channel(0);
    tokio::spawn(async move {
        let mut link = comes.accept().await.unwrap();
        let mut buf = vec![0; 1 << 16];
        while let Ok(n @ 1..) = link.io.read(&mut buf).await {
            got.send_modify(|got| *got += n);
        }
    });
    let at = Address::new(format!("quic://{}", to.local_addr().unwrap())).unwrap();
    let mut link = from.dial(&at).await.unwrap();
    let (mut took, mut all) = (Vec::new(), 0);
    for (line, bytes, pause) in parts {
        net.set_default_profile(line.clone());
        let began = Instant::now();
        link.io.write_all(&vec![0; *bytes]).await.unwrap();
        all += bytes;
        gets.wait_for(|got| *got == all).await.unwrap();
        took.push(began.elapsed());
        tokio::time::sleep(*pause).await;
    }
    (took, net.stats())
}

const NOW: Duration = Duration::ZERO;
const ALL: usize = 25_000_000;

/// How much of the line that is.
fn part(bytes: usize, took: Duration) -> f64 {
    bytes as f64 * 8. / took.as_secs_f64() / LINE as f64
}

async fn uses(loss: f64, queue: usize) -> (f64, NetStats) {
    let (took, net) = takes(&[(line(50, loss, queue), ALL, NOW)]).await;
    (part(ALL, took[0]), net)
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

/// Offers, answers, and that someone's still there go alone, and what comes after it is
/// as fast as without it.
#[tokio::test(start_paused = true)]
async fn a_pause_costs_nothing() {
    const SOME: usize = ALL / 4;
    for latency in [10, 45] {
        let line = line(latency, 0., 400);
        let (at_once, _) = takes(&[(line.clone(), SOME, NOW)]).await;
        for pause in [200, 1000] {
            let small = (line.clone(), 300, Duration::from_millis(pause));
            let all = [vec![small; 5], vec![(line.clone(), SOME, NOW)]].concat();
            let (took, _) = takes(&all).await;
            let more = took[5].as_secs_f64() / at_once[0].as_secs_f64();
            assert!(
                more < 1.1,
                "{latency} ms, {pause} ms: {more:.2} times as long"
            );
        }
    }
}

/// A connection stays when the way gets longer: from Wi-Fi to a mobile network, say.
#[tokio::test(start_paused = true)]
async fn it_gets_used_to_a_longer_way() {
    let (near, far) = (line(10, 0.001, 400), line(40, 0.001, 400));
    let parts = [
        (near, ALL / 4, NOW),
        (far.clone(), 2 * ALL, NOW),
        (far, ALL / 4, NOW),
    ];
    let (took, _) = takes(&parts).await;
    assert!(part(ALL / 4, took[2]) > 0.5, "{took:?}");
}
