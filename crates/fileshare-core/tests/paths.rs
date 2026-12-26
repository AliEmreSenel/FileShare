//! Several paths to one device at once: a transfer uses all of them, moves
//! to one that turns up, and survives losing one.

use async_trait::async_trait;
use fileshare_core::{
    cdc::How,
    discovery::MemDiscovery,
    engine::{AcceptOptions, Event, Node, NodeBuilder, NodeConfig, SendOptions, TransferSummary},
    interface::Interface,
    manifest::TransferId,
    store::Status,
    transport::{Address, Link, LinkInfo, Listener, Transport, BLE},
    Error, Identity, Result,
};
use std::{
    collections::HashMap,
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::mpsc,
    time::Instant,
};

/// A network with a speed. At 0 bytes per second it takes no new
/// links and the ones it has go silent, without an error.
#[derive(Clone)]
struct Net(Arc<NetInner>);

struct NetInner {
    speed: AtomicU64,
    carried: AtomicU64,
    listeners: Mutex<HashMap<String, mpsc::UnboundedSender<Link>>>,
}

impl Net {
    fn new(speed: u64) -> Self {
        Self(Arc::new(NetInner {
            speed: speed.into(),
            carried: 0.into(),
            listeners: Mutex::default(),
        }))
    }

    fn set_speed(&self, bytes_per_second: u64) {
        self.0.speed.store(bytes_per_second, Relaxed);
    }

    fn carried(&self) -> u64 {
        self.0.carried.load(Relaxed)
    }

    /// A stream whose other end is `io`, at this network's speed.
    fn slow(&self, io: DuplexStream) -> DuplexStream {
        let (near, far) = tokio::io::duplex(16 * 1024);
        let (far_r, far_w) = tokio::io::split(far);
        let (io_r, io_w) = tokio::io::split(io);
        self.carry(far_r, io_w);
        self.carry(io_r, far_w);
        near
    }

    fn carry(
        &self,
        mut from: impl AsyncReadExt + Unpin + Send + 'static,
        mut to: impl AsyncWriteExt + Unpin + Send + 'static,
    ) {
        let net = self.0.clone();
        tokio::spawn(async move {
            let mut buf = [0; 2048];
            let mut free = Instant::now();
            while let Ok(n @ 1..) = from.read(&mut buf).await {
                let speed = net.speed.load(Relaxed);
                if speed == 0 {
                    return std::future::pending().await;
                }
                free = free.max(Instant::now()) + Duration::from_secs_f64(n as f64 / speed as f64);
                // Timers count in milliseconds: only wait out whole ones.
                if free > Instant::now() + Duration::from_millis(1) {
                    tokio::time::sleep_until(free).await;
                }
                net.carried.fetch_add(n as u64, Relaxed);
                if to.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
        });
    }
}

/// A device's plugs into networks, all with addresses of one scheme. Each
/// network has a label: the interface to it, or the host a relay is on.
#[derive(Clone)]
struct Plug {
    scheme: &'static str,
    nets: Vec<(&'static str, Net)>,
    device: &'static str,
}

struct Port(mpsc::UnboundedReceiver<Link>, Vec<Address>);

impl Plug {
    fn is_relay(&self) -> bool {
        self.scheme.starts_with("relay+")
    }

    fn addresses(&self) -> Vec<Address> {
        let hosts = self.nets.iter().map(|(label, _)| match self.is_relay() {
            true => format!("{}://{label}/{}", self.scheme, self.device),
            false => format!("{}://{}", self.scheme, self.device),
        });
        let mut all: Vec<_> = hosts.map(|a| Address::new(a).unwrap()).collect();
        all.dedup();
        all
    }

    fn connect(&self, addr: &Address, label: &str) -> Result<Link> {
        let refused = || Error::Io(std::io::ErrorKind::ConnectionRefused.into());
        let (label, net) = self
            .nets
            .iter()
            .find(|(l, _)| *l == label)
            .ok_or_else(refused)?;
        if net.0.speed.load(Relaxed) == 0 {
            return Err(refused());
        }
        let to = addr.rest().rsplit('/').next().unwrap();
        let to = net.0.listeners.lock().unwrap().get(to).cloned();
        let (a, b) = tokio::io::duplex(16 * 1024);
        let link = |io, remote: String| Link {
            io: Box::new(io),
            info: LinkInfo {
                transport: self.scheme.into(),
                remote,
                relayed: self.is_relay(),
                via: (!self.is_relay()).then(|| label.to_string()),
            },
        };
        let theirs = link(b, format!("{}://{label}/{}", self.scheme, self.device));
        to.ok_or_else(refused)?
            .send(theirs)
            .map_err(|_| refused())?;
        Ok(link(net.slow(a), addr.to_string()))
    }
}

#[async_trait]
impl Transport for Plug {
    fn name(&self) -> &'static str {
        self.scheme
    }
    fn schemes(&self) -> Vec<&'static str> {
        vec![self.scheme]
    }
    async fn dial(&self, addr: &Address) -> Result<Link> {
        match addr.rest().split_once('/') {
            Some((host, _)) => self.connect(addr, host),
            None => self.connect(addr, self.nets[0].0),
        }
    }
    async fn dial_from(&self, addr: &Address, from: &Interface) -> Result<Link> {
        self.connect(addr, &from.name)
    }
    async fn listen(&self) -> Result<Box<dyn Listener>> {
        let (tx, rx) = mpsc::unbounded_channel();
        for (_, net) in &self.nets {
            let mut listeners = net.0.listeners.lock().unwrap();
            listeners.insert(self.device.into(), tx.clone());
        }
        Ok(Box::new(Port(rx, self.addresses())))
    }
}

#[async_trait]
impl Listener for Port {
    async fn accept(&mut self) -> Result<Link> {
        self.0.recv().await.ok_or(Error::Closed)
    }
    fn addresses(&self) -> Vec<Address> {
        self.1.clone()
    }
}

fn ethernet_and_wifi() -> Vec<Interface> {
    let on = |name: &str| Interface {
        name: name.into(),
        index: None,
        ips: Vec::new(),
        metered: false,
    };
    vec![on("eth"), on("wifi")]
}

struct Pair {
    a: Node,
    b: Node,
    dir: tempfile::TempDir,
    data: Vec<u8>,
    id: TransferId,
}

/// Two devices with Wi-Fi and Bluetooth, and a file of `size` bytes accepted.
async fn sending(wifi: &Net, bluetooth: &Net, size: usize) -> Pair {
    let on = |scheme, net: &Net| (scheme, vec![("wifi", net.clone())]);
    sending_over(&[on("wifi", wifi), on(BLE, bluetooth)], size).await
}

/// The same for devices on the networks behind these schemes.
async fn sending_over(plugs: &[(&'static str, Vec<(&'static str, Net)>)], size: usize) -> Pair {
    sending_in_chunks(plugs, size, 16 * 1024).await
}

async fn sending_in_chunks(
    plugs: &[(&'static str, Vec<(&'static str, Net)>)],
    size: usize,
    chunk_size: u32,
) -> Pair {
    let dir = tempfile::tempdir().unwrap();
    let disc = MemDiscovery::default();
    let node = |name: &'static str, dir: &Path| {
        let mut c = NodeConfig::new(dir.join(name), dir.join("got"));
        c.cut = How::Each(chunk_size);
        c.dedup = false;
        c.interfaces = ethernet_and_wifi;
        let mut node = NodeBuilder::new(Identity::generate(), c)
            .changers(Arc::default())
            .discovery(Arc::new(disc.clone()));
        for (scheme, nets) in plugs {
            node = node.transport(Arc::new(Plug {
                scheme,
                nets: nets.clone(),
                device: name,
            }));
        }
        node.start()
    };
    let a = node("a", dir.path()).await.unwrap();
    let b = node("b", dir.path()).await.unwrap();
    a.announce().await;
    b.announce().await;
    let data: Vec<u8> = (0..size as u32 / 4)
        .flat_map(|i| i.wrapping_mul(0x9E37_79B9).to_le_bytes())
        .collect();
    let file = dir.path().join("file.bin");
    std::fs::write(&file, &data).unwrap();
    let mut events = b.subscribe();
    let id = a
        .send(b.peer_id(), vec![file], SendOptions::default())
        .await
        .unwrap();
    loop {
        if let Event::OfferReceived { .. } = events.recv().await.unwrap() {
            break;
        }
    }
    b.accept(id, AcceptOptions::default()).unwrap();
    Pair {
        a,
        b,
        dir,
        data,
        id,
    }
}

impl Pair {
    async fn until(&self, what: &str, secs: u64, done: impl Fn(&TransferSummary) -> bool) {
        let all = async {
            while !done(&self.b.transfer(&self.id).unwrap()) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        if tokio::time::timeout(Duration::from_secs(secs), all)
            .await
            .is_err()
        {
            let t = self.b.transfer(&self.id).unwrap();
            panic!(
                "{what}: not within {secs} s, at {}: {:?}",
                t.bytes_done, t.paths
            );
        }
    }

    async fn completes_within(&self, secs: u64) {
        self.until("complete", secs, |t| t.status == Status::Completed)
            .await;
        let got = std::fs::read(self.dir.path().join("got/file.bin")).unwrap();
        assert!(got == self.data, "content differs");
        self.a.shutdown();
        self.b.shutdown();
    }
}

#[tokio::test(start_paused = true)]
async fn both_paths_carry_a_share() {
    let (wifi, bluetooth) = (Net::new(90_000), Net::new(30_000));
    let started = Instant::now();
    let p = sending(&wifi, &bluetooth, 2_400_000).await;
    p.completes_within(60).await;
    // Alone, the fast path needs 26.7 s; both at full speed 20 s.
    let took = started.elapsed().as_secs_f64();
    assert!(took < 23.0, "took {took} s");
    assert!(bluetooth.carried() > 450_000, "{}", bluetooth.carried());
}

#[tokio::test(start_paused = true)]
async fn each_network_and_each_relay_carries_a_share() {
    for (scheme, one, two) in [("lan", "eth", "wifi"), ("relay+mem", "r1.test", "r2.test")] {
        let (fast, slow) = (Net::new(90_000), Net::new(60_000));
        let started = Instant::now();
        let nets = vec![(one, fast.clone()), (two, slow.clone())];
        let p = sending_over(&[(scheme, nets)], 3_000_000).await;
        p.until("both", 20, |t| t.paths.len() == 2).await;
        p.completes_within(60).await;
        // Alone, the fast one needs 33 s; both at full speed 20 s.
        let took = started.elapsed().as_secs_f64();
        assert!(took < 26.0, "{scheme}: took {took} s");
        assert!(slow.carried() > 800_000, "{scheme}: {}", slow.carried());
    }
}

/// Bluetooth at its slowest: a chunk takes longer than most time limits.
/// That it is coming shows only in its pieces.
#[tokio::test(start_paused = true)]
async fn a_chunk_may_take_a_slow_path_a_minute() {
    let bluetooth = Net::new(5_000);
    let started = Instant::now();
    let nets = vec![("bluetooth", bluetooth.clone())];
    let p = sending_in_chunks(&[(BLE, nets)], 1_500_000, 256 * 1024).await;
    p.completes_within(400).await;
    // 300 s at full speed, with nothing sent twice.
    let took = started.elapsed().as_secs_f64();
    assert!(took < 315.0, "took {took} s");
    assert!(bluetooth.carried() < 1_550_000, "{}", bluetooth.carried());
}

/// The sender takes its time as the user wants it to: that's not for a path
/// that doesn't work. So nothing is asked for a second time.
#[tokio::test(start_paused = true)]
async fn a_limit_makes_nothing_come_twice() {
    for chunk in [16 * 1024, 256 * 1024] {
        let (one, two) = (Net::new(1_000_000), Net::new(500_000));
        let nets = vec![("eth", one.clone()), ("wifi", two.clone())];
        let started = Instant::now();
        let p = sending_in_chunks(&[("lan", nets)], 3_000_000, chunk).await;
        p.a.set_transfer_rate_limit(p.id, Some(20_000)).unwrap();
        p.completes_within(600).await;
        let took = started.elapsed().as_secs_f64();
        let carried = one.carried() + two.carried();
        assert!(carried < 3_150_000, "{chunk}: {carried} in {took} s");
        assert!(took < 165.0, "{chunk}: took {took} s");
    }
}

/// Nor is it for a path that is slow: what comes next needn't wait for that.
#[tokio::test(start_paused = true)]
async fn a_limit_for_one_holds_up_no_other() {
    let net = vec![("eth", Net::new(1_000_000))];
    let p = sending_over(&[("lan", net)], 3_000_000).await;
    p.a.set_transfer_rate_limit(p.id, Some(8_000)).unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    let started = Instant::now();
    let file = p.dir.path().join("next.bin");
    std::fs::write(&file, &p.data[..2_000_000]).unwrap();
    let mut events = p.b.subscribe();
    let to = p.b.peer_id();
    p.a.send(to, vec![file], SendOptions::default())
        .await
        .unwrap();
    loop {
        match events.recv().await.unwrap() {
            Event::OfferReceived { transfer } => {
                p.b.accept(transfer.id, AcceptOptions::default()).unwrap()
            }
            Event::FileCompleted { .. } => break,
            _ => {}
        }
    }
    let took = started.elapsed().as_secs_f64();
    assert!(took < 8.0, "took {took} s");
}

#[tokio::test(start_paused = true)]
async fn a_slow_path_never_holds_a_fast_one_up() {
    let mut took = Vec::new();
    for slow in [0, 20_000] {
        let (wifi, bluetooth) = (Net::new(4_000_000), Net::new(slow));
        let started = Instant::now();
        let p = sending(&wifi, &bluetooth, 8_000_000).await;
        p.completes_within(60).await;
        took.push(started.elapsed().as_secs_f64());
    }
    assert!(
        took[1] < took[0] * 1.1,
        "alone and with a slow one: {took:?} s"
    );
}

#[tokio::test(start_paused = true)]
async fn a_transfer_moves_to_wifi_when_that_turns_up() {
    let (wifi, bluetooth) = (Net::new(0), Net::new(50_000));
    let p = sending(&wifi, &bluetooth, 5_000_000).await;
    p.until("start over Bluetooth", 20, |t| t.bytes_done > 100_000)
        .await;
    assert_eq!(wifi.carried(), 0);
    wifi.set_speed(2_000_000);
    // Over Bluetooth it would take 100 s. The network change is announced.
    p.a.network_changed();
    p.b.network_changed();
    p.completes_within(20).await;
}

#[tokio::test(start_paused = true)]
async fn a_transfer_goes_on_when_wifi_goes_silent() {
    let (wifi, bluetooth) = (Net::new(400_000), Net::new(60_000));
    let p = sending(&wifi, &bluetooth, 3_000_000).await;
    p.until("both paths", 20, |t| {
        t.paths.len() == 2 && t.bytes_done > 1_000_000
    })
    .await;
    wifi.set_speed(0);
    let at = p.b.transfer(&p.id).unwrap().bytes_done;
    // Nobody says so, and the connection is only given up on after 45 s.
    p.until("go on over Bluetooth", 8, |t| t.bytes_done > at + 100_000)
        .await;
    p.completes_within(60).await;
}

/// The networks change while a chunk is on its way that takes longer than the
/// other device gets to answer, and the answer is behind it. A connection that
/// works is kept, one that doesn't is given up at once.
#[tokio::test(start_paused = true)]
async fn a_change_of_networks_ends_what_no_longer_works() {
    for works in [true, false] {
        let line = Net::new(40_000);
        let nets = vec![("eth", line.clone())];
        let p = sending_in_chunks(&[("lan", nets)], 1_500_000, 512 * 1024).await;
        p.until("a chunk", 30, |t| t.bytes_done > 0).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        line.set_speed(if works { 40_000 } else { 0 });
        let [mut at_a, mut at_b] = [&p.a, &p.b].map(|node| {
            node.network_changed();
            node.subscribe()
        });
        tokio::time::sleep(Duration::from_secs(6)).await;
        for events in [&mut at_a, &mut at_b] {
            let events = std::iter::from_fn(|| events.try_recv().ok());
            let ended = events.filter(|e| matches!(e, Event::SessionDown { .. }));
            assert_eq!(ended.count(), usize::from(!works));
        }
        if works {
            p.completes_within(60).await;
            assert!(line.carried() < 1_550_000, "{}", line.carried());
        }
    }
}

/// Someone on the way who lets nobody through, and how often they were asked.
#[derive(Default)]
struct Gate(AtomicU64);

#[async_trait]
impl Transport for Gate {
    fn name(&self) -> &'static str {
        "gate"
    }
    fn schemes(&self) -> Vec<&'static str> {
        vec!["gate"]
    }
    async fn dial(&self, _: &Address) -> Result<Link> {
        self.0.fetch_add(1, Relaxed);
        Err(Error::Refused("the gate is shut".into()))
    }
}

/// Who waits for a device is told what's in the way, once.
#[tokio::test]
async fn a_refusal_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = NodeConfig::new(dir.path().join("state"), dir.path().join("in"));
    config.reconnect_base = Duration::from_millis(10);
    config.reconnect_max = Duration::from_millis(20);
    config.tick = Duration::from_millis(10);
    let gate = Arc::new(Gate::default());
    let node = NodeBuilder::new(Identity::generate(), config).transport(gate.clone());
    let node = node.start().await.unwrap();
    let friend = Identity::generate().peer_id();
    let there = vec![Address::new("gate://friend").unwrap()];
    node.set_peer(friend, |e| e.addresses = there).unwrap();
    let mut events = node.subscribe();
    let file = dir.path().join("a");
    std::fs::write(&file, "a").unwrap();
    node.send(friend, vec![file], SendOptions::default())
        .await
        .unwrap();
    while gate.0.load(Relaxed) < 5 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut told = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let Event::Warning { peer, message, .. } = event {
            told.push((peer, message));
        }
    }
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(told[0].0 == Some(friend) && told[0].1.contains("the gate is shut"));
}
