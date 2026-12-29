//! Several paths to one device at once: a transfer uses all of them, moves
//! to one that turns up, and survives losing one.

use async_trait::async_trait;
use fileshare_core::{
    cdc::How,
    discovery::MemDiscovery,
    engine::{
        AcceptOptions, Event, Node, NodeBuilder, NodeConfig, SendOptions, Status, TransferSummary,
    },
    interface::Interface,
    manifest::TransferId,
    store::RateLimits,
    transport::{Address, Link, LinkInfo, Listener, Transport, BLE},
    Error, Identity, Result,
};
use std::{
    cell::Cell,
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
    sync::{broadcast, mpsc},
    time::Instant,
};

/// A network with a speed. At 0 bytes per second it takes no new
/// links and the ones it has go silent, without an error.
#[derive(Clone)]
struct Net(Arc<NetInner>);

struct NetInner {
    speed: AtomicU64,
    /// Each connection gets this much of that, from who made it and to them, and
    /// then only so little.
    bait: [AtomicU64; 2],
    then: AtomicU64,
    /// How many milliseconds it takes to connect.
    delay: AtomicU64,
    /// And until what's sent is there.
    lag: AtomicU64,
    /// How much waits on its way through it.
    buffer: AtomicU64,
    carried: AtomicU64,
    listeners: Mutex<HashMap<String, mpsc::UnboundedSender<Link>>>,
}

/// A speed at which it hangs up.
const CUTS: u64 = u64::MAX;

impl Net {
    fn new(speed: u64) -> Self {
        Self(Arc::new(NetInner {
            speed: speed.into(),
            bait: [u64::MAX.into(), u64::MAX.into()],
            then: 0.into(),
            delay: 0.into(),
            lag: 0.into(),
            buffer: (16 * 1024).into(),
            carried: 0.into(),
            listeners: Mutex::default(),
        }))
    }

    fn set_speed(&self, bytes_per_second: u64) {
        self.0.speed.store(bytes_per_second, Relaxed);
    }

    /// Someone's who wants to keep others from sending anything.
    fn trap(bait: u64, then: u64) -> Self {
        Self::trap_one([bait, bait], then)
    }

    fn trap_one(bait: [u64; 2], then: u64) -> Self {
        let net = Self::new(2_000_000);
        for (all, bait) in net.0.bait.iter().zip(bait) {
            all.store(bait, Relaxed);
        }
        net.0.then.store(then, Relaxed);
        net
    }

    fn after(self, ms: u64) -> Self {
        self.0.delay.store(ms, Relaxed);
        self
    }

    fn far(self, ms: u64) -> Self {
        self.0.lag.store(ms, Relaxed);
        self
    }

    fn holding(self, bytes: u64) -> Self {
        self.0.buffer.store(bytes, Relaxed);
        self
    }

    fn carried(&self) -> u64 {
        self.0.carried.load(Relaxed)
    }

    /// A stream whose other end is `io`, at this network's speed.
    fn slow(&self, io: DuplexStream) -> DuplexStream {
        let (near, far) = tokio::io::duplex(self.0.buffer.load(Relaxed) as usize);
        let (far_r, far_w) = tokio::io::split(far);
        let (io_r, io_w) = tokio::io::split(io);
        let (back, out) = (self.carry(far_r, io_w, 0), self.carry(io_r, far_w, 1));
        tokio::spawn(async move {
            tokio::select! {
                _ = back => {}
                _ = out => {}
            }
        });
        near
    }

    fn carry(
        &self,
        mut from: impl AsyncReadExt + Unpin + Send + 'static,
        mut to: impl AsyncWriteExt + Unpin + Send + 'static,
        way: usize,
    ) -> impl std::future::Future<Output = ()> {
        let net = self.0.clone();
        let lag = Duration::from_millis(net.lag.load(Relaxed));
        let (sent, mut underway) = mpsc::channel::<(Instant, Vec<u8>)>(1 << 16);
        let arrives = async move {
            while let Some((at, bytes)) = underway.recv().await {
                tokio::time::sleep_until(at).await;
                if to.write_all(&bytes).await.is_err() {
                    return;
                }
            }
        };
        let leaves = async move {
            let mut buf = [0; 2048];
            let mut free = Instant::now();
            let mut left = net.bait[way].load(Relaxed);
            while let Ok(n @ 1..) = from.read(&mut buf).await {
                left = left.saturating_sub(n as u64);
                let speed = match left {
                    0 => net.then.load(Relaxed),
                    _ => net.speed.load(Relaxed),
                };
                match speed {
                    0 => return std::future::pending().await,
                    CUTS => return,
                    _ => {}
                }
                free = free.max(Instant::now()) + Duration::from_secs_f64(n as f64 / speed as f64);
                // Timers count in milliseconds: only wait out whole ones.
                if free > Instant::now() + Duration::from_millis(1) {
                    tokio::time::sleep_until(free).await;
                }
                net.carried.fetch_add(n as u64, Relaxed);
                let it = (Instant::now() + lag, buf[..n].to_vec());
                if sent.send(it).await.is_err() {
                    return;
                }
            }
        };
        async move {
            tokio::join!(leaves, arrives);
        }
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
        let (a, b) = tokio::io::duplex(net.0.buffer.load(Relaxed) as usize);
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
        let host = addr.rest().split_once('/');
        let on = host.map_or(self.nets[0].0, |(host, _)| host);
        if let Some((_, net)) = self.nets.iter().find(|(l, _)| *l == on) {
            let delay = net.0.delay.load(Relaxed);
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        self.connect(addr, on)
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

thread_local! {
    /// Whether the sender's ID is the smaller one, if that's not to be left to
    /// chance: it says who does some things first.
    static SMALLER: Cell<Option<bool>> = const { Cell::new(None) };
}

struct Pair {
    a: Node,
    b: Node,
    /// How often they were connected before the offer was there.
    ups: usize,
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
    sending_with(plugs, size, chunk_size, &[]).await
}

/// Both have these transports as well.
async fn sending_with(
    plugs: &[(&'static str, Vec<(&'static str, Net)>)],
    size: usize,
    chunk_size: u32,
    more: &[Arc<Hole>],
) -> Pair {
    let pair = offering(plugs, size, chunk_size, more).await;
    pair.b.accept(pair.id, AcceptOptions::default()).unwrap();
    pair
}

/// The same up to where the other one is asked.
async fn offering(
    plugs: &[(&'static str, Vec<(&'static str, Net)>)],
    size: usize,
    chunk_size: u32,
    more: &[Arc<Hole>],
) -> Pair {
    let dir = tempfile::tempdir().unwrap();
    let disc = MemDiscovery::default();
    let mut ids = [Identity::generate(), Identity::generate()];
    if SMALLER
        .get()
        .is_some_and(|is| is != (ids[0].peer_id() < ids[1].peer_id()))
    {
        ids.reverse();
    }
    let mut ids = ids.into_iter();
    let mut node = |name: &'static str, dir: &Path| {
        let mut c = NodeConfig::new(dir.join(name), dir.join("got"));
        c.cut = How::Each(chunk_size);
        c.dedup = false;
        c.interfaces = ethernet_and_wifi;
        let mut node = NodeBuilder::new(ids.next().unwrap(), c)
            .changers(Arc::default())
            .discovery(Arc::new(disc.clone()));
        for (scheme, nets) in plugs {
            node = node.transport(Arc::new(Plug {
                scheme,
                nets: nets.clone(),
                device: name,
            }));
        }
        for transport in more {
            node = node.transport(transport.clone());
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
    let mut ups = 0;
    loop {
        match events.recv().await.unwrap() {
            Event::OfferReceived { .. } => break,
            Event::SessionUp { .. } => ups += 1,
            _ => {}
        }
    }
    Pair {
        a,
        b,
        ups,
        dir,
        data,
        id,
    }
}

impl Pair {
    /// How often they connect from now on, until both are gone.
    fn ups(&self) -> tokio::task::JoinHandle<usize> {
        let mut events = self.b.subscribe();
        tokio::spawn(async move {
            let mut ups = 0;
            while let Ok(e) = events.recv().await {
                ups += usize::from(matches!(e, Event::SessionUp { .. }));
            }
            ups
        })
    }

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

/// Anyone can run a relay, also to be in the way. Each of these begins well, and
/// then lets just enough through to seem alive.
#[tokio::test(start_paused = true)]
async fn relays_that_are_in_the_way_dont_stay_there() {
    for smaller in [false, true] {
        SMALLER.set(Some(smaller));
        let good = Net::new(500_000);
        let bad = ["r1", "r2", "r3", "r4", "r5", "r6"].map(|r| (r, Net::trap(40_000, 300)));
        let all: Vec<_> = bad.into_iter().chain([("r7", good.clone())]).collect();
        let pair = sending_over(&[("relay+test", all)], 5_000_000).await;
        // At full speed 10 s; each of the bad ones costs some.
        pair.completes_within(25).await;
    }
}

/// One that swallows everything from some point on: in the middle of the
/// handshake, before the offer is through, or later. Or only what goes one way,
/// or all but a little, so that it never seems dead.
#[tokio::test(start_paused = true)]
async fn a_relay_that_swallows_everything_isnt_the_only_one() {
    const ALL: u64 = u64::MAX;
    for bait in (50..1_000)
        .step_by(100)
        .chain((1_000..6_000).step_by(1_000))
    {
        for (bait, then) in [
            ([bait, bait], 0),
            ([bait, ALL], 0),
            ([ALL, bait], 0),
            ([bait, bait], 5),
            ([bait, ALL], 5),
            ([ALL, bait], 5),
            ([bait, bait], 100),
        ] {
            let nets = vec![("r1", Net::trap_one(bait, then)), ("r2", Net::new(500_000))];
            let plugs = [("relay+test", nets)];
            let pair = sending_over(&plugs, 1_000_000);
            let pair = tokio::time::timeout(Duration::from_secs(10), pair).await;
            let pair = pair.unwrap_or_else(|_| panic!("{bait:?} {then}: no offer"));
            pair.completes_within(20).await;
        }
    }
}

/// A connection that ended without a word is not the first to be made again, or
/// a "no" would never get through.
#[tokio::test(start_paused = true)]
async fn a_relay_that_swallows_an_answer_isnt_used_again() {
    for bait in (420..600).step_by(20) {
        let nets = vec![
            ("r1", Net::trap_one([u64::MAX, bait], 0)),
            ("r2", Net::new(500_000)),
        ];
        let plugs = [("relay+test", nets)];
        let pair = offering(&plugs, 1_000_000, 16 * 1024, &[]).await;
        pair.b.reject(pair.id).unwrap();
        let told = async {
            while pair.a.transfer(&pair.id).unwrap().status == Status::Offered {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        let told = tokio::time::timeout(Duration::from_secs(60), told).await;
        assert!(told.is_ok(), "{bait}: not told");
    }
}

/// One that hangs up instead, once it was the first to be there: before the offer
/// is through, or while someone is asked.
#[tokio::test(start_paused = true)]
async fn a_relay_that_hangs_up_isnt_the_only_one() {
    for smaller in [true, false] {
        SMALLER.set(Some(smaller));
        for bait in (100..3_000).step_by(300) {
            let good = Net::new(500_000).after(700);
            let nets = vec![("r1", Net::trap(bait, CUTS)), ("r2", good)];
            let plugs = [("relay+test", nets)];
            let pair = sending_over(&plugs, 1_000_000);
            let pair = tokio::time::timeout(Duration::from_secs(20), pair).await;
            let pair = pair.unwrap_or_else(|_| panic!("{smaller} {bait}: no offer"));
            assert!(pair.ups < 10, "{smaller} {bait}: {} connections", pair.ups);
            pair.completes_within(30).await;
        }
    }
}

/// Also if there are many of them, and each lets something through at first.
#[tokio::test(start_paused = true)]
async fn many_relays_that_hang_up_arent_used_for_ever() {
    for smaller in [true, false] {
        SMALLER.set(Some(smaller));
        let good = Net::new(500_000);
        let bad = ["r1", "r2", "r3", "r4", "r5", "r6"].map(|r| (r, Net::trap(40_000, CUTS)));
        let all: Vec<_> = bad.into_iter().chain([("r7", good)]).collect();
        let pair = sending_over(&[("relay+test", all)], 5_000_000).await;
        let ups = pair.ups();
        pair.completes_within(60).await;
        drop(pair);
        let ups = ups.await.unwrap();
        assert!(ups < 30, "{smaller}: {ups} connections");
    }
}

/// Each lets the handshake through, and is there sooner than the good one.
#[tokio::test(start_paused = true)]
async fn relays_that_swallow_the_first_word_are_waited_for_once() {
    for bait in [300, 400, 500] {
        let bad = ["r1", "r2", "r3", "r4"].map(|r| (r, Net::trap(bait, 0)));
        let good = Net::new(500_000).after(500);
        let all: Vec<_> = bad.into_iter().chain([("r5", good.clone())]).collect();
        let plugs = [("relay+test", all)];
        let pair = offering(&plugs, 1_000_000, 16 * 1024, &[]);
        let pair = tokio::time::timeout(Duration::from_secs(15), pair).await;
        let pair = pair.unwrap_or_else(|_| panic!("{bait}: no offer"));
        pair.a.shutdown();
        pair.b.shutdown();
    }
}

/// If there are more relays than either side takes, they agree on some, and
/// don't throw out each other's again and again.
#[tokio::test(start_paused = true)]
async fn more_relays_than_needed_are_no_trouble() {
    for smaller in [true, false] {
        SMALLER.set(Some(smaller));
        let all = ["r1", "r2", "r3", "r4", "r5", "r6", "r7"].map(|r| (r, Net::new(40_000)));
        let pair = sending_over(&[("relay+test", all.to_vec())], 20_000_000).await;
        let ups = pair.ups();
        pair.completes_within(180).await;
        drop(pair);
        let ups = ups.await.unwrap();
        assert!(ups < 8, "{smaller}: {ups} connections");
    }
}

/// While it's found out which are the best there may be more, and only then: also
/// if it's over before that, or if both have something for each other.
#[tokio::test(start_paused = true)]
async fn only_as_many_paths_as_needed_stay() {
    let all = ["r1", "r2", "r3", "r4", "r5", "r6", "r7"].map(|r| (r, Net::new(40_000)));
    let all = [("relay+test", all.to_vec())];
    for (smaller, size) in [
        (true, 2_000_000),
        (false, 2_000_000),
        (true, 20_000_000),
        (false, 20_000_000),
    ] {
        SMALLER.set(Some(smaller));
        let pair = sending_over(&all, size).await;
        let file = pair.dir.path().join("back.bin");
        std::fs::write(&file, b"for later").unwrap();
        let back = (pair.b).send(pair.a.peer_id(), vec![file], SendOptions::default());
        back.await.unwrap();
        let mut more = 0;
        for _ in 0..1_000 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let paths = pair.b.transfer(&pair.id).unwrap().paths.len();
            more = if paths > 4 { more + 1 } else { 0 };
            assert!(more < 80, "{smaller} {size}: {paths} paths for 8 s");
        }
        pair.completes_within(100).await;
    }
}

/// Whoever goes to sleep says nothing before, and that's not for the relay to
/// answer for: once they're awake they're reached at once.
#[tokio::test(start_paused = true)]
async fn a_relay_isnt_blamed_for_who_sleeps() {
    let relay = Net::new(100_000);
    let asleep = vec![("wifi", Net::trap(0, 0))];
    let plugs = [
        ("relay+test", vec![("r1", relay.clone())]),
        ("wifi", asleep),
    ];
    let p = sending_over(&plugs, 5_000_000).await;
    for time in 0..8 {
        tokio::time::sleep(Duration::from_secs(3)).await;
        relay.set_speed(0);
        p.until("asleep", 100, |t| t.paths.is_empty()).await;
        relay.set_speed(100_000);
        let began = Instant::now();
        p.until("awake", 30, |t| !t.paths.is_empty()).await;
        let took = began.elapsed();
        assert!(took < Duration::from_secs(3), "{time}: {took:?}");
    }
    p.completes_within(100).await;
}

/// A path that has nothing left to do takes over what would come last on the
/// other one, not what's on its way there.
#[tokio::test(start_paused = true)]
async fn the_end_comes_only_once() {
    for speed in [1_000_000, 10_000_000] {
        let [one, two] = [speed; 2].map(|speed| Net::new(speed).holding(1 << 20));
        let nets = vec![("eth", one.clone()), ("wifi", two.clone())];
        let started = Instant::now();
        let p = sending_in_chunks(&[("lan", nets)], 40_000_000, 256 * 1024).await;
        p.completes_within(40).await;
        let carried = one.carried() + two.carried();
        let took = started.elapsed();
        assert!(carried < 41_000_000, "{speed}: {carried} in {took:?}");
    }
}

/// A hole takes longer to make than a connection to a relay, and by then there
/// may be as many of these as there's room for.
#[tokio::test(start_paused = true)]
async fn a_direct_path_is_taken_however_many_relays_there_are() {
    for smaller in [true, false] {
        SMALLER.set(Some(smaller));
        let relays = ["r1", "r2", "r3", "r4", "r5"].map(|r| (r, Net::new(40_000)));
        let direct = vec![("wifi", Net::new(40_000).after(3_000))];
        let plugs = [("relay+test", relays.to_vec()), ("wifi", direct)];
        let pair = sending_over(&plugs, 5_000_000).await;
        pair.until("direct", 15, |t| t.paths.iter().any(|l| !l.relayed))
            .await;
        pair.completes_within(120).await;
    }
}

/// It's the only one that's there without the internet.
#[tokio::test(start_paused = true)]
async fn bluetooth_makes_no_room_for_a_relay() {
    let relays = ["r1", "r2", "r3", "r4", "r5", "r6"].map(|r| (r, Net::new(100_000)));
    let bluetooth = vec![("bluetooth", Net::new(5_000))];
    let plugs = [("relay+test", relays.to_vec()), (BLE, bluetooth)];
    let pair = sending_over(&plugs, 40_000_000).await;
    let ups = pair.ups();
    let near = |t: &TransferSummary| t.paths.iter().any(|l| l.transport == BLE);
    pair.until("nearby", 30, near).await;
    for at in 0..600 {
        let t = pair.b.transfer(&pair.id).unwrap();
        assert!(near(&t) || t.status == Status::Completed, "at {at}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    pair.completes_within(200).await;
    drop(pair);
    // It's always slower than they are: no reason to look for better ones.
    let ups = ups.await.unwrap();
    assert!(ups < 8, "{ups} connections");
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

/// Of what all may send together each gets a share, however near they are.
#[tokio::test(start_paused = true)]
async fn a_limit_for_all_is_shared() {
    let dir = tempfile::tempdir().unwrap();
    let disc = MemDiscovery::default();
    let (near, far) = (Net::new(20_000_000), Net::new(20_000_000).far(200));
    let far = far.holding(1 << 20);
    let node = |name: &'static str, plugs: Vec<(&'static str, &Net)>| {
        let mut c = NodeConfig::new(dir.path().join(name), dir.path().join("got"));
        (c.cut, c.dedup) = (How::Each(16 * 1024), false);
        c.interfaces = ethernet_and_wifi;
        let node = NodeBuilder::new(Identity::generate(), c).discovery(Arc::new(disc.clone()));
        let plugs = plugs.into_iter().map(|(scheme, net)| Plug {
            scheme,
            nets: vec![("eth", net.clone())],
            device: name,
        });
        plugs.fold(node, |n, p| n.transport(Arc::new(p))).start()
    };
    let to = node("b", vec![("near", &near), ("far", &far)])
        .await
        .unwrap();
    to.set_rate_limits(RateLimits {
        download: Some(500_000),
        ..RateLimits::default()
    });
    to.announce().await;
    let mut all = Vec::new();
    for (name, net) in [("near", &near), ("far", &far)] {
        let from = node(name, vec![(name, net)]).await.unwrap();
        from.announce().await;
        let file = dir.path().join(format!("{name}.bin"));
        let noise = (0..5_000_000u32).flat_map(|i| i.wrapping_mul(0x9E37_79B9).to_le_bytes());
        std::fs::write(&file, Vec::from_iter(noise)).unwrap();
        let mut events = to.subscribe();
        let sent = from.send(to.peer_id(), vec![file], SendOptions::default());
        let id = sent.await.unwrap();
        while !matches!(events.recv().await.unwrap(), Event::OfferReceived { .. }) {}
        all.push((from, id));
    }
    for (_, id) in &all {
        to.accept(*id, AcceptOptions::default()).unwrap();
    }
    tokio::time::sleep(Duration::from_secs(20)).await;
    let got: Vec<_> = all
        .iter()
        .map(|(_, id)| to.transfer(id).unwrap().bytes_done)
        .collect();
    let sum: u64 = got.iter().sum();
    assert!((8_000_000..12_000_000).contains(&sum), "{got:?}");
    assert!(got.iter().all(|one| one * 5 > sum * 2), "{got:?}");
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
    let seen = p.a.transfer(&p.id).unwrap().bytes_done;
    // Nobody says so, and the connection is only given up on after 45 s.
    p.until("go on over Bluetooth", 8, |t| t.bytes_done > at + 100_000)
        .await;
    // Who sends hears of it as well, though the best connection says nothing.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(p.a.transfer(&p.id).unwrap().bytes_done > seen + 80_000);
    p.completes_within(60).await;
}

/// The other device is started anew, or gets another network, and comes back through a relay. Only it
/// knows that the direct connection is dead: that one isn't used for what's only said on one of them.
#[tokio::test(start_paused = true)]
async fn who_comes_back_another_way_has_left_the_first() {
    let (wifi, relay) = (Net::new(400_000), Net::new(0));
    let plugs = [
        ("wifi", vec![("wifi", wifi.clone())]),
        ("relay+test", vec![("r1", relay.clone())]),
    ];
    let p = sending_over(&plugs, 6_000_000).await;
    p.until("data", 20, |t| t.bytes_done > 1_000_000).await;
    wifi.set_speed(0);
    relay.set_speed(100_000);
    p.b.network_changed();
    p.until("the relay", 15, |t| t.paths.iter().any(|l| l.relayed))
        .await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    let ways = p.a.transfer(&p.id).unwrap().paths;
    assert!(ways.iter().all(|l| l.relayed), "{ways:?}");
    p.completes_within(90).await;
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

/// Who waits for a device is told what's in the way, once. The transfer says it for as long.
#[tokio::test]
async fn a_refusal_is_told() {
    let gate = Arc::new(Gate::default());
    let quickly = |config: &mut NodeConfig| {
        config.reconnect_base = Duration::from_millis(100);
        config.reconnect_max = Duration::from_millis(100);
        config.tick = Duration::from_millis(10);
    };
    let (node, mut events, _dir) = looking_for("gate://friend", gate.clone(), quickly).await;
    let friend = node.peers()[0].peer.unwrap();
    while gate.0.load(Relaxed) < 5 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (mut told, mut shown) = (Vec::new(), None);
    while let Ok(event) = events.try_recv() {
        match event {
            Event::Warning { peer, message, .. } => told.push((peer, message)),
            Event::TransferUpdated { transfer } => shown = transfer.refused,
            _ => {}
        }
    }
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(told[0].0 == Some(friend) && told[0].1.contains("the gate is shut"));
    assert_eq!(shown.as_deref(), Some("the gate is shut"));
}

/// It swallows everything, as addresses of a network that's gone do.
#[derive(Default)]
struct Hole(AtomicU64);

#[async_trait]
impl Transport for Hole {
    fn name(&self) -> &'static str {
        "hole"
    }
    fn schemes(&self) -> Vec<&'static str> {
        vec!["hole"]
    }
    async fn dial(&self, _: &Address) -> Result<Link> {
        self.0.fetch_add(1, Relaxed);
        std::future::pending().await
    }
    async fn dial_from(&self, addr: &Address, _: &Interface) -> Result<Link> {
        self.dial(addr).await
    }
}

/// The sender takes as long as the user wants it to. That's no reason to look for
/// other ways again and again.
#[tokio::test(start_paused = true)]
async fn a_limit_is_no_reason_to_look_around() {
    let hole = Arc::new(Hole::default());
    let nets = [("relay+test", vec![("r1", Net::new(1_000_000))])];
    let p = sending_with(&nets, 30_000_000, 512 * 1024, std::slice::from_ref(&hole)).await;
    let nowhere = Address::new("hole://there").unwrap();
    p.b.set_peer(p.a.peer_id(), |e| e.addresses.push(nowhere))
        .unwrap();
    p.a.set_transfer_rate_limit(p.id, Some(60_000)).unwrap();
    tokio::time::sleep(Duration::from_secs(300)).await;
    let looks = hole.0.load(Relaxed);
    assert!((2..12).contains(&looks), "{looks} times in 5 minutes");
    p.a.set_transfer_rate_limit(p.id, None).unwrap();
    p.completes_within(60).await;
}

/// Looking for more paths doesn't keep a device from making the one again that
/// it lost.
#[tokio::test(start_paused = true)]
async fn a_lost_connection_is_made_again_at_once() {
    let line = Net::new(40_000);
    let hole = Arc::new(Hole::default());
    let nets = [("lan", vec![("eth", line.clone())])];
    let p = sending_with(&nets, 1_500_000, 16 * 1024, std::slice::from_ref(&hole)).await;
    for (node, other) in [(&p.a, &p.b), (&p.b, &p.a)] {
        let nowhere = Address::new("hole://there").unwrap();
        node.set_peer(other.peer_id(), |e| e.addresses.push(nowhere))
            .unwrap();
    }
    p.until("start", 30, |t| t.bytes_done > 100_000).await;
    while hole.0.load(Relaxed) == 0 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // The connection is dead, but a new one works.
    line.set_speed(0);
    tokio::time::sleep(Duration::from_secs(1)).await;
    line.set_speed(40_000);
    p.a.network_changed();
    p.b.network_changed();
    let at = p.b.transfer(&p.id).unwrap().bytes_done;
    // 4.5 s until it knows that it is, and 2 for the first chunks.
    p.until("go on", 8, |t| t.bytes_done > at + 20_000).await;
    p.completes_within(60).await;
}

/// A node that sends a file to a friend with this address.
async fn looking_for(
    there: &str,
    transport: Arc<dyn Transport>,
    set: impl FnOnce(&mut NodeConfig),
) -> (Node, broadcast::Receiver<Event>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut config = NodeConfig::new(dir.path().join("state"), dir.path().join("in"));
    set(&mut config);
    let node = NodeBuilder::new(Identity::generate(), config).transport(transport);
    let node = node.start().await.unwrap();
    let friend = Identity::generate().peer_id();
    let there = vec![Address::new(there).unwrap()];
    node.set_peer(friend, |e| e.addresses = there).unwrap();
    let file = dir.path().join("a");
    std::fs::write(&file, "a").unwrap();
    // The first round is over by then.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let events = node.subscribe();
    node.start_send(friend, vec![file], SendOptions::default())
        .await
        .unwrap();
    (node, events, dir)
}

/// It doesn't wait for its next round, and however often something changes, it
/// doesn't look for a device any number of times at once.
#[tokio::test]
async fn who_to_send_to_is_looked_for_at_once() {
    let hole = Arc::new(Hole::default());
    let rarely = |c: &mut NodeConfig| c.tick = Duration::from_secs(3600);
    let (node, _events, _dir) = looking_for("hole://friend", hole.clone(), rarely).await;
    let until = async |n| {
        let all = async {
            while hole.0.load(Relaxed) < n {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let all = tokio::time::timeout(Duration::from_secs(10), all).await;
        all.expect("nobody looks for it");
    };
    until(1).await;
    for _ in 0..100 {
        node.network_changed();
    }
    until(2).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(hole.0.load(Relaxed), 2);
}

/// Anyone can connect any number of times and say nothing.
#[tokio::test]
async fn who_says_nothing_keeps_nobody_out() {
    let net = Net::new(10_000_000);
    let nets = [("lan", vec![("eth", net.clone())])];
    let p = sending_over(&nets, 1000).await;
    let to = net.0.listeners.lock().unwrap().get("b").cloned().unwrap();
    let mut held = Vec::new();
    for i in 0..200 {
        let (a, b) = tokio::io::duplex(1024);
        let info = LinkInfo {
            transport: "lan".into(),
            remote: format!("lan://eth/{i}"),
            relayed: false,
            via: None,
        };
        to.send(Link {
            io: Box::new(b),
            info,
        })
        .unwrap();
        held.push(a);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut open = 0;
    for link in &mut held {
        let end = tokio::time::timeout(Duration::from_millis(1), async {
            let mut said = Vec::new();
            link.read_to_end(&mut said).await
        });
        open += usize::from(end.await.is_err());
    }
    assert_eq!(open, 64);
    // They're still there, and someone who has something to say gets in.
    let [a, b] = [&p.a, &p.b].map(Node::peer_id);
    let config = NodeConfig::new(p.dir.path().join("c"), p.dir.path().join("c"));
    let c = NodeBuilder::new(Identity::generate(), config).transport(Arc::new(Plug {
        scheme: "lan",
        nets: nets[0].1.clone(),
        device: "c",
    }));
    let c = c.start().await.unwrap();
    let there = vec![Address::new("lan://b").unwrap()];
    c.set_peer(b, |e| e.addresses = there).unwrap();
    c.connect(b).await.unwrap();
    assert!(p.b.is_connected(&c.peer_id()) && p.b.is_connected(&a));
}
