//! A network in which each device can only send so much per second, as at home,
//! over however many connections. For the tests here and those of the engine.

use async_trait::async_trait;
use fileshare_core::{
    cdc::How,
    discovery::MemDiscovery,
    engine::{change::Changers, Node, NodeBuilder, NodeConfig, SharedPolicy},
    transport::{Address, Link, LinkInfo, Listener, Transport},
    Error, Identity, Result,
};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::{mpsc, watch},
    time::Instant,
};

/// What a device sends goes at its own speed, over however many connections.
pub struct Uplink {
    pub speed: AtomicU64,
    pub sent: AtomicU64,
    free: Mutex<Instant>,
    /// Changes when it's cut off.
    pub here: watch::Sender<bool>,
    accepts: Mutex<Option<mpsc::UnboundedSender<Link>>>,
}

pub type Net = Arc<Mutex<HashMap<String, Arc<Uplink>>>>;

#[derive(Clone)]
pub struct Plug(Net, String);

impl Plug {
    pub fn new(net: &Net, name: &str, speed: u64) -> Self {
        let up = Uplink {
            speed: speed.into(),
            sent: 0.into(),
            free: Mutex::new(Instant::now()),
            here: watch::Sender::new(true),
            accepts: Mutex::default(),
        };
        net.lock().unwrap().insert(name.into(), Arc::new(up));
        Self(net.clone(), name.into())
    }

    fn up(&self, name: &str) -> Option<Arc<Uplink>> {
        self.0.lock().unwrap().get(name).cloned()
    }

    pub fn mine(&self) -> Arc<Uplink> {
        self.up(&self.1).unwrap()
    }
}

/// `from`'s user sends to `to`'s.
fn carry(
    mut from: impl AsyncReadExt + Unpin + Send + 'static,
    mut to: impl AsyncWriteExt + Unpin + Send + 'static,
    up: Arc<Uplink>,
    other: Arc<Uplink>,
) {
    tokio::spawn(async move {
        let (mut here, mut there) = (up.here.subscribe(), other.here.subscribe());
        let carried = async {
            let mut buf = [0; 4096];
            while let Ok(n @ 1..) = from.read(&mut buf).await {
                let at = {
                    let mut free = up.free.lock().unwrap();
                    let takes = n as f64 / up.speed.load(Relaxed) as f64;
                    *free = (*free).max(Instant::now()) + Duration::from_secs_f64(takes);
                    *free
                };
                if at > Instant::now() + Duration::from_millis(1) {
                    tokio::time::sleep_until(at).await;
                }
                up.sent.fetch_add(n as u64, Relaxed);
                if to.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
        };
        tokio::select! {
            _ = carried => {}
            _ = here.wait_for(|on| !*on) => {}
            _ = there.wait_for(|on| !*on) => {}
        }
    });
}

struct Port(mpsc::UnboundedReceiver<Link>, Address);

#[async_trait]
impl Listener for Port {
    async fn accept(&mut self) -> Result<Link> {
        self.0.recv().await.ok_or(Error::Closed)
    }
    fn addresses(&self) -> Vec<Address> {
        vec![self.1.clone()]
    }
}

#[async_trait]
impl Transport for Plug {
    fn name(&self) -> &'static str {
        "up"
    }
    fn schemes(&self) -> Vec<&'static str> {
        vec!["up"]
    }
    async fn dial(&self, addr: &Address) -> Result<Link> {
        let refused = || Error::Io(std::io::ErrorKind::ConnectionRefused.into());
        let (mine, theirs) = (self.mine(), self.up(addr.rest()).ok_or_else(refused)?);
        if !*mine.here.borrow() || !*theirs.here.borrow() {
            return Err(refused());
        }
        let pipe = || tokio::io::duplex(16 * 1024);
        let ((a, near), (b, far)) = (pipe(), pipe());
        let (near_r, near_w) = tokio::io::split(near);
        let (far_r, far_w) = tokio::io::split(far);
        carry(near_r, far_w, mine.clone(), theirs.clone());
        carry(far_r, near_w, theirs.clone(), mine);
        let link = |io: DuplexStream, remote: &str| Link {
            io: Box::new(io),
            info: LinkInfo {
                transport: "up".into(),
                remote: remote.into(),
                relayed: false,
                via: None,
            },
        };
        let accepts = theirs.accepts.lock().unwrap().clone();
        let accepts = accepts.ok_or_else(refused)?;
        accepts.send(link(b, &self.1)).map_err(|_| refused())?;
        Ok(link(a, addr.rest()))
    }
    async fn listen(&self) -> Result<Box<dyn Listener>> {
        let (tx, rx) = mpsc::unbounded_channel();
        *self.mine().accepts.lock().unwrap() = Some(tx);
        let at = Address::new(format!("up://{}", self.1))?;
        Ok(Box::new(Port(rx, at)))
    }
}

pub struct Device {
    pub node: Node,
    pub plug: Plug,
    pub up: Arc<Uplink>,
    pub dir: PathBuf,
    pub seed: [u8; 32],
}

pub fn noise(size: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    let next = |_| {
        x = x.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(1);
        (x ^ x >> 29).to_le_bytes()
    };
    let mut data: Vec<u8> = (0..size.div_ceil(8)).flat_map(next).collect();
    data.truncate(size);
    data
}

pub async fn start(
    d: (&Path, &Plug, [u8; 32]),
    disc: &MemDiscovery,
    tweak: impl FnOnce(&mut NodeConfig),
    changers: Arc<Changers>,
) -> Node {
    let mut c = NodeConfig::new(d.0.join("state"), d.0.join("got"));
    c.cut = How::Each(16 * 1024);
    tweak(&mut c);
    let node = NodeBuilder::new(Identity::from_seed(d.2), c)
        .changers(changers)
        .discovery(Arc::new(disc.clone()))
        .policy(Arc::<SharedPolicy>::default())
        .transport(Arc::new(d.1.clone()));
    let node = node.start().await.unwrap();
    node.announce().await;
    node
}
