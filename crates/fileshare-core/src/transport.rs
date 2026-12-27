//! Transport abstraction.
//!
//! A transport yields reliable, ordered byte streams ([`Link`]s). Everything
//! above (handshake, framing, transfer protocol, resume) is identical for
//! every transport, so new ones (QUIC, WebRTC, relays, Bluetooth ...)
//! plug in by implementing [`Transport`] and registering it on the node.

use crate::{
    interface::{network, Interface},
    Error, PeerId, Result,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
    task::AbortHandle,
};

/// A transport address: `scheme://rest`, e.g. `quic://1.2.3.4:4433`,
/// `tcp://[::1]:7000`, `relay+wss://relay.example/r/<peer>`, `mem://alice`.
/// Other devices send these: there is none that isn't checked.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Address(String);

impl TryFrom<String> for Address {
    type Error = Error;
    fn try_from(s: String) -> Result<Self> {
        Self::new(s)
    }
}

impl Address {
    pub fn new(s: impl Into<String>) -> Result<Self> {
        let s = s.into();
        match s.split_once("://") {
            Some((scheme, rest))
                if !scheme.is_empty()
                    && !rest.is_empty()
                    && s.len() <= 2048
                    && !s.contains(crate::manifest::hidden) =>
            {
                Ok(Self(s))
            }
            _ => Err(Error::malformed(format!("bad address {s:?}"))),
        }
    }
    /// How likely it is to work from elsewhere, the best first. Bluetooth is
    /// for the one who is near enough to be told about it. Of a kind that isn't
    /// known here, a module's, that can't be told.
    pub(crate) fn reach(&self) -> u8 {
        match self.scheme() {
            BLE => 0,
            s if s.starts_with("relay") => 1,
            "ice" | "webrtc" => 2,
            "quic" => 3,
            "tcp" => 4,
            _ => 5,
        }
    }
    pub fn scheme(&self) -> &str {
        self.0.split_once("://").unwrap().0
    }
    pub fn rest(&self) -> &str {
        self.0.split_once("://").unwrap().1
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// The IP address in it, if it's one.
    pub fn ip(&self) -> Option<IpAddr> {
        self.rest().parse().ok().map(|at: SocketAddr| at.ip())
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({})", self.0)
    }
}
impl std::str::FromStr for Address {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Self::new(s)
    }
}

pub trait AsyncLink: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncLink for T {}

/// What the user is shown about a path ("direct over QUIC", "relayed via X").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkInfo {
    pub transport: String,
    pub remote: String,
    /// True if bytes pass through a third party (relay, TURN).
    pub relayed: bool,
    /// The network interface of this machine that it uses, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
}

pub struct Link {
    pub io: Box<dyn AsyncLink>,
    pub info: LinkInfo,
}

impl fmt::Debug for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Link").field("info", &self.info).finish()
    }
}

/// Recomputes a listener's addresses (e.g. after the network changed).
pub type AddressSource = std::sync::Arc<dyn Fn() -> Vec<Address> + Send + Sync>;

/// Connections that are open before it's known whose they are. Anyone can start
/// any number, and each takes a file handle: if there are more than this, the
/// oldest ends of the address that has most of them. Usually it takes a moment.
pub struct Begun {
    all: VecDeque<(Option<IpAddr>, AbortHandle)>,
    most: usize,
}

impl Default for Begun {
    fn default() -> Self {
        Self::of(Self::MOST)
    }
}

impl Begun {
    pub const MOST: usize = if cfg!(test) { 4 } else { 64 };

    /// Where many come at once, there's room for `most` of them.
    pub fn of(most: usize) -> Self {
        let (all, most) = (VecDeque::new(), most.max(Self::MOST));
        Self { all, most }
    }

    /// One more, from there, which `task` takes care of until it's known.
    pub fn add(&mut self, from: Option<IpAddr>, task: AbortHandle) {
        self.all.retain(|(_, task)| !task.is_finished());
        self.all.push_back((from.map(network), task));
        if self.all.len() <= self.most {
            return;
        }
        let mut of = HashMap::new();
        for (who, _) in &self.all {
            *of.entry(*who).or_insert(0) += 1;
        }
        let most = of.values().max();
        let oldest = self.all.iter().position(|(who, _)| of.get(who) == most);
        if let Some((_, task)) = oldest.and_then(|at| self.all.remove(at)) {
            task.abort();
        }
    }

    /// Whether a datagram's sender should first show that it's really there.
    pub fn is_busy(&self) -> bool {
        self.all.len() >= self.most / 2
    }
}

#[async_trait]
pub trait Listener: Send {
    async fn accept(&mut self) -> Result<Link>;
    /// Addresses at which peers can reach this listener.
    fn addresses(&self) -> Vec<Address>;
    /// For listeners whose addresses follow the machine's interfaces (a
    /// wildcard bind): how to recompute them when the network changes.
    fn address_source(&self) -> Option<AddressSource> {
        None
    }
}

/// The machine's usable IP addresses, sorted: changes when an interface
/// comes or goes (Ethernet unplugged, Wi-Fi joined, cellular handover).
#[cfg(all(feature = "tcp", not(target_os = "wasi")))]
pub fn interface_signature() -> Vec<std::net::IpAddr> {
    let mut v: Vec<std::net::IpAddr> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| !i.is_loopback())
        .map(|i| i.ip())
        .collect();
    v.sort();
    v.dedup();
    v
}

#[cfg(any(not(feature = "tcp"), target_os = "wasi"))]
pub fn interface_signature() -> Vec<std::net::IpAddr> {
    Vec::new()
}

/// Priority of addresses that cost more to try than a plain dial (a dial
/// through another service's signalling, say): they start well after every
/// other path, and only win when nothing else connects.
pub const LAST_RESORT: i32 = -1000;

/// Transport name and address scheme of Bluetooth LE links.
pub const BLE: &str = "ble";

/// What a transport says to the same one of another device over a connection
/// they have, to agree on a better one. It needs nobody else for that.
pub struct Signals {
    say: Box<Say>,
    knows: Box<Knows>,
    heard: Mutex<Vec<Listens>>,
}

/// So many bytes of what one device says may wait. Who says more has to say it
/// again, and takes no room from others.
const SAID: usize = 1024 * 1024;

/// By whom, and how much that is.
type Said = (PeerId, serde_json::Value, usize);

/// Someone who listens, and how much waits for them, by who said it.
struct Listens {
    to: mpsc::UnboundedSender<Said>,
    waits: Arc<Mutex<HashMap<PeerId, usize>>>,
}

/// What others say.
pub struct Heard {
    all: mpsc::UnboundedReceiver<Said>,
    waits: Arc<Mutex<HashMap<PeerId, usize>>>,
}

impl Heard {
    pub async fn recv(&mut self) -> Option<(PeerId, serde_json::Value)> {
        let (from, what, size) = self.all.recv().await?;
        let mut waits = self.waits.lock().unwrap();
        if waits.get(&from) == Some(&size) {
            waits.remove(&from);
        } else if let Some(all) = waits.get_mut(&from) {
            *all -= size;
        }
        Some((from, what))
    }
}

type Say = dyn Fn(PeerId, serde_json::Value) -> Result<()> + Send + Sync;
type Knows = dyn Fn(&PeerId) -> bool + Send + Sync;

impl Signals {
    pub fn new(
        say: impl Fn(PeerId, serde_json::Value) -> Result<()> + Send + Sync + 'static,
        knows: impl Fn(&PeerId) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            say: Box::new(say),
            knows: Box::new(knows),
            heard: Mutex::default(),
        }
    }

    /// Whether the user has dealt with this device. There can be any number of
    /// others, and they may all be the same one.
    pub fn knows(&self, peer: &PeerId) -> bool {
        (self.knows)(peer)
    }

    /// Fails if there's no connection to `to`, or it doesn't know of these.
    pub fn say(&self, to: PeerId, what: serde_json::Value) -> Result<()> {
        (self.say)(to, what)
    }

    /// Everything that's said to us, by devices that are who they say. `null`:
    /// from now on they can be told something.
    pub fn listen(&self) -> Heard {
        let ((to, all), waits) = (mpsc::unbounded_channel(), Arc::<Mutex<_>>::default());
        let listens = Listens {
            to,
            waits: waits.clone(),
        };
        self.heard.lock().unwrap().push(listens);
        Heard { all, waits }
    }

    /// Tell everyone who listens what `from` said, in so many bytes.
    pub fn heard(&self, from: PeerId, what: serde_json::Value, size: usize) {
        // It takes some room by itself.
        let size = size + 256;
        let mut heard = self.heard.lock().unwrap();
        heard.retain(|l| !l.to.is_closed());
        for Listens { to, waits } in heard.iter() {
            let mut waits = waits.lock().unwrap();
            let all = waits.get(&from).map_or(0, |all| *all) + size;
            if all <= SAID {
                waits.insert(from, all);
                let _ = to.send((from, what.clone(), size));
            }
        }
    }
}

#[async_trait]
pub trait Transport: Send + Sync + 'static {
    /// Stable identifier, e.g. "quic", "tcp", "relay-ws".
    fn name(&self) -> &'static str;
    /// Address schemes this transport can dial.
    fn schemes(&self) -> Vec<&'static str>;
    async fn dial(&self, addr: &Address) -> Result<Link>;
    /// Dial `addr` over one network interface, whatever the system prefers.
    async fn dial_from(&self, _addr: &Address, _from: &Interface) -> Result<Link> {
        let why = format!("{} can't choose an interface", self.name());
        Err(Error::Unsupported(why))
    }
    /// For transports that two devices have to agree on: with these they can
    /// once they're connected in some other way.
    fn agree_over(&self, _signals: Arc<Signals>) {}
    /// The address of a device for which that is all it takes.
    fn address_over_signals(&self, _peer: &PeerId) -> Option<Address> {
        None
    }
    /// Start accepting inbound links. Transports that cannot listen (pure
    /// clients) return `Unsupported`.
    async fn listen(&self) -> Result<Box<dyn Listener>> {
        Err(Error::Unsupported(format!("{} cannot listen", self.name())))
    }
    /// Relative preference score for dialing `addr` (higher = preferred;
    /// negative = degraded/quarantined; [`LAST_RESORT`] or lower = only
    /// tried once every other path has had a head start).
    fn address_priority(&self, _addr: &Address) -> i32 {
        0
    }
    /// This device may be on another network now: make sure that what it keeps
    /// open is still there.
    fn network_changed(&self) {}
}

/// All transports. An address is for those that know its scheme.
#[derive(Default, Clone)]
pub struct TransportSet {
    all: Vec<Arc<dyn Transport>>,
}

impl TransportSet {
    pub fn add(&mut self, t: Arc<dyn Transport>) {
        self.all.push(t);
    }
    pub fn knows(&self, addr: &Address) -> bool {
        self.of(addr).next().is_some()
    }
    /// Those for an address, the latest first.
    fn of<'a>(&'a self, addr: &'a Address) -> impl Iterator<Item = &'a Arc<dyn Transport>> {
        let for_it = |t: &&Arc<dyn Transport>| t.schemes().contains(&addr.scheme());
        self.all.iter().rev().filter(for_it)
    }
    pub fn all(&self) -> &[Arc<dyn Transport>] {
        &self.all
    }
    /// Dial `addr`, over interface `from` if there is one.
    pub async fn dial(&self, addr: &Address, from: Option<&Interface>) -> Result<Link> {
        let mut result = Err(Error::Unsupported(format!(
            "no transport for {}",
            addr.scheme()
        )));
        for t in self.of(addr) {
            result = match from {
                None => t.dial(addr).await,
                Some(from) => t.dial_from(addr, from).await.map(|mut link| {
                    link.info.via = Some(from.name.clone());
                    link
                }),
            };
            // One may be for another server.
            if !matches!(result, Err(Error::Unsupported(_))) {
                break;
            }
        }
        result
    }
    pub fn address_priority(&self, addr: &Address) -> i32 {
        let all = self.of(addr).map(|t| t.address_priority(addr));
        all.max().unwrap_or(i32::MIN / 2)
    }
}

// ---------------------------------------------------------------------------
// TCP
// ---------------------------------------------------------------------------

#[cfg(all(feature = "tcp", not(target_os = "wasi")))]
pub mod tcp {
    use super::*;
    use crate::interface::{connect, name_of};
    use socket2::{Domain, Socket, Type};
    use std::{
        io,
        net::{Ipv6Addr, SocketAddr},
        path::PathBuf,
    };
    use tokio::net::{TcpListener, TcpStream};

    /// Plain TCP. Encryption is provided by the secure suite above it.
    pub struct TcpTransport {
        /// Where to listen: all addresses there are if it's `0.0.0.0`, also
        /// those of IPv6.
        pub bind: SocketAddr,
        /// If any port will do: a file with the one it was the last time. Who
        /// has saved it may have no other way to learn of a new one.
        pub port_in: Option<PathBuf>,
    }

    impl TcpTransport {
        fn bind(&self) -> io::Result<TcpListener> {
            let last = self.port_in.as_ref().filter(|_| self.bind.port() == 0);
            let port = last.and_then(|at| std::fs::read_to_string(at).ok()?.parse().ok());
            let port = port.unwrap_or(self.bind.port());
            let listener = listen_at(SocketAddr::new(self.bind.ip(), port));
            let listener = listener.or_else(|_| listen_at(self.bind))?;
            if let Some(at) = last {
                let _ = std::fs::write(at, listener.local_addr()?.port().to_string());
            }
            Ok(listener)
        }
    }

    fn listen_at(at: SocketAddr) -> io::Result<TcpListener> {
        let all = SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), at.port());
        let any = at.ip().is_unspecified();
        // Some have no IPv6.
        let both = any.then(|| listener(all).ok()).flatten();
        both.map_or_else(|| listener(at), Ok)
    }

    fn listener(at: SocketAddr) -> io::Result<TcpListener> {
        let socket = Socket::new(Domain::for_address(at), Type::STREAM, None)?;
        if at.is_ipv6() {
            socket.set_only_v6(!at.ip().is_unspecified())?;
        }
        // Elsewhere that would let others have it at the same time.
        #[cfg(unix)]
        socket.set_reuse_address(true)?;
        socket.set_nonblocking(true)?;
        socket.bind(&at.into())?;
        socket.listen(1024)?;
        TcpListener::from_std(socket.into())
    }

    #[async_trait]
    impl Transport for TcpTransport {
        fn name(&self) -> &'static str {
            "tcp"
        }
        fn schemes(&self) -> Vec<&'static str> {
            vec!["tcp"]
        }
        async fn dial(&self, addr: &Address) -> Result<Link> {
            link(connect(addr.rest(), None).await?, addr.to_string())
        }
        async fn dial_from(&self, addr: &Address, from: &Interface) -> Result<Link> {
            link(connect(addr.rest(), Some(from)).await?, addr.to_string())
        }
        async fn listen(&self) -> Result<Box<dyn Listener>> {
            Ok(Box::new(TcpL(self.bind()?)))
        }
    }

    fn link(s: TcpStream, remote: String) -> Result<Link> {
        s.set_nodelay(true)?;
        Ok(Link {
            info: LinkInfo {
                transport: "tcp".into(),
                remote,
                relayed: false,
                via: name_of(s.local_addr()?.ip()),
            },
            io: Box::new(s),
        })
    }

    struct TcpL(TcpListener);

    #[async_trait]
    impl Listener for TcpL {
        async fn accept(&mut self) -> Result<Link> {
            let (s, peer) = self.0.accept().await?;
            let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
            link(s, format!("tcp://{peer}"))
        }
        fn addresses(&self) -> Vec<Address> {
            let Ok(local) = self.0.local_addr() else {
                return Vec::new();
            };
            tcp_addresses(local)
        }
        fn address_source(&self) -> Option<super::AddressSource> {
            let local = self.0.local_addr().ok()?;
            local
                .ip()
                .is_unspecified()
                .then(|| std::sync::Arc::new(move || tcp_addresses(local)) as super::AddressSource)
        }
    }

    fn tcp_addresses(local: std::net::SocketAddr) -> Vec<Address> {
        expand_unspecified(local)
            .into_iter()
            .filter_map(|a| Address::new(format!("tcp://{a}")).ok())
            .collect()
    }

    /// The networks this device is on: its address in each, and how many bits
    /// of it all there share.
    pub fn networks() -> Vec<(std::net::IpAddr, u8)> {
        let all = if_addrs::get_if_addrs().unwrap_or_default();
        let network = |i: if_addrs::Interface| match i.addr {
            if_addrs::IfAddr::V4(a) => (a.ip.into(), a.prefixlen),
            if_addrs::IfAddr::V6(a) => (a.ip.into(), a.prefixlen),
        };
        all.into_iter().map(network).collect()
    }

    /// Turn a wildcard bind address (`0.0.0.0:p`, `[::]:p`) into one
    /// dialable address per local interface. None is of any use to others if
    /// there's no network.
    pub fn expand_unspecified(local: std::net::SocketAddr) -> Vec<std::net::SocketAddr> {
        if !local.ip().is_unspecified() {
            return vec![local];
        }
        let want_v6 = local.is_ipv6();
        let mut out: Vec<std::net::SocketAddr> = if_addrs::get_if_addrs()
            .unwrap_or_default()
            .into_iter()
            .map(|i| i.ip())
            .filter(|ip| !ip.is_loopback())
            .filter(|ip| match ip {
                // A `[::]` socket is usually dual-stack, so it can take v4 too.
                std::net::IpAddr::V4(_) => true,
                std::net::IpAddr::V6(v6) => want_v6 && (v6.segments()[0] & 0xffc0) != 0xfe80,
            })
            .map(|ip| std::net::SocketAddr::new(ip, local.port()))
            .collect();
        out.dedup();
        out
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::net::{Ipv4Addr, TcpStream};

        fn at(port_in: Option<PathBuf>) -> TcpTransport {
            let bind = (Ipv4Addr::UNSPECIFIED, 0).into();
            TcpTransport { bind, port_in }
        }

        fn port(l: &TcpListener) -> u16 {
            l.local_addr().unwrap().port()
        }

        #[tokio::test]
        async fn it_listens_to_all_there_is() {
            let port = port(&at(None).bind().unwrap());
            let has_v6 = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok();
            let mut l = TcpL(listen_at((Ipv4Addr::UNSPECIFIED, port).into()).unwrap());
            let v4 = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            let link = l.accept().await.unwrap();
            assert_eq!(
                link.info.remote,
                format!("tcp://{}", v4.local_addr().unwrap())
            );
            assert!(TcpStream::connect((Ipv6Addr::LOCALHOST, port)).is_ok() == has_v6);
            let local = |a: &Address| a.rest().starts_with("127.") || a.rest().starts_with("[::1]");
            assert!(!l.addresses().iter().any(local));
        }

        #[tokio::test]
        async fn the_port_stays_unless_someone_has_it() {
            let dir = tempfile::tempdir().unwrap();
            let it = at(Some(dir.path().join("port")));
            let first = it.bind().unwrap();
            let was = port(&first);
            // As long as it's there nobody else gets it.
            let second = it.bind().unwrap();
            let is = port(&second);
            assert_ne!(is, was);
            drop((first, second));
            assert_eq!(port(&it.bind().unwrap()), is);
        }
    }
}

// ---------------------------------------------------------------------------
// In-memory transport with fault injection (tests, simulations, examples)
// ---------------------------------------------------------------------------

/// Faults applied to links created while they are set.
#[derive(Clone, Debug, Default)]
pub struct Faults {
    /// Cut the link after this many bytes have been written in either direction.
    pub cut_after_bytes: Option<u64>,
    /// XOR a bit in every Nth byte written (simulates a corrupting middlebox).
    pub corrupt_every: Option<u64>,
    /// Refuse new dials entirely (network down).
    pub refuse: bool,
}

#[derive(Default)]
struct MemNetInner {
    listeners: HashMap<String, tokio::sync::mpsc::UnboundedSender<Link>>,
    faults: Faults,
    kill: Vec<tokio::sync::watch::Sender<bool>>,
    silence: Vec<tokio::sync::watch::Sender<bool>>,
}

/// A whole in-memory "internet" shared by many [`MemTransport`]s.
#[derive(Clone, Default)]
pub struct MemNetwork(Arc<Mutex<MemNetInner>>);

impl MemNetwork {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn transport(&self, name: &str) -> MemTransport {
        MemTransport {
            net: self.clone(),
            name: name.to_string(),
        }
    }
    pub fn set_faults(&self, f: Faults) {
        self.0.lock().unwrap().faults = f;
    }
    /// How many links were made since they were last broken.
    pub fn links(&self) -> usize {
        self.0.lock().unwrap().kill.len()
    }
    /// Make every existing link go silent without an error: writes vanish
    /// and nothing more arrives, like a cable pulled somewhere upstream.
    pub fn silence_all_links(&self) {
        let mut g = self.0.lock().unwrap();
        for s in g.silence.drain(..) {
            let _ = s.send(true);
        }
    }
    /// Make dials to `alias` reach whoever listens on `target`, like a
    /// second path (another IP, a relay) to the same node.
    pub fn alias(&self, alias: &Address, target: &Address) {
        let mut g = self.0.lock().unwrap();
        if let Some(tx) = g.listeners.get(target.rest()).cloned() {
            g.listeners.insert(alias.rest().to_string(), tx);
        }
    }
    /// Abruptly break every existing link (e.g. Wi-Fi → cellular switch).
    pub fn kill_all_links(&self) {
        let mut g = self.0.lock().unwrap();
        for k in g.kill.drain(..) {
            let _ = k.send(true);
        }
    }
}

pub struct MemTransport {
    net: MemNetwork,
    name: String,
}

#[async_trait]
impl Transport for MemTransport {
    fn name(&self) -> &'static str {
        "mem"
    }
    fn schemes(&self) -> Vec<&'static str> {
        vec!["mem"]
    }
    async fn dial(&self, addr: &Address) -> Result<Link> {
        let (a, b) = {
            let mut g = self.net.0.lock().unwrap();
            if g.faults.refuse {
                return Err(Error::Io(std::io::ErrorKind::ConnectionRefused.into()));
            }
            let (a, b) = tokio::io::duplex(256 * 1024);
            let (ktx, krx) = tokio::sync::watch::channel(false);
            g.kill.push(ktx);
            let (stx, srx) = tokio::sync::watch::channel(false);
            g.silence.push(stx);
            let f = g.faults.clone();
            (
                ChaosIo::new(a, f.clone(), krx.clone()).with_silence(srx.clone()),
                ChaosIo::new(b, f, krx).with_silence(srx),
            )
        };
        let tx = {
            let g = self.net.0.lock().unwrap();
            g.listeners.get(addr.rest()).cloned()
        }
        .ok_or_else(|| Error::Io(std::io::ErrorKind::ConnectionRefused.into()))?;
        tx.send(Link {
            io: Box::new(b),
            info: LinkInfo {
                transport: "mem".into(),
                remote: format!("mem://{}", self.name),
                relayed: false,
                via: None,
            },
        })
        .map_err(|_| Error::Io(std::io::ErrorKind::ConnectionRefused.into()))?;
        Ok(Link {
            io: Box::new(a),
            info: LinkInfo {
                transport: "mem".into(),
                remote: addr.to_string(),
                relayed: false,
                via: None,
            },
        })
    }
    async fn listen(&self) -> Result<Box<dyn Listener>> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        self.net
            .0
            .lock()
            .unwrap()
            .listeners
            .insert(self.name.clone(), tx);
        Ok(Box::new(MemListener {
            rx,
            addr: Address::new(format!("mem://{}", self.name))?,
        }))
    }
}

struct MemListener {
    rx: tokio::sync::mpsc::UnboundedReceiver<Link>,
    addr: Address,
}

#[async_trait]
impl Listener for MemListener {
    async fn accept(&mut self) -> Result<Link> {
        self.rx.recv().await.ok_or(Error::Closed)
    }
    fn addresses(&self) -> Vec<Address> {
        vec![self.addr.clone()]
    }
}

/// Byte stream wrapper injecting [`Faults`].
pub struct ChaosIo<T> {
    inner: T,
    faults: Faults,
    written: u64,
    killed: bool,
    kill: Pin<Box<dyn Future<Output = ()> + Send>>,
    silence: Option<tokio::sync::watch::Receiver<bool>>,
}

impl<T> ChaosIo<T> {
    pub fn new(inner: T, faults: Faults, mut kill: tokio::sync::watch::Receiver<bool>) -> Self {
        let kill = Box::pin(async move {
            let _ = kill.wait_for(|k| *k).await;
        });
        Self {
            inner,
            faults,
            written: 0,
            killed: false,
            kill,
            silence: None,
        }
    }
    pub fn with_silence(mut self, silence: tokio::sync::watch::Receiver<bool>) -> Self {
        self.silence = Some(silence);
        self
    }
    fn silent(&self) -> bool {
        self.silence.as_ref().is_some_and(|s| *s.borrow())
    }
    fn dead(&mut self, cx: &mut Context<'_>) -> bool {
        if !self.killed && self.kill.as_mut().poll(cx).is_ready() {
            self.killed = true;
        }
        self.killed
            || self
                .faults
                .cut_after_bytes
                .is_some_and(|n| self.written >= n)
    }
}

fn broken() -> std::io::Error {
    std::io::ErrorKind::ConnectionReset.into()
}

impl<T: AsyncRead + Unpin> AsyncRead for ChaosIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.dead(cx) {
            return Poll::Ready(Err(broken()));
        }
        if self.silent() {
            return Poll::Pending; // nothing will ever arrive
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

use std::future::Future;

impl<T: AsyncWrite + Unpin> AsyncWrite for ChaosIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.dead(cx) {
            return Poll::Ready(Err(broken()));
        }
        if self.silent() {
            return Poll::Ready(Ok(data.len())); // swallowed
        }
        let mut n = data.len();
        if let Some(cut) = self.faults.cut_after_bytes {
            n = n.min((cut - self.written) as usize);
        }
        let out: std::borrow::Cow<[u8]> = match self.faults.corrupt_every {
            Some(every) if every > 0 => {
                let mut v = data[..n].to_vec();
                for (i, b) in v.iter_mut().enumerate() {
                    if (self.written + i as u64 + 1).is_multiple_of(every) {
                        *b ^= 0x10;
                    }
                }
                v.into()
            }
            _ => data[..n].into(),
        };
        match Pin::new(&mut self.inner).poll_write(cx, &out) {
            Poll::Ready(Ok(k)) => {
                self.written += k as u64;
                Poll::Ready(Ok(k))
            }
            other => other,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Who never stops talking is all that isn't heard.
    #[tokio::test]
    async fn everyone_is_heard() {
        let signals = Signals::new(|_, _| Ok(()), |_| false);
        let mut heard = signals.listen();
        let [loud, quiet] = [1, 2].map(|n| PeerId([n; 32]));
        for round in 0..3 {
            (0..10_000).for_each(|n| signals.heard(loud, n.into(), 1000));
            signals.heard(quiet, round.into(), 1);
            let mut from = Vec::new();
            while from.last() != Some(&quiet) {
                from.push(heard.recv().await.unwrap().0);
            }
            assert_eq!(from.len(), SAID / 1256 + 1);
        }
        assert!(heard.waits.lock().unwrap().is_empty());
    }

    /// In whatever order they come: who loses a connection has as many as anyone.
    #[tokio::test]
    async fn nobody_takes_all_places() {
        const COME: u32 = 8;
        for case in 0..3usize.pow(COME) {
            let (mut begun, mut all) = (Begun::default(), Vec::new());
            for n in 0..COME {
                let who = case / 3usize.pow(n) % 3;
                let ip = IpAddr::from([192, 0, 2, who as u8]);
                let task = tokio::spawn(std::future::pending::<()>());
                begun.add(Some(ip), task.abort_handle());
                all.push((who, task));
                let had = [0, 1, 2].map(|who| all.iter().filter(|(w, _)| *w == who).count());
                let before = all.len();
                let left: Vec<_> = begun.all.iter().map(|(_, task)| task.id()).collect();
                all.retain(|(who, task)| {
                    let there = left.contains(&task.id());
                    assert!(there || had.iter().all(|n| *n <= had[*who]), "{case}");
                    there
                });
                assert!(all.len() <= Begun::MOST && (all.len() == before || before > Begun::MOST));
            }
        }
    }

    /// An address another device sends is one we could have made ourselves:
    /// every one there is can be taken apart.
    #[test]
    fn there_are_no_bad_addresses() {
        let long = "x".repeat(2044);
        let parts = ["", "a", ":", "/", "://", "\u{202e}", "\n", "é", &long];
        for i in 0..parts.len().pow(4) {
            let n = parts.len();
            let text: String = [i / n.pow(3), i / n.pow(2) % n, i / n % n, i % n]
                .map(|i| parts[i])
                .concat();
            let made = Address::new(&*text).ok();
            let split = text.split_once("://");
            let good = split.is_some_and(|(scheme, rest)| !scheme.is_empty() && !rest.is_empty())
                && text.len() <= 2048
                && !text.contains(['\u{202e}', '\n']);
            assert_eq!(made.is_some(), good, "{text:?}");
            let sent = postcard::to_stdvec(&text).unwrap();
            assert_eq!(postcard::from_bytes(&sent).ok(), made, "{text:?}");
            let saved = serde_json::to_string(&text).unwrap();
            assert_eq!(serde_json::from_str(&saved).ok(), made, "{text:?}");
            let Some(address) = made else { continue };
            assert_eq!(postcard::to_stdvec(&address).unwrap(), sent);
            assert_eq!(Some((address.scheme(), address.rest())), split);
        }
    }
}
