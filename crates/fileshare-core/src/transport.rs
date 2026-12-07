//! Transport abstraction.
//!
//! A transport yields reliable, ordered byte streams ([`Link`]s). Everything
//! above (handshake, framing, transfer protocol, resume) is identical for
//! every transport, so new ones (QUIC, WebRTC, relays, Bluetooth, Blip ...)
//! plug in by implementing [`Transport`] and registering it on the node.

use crate::{Error, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fmt,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A transport address: `scheme://rest`, e.g. `quic://1.2.3.4:4433`,
/// `tcp://[::1]:7000`, `relay+wss://relay.example/r/<peer>`, `mem://alice`.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Address(String);

impl Address {
    pub fn new(s: impl Into<String>) -> Result<Self> {
        let s = s.into();
        match s.split_once("://") {
            Some((scheme, rest)) if !scheme.is_empty() && !rest.is_empty() && s.len() <= 2048 => {
                Ok(Self(s))
            }
            _ => Err(Error::malformed(format!("bad address {s:?}"))),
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
    /// True if bytes pass through a third party (relay, TURN, Blip relay).
    pub relayed: bool,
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

#[async_trait]
pub trait Listener: Send {
    async fn accept(&mut self) -> Result<Link>;
    /// Addresses at which peers can reach this listener.
    fn addresses(&self) -> Vec<Address>;
}

#[async_trait]
pub trait Transport: Send + Sync + 'static {
    /// Stable identifier, e.g. "quic", "tcp", "relay-ws".
    fn name(&self) -> &'static str;
    /// Address schemes this transport can dial.
    fn schemes(&self) -> Vec<&'static str>;
    async fn dial(&self, addr: &Address) -> Result<Link>;
    /// Start accepting inbound links. Transports that cannot listen (pure
    /// clients) return `Unsupported`.
    async fn listen(&self) -> Result<Box<dyn Listener>> {
        Err(Error::Unsupported(format!("{} cannot listen", self.name())))
    }
}

/// Registry dispatching dials by address scheme.
#[derive(Default, Clone)]
pub struct TransportSet {
    by_scheme: HashMap<String, Arc<dyn Transport>>,
    all: Vec<Arc<dyn Transport>>,
}

impl TransportSet {
    pub fn add(&mut self, t: Arc<dyn Transport>) {
        for s in t.schemes() {
            self.by_scheme.insert(s.to_string(), t.clone());
        }
        self.all.push(t);
    }
    pub fn get(&self, scheme: &str) -> Option<&Arc<dyn Transport>> {
        self.by_scheme.get(scheme)
    }
    pub fn all(&self) -> &[Arc<dyn Transport>] {
        &self.all
    }
    pub async fn dial(&self, addr: &Address) -> Result<Link> {
        let t = self
            .get(addr.scheme())
            .ok_or_else(|| Error::Unsupported(format!("no transport for {}", addr.scheme())))?;
        t.dial(addr).await
    }
}

// ---------------------------------------------------------------------------
// TCP
// ---------------------------------------------------------------------------

#[cfg(feature = "tcp")]
pub mod tcp {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    /// Plain TCP. Encryption is provided by the secure suite above it.
    pub struct TcpTransport {
        pub bind: std::net::SocketAddr,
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
            let s = TcpStream::connect(addr.rest()).await?;
            s.set_nodelay(true)?;
            Ok(Link {
                info: LinkInfo { transport: "tcp".into(), remote: addr.to_string(), relayed: false },
                io: Box::new(s),
            })
        }
        async fn listen(&self) -> Result<Box<dyn Listener>> {
            let l = TcpListener::bind(self.bind).await?;
            Ok(Box::new(TcpL(l)))
        }
    }

    struct TcpL(TcpListener);

    #[async_trait]
    impl Listener for TcpL {
        async fn accept(&mut self) -> Result<Link> {
            let (s, peer) = self.0.accept().await?;
            s.set_nodelay(true)?;
            Ok(Link {
                info: LinkInfo { transport: "tcp".into(), remote: format!("tcp://{peer}"), relayed: false },
                io: Box::new(s),
            })
        }
        fn addresses(&self) -> Vec<Address> {
            let Ok(local) = self.0.local_addr() else { return Vec::new() };
            expand_unspecified(local)
                .into_iter()
                .filter_map(|a| Address::new(format!("tcp://{a}")).ok())
                .collect()
        }
    }

    /// Turn a wildcard bind address (`0.0.0.0:p`, `[::]:p`) into one
    /// dialable address per local interface. Loopback goes last.
    pub fn expand_unspecified(local: std::net::SocketAddr) -> Vec<std::net::SocketAddr> {
        if !local.ip().is_unspecified() {
            return vec![local];
        }
        let want_v6 = local.is_ipv6();
        let mut out: Vec<std::net::SocketAddr> = if_addrs::get_if_addrs()
            .unwrap_or_default()
            .into_iter()
            .map(|i| i.ip())
            .filter(|ip| match ip {
                // A `[::]` socket is usually dual-stack, so it can take v4 too.
                std::net::IpAddr::V4(_) => true,
                std::net::IpAddr::V6(v6) => want_v6 && (v6.segments()[0] & 0xffc0) != 0xfe80,
            })
            .map(|ip| std::net::SocketAddr::new(ip, local.port()))
            .collect();
        out.sort_by_key(|a| a.ip().is_loopback());
        out.dedup();
        if out.is_empty() {
            out.push(std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), local.port()));
        }
        out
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
}

/// A whole in-memory "internet" shared by many [`MemTransport`]s.
#[derive(Clone, Default)]
pub struct MemNetwork(Arc<Mutex<MemNetInner>>);

impl MemNetwork {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn transport(&self, name: &str) -> MemTransport {
        MemTransport { net: self.clone(), name: name.to_string() }
    }
    pub fn set_faults(&self, f: Faults) {
        self.0.lock().unwrap().faults = f;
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
            let f = g.faults.clone();
            (ChaosIo::new(a, f.clone(), krx.clone()), ChaosIo::new(b, f, krx))
        };
        let tx = {
            let g = self.net.0.lock().unwrap();
            g.listeners.get(addr.rest()).cloned()
        }
        .ok_or_else(|| Error::Io(std::io::ErrorKind::ConnectionRefused.into()))?;
        tx.send(Link {
            io: Box::new(b),
            info: LinkInfo { transport: "mem".into(), remote: format!("mem://{}", self.name), relayed: false },
        })
        .map_err(|_| Error::Io(std::io::ErrorKind::ConnectionRefused.into()))?;
        Ok(Link {
            io: Box::new(a),
            info: LinkInfo { transport: "mem".into(), remote: addr.to_string(), relayed: false },
        })
    }
    async fn listen(&self) -> Result<Box<dyn Listener>> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        self.net.0.lock().unwrap().listeners.insert(self.name.clone(), tx);
        Ok(Box::new(MemListener { rx, addr: Address::new(format!("mem://{}", self.name))? }))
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
}

impl<T> ChaosIo<T> {
    pub fn new(inner: T, faults: Faults, mut kill: tokio::sync::watch::Receiver<bool>) -> Self {
        let kill = Box::pin(async move {
            let _ = kill.wait_for(|k| *k).await;
        });
        Self { inner, faults, written: 0, killed: false, kill }
    }
    fn dead(&mut self, cx: &mut Context<'_>) -> bool {
        if !self.killed && self.kill.as_mut().poll(cx).is_ready() {
            self.killed = true;
        }
        self.killed || self.faults.cut_after_bytes.is_some_and(|n| self.written >= n)
    }
}

fn broken() -> std::io::Error {
    std::io::ErrorKind::ConnectionReset.into()
}

impl<T: AsyncRead + Unpin> AsyncRead for ChaosIo<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if self.dead(cx) {
            return Poll::Ready(Err(broken()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

use std::future::Future;

impl<T: AsyncWrite + Unpin> AsyncWrite for ChaosIo<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<std::io::Result<usize>> {
        if self.dead(cx) {
            return Poll::Ready(Err(broken()));
        }
        let mut n = data.len();
        if let Some(cut) = self.faults.cut_after_bytes {
            n = n.min((cut - self.written) as usize);
        }
        let out: std::borrow::Cow<[u8]> = match self.faults.corrupt_every {
            Some(every) if every > 0 => {
                let mut v = data[..n].to_vec();
                for (i, b) in v.iter_mut().enumerate() {
                    if (self.written + i as u64 + 1) % every == 0 {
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
