//! Reliable WebRTC byte streams. FileShare's core negotiates Noise over each
//! stream and authenticates the device key independently of rendezvous and DTLS.

mod ice;
#[cfg(not(target_os = "wasi"))]
mod native;
pub mod peer;
mod signal;
mod stream;

pub use ice::{IceServer, TurnServer};
pub use signal::Ice;
pub use stream::BUFFER;

#[cfg(not(target_os = "wasi"))]
use native::make;
#[cfg(target_os = "wasi")]
use peer::make;

use async_trait::async_trait;
use fileshare_core::{
    transport::{Address, Link, LinkInfo, Listener, Transport},
    Error, Identity, PeerId, Result,
};
use fileshare_rendezvous::client::{ClientConfig, RendezvousClient};
use peer::Peer;
use signal::{Description, Signal, MAX_CANDIDATES};
use std::{
    collections::{hash_map::Entry, HashMap},
    net::SocketAddr,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
    task::AbortHandle,
    time::timeout,
};
const SCHEME: &str = "webrtc";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// How long to look for ways to reach us before saying which there are.
pub const GATHER_TIMEOUT: Duration = Duration::from_millis(2400);
const MAX_LINKS: usize = 32;
const MAX_INCOMING: usize = 16;

#[derive(Clone)]
pub struct Config {
    pub bind: Vec<SocketAddr>,
    pub stun_servers: Vec<String>,
    pub turn_servers: Vec<TurnServer>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: vec![
                SocketAddr::from(([0, 0, 0, 0], 0)),
                SocketAddr::from(([0u16; 8], 0)),
            ],
            stun_servers: Vec::new(),
            turn_servers: Vec::new(),
        }
    }
}

struct Rendezvous {
    authority: String,
    client: RendezvousClient,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Key {
    server: usize,
    peer: PeerId,
    id: String,
}

struct Inner {
    me: PeerId,
    config: Config,
    servers: Vec<Rendezvous>,
    incoming: Mutex<Option<mpsc::Sender<Link>>>,
    routes: Mutex<HashMap<Key, mpsc::Sender<Signal>>>,
    permits: Arc<Semaphore>,
    readers: Mutex<Vec<AbortHandle>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        for task in self.readers.get_mut().unwrap() {
            task.abort();
        }
    }
}

struct Route {
    inner: Weak<Inner>,
    key: Key,
}

impl Drop for Route {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.upgrade() {
            inner.routes.lock().unwrap().remove(&self.key);
        }
    }
}

#[derive(Clone)]
pub struct WebRtcTransport(Arc<Inner>);

impl WebRtcTransport {
    /// Start signalling on the supplied rendezvous endpoints under one identity.
    /// Must be called from a Tokio runtime.
    pub fn start(urls: &[String], identity: &Identity, config: Config) -> Result<Self> {
        let mut clients = Vec::new();
        for url in urls {
            match RendezvousClient::start(ClientConfig::new(url.clone()), identity.clone()) {
                Ok(client) => clients.push(client),
                Err(err) => tracing::warn!(%err, "invalid WebRTC rendezvous endpoint"),
            }
        }
        Self::new(identity.peer_id(), clients, config)
    }

    /// Reuse existing rendezvous connections authenticated as `me`.
    /// Must be called from a Tokio runtime.
    pub fn new(me: PeerId, clients: Vec<RendezvousClient>, config: Config) -> Result<Self> {
        let mut servers: Vec<Rendezvous> = Vec::new();
        for client in clients {
            let address = client.relay_address();
            let (authority, peer) = address
                .rest()
                .split_once('/')
                .ok_or_else(|| Error::malformed("invalid relay address"))?;
            if peer.parse::<PeerId>()? != me {
                return Err(Error::malformed(
                    "rendezvous identity does not match WebRTC identity",
                ));
            }
            if !servers.iter().any(|server| server.authority == authority) {
                servers.push(Rendezvous {
                    authority: authority.to_owned(),
                    client,
                });
            }
        }
        if servers.is_empty() || config.bind.is_empty() {
            return Err(Error::malformed(
                "WebRTC requires a rendezvous server and a UDP bind address",
            ));
        }
        let inner = Arc::new(Inner {
            me,
            config,
            servers,
            incoming: Mutex::new(None),
            routes: Mutex::new(HashMap::new()),
            permits: Arc::new(Semaphore::new(MAX_LINKS)),
            readers: Mutex::new(Vec::new()),
        });
        for (index, server) in inner.servers.iter().enumerate() {
            let mut receiver = server.client.signals();
            let weak = Arc::downgrade(&inner);
            let task = tokio::spawn(async move {
                while let Some((peer, value)) = receiver.recv().await {
                    let Some(inner) = weak.upgrade() else { break };
                    if peer == inner.me {
                        continue;
                    }
                    match Signal::decode(value) {
                        Ok(Some(signal)) => inner.dispatch(index, peer, signal),
                        Ok(None) => {}
                        Err(err) => tracing::debug!(%peer, %err, "rejected WebRTC signal"),
                    }
                }
            });
            inner.readers.lock().unwrap().push(task.abort_handle());
        }
        Ok(Self(inner))
    }

    pub fn addresses(&self) -> Vec<Address> {
        self.0
            .servers
            .iter()
            .filter_map(|server| make_address(server, self.0.me).ok())
            .collect()
    }
}

fn make_address(server: &Rendezvous, peer: PeerId) -> Result<Address> {
    Address::new(format!("{SCHEME}://{}/{peer}", server.authority))
}

impl Inner {
    fn register(self: &Arc<Self>, key: Key) -> Result<(Route, mpsc::Receiver<Signal>)> {
        let (tx, rx) = mpsc::channel(MAX_CANDIDATES + 1);
        match self.routes.lock().unwrap().entry(key.clone()) {
            Entry::Occupied(_) => return Err(Error::protocol("duplicate WebRTC connection")),
            Entry::Vacant(slot) => slot.insert(tx),
        };
        Ok((
            Route {
                inner: Arc::downgrade(self),
                key,
            },
            rx,
        ))
    }

    fn dispatch(self: &Arc<Self>, server: usize, peer: PeerId, signal: Signal) {
        let key = Key {
            server,
            peer,
            id: signal.id().to_owned(),
        };
        if let Signal::Offer(offer) = signal {
            let Some(incoming) = self.incoming.lock().unwrap().clone() else {
                return;
            };
            let Ok(delivery) = incoming.try_reserve_owned() else {
                return;
            };
            let Ok(permit) = self.permits.clone().try_acquire_owned() else {
                return;
            };
            let Ok((route, rx)) = self.register(key) else {
                return;
            };
            let inner = self.clone();
            tokio::spawn(async move {
                match inner.connect(permit, route, rx, Some(offer)).await {
                    Ok(link) => {
                        delivery.send(link);
                    }
                    Err(err) => tracing::debug!(%peer, %err, "inbound WebRTC setup failed"),
                }
            });
        } else if let Some(tx) = self.routes.lock().unwrap().get(&key) {
            let _ = tx.try_send(signal);
        }
    }

    async fn connect(
        &self,
        permit: OwnedSemaphorePermit,
        route: Route,
        signals: mpsc::Receiver<Signal>,
        offer: Option<Description>,
    ) -> Result<Link> {
        let server = &self.servers[route.key.server];
        let issued = server.client.turn_credentials().await.unwrap_or_default();
        let ways = ice::servers(&self.config, server.client.limits(), &issued);
        let peer = make(&self.config, ways).await?;
        let attempt = negotiate(&*peer, server, &route.key, signals, offer);
        let attempt = timeout(CONNECT_TIMEOUT, attempt).await;
        let relayed = match attempt.map_err(|_| Error::Timeout).and_then(|r| r) {
            Ok(relayed) => relayed,
            Err(err) => {
                // Otherwise its driver lives on, keeps its TURN allocation
                // refreshed, and repeated dials to an offline peer exhaust the
                // TURN server's per-user quota.
                let _ = timeout(Duration::from_secs(2), peer.close()).await;
                return Err(err);
            }
        };
        let info = LinkInfo {
            transport: SCHEME.into(),
            remote: make_address(server, route.key.peer)?.to_string(),
            relayed,
            via: None,
        };
        Ok(Link {
            io: Box::new(stream::attach(peer, permit)),
            info,
        })
    }
}

/// Whether the connection that came about goes through a relay.
async fn negotiate(
    peer: &dyn Peer,
    server: &Rendezvous,
    key: &Key,
    mut signals: mpsc::Receiver<Signal>,
    offer: Option<Description>,
) -> Result<bool> {
    let outbound = offer.is_none();
    let sdp = peer.describe(offer.map(|offer| offer.sdp)).await?;
    let description = Description {
        id: key.id.clone(),
        sdp,
    };
    let signal = if outbound {
        Signal::Offer(description)
    } else {
        Signal::Answer(description)
    };
    server
        .client
        .send_signal(key.peer, signal.encode()?)
        .await?;

    let mut have_remote = !outbound;
    let mut candidates = Vec::new();
    let mut candidate_count = 0;
    let opened = peer.opened();
    tokio::pin!(opened);
    loop {
        tokio::select! {
            signal = signals.recv() => match signal {
                Some(Signal::Answer(answer)) if !have_remote => {
                    peer.answered(answer.sdp).await?;
                    have_remote = true;
                    for candidate in candidates.drain(..) {
                        peer.candidate(candidate).await?;
                    }
                }
                Some(Signal::Candidate(candidate)) if candidate_count < MAX_CANDIDATES => {
                    candidate_count += 1;
                    if have_remote {
                        peer.candidate(candidate.ice).await?;
                    } else {
                        candidates.push(candidate.ice);
                    }
                }
                Some(_) => {}
                None => return Err(Error::Closed),
            },
            relayed = &mut opened => return relayed,
        }
    }
}

#[async_trait]
impl Transport for WebRtcTransport {
    fn name(&self) -> &'static str {
        SCHEME
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec![SCHEME]
    }

    async fn dial(&self, addr: &Address) -> Result<Link> {
        if addr.scheme() != SCHEME {
            return Err(Error::malformed("expected a WebRTC address"));
        }
        let (authority, peer) = addr
            .rest()
            .split_once('/')
            .ok_or_else(|| Error::malformed("missing WebRTC peer id"))?;
        let peer = peer.parse()?;
        if peer == self.0.me {
            return Err(Error::malformed("cannot dial our own WebRTC address"));
        }
        let server = self
            .0
            .servers
            .iter()
            .position(|server| server.authority == authority)
            .ok_or_else(|| {
                Error::NotFound("no configured WebRTC rendezvous for this address".into())
            })?;
        let permit = self
            .0
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Other("WebRTC connection limit reached".into()))?;
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|err| Error::Other(err.to_string()))?;
        let (route, rx) = self.0.register(Key {
            server,
            peer,
            id: hex::encode(id),
        })?;
        self.0.connect(permit, route, rx, None).await
    }

    async fn listen(&self) -> Result<Box<dyn Listener>> {
        let mut incoming = self.0.incoming.lock().unwrap();
        if incoming.is_some() {
            return Err(Error::protocol("WebRTC listener already active"));
        }
        let (tx, rx) = mpsc::channel(MAX_INCOMING);
        *incoming = Some(tx);
        Ok(Box::new(RtcListener {
            transport: self.clone(),
            rx,
        }))
    }
}

struct RtcListener {
    transport: WebRtcTransport,
    rx: mpsc::Receiver<Link>,
}

impl Drop for RtcListener {
    fn drop(&mut self) {
        self.transport.0.incoming.lock().unwrap().take();
    }
}

#[async_trait]
impl Listener for RtcListener {
    async fn accept(&mut self) -> Result<Link> {
        self.rx.recv().await.ok_or(Error::Closed)
    }

    fn addresses(&self) -> Vec<Address> {
        self.transport.addresses()
    }
}
