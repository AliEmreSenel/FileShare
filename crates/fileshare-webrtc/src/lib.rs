//! Reliable WebRTC byte streams. FileShare's core negotiates Noise over each
//! stream and authenticates the device key independently of rendezvous and DTLS.

mod ice;
#[cfg(not(target_os = "wasi"))]
mod native;
pub mod peer;
#[cfg(not(target_os = "wasi"))]
mod runtime;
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
    transport::{Address, Link, LinkInfo, Listener, Signals, Transport, LAST_RESORT},
    Error, PeerId, Result,
};
use fileshare_rendezvous::client::RendezvousClient;
use futures::{future::join_all, stream::unfold, Stream, StreamExt};
use peer::Peer;
use signal::{Candidate, Description, Signal, MAX_CANDIDATES};
use std::{
    collections::{hash_map::Entry, HashMap},
    net::SocketAddr,
    sync::{Arc, Mutex, OnceLock, Weak},
    time::Duration,
};
use tokio::{
    sync::{mpsc, Semaphore},
    task::AbortHandle,
    time::timeout,
};
const SCHEME: &str = "webrtc";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// How long a server may take for a new login at its relay.
const LOGIN: Duration = Duration::from_secs(1);
/// How long to look for ways to reach us before saying which there are. Most
/// are known at once. The others, which can take seconds where some adapter
/// leads nowhere, are said when they're found.
pub const GATHER: Duration = Duration::from_millis(100);
/// How many connections are made at the same time. Others wait.
const MAX_CONNECTING: usize = 32;
const MAX_INCOMING: usize = 16;
/// How many of them one device may ask for, and all strangers together, so that
/// there's room for others.
const MAX_OF_ONE: usize = 4;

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

/// Where two devices agree on a connection.
struct Rendezvous {
    authority: String,
    client: RendezvousClient,
}

/// In the place of a server's name, for devices that are connected already and
/// agree over that.
const SESSION: &str = "-";

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Key {
    /// Which one, or none for a [`SESSION`].
    server: Option<usize>,
    peer: PeerId,
    id: String,
}

struct Inner {
    me: PeerId,
    config: Config,
    servers: Vec<Rendezvous>,
    sessions: OnceLock<Arc<Signals>>,
    incoming: Mutex<Option<mpsc::Sender<Link>>>,
    routes: Mutex<HashMap<Key, mpsc::Sender<Signal>>>,
    permits: Arc<Semaphore>,
    /// For those that strangers ask for.
    strangers: Arc<Semaphore>,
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
    /// Signal over these connections, logged in as `me`.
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
        if config.bind.is_empty() {
            return Err(Error::malformed("WebRTC requires a UDP bind address"));
        }
        let inner = Arc::new(Inner {
            me,
            config,
            servers,
            sessions: OnceLock::new(),
            incoming: Mutex::new(None),
            routes: Mutex::new(HashMap::new()),
            permits: Arc::new(Semaphore::new(MAX_CONNECTING)),
            strangers: Arc::new(Semaphore::new(MAX_OF_ONE)),
            readers: Mutex::new(Vec::new()),
        });
        for (index, server) in inner.servers.iter().enumerate() {
            let signals = unfold(server.client.signals(), |mut signals| async {
                Some((signals.recv().await?, signals))
            });
            inner.listen(Some(index), signals);
        }
        Ok(Self(inner))
    }

    pub fn addresses(&self) -> Vec<Address> {
        self.0
            .servers
            .iter()
            .filter_map(|server| make_address(&server.authority, &self.0.me).ok())
            .collect()
    }
}

fn make_address(authority: &str, peer: &PeerId) -> Result<Address> {
    Address::new(format!("{SCHEME}://{authority}/{peer}"))
}

impl Inner {
    /// Take what's said at a `server`, or over a session.
    fn listen(
        self: &Arc<Self>,
        server: Option<usize>,
        signals: impl Stream<Item = (PeerId, serde_json::Value)> + Send + 'static,
    ) {
        let weak = Arc::downgrade(self);
        let task = tokio::spawn(async move {
            let mut signals = std::pin::pin!(signals);
            while let Some((peer, value)) = signals.next().await {
                let Some(inner) = weak.upgrade() else { break };
                if peer == inner.me {
                    continue;
                }
                match Signal::decode(value) {
                    Ok(Some(signal)) => inner.dispatch(server, peer, signal),
                    Ok(None) => {}
                    Err(err) => tracing::debug!(%peer, %err, "rejected WebRTC signal"),
                }
            }
        });
        self.readers.lock().unwrap().push(task.abort_handle());
    }

    async fn say(&self, key: &Key, signal: serde_json::Value) -> Result<()> {
        match key.server {
            Some(server) => {
                let client = &self.servers[server].client;
                client.send_signal(key.peer, signal).await
            }
            None => {
                let sessions = self.sessions.get().ok_or(Error::Closed)?;
                sessions.say(key.peer, signal)
            }
        }
    }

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

    fn dispatch(self: &Arc<Self>, server: Option<usize>, peer: PeerId, signal: Signal) {
        let key = Key {
            server,
            peer,
            id: signal.id().to_owned(),
        };
        if let Signal::Offer(offer) = signal {
            let of_one = |k: &&Key| k.peer == peer;
            if self.routes.lock().unwrap().keys().filter(of_one).count() >= MAX_OF_ONE {
                return;
            }
            let known = self.sessions.get().is_none_or(|s| s.knows(&peer));
            let place = (!known).then(|| self.strangers.clone().try_acquire_owned());
            let Ok(place) = place.transpose() else {
                return;
            };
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
                let made = inner.connect(route, rx, Some(offer)).await;
                drop((permit, place));
                match made {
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
        route: Route,
        signals: mpsc::Receiver<Signal>,
        offer: Option<Description>,
    ) -> Result<Link> {
        let key = &route.key;
        // Any server that's there can say how we're reached.
        let servers = self.servers.iter().enumerate().filter(|(n, s)| {
            (key.server).map_or_else(|| s.client.is_connected(), |server| server == *n)
        });
        let mut ways = ice::servers(&self.config, None, &[]);
        // One that doesn't answer has no say in how long this takes.
        let asked = servers.map(|(_, Rendezvous { client, .. })| async move {
            let issued = timeout(LOGIN, client.turn_credentials()).await;
            let known = || client.cached_turn_credentials();
            (
                client,
                issued.map_or_else(|_| known(), |i| i.unwrap_or_else(|_| known())),
            )
        });
        for (client, issued) in join_all(asked).await {
            for way in ice::servers(&self.config, client.limits(), &issued) {
                ice::add(&mut ways, way);
            }
        }
        let peer = make(&self.config, ways).await?;
        let attempt = self.negotiate(&*peer, key, signals, offer);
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
        let server = key.server.map(|n| &*self.servers[n].authority);
        let info = LinkInfo {
            transport: SCHEME.into(),
            remote: make_address(server.unwrap_or(SESSION), &key.peer)?.to_string(),
            relayed,
            via: None,
        };
        Ok(Link {
            io: Box::new(stream::attach(peer)),
            info,
        })
    }

    /// Whether the connection that came about goes through a relay.
    async fn negotiate(
        &self,
        peer: &dyn Peer,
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
        self.say(key, signal.encode()?).await?;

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
                ice = peer.found() => {
                    let id = key.id.clone();
                    if let Ok(signal) = Signal::Candidate(Candidate { id, ice }).encode() {
                        self.say(key, signal).await?;
                    }
                }
                relayed = &mut opened => return relayed,
            }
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
        let mut servers = self.0.servers.iter();
        let server = servers.position(|server| server.authority == authority);
        if server.is_none() && authority != SESSION {
            return Err(Error::NotFound(
                "no configured WebRTC rendezvous for this address".into(),
            ));
        }
        let _turn = self.0.permits.acquire().await;
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|err| Error::Other(err.to_string()))?;
        let (route, rx) = self.0.register(Key {
            server,
            peer,
            id: hex::encode(id),
        })?;
        self.0.connect(route, rx, None).await
    }

    fn agree_over(&self, signals: Arc<Signals>) {
        let heard = unfold(signals.listen(), |mut heard| async {
            Some((heard.recv().await?, heard))
        });
        if self.0.sessions.set(signals).is_ok() {
            self.0.listen(None, heard);
        }
    }

    fn address_over_signals(&self, peer: &PeerId) -> Option<Address> {
        make_address(SESSION, peer).ok()
    }

    /// A dial takes messages through a server and several sockets, so not
    /// where a plain one gets there. Next to a relay, the engine adds this
    /// path by itself.
    fn address_priority(&self, _: &Address) -> i32 {
        LAST_RESORT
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
