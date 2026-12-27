//! Candidate exchange and simultaneous UDP punching over an authenticated
//! signaling service. The resulting link is still authenticated by Noise.

mod checks;
mod signal;

use std::{
    collections::HashMap,
    net::{Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use fileshare_core::{
    id::PeerId,
    transport::{Address, Link, Listener, Transport},
    Error, Result,
};
use futures::{future::join_all, Stream, StreamExt};
use serde_json::Value;
use tokio::{
    net::lookup_host,
    sync::{mpsc, oneshot, Semaphore},
    task::{AbortHandle, JoinHandle, JoinSet},
    time::{timeout, Instant},
};

use crate::{
    candidate::{combine, host_candidates, Candidate, Kind},
    quic::{QuicPath, QuicTransport},
    stun::codec::random,
    turn::{TurnClient, TurnEndpoint},
};
use checks::{Caller, CheckSession, Credentials};
use signal::{Description, Envelope, Signal};

const MAX_ACTIVE: usize = 16;
const MAX_SIGNAL_WAIT: Duration = Duration::from_secs(3);
const TOTAL_DIAL: Duration = Duration::from_secs(9);

pub type Signals = Pin<Box<dyn Stream<Item = (PeerId, Value)> + Send + 'static>>;

/// Signaling messages carry the authenticated sender's PeerId from rendezvous.
/// Implementations should buffer incoming frames and make sends cancellation-safe.
#[async_trait]
pub trait Signaling: Send + Sync + 'static {
    async fn send(&self, to: PeerId, msg: Value) -> Result<()>;
    fn incoming(&self) -> Signals;
}

/// TURN servers whose logins change over time, such as short-lived ones
/// issued by a rendezvous server. Asked each time a relay is allocated.
#[async_trait]
pub trait TurnSource: Send + Sync + 'static {
    async fn endpoints(&self) -> Vec<TurnEndpoint>;
}

#[derive(Clone, Default)]
pub struct IceConfig {
    /// `host:port` each. The addresses are looked up for each connection, as
    /// there may be no network yet, and they can change.
    pub stun_servers: Vec<String>,
    pub turn_servers: Vec<TurnEndpoint>,
    /// Tried after `turn_servers`.
    pub turn_source: Option<Arc<dyn TurnSource>>,
    /// Enable bounded high-port spraying for peers reporting a destination-
    /// dependent mapping. Enable only with a trusted signaling population.
    pub allow_port_spray: bool,
    #[cfg(feature = "port-mapping")]
    pub router_mapping: bool,
}

#[derive(Clone)]
pub struct IceTransport {
    state: Arc<State>,
}

type PendingAnswers = HashMap<(PeerId, [u8; 16]), Option<oneshot::Sender<Answer>>>;

struct State {
    quic: QuicTransport,
    signal: Arc<dyn Signaling>,
    authority: String,
    peer: PeerId,
    config: IceConfig,
    listener: Mutex<Option<mpsc::Sender<Link>>>,
    answered: Mutex<PendingAnswers>,
    /// The offer of each device that's being answered, and what does it.
    accepting: Mutex<HashMap<PeerId, ([u8; 16], AbortHandle)>>,
    /// For dialling. What others want takes nothing of it.
    budget: Semaphore,
    spray_budget: Arc<Semaphore>,
    relay: Arc<tokio::sync::Mutex<RelayState>>,
    signal_task: Mutex<Option<JoinHandle<()>>>,
    #[cfg(feature = "port-mapping")]
    mapping: Option<crate::port_mapping::RouterMapping>,
}

#[derive(Default)]
pub(crate) struct RelayState {
    path: Option<Arc<RelayPath>>,
    next_try: Option<Instant>,
    next_server: usize,
    /// Servers that were asked and have yet to answer.
    asked: JoinSet<Option<TurnClient>>,
}

impl RelayState {
    /// The first address that comes soon. What comes later is for the next one
    /// who asks.
    async fn soon(&mut self) -> Option<Arc<RelayPath>> {
        let first = async {
            loop {
                if let Ok(Some(client)) = self.asked.join_next().await? {
                    break Some(client);
                }
            }
        };
        let client = timeout(Duration::from_millis(650), first).await.ok()??;
        // The others are given back once they're here.
        self.asked.detach_all();
        let path = QuicPath::new(Arc::new(client.clone()), true).ok()?;
        self.path = Some(Arc::new(RelayPath { client, path }));
        self.path.clone()
    }
}

struct RelayPath {
    client: TurnClient,
    path: Arc<QuicPath>,
}

struct Answer {
    salt: [u8; 16],
    description: Description,
}

impl Drop for State {
    fn drop(&mut self) {
        if let Some(task) = self
            .signal_task
            .get_mut()
            .expect("ICE signaling task lock")
            .take()
        {
            task.abort();
        }
    }
}

impl IceTransport {
    /// Share the direct QUIC transport's UDP socket. The authority in ICE
    /// addresses must match the configured signaling service.
    pub fn new(
        quic: QuicTransport,
        peer: PeerId,
        rendezvous: impl AsRef<str>,
        signaling: Arc<dyn Signaling>,
        config: IceConfig,
    ) -> Result<Self> {
        let authority = parse_authority(rendezvous.as_ref())
            .ok_or_else(|| Error::malformed("invalid ICE rendezvous authority"))?;
        #[cfg(feature = "port-mapping")]
        let mapping = if config.router_mapping {
            Some(crate::port_mapping::RouterMapping::start(&quic)?)
        } else {
            None
        };
        let mut incoming = signaling.incoming();
        let relay = {
            let mut there = quic.relays.lock().expect("ICE relays lock");
            there.upgrade().unwrap_or_else(|| {
                let new = Arc::default();
                *there = Arc::downgrade(&new);
                new
            })
        };
        let state = Arc::new(State {
            quic,
            signal: signaling,
            authority,
            peer,
            config,
            listener: Mutex::new(None),
            answered: Mutex::new(HashMap::new()),
            accepting: Mutex::new(HashMap::new()),
            budget: Semaphore::new(MAX_ACTIVE),
            spray_budget: Arc::new(Semaphore::new(2)),
            relay,
            signal_task: Mutex::new(None),
            #[cfg(feature = "port-mapping")]
            mapping,
        });
        let weak = Arc::downgrade(&state);
        let task = tokio::spawn(async move {
            while let Some((peer, value)) = incoming.next().await {
                let Some(state) = weak.upgrade() else {
                    return;
                };
                if peer != state.peer {
                    state.on_signal(peer, value);
                }
            }
            if let Some(state) = weak.upgrade() {
                state.answered.lock().expect("ICE answer lock").clear();
            }
        });
        *state.signal_task.lock().expect("ICE signaling task lock") = Some(task);
        Ok(Self { state })
    }

    pub fn address(&self) -> Result<Address> {
        Address::new(format!(
            "ice://{}/{}",
            self.state.authority, self.state.peer
        ))
    }

    async fn dial_peer(&self, peer: PeerId) -> Result<Link> {
        let state = &self.state;
        let _turn = state.budget.acquire().await;
        let id = random()?;
        let key = random()?;
        let (gathered, relay) = state.gather().await?;
        let (tx, rx) = oneshot::channel();
        state
            .answered
            .lock()
            .expect("ICE answer lock")
            .insert((peer, id), Some(tx));
        let _registration = AnswerRegistration { state, peer, id };
        state
            .send(
                peer,
                Signal::Offer {
                    id,
                    key,
                    description: gathered.clone(),
                },
            )
            .await?;
        let answer = timeout(MAX_SIGNAL_WAIT, rx)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Closed)?;
        CheckSession::new(
            state,
            Credentials::new(id, key, answer.salt, Caller::Yes),
            gathered,
            answer.description,
            relay,
        )?
        .dial()
        .await
    }
}

#[async_trait]
impl Transport for IceTransport {
    fn name(&self) -> &'static str {
        "ice"
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec!["ice"]
    }

    async fn dial(&self, address: &Address) -> Result<Link> {
        let (host, peer) = address
            .as_str()
            .strip_prefix("ice://")
            .and_then(|rest| rest.split_once('/'))
            .ok_or_else(|| Error::malformed("expected ice://host/peer-id"))?;
        if parse_authority(host).as_deref() != Some(self.state.authority.as_str()) {
            return Err(Error::Unsupported(
                "no signaling client for ICE address".into(),
            ));
        }
        if peer.len() != 52 || !peer.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(Error::malformed("invalid ICE peer id"));
        }
        let peer = peer.parse()?;
        if peer == self.state.peer {
            return Err(Error::protocol("cannot punch to self"));
        }
        timeout(TOTAL_DIAL, self.dial_peer(peer))
            .await
            .map_err(|_| Error::Timeout)?
    }

    async fn listen(&self) -> Result<Box<dyn Listener>> {
        let (tx, rx) = mpsc::channel(MAX_ACTIVE);
        let mut listener = self.state.listener.lock().expect("ICE listener lock");
        if listener.as_ref().is_some_and(|active| !active.is_closed()) {
            return Err(Error::protocol("ICE listener already active"));
        }
        *listener = Some(tx);
        Ok(Box::new(IceListener {
            rx,
            address: self.address()?,
            _state: self.state.clone(),
        }))
    }
}

struct IceListener {
    rx: mpsc::Receiver<Link>,
    address: Address,
    _state: Arc<State>,
}

#[async_trait]
impl Listener for IceListener {
    async fn accept(&mut self) -> Result<Link> {
        self.rx.recv().await.ok_or(Error::Closed)
    }

    fn addresses(&self) -> Vec<Address> {
        vec![self.address.clone()]
    }
}

struct AnswerRegistration<'a> {
    state: &'a State,
    peer: PeerId,
    id: [u8; 16],
}

impl Drop for AnswerRegistration<'_> {
    fn drop(&mut self) {
        self.state
            .answered
            .lock()
            .expect("ICE answer lock")
            .remove(&(self.peer, self.id));
    }
}

struct AcceptRegistration {
    state: Arc<State>,
    id: [u8; 16],
}

impl Drop for AcceptRegistration {
    fn drop(&mut self) {
        self.state
            .accepting
            .lock()
            .expect("ICE accepting lock")
            .retain(|_, (id, _)| *id != self.id);
    }
}

impl State {
    fn on_signal(self: &Arc<Self>, peer: PeerId, value: Value) {
        match Envelope::decode(value) {
            Some(Signal::Answer {
                id,
                salt,
                description,
            }) => {
                let Some(description) = description.validate() else {
                    return;
                };
                let tx = self
                    .answered
                    .lock()
                    .expect("ICE answer lock")
                    .get_mut(&(peer, id))
                    .and_then(Option::take);
                if let Some(tx) = tx {
                    let _ = tx.send(Answer { salt, description });
                }
            }
            Some(Signal::Offer {
                id,
                key,
                description,
            }) => {
                let Some(description) = description.validate() else {
                    return;
                };
                let Some(listener) = self
                    .listener
                    .lock()
                    .expect("ICE listener lock")
                    .clone()
                    .filter(|tx| !tx.is_closed())
                else {
                    return;
                };
                let mut accepting = self.accepting.lock().expect("ICE accepting lock");
                match accepting.get(&peer) {
                    Some((same, _)) if *same == id => return,
                    // It gave up on that one: it started again, or its network
                    // is another one now.
                    Some((_, old)) => {
                        old.abort();
                        accepting.remove(&peer);
                    }
                    None if accepting.len() >= MAX_ACTIVE => return,
                    None => {}
                }
                let registration = AcceptRegistration {
                    state: self.clone(),
                    id,
                };
                let task = tokio::spawn(async move {
                    let state = &registration.state;
                    let result = tokio::select! {
                        _ = listener.closed() => return,
                        answer = timeout(TOTAL_DIAL, state.answer(peer, id, key, description)) => answer,
                    };
                    if let Ok(Ok(link)) = result {
                        let _ = listener.try_send(link);
                    }
                });
                accepting.insert(peer, (id, task.abort_handle()));
            }
            None => {}
        }
    }

    async fn answer(
        &self,
        peer: PeerId,
        id: [u8; 16],
        key: [u8; 32],
        remote: Description,
    ) -> Result<Link> {
        let (gathered, relay) = self.gather().await?;
        let salt = random()?;
        let description = gathered.clone();
        let session = CheckSession::new(
            self,
            Credentials::new(id, key, salt, Caller::No),
            gathered,
            remote,
            relay,
        )?;
        self.send(
            peer,
            Signal::Answer {
                id,
                salt,
                description,
            },
        )
        .await?;
        session.listen().await
    }

    async fn send(&self, to: PeerId, message: Signal) -> Result<()> {
        timeout(
            Duration::from_secs(1),
            self.signal.send(to, Envelope::encode(message)?),
        )
        .await
        .map_err(|_| Error::Timeout)?
    }

    async fn gather(&self) -> Result<(Description, Option<Arc<RelayPath>>)> {
        let local = self.quic.local_addr()?;
        let mut hosts = host_candidates(local, self.quic.path.hub.dual_stack())?;
        if !local.ip().is_loopback() {
            hosts.retain(|candidate| !candidate.address.ip().is_loopback());
        }
        let stun = self.quic.stun();
        let observations = async {
            let servers = self.stun_servers(local).await;
            if servers.len() >= 3 {
                stun.ordered(&servers, Duration::from_millis(1150)).await
            } else {
                stun.discover(&servers).await
            }
        };
        let (nat, relay) = tokio::join!(observations, self.relay());
        #[cfg(feature = "port-mapping")]
        let mapped = self.mapping.as_ref().and_then(|lease| lease.address());
        #[cfg(not(feature = "port-mapping"))]
        let mapped = None;
        let mut desc = Description::local(combine(hosts, &nat, mapped), &nat);
        if let Some(relay) = &relay {
            desc.candidates.push(Candidate {
                address: relay.client.address(),
                kind: Kind::Relay,
            });
        }
        Ok((desc, relay))
    }

    /// An address of each STUN server that this socket can reach: IPv4 ones, as
    /// that's what routers translate, and one with IPv6.
    async fn stun_servers(&self, local: SocketAddr) -> Vec<SocketAddr> {
        let found = self.config.stun_servers.iter().map(|server| async move {
            let found = timeout(Duration::from_millis(500), lookup_host(server)).await;
            found.ok()?.ok().map(Vec::from_iter)
        });
        let found: Vec<_> = join_all(found).await.into_iter().flatten().collect();
        let of = |v4: bool| {
            let found = found.iter();
            found.filter_map(move |all| all.iter().find(|a| a.is_ipv4() == v4).copied())
        };
        let both = self.quic.path.hub.dual_stack();
        let v4 = of(true).filter(|_| both || local.is_ipv4());
        v4.chain(of(false).filter(|_| both || local.is_ipv6()).take(1))
            .collect()
    }

    async fn relay(&self) -> Option<Arc<RelayPath>> {
        if self.config.turn_servers.is_empty() && self.config.turn_source.is_none() {
            return None;
        }
        let mut state = self.relay.lock().await;
        if let Some(path) = state
            .path
            .as_ref()
            .filter(|path| path.client.is_available())
        {
            return Some(path.clone());
        }
        state.path = None;
        if !state.asked.is_empty() {
            return state.soon().await;
        }
        if state.next_try.is_some_and(|at| at > Instant::now()) {
            return None;
        }
        state.next_try = Some(Instant::now() + Duration::from_secs(3));
        let mut servers = self.config.turn_servers.clone();
        if let Some(source) = &self.config.turn_source {
            if let Ok(dynamic) = timeout(Duration::from_millis(500), source.endpoints()).await {
                servers.extend(dynamic);
            }
        }
        let local = self.quic.local_addr().ok()?;
        let both = self.quic.path.hub.dual_stack();
        servers.retain(|s| both || s.server.is_ipv4() == local.is_ipv4());
        // Bound cold allocation time so a bad TURN service cannot stall direct ICE.
        let count = servers.len().min(4);
        for _ in 0..count.min(2) {
            let endpoint = servers[state.next_server % count].clone();
            state.next_server = (state.next_server + 1) % count;
            let quic = self.quic.clone();
            let ask = async move { TurnClient::allocate(&quic, endpoint).await.ok() };
            state.asked.spawn(ask);
            if let Some(path) = state.soon().await {
                return Some(path);
            }
        }
        None
    }
}

fn parse_authority(value: &str) -> Option<String> {
    if value.is_empty() || value.len() > 259 {
        return None;
    }
    if let Some(ip) = value.strip_prefix('[') {
        let (ip, rest) = ip.split_once(']')?;
        ip.parse::<Ipv6Addr>().ok()?;
        if !rest.is_empty() {
            let port = rest.strip_prefix(':')?.parse::<u16>().ok()?;
            if port == 0 {
                return None;
            }
        }
    } else {
        let host = if let Some((host, port)) = value.split_once(':') {
            if port.parse::<u16>().ok()? == 0 {
                return None;
            }
            host
        } else {
            value
        };
        let valid_label = |label: &str| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        if !host.trim_end_matches('.').split('.').all(valid_label) {
            return None;
        }
    }
    Some(value.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        datagram::{DatagramSocket, NativeSocket, Received},
        turn,
    };
    use fileshare_core::Identity;
    use quinn::udp::EcnCodepoint;
    use std::net::IpAddr;

    struct Nobody;

    #[async_trait]
    impl Signaling for Nobody {
        async fn send(&self, _: PeerId, _: Value) -> Result<()> {
            Ok(())
        }
        fn incoming(&self) -> Signals {
            Box::pin(futures::stream::pending())
        }
    }

    /// One whose words take a while to get there.
    struct Far(Arc<NativeSocket>, Duration);

    #[async_trait]
    impl DatagramSocket for Far {
        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            self.0.local_addr()
        }
        async fn recv_from(&self, buffer: &mut [u8]) -> std::io::Result<Received> {
            self.0.recv_from(buffer).await
        }
        async fn send_to(
            &self,
            data: &[u8],
            target: SocketAddr,
            from: Option<IpAddr>,
            _: Option<EcnCodepoint>,
        ) -> std::io::Result<()> {
            let (socket, after, data) = (self.0.clone(), self.1, data.to_vec());
            tokio::spawn(async move {
                tokio::time::sleep(after).await;
                let _ = socket.send_to(&data, target, from, None).await;
            });
            Ok(())
        }
    }

    /// Ideally a TURN server that's far away is of use, if not for the first
    /// connection: also when an answer of its got lost, and for all there are on
    /// this socket.
    #[tokio::test]
    async fn a_late_turn_address_is_used() {
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let socket = Far(
            Arc::new(NativeSocket::bind(any).unwrap()),
            Duration::from_millis(400),
        );
        let at = socket.local_addr().unwrap();
        let credentials = turn::Credentials {
            users: [("me".into(), "password".into())].into(),
            ..Default::default()
        };
        let mut config = turn::TurnConfig::new("test", credentials, at.ip());
        config.allow_private_peers = true;
        let _server = tokio::spawn(turn::serve(Arc::new(socket), config));
        let mut endpoint = TurnEndpoint::new(at, "me", "password");
        endpoint.allow_private_peers = true;

        let quic = QuicTransport::bind(any).unwrap();
        // It gets an address, but not to hear of it.
        let lost = TurnClient::allocate(&quic, endpoint.clone());
        assert!(timeout(Duration::from_millis(600), lost).await.is_err());

        let ice = [(); 2].map(|_| {
            let config = IceConfig {
                turn_servers: vec![endpoint.clone()],
                ..Default::default()
            };
            let me = Identity::generate().peer_id();
            IceTransport::new(quic.clone(), me, "test", Arc::new(Nobody), config).unwrap()
        });
        assert!(ice[0].state.relay().await.is_none());
        let there = timeout(Duration::from_secs(10), async {
            loop {
                if let Some(path) = ice[1].state.relay().await {
                    break path;
                }
            }
        });
        let there = there.await.expect("it's there for the next one");
        let same = ice[0].state.relay().await.unwrap();
        assert!(Arc::ptr_eq(&there, &same) && there.client.is_available());
    }

    /// A socket with IPv4 has no use for a server's IPv6 address, which is
    /// often the first one of it.
    #[tokio::test]
    async fn servers_are_asked_where_they_can_be_reached() {
        let quic = QuicTransport::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let me = Identity::generate().peer_id();
        let config = IceConfig {
            stun_servers: ["localhost:1", "[::1]:2", "127.0.0.1:3", "nowhere.invalid:4"]
                .map(String::from)
                .to_vec(),
            ..Default::default()
        };
        let ice = IceTransport::new(quic, me, "test", Arc::new(Nobody), config).unwrap();
        let found = ice.state.stun_servers("127.0.0.1:0".parse().unwrap()).await;
        let wanted: [SocketAddr; 2] = [([127, 0, 0, 1], 1).into(), ([127, 0, 0, 1], 3).into()];
        assert_eq!(found, wanted);
    }
}
