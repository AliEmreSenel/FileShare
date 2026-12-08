//! Candidate exchange and simultaneous UDP punching over an authenticated
//! signaling service. The resulting link is still authenticated by Noise.

mod checks;
mod signal;

use std::{
    collections::{HashMap, HashSet},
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
use futures::{Stream, StreamExt};
use serde_json::Value;
use tokio::{
    sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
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
    pub stun_servers: Vec<SocketAddr>,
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
    accepting: Mutex<HashSet<PeerId>>,
    budget: Arc<Semaphore>,
    spray_budget: Arc<Semaphore>,
    relay: tokio::sync::Mutex<RelayState>,
    signal_task: Mutex<Option<JoinHandle<()>>>,
    #[cfg(feature = "port-mapping")]
    mapping: Option<crate::port_mapping::RouterMapping>,
}

#[derive(Default)]
struct RelayState {
    path: Option<Arc<RelayPath>>,
    next_try: Option<Instant>,
    next_server: usize,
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
        let state = Arc::new(State {
            quic,
            signal: signaling,
            authority,
            peer,
            config,
            listener: Mutex::new(None),
            answered: Mutex::new(HashMap::new()),
            accepting: Mutex::new(HashSet::new()),
            budget: Arc::new(Semaphore::new(MAX_ACTIVE)),
            spray_budget: Arc::new(Semaphore::new(2)),
            relay: tokio::sync::Mutex::new(RelayState::default()),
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
        let _budget = state
            .budget
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::protocol("ICE dial limit"))?;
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
    peer: PeerId,
    _budget: OwnedSemaphorePermit,
}

impl Drop for AcceptRegistration {
    fn drop(&mut self) {
        self.state
            .accepting
            .lock()
            .expect("ICE accepting lock")
            .remove(&self.peer);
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
                let Ok(permit) = self.budget.clone().try_acquire_owned() else {
                    return;
                };
                if !self
                    .accepting
                    .lock()
                    .expect("ICE accepting lock")
                    .insert(peer)
                {
                    return;
                }
                let registration = AcceptRegistration {
                    state: self.clone(),
                    peer,
                    _budget: permit,
                };
                tokio::spawn(async move {
                    let state = &registration.state;
                    let result = tokio::select! {
                        _ = listener.closed() => return,
                        answer = timeout(TOTAL_DIAL, state.answer(peer, id, key, description)) => answer,
                    };
                    if let Ok(Ok(link)) = result {
                        let _ = listener.try_send(link);
                    }
                });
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
        let servers = &self.config.stun_servers;
        let observations = async {
            if servers.len() >= 3 {
                stun.ordered(servers, Duration::from_millis(1150)).await
            } else {
                stun.discover(servers).await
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
        if state.next_try.is_some_and(|at| at > Instant::now()) {
            return None;
        }
        state.path = None;
        state.next_try = Some(Instant::now() + Duration::from_secs(3));
        let mut servers = self.config.turn_servers.clone();
        if let Some(source) = &self.config.turn_source {
            if let Ok(dynamic) = timeout(Duration::from_millis(500), source.endpoints()).await {
                servers.extend(dynamic);
            }
        }
        // Bound cold allocation time so a bad TURN service cannot stall direct ICE.
        let count = servers.len().min(4);
        for _ in 0..count.min(2) {
            let endpoint = servers[state.next_server % count].clone();
            state.next_server = (state.next_server + 1) % count;
            if let Ok(Ok(client)) = timeout(
                Duration::from_millis(650),
                TurnClient::allocate(&self.quic, endpoint),
            )
            .await
            {
                if let Ok(path) = QuicPath::new(Arc::new(client.clone()), true) {
                    let path = Arc::new(RelayPath { client, path });
                    state.path = Some(path.clone());
                    return Some(path);
                }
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
