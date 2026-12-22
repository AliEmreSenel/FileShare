use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use fileshare_core::{transport::Link, Error, Result};
use futures::{future::join_all, stream::FuturesUnordered, StreamExt};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{mpsc, Semaphore},
    time::{interval, timeout, Instant, MissedTickBehavior},
};

use super::{Description, RelayPath, State};
use crate::{
    candidate::{ordinary_address, public_ip, Candidate, Kind},
    datagram::{Packet, PunchRegistration, PUNCH_LEN, PUNCH_MAGIC},
    quic::{Accepted, IceRegistration, QuicPath},
    stun::codec::random,
};

const CHECK_TIME: Duration = Duration::from_millis(5700);
const EARLY_PREDICTION: Duration = Duration::from_millis(180);
const PREDICT_AFTER: Duration = Duration::from_millis(800);
const SPRAY_AFTER: Duration = Duration::from_millis(1550);
const RELAY_AFTER: Duration = Duration::from_millis(2450);
const PROBE_INTERVAL: Duration = Duration::from_millis(60);
const MAX_DIRECT_PAIRS: usize = 48;
const MAX_HANDSHAKES: usize = 16;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Caller {
    No,
    Yes,
}

pub(super) struct CheckSession {
    direct: Arc<QuicPath>,
    relay: Option<Arc<RelayPath>>,
    credentials: Credentials,
    schedule: ProbeSchedule,
    remote: Description,
    local_hosts: HostNetworks,
    inbox: Inbox,
    accepts: mpsc::Receiver<Accepted>,
    _registrations: Vec<IceRegistration>,
}

pub(super) struct Credentials {
    id: [u8; 16],
    key: [u8; 32],
    caller: Caller,
}

impl Credentials {
    pub fn new(id: [u8; 16], key: [u8; 32], salt: [u8; 16], caller: Caller) -> Self {
        let mut secret = blake3::Hasher::new_keyed(&key);
        secret.update(b"fileshare ICE credentials\0");
        secret.update(&id);
        secret.update(&salt);
        Self {
            id,
            key: *secret.finalize().as_bytes(),
            caller,
        }
    }

    fn digest(&self, name: &[u8]) -> [u8; 16] {
        let hash = blake3::keyed_hash(&self.key, name);
        let mut tag = [0; 16];
        tag.copy_from_slice(&hash.as_bytes()[..16]);
        tag
    }

    fn probe(&self, via_relay: bool) -> [u8; PUNCH_LEN] {
        let flag = u8::from(self.caller == Caller::Yes) | (u8::from(via_relay) << 1);
        let mut packet = [0; PUNCH_LEN];
        packet[..8].copy_from_slice(PUNCH_MAGIC);
        packet[8..24].copy_from_slice(&self.id);
        packet[24] = flag;
        packet[25..].copy_from_slice(&self.digest(&[flag]));
        packet
    }

    fn verified_probe(&self, packet: &Packet) -> Option<bool> {
        let flag = *packet.data.get(24)?;
        if flag > 3 || flag & 1 == u8::from(self.caller == Caller::Yes) {
            return None;
        }
        let authentic = bool::from(self.digest(&[flag]).ct_eq(packet.data.get(25..)?));
        authentic.then_some(flag & 2 != 0)
    }

    fn nomination(&self) -> [u8; 16] {
        self.digest(b"quic nomination")
    }
}

struct Inbox {
    direct: mpsc::Receiver<Packet>,
    relay: Option<mpsc::Receiver<Packet>>,
    _direct_route: PunchRegistration,
    _relay_route: Option<PunchRegistration>,
}

impl Inbox {
    async fn receive(&mut self) -> Option<(Packet, bool)> {
        if let Some(relay) = &mut self.relay {
            tokio::select! {
                packet = self.direct.recv() => packet.map(|packet| (packet, false)),
                packet = relay.recv() => packet.map(|packet| (packet, true)),
            }
        } else {
            self.direct.recv().await.map(|packet| (packet, false))
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Hash)]
struct Probe {
    target: SocketAddr,
    source: Option<IpAddr>,
    send_via_turn: bool,
}

impl Probe {
    fn from_default(target: SocketAddr) -> Self {
        Self {
            target,
            source: None,
            send_via_turn: false,
        }
    }
}

struct ProbeSchedule {
    direct: Vec<Probe>,
    relay: Vec<Probe>,
    prediction: Vec<Probe>,
    predict_first: bool,
    spray: Vec<Probe>,
    spray_budget: Arc<Semaphore>,
}

impl CheckSession {
    pub fn new(
        state: &State,
        credentials: Credentials,
        local: Description,
        remote: Description,
        relay: Option<Arc<RelayPath>>,
    ) -> Result<Self> {
        let direct = state.quic.path.clone();
        let id = credentials.id;
        let local_hosts = HostNetworks::new(&local.candidates);
        let schedule = ProbeSchedule::new(state, &local, &remote, &local_hosts, relay.as_deref())?;
        let (_direct_route, direct_rx) = direct.hub.punch(id)?;
        let (_relay_route, relay_rx) = if let Some(path) = &relay {
            let (route, rx) = path.path.hub.punch(id)?;
            (Some(route), Some(rx))
        } else {
            (None, None)
        };

        let (tx, accepts) = mpsc::channel(1);
        let mut registrations = Vec::new();
        if credentials.caller == Caller::No {
            registrations.push(direct.register_ice(id, credentials.nomination(), tx.clone())?);
            if let Some(path) = &relay {
                registrations.push(path.path.register_ice(id, credentials.nomination(), tx)?);
            }
        }
        Ok(Self {
            direct,
            relay,
            credentials,
            schedule,
            remote,
            local_hosts,
            inbox: Inbox {
                direct: direct_rx,
                relay: relay_rx,
                _direct_route,
                _relay_route,
            },
            accepts,
            _registrations: registrations,
        })
    }

    pub async fn dial(mut self) -> Result<Link> {
        let allowed = AtomicBool::new(false);
        let direct = &self.direct;
        let relay = self.relay.as_deref();
        let credentials = &self.credentials;
        let prep = prepare(relay, &self.remote, &allowed);
        let pump = self.schedule.run(direct, relay, credentials, &allowed);
        let open = open_first(
            direct,
            relay,
            credentials,
            &self.local_hosts,
            &mut self.inbox,
        );
        tokio::select! {
            result = open => result,
            result = pump => result,
            _ = prep => Err(Error::Closed),
        }
    }

    pub async fn listen(mut self) -> Result<Link> {
        let allowed = AtomicBool::new(false);
        let direct = &self.direct;
        let relay = self.relay.as_deref();
        let prep = prepare(relay, &self.remote, &allowed);
        let pump = self
            .schedule
            .run(direct, relay, &self.credentials, &allowed);
        let open = async {
            let mut triggered = TriggeredChecks::default();
            loop {
                tokio::select! {
                    accepted = self.accepts.recv() => return accepted.ok_or(Error::Closed)?.acknowledge().await,
                    observed = self.inbox.receive() => {
                        let (packet, via_relay) = observed.ok_or(Error::Closed)?;
                        if self.credentials.verified_probe(&packet).is_some() {
                            triggered.reply(direct, relay, &self.credentials, &self.local_hosts, packet, via_relay).await;
                        }
                    }
                }
            }
        };
        tokio::select! {
            result = open => result,
            result = pump => result,
            _ = prep => Err(Error::Closed),
        }
    }
}

#[derive(Default)]
struct TriggeredChecks {
    last: HashMap<(SocketAddr, bool), Instant>,
    sent: usize,
}

impl TriggeredChecks {
    async fn reply(
        &mut self,
        direct: &QuicPath,
        relay: Option<&RelayPath>,
        credentials: &Credentials,
        local_hosts: &HostNetworks,
        packet: Packet,
        via_relay: bool,
    ) {
        let target = packet.meta.source;
        if self.sent >= 32
            || !ordinary_address(target)
            || (!via_relay && !local_hosts.allows(target.ip()))
        {
            return;
        }
        let now = Instant::now();
        let key = (target, via_relay);
        if self
            .last
            .get(&key)
            .is_some_and(|at| now.duration_since(*at) < Duration::from_millis(250))
        {
            return;
        }
        self.sent += 1;
        self.last.insert(key, now);
        let probe = credentials.probe(via_relay);
        let path = if via_relay {
            let Some(relay) = relay else { return };
            &relay.path
        } else {
            direct
        };
        let _ = timeout(
            PROBE_INTERVAL,
            path.hub.send(&probe, target, packet.meta.destination_ip),
        )
        .await;
    }
}

async fn prepare(relay: Option<&RelayPath>, remote: &Description, allowed: &AtomicBool) {
    if let Some(relay) = relay {
        let targets: Vec<_> = remote
            .candidates
            .iter()
            .map(|candidate| candidate.address)
            .filter(|&address| relay.client.allows_peer(address))
            .collect();
        if relay.client.permit(&targets).await.is_ok() {
            allowed.store(true, Ordering::Release);
        }
    }
    std::future::pending::<()>().await;
}

async fn open_first(
    direct: &Arc<QuicPath>,
    relay: Option<&RelayPath>,
    credentials: &Credentials,
    local_hosts: &HostNetworks,
    inbox: &mut Inbox,
) -> Result<Link> {
    let mut direct_started = HashSet::new();
    let mut relayed_started = HashSet::new();
    let mut racers = FuturesUnordered::new();
    loop {
        tokio::select! {
            packet = inbox.receive() => {
                let (packet, local_turn) = packet.ok_or(Error::Closed)?;
                let Some(peer_turn) = credentials.verified_probe(&packet) else {
                    continue;
                };
                let source = packet.meta.source;
                let (started, limit) = if local_turn || peer_turn {
                    (&mut relayed_started, MAX_HANDSHAKES / 2)
                } else {
                    (&mut direct_started, MAX_HANDSHAKES)
                };
                if !ordinary_address(source)
                    || (!local_turn && !local_hosts.allows(source.ip()))
                    || started.len() >= limit
                    || !started.insert((source, local_turn))
                {
                    continue;
                }
                let route = if local_turn {
                    &relay.ok_or(Error::Closed)?.path
                } else {
                    direct
                };
                racers.push(async move {
                    let source_hint = route.prefer_source(source, packet.meta.destination_ip);
                    (route, route.connect(source, true).await, peer_turn, source_hint)
                });
            }
            Some((path, connected, peer_turn, source_hint)) = racers.next(), if !racers.is_empty() => {
                if let Ok(connection) = connected {
                    return path.nominate(connection, credentials.id, credentials.nomination(), peer_turn, source_hint).await;
                }
            }
        }
    }
}

impl ProbeSchedule {
    fn new(
        state: &State,
        local: &Description,
        remote: &Description,
        local_hosts: &HostNetworks,
        relay: Option<&RelayPath>,
    ) -> Result<Self> {
        let local_socket = state.quic.local_addr()?;
        let family = |target: SocketAddr| {
            local_socket.is_ipv4() == target.is_ipv4() || state.quic.path.hub.dual_stack()
        };
        let permitted = |c: &&Candidate| family(c.address) && local_hosts.allows(c.address.ip());
        let mut scored = Vec::new();
        let mut relay_probes = Vec::new();
        for candidate in &remote.candidates {
            if permitted(&candidate) {
                let target = candidate.address;
                if candidate.kind == Kind::Relay {
                    relay_probes.push(Probe::from_default(target));
                } else {
                    scored.push((candidate.priority() + 500, Probe::from_default(target)));
                    for &(host, _) in &local_hosts.networks {
                        if host.is_ipv4() == target.is_ipv4() && !host.is_loopback() {
                            scored.push((
                                candidate.priority() + 150,
                                Probe {
                                    target,
                                    source: Some(host),
                                    send_via_turn: false,
                                },
                            ));
                        }
                    }
                }
            }
            if relay.is_some_and(|path| path.client.allows_peer(candidate.address)) {
                let probe = Probe {
                    target: candidate.address,
                    source: None,
                    send_via_turn: true,
                };
                // Prefer a relay-to-relay pair because both endpoints can
                // authorize its stable IP before the first datagram.
                if candidate.kind == Kind::Relay {
                    relay_probes.insert(0, probe);
                } else {
                    relay_probes.push(probe);
                }
            }
        }
        scored.sort_by_key(|(score, _)| std::cmp::Reverse(*score));
        let mut seen = HashSet::new();
        let direct = scored
            .into_iter()
            .map(|(_, probe)| probe)
            .filter(|probe| seen.insert(*probe))
            .take(MAX_DIRECT_PAIRS)
            .collect();

        let prediction: Vec<_> = remote
            .prediction
            .filter(|guess| public_ip(guess.observed.ip()) && family(guess.observed))
            .into_iter()
            .flat_map(|guess| guess.following())
            .map(Probe::from_default)
            .collect();

        let spray_target = remote.candidates.iter().find(|c| {
            c.kind == Kind::ServerReflexive
                && c.address.is_ipv4()
                && public_ip(c.address.ip())
                && family(c.address)
        });
        let mut spray = Vec::new();
        if state.config.allow_port_spray && remote.dependent_mapping {
            if let Some(target) = spray_target {
                let random_ports = random::<128>()?;
                let mut selected = HashSet::new();
                for bytes in random_ports.as_chunks::<2>().0 {
                    let random = u16::from_be_bytes([bytes[0], bytes[1]]);
                    let port = ((u32::from(random) % (65536 - 1024)) + 1024) as u16;
                    if selected.insert(port) {
                        spray.push(Probe::from_default(SocketAddr::new(
                            target.address.ip(),
                            port,
                        )));
                    }
                }
            }
        }
        let predict_first = local.prediction.is_some() && !prediction.is_empty();
        Ok(Self {
            direct,
            relay: relay_probes,
            prediction,
            predict_first,
            spray,
            spray_budget: state.spray_budget.clone(),
        })
    }

    async fn run(
        &self,
        direct: &QuicPath,
        relay: Option<&RelayPath>,
        credentials: &Credentials,
        relay_ready: &AtomicBool,
    ) -> Result<Link> {
        let start = Instant::now();
        let mut clock = interval(PROBE_INTERVAL);
        clock.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let (mut n_direct, mut n_prediction, mut n_relay, mut n_spray) = (0, 0, 0, 0);
        let mut spray_permit = None;
        let base_check = credentials.probe(false);
        let relay_check = credentials.probe(true);
        loop {
            let elapsed = clock.tick().await.duration_since(start);
            if elapsed >= CHECK_TIME {
                return Err(Error::Timeout);
            }
            let mut batch = Vec::with_capacity(16);
            if self.predict_first && elapsed < EARLY_PREDICTION {
                // Both NATs are likely to assign the next port for their
                // first new destination. Try that pair before creating
                // mappings to any stale server-reflexive ports.
                batch.extend(self.prediction.first().copied());
            } else {
                round(&mut batch, &self.direct, &mut n_direct, 6);
            }
            if elapsed >= PREDICT_AFTER {
                round(&mut batch, &self.prediction, &mut n_prediction, 4);
            }
            if elapsed >= SPRAY_AFTER && n_spray < self.spray.len() {
                if spray_permit.is_none() {
                    spray_permit = self.spray_budget.clone().try_acquire_owned().ok();
                }
                if spray_permit.is_some() {
                    let end = (n_spray + 2).min(self.spray.len());
                    batch.extend_from_slice(&self.spray[n_spray..end]);
                    n_spray = end;
                }
            } else {
                spray_permit = None;
            }
            if elapsed >= RELAY_AFTER {
                let ready = relay_ready.load(Ordering::Acquire);
                let mut chosen = Vec::new();
                round(&mut chosen, &self.relay, &mut n_relay, 6);
                batch.extend(
                    chosen
                        .into_iter()
                        .filter(|probe| !probe.send_via_turn || ready),
                );
            }
            let send = batch.into_iter().map(|probe| async move {
                if probe.send_via_turn {
                    if let Some(relay) = relay {
                        let _ = relay.path.hub.send(&relay_check, probe.target, None).await;
                    }
                } else {
                    let _ = direct
                        .hub
                        .send(&base_check, probe.target, probe.source)
                        .await;
                }
            });
            let _ = timeout(PROBE_INTERVAL, join_all(send)).await;
        }
    }
}

fn round(batch: &mut Vec<Probe>, probes: &[Probe], cursor: &mut usize, count: usize) {
    for _ in 0..probes.len().min(count) {
        batch.push(probes[*cursor]);
        *cursor = (*cursor + 1) % probes.len();
    }
}

struct HostNetworks {
    networks: Vec<(IpAddr, u8)>,
}

impl HostNetworks {
    fn new(candidates: &[Candidate]) -> Self {
        let interfaces = if_addrs::get_if_addrs().unwrap_or_default();
        let networks = candidates
            .iter()
            .filter(|candidate| matches!(candidate.kind, Kind::Host | Kind::Tunnel))
            .map(|candidate| {
                let ip = candidate.address.ip();
                let prefix = interfaces
                    .iter()
                    .find(|interface| interface.ip() == ip)
                    .map(|interface| match &interface.addr {
                        if_addrs::IfAddr::V4(addr) => addr.prefixlen.clamp(1, 32),
                        if_addrs::IfAddr::V6(addr) => addr.prefixlen.clamp(1, 128),
                    })
                    // A socket supplied by a simulator may have an address
                    // absent from the system interface table.
                    .unwrap_or(if ip.is_ipv4() { 24 } else { 64 });
                (ip, prefix)
            })
            .collect();
        Self { networks }
    }

    fn allows(&self, target: IpAddr) -> bool {
        if public_ip(target) {
            return true;
        }
        self.networks.iter().any(|&(local, prefix)| {
            if local.is_loopback() || target.is_loopback() {
                return local.is_loopback()
                    && target.is_loopback()
                    && local.is_ipv4() == target.is_ipv4();
            }
            match (local, target) {
                (IpAddr::V4(local), IpAddr::V4(target)) => {
                    let host_mask = u32::MAX.checked_shr(u32::from(prefix)).unwrap_or_default();
                    let host = u32::from(target) & host_mask;
                    (u32::from(local) ^ u32::from(target)).leading_zeros() >= u32::from(prefix)
                        && (prefix >= 31 || (host != 0 && host != host_mask))
                }
                (IpAddr::V6(local), IpAddr::V6(target)) => {
                    (u128::from(local) ^ u128::from(target)).leading_zeros() >= u32::from(prefix)
                }
                _ => false,
            }
        })
    }
}
