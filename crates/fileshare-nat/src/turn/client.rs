#[cfg(kani)]
use fileshare_core::engine::small::HashMap;
#[cfg(not(kani))]
use std::collections::HashMap;
use std::{
    collections::HashSet,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, SystemTime},
};

use async_trait::async_trait;
use fileshare_core::{Error, Result};
use quinn::udp::EcnCodepoint;
use tokio::{
    sync::{mpsc, oneshot, Notify},
    time::{self, Instant},
};

use super::{long_term_key, server::data_indication};
use crate::{
    candidate::{ordinary_address, public_ip},
    datagram::{canonical, DatagramSocket, Hub, Packet, Received},
    quic::QuicTransport,
    stun::codec::*,
};

const MAX_PERMISSIONS: usize = 32;
const MAX_PAYLOAD: usize = 16_384;
const PERMISSION_LIFETIME: Duration = Duration::from_secs(300);
/// How often it's looked whether something is to be renewed.
const LOOK: Duration = Duration::from_secs(20);
/// Permissions are renewed when there's less left: enough for a few tries.
const SOON: Duration = Duration::from_secs(60);
/// If it was used since.
const IN_USE: Duration = Duration::from_secs(120);

/// Credentials for one UDP TURN endpoint.
#[derive(Clone)]
pub struct TurnEndpoint {
    pub server: SocketAddr,
    pub username: String,
    pub password: String,
    pub ipv6_relay: bool,
    pub allow_private_peers: bool,
}

impl TurnEndpoint {
    pub fn new(
        server: SocketAddr,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            server: canonical(server),
            username: username.into(),
            password: password.into(),
            ipv6_relay: false,
            allow_private_peers: false,
        }
    }

    fn validate(&self) -> Result<()> {
        if !ordinary_address(self.server)
            || self.username.is_empty()
            || self.username.len() > 127
            || self.password.is_empty()
            || self.password.len() > 1024
        {
            return Err(Error::malformed("invalid TURN endpoint or credentials"));
        }
        Ok(())
    }
}

struct Challenge {
    realm: String,
    nonce: Vec<u8>,
    key: [u8; 16],
}

struct Control {
    hub: Arc<Hub>,
    endpoint: TurnEndpoint,
    challenge: tokio::sync::Mutex<Option<Challenge>>,
}

impl Control {
    async fn request(
        &self,
        method: u16,
        fields: impl Fn(&mut Builder) -> Result<()>,
    ) -> Result<Vec<u8>> {
        let mut auth = self.challenge.lock().await;
        for _ in 0..3 {
            let id = transaction_id()?;
            let mut request = Builder::new(Class::Request, method, id)?;
            fields(&mut request)?;
            if let Some(challenge) = &*auth {
                request.field(USERNAME, self.endpoint.username.as_bytes())?;
                request.field(REALM, challenge.realm.as_bytes())?;
                request.field(NONCE, &challenge.nonce)?;
                request.sign(Integrity::Sha1, &challenge.key)?;
            }
            let target = self.endpoint.server;
            let response = self
                .hub
                .transaction(id, &request.finish(true)?, target, target)
                .await?;
            let message = Message::parse(&response.data)?;
            if message.method != method {
                return Err(Error::protocol("mismatched TURN response method"));
            }
            let code = message.error_code();
            match (&*auth, message.class, code) {
                (None, Class::Error, Some(401)) | (Some(_), Class::Error, Some(438)) => {
                    let realm = message
                        .field(REALM)
                        .filter(|data| !data.is_empty() && data.len() <= 127)
                        .and_then(|data| std::str::from_utf8(data).ok())
                        .ok_or_else(|| Error::malformed("invalid TURN realm"))?;
                    let nonce = message
                        .field(NONCE)
                        .filter(|data| !data.is_empty() && data.len() <= 763)
                        .ok_or_else(|| Error::malformed("invalid TURN nonce"))?;
                    if let Some(previous) = &*auth {
                        if previous.realm != realm {
                            return Err(Error::Auth("TURN realm changed".into()));
                        }
                        if message.attributes().any(|a| a.kind == MESSAGE_INTEGRITY) {
                            message.verify(Integrity::Sha1, &previous.key)?;
                        }
                    }
                    *auth = Some(Challenge {
                        realm: realm.to_owned(),
                        nonce: nonce.to_vec(),
                        key: long_term_key(&self.endpoint.username, realm, &self.endpoint.password),
                    });
                }
                (Some(challenge), Class::Success, _) => {
                    message.verify(Integrity::Sha1, &challenge.key)?;
                    return Ok(response.data);
                }
                (_, Class::Error, Some(401)) => {
                    return Err(Error::Auth("TURN credentials rejected".into()))
                }
                (Some(challenge), Class::Error, Some(code)) => {
                    message.verify(Integrity::Sha1, &challenge.key)?;
                    return Err(match code {
                        437 => Error::NotFound("TURN allocation".into()),
                        _ => Error::protocol(format!("TURN error {code}")),
                    });
                }
                _ => return Err(Error::protocol("unexpected TURN response")),
            }
        }
        Err(Error::Auth("TURN nonce challenge limit".into()))
    }
}

/// While a computer sleeps the first clock stands still, and the server's doesn't. The other one may
/// be set to another time.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Now(Instant, SystemTime);

impl Now {
    fn look() -> Self {
        Self(Instant::now(), SystemTime::now())
    }

    fn since(self, at: Self) -> Duration {
        let date = self.1.duration_since(at.1).unwrap_or_default();
        self.0.saturating_duration_since(at.0).max(date)
    }

    /// Whether the computer slept in between. Routers may have forgotten the way here then.
    fn slept_since(self, at: Self) -> bool {
        self.since(at) > self.0.saturating_duration_since(at.0) + Duration::from_secs(5)
    }
}

struct Permission {
    peer: SocketAddr,
    asked: Now,
    /// Without the time it slept: it's needed again after that.
    last_used: Instant,
}

/// What the server knows. It's counted from when it was asked for, so whatever answers are late or
/// lost, the server forgets nothing before it's forgotten here.
struct Known {
    asked: Now,
    lifetime: Duration,
    permissions: HashMap<IpAddr, Permission>,
}

impl Known {
    fn has_address(&self, now: Now) -> bool {
        now.since(self.asked) < self.lifetime
    }

    /// Whether this one may send something and be sent something. It's in use then.
    fn uses(&mut self, peer: IpAddr, now: Now) -> bool {
        let its = self.permissions.get_mut(&peer);
        let its = its.filter(|p| now.since(p.asked) < PERMISSION_LIFETIME);
        its.map(|p| p.last_used = now.0).is_some()
    }

    fn permitted(&mut self, peer: SocketAddr, asked: Now) {
        let its = self.permissions.entry(peer.ip());
        let its = its.or_insert_with(|| Permission {
            peer,
            asked,
            last_used: asked.0,
        });
        its.asked = asked;
    }

    /// When to look again at the latest, and whether the address is to be renewed by now.
    fn next(&self, now: Now) -> (Duration, bool) {
        let left = (self.lifetime / 2).saturating_sub(now.since(self.asked));
        let due = left.is_zero() || now.slept_since(self.asked);
        (if due { Duration::ZERO } else { left.min(LOOK) }, due)
    }

    /// Those whose permission is to be renewed.
    fn due(&self, now: Now) -> Vec<SocketAddr> {
        let due = |p: &&Permission| {
            let unused = now.0.saturating_duration_since(p.last_used);
            now.since(p.asked) + SOON >= PERMISSION_LIFETIME && unused < IN_USE
        };
        self.permissions
            .values()
            .filter(due)
            .map(|p| p.peer)
            .collect()
    }
}

struct Lease {
    control: Arc<Control>,
    address: SocketAddr,
    known: Mutex<Known>,
    /// The server doesn't know it any more.
    gone: Notify,
    permission_update: tokio::sync::Mutex<()>,
}

impl Lease {
    /// Ask the server for something about this allocation. One that was
    /// restarted has forgotten it: then a new one is needed, now and not
    /// when this one would have expired.
    async fn request(
        &self,
        method: u16,
        fields: impl Fn(&mut Builder) -> Result<()>,
    ) -> Result<Vec<u8>> {
        let result = self.control.request(method, fields).await;
        if matches!(result, Err(Error::NotFound(_))) {
            self.known().lifetime = Duration::ZERO;
            self.gone.notify_one();
        }
        result
    }

    fn known(&self) -> MutexGuard<'_, Known> {
        self.known.lock().expect("TURN lease lock")
    }

    fn available(&self) -> bool {
        self.known().has_address(Now::look())
    }

    fn allowed_peer(&self, peer: SocketAddr) -> bool {
        peer != self.address
            && peer != self.control.endpoint.server
            && peer.is_ipv4() == self.address.is_ipv4()
            && ordinary_address(peer)
            && (self.control.endpoint.allow_private_peers || public_ip(peer.ip()))
    }

    async fn permit(&self, peers: &[SocketAddr], refresh: bool) -> Result<()> {
        let _update = self.permission_update.lock().await;
        if !self.available() {
            return Err(Error::Closed);
        }
        let now = Now::look();
        let peers = {
            let known = &mut self.known().permissions;
            known.retain(|_, p| now.since(p.asked) < PERMISSION_LIFETIME);
            let mut new = HashSet::new();
            let peers: Vec<_> = peers
                .iter()
                .copied()
                .map(canonical)
                .filter(|&peer| self.allowed_peer(peer))
                .filter(|peer| refresh || !known.contains_key(&peer.ip()))
                .filter(|peer| new.insert(peer.ip()))
                .take(MAX_PERMISSIONS)
                .collect();
            if peers
                .iter()
                .filter(|peer| !known.contains_key(&peer.ip()))
                .count()
                + known.len()
                > MAX_PERMISSIONS
            {
                return Err(Error::protocol("TURN client permission limit"));
            }
            peers
        };
        if peers.is_empty() {
            return Ok(());
        }
        self.request(CREATE_PERMISSION, |request| {
            for &peer in &peers {
                request.address(XOR_PEER_ADDRESS, peer)?;
            }
            Ok(())
        })
        .await?;
        let mut known = self.known();
        peers
            .into_iter()
            .for_each(|peer| known.permitted(peer, now));
        Ok(())
    }

    fn permitted(&self, peer: SocketAddr) -> bool {
        self.allowed_peer(peer) && self.known().uses(peer.ip(), Now::look())
    }
}

/// A renewable TURN allocation. Clones share a single allocated address and
/// receive queue. The last handle schedules a Refresh with zero lifetime.
#[derive(Clone)]
pub struct TurnClient {
    inner: Arc<Client>,
}

struct Client {
    lease: Arc<Lease>,
    inbound: tokio::sync::Mutex<mpsc::Receiver<Packet>>,
    stop: Mutex<Option<oneshot::Sender<()>>>,
}

impl Drop for Client {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.get_mut().expect("TURN stop lock").take() {
            let _ = stop.send(());
        }
    }
}

impl TurnClient {
    pub async fn allocate(quic: &QuicTransport, mut endpoint: TurnEndpoint) -> Result<Self> {
        endpoint.server = canonical(endpoint.server);
        endpoint.validate()?;
        let (registration, inbound) = quic.path.hub.relay(endpoint.server)?;
        let ipv6_relay = endpoint.ipv6_relay;
        let control = Arc::new(Control {
            hub: quic.path.hub.clone(),
            endpoint,
            challenge: tokio::sync::Mutex::new(None),
        });
        let ask = || {
            let asked = Now::look();
            let request = control.request(ALLOCATE, |request| {
                request.field(REQUESTED_TRANSPORT, &[17, 0, 0, 0])?;
                if ipv6_relay {
                    request.field(REQUESTED_ADDRESS_FAMILY, &[2, 0, 0, 0])?;
                }
                Ok(())
            });
            async move { Ok((asked, request.await?)) }
        };
        let (asked, response) = match ask().await {
            // It gave this socket an address before, and its answer got lost.
            Err(Error::NotFound(_)) => {
                control.request(REFRESH, no_longer).await?;
                ask().await?
            }
            response => response?,
        };
        let allocated = Message::parse(&response)?;
        let address = allocated
            .address(XOR_RELAYED_ADDRESS)
            .map(canonical)
            .filter(|&peer| ordinary_address(peer) && peer.is_ipv6() == ipv6_relay)
            .ok_or_else(|| Error::malformed("missing TURN relay address"))?;
        let lifetime = lifetime(&allocated)?;
        let lease = Arc::new(Lease {
            control,
            address,
            known: Mutex::new(Known {
                asked,
                lifetime,
                permissions: HashMap::new(),
            }),
            gone: Notify::new(),
            permission_update: tokio::sync::Mutex::new(()),
        });
        let (stop, closed) = oneshot::channel();
        let task_lease = lease.clone();
        tokio::spawn(async move {
            let _registration = registration;
            maintain(&task_lease, closed).await;
        });
        Ok(Self {
            inner: Arc::new(Client {
                lease,
                inbound: tokio::sync::Mutex::new(inbound),
                stop: Mutex::new(Some(stop)),
            }),
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.inner.lease.address
    }

    pub fn is_available(&self) -> bool {
        self.inner.lease.available()
    }

    pub(crate) fn allows_peer(&self, peer: SocketAddr) -> bool {
        self.inner.lease.allowed_peer(peer)
    }

    /// Install IP-level permissions before sending or receiving peer data.
    pub async fn permit(&self, peers: &[SocketAddr]) -> Result<()> {
        self.inner.lease.permit(peers, false).await
    }
}

/// For a refresh that gives an address back.
fn no_longer(request: &mut Builder) -> Result<()> {
    request.number(LIFETIME, 0).map(drop)
}

fn lifetime(msg: &Message<'_>) -> Result<Duration> {
    msg.number(LIFETIME)
        .filter(|secs| *secs > 0)
        .map(|secs| Duration::from_secs(u64::from(secs.min(86_400))))
        .ok_or_else(|| Error::malformed("invalid TURN lifetime"))
}

async fn maintain(lease: &Lease, mut closed: oneshot::Receiver<()>) {
    let mut wait = lease.known().next(Now::look()).0;
    loop {
        tokio::select! {
            _ = &mut closed => {
                let last = lease.control.request(REFRESH, no_longer);
                let _ = time::timeout(Duration::from_secs(4), last).await;
                return;
            }
            _ = lease.gone.notified() => return,
            _ = time::sleep(wait) => {}
        }
        let now = Now::look();
        let mut failed = false;
        if lease.known().next(now).1 {
            let renewed = lease
                .request(REFRESH, |_| Ok(()))
                .await
                .and_then(|reply| lifetime(&Message::parse(&reply)?));
            match renewed {
                Ok(lifetime) => {
                    let mut known = lease.known();
                    (known.asked, known.lifetime) = (now, lifetime);
                }
                Err(_) if !lease.available() => return,
                Err(_) => failed = true,
            }
        }
        let peers = lease.known().due(Now::look());
        if !peers.is_empty() {
            let _ = lease.permit(&peers, true).await;
        }
        wait = match failed {
            true => Duration::from_secs(1),
            false => lease.known().next(Now::look()).0,
        };
    }
}

#[async_trait]
impl DatagramSocket for TurnClient {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.address())
    }

    async fn send_to(
        &self,
        data: &[u8],
        peer: SocketAddr,
        _source_ip: Option<IpAddr>,
        _ecn: Option<EcnCodepoint>,
    ) -> io::Result<()> {
        let peer = canonical(peer);
        if !self.is_available() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if data.len() > MAX_PAYLOAD || !self.inner.lease.permitted(peer) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let indication = data_indication(SEND, peer, data).map_err(io::Error::other)?;
        let control = &self.inner.lease.control;
        control
            .hub
            .send(&indication, control.endpoint.server, None)
            .await
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<Received> {
        let mut inbound = self.inner.inbound.lock().await;
        while self.is_available() {
            let packet = inbound.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
            let Ok(msg) = Message::parse(&packet.data) else {
                continue;
            };
            if msg.method != DATA || msg.class != Class::Indication {
                continue;
            }
            let Some(peer) = msg.address(XOR_PEER_ADDRESS).map(canonical) else {
                continue;
            };
            if !self.inner.lease.permitted(peer) {
                continue;
            }
            let Some(data) = msg
                .field(DATA_ATTR)
                .filter(|data| data.len() <= MAX_PAYLOAD)
            else {
                continue;
            };
            let Some(out) = buffer.get_mut(..data.len()) else {
                return Err(io::ErrorKind::InvalidData.into());
            };
            out.copy_from_slice(data);
            return Ok(Received {
                len: data.len(),
                source: peer,
                destination_ip: Some(self.address().ip()),
                ecn: None,
            });
        }
        Err(io::ErrorKind::BrokenPipe.into())
    }
}

/// What's proven of the above: see `formal/README.md`.
#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::turn::table::proofs as server;
    use std::{
        cmp::PartialEq as Same,
        net::{Ipv4Addr, Ipv6Addr},
    };

    const YEARS: u64 = 1 << 32;

    fn any_time() -> Duration {
        let nanos = kani::any_where(|nanos| *nanos < 1_000_000_000);
        Duration::new(kani::any_where(|secs| *secs < YEARS), nanos)
    }

    /// What the clocks say then.
    fn at(awake: Duration, date: Duration) -> Now {
        let zero: Instant = unsafe { std::mem::transmute([0u64; 2]) };
        Now(zero + awake, SystemTime::UNIX_EPOCH + date)
    }

    fn any_known(asked: Now, peer: SocketAddr) -> Known {
        let its = || Permission {
            peer,
            asked,
            last_used: at(any_time(), any_time()).0,
        };
        let its = kani::any::<bool>().then(|| (peer.ip(), its()));
        Known {
            asked,
            lifetime: Duration::from_secs(kani::any_where(|secs: &u32| *secs <= 86_400).into()),
            permissions: HashMap::of([its, None, None]),
        }
    }

    /// It's asked for something, which the server hears of later. Whenever that's used, as long as it
    /// is here, the server knows of it, however long the computer slept: one of the clocks saw all
    /// the time that went by.
    #[kani::proof]
    #[kani::stub(<Ipv4Addr as Same>::eq, server::same_v4)]
    #[kani::stub(<Ipv6Addr as Same>::eq, server::same_v6)]
    #[kani::unwind(5)]
    fn the_server_never_forgets_first() {
        let (asked, awake, date) = (any_time(), any_time(), any_time());
        let (heard, later) = (any_time(), any_time());
        kani::assume(heard <= later && awake.max(date) >= later && awake <= later);
        let from = any_time();
        let (first, now) = (at(asked, from), at(asked + awake, from + date));
        let (mut table, me) = server::any();
        let peer = server::any_address();
        let mut known = any_known(first, peer);
        let secs = known.lifetime.as_secs() as u32;
        let server = |after| at(asked + after, from).0;
        if table.refresh(&me, secs, server(heard)) && secs > 0 && known.has_address(now) {
            assert!(table.get(&me, server(later)).is_some());
            kani::cover!(awake < later, "it slept");
        }
        known.lifetime = Duration::ZERO;
        assert!(!known.has_address(now), "the server said that it's gone");
    }

    #[kani::proof]
    #[kani::stub(<Ipv4Addr as Same>::eq, server::same_v4)]
    #[kani::stub(<Ipv6Addr as Same>::eq, server::same_v6)]
    #[kani::unwind(5)]
    fn nor_who_may_send_something() {
        let (asked, awake, date) = (any_time(), any_time(), any_time());
        let (heard, later) = (any_time(), any_time());
        kani::assume(heard <= later && awake.max(date) >= later && awake <= later);
        let from = any_time();
        let (first, now) = (at(asked, from), at(asked + awake, from + date));
        let (mut table, me) = server::alone();
        let peer = server::any_address();
        let mut known = any_known(first, peer);
        let server = |after| at(asked + after, from).0;
        if table.permit(&me, &[peer], None, server(heard)).is_ok() {
            known.permitted(peer, first);
            if known.uses(peer.ip(), now) && table.get(&me, server(later)).is_some() {
                assert!(server::permission(&table, &me, peer.ip(), server(later)).is_some());
                kani::cover!(awake < later, "it slept");
                kani::cover!(heard > Duration::from_secs(5), "it heard of it late");
            }
        }
    }

    /// Up to more than a day, in steps of a few milliseconds.
    fn some_time() -> Duration {
        let steps = kani::any_where(|steps: &u32| *steps < 200);
        Duration::new(kani::any_where(|secs| *secs < 1 << 17), steps << 22)
    }

    /// How much later than it said it may look again: as long as two requests take that nobody
    /// answers.
    fn late() -> Duration {
        kani::any_where(|late: &Duration| *late <= Duration::from_secs(30))
    }

    /// Unless the address is renewed at once, it is before more than half of its time is over, but
    /// for how late it is. Only how long it's been counts, so it was asked for at the very start.
    #[kani::proof]
    fn there_is_time_to_try_again() {
        let (awake, date, late) = (some_time(), some_time(), late());
        let mut known = any_known(at(Duration::ZERO, Duration::ZERO), ([9; 4], 1).into());
        known.permissions = HashMap::new();
        let (wait, due) = known.next(at(awake, date));
        assert!(due == wait.is_zero() && wait <= LOOK);
        kani::assume(!due);
        let then = at(awake + wait + late, date + wait + late);
        let (_, due) = known.next(then);
        let half = known.lifetime / 2;
        assert!(then.since(known.asked) <= half + late);
        assert!(due || then.since(known.asked) < half);
        kani::cover!(due);
        kani::cover!(!due);
    }

    /// Whoever is in use and needn't be renewed yet still is allowed to the next time, for as long as
    /// it takes to ask once more.
    #[kani::proof]
    #[kani::unwind(5)]
    fn also_for_who_may_send_something() {
        let (awake, date, late) = (some_time(), some_time(), late());
        let known = any_known(at(Duration::ZERO, Duration::ZERO), ([9; 4], 1).into());
        let its = known.permissions.values().next();
        kani::assume(its.is_some_and(|its| {
            let unused = at(awake, date).0.saturating_duration_since(its.last_used);
            unused < IN_USE
        }));
        kani::assume(known.due(at(awake, date)).is_empty());
        let wait = kani::any_where(|wait: &Duration| *wait <= LOOK) + late;
        let then = at(awake + wait, date + wait);
        let long = then.since(known.asked);
        assert!(long + Duration::from_secs(10) <= PERMISSION_LIFETIME);
        kani::cover!(!known.due(then).is_empty());
    }
}
