use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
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

struct Permission {
    peer: SocketAddr,
    valid_until: Instant,
    last_used: Instant,
}

struct Lease {
    control: Arc<Control>,
    address: SocketAddr,
    expires: Mutex<Instant>,
    /// The server doesn't know it any more.
    gone: Notify,
    permissions: Mutex<HashMap<IpAddr, Permission>>,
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
            *self.expires.lock().expect("TURN lease lock") = Instant::now();
            self.gone.notify_one();
        }
        result
    }

    fn slept(&self, long: Duration) {
        let earlier = |t: &mut Instant| *t = t.checked_sub(long).unwrap_or_else(Instant::now);
        earlier(&mut self.expires.lock().expect("TURN lease lock"));
        let mut permissions = self.permissions.lock().expect("TURN permissions lock");
        permissions
            .values_mut()
            .for_each(|p| earlier(&mut p.valid_until));
    }

    fn available(&self) -> bool {
        *self.expires.lock().expect("TURN lease lock") > Instant::now()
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
        let now = Instant::now();
        let peers = {
            let mut known = self.permissions.lock().expect("TURN permissions lock");
            known.retain(|_, entry| entry.valid_until > now);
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
        let valid_until = Instant::now() + PERMISSION_LIFETIME;
        let mut known = self.permissions.lock().expect("TURN permissions lock");
        for peer in peers {
            known
                .entry(peer.ip())
                .and_modify(|permission| permission.valid_until = valid_until)
                .or_insert(Permission {
                    peer,
                    valid_until,
                    last_used: now,
                });
        }
        Ok(())
    }

    fn permitted(&self, peer: SocketAddr) -> bool {
        if !self.allowed_peer(peer) {
            return false;
        }
        let now = Instant::now();
        let mut permissions = self.permissions.lock().expect("TURN permissions lock");
        if let Some(permission) = permissions
            .get_mut(&peer.ip())
            .filter(|p| p.valid_until > now)
        {
            permission.last_used = now;
            true
        } else {
            false
        }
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
            control.request(ALLOCATE, |request| {
                request.field(REQUESTED_TRANSPORT, &[17, 0, 0, 0])?;
                if ipv6_relay {
                    request.field(REQUESTED_ADDRESS_FAMILY, &[2, 0, 0, 0])?;
                }
                Ok(())
            })
        };
        let response = match ask().await {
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
            expires: Mutex::new(Instant::now() + lifetime),
            gone: Notify::new(),
            permissions: Mutex::new(HashMap::new()),
            permission_update: tokio::sync::Mutex::new(()),
        });
        let (stop, closed) = oneshot::channel();
        let task_lease = lease.clone();
        tokio::spawn(async move {
            let _registration = registration;
            maintain(&task_lease, lifetime, closed).await;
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

async fn maintain(lease: &Lease, initial: Duration, mut closed: oneshot::Receiver<()>) {
    let mut refresh = Instant::now() + initial / 2;
    loop {
        let (at, date) = (Instant::now(), SystemTime::now());
        tokio::select! {
            _ = &mut closed => {
                let last = lease.control.request(REFRESH, no_longer);
                let _ = time::timeout(Duration::from_secs(4), last).await;
                return;
            }
            _ = lease.gone.notified() => return,
            _ = time::sleep_until(refresh.min(Instant::now() + Duration::from_secs(20))) => {}
        }
        // While a computer sleeps this clock stands still, and the server's doesn't.
        let slept = date.elapsed().unwrap_or_default();
        let slept = slept.saturating_sub(at.elapsed());
        if slept > Duration::from_secs(5) {
            lease.slept(slept);
            refresh = Instant::now();
        }
        let now = Instant::now();
        if refresh <= now {
            let renewed = lease
                .request(REFRESH, |_| Ok(()))
                .await
                .and_then(|reply| lifetime(&Message::parse(&reply)?));
            match renewed {
                Ok(life) => {
                    let now = Instant::now();
                    *lease.expires.lock().expect("TURN lease lock") = now + life;
                    refresh = now + life / 2;
                }
                Err(_) if !lease.available() => return,
                Err(_) => refresh = now + Duration::from_secs(1),
            }
        }
        let soon = now + Duration::from_secs(60);
        let peers: Vec<_> = lease
            .permissions
            .lock()
            .expect("TURN permissions lock")
            .values()
            .filter(|permission| {
                permission.valid_until <= soon
                    && now.saturating_duration_since(permission.last_used)
                        < Duration::from_secs(120)
            })
            .map(|permission| permission.peer)
            .collect();
        if !peers.is_empty() {
            let _ = lease.permit(&peers, true).await;
        }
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
