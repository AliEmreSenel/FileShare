use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fileshare_core::{interface::network, Error, Result};
use subtle::ConstantTimeEq;
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    task::JoinHandle,
    time::{interval, timeout, Instant, MissedTickBehavior},
};

use super::{long_term_key, rest_password, unix_seconds};
use crate::{
    candidate::{ordinary_address, public_ip},
    datagram::canonical,
    stun::{binding_response, codec::*},
};

const PERMISSION_LIFETIME: Duration = Duration::from_secs(300);
const CHANNEL_LIFETIME: Duration = Duration::from_secs(600);
const NONCE_LIFETIME: u64 = 3600;
const RESPONSE_LIFETIME: Duration = Duration::from_secs(40);
const MAX_CACHED: usize = 4096;
const MAX_REQUEST: usize = 2048;
const SEND_DEADLINE: Duration = Duration::from_millis(25);

/// Long-term users, REST credentials, or both for a deployment in transition.
/// Passwords and the REST secret should be distinct from other services.
#[derive(Clone, Default)]
pub struct Credentials {
    pub users: HashMap<String, String>,
    pub rest_secret: Option<Vec<u8>>,
}

impl Credentials {
    fn lookup(&self, user: &str) -> Option<(Cow<'_, str>, String)> {
        if let Some(password) = self.users.get(user) {
            return Some((Cow::Borrowed(password), user.to_owned()));
        }
        let secret = self.rest_secret.as_deref()?;
        let (expires, account) = user.split_once(':')?;
        let expires = expires.parse::<u64>().ok()?;
        if expires <= unix_seconds() || account.is_empty() {
            return None;
        }
        Some((
            Cow::Owned(rest_password(secret, user).ok()?),
            account.to_owned(),
        ))
    }
}

#[derive(Clone, Debug)]
pub struct TurnLimits {
    pub allocations: usize,
    pub allocations_per_user: usize,
    pub allocations_per_ip: usize,
    pub permissions_per_allocation: usize,
    pub channels_per_allocation: usize,
    /// Combined inbound and outbound relayed bytes per second per allocation.
    pub bytes_per_second: u32,
    pub max_lifetime: u32,
    pub max_payload: usize,
}

impl Default for TurnLimits {
    fn default() -> Self {
        Self {
            allocations: 128,
            allocations_per_user: 4,
            allocations_per_ip: 8,
            permissions_per_allocation: 32,
            channels_per_allocation: 32,
            bytes_per_second: 5 * 1024 * 1024,
            max_lifetime: 3600,
            max_payload: 4096,
        }
    }
}

/// Whether an account may still relay that many bytes, which it counts then.
pub type Carry = Arc<dyn Fn(&str, usize) -> bool + Send + Sync>;

#[derive(Clone)]
pub struct TurnConfig {
    pub realm: String,
    pub credentials: Credentials,
    /// Local interface for allocated UDP sockets. The operating system
    /// chooses the port for each allocation.
    pub relay_bind_ip: IpAddr,
    /// Public address of the relay interface if it is behind one-to-one NAT.
    pub relay_advertise_ip: IpAddr,
    /// Permit loopback and private peers for a trusted private deployment.
    pub allow_private_peers: bool,
    /// Inclusive UDP port range for relayed sockets, so a firewall or
    /// container can publish exactly these. `None`: any port.
    pub relay_ports: Option<(u16, u16)>,
    pub limits: TurnLimits,
    /// What else decides about an account besides its login.
    pub carry: Option<Carry>,
}

impl TurnConfig {
    pub fn new(realm: impl Into<String>, credentials: Credentials, relay_ip: IpAddr) -> Self {
        Self {
            realm: realm.into(),
            credentials,
            relay_bind_ip: relay_ip,
            relay_advertise_ip: relay_ip,
            allow_private_peers: false,
            relay_ports: None,
            limits: TurnLimits::default(),
            carry: None,
        }
    }

    fn carries(&self, account: &str, bytes: usize) -> bool {
        self.carry
            .as_ref()
            .is_none_or(|carry| carry(account, bytes))
    }

    fn validate(&self) -> Result<()> {
        if self.realm.is_empty() || self.realm.len() > 64 || self.realm.contains(':') {
            return Err(Error::malformed(
                "TURN realm must contain 1–64 bytes and no colon",
            ));
        }
        if self.credentials.users.is_empty() && self.credentials.rest_secret.is_none() {
            return Err(Error::Auth("TURN requires at least one credential".into()));
        }
        if self
            .credentials
            .rest_secret
            .as_ref()
            .is_some_and(|secret| secret.len() < 16)
            || self.credentials.users.iter().any(|(user, pass)| {
                user.is_empty() || user.len() > 127 || user.contains(':') || pass.is_empty()
            })
        {
            return Err(Error::Auth("invalid TURN credential configuration".into()));
        }
        if !ordinary_address(SocketAddr::new(self.relay_advertise_ip, 1))
            || self.relay_bind_ip.is_ipv4() != self.relay_advertise_ip.is_ipv4()
            || self.relay_advertise_ip != self.relay_advertise_ip.to_canonical()
            || self.limits.max_lifetime == 0
            || self.limits.max_payload == 0
            || self.limits.max_payload > 16_384
        {
            return Err(Error::malformed("invalid TURN relay address or limits"));
        }
        Ok(())
    }
}

struct Bucket {
    credit: f64,
    at: Instant,
}

impl Bucket {
    fn new(rate: u32) -> Self {
        Self {
            credit: f64::from(rate),
            at: Instant::now(),
        }
    }

    fn take(&mut self, rate: u32, cost: usize) -> bool {
        let now = Instant::now();
        self.credit = (self.credit + now.duration_since(self.at).as_secs_f64() * f64::from(rate))
            .min(f64::from(rate));
        self.at = now;
        if self.credit < cost as f64 {
            return false;
        }
        self.credit -= cost as f64;
        true
    }
}

struct Allocation {
    id: TransactionId,
    grant: u32,
    expires: Instant,
    user: String,
    account: String,
    socket: Arc<UdpSocket>,
    address: SocketAddr,
    reader: JoinHandle<()>,
    permissions: HashMap<IpAddr, Instant>,
    channels: HashMap<u16, (SocketAddr, Instant)>,
    quota: Bucket,
}

impl Allocation {
    fn permitted(&self, ip: IpAddr) -> bool {
        self.permissions
            .get(&ip)
            .is_some_and(|expires| *expires > Instant::now())
    }

    fn prune(&mut self, now: Instant) {
        self.permissions.retain(|_, expires| *expires > now);
        self.channels.retain(|_, (_, expires)| *expires > now);
    }
}

impl Drop for Allocation {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
struct Client {
    remote: SocketAddr,
    local_ip: IpAddr,
}

struct Inbound {
    client: Client,
    relay: SocketAddr,
    peer: SocketAddr,
    data: Vec<u8>,
}

struct Cached {
    request_hash: blake3::Hash,
    response: Vec<u8>,
    expires: Instant,
}

struct Server {
    config: TurnConfig,
    control: Arc<dyn crate::datagram::DatagramSocket>,
    control_port: u16,
    nonce: [u8; 32],
    allocations: HashMap<Client, Allocation>,
    cached: HashMap<(Client, TransactionId), Cached>,
    relayed: mpsc::Sender<Inbound>,
    /// Answers for those without a login: they may come from anywhere, and say
    /// they come from someone else.
    response_quota: Bucket,
}

struct Auth<'a> {
    username: &'a str,
    account: String,
    key: [u8; 16],
}

enum AuthFailure {
    Challenge,
    Stale([u8; 16]),
    Invalid,
}

/// Run a TURN service on an unconnected UDP socket. The same service answers
/// ordinary STUN Binding requests on that address. Cancellation drops all
/// allocated relay sockets.
pub async fn serve(
    socket: Arc<dyn crate::datagram::DatagramSocket>,
    config: TurnConfig,
) -> Result<()> {
    config.validate()?;
    let local = socket.local_addr()?;
    let (tx, mut rx) = mpsc::channel(256);
    let mut server = Server {
        config,
        control: socket.clone(),
        control_port: local.port(),
        nonce: random()?,
        allocations: HashMap::new(),
        cached: HashMap::new(),
        relayed: tx,
        response_quota: Bucket::new(2048),
    };

    let mut cleanup = interval(Duration::from_secs(1));
    cleanup.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut buffer = vec![0; 65_535];
    loop {
        tokio::select! {
            _ = cleanup.tick() => {
                let now = Instant::now();
                server.allocations.retain(|_, allocation| allocation.expires > now);
                server.cached.retain(|_, response| response.expires > now);
            }
            packet = socket.recv_from(&mut buffer) => {
                let received = match packet {
                    Ok(received) => received,
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset) => continue,
                    // It's for as long as the server runs: there may be more to come.
                    Err(e) => {
                        tracing::warn!("TURN server: {e}");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                };
                if let Some(data) = buffer.get(..received.len) {
                    let client = Client {
                        remote: canonical(received.source),
                        local_ip: received.destination_ip.unwrap_or(local.ip()).to_canonical(),
                    };
                    server.request(client, data).await;
                }
            }
            Some(packet) = rx.recv() => server.forward_to_client(packet).await,
        }
    }
}

impl Server {
    async fn request(&mut self, client: Client, bytes: &[u8]) {
        if !ordinary_address(client.remote) {
            return;
        }
        if let Some((channel, data)) = parse_channel(bytes) {
            let Some(allocation) = self.allocations.get(&client) else {
                return;
            };
            let Some(&(peer, expires)) = allocation.channels.get(&channel) else {
                return;
            };
            if expires > Instant::now() {
                self.forward_to_peer(client, peer, data).await;
            }
            return;
        }
        let Ok(message) = Message::parse(bytes) else {
            return;
        };
        if message.class == Class::Indication && message.method == SEND {
            if let (Some(peer), Some(data)) =
                (message.address(XOR_PEER_ADDRESS), message.field(DATA_ATTR))
            {
                self.forward_to_peer(client, canonical(peer), data).await;
            }
            return;
        }
        if message.class != Class::Request || bytes.len() > MAX_REQUEST {
            return;
        }
        if message.method == BINDING {
            let reply = binding_response(bytes, client.remote);
            if let Some(reply) = reply.filter(|_| self.response_quota.take(2048, 1)) {
                self.send(client, &reply).await;
            }
            return;
        }
        if !matches!(
            message.method,
            ALLOCATE | REFRESH | CREATE_PERMISSION | CHANNEL_BIND
        ) {
            return;
        }

        let cache_id = (client, message.transaction);
        let request_hash = blake3::hash(bytes);
        if let Some(cached) = self
            .cached
            .get(&cache_id)
            .filter(|entry| entry.expires > Instant::now())
        {
            if cached.request_hash == request_hash {
                self.send(client, &cached.response).await;
            }
            return;
        }

        // Expiry applies even when the periodic cleanup task hasn't run yet.
        if self
            .allocations
            .get(&client)
            .is_some_and(|a| a.expires <= Instant::now())
        {
            self.allocations.remove(&client);
        }
        let auth = match self.authenticate(client, &message) {
            Ok(auth) => auth,
            Err(failure) => {
                let known = matches!(failure, AuthFailure::Stale(_));
                if !known && !self.response_quota.take(2048, 1) {
                    return;
                }
                if let Ok(reply) = self.auth_error(&message, client, failure) {
                    self.send(client, &reply).await;
                }
                return;
            }
        };
        let response = self.authenticated(client, &message, &auth).await;
        if let Ok(response) = response {
            self.send(client, &response).await;
            if message.method != ALLOCATE && self.cached.len() < MAX_CACHED {
                self.cached.insert(
                    cache_id,
                    Cached {
                        request_hash,
                        response,
                        expires: Instant::now() + RESPONSE_LIFETIME,
                    },
                );
            }
        }
    }

    fn nonce(&self, client: Client, created: u64) -> String {
        let serialized = created.to_be_bytes();
        let mut hash = blake3::Hasher::new_keyed(&self.nonce);
        hash.update(&serialized);
        hash.update(client.remote.to_string().as_bytes());
        hash.update(client.local_ip.to_string().as_bytes());
        let mut value = [0; 24];
        value[..8].copy_from_slice(&serialized);
        value[8..].copy_from_slice(&hash.finalize().as_bytes()[..16]);
        URL_SAFE_NO_PAD.encode(value)
    }

    fn authenticate<'a>(
        &self,
        client: Client,
        message: &Message<'a>,
    ) -> std::result::Result<Auth<'a>, AuthFailure> {
        if !message.attributes().any(|a| a.kind == MESSAGE_INTEGRITY) {
            return Err(AuthFailure::Challenge);
        }
        let user = message
            .field(USERNAME)
            .filter(|value| !value.is_empty() && value.len() <= 127)
            .and_then(|value| std::str::from_utf8(value).ok())
            .ok_or(AuthFailure::Invalid)?;
        if message.field(REALM) != Some(self.config.realm.as_bytes()) {
            return Err(AuthFailure::Invalid);
        }
        let (password, account) = self
            .config
            .credentials
            .lookup(user)
            .ok_or(AuthFailure::Invalid)?;
        let key = long_term_key(user, &self.config.realm, &password);
        message
            .verify(Integrity::Sha1, &key)
            .map_err(|_| AuthFailure::Invalid)?;

        let nonce = message
            .field(NONCE)
            .filter(|n| n.len() == 32)
            .ok_or(AuthFailure::Stale(key))?;
        let mut decoded = [0; 24];
        URL_SAFE_NO_PAD
            .decode_slice(nonce, &mut decoded)
            .map_err(|_| AuthFailure::Stale(key))?;
        let mut created = [0; 8];
        created.copy_from_slice(&decoded[..8]);
        let created = u64::from_be_bytes(created);
        let now = unix_seconds();
        if created > now
            || now - created >= NONCE_LIFETIME
            || !bool::from(self.nonce(client, created).as_bytes().ct_eq(nonce))
        {
            return Err(AuthFailure::Stale(key));
        }
        Ok(Auth {
            username: user,
            account,
            key,
        })
    }

    fn auth_error(
        &self,
        msg: &Message<'_>,
        client: Client,
        failure: AuthFailure,
    ) -> Result<Vec<u8>> {
        let mut reply = Builder::new(Class::Error, msg.method, msg.transaction)?;
        match failure {
            AuthFailure::Stale(key) => {
                reply.error(438, "Stale Nonce")?;
                self.challenge(&mut reply, client)?;
                reply.sign(Integrity::Sha1, &key)?;
            }
            AuthFailure::Challenge | AuthFailure::Invalid => {
                reply.error(401, "Unauthenticated")?;
                self.challenge(&mut reply, client)?;
            }
        }
        reply.finish(false)
    }

    fn challenge(&self, reply: &mut Builder, client: Client) -> Result<()> {
        reply.field(REALM, self.config.realm.as_bytes())?;
        reply.field(NONCE, self.nonce(client, unix_seconds()).as_bytes())?;
        Ok(())
    }

    async fn authenticated(
        &mut self,
        client: Client,
        msg: &Message<'_>,
        auth: &Auth<'_>,
    ) -> Result<Vec<u8>> {
        let mut unknown: Vec<_> = msg
            .fields()
            .filter(|a| {
                a.kind < 0x8000
                    && !matches!(a.kind, USERNAME | NONCE | REALM)
                    && !match msg.method {
                        ALLOCATE => matches!(
                            a.kind,
                            REQUESTED_TRANSPORT | LIFETIME | REQUESTED_ADDRESS_FAMILY
                        ),
                        REFRESH => a.kind == LIFETIME,
                        CREATE_PERMISSION => a.kind == XOR_PEER_ADDRESS,
                        CHANNEL_BIND => matches!(a.kind, XOR_PEER_ADDRESS | CHANNEL_NUMBER),
                        _ => false,
                    }
            })
            .map(|a| a.kind)
            .collect();
        unknown.sort_unstable();
        unknown.dedup();
        let mut reply = if !unknown.is_empty() {
            let mut error = error_response(msg, 420, "Unknown Attribute")?;
            let attrs: Vec<_> = unknown.into_iter().flat_map(u16::to_be_bytes).collect();
            error.field(UNKNOWN_ATTRIBUTES, &attrs)?;
            error
        } else if self
            .allocations
            .get(&client)
            .is_some_and(|a| a.user != auth.username)
        {
            error_response(msg, 441, "Wrong Credentials")?
        } else {
            match msg.method {
                ALLOCATE => self.allocate(client, msg, auth).await?,
                REFRESH => self.refresh(client, msg)?,
                CREATE_PERMISSION | CHANNEL_BIND => self.permission(client, msg)?,
                _ => return Err(Error::protocol("unknown TURN request")),
            }
        };
        reply.sign(Integrity::Sha1, &auth.key)?;
        reply.finish(false)
    }

    async fn allocate(
        &mut self,
        client: Client,
        msg: &Message<'_>,
        auth: &Auth<'_>,
    ) -> Result<Builder> {
        if let Some(a) = self.allocations.get(&client) {
            return if a.id == msg.transaction {
                allocated(msg, a.address, a.grant, client.remote)
            } else {
                error_response(msg, 437, "Allocation Mismatch")
            };
        }
        match msg.field(REQUESTED_TRANSPORT) {
            Some([17, _, _, _]) => {}
            Some([_, _, _, _]) => {
                return error_response(msg, 442, "Unsupported Transport Protocol")
            }
            _ => return error_response(msg, 400, "Invalid Requested Transport"),
        }
        let family = match msg.field(REQUESTED_ADDRESS_FAMILY) {
            None | Some([1, _, _, _]) => 1,
            Some([2, _, _, _]) => 2,
            _ => return error_response(msg, 440, "Address Family Not Supported"),
        };
        if (family == 1) != self.config.relay_advertise_ip.is_ipv4() {
            return error_response(msg, 440, "Address Family Not Supported");
        }
        let Some(lifetime) = requested_lifetime(msg, self.config.limits.max_lifetime) else {
            return error_response(msg, 400, "Invalid Lifetime");
        };
        if lifetime == 0 {
            return error_response(msg, 400, "Invalid Lifetime");
        }
        let limits = &self.config.limits;
        let same_account = self
            .allocations
            .values()
            .filter(|a| a.account == auth.account)
            .count();
        let same_ip = self
            .allocations
            .keys()
            .filter(|other| network(other.remote.ip()) == network(client.remote.ip()))
            .count();
        if self.allocations.len() >= limits.allocations
            || same_account >= limits.allocations_per_user
            || same_ip >= limits.allocations_per_ip
            || !self.config.carries(&auth.account, 0)
        {
            return error_response(msg, 486, "Allocation Quota Reached");
        }

        let Some(socket) = bind_relay(self.config.relay_bind_ip, self.config.relay_ports).await
        else {
            return error_response(msg, 508, "Insufficient Capacity");
        };
        let address = SocketAddr::new(self.config.relay_advertise_ip, socket.local_addr()?.port());
        let socket = Arc::new(socket);
        let reply = allocated(msg, address, lifetime, client.remote)?;
        let reader = tokio::spawn(read_relay(
            socket.clone(),
            self.relayed.clone(),
            client,
            address,
            limits.max_payload,
        ));
        self.allocations.insert(
            client,
            Allocation {
                user: auth.username.to_owned(),
                account: auth.account.clone(),
                id: msg.transaction,
                grant: lifetime,
                expires: Instant::now() + Duration::from_secs(u64::from(lifetime)),
                socket,
                address,
                reader,
                permissions: HashMap::new(),
                channels: HashMap::new(),
                quota: Bucket::new(limits.bytes_per_second),
            },
        );
        Ok(reply)
    }

    fn refresh(&mut self, client: Client, msg: &Message<'_>) -> Result<Builder> {
        let Some(a) = self.allocations.get_mut(&client) else {
            return error_response(msg, 437, "Allocation Mismatch");
        };
        let Some(lifetime) = requested_lifetime(msg, self.config.limits.max_lifetime) else {
            return error_response(msg, 400, "Invalid Lifetime");
        };
        if lifetime == 0 {
            self.allocations.remove(&client);
        } else {
            a.expires = Instant::now() + Duration::from_secs(u64::from(lifetime));
        }
        let mut reply = Builder::new(Class::Success, msg.method, msg.transaction)?;
        reply.number(LIFETIME, lifetime)?;
        Ok(reply)
    }

    fn permission(&mut self, client: Client, msg: &Message<'_>) -> Result<Builder> {
        let Some(a) = self.allocations.get_mut(&client) else {
            return error_response(msg, 437, "Allocation Mismatch");
        };
        let now = Instant::now();
        a.prune(now);
        let mut peers = HashSet::new();
        let mut single = None;
        let mut count = 0;
        for attribute in msg.fields().filter(|attr| attr.kind == XOR_PEER_ADDRESS) {
            let Some(peer) =
                decode_address(attribute.kind, attribute.value, msg.transaction).map(canonical)
            else {
                return error_response(msg, 400, "Invalid Peer Address");
            };
            if peer.is_ipv4() != a.address.is_ipv4() {
                return error_response(msg, 443, "Peer Address Family Mismatch");
            }
            if (msg.method == CHANNEL_BIND && peer.port() == 0)
                || !ordinary_address(SocketAddr::new(peer.ip(), 1))
                || (!self.config.allow_private_peers && !public_ip(peer.ip()))
                || (peer.port() == self.control_port
                    && [client.local_ip, a.address.ip(), self.config.relay_bind_ip]
                        .contains(&peer.ip()))
                || peer == a.address
            {
                return error_response(msg, 403, "Forbidden Peer Address");
            }
            peers.insert(peer.ip());
            single = Some(peer);
            count += 1;
        }
        if count == 0 {
            return error_response(msg, 400, "Missing Peer Address");
        }
        let new_peers = peers
            .iter()
            .filter(|ip| !a.permissions.contains_key(ip))
            .count();
        if new_peers + a.permissions.len() > self.config.limits.permissions_per_allocation {
            return error_response(msg, 508, "Permission Quota Reached");
        }
        if msg.method == CHANNEL_BIND {
            let channel = msg.number(CHANNEL_NUMBER).map(|value| (value >> 16) as u16);
            let Some(channel) = channel.filter(|channel| (0x4000..=0x7fff).contains(channel))
            else {
                return error_response(msg, 400, "Invalid Channel Number");
            };
            let Some(peer) = single.filter(|_| count == 1) else {
                return error_response(msg, 400, "Expected One Peer Address");
            };
            if a.channels
                .iter()
                .any(|(&n, &(target, _))| (n == channel) != (target == peer))
            {
                return error_response(msg, 400, "Channel Already Bound");
            }
            if !a.channels.contains_key(&channel)
                && a.channels.len() >= self.config.limits.channels_per_allocation
            {
                return error_response(msg, 508, "Channel Quota Reached");
            }
            a.channels.insert(channel, (peer, now + CHANNEL_LIFETIME));
        }
        for peer in peers {
            a.permissions.insert(peer, now + PERMISSION_LIFETIME);
        }
        Builder::new(Class::Success, msg.method, msg.transaction)
    }

    /// Whether that's this server itself, but no address of another client: what else runs on it
    /// isn't for them.
    fn is_ours(&self, client: Client, peer: SocketAddr) -> bool {
        let config = &self.config;
        let ours = [
            client.local_ip,
            config.relay_advertise_ip,
            config.relay_bind_ip,
        ];
        let given = |a: &Allocation| a.address.port() == peer.port();
        ours.contains(&peer.ip())
            && (peer.port() == self.control_port
                || !config.allow_private_peers && !self.allocations.values().any(given))
    }

    async fn forward_to_peer(&mut self, client: Client, peer: SocketAddr, data: &[u8]) {
        let ours = self.is_ours(client, peer);
        let Some(a) = self.allocations.get_mut(&client) else {
            return;
        };
        if a.expires <= Instant::now()
            || data.len() > self.config.limits.max_payload
            || !ordinary_address(peer)
            || peer.is_ipv4() != a.address.is_ipv4()
            || !a.permitted(peer.ip())
            || a.address == peer
            || ours
            || !a
                .quota
                .take(self.config.limits.bytes_per_second, data.len() + 64)
            || !self.config.carries(&a.account, data.len())
        {
            return;
        }
        let _ = timeout(SEND_DEADLINE, a.socket.send_to(data, peer)).await;
    }

    async fn forward_to_client(&mut self, packet: Inbound) {
        let Some(a) = self.allocations.get_mut(&packet.client) else {
            return;
        };
        let now = Instant::now();
        if a.expires <= now
            || a.address != packet.relay
            || !a.permitted(packet.peer.ip())
            || !a
                .quota
                .take(self.config.limits.bytes_per_second, packet.data.len() + 64)
            || !self.config.carries(&a.account, packet.data.len())
        {
            return;
        }
        let channel = a
            .channels
            .iter()
            .find(|(_, (peer, expires))| *peer == packet.peer && *expires > now);
        let response = if let Some((&channel, _)) = channel {
            channel_data(channel, &packet.data)
        } else {
            match data_indication(DATA, packet.peer, &packet.data) {
                Ok(data) => data,
                Err(_) => return,
            }
        };
        self.send(packet.client, &response).await;
    }

    async fn send(&self, client: Client, data: &[u8]) {
        let local = Some(client.local_ip).filter(|ip| !ip.is_unspecified());
        let _ = timeout(
            SEND_DEADLINE,
            self.control.send_to(data, client.remote, local, None),
        )
        .await;
    }
}

fn requested_lifetime(msg: &Message<'_>, max: u32) -> Option<u32> {
    match msg.field(LIFETIME) {
        None => Some(600.min(max)),
        Some(_) => msg.number(LIFETIME).map(|value| value.min(max)),
    }
}

fn allocated(
    msg: &Message<'_>,
    relay: SocketAddr,
    lifetime: u32,
    peer: SocketAddr,
) -> Result<Builder> {
    let mut reply = Builder::new(Class::Success, ALLOCATE, msg.transaction)?;
    reply.address(XOR_RELAYED_ADDRESS, relay)?;
    reply.address(XOR_MAPPED_ADDRESS, peer)?;
    reply.number(LIFETIME, lifetime)?;
    Ok(reply)
}

fn error_response(msg: &Message<'_>, code: u16, text: &str) -> Result<Builder> {
    let mut reply = Builder::new(Class::Error, msg.method, msg.transaction)?;
    reply.error(code, text)?;
    Ok(reply)
}

async fn read_relay(
    socket: Arc<UdpSocket>,
    incoming: mpsc::Sender<Inbound>,
    client: Client,
    relay: SocketAddr,
    max: usize,
) {
    let mut buffer = vec![0; max + 1];
    loop {
        let (len, peer) = match socket.recv_from(&mut buffer).await {
            Ok(packet) => packet,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                continue
            }
            Err(_) => return,
        };
        if len <= max {
            if let Ok(queue) = incoming.try_reserve() {
                queue.send(Inbound {
                    client,
                    relay,
                    peer: canonical(peer),
                    data: buffer[..len].to_vec(),
                });
            }
        }
    }
}

pub(super) fn data_indication(method: u16, peer: SocketAddr, data: &[u8]) -> Result<Vec<u8>> {
    let mut msg = Builder::new(Class::Indication, method, transaction_id()?)?;
    msg.address(XOR_PEER_ADDRESS, peer)?;
    msg.field(DATA_ATTR, data)?;
    msg.finish(false)
}

fn parse_channel(bytes: &[u8]) -> Option<(u16, &[u8])> {
    let header = bytes.get(..4)?;
    let channel = u16::from_be_bytes([header[0], header[1]]);
    if !(0x4000..=0x7fff).contains(&channel) {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let end = 4 + len;
    if bytes.len() != end && bytes.len() != (end + 3) & !3 {
        return None;
    }
    Some((channel, bytes.get(4..end)?))
}

fn channel_data(channel: u16, data: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(4 + data.len());
    packet.extend_from_slice(&channel.to_be_bytes());
    packet.extend_from_slice(&(data.len() as u16).to_be_bytes());
    packet.extend_from_slice(data);
    packet
}

/// Bind a relayed socket, in `ports` when given: start at a random port
/// and walk the range once.
async fn bind_relay(ip: IpAddr, ports: Option<(u16, u16)>) -> Option<UdpSocket> {
    let Some((lo, hi)) = ports.filter(|(lo, hi)| lo <= hi) else {
        return UdpSocket::bind(SocketAddr::new(ip, 0)).await.ok();
    };
    let span = u32::from(hi - lo) + 1;
    let mut seed = [0u8; 4];
    let _ = getrandom::fill(&mut seed);
    let start = u32::from_le_bytes(seed) % span;
    for i in 0..span {
        let port = lo + ((start + i) % span) as u16;
        if let Ok(socket) = UdpSocket::bind(SocketAddr::new(ip, port)).await {
            return Some(socket);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn channel_data_round_trip(
            channel in 0x4000u16..=0x7fff,
            data in prop::collection::vec(any::<u8>(), 0..4096),
        ) {
            let mut encoded = channel_data(channel, &data);
            prop_assert_eq!(parse_channel(&encoded), Some((channel, data.as_slice())));
            encoded.resize(encoded.len().next_multiple_of(4), 0);
            prop_assert_eq!(parse_channel(&encoded), Some((channel, data.as_slice())));
            encoded.push(0);
            prop_assert!(parse_channel(&encoded).is_none());
        }

        #[test]
        fn arbitrary_channel_data_is_bounded(packet in prop::collection::vec(any::<u8>(), 0..4096)) {
            if let Some((channel, data)) = parse_channel(&packet) {
                prop_assert!((0x4000..=0x7fff).contains(&channel));
                prop_assert!(data.len() + 4 <= packet.len());
            }
        }
    }
}
