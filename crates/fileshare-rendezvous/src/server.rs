//! Transport-agnostic rendezvous, signalling, relay and mailbox hub, plus
//! the `axum` WebSocket handler mounted at `/v2/ws`.

use crate::pass::SignedRelayPass;
use crate::proto::{
    auth_signing_input, decode_relay_frame, encode_relay_frame, B64Bytes, ClientMsg, Limits,
    MailboxEntry, RelayAccess, RelayUsage, ServerMsg, TurnCredential, MAX_RELAY_FRAME_BYTES,
    MAX_TEXT_FRAME_BYTES,
};
pub use crate::proto::{HubFrame, HubTransportError};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, FromRequestParts,
    },
    http::{header::HOST, request::Parts, HeaderMap},
    routing::MethodRouter,
};
use fileshare_core::{discovery::SignedPeerRecord, id::PeerId, store::now_secs, Identity};
use futures::{Sink, SinkExt, Stream, StreamExt};
use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, watch};

const MAX_TTL_SECS: u64 = 30 * 86_400;
const OUTBOUND_CTL_CAP: usize = 256;
const OUTBOUND_DATA_CAP: usize = 256;
const RELAY_FORWARD_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for [`Hub`].
#[derive(Clone, Debug)]
pub struct HubConfig {
    /// Defaults advertised to clients. `relay_bytes_per_sec` and
    /// `relay_max_channels` are the per-peer defaults.
    pub limits: Limits,
    pub relay_enabled: bool,
    pub mailbox_enabled: bool,
    pub auth_timeout: Duration,
    pub max_connections_per_peer: usize,
    pub max_total_records: usize,
    pub max_total_mailbox_bytes: usize,
    pub max_nameplates_per_conn: usize,
    /// Code lookups that find nothing, per source IP (IPv6 grouped by /64)
    /// and window. Codes have a million possible nameplates: without this
    /// limit anyone could sweep them all, learn every holder's addresses
    /// and burn their codes. 0 = unlimited.
    pub nameplate_misses_per_ip: u32,
    pub nameplate_miss_window: Duration,
    /// Open WebSocket sessions across all clients, counted from the first
    /// byte (before authentication). 0 = unlimited.
    pub max_total_connections: usize,
    /// Open sessions per source IP (IPv6 grouped by /64). 0 = unlimited.
    pub max_connections_per_ip: usize,
    /// Take the client address from `X-Forwarded-For` / `X-Real-IP`. Only
    /// enable behind a reverse proxy that sets them.
    pub trust_proxy_headers: bool,
    pub relay: RelayPolicy,
    /// Issue TURN logins to peers that may relay.
    pub turn: Option<TurnIssuer>,
}

/// Mints TURN REST logins for a TURN server that shares `secret`.
#[derive(Clone)]
pub struct TurnIssuer {
    pub secret: Vec<u8>,
    /// `turn:host:port` URIs handed to clients.
    pub urls: Vec<String>,
    pub ttl: Duration,
}

impl std::fmt::Debug for TurnIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnIssuer")
            .field("urls", &self.urls)
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

impl TurnIssuer {
    pub fn credential(&self, peer: &PeerId, now: u64) -> TurnCredential {
        use hmac::{Hmac, Mac};
        let expires = now.saturating_add(self.ttl.as_secs().max(60));
        let username = format!("{expires}:{peer}");
        let mut mac =
            Hmac::<sha1::Sha1>::new_from_slice(&self.secret).expect("HMAC takes any key length");
        mac.update(username.as_bytes());
        let password = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            mac.finalize().into_bytes(),
        );
        TurnCredential {
            urls: self.urls.clone(),
            username,
            password,
            expires,
        }
    }
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            relay_enabled: true,
            mailbox_enabled: true,
            auth_timeout: Duration::from_secs(10),
            max_connections_per_peer: 16,
            max_total_records: 100_000,
            max_total_mailbox_bytes: 256 * 1024 * 1024,
            max_nameplates_per_conn: 8,
            nameplate_misses_per_ip: 20,
            nameplate_miss_window: Duration::from_secs(600),
            max_total_connections: 10_000,
            max_connections_per_ip: 64,
            trust_proxy_headers: false,
            relay: RelayPolicy::default(),
            turn: None,
        }
    }
}

/// Who may relay, and how much.
#[derive(Clone, Debug, Default)]
pub struct RelayPolicy {
    pub access: RelayAccess,
    /// Whether one authorized endpoint is enough to open a channel.
    pub require: RelayRequire,
    /// Issuers whose passes are accepted (with [`RelayAccess::Pass`]).
    pub trusted_issuers: Vec<PeerId>,
    /// Operator group tags advertised by this relay.
    pub groups: Vec<String>,
    /// Relay bandwidth across all peers, bytes/s. 0 = unlimited.
    pub global_bytes_per_sec: u64,
    /// Relay channels across all peers. 0 = unlimited.
    pub max_total_channels: usize,
    /// Default per-peer quotas, in relayed bytes per UTC day / calendar
    /// month. 0 = unlimited.
    pub daily_bytes_per_peer: u64,
    pub monthly_bytes_per_peer: u64,
    /// Operator overrides, keyed by peer. They win over passes.
    pub peers: HashMap<PeerId, PeerLimits>,
}

/// When a relay channel may be opened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RelayRequire {
    /// Either endpoint is authorized. Its quota pays for the channel, so an
    /// authorized peer behind NAT stays reachable by anyone.
    #[default]
    Either,
    /// Both endpoints must be authorized.
    Both,
}

/// Per-peer relay settings. `None` keeps the hub (or pass) value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerLimits {
    /// `Some(true)`: allowlisted. `Some(false)`: may not use the relay at
    /// all, not even as a target.
    pub allow: Option<bool>,
    pub bytes_per_sec: Option<u64>,
    pub max_channels: Option<usize>,
    pub daily_bytes: Option<u64>,
    pub monthly_bytes: Option<u64>,
    pub max_connections: Option<usize>,
}

/// TOML/JSON form of [`RelayPolicy`] plus the session caps, shared by the
/// server and by daemons acting as peer relays.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RelayPolicyConfig {
    pub access: RelayAccess,
    /// `"either"` or `"both"`.
    pub require: String,
    /// Peer ids whose passes are accepted. `"self"` is the hub's own key.
    pub trusted_issuers: Vec<String>,
    /// Operator group tags advertised by this relay (optional).
    pub groups: Vec<String>,
    pub global_bytes_per_sec: u64,
    pub max_total_channels: usize,
    pub daily_bytes_per_peer: u64,
    pub monthly_bytes_per_peer: u64,
    pub peers: HashMap<String, PeerLimitsConfig>,
}

impl Default for RelayPolicyConfig {
    fn default() -> Self {
        Self {
            access: RelayAccess::Open,
            require: "either".into(),
            trusted_issuers: Vec::new(),
            groups: Vec::new(),
            global_bytes_per_sec: 0,
            max_total_channels: 0,
            daily_bytes_per_peer: 0,
            monthly_bytes_per_peer: 0,
            peers: HashMap::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PeerLimitsConfig {
    pub allow: Option<bool>,
    pub bytes_per_sec: Option<u64>,
    pub max_channels: Option<usize>,
    pub daily_bytes: Option<u64>,
    pub monthly_bytes: Option<u64>,
    pub max_connections: Option<usize>,
}

impl RelayPolicyConfig {
    /// Resolve peer ids; `hub` is the identity the policy runs under.
    pub fn to_policy(&self, hub: PeerId) -> Result<RelayPolicy, String> {
        let parse = |s: &str| -> Result<PeerId, String> {
            if s == "self" {
                Ok(hub)
            } else {
                s.parse().map_err(|_| format!("invalid peer id {s:?}"))
            }
        };
        let require = match self.require.as_str() {
            "either" | "" => RelayRequire::Either,
            "both" => RelayRequire::Both,
            other => {
                return Err(format!(
                    "relay require must be \"either\" or \"both\", not {other:?}"
                ))
            }
        };
        let trusted_issuers = self
            .trusted_issuers
            .iter()
            .map(|s| parse(s))
            .collect::<Result<_, _>>()?;
        let mut peers = HashMap::new();
        for (k, v) in &self.peers {
            peers.insert(
                parse(k)?,
                PeerLimits {
                    allow: v.allow,
                    bytes_per_sec: v.bytes_per_sec,
                    max_channels: v.max_channels,
                    daily_bytes: v.daily_bytes,
                    monthly_bytes: v.monthly_bytes,
                    max_connections: v.max_connections,
                },
            );
        }
        if self.access == RelayAccess::Pass && self.trusted_issuers.is_empty() {
            return Err("relay access \"pass\" needs at least one trusted issuer".into());
        }
        let mut groups: Vec<String> = self
            .groups
            .iter()
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty() && g.len() <= crate::pass::MAX_GROUP_LEN)
            .collect();
        groups.sort();
        groups.dedup();
        Ok(RelayPolicy {
            access: self.access,
            require,
            trusted_issuers,
            groups,
            global_bytes_per_sec: self.global_bytes_per_sec,
            max_total_channels: self.max_total_channels,
            daily_bytes_per_peer: self.daily_bytes_per_peer,
            monthly_bytes_per_peer: self.monthly_bytes_per_peer,
            peers,
        })
    }
}

/// Persisted relay usage for one peer (see [`Hub::relay_usage_snapshot`]).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UsageRecord {
    pub peer: PeerId,
    /// Days since the Unix epoch (UTC).
    pub day: u64,
    pub day_bytes: u64,
    /// `year * 12 + month0` (UTC).
    pub month: u64,
    pub month_bytes: u64,
}

#[derive(Clone)]
enum Outbound {
    Text(String),
    Binary(Vec<u8>),
}

struct ConnHandle {
    peer: PeerId,
    /// Client address (after trusted proxy headers).
    addr: SocketAddr,
    ctl_tx: mpsc::Sender<Outbound>,
    data_tx: mpsc::Sender<Outbound>,
    close_tx: watch::Sender<bool>,
    next_even_chan: u32,
}

struct StoredRecord {
    wire: Vec<u8>,
    seq: u64,
    expires_at: u64,
}

struct NameplateSlot {
    conn_id: u64,
    peer: PeerId,
    expires_at: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RelayState {
    Pending,
    Active,
}

struct RelayPair {
    opener_conn: u64,
    opener_chan: u32,
    opener_peer: PeerId,
    target_conn: u64,
    target_chan: u32,
    target_peer: PeerId,
    state: RelayState,
    /// Whose rate limit and quota pay for frames sent by each side.
    opener_payer: PeerId,
    target_payer: PeerId,
}

struct StoredMailboxItem {
    mid: String,
    from: PeerId,
    blob: Vec<u8>,
    expires: u64,
}

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
    rate: f64,
    burst: f64,
}

impl TokenBucket {
    fn new(bytes_per_sec: u64) -> Self {
        let rate = bytes_per_sec as f64;
        let burst = rate.min(256.0 * 1024.0);
        Self {
            tokens: burst,
            last_refill: Instant::now(),
            rate,
            burst,
        }
    }

    fn set_rate(&mut self, bytes_per_sec: u64) {
        let rate = bytes_per_sec as f64;
        if rate != self.rate {
            self.rate = rate;
            self.burst = rate.min(256.0 * 1024.0);
            self.tokens = self.tokens.min(self.burst);
        }
    }

    fn reserve(&mut self, bytes: usize) -> Result<Duration, ()> {
        if self.rate <= 0.0 {
            return Err(());
        }
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        self.tokens -= bytes as f64;
        if self.tokens < 0.0 {
            Ok(Duration::from_secs_f64((-self.tokens) / self.rate))
        } else {
            Ok(Duration::ZERO)
        }
    }
}

#[derive(Default)]
struct HubState {
    next_conn_id: u64,
    next_relay_id: u64,
    conns: HashMap<u64, ConnHandle>,
    peer_conns: HashMap<PeerId, Vec<u64>>,
    records: HashMap<PeerId, StoredRecord>,
    nameplates: HashMap<String, NameplateSlot>,
    relays: HashMap<u64, RelayPair>,
    relay_index: HashMap<(u64, u32), u64>,
    buckets: HashMap<PeerId, Arc<Mutex<TokenBucket>>>,
    mailboxes: HashMap<PeerId, Vec<StoredMailboxItem>>,
    total_mailbox_bytes: usize,
    grants: HashMap<PeerId, Grant>,
    usage: HashMap<PeerId, Usage>,
    open_sessions: usize,
    sessions_per_ip: HashMap<IpAddr, usize>,
    /// Failed code lookups per source IP: (window start, misses).
    nameplate_misses: HashMap<IpAddr, (u64, u32)>,
}

/// What a connected peer may do on the relay, fixed at authentication.
#[derive(Clone, Debug)]
struct Grant {
    denied: bool,
    authorized: bool,
    bytes_per_sec: u64,
    max_channels: usize,
    daily: Option<u64>,
    monthly: Option<u64>,
    pass_expires: Option<u64>,
}

impl Grant {
    fn authorized_at(&self, now: u64) -> bool {
        !self.denied && self.authorized && self.pass_expires.is_none_or(|e| now < e)
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Usage {
    day: u64,
    day_bytes: u64,
    month: u64,
    month_bytes: u64,
}

impl Usage {
    fn roll(&mut self, now: u64) {
        let (day, month) = (now / 86_400, month_index(now));
        if self.day != day {
            self.day = day;
            self.day_bytes = 0;
        }
        if self.month != month {
            self.month = month;
            self.month_bytes = 0;
        }
    }

    fn over(&self, g: &Grant) -> bool {
        g.daily.is_some_and(|l| self.day_bytes >= l)
            || g.monthly.is_some_and(|l| self.month_bytes >= l)
    }
}

/// `year * 12 + month0` for a Unix time, in UTC.
fn month_index(now: u64) -> u64 {
    // Civil-from-days (Howard Hinnant), for days since 1970-01-01.
    let z = (now / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y * 12 + (m - 1)) as u64
}

/// Sessions are counted per IPv4 address and per IPv6 /64.
fn ip_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let mut o = v6.octets();
                o[8..].fill(0);
                IpAddr::V6(o.into())
            }
        },
    }
}

impl HubState {
    fn purge_expired(&mut self, now: u64) {
        self.records.retain(|_, r| r.expires_at > now);
        self.nameplates.retain(|_, n| n.expires_at > now);
        let mut removed_bytes = 0usize;
        self.mailboxes.retain(|_, items| {
            items.retain(|it| {
                if it.expires <= now {
                    removed_bytes += it.blob.len();
                    false
                } else {
                    true
                }
            });
            !items.is_empty()
        });
        self.total_mailbox_bytes = self.total_mailbox_bytes.saturating_sub(removed_bytes);
        let month = month_index(now);
        self.usage.retain(|_, u| u.month == month);
        // Windows are at most an hour long (see `nameplate_lookup_allowed`).
        self.nameplate_misses
            .retain(|_, (start, _)| now.saturating_sub(*start) < 3600);
    }

    fn peer_channel_count(&self, peer: &PeerId) -> usize {
        self.relays
            .values()
            .filter(|r| r.opener_peer == *peer || r.target_peer == *peer)
            .count()
    }

    fn alloc_even_chan(&mut self, target_conn: u64) -> Option<u32> {
        let conn = self.conns.get_mut(&target_conn)?;
        for _ in 0..65_536 {
            let c = conn.next_even_chan;
            conn.next_even_chan = conn.next_even_chan.wrapping_add(2);
            if conn.next_even_chan == 0 {
                conn.next_even_chan = 2;
            }
            if c != 0 && c % 2 == 0 && !self.relay_index.contains_key(&(target_conn, c)) {
                return Some(c);
            }
        }
        None
    }

    fn remove_relay_by_id(&mut self, relay_id: u64) -> Option<(u64, u32, u64, u32)> {
        let pair = self.relays.remove(&relay_id)?;
        self.relay_index
            .remove(&(pair.opener_conn, pair.opener_chan));
        self.relay_index
            .remove(&(pair.target_conn, pair.target_chan));
        Some((
            pair.opener_conn,
            pair.opener_chan,
            pair.target_conn,
            pair.target_chan,
        ))
    }

    fn disconnect_conn(&mut self, conn_id: u64) -> Vec<(u64, ServerMsg)> {
        let mut notifications = Vec::new();
        if let Some(conn) = self.conns.remove(&conn_id) {
            let _ = conn.close_tx.send(true);
            if let Some(list) = self.peer_conns.get_mut(&conn.peer) {
                list.retain(|&id| id != conn_id);
                if list.is_empty() {
                    self.peer_conns.remove(&conn.peer);
                    self.buckets.remove(&conn.peer);
                    self.grants.remove(&conn.peer);
                }
            }
        }
        self.nameplates.retain(|_, slot| slot.conn_id != conn_id);
        let affected_relays: Vec<u64> = self
            .relays
            .iter()
            .filter_map(|(&id, p)| {
                (p.opener_conn == conn_id || p.target_conn == conn_id).then_some(id)
            })
            .collect();
        for rid in affected_relays {
            if let Some((oc, ochan, tc, tchan)) = self.remove_relay_by_id(rid) {
                if oc != conn_id {
                    notifications.push((oc, ServerMsg::RelayClose { chan: ochan }));
                }
                if tc != conn_id {
                    notifications.push((tc, ServerMsg::RelayClose { chan: tchan }));
                }
            }
        }
        notifications
    }
}

/// Rendezvous, signalling, relay and mailbox server state machine.
pub struct Hub {
    identity: Identity,
    config: HubConfig,
    state: Mutex<HubState>,
    shutdown: watch::Sender<bool>,
    global_bucket: Option<Mutex<TokenBucket>>,
    /// Connections with a reachability probe in flight.
    probing: Arc<Mutex<HashSet<u64>>>,
}

/// Releases a session slot when the session ends.
struct SessionSlot<'a> {
    state: &'a Mutex<HubState>,
    ip: IpAddr,
}

impl Drop for SessionSlot<'_> {
    fn drop(&mut self) {
        let mut st = self.state.lock().unwrap();
        st.open_sessions = st.open_sessions.saturating_sub(1);
        if let Some(n) = st.sessions_per_ip.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                st.sessions_per_ip.remove(&self.ip);
            }
        }
    }
}

impl Hub {
    pub fn new(identity: Identity, config: HubConfig) -> Arc<Self> {
        let (shutdown, _) = watch::channel(false);
        let global_bucket = (config.relay.global_bytes_per_sec > 0)
            .then(|| Mutex::new(TokenBucket::new(config.relay.global_bytes_per_sec)));
        Arc::new(Self {
            identity,
            config,
            state: Mutex::new(HubState::default()),
            shutdown,
            global_bucket,
            probing: Arc::default(),
        })
    }

    /// Whether `ip` may look up another code (see
    /// [`HubConfig::nameplate_misses_per_ip`]).
    fn nameplate_lookup_allowed(&self, st: &HubState, ip: &IpAddr, now: u64) -> bool {
        let limit = self.config.nameplate_misses_per_ip;
        // Unspecified addresses come from transports without peer info.
        if limit == 0 || ip.is_unspecified() {
            return true;
        }
        let window = self.config.nameplate_miss_window.as_secs().clamp(1, 3600);
        match st.nameplate_misses.get(ip) {
            Some((start, misses)) => now.saturating_sub(*start) >= window || *misses < limit,
            None => true,
        }
    }

    fn take_session_slot(&self, addr: SocketAddr) -> Result<SessionSlot<'_>, &'static str> {
        let ip = ip_key(addr.ip());
        let mut st = self.state.lock().unwrap();
        if self.config.max_total_connections > 0
            && st.open_sessions >= self.config.max_total_connections
        {
            return Err("server connection limit reached");
        }
        let per_ip = st.sessions_per_ip.get(&ip).copied().unwrap_or(0);
        // Unspecified addresses come from transports without peer info.
        if self.config.max_connections_per_ip > 0
            && !ip.is_unspecified()
            && per_ip >= self.config.max_connections_per_ip
        {
            return Err("too many connections from this address");
        }
        st.open_sessions += 1;
        *st.sessions_per_ip.entry(ip).or_insert(0) += 1;
        Ok(SessionSlot {
            state: &self.state,
            ip,
        })
    }

    /// Work out what `peer` may do, from the policy and any passes it sent.
    fn grant_for(&self, peer: &PeerId, passes: &[SignedRelayPass], now: u64) -> Grant {
        let policy = &self.config.relay;
        let ovr = policy.peers.get(peer).cloned().unwrap_or_default();
        let nonzero = |v: u64| (v > 0).then_some(v);
        let mut g = Grant {
            denied: ovr.allow == Some(false),
            authorized: false,
            bytes_per_sec: self.config.limits.relay_bytes_per_sec,
            max_channels: self.config.limits.relay_max_channels,
            daily: nonzero(policy.daily_bytes_per_peer),
            monthly: nonzero(policy.monthly_bytes_per_peer),
            pass_expires: None,
        };
        let allowlisted = ovr.allow == Some(true);
        g.authorized = match policy.access {
            RelayAccess::Open => true,
            RelayAccess::Allowlist => allowlisted,
            RelayAccess::Pass => allowlisted,
        };
        if policy.access == RelayAccess::Pass && !allowlisted {
            let me = self.identity.peer_id();
            let best = passes
                .iter()
                .filter(|p| {
                    p.verify_for_groups(peer, &me, &policy.trusted_issuers, &policy.groups, now)
                        .is_ok()
                })
                .max_by_key(|p| p.body.not_after);
            if let Some(p) = best {
                g.authorized = true;
                g.pass_expires = Some(p.body.not_after);
                let b = &p.body;
                if let Some(v) = b.bytes_per_sec {
                    g.bytes_per_sec = v;
                }
                if let Some(v) = b.max_channels {
                    g.max_channels = v as usize;
                }
                if b.daily_bytes.is_some() {
                    g.daily = b.daily_bytes.and_then(nonzero);
                }
                if b.monthly_bytes.is_some() {
                    g.monthly = b.monthly_bytes.and_then(nonzero);
                }
                tracing::debug!(%peer, issuer = %b.issuer, label = ?b.label, "relay pass accepted");
            }
        }
        if let Some(v) = ovr.bytes_per_sec {
            g.bytes_per_sec = v;
        }
        if let Some(v) = ovr.max_channels {
            g.max_channels = v;
        }
        if let Some(v) = ovr.daily_bytes {
            g.daily = nonzero(v);
        }
        if let Some(v) = ovr.monthly_bytes {
            g.monthly = nonzero(v);
        }
        g
    }

    /// TURN logins for `peer`: issued when the hub has a TURN secret and the
    /// peer may open relay channels itself (TURN relays like the hub does).
    fn turn_for(&self, peer: &PeerId, now: u64) -> Vec<TurnCredential> {
        let Some(issuer) = self.config.turn.as_ref().filter(|t| !t.urls.is_empty()) else {
            return Vec::new();
        };
        let allowed = self
            .state
            .lock()
            .unwrap()
            .grants
            .get(peer)
            .is_some_and(|g| g.authorized_at(now));
        if allowed {
            vec![issuer.credential(peer, now)]
        } else {
            Vec::new()
        }
    }

    /// Relay usage to persist across restarts.
    pub fn relay_usage_snapshot(&self) -> Vec<UsageRecord> {
        let st = self.state.lock().unwrap();
        st.usage
            .iter()
            .filter(|(_, u)| u.day_bytes > 0 || u.month_bytes > 0)
            .map(|(p, u)| UsageRecord {
                peer: *p,
                day: u.day,
                day_bytes: u.day_bytes,
                month: u.month,
                month_bytes: u.month_bytes,
            })
            .collect()
    }

    /// Restore usage saved by [`Self::relay_usage_snapshot`].
    pub fn load_relay_usage(&self, records: impl IntoIterator<Item = UsageRecord>) {
        let now = now_secs();
        let mut st = self.state.lock().unwrap();
        for r in records {
            let mut u = Usage {
                day: r.day,
                day_bytes: r.day_bytes,
                month: r.month,
                month_bytes: r.month_bytes,
            };
            u.roll(now);
            if u.day_bytes > 0 || u.month_bytes > 0 {
                st.usage.insert(r.peer, u);
            }
        }
    }

    pub fn server_id(&self) -> PeerId {
        self.identity.peer_id()
    }

    pub fn limits(&self) -> Limits {
        let mut l = self.config.limits.clone();
        if !self.config.mailbox_enabled {
            l.mailbox_max_bytes = 0;
            l.mailbox_max_items = 0;
        }
        if !self.config.relay_enabled {
            l.relay_max_channels = 0;
            l.relay_bytes_per_sec = 0;
        }
        l.relay_access = self.config.relay.access;
        l.pass_issuers = if self.config.relay.access == RelayAccess::Pass {
            self.config.relay.trusted_issuers.clone()
        } else {
            Vec::new()
        };
        l.groups = self.config.relay.groups.clone();
        l
    }

    pub fn config(&self) -> &HubConfig {
        &self.config
    }

    /// Purge expired records, nameplates, and mailbox items.
    pub fn purge_expired(&self) {
        let now = now_secs();
        self.state.lock().unwrap().purge_expired(now);
    }

    /// Signal all active sessions to close cleanly.
    pub fn shutdown(&self) {
        self.shutdown.send_replace(true);
        let st = self.state.lock().unwrap();
        for conn in st.conns.values() {
            conn.close_tx.send_replace(true);
        }
    }

    fn send_ctl(&self, conn_id: u64, msg: ServerMsg) {
        let tx = {
            let st = self.state.lock().unwrap();
            st.conns.get(&conn_id).map(|c| c.ctl_tx.clone())
        };
        if let Some(tx) = tx {
            if let Ok(json) = msg.encode_json() {
                let _ = tx.try_send(Outbound::Text(json));
            }
        }
    }

    fn send_ordered_with_data(&self, conn_id: u64, msg: ServerMsg) {
        let data_tx = {
            let st = self.state.lock().unwrap();
            st.conns.get(&conn_id).map(|c| c.data_tx.clone())
        };
        if let Some(tx) = data_tx {
            if let Ok(json) = msg.encode_json() {
                if let Err(mpsc::error::TrySendError::Full(out)) = tx.try_send(Outbound::Text(json))
                {
                    tokio::spawn(async move {
                        let _ = tx.send(out).await;
                    });
                }
            }
        }
    }

    /// Drive a single authenticated WebSocket-like stream to completion.
    pub async fn serve_stream<S>(&self, mut stream: S, peer_addr: SocketAddr, host: String)
    where
        S: Stream<Item = Result<HubFrame, HubTransportError>>
            + Sink<HubFrame, Error = HubTransportError>
            + Unpin
            + Send
            + 'static,
    {
        if *self.shutdown.borrow() {
            return;
        }
        let _slot = match self.take_session_slot(peer_addr) {
            Ok(slot) => slot,
            Err(reason) => {
                if let Ok(json) = (ServerMsg::Error {
                    id: None,
                    code: "too_many_connections".into(),
                    message: reason.into(),
                })
                .encode_json()
                {
                    let _ = stream.send(HubFrame::Text(json)).await;
                }
                let _ = stream.close().await;
                return;
            }
        };

        let mut nonce = [0u8; 32];
        if getrandom::fill(&mut nonce).is_err() {
            return;
        }

        let challenge = ServerMsg::Challenge {
            nonce: B64Bytes(nonce.to_vec()),
            server: self.identity.peer_id(),
            limits: self.limits(),
        };
        let Ok(challenge_json) = challenge.encode_json() else {
            return;
        };
        if stream.send(HubFrame::Text(challenge_json)).await.is_err() {
            return;
        }

        let auth_fut = async {
            match stream.next().await {
                Some(Ok(HubFrame::Text(text))) => {
                    let msg = ClientMsg::decode_json(&text, MAX_TEXT_FRAME_BYTES)
                        .map_err(|e| format!("bad auth message: {e}"))?;
                    match msg {
                        ClientMsg::Auth { peer, sig, passes } => {
                            let sig_arr: [u8; 64] = sig
                                .0
                                .as_slice()
                                .try_into()
                                .map_err(|_| "auth signature must be 64 bytes".to_string())?;
                            let input = auth_signing_input(&nonce, &host);
                            peer.verify(&input, &sig_arr)
                                .map_err(|_| "signature verification failed".to_string())?;
                            Ok((peer, passes))
                        }
                        _ => Err("expected auth message first".to_string()),
                    }
                }
                Some(Ok(HubFrame::Binary(_))) => Err("binary frame before auth".to_string()),
                Some(Err(e)) => Err(e.to_string()),
                None => Err("connection closed before auth".to_string()),
            }
        };

        let (authed_peer, passes) =
            match tokio::time::timeout(self.config.auth_timeout, auth_fut).await {
                Ok(Ok(v)) => v,
                Ok(Err(reason)) => {
                    if let Ok(err_json) = (ServerMsg::Error {
                        id: None,
                        code: "auth_failed".into(),
                        message: reason,
                    })
                    .encode_json()
                    {
                        let _ = stream.send(HubFrame::Text(err_json)).await;
                    }
                    let _ = stream.close().await;
                    return;
                }
                Err(_) => {
                    if let Ok(err_json) = (ServerMsg::Error {
                        id: None,
                        code: "auth_timeout".into(),
                        message: "authentication timed out".into(),
                    })
                    .encode_json()
                    {
                        let _ = stream.send(HubFrame::Text(err_json)).await;
                    }
                    let _ = stream.close().await;
                    return;
                }
            };

        let (ctl_tx, mut ctl_rx) = mpsc::channel::<Outbound>(OUTBOUND_CTL_CAP);
        let (data_tx, mut data_rx) = mpsc::channel::<Outbound>(OUTBOUND_DATA_CAP);
        let (close_tx, mut close_rx) = watch::channel(false);

        let grant = self.grant_for(&authed_peer, &passes, now_secs());
        let max_conns = self
            .config
            .relay
            .peers
            .get(&authed_peer)
            .and_then(|o| o.max_connections)
            .unwrap_or(self.config.max_connections_per_peer);
        let conn_id_opt: Option<u64> = {
            let mut st = self.state.lock().unwrap();
            let count = st
                .peer_conns
                .get(&authed_peer)
                .map(|v| v.len())
                .unwrap_or(0);
            if count >= max_conns {
                None
            } else {
                st.next_conn_id += 1;
                let cid = st.next_conn_id;
                st.conns.insert(
                    cid,
                    ConnHandle {
                        peer: authed_peer,
                        addr: peer_addr,
                        ctl_tx,
                        data_tx,
                        close_tx,
                        next_even_chan: 2,
                    },
                );
                st.peer_conns.entry(authed_peer).or_default().push(cid);
                // The newest connection's passes decide the peer's grant.
                st.buckets
                    .entry(authed_peer)
                    .or_insert_with(|| Arc::new(Mutex::new(TokenBucket::new(grant.bytes_per_sec))))
                    .lock()
                    .unwrap()
                    .set_rate(grant.bytes_per_sec);
                st.grants.insert(authed_peer, grant);
                Some(cid)
            }
        };

        let Some(conn_id) = conn_id_opt else {
            if let Ok(err_json) = (ServerMsg::Error {
                id: None,
                code: "too_many_connections".into(),
                message: "per-peer connection limit exceeded".into(),
            })
            .encode_json()
            {
                let _ = stream.send(HubFrame::Text(err_json)).await;
            }
            let _ = stream.close().await;
            return;
        };

        let welcome = ServerMsg::Welcome {
            observed: peer_addr.to_string(),
            turn: self.turn_for(&authed_peer, now_secs()),
        };
        if let Ok(welcome_json) = welcome.encode_json() {
            if stream.send(HubFrame::Text(welcome_json)).await.is_err() {
                self.cleanup_conn(conn_id);
                return;
            }
        }

        let (mut sink, mut source) = stream.split();
        let mut shut_rx = self.shutdown.subscribe();
        let mut writer_close = close_rx.clone();
        let writer = tokio::spawn(async move {
            loop {
                let out = tokio::select! {
                    biased;
                    _ = shut_rx.changed() => break,
                    _ = writer_close.changed() => break,
                    m = ctl_rx.recv() => match m { Some(m) => m, None => break },
                    m = data_rx.recv() => match m { Some(m) => m, None => break },
                };
                let frame = match out {
                    Outbound::Text(s) => HubFrame::Text(s),
                    Outbound::Binary(b) => HubFrame::Binary(b),
                };
                if sink.send(frame).await.is_err() {
                    break;
                }
            }
            let _ = sink.close().await;
        });

        let mut reader_shut = self.shutdown.subscribe();
        loop {
            let item = tokio::select! {
                _ = reader_shut.changed() => break,
                _ = close_rx.changed() => break,
                next = source.next() => next,
            };
            match item {
                Some(Ok(HubFrame::Text(text))) => {
                    match ClientMsg::decode_json(&text, MAX_TEXT_FRAME_BYTES) {
                        Ok(msg) => self.handle_client_msg(conn_id, authed_peer, msg),
                        Err(e) => {
                            self.send_ctl(
                                conn_id,
                                ServerMsg::Error {
                                    id: None,
                                    code: "malformed".into(),
                                    message: e.to_string(),
                                },
                            );
                        }
                    }
                }
                Some(Ok(HubFrame::Binary(frame))) => {
                    self.handle_binary_frame(conn_id, authed_peer, &frame, &mut close_rx)
                        .await;
                }
                Some(Err(_)) | None => break,
            }
        }

        writer.abort();
        self.cleanup_conn(conn_id);
    }

    fn cleanup_conn(&self, conn_id: u64) {
        let notifications = self.state.lock().unwrap().disconnect_conn(conn_id);
        for (target_conn, msg) in notifications {
            self.send_ctl(target_conn, msg);
        }
    }

    fn handle_client_msg(&self, conn_id: u64, peer: PeerId, msg: ClientMsg) {
        let now = now_secs();
        match msg {
            ClientMsg::Auth { .. } => {
                self.send_ctl(
                    conn_id,
                    ServerMsg::Error {
                        id: None,
                        code: "already_authenticated".into(),
                        message: "connection is already authenticated".into(),
                    },
                );
            }
            ClientMsg::Publish { record } => {
                let signed: SignedPeerRecord = match postcard::from_bytes(&record.0) {
                    Ok(r) => r,
                    Err(_) => {
                        self.send_ctl(
                            conn_id,
                            ServerMsg::Error {
                                id: None,
                                code: "malformed_record".into(),
                                message: "invalid SignedPeerRecord postcard".into(),
                            },
                        );
                        return;
                    }
                };
                let parsed = match signed.verify(now) {
                    Ok(r) => r,
                    Err(e) => {
                        self.send_ctl(
                            conn_id,
                            ServerMsg::Error {
                                id: None,
                                code: "invalid_record".into(),
                                message: e.to_string(),
                            },
                        );
                        return;
                    }
                };
                if parsed.peer != peer {
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: None,
                            code: "forbidden".into(),
                            message: "record peer does not match authenticated peer".into(),
                        },
                    );
                    return;
                }
                let expires_at = parsed
                    .expires_at
                    .min(now.saturating_add(self.config.limits.record_ttl_secs));
                let mut st = self.state.lock().unwrap();
                st.purge_expired(now);
                if !st.records.contains_key(&peer)
                    && st.records.len() >= self.config.max_total_records
                {
                    drop(st);
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: None,
                            code: "store_full".into(),
                            message: "record store capacity reached".into(),
                        },
                    );
                    return;
                }
                let replace = st
                    .records
                    .get(&peer)
                    .is_none_or(|cur| parsed.seq >= cur.seq);
                if replace {
                    st.records.insert(
                        peer,
                        StoredRecord {
                            wire: record.0,
                            seq: parsed.seq,
                            expires_at,
                        },
                    );
                }
            }
            ClientMsg::Lookup { id, peer: target } => {
                let records = {
                    let mut st = self.state.lock().unwrap();
                    st.purge_expired(now);
                    st.records
                        .get(&target)
                        .map(|r| vec![B64Bytes(r.wire.clone())])
                        .unwrap_or_default()
                };
                self.send_ctl(conn_id, ServerMsg::Records { id, records });
            }
            ClientMsg::ClaimNameplate { id, nameplate } => {
                let mut st = self.state.lock().unwrap();
                st.purge_expired(now);
                let held_by_conn = st
                    .nameplates
                    .values()
                    .filter(|s| s.conn_id == conn_id)
                    .count();
                let np = match nameplate {
                    Some(req_np) => {
                        if let Some(existing) = st.nameplates.get(&req_np) {
                            if existing.conn_id != conn_id {
                                drop(st);
                                self.send_ctl(
                                    conn_id,
                                    ServerMsg::Error {
                                        id: Some(id),
                                        code: "nameplate_taken".into(),
                                        message: "nameplate is already claimed".into(),
                                    },
                                );
                                return;
                            }
                        } else if held_by_conn >= self.config.max_nameplates_per_conn {
                            drop(st);
                            self.send_ctl(
                                conn_id,
                                ServerMsg::Error {
                                    id: Some(id),
                                    code: "nameplate_limit".into(),
                                    message: "too many nameplates claimed on connection".into(),
                                },
                            );
                            return;
                        }
                        req_np
                    }
                    None => {
                        if held_by_conn >= self.config.max_nameplates_per_conn {
                            drop(st);
                            self.send_ctl(
                                conn_id,
                                ServerMsg::Error {
                                    id: Some(id),
                                    code: "nameplate_limit".into(),
                                    message: "too many nameplates claimed on connection".into(),
                                },
                            );
                            return;
                        }
                        let mut chosen = None;
                        for _ in 0..64 {
                            let mut b = [0u8; 4];
                            if getrandom::fill(&mut b).is_err() {
                                break;
                            }
                            let candidate = format!("{:06}", u32::from_le_bytes(b) % 1_000_000);
                            if !st.nameplates.contains_key(&candidate) {
                                chosen = Some(candidate);
                                break;
                            }
                        }
                        match chosen {
                            Some(c) => c,
                            None => {
                                drop(st);
                                self.send_ctl(
                                    conn_id,
                                    ServerMsg::Error {
                                        id: Some(id),
                                        code: "nameplate_unavailable".into(),
                                        message: "unable to allocate nameplate".into(),
                                    },
                                );
                                return;
                            }
                        }
                    }
                };
                let expires_at = now.saturating_add(self.config.limits.nameplate_ttl_secs);
                st.nameplates.insert(
                    np.clone(),
                    NameplateSlot {
                        conn_id,
                        peer,
                        expires_at,
                    },
                );
                drop(st);
                self.send_ctl(conn_id, ServerMsg::Nameplate { id, nameplate: np });
            }
            ClientMsg::LookupNameplate { id, nameplate } => {
                let records = {
                    let mut st = self.state.lock().unwrap();
                    st.purge_expired(now);
                    let ip = st.conns.get(&conn_id).map(|c| ip_key(c.addr.ip()));
                    if let Some(ip) = ip.filter(|ip| !self.nameplate_lookup_allowed(&st, ip, now)) {
                        drop(st);
                        tracing::debug!(%ip, "code lookups rate-limited");
                        self.send_ctl(
                            conn_id,
                            ServerMsg::Error {
                                id: Some(id),
                                code: "rate_limited".into(),
                                message: "too many codes that don't exist were looked up from this address; try again in a few minutes".into(),
                            },
                        );
                        return;
                    }
                    let found: Vec<B64Bytes> = st
                        .nameplates
                        .get(&nameplate)
                        .and_then(|slot| st.records.get(&slot.peer))
                        .map(|r| vec![B64Bytes(r.wire.clone())])
                        .unwrap_or_default();
                    if found.is_empty() {
                        if let Some(ip) = ip {
                            let window = self.config.nameplate_miss_window.as_secs().clamp(1, 3600);
                            let e = st.nameplate_misses.entry(ip).or_insert((now, 0));
                            if now.saturating_sub(e.0) >= window {
                                *e = (now, 0);
                            }
                            e.1 = e.1.saturating_add(1);
                        }
                    }
                    found
                };
                self.send_ctl(conn_id, ServerMsg::Records { id, records });
            }
            ClientMsg::ReleaseNameplate { nameplate } => {
                let mut st = self.state.lock().unwrap();
                if st
                    .nameplates
                    .get(&nameplate)
                    .is_some_and(|slot| slot.conn_id == conn_id)
                {
                    st.nameplates.remove(&nameplate);
                }
            }
            ClientMsg::Signal { to, data } => {
                let data_len = match serde_json::to_vec(&data) {
                    Ok(v) => v.len(),
                    Err(_) => return,
                };
                if data_len > self.config.limits.max_signal_bytes {
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: None,
                            code: "signal_too_large".into(),
                            message: format!(
                                "signal payload {data_len} exceeds limit {}",
                                self.config.limits.max_signal_bytes
                            ),
                        },
                    );
                    return;
                }
                let targets: Vec<mpsc::Sender<Outbound>> = {
                    let st = self.state.lock().unwrap();
                    st.peer_conns
                        .get(&to)
                        .map(|ids| {
                            ids.iter()
                                .filter_map(|cid| st.conns.get(cid).map(|c| c.ctl_tx.clone()))
                                .collect()
                        })
                        .unwrap_or_default()
                };
                if let Ok(json) = (ServerMsg::Signal { from: peer, data }).encode_json() {
                    for tx in targets {
                        let _ = tx.try_send(Outbound::Text(json.clone()));
                    }
                }
            }
            ClientMsg::RelayOpen { to, chan } => {
                if !self.config.relay_enabled || self.config.limits.relay_bytes_per_sec == 0 {
                    self.send_ctl(conn_id, ServerMsg::RelayClose { chan });
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: None,
                            code: "relay_disabled".into(),
                            message: "relay is disabled on this server".into(),
                        },
                    );
                    return;
                }
                if chan == 0 || chan % 2 == 0 {
                    self.send_ctl(conn_id, ServerMsg::RelayClose { chan });
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: None,
                            code: "invalid_channel".into(),
                            message: "opener channel id must be odd".into(),
                        },
                    );
                    return;
                }
                let mut st = self.state.lock().unwrap();
                if st.relay_index.contains_key(&(conn_id, chan)) {
                    drop(st);
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: None,
                            code: "channel_in_use".into(),
                            message: "channel id already in use".into(),
                        },
                    );
                    return;
                }
                let refuse = |hub: &Self, code: &str, message: &str| {
                    hub.send_ctl(conn_id, ServerMsg::RelayClose { chan });
                    hub.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: None,
                            code: code.into(),
                            message: message.into(),
                        },
                    );
                };
                let max_total = self.config.relay.max_total_channels;
                if max_total > 0 && st.relays.len() >= max_total {
                    drop(st);
                    refuse(self, "relay_limit", "server relay channel limit reached");
                    return;
                }
                let Some(og) = st.grants.get(&peer).cloned() else {
                    drop(st);
                    refuse(
                        self,
                        "relay_forbidden",
                        "no relay grant for this connection",
                    );
                    return;
                };
                if og.denied {
                    drop(st);
                    refuse(self, "relay_forbidden", "this peer may not use the relay");
                    return;
                }
                let max_chans = og.max_channels;
                if st.peer_channel_count(&peer) >= max_chans {
                    drop(st);
                    self.send_ctl(conn_id, ServerMsg::RelayClose { chan });
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: None,
                            code: "relay_limit".into(),
                            message: "per-peer relay channel limit exceeded".into(),
                        },
                    );
                    return;
                }
                let target_conn = st.peer_conns.get(&to).and_then(|v| v.last().copied());
                let Some(target_conn) = target_conn else {
                    drop(st);
                    self.send_ctl(conn_id, ServerMsg::RelayClose { chan });
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: None,
                            code: "peer_offline".into(),
                            message: "target peer is not connected".into(),
                        },
                    );
                    return;
                };
                let Some(tg) = st.grants.get(&to).cloned() else {
                    drop(st);
                    refuse(self, "peer_offline", "target peer is not connected");
                    return;
                };
                let (o_ok, t_ok) = (og.authorized_at(now), tg.authorized_at(now));
                let allowed = !tg.denied
                    && match self.config.relay.require {
                        RelayRequire::Either => o_ok || t_ok,
                        RelayRequire::Both => o_ok && t_ok,
                    };
                if !allowed {
                    drop(st);
                    refuse(
                        self,
                        "relay_forbidden",
                        "neither peer is authorized to use this relay",
                    );
                    return;
                }
                let opener_payer = if o_ok { peer } else { to };
                let target_payer = if t_ok { to } else { peer };
                for payer in [opener_payer, target_payer] {
                    let g = if payer == peer { &og } else { &tg };
                    let u = st.usage.entry(payer).or_default();
                    u.roll(now);
                    if u.over(g) {
                        drop(st);
                        refuse(self, "relay_quota", "relay quota exhausted for this period");
                        return;
                    }
                }
                if st.peer_channel_count(&to) >= tg.max_channels {
                    drop(st);
                    self.send_ctl(conn_id, ServerMsg::RelayClose { chan });
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: None,
                            code: "relay_limit".into(),
                            message: "target peer relay channel limit exceeded".into(),
                        },
                    );
                    return;
                }
                let Some(target_chan) = st.alloc_even_chan(target_conn) else {
                    drop(st);
                    self.send_ctl(conn_id, ServerMsg::RelayClose { chan });
                    return;
                };
                st.next_relay_id += 1;
                let rid = st.next_relay_id;
                st.relays.insert(
                    rid,
                    RelayPair {
                        opener_conn: conn_id,
                        opener_chan: chan,
                        opener_peer: peer,
                        target_conn,
                        target_chan,
                        target_peer: to,
                        state: RelayState::Pending,
                        opener_payer,
                        target_payer,
                    },
                );
                st.relay_index.insert((conn_id, chan), rid);
                st.relay_index.insert((target_conn, target_chan), rid);
                drop(st);
                self.send_ctl(
                    target_conn,
                    ServerMsg::RelayIncoming {
                        from: peer,
                        chan: target_chan,
                    },
                );
            }
            ClientMsg::RelayAccept { chan } => {
                let notify = {
                    let mut st = self.state.lock().unwrap();
                    let rid = st.relay_index.get(&(conn_id, chan)).copied();
                    rid.and_then(|id| {
                        let pair = st.relays.get_mut(&id)?;
                        if pair.target_conn == conn_id && pair.state == RelayState::Pending {
                            pair.state = RelayState::Active;
                            Some((pair.opener_conn, pair.opener_chan))
                        } else {
                            None
                        }
                    })
                };
                if let Some((opener_conn, opener_chan)) = notify {
                    self.send_ctl(opener_conn, ServerMsg::RelayReady { chan: opener_chan });
                }
            }
            ClientMsg::RelayClose { chan } => {
                let close_other = {
                    let mut st = self.state.lock().unwrap();
                    let rid = st.relay_index.get(&(conn_id, chan)).copied();
                    rid.and_then(|id| st.remove_relay_by_id(id))
                        .map(|(oc, ochan, tc, tchan)| {
                            if oc == conn_id {
                                (tc, tchan)
                            } else {
                                (oc, ochan)
                            }
                        })
                };
                if let Some((other_conn, other_chan)) = close_other {
                    self.send_ordered_with_data(
                        other_conn,
                        ServerMsg::RelayClose { chan: other_chan },
                    );
                }
            }
            ClientMsg::Probe { id, port } => {
                let (ctl_tx, ip) = {
                    let st = self.state.lock().unwrap();
                    let Some(c) = st.conns.get(&conn_id) else {
                        return;
                    };
                    let v = (c.ctl_tx.clone(), c.addr.ip());
                    drop(st);
                    if port == 0 || !self.probing.lock().unwrap().insert(conn_id) {
                        self.send_ctl(
                            conn_id,
                            ServerMsg::Error {
                                id: Some(id),
                                code: "busy".into(),
                                message: "one probe at a time, to a non-zero port".into(),
                            },
                        );
                        return;
                    }
                    v
                };
                let target = SocketAddr::new(ip, port);
                let probing = self.probing.clone();
                tokio::spawn(async move {
                    let (target_url, server, error) = match probe_hub(target).await {
                        Ok((u, p)) => (u, Some(p), None),
                        Err(e) => (format!("wss://{target}/v2/ws"), None, Some(e)),
                    };
                    probing.lock().unwrap().remove(&conn_id);
                    let msg = ServerMsg::Probe {
                        id,
                        target: target_url,
                        server,
                        error,
                    };
                    if let Ok(json) = msg.encode_json() {
                        let _ = ctl_tx.send(Outbound::Text(json)).await;
                    }
                });
            }
            ClientMsg::Present { id, passes } => {
                let grant = self.grant_for(&peer, &passes, now);
                {
                    let mut st = self.state.lock().unwrap();
                    if let Some(b) = st.buckets.get(&peer) {
                        b.lock().unwrap().set_rate(grant.bytes_per_sec);
                    }
                    st.grants.insert(peer, grant);
                }
                self.handle_client_msg(conn_id, peer, ClientMsg::RelayUsage { id });
            }
            ClientMsg::TurnCredentials { id } => {
                let turn = self.turn_for(&peer, now);
                self.send_ctl(conn_id, ServerMsg::TurnCredentials { id, turn });
            }
            ClientMsg::RelayUsage { id } => {
                let usage = {
                    let mut st = self.state.lock().unwrap();
                    let g = st.grants.get(&peer).cloned();
                    let u = {
                        let u = st.usage.entry(peer).or_default();
                        u.roll(now);
                        *u
                    };
                    g.map(|g| RelayUsage {
                        authorized: self.config.relay_enabled && g.authorized_at(now),
                        bytes_per_sec: g.bytes_per_sec,
                        max_channels: g.max_channels,
                        day_bytes: u.day_bytes,
                        day_limit: g.daily,
                        month_bytes: u.month_bytes,
                        month_limit: g.monthly,
                        pass_expires: g.pass_expires,
                    })
                };
                match usage {
                    Some(usage) => self.send_ctl(conn_id, ServerMsg::RelayUsage { id, usage }),
                    None => self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: Some(id),
                            code: "not_found".into(),
                            message: "no session".into(),
                        },
                    ),
                }
            }
            ClientMsg::MailboxPut { id, to, blob, ttl } => {
                if !self.config.mailbox_enabled {
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: Some(id),
                            code: "mailbox_disabled".into(),
                            message: "mailbox is disabled on this server".into(),
                        },
                    );
                    return;
                }
                if blob.0.len() > self.config.limits.mailbox_max_bytes {
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: Some(id),
                            code: "mailbox_too_large".into(),
                            message: "mailbox blob exceeds mailbox_max_bytes".into(),
                        },
                    );
                    return;
                }
                if ttl == 0 {
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: Some(id),
                            code: "invalid_ttl".into(),
                            message: "ttl must be positive".into(),
                        },
                    );
                    return;
                }
                let mut st = self.state.lock().unwrap();
                st.purge_expired(now);
                let current_count = st.mailboxes.get(&to).map(|v| v.len()).unwrap_or(0);
                if current_count >= self.config.limits.mailbox_max_items {
                    drop(st);
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: Some(id),
                            code: "mailbox_full".into(),
                            message: "recipient mailbox item limit reached".into(),
                        },
                    );
                    return;
                }
                if st.total_mailbox_bytes + blob.0.len() > self.config.max_total_mailbox_bytes {
                    drop(st);
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: Some(id),
                            code: "mailbox_storage_full".into(),
                            message: "server mailbox storage limit reached".into(),
                        },
                    );
                    return;
                }
                let mut rand_id = [0u8; 16];
                if getrandom::fill(&mut rand_id).is_err() {
                    return;
                }
                let mid = hex_lower(&rand_id);
                let expires = now.saturating_add(ttl.min(MAX_TTL_SECS));
                st.total_mailbox_bytes += blob.0.len();
                st.mailboxes.entry(to).or_default().push(StoredMailboxItem {
                    mid,
                    from: peer,
                    blob: blob.0,
                    expires,
                });
                drop(st);
                self.send_ctl(conn_id, ServerMsg::Ok { id });
            }
            ClientMsg::MailboxList { id } => {
                if !self.config.mailbox_enabled {
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: Some(id),
                            code: "mailbox_disabled".into(),
                            message: "mailbox is disabled on this server".into(),
                        },
                    );
                    return;
                }
                let items = {
                    let mut st = self.state.lock().unwrap();
                    st.purge_expired(now);
                    st.mailboxes
                        .get(&peer)
                        .map(|v| {
                            v.iter()
                                .map(|it| MailboxEntry {
                                    mid: it.mid.clone(),
                                    from: it.from,
                                    size: it.blob.len(),
                                    expires: it.expires,
                                })
                                .collect()
                        })
                        .unwrap_or_default()
                };
                self.send_ctl(conn_id, ServerMsg::Mailbox { id, items });
            }
            ClientMsg::MailboxGet { id, mid } => {
                if !self.config.mailbox_enabled {
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: Some(id),
                            code: "mailbox_disabled".into(),
                            message: "mailbox is disabled on this server".into(),
                        },
                    );
                    return;
                }
                let found = {
                    let mut st = self.state.lock().unwrap();
                    st.purge_expired(now);
                    st.mailboxes
                        .get(&peer)
                        .and_then(|v| v.iter().find(|it| it.mid == mid))
                        .map(|it| (it.mid.clone(), it.from, it.blob.clone()))
                };
                match found {
                    Some((mid, from, blob)) => {
                        self.send_ctl(
                            conn_id,
                            ServerMsg::MailboxItem {
                                id,
                                mid,
                                from,
                                blob: B64Bytes(blob),
                            },
                        );
                    }
                    None => {
                        self.send_ctl(
                            conn_id,
                            ServerMsg::Error {
                                id: Some(id),
                                code: "not_found".into(),
                                message: "mailbox item not found".into(),
                            },
                        );
                    }
                }
            }
            ClientMsg::MailboxDelete { id, mid } => {
                if !self.config.mailbox_enabled {
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: Some(id),
                            code: "mailbox_disabled".into(),
                            message: "mailbox is disabled on this server".into(),
                        },
                    );
                    return;
                }
                let removed = {
                    let mut st = self.state.lock().unwrap();
                    st.purge_expired(now);
                    let removed_len = if let Some(items) = st.mailboxes.get_mut(&peer) {
                        if let Some(pos) = items.iter().position(|it| it.mid == mid) {
                            let item = items.remove(pos);
                            let len = item.blob.len();
                            if items.is_empty() {
                                st.mailboxes.remove(&peer);
                            }
                            Some(len)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(len) = removed_len {
                        st.total_mailbox_bytes = st.total_mailbox_bytes.saturating_sub(len);
                        true
                    } else {
                        false
                    }
                };
                if removed {
                    self.send_ctl(conn_id, ServerMsg::Ok { id });
                } else {
                    self.send_ctl(
                        conn_id,
                        ServerMsg::Error {
                            id: Some(id),
                            code: "not_found".into(),
                            message: "mailbox item not found".into(),
                        },
                    );
                }
            }
        }
    }

    async fn handle_binary_frame(
        &self,
        conn_id: u64,
        _peer: PeerId,
        frame: &[u8],
        close_rx: &mut watch::Receiver<bool>,
    ) {
        if !self.config.relay_enabled {
            return;
        }
        let Ok((chan, payload)) = decode_relay_frame(frame) else {
            return;
        };

        let lookup = {
            let st = self.state.lock().unwrap();
            let rid = match st.relay_index.get(&(conn_id, chan)).copied() {
                Some(r) => r,
                None => return,
            };
            let pair = match st.relays.get(&rid) {
                Some(p) if p.state == RelayState::Active => p,
                _ => return,
            };
            let (other_conn, other_chan, payer) = if pair.opener_conn == conn_id {
                (pair.target_conn, pair.target_chan, pair.opener_payer)
            } else {
                (pair.opener_conn, pair.opener_chan, pair.target_payer)
            };
            let data_tx = st.conns.get(&other_conn).map(|c| c.data_tx.clone());
            let bucket = st.buckets.get(&payer).cloned();
            (rid, other_conn, other_chan, data_tx, bucket, payer)
        };

        let (rid, other_conn, other_chan, Some(data_tx), Some(bucket), payer) = lookup else {
            return;
        };

        // Charge the payer's quota first; a channel over quota is closed.
        let over_quota = {
            let now = now_secs();
            let mut st = self.state.lock().unwrap();
            match st.grants.get(&payer).cloned() {
                Some(g) => {
                    let u = st.usage.entry(payer).or_default();
                    u.roll(now);
                    if u.over(&g) {
                        true
                    } else {
                        u.day_bytes += payload.len() as u64;
                        u.month_bytes += payload.len() as u64;
                        false
                    }
                }
                None => true,
            }
        };
        if over_quota {
            if self.state.lock().unwrap().remove_relay_by_id(rid).is_some() {
                // Ordered behind data already queued, so nothing in flight is lost.
                for (c, ch) in [(conn_id, chan), (other_conn, other_chan)] {
                    self.send_ordered_with_data(
                        c,
                        ServerMsg::Error {
                            id: None,
                            code: "relay_quota".into(),
                            message: "relay quota exhausted for this period".into(),
                        },
                    );
                    self.send_ordered_with_data(c, ServerMsg::RelayClose { chan: ch });
                }
            }
            return;
        }

        let wait = {
            let mut b = bucket.lock().unwrap();
            match b.reserve(payload.len()) {
                Ok(w) => w,
                Err(()) => return,
            }
        };
        let wait = match &self.global_bucket {
            Some(g) => match g.lock().unwrap().reserve(payload.len()) {
                Ok(w) => wait.max(w),
                Err(()) => return,
            },
            None => wait,
        };

        if !wait.is_zero() {
            let mut shut_rx = self.shutdown.subscribe();
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = close_rx.changed() => return,
                _ = shut_rx.changed() => return,
            }
        }

        let Ok(out_frame) = encode_relay_frame(other_chan, payload) else {
            return;
        };

        let send_res = tokio::time::timeout(
            RELAY_FORWARD_TIMEOUT,
            data_tx.send(Outbound::Binary(out_frame)),
        )
        .await;
        if !matches!(send_res, Ok(Ok(()))) {
            let removed = self.state.lock().unwrap().remove_relay_by_id(rid);
            if let Some((oc, ochan, tc, tchan)) = removed {
                let _ = (oc, tc);
                self.send_ctl(conn_id, ServerMsg::RelayClose { chan });
                self.send_ctl(other_conn, ServerMsg::RelayClose { chan: other_chan });
                let _ = (ochan, tchan);
            }
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

struct MaybeConnectInfo(SocketAddr);

impl<S: Send + Sync> FromRequestParts<S> for MaybeConnectInfo {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let addr = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0)
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        Ok(MaybeConnectInfo(addr))
    }
}

/// Open `wss://target/v2/ws` (peer-key-verified) or fall back to
/// `ws://target/v2/ws`, returning `(url, key)` from its challenge.
async fn probe_hub(target: SocketAddr) -> Result<(String, PeerId), String> {
    let wss = format!("wss://{target}/v2/ws");
    match crate::pool::describe_relay_pinned(&wss, None, Duration::from_secs(3)).await {
        Ok((id, _)) => Ok((wss, id)),
        Err(wss_err) => {
            let ws = format!("ws://{target}/v2/ws");
            crate::pool::describe_relay_pinned(&ws, None, Duration::from_secs(3))
                .await
                .map(|(id, _)| (ws, id))
                .map_err(|ws_err| format!("{wss_err}; {ws_err}"))
        }
    }
}

/// Client IP set by a trusted reverse proxy: the first `X-Forwarded-For`
/// entry, else `X-Real-IP`.
fn forwarded_ip(headers: &HeaderMap) -> Option<IpAddr> {
    let first = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
    };
    first("x-forwarded-for").or_else(|| first("x-real-ip"))
}

/// Axum WebSocket route handler to mount at `/v2/ws`.
pub fn axum_handler<S>(hub: Arc<Hub>) -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    axum::routing::get(
        move |ws: WebSocketUpgrade,
              MaybeConnectInfo(addr): MaybeConnectInfo,
              headers: HeaderMap| {
            let hub = hub.clone();
            async move {
                let host = headers
                    .get(HOST)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let addr = if hub.config().trust_proxy_headers {
                    forwarded_ip(&headers).map_or(addr, |ip| SocketAddr::new(ip, addr.port()))
                } else {
                    addr
                };
                ws.max_message_size(MAX_TEXT_FRAME_BYTES)
                    .max_frame_size(MAX_TEXT_FRAME_BYTES)
                    .on_upgrade(move |socket| handle_axum_ws(socket, hub, addr, host))
            }
        },
    )
}

/// Handle an already-upgraded `axum::extract::ws::WebSocket` with [`Hub`].
pub async fn handle_axum_ws(socket: WebSocket, hub: Arc<Hub>, peer_addr: SocketAddr, host: String) {
    let adapted = AxumWsAdapter { inner: socket };
    hub.serve_stream(adapted, peer_addr, host).await;
}

struct AxumWsAdapter {
    inner: WebSocket,
}

impl Stream for AxumWsAdapter {
    type Item = Result<HubFrame, HubTransportError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Some(Err(HubTransportError(e.to_string()))))
                }
                Poll::Ready(Some(Ok(msg))) => match msg {
                    Message::Text(t) => {
                        if t.len() > MAX_TEXT_FRAME_BYTES {
                            return Poll::Ready(Some(Err(HubTransportError(
                                "text frame exceeds limit".into(),
                            ))));
                        }
                        return Poll::Ready(Some(Ok(HubFrame::Text(t.to_string()))));
                    }
                    Message::Binary(b) => {
                        if b.len() > MAX_RELAY_FRAME_BYTES {
                            return Poll::Ready(Some(Err(HubTransportError(
                                "binary frame exceeds limit".into(),
                            ))));
                        }
                        return Poll::Ready(Some(Ok(HubFrame::Binary(b.to_vec()))));
                    }
                    Message::Ping(_) | Message::Pong(_) => continue,
                    Message::Close(_) => return Poll::Ready(None),
                },
            }
        }
    }
}

impl Sink<HubFrame> for AxumWsAdapter {
    type Error = HubTransportError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner)
            .poll_ready(cx)
            .map_err(|e| HubTransportError(e.to_string()))
    }

    fn start_send(mut self: Pin<&mut Self>, item: HubFrame) -> Result<(), Self::Error> {
        let msg = match item {
            HubFrame::Text(s) => Message::Text(s.into()),
            HubFrame::Binary(b) => Message::Binary(b.into()),
        };
        Pin::new(&mut self.inner)
            .start_send(msg)
            .map_err(|e| HubTransportError(e.to_string()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner)
            .poll_flush(cx)
            .map_err(|e| HubTransportError(e.to_string()))
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner)
            .poll_close(cx)
            .map_err(|e| HubTransportError(e.to_string()))
    }
}

// Keep unused imports silent if feature flags vary
#[allow(dead_code)]
fn _keep_hashset(_: HashSet<u32>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn month_index_matches_the_calendar() {
        let m = |y: u64, mon: u64| y * 12 + mon - 1;
        assert_eq!(month_index(0), m(1970, 1));
        assert_eq!(month_index(1_796_601_600), m(2026, 12)); // 2026-12-07
        assert_eq!(month_index(1_709_164_800), m(2024, 2)); // 2024-02-29
        assert_eq!(month_index(1_709_164_800 + 86_400), m(2024, 3));
        assert_eq!(month_index(1_798_761_600 - 1), m(2026, 12)); // 2026-12-31 23:59:59
        assert_eq!(month_index(1_798_761_600), m(2027, 1));
        assert_eq!(month_index(951_868_800), m(2000, 3));
    }

    #[test]
    fn ipv6_sessions_group_by_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::2".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(ip_key(a), ip_key(b));
        assert_ne!(ip_key(a), ip_key(c));
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(ip_key(mapped), "192.0.2.1".parse::<IpAddr>().unwrap());
    }
}
