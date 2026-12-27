//! Transport-agnostic rendezvous, signalling, relay and mailbox hub, plus
//! the `axum` WebSocket handler mounted at `/v2/ws`.

use crate::pass::SignedRelayPass;
use crate::proto::{
    auth_signing_input, decode_relay_frame, encode_relay_frame, key_login_signing_input, B64Bytes,
    ClientMsg, Limits, MailboxEntry, Piece, Pulse, RelayAccess, RelayUsage, ServerMsg,
    TurnCredential, LOGIN_BY_KEY, MAIL_PIECE, MAX_RELAY_FRAME_BYTES, MAX_TEXT_FRAME_BYTES,
    READ_BUFFER, SLOWEST,
};
pub use crate::proto::{HubFrame, HubTransportError};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, FromRequestParts,
    },
    http::{header::HOST, request::Parts, uri::Authority, HeaderMap},
    routing::MethodRouter,
};
use fileshare_core::{
    discovery::SignedPeerRecord, id::PeerId, interface::network, store::write_atomic,
    transport::Begun, Identity,
};
use futures::{Sink, SinkExt, Stream, StreamExt};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap, HashSet},
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot, watch};

#[cfg(test)]
mod ideal;
mod mail;
#[cfg(not(test))]
use fileshare_core::store::now_secs;
#[cfg(test)]
use ideal::now_secs;
use mail::{Item, Mail};

const MAX_TTL_SECS: u64 = 30 * 86_400;
const OUTBOUND_CTL_CAP: usize = 256;
const OUTBOUND_DATA_CAP: usize = 64;
/// How many channels one device may open to the same other one: as many as it
/// uses ways there.
const MAX_TO_ONE: usize = 4;
/// What one device may send to another that pays for it and has not answered:
/// enough to say who it is.
const MAX_UNASKED: usize = 64 * 1024;

const RELAY_FORWARD_TIMEOUT: Duration = Duration::from_secs(10);
/// While this much waits for a connection, nothing it asks for is done.
const MOST_WAITING: usize = 1 << 20;
/// A connection that takes nothing for this long is over. What it's sent may
/// take longer (see [`SLOWEST`]).
const STUCK_AFTER: Duration = Duration::from_secs(30);

/// Configuration for [`Hub`].
#[derive(Clone, Debug)]
pub struct HubConfig {
    /// Defaults advertised to clients. `relay_bytes_per_sec` and
    /// `relay_max_channels` are the per-peer defaults.
    pub limits: Limits,
    /// The host names this server goes by. Devices that don't know its key
    /// have to use one of them. With `*` they can use any, and then every other
    /// server they use can log in here in their place.
    pub names: Vec<String>,
    pub relay_enabled: bool,
    pub mailbox_enabled: bool,
    /// Where mailboxes are kept, and who relayed how much. Without it that ends
    /// with the server.
    pub dir: Option<PathBuf>,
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
    /// A login that ends by `until`, when what allows it does.
    pub fn credential(&self, peer: &PeerId, now: u64, until: Option<u64>) -> TurnCredential {
        use hmac::{Hmac, Mac};
        let lasts = self.ttl.as_secs().max(60);
        let lasts = until.map_or(lasts, |until| lasts.min(until.saturating_sub(now)));
        let expires = now.saturating_add(lasts);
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
            lasts: Some(lasts),
        }
    }
}

impl HubConfig {
    /// Room for those who haven't logged in yet. After a restart all of them come
    /// back at once.
    pub(crate) fn begun(&self) -> Begun {
        Begun::of(match self.max_total_connections {
            0 => Self::default().max_total_connections / 8,
            most => most / 8,
        })
    }
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            names: Vec::new(),
            relay_enabled: true,
            mailbox_enabled: true,
            dir: None,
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

/// The file in [`HubConfig::dir`] that says who relayed how much.
const USAGE: &str = "relay-usage.json";

/// Persisted relay usage for one peer.
#[derive(serde::Serialize, serde::Deserialize)]
struct UsageRecord {
    peer: PeerId,
    /// Days since the Unix epoch (UTC).
    day: u64,
    day_bytes: u64,
    /// `year * 12 + month0` (UTC).
    month: u64,
    month_bytes: u64,
}

fn read_usage(path: &Path, now: u64) -> HashMap<PeerId, Usage> {
    let records: Vec<UsageRecord> = match std::fs::read(path).map(|b| serde_json::from_slice(&b)) {
        Ok(Ok(records)) => records,
        Ok(Err(e)) => {
            tracing::warn!("ignoring unreadable {}: {e}", path.display());
            return HashMap::new();
        }
        Err(_) => return HashMap::new(),
    };
    let known = records.into_iter().map(|r| {
        let mut u = Usage {
            day: r.day,
            day_bytes: r.day_bytes,
            month: r.month,
            month_bytes: r.month_bytes,
        };
        u.roll(now);
        (r.peer, u)
    });
    known.collect()
}

struct ConnHandle {
    peer: PeerId,
    /// Client address (after trusted proxy headers).
    addr: SocketAddr,
    ctl_tx: mpsc::Sender<HubFrame>,
    data_tx: mpsc::Sender<HubFrame>,
    /// How many bytes wait in `ctl_tx`.
    waiting: Arc<watch::Sender<usize>>,
    close_tx: watch::Sender<bool>,
    next_even_chan: u32,
    /// The mail that's coming in pieces.
    half: Option<Item>,
}

impl ConnHandle {
    /// Whether it can be told what others want of it. They get half of the
    /// queue, so they can't keep it from the rest.
    fn has_room(&self) -> bool {
        self.ctl_tx.capacity() > OUTBOUND_CTL_CAP / 2 && *self.waiting.borrow() <= MOST_WAITING
    }
}

impl ConnHandle {
    fn send_ctl(&self, json: String) {
        if !self.put(json) {
            self.close_tx.send_replace(true);
        }
    }

    /// False if there's no room for it.
    fn put(&self, json: String) -> bool {
        let len = json.len();
        self.waiting.send_modify(|n| *n += len);
        let done = self.ctl_tx.try_send(HubFrame::Text(json)).is_ok();
        if !done {
            self.waiting.send_modify(|n| *n -= len);
        }
        done
    }
}

struct StoredRecord {
    wire: Vec<u8>,
    /// The address it came from, as in [`network`].
    ip: IpAddr,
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
    /// What one side has sent before the other one, which pays for it, has said
    /// anything. None once it has.
    unasked: Option<usize>,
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

    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
    }

    /// Nothing is owed: a new one would be the same.
    fn is_full(&mut self) -> bool {
        self.refill();
        self.tokens >= self.burst
    }

    /// Whether `bytes` may go at once: datagrams don't wait.
    fn take(&mut self, bytes: usize) -> bool {
        self.refill();
        let may = self.tokens >= bytes as f64;
        if may {
            self.tokens -= bytes as f64;
        }
        may
    }

    /// How long to wait before sending `bytes`.
    fn reserve(&mut self, bytes: usize) -> Duration {
        self.refill();
        self.tokens -= bytes as f64;
        if self.tokens < 0.0 {
            Duration::from_secs_f64((-self.tokens) / self.rate)
        } else {
            Duration::ZERO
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
    mail: Mail,
    grants: HashMap<PeerId, Grant>,
    usage: HashMap<PeerId, Usage>,
    open_sessions: usize,
    sessions_per_ip: HashMap<IpAddr, usize>,
    /// Failed code lookups per source IP: (window start, misses).
    nameplate_misses: HashMap<IpAddr, (u64, u32)>,
    /// When what expires was last looked through.
    purged: u64,
    /// Who has a login for the TURN server, which knows nothing else of them.
    turn: HashMap<PeerId, TurnUser>,
    /// How many bytes went through since [`Hub::maintain`] last said so, and
    /// what was refused how often.
    relayed: u64,
    refused: BTreeMap<String, u32>,
}

struct TurnUser {
    grant: Grant,
    bucket: Arc<Mutex<TokenBucket>>,
    until: u64,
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
        let valid = self.pass_expires.is_none_or(|e| now < e);
        !self.denied && self.authorized && valid && self.bytes_per_sec > 0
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

impl HubState {
    fn purge_expired(&mut self, now: u64) {
        // Times are whole seconds: nothing expires twice in one.
        if std::mem::replace(&mut self.purged, now) == now {
            return;
        }
        self.records.retain(|_, r| r.expires_at > now);
        self.nameplates.retain(|_, n| n.expires_at > now);
        self.mail.purge(now);
        let month = month_index(now);
        self.usage
            .retain(|_, u| u.month == month && u.month_bytes > 0);
        self.turn.retain(|_, user| user.until > now);
        // Coming again doesn't make anyone faster.
        let there = &self.peer_conns;
        self.buckets
            .retain(|p, b| there.contains_key(p) || !b.lock().unwrap().is_full());
        // Windows are at most an hour long (see `nameplate_lookup_allowed`).
        self.nameplate_misses
            .retain(|_, (start, _)| now.saturating_sub(*start) < 3600);
    }

    /// Whose rate limit and quota pay for what `from` relays to `to` at this
    /// moment: its own if it may relay, else the other one's. None if they
    /// may not.
    fn payer(&self, from: PeerId, to: PeerId, require: RelayRequire, now: u64) -> Option<PeerId> {
        let (a, b) = (self.grants.get(&from)?, self.grants.get(&to)?);
        if a.denied || b.denied {
            return None;
        }
        match (a.authorized_at(now), b.authorized_at(now), require) {
            (true, true, _) | (true, false, RelayRequire::Either) => Some(from),
            (false, true, RelayRequire::Either) => Some(to),
            _ => None,
        }
    }

    /// Whether a device may open another channel to that one from `conn`. What
    /// others opened to it is no fault of its own. After a change of networks its
    /// last connection may be gone without a word: the oldest channel of
    /// another one makes room. Only if it's then opened.
    fn may_open(&mut self, conn: u64, peer: &PeerId, to: &PeerId) -> bool {
        let its = |r: &RelayPair| r.opener_peer == *peer;
        let max = self.grants.get(peer).map_or(0, |g| g.max_channels);
        let all = self.relays.values().filter(|r| its(r)).count();
        let same = self.relays.iter();
        let same = same.filter(|(_, r)| its(r) && r.target_peer == *to);
        if same.clone().count() < MAX_TO_ONE {
            return all < max;
        }
        let others = same.filter(|(_, r)| r.opener_conn != conn);
        let Some(&oldest) = others.map(|(rid, _)| rid).min() else {
            return false;
        };
        if all > max {
            return false;
        }
        let why = "a newer channel took its place";
        self.close_relay(oldest, None, Some(("relay_limit", why)));
        true
    }

    /// Make room for a channel from a connection to that device, unless there's
    /// some. If someone else would still have more of its channels than this one,
    /// the oldest of who has most is closed: nobody can have them all. Keys cost
    /// nothing, so that's by address.
    fn make_room(&mut self, from: u64, to: &PeerId) -> bool {
        let max = self.grants.get(to).map_or(0, |g| g.max_channels);
        let mut all: HashMap<_, (usize, Reverse<u64>)> = HashMap::new();
        for (&rid, r) in self.relays.iter().filter(|(_, r)| r.target_peer == *to) {
            let (count, oldest) = all.entry(self.whose(r.opener_conn)).or_default();
            *count += 1;
            oldest.0 = if *count == 1 { rid } else { rid.min(oldest.0) };
        }
        if all.values().map(|(count, _)| count).sum::<usize>() < max {
            return true;
        }
        let own = all.get(&self.whose(from)).map_or(0, |its| its.0) + 1;
        match all.into_values().max() {
            Some((most, Reverse(oldest))) if most > own => {
                let why = "someone else needs one of its channels";
                self.close_relay(oldest, None, Some(("relay_limit", why)));
                true
            }
            _ => false,
        }
    }

    /// Who a connection belongs to, as far as that costs something.
    fn whose(&self, conn_id: u64) -> (Option<IpAddr>, Option<PeerId>) {
        let known = self.address(conn_id).filter(|ip| !ip.is_unspecified());
        let peer = || self.conns.get(&conn_id).map(|c| c.peer);
        (known, if known.is_none() { peer() } else { None })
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

    /// Close a channel and tell both ends, except the one that closed it,
    /// behind what's still on its way to them.
    fn close_relay(&mut self, relay_id: u64, by: Option<u64>, why: Option<Why>) {
        let Some(pair) = self.relays.remove(&relay_id) else {
            return;
        };
        for (conn, chan) in [
            (pair.opener_conn, pair.opener_chan),
            (pair.target_conn, pair.target_chan),
        ] {
            self.relay_index.remove(&(conn, chan));
            if by != Some(conn) {
                self.send_with_data(conn, closed(chan, why));
            }
        }
    }

    fn disconnect_conn(&mut self, conn_id: u64) {
        let Some(conn) = self.conns.remove(&conn_id) else {
            return;
        };
        let _ = conn.close_tx.send(true);
        if let Some(list) = self.peer_conns.get_mut(&conn.peer) {
            list.retain(|&id| id != conn_id);
            if list.is_empty() {
                self.peer_conns.remove(&conn.peer);
                self.grants.remove(&conn.peer);
            }
        }
        self.nameplates.retain(|_, slot| slot.conn_id != conn_id);
        let its = |p: &RelayPair| p.opener_conn == conn_id || p.target_conn == conn_id;
        let relays = self.relays.iter().filter(|(_, p)| its(p));
        for rid in relays.map(|(&rid, _)| rid).collect::<Vec<_>>() {
            self.close_relay(rid, Some(conn_id), None);
        }
    }

    /// Tell a connection something. It arrives or the connection ends: a
    /// client would wait forever for an answer that was dropped.
    fn send_ctl(&self, conn_id: u64, msg: ServerMsg) {
        let conn = self.conns.get(&conn_id);
        if let (Some(conn), Ok(json)) = (conn, msg.encode_json()) {
            conn.send_ctl(json);
        }
    }

    /// Tell a connection something after the data that's on its way to it.
    fn send_with_data(&self, conn_id: u64, msg: ServerMsg) {
        let (Some(conn), Ok(json)) = (self.conns.get(&conn_id), msg.encode_json()) else {
            return;
        };
        let sent = conn.data_tx.try_send(HubFrame::Text(json));
        if let Err(mpsc::error::TrySendError::Full(late)) = sent {
            let tx = conn.data_tx.clone();
            tokio::spawn(async move { tx.send(late).await });
        }
    }

    fn count_refused(&mut self, code: &str) {
        *self.refused.entry(code.into()).or_default() += 1;
    }

    /// The newest connection's passes decide what a peer may do.
    fn set_grant(&mut self, peer: PeerId, grant: Grant) {
        let rate = grant.bytes_per_sec;
        let new = || Arc::new(Mutex::new(TokenBucket::new(rate)));
        let bucket = self.buckets.entry(peer).or_insert_with(new);
        bucket.lock().unwrap().set_rate(rate);
        if let Some(user) = self.turn.get_mut(&peer) {
            user.grant = grant.clone();
            user.bucket = bucket.clone();
        }
        self.grants.insert(peer, grant);
    }

    /// Whether `peer` has used up what it may relay in this period.
    fn over(&mut self, peer: &PeerId, now: u64) -> bool {
        let usage = self.usage.entry(*peer).or_default();
        usage.roll(now);
        self.grants.get(peer).is_some_and(|g| usage.over(g))
    }

    /// Where a connection comes from, as in [`network`].
    fn address(&self, conn_id: u64) -> Option<IpAddr> {
        self.conns.get(&conn_id).map(|c| network(c.addr.ip()))
    }

    fn record(&self, peer: &PeerId) -> Option<B64Bytes> {
        let record = self.records.get(peer)?;
        Some(B64Bytes(record.wire.clone()))
    }

    fn unused_nameplate(&self) -> Option<String> {
        for _ in 0..64 {
            let mut b = [0u8; 4];
            getrandom::fill(&mut b).ok()?;
            let candidate = format!("{:06}", u32::from_le_bytes(b) % 1_000_000);
            if !self.nameplates.contains_key(&candidate) {
                return Some(candidate);
            }
        }
        None
    }
}

/// Rendezvous, signalling, relay and mailbox server state machine.
pub struct Hub {
    identity: Identity,
    config: HubConfig,
    state: Mutex<HubState>,
    /// Connections that haven't said yet whose they are.
    begun: Mutex<Begun>,
    shutdown: watch::Sender<bool>,
    global_bucket: Option<Mutex<TokenBucket>>,
    /// Connections with a reachability probe in flight.
    probing: Arc<Mutex<HashSet<u64>>>,
    /// What [`USAGE`] says.
    saved: Mutex<Vec<u8>>,
    /// Whose turn it is to read and write mail.
    disk: Arc<tokio::sync::Mutex<()>>,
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
        let begun = config.begun();
        let global_bucket = (config.relay.global_bytes_per_sec > 0)
            .then(|| Mutex::new(TokenBucket::new(config.relay.global_bytes_per_sec)));
        let mail = config.dir.as_ref().filter(|_| config.mailbox_enabled);
        let mut state = HubState {
            mail: Mail::open(mail.map(|dir| dir.join("mailbox"))),
            ..HubState::default()
        };
        if let Some(dir) = &config.dir {
            state.usage = read_usage(&dir.join(USAGE), now_secs());
        }
        Arc::new(Self {
            identity,
            config,
            state: Mutex::new(state),
            begun: Mutex::new(begun),
            shutdown,
            global_bucket,
            probing: Arc::default(),
            saved: Mutex::default(),
            disk: Arc::default(),
        })
    }

    /// What has to be done from time to time, for as long as it runs.
    pub async fn maintain(self: Arc<Self>) {
        let mut shut = self.shutdown.subscribe();
        let mut minute = tokio::time::interval(Duration::from_secs(60));
        minute.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shut.changed() => return,
                _ = minute.tick() => {}
            }
            let hub = self.clone();
            let work = move || {
                hub.purge_expired();
                hub.save_usage();
            };
            let _ = tokio::task::spawn_blocking(work).await;
            let mut st = self.state.lock().unwrap();
            let (relayed, refused) = (
                std::mem::take(&mut st.relayed),
                std::mem::take(&mut st.refused),
            );
            if relayed > 0 || !refused.is_empty() {
                let (connections, channels) = (st.conns.len(), st.relays.len());
                tracing::info!(connections, channels, relayed, ?refused, "the last minute");
            }
        }
    }

    /// Write down who relayed how much, if there's more than last time.
    fn save_usage(&self) {
        let Some(dir) = &self.config.dir else { return };
        let Ok(json) = serde_json::to_vec(&self.relay_usage_snapshot()) else {
            return;
        };
        let mut saved = self.saved.lock().unwrap();
        if *saved == json || saved.is_empty() && json == b"[]" {
            return;
        }
        match write_atomic(&dir.join(USAGE), &json) {
            Ok(()) => *saved = json,
            Err(e) => tracing::warn!("can't save {USAGE} in {}: {e}", dir.display()),
        }
    }

    /// Whether `ip` may look up another code (see
    /// [`HubConfig::nameplate_misses_per_ip`]).
    fn nameplate_lookup_allowed(&self, st: &HubState, ip: &IpAddr, now: u64) -> bool {
        let limit = self.config.nameplate_misses_per_ip;
        // Unspecified addresses come from transports without peer info.
        if limit == 0 || ip.is_unspecified() {
            return true;
        }
        let window = self.nameplate_miss_window();
        match st.nameplate_misses.get(ip) {
            Some((start, misses)) => now.saturating_sub(*start) >= window || *misses < limit,
            None => true,
        }
    }

    fn nameplate_miss_window(&self) -> u64 {
        self.config.nameplate_miss_window.as_secs().clamp(1, 3600)
    }

    fn take_session_slot(&self, addr: SocketAddr) -> Result<SessionSlot<'_>, &'static str> {
        let ip = network(addr.ip());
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
    fn turn_for(&self, st: &mut HubState, peer: &PeerId, now: u64) -> Vec<TurnCredential> {
        let issuer = self.config.turn.as_ref().filter(|t| !t.urls.is_empty());
        let (Some(issuer), false) = (issuer, st.over(peer, now)) else {
            return Vec::new();
        };
        let grant = st.grants.get(peer).filter(|g| g.authorized_at(now));
        let (Some(grant), Some(bucket)) = (grant, st.buckets.get(peer)) else {
            return Vec::new();
        };
        let login = issuer.credential(peer, now, grant.pass_expires);
        let user = TurnUser {
            grant: grant.clone(),
            bucket: bucket.clone(),
            until: login.expires,
        };
        st.turn.insert(*peer, user);
        vec![login]
    }

    /// Whether the TURN server that takes this hub's logins may relay `bytes`
    /// for `account`. They count as if the hub had relayed them.
    pub fn carries(&self, account: &str, bytes: usize) -> bool {
        // Others are the operator's own.
        let Ok(peer) = account.parse::<PeerId>() else {
            return true;
        };
        let mut st = self.state.lock().unwrap();
        let st = &mut *st;
        let now = now_secs();
        let usage = st.usage.entry(peer).or_default();
        usage.roll(now);
        let user = st.turn.get(&peer);
        let grant = user.map(|u| &u.grant).or_else(|| st.grants.get(&peer));
        let grant = grant.cloned().unwrap_or_else(|| {
            // A login is good for longer than this server may have run. Then a
            // pass isn't known yet, but the rest is.
            let mut grant = self.grant_for(&peer, &[], now);
            grant.authorized |= self.config.relay.access == RelayAccess::Pass;
            grant
        });
        if !grant.authorized_at(now) || usage.over(&grant) {
            return false;
        }
        let buckets = [user.map(|user| &*user.bucket), self.global_bucket.as_ref()];
        let mut buckets = buckets.into_iter().flatten();
        if bytes > 0 && !buckets.all(|b| b.lock().unwrap().take(bytes)) {
            return false;
        }
        usage.day_bytes += bytes as u64;
        usage.month_bytes += bytes as u64;
        st.relayed += bytes as u64;
        true
    }

    /// Relay usage to persist across restarts.
    fn relay_usage_snapshot(&self) -> Vec<UsageRecord> {
        let st = self.state.lock().unwrap();
        let used = st.usage.iter().filter(|(_, u)| u.month_bytes > 0);
        let records = used.map(|(p, u)| UsageRecord {
            peer: *p,
            day: u.day,
            day_bytes: u.day_bytes,
            month: u.month,
            month_bytes: u.month_bytes,
        });
        let mut records: Vec<_> = records.collect();
        records.sort_by_key(|r| r.peer);
        records
    }

    pub fn server_id(&self) -> PeerId {
        self.identity.peer_id()
    }

    pub fn limits(&self) -> Limits {
        let mut l = self.config.limits.clone();
        l.mailbox_pieces = true;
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
    fn purge_expired(&self) {
        let now = now_secs();
        self.state.lock().unwrap().purge_expired(now);
        self.tidy();
    }

    /// Delete the files of mail that's gone. It takes a while.
    fn tidy(&self) {
        let gone = self.state.lock().unwrap().mail.gone();
        for at in gone {
            if let Err(e) = std::fs::remove_file(&at) {
                tracing::warn!("can't delete mail {}: {e}", at.display());
            }
        }
    }

    /// Signal all active sessions to close cleanly.
    pub fn shutdown(&self) {
        self.shutdown.send_replace(true);
        self.save_usage();
        let st = self.state.lock().unwrap();
        for conn in st.conns.values() {
            conn.close_tx.send_replace(true);
        }
    }

    /// Drive a single authenticated WebSocket-like stream to completion.
    pub async fn serve_stream<S>(
        self: &Arc<Self>,
        mut stream: S,
        peer_addr: SocketAddr,
        host: String,
    ) where
        S: Stream<Item = Result<HubFrame, HubTransportError>>
            + Sink<HubFrame, Error = HubTransportError>
            + Unpin
            + Send
            + 'static,
    {
        if *self.shutdown.borrow() {
            return;
        }
        // Until it's known whose it is, it only has one of a few places, which
        // someone else may need.
        let (known, unknown) = oneshot::channel::<()>();
        let mut place = tokio::spawn(async { _ = unknown.await });
        let from = Some(peer_addr.ip()).filter(|ip| !ip.is_unspecified());
        (self.begun.lock().unwrap()).add(from, place.abort_handle());

        let mut nonce = [0u8; 32];
        if getrandom::fill(&mut nonce).is_err() {
            return;
        }

        let challenge = ServerMsg::Challenge {
            nonce: B64Bytes(nonce.to_vec()),
            server: self.identity.peer_id(),
            limits: self.limits(),
            login: LOGIN_BY_KEY,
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
                            self.check_login(&nonce, &host, &peer, &sig.0)?;
                            Ok((peer, passes))
                        }
                        _ => Err("expected auth message first".to_string()),
                    }
                }
                Some(Ok(_)) => Err("binary frame before auth".to_string()),
                Some(Err(e)) => Err(e.to_string()),
                None => Err("connection closed before auth".to_string()),
            }
        };

        let authed = tokio::select! {
            authed = tokio::time::timeout(self.config.auth_timeout, auth_fut) => authed,
            _ = &mut place => return,
        };
        let (authed_peer, passes) = match authed {
            Ok(Ok(v)) => v,
            Ok(Err(reason)) => return self.turn_away(stream, "auth_failed", &reason).await,
            Err(_) => {
                return self
                    .turn_away(stream, "auth_timeout", "authentication timed out")
                    .await
            }
        };
        let _slot = match self.take_session_slot(peer_addr) {
            Ok(slot) => slot,
            Err(reason) => return self.turn_away(stream, "too_many_connections", reason).await,
        };
        drop(known);

        let (ctl_tx, mut ctl_rx) = mpsc::channel::<HubFrame>(OUTBOUND_CTL_CAP);
        let (data_tx, mut data_rx) = mpsc::channel::<HubFrame>(OUTBOUND_DATA_CAP);
        let (close_tx, mut close_rx) = watch::channel(false);
        let (waiting, mut waits) = watch::channel(0);
        let waiting = Arc::new(waiting);

        let handle = ConnHandle {
            waiting: waiting.clone(),
            peer: authed_peer,
            addr: peer_addr,
            ctl_tx: ctl_tx.clone(),
            data_tx,
            close_tx,
            next_even_chan: 2,
            half: None,
        };
        let Some(conn_id) = self.admit(handle, &passes) else {
            let reason = "per-peer connection limit exceeded";
            return self.turn_away(stream, "too_many_connections", reason).await;
        };

        let welcome = ServerMsg::Welcome {
            observed: peer_addr.to_string(),
            turn: self.turn_for(&mut self.state.lock().unwrap(), &authed_peer, now_secs()),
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
        let mut writer = tokio::spawn(async move {
            loop {
                let (out, counted) = tokio::select! {
                    biased;
                    _ = shut_rx.changed() => break,
                    _ = writer_close.changed() => break,
                    m = ctl_rx.recv() => match m { Some(m) => (m, true), None => break },
                    m = data_rx.recv() => match m { Some(m) => (m, false), None => break },
                };
                let len = match &out {
                    HubFrame::Text(text) => text.len(),
                    HubFrame::Binary(data) => data.len(),
                    HubFrame::Ping => 0,
                };
                let within = STUCK_AFTER + Duration::from_secs(len as u64 / SLOWEST);
                let sent = tokio::time::timeout(within, sink.send(out)).await;
                if !matches!(sent, Ok(Ok(()))) {
                    break;
                }
                if counted {
                    waiting.send_modify(|n| *n = n.saturating_sub(len));
                }
            }
            let _ = tokio::time::timeout(Duration::from_secs(5), sink.close()).await;
        });

        let mut reader_shut = self.shutdown.subscribe();
        let mut mail: Option<tokio::task::JoinHandle<()>> = None;
        loop {
            // One that doesn't take its answers gets no more of them.
            let next = async {
                let _ = waits.wait_for(|n| *n <= MOST_WAITING).await;
                source.next().await
            };
            let item = tokio::select! {
                _ = reader_shut.changed() => break,
                _ = close_rx.changed() => break,
                _ = &mut writer => break,
                next = next => next,
            };
            match item {
                Some(Ok(HubFrame::Text(text))) => {
                    match ClientMsg::decode_json(&text, MAX_TEXT_FRAME_BYTES) {
                        // It has to wait for the disk, so nothing else does. Each has
                        // one thing to do there at a time.
                        Ok(msg) if msg.is_mail() => {
                            if let Some(last) = mail.take() {
                                let _ = last.await;
                            }
                            let hub = self.clone();
                            mail = Some(tokio::spawn(async move {
                                let turn = hub.disk.clone().lock_owned().await;
                                let work = move || {
                                    let _turn = turn;
                                    hub.handle_client_msg(conn_id, authed_peer, msg);
                                };
                                let _ = tokio::task::spawn_blocking(work).await;
                            }));
                        }
                        Ok(msg) => self.handle_client_msg(conn_id, authed_peer, msg),
                        Err(e) => {
                            let st = self.state.lock().unwrap();
                            st.send_ctl(conn_id, refused(None, "malformed", &e.to_string()));
                        }
                    }
                }
                Some(Ok(HubFrame::Binary(frame))) => {
                    self.handle_binary_frame(conn_id, &frame, &mut close_rx)
                        .await;
                }
                Some(Ok(HubFrame::Ping)) => {
                    let _ = ctl_tx.try_send(HubFrame::Ping);
                }
                Some(Err(_)) | None => break,
            }
        }

        writer.abort();
        self.cleanup_conn(conn_id);
    }

    /// End a session that hasn't begun, saying why.
    async fn turn_away<S>(&self, mut stream: S, code: &str, message: &str)
    where
        S: Sink<HubFrame, Error = HubTransportError> + Unpin,
    {
        self.state.lock().unwrap().count_refused(code);
        let say = async {
            if let Ok(json) = refused(None, code, message).encode_json() {
                let _ = stream.send(HubFrame::Text(json)).await;
            }
            let _ = stream.close().await;
        };
        let _ = tokio::time::timeout(Duration::from_secs(5), say).await;
    }

    /// Whether `peer` signed a login for this server, and not one for another
    /// that passes it on. `host` is what the client says it called this one.
    fn check_login(
        &self,
        nonce: &[u8; 32],
        host: &str,
        peer: &PeerId,
        sig: &[u8],
    ) -> Result<(), String> {
        let sig = sig.try_into();
        let sig: [u8; 64] = sig.map_err(|_| "auth signature must be 64 bytes")?;
        let by_key = key_login_signing_input(nonce, &self.server_id());
        if peer.verify(&by_key, &sig).is_ok() {
            return Ok(());
        }
        let by_name = auth_signing_input(nonce, host);
        match peer.verify(&by_name, &sig) {
            Ok(()) if self.is_called(host) => Ok(()),
            Ok(()) => Err(format!(
                "this server doesn't go by {host:?}, and a client that knows its key has to sign that"
            )),
            Err(_) => Err("signature verification failed".into()),
        }
    }

    /// Whether `host` (and maybe a port) is a name of this server.
    fn is_called(&self, host: &str) -> bool {
        let Ok(host) = host.parse::<Authority>() else {
            return false;
        };
        let host = host.host().trim_matches(['[', ']']);
        let local = host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        let mut names = self.config.names.iter();
        let named = names.any(|name| name == "*" || name.eq_ignore_ascii_case(host));
        local || host == "localhost" || named
    }

    /// Take in a connection whose peer has proven who it is. None if that has
    /// too many.
    fn admit(&self, conn: ConnHandle, passes: &[SignedRelayPass]) -> Option<u64> {
        let peer = conn.peer;
        let grant = self.grant_for(&peer, passes, now_secs());
        let own = self.config.relay.peers.get(&peer);
        let max_conns = own
            .and_then(|o| o.max_connections)
            .unwrap_or(self.config.max_connections_per_peer);
        let mut st = self.state.lock().unwrap();
        if st.peer_conns.get(&peer).map_or(0, Vec::len) >= max_conns {
            return None;
        }
        st.next_conn_id += 1;
        let cid = st.next_conn_id;
        st.conns.insert(cid, conn);
        st.peer_conns.entry(peer).or_default().push(cid);
        st.set_grant(peer, grant);
        Some(cid)
    }

    fn cleanup_conn(&self, conn_id: u64) {
        self.state.lock().unwrap().disconnect_conn(conn_id);
    }

    /// Do what a client asks. All of it, with what others are told about it,
    /// happens at once: nobody sees a half of it, and what they're told comes
    /// in the order it happened.
    fn handle_client_msg(&self, conn_id: u64, peer: PeerId, msg: ClientMsg) {
        let now = now_secs();
        let mut st;
        let answer = match msg {
            // Signatures are checked before that, so nobody waits for it.
            ClientMsg::Publish { record } => {
                let checked = check_record(&record.0, &peer);
                st = self.state.lock().unwrap();
                match checked {
                    Ok(()) => self.publish(&mut st, conn_id, record.0, peer, now),
                    Err((code, why)) => Some(refused(None, code, &why)),
                }
            }
            ClientMsg::Present { id, passes } => {
                let grant = self.grant_for(&peer, &passes, now);
                st = self.state.lock().unwrap();
                st.set_grant(peer, grant);
                self.answer(&mut st, conn_id, peer, ClientMsg::RelayUsage { id }, now)
            }
            ClientMsg::MailboxPut {
                id,
                to,
                blob,
                ttl,
                piece,
            } if self.config.mailbox_enabled => {
                let left = self.leave_mail(conn_id, peer, to, blob.0, ttl, piece);
                self.tidy();
                st = self.state.lock().unwrap();
                Some(match left {
                    Ok(()) => ServerMsg::Ok { id },
                    Err((code, why)) => refused(Some(id), code, why),
                })
            }
            ClientMsg::MailboxGet { id, mid, at } if self.config.mailbox_enabled => {
                let which = at.map_or((0, usize::MAX), |at| (at, MAIL_PIECE));
                let found = {
                    let mut st = self.state.lock().unwrap();
                    st.purge_expired(now);
                    st.mail.get(&peer, &mid, which, now)
                };
                // It's large: read and put into words while nobody waits.
                let found = found.and_then(|(from, blob)| Some((from, B64Bytes(blob.read()?))));
                let answer = match found {
                    Some((from, blob)) => ServerMsg::MailboxItem {
                        id,
                        mid,
                        from,
                        blob,
                    },
                    None => refused(Some(id), "not_found", "mailbox item not found"),
                };
                let json = answer.encode_json();
                st = self.state.lock().unwrap();
                if let (Some(conn), Ok(json)) = (st.conns.get(&conn_id), json) {
                    conn.send_ctl(json);
                }
                None
            }
            ClientMsg::MailboxDelete { id, mid } if self.config.mailbox_enabled => {
                let there = {
                    let mut st = self.state.lock().unwrap();
                    st.purge_expired(now);
                    st.mail.delete(&peer, &mid)
                };
                self.tidy();
                st = self.state.lock().unwrap();
                Some(match there {
                    true => ServerMsg::Ok { id },
                    false => refused(Some(id), "not_found", "mailbox item not found"),
                })
            }
            msg => {
                st = self.state.lock().unwrap();
                self.answer(&mut st, conn_id, peer, msg, now)
            }
        };
        if let Some(answer) = answer {
            if let ServerMsg::Error { code, .. } = &answer {
                st.count_refused(code);
            }
            st.send_ctl(conn_id, answer);
        }
    }

    /// Keep something for a device until it comes. Nobody waits for the disk
    /// meanwhile.
    fn leave_mail(
        &self,
        conn_id: u64,
        from: PeerId,
        to: PeerId,
        blob: Vec<u8>,
        ttl: u64,
        piece: Option<Piece>,
    ) -> Result<(), Why> {
        let now = now_secs();
        let half = {
            let mut st = self.state.lock().unwrap();
            st.conns.get_mut(&conn_id).and_then(|c| c.half.take())
        };
        let len = piece.map_or(blob.len(), |p| p.len);
        if len > self.config.limits.mailbox_max_bytes {
            let why = "mailbox blob exceeds mailbox_max_bytes";
            return Err(("mailbox_too_large", why));
        }
        if ttl == 0 {
            return Err(("invalid_ttl", "ttl must be positive"));
        }
        let failed = ("mailbox_storage_full", "the server can't store it");
        let room = |st: &HubState, it: &Item| {
            let full = st.mail.full(it, &self.config, now);
            full.map_or(Ok(()), Err)
        };
        let expires = now.saturating_add(ttl.min(MAX_TTL_SECS));
        let (mut it, dir) = {
            let mut st = self.state.lock().unwrap();
            st.purge_expired(now);
            let ip = st.address(conn_id).ok_or(failed)?;
            let mut it = match piece {
                Some(piece) if piece.at > 0 => {
                    let half = half.filter(|it| it.goes_on(to, &piece));
                    half.ok_or(("mailbox_piece", "it isn't what comes next"))?
                }
                _ => {
                    let nr = piece.map(|p| p.nr);
                    let it = Item::new((to, from), nr, ip, len, expires).ok_or(failed)?;
                    room(&st, &it)?;
                    if st.mail.busy(ip, now) {
                        return Err(("mailbox_busy", "too much at once from this address"));
                    }
                    it
                }
            };
            let whole = it.more(blob);
            if !whole.ok_or(("mailbox_piece", "it's more than it should be"))? {
                if let Some(conn) = st.conns.get_mut(&conn_id) {
                    conn.half = Some(it);
                }
                return Ok(());
            }
            st.mail.whole(&mut it, now);
            (it, st.mail.dir())
        };
        if let Some(dir) = &dir {
            Mail::write(dir, &mut it).map_err(|e| {
                tracing::warn!("can't keep mail in {}: {e}", dir.display());
                failed
            })?;
        }
        let mut st = self.state.lock().unwrap();
        // Others may have left something meanwhile.
        let room = room(&st, &it);
        let mid = it.mid.clone();
        st.mail.add(it);
        if room.is_err() {
            st.mail.delete(&to, &mid);
        }
        room
    }

    fn publish(
        &self,
        st: &mut HubState,
        conn_id: u64,
        wire: Vec<u8>,
        peer: PeerId,
        now: u64,
    ) -> Option<ServerMsg> {
        st.purge_expired(now);
        let ip = st.address(conn_id)?;
        let max = self.config.max_total_records;
        if !st.records.contains_key(&peer) {
            let its = st.records.values().filter(|r| r.ip == ip).count();
            if st.records.len() >= max || beyond_share(ip, its + 1, max) {
                let why = "record store capacity reached";
                return Some(refused(None, "store_full", why));
            }
        }
        // What it said last counts from now on, whatever its clock says.
        let expires_at = now.saturating_add(self.config.limits.record_ttl_secs);
        let record = StoredRecord {
            wire,
            ip,
            expires_at,
        };
        st.records.insert(peer, record);
        None
    }

    fn answer(
        &self,
        st: &mut HubState,
        conn_id: u64,
        peer: PeerId,
        msg: ClientMsg,
        now: u64,
    ) -> Option<ServerMsg> {
        let limits = &self.config.limits;
        match msg {
            ClientMsg::Auth { .. } => Some(refused(
                None,
                "already_authenticated",
                "connection is already authenticated",
            )),
            // See `handle_client_msg`.
            ClientMsg::Publish { .. } | ClientMsg::Present { .. } => None,
            ClientMsg::Lookup { id, peer } => {
                st.purge_expired(now);
                let records = st.record(&peer).into_iter().collect();
                Some(ServerMsg::Records { id, records })
            }
            ClientMsg::ClaimNameplate { id, nameplate } => {
                st.purge_expired(now);
                let slots = st.nameplates.values();
                let held = slots.filter(|s| s.conn_id == conn_id).count();
                let room = held < self.config.max_nameplates_per_conn;
                let nameplate = match nameplate {
                    // A device that lost its connection takes back what the
                    // server still holds for the lost one.
                    Some(n) => match st.nameplates.get(&n) {
                        Some(slot) if slot.peer != peer => {
                            let why = "nameplate is already claimed";
                            return Some(refused(Some(id), "nameplate_taken", why));
                        }
                        Some(slot) if slot.conn_id == conn_id => Some(n),
                        _ => room.then_some(n),
                    },
                    None if room => match st.unused_nameplate() {
                        None => {
                            let why = "unable to allocate nameplate";
                            return Some(refused(Some(id), "nameplate_unavailable", why));
                        }
                        some => some,
                    },
                    None => None,
                };
                let Some(nameplate) = nameplate else {
                    let why = "too many nameplates claimed on connection";
                    return Some(refused(Some(id), "nameplate_limit", why));
                };
                st.nameplates.insert(
                    nameplate.clone(),
                    NameplateSlot {
                        conn_id,
                        peer,
                        expires_at: now.saturating_add(limits.nameplate_ttl_secs),
                    },
                );
                Some(ServerMsg::Nameplate { id, nameplate })
            }
            ClientMsg::LookupNameplate { id, nameplate } => {
                st.purge_expired(now);
                let ip = st.address(conn_id)?;
                if !self.nameplate_lookup_allowed(st, &ip, now) {
                    tracing::debug!(%ip, "code lookups rate-limited");
                    let why = "too many codes that don't exist were looked up from this address; try again in a few minutes";
                    return Some(refused(Some(id), "rate_limited", why));
                }
                let slot = st.nameplates.get(&nameplate);
                let record = slot.and_then(|slot| st.record(&slot.peer));
                if record.is_none() {
                    let window = self.nameplate_miss_window();
                    let e = st.nameplate_misses.entry(ip).or_insert((now, 0));
                    if now.saturating_sub(e.0) >= window {
                        *e = (now, 0);
                    }
                    e.1 = e.1.saturating_add(1);
                }
                let records = record.into_iter().collect();
                Some(ServerMsg::Records { id, records })
            }
            ClientMsg::ReleaseNameplate { nameplate } => {
                let slot = st.nameplates.get(&nameplate);
                if slot.is_some_and(|slot| slot.conn_id == conn_id) {
                    st.nameplates.remove(&nameplate);
                }
                None
            }
            ClientMsg::Signal { to, data } => {
                let len = serde_json::to_vec(&data).ok()?.len();
                let max = limits.max_signal_bytes;
                if len > max {
                    let why = format!("signal payload {len} exceeds limit {max}");
                    return Some(refused(None, "signal_too_large", &why));
                }
                let json = ServerMsg::Signal { from: peer, data }.encode_json().ok()?;
                for conn in st.peer_conns.get(&to).into_iter().flatten() {
                    if let Some(conn) = st.conns.get(conn).filter(|c| c.has_room()) {
                        conn.put(json.clone());
                    }
                }
                None
            }
            ClientMsg::RelayOpen { to, chan } => {
                // The one in use stays as it is.
                if st.relay_index.contains_key(&(conn_id, chan)) {
                    let why = "channel id already in use";
                    return Some(refused(None, "channel_in_use", why));
                }
                let why = self.open_relay(st, conn_id, peer, chan, to, now).err()?;
                st.count_refused(why.0);
                Some(closed(chan, Some(why)))
            }
            ClientMsg::RelayAccept { chan } => {
                let rid = *st.relay_index.get(&(conn_id, chan))?;
                let pair = st.relays.get_mut(&rid)?;
                if pair.target_conn != conn_id || pair.state != RelayState::Pending {
                    return None;
                }
                pair.state = RelayState::Active;
                let (opener, chan) = (pair.opener_conn, pair.opener_chan);
                st.send_ctl(opener, ServerMsg::RelayReady { chan });
                None
            }
            ClientMsg::RelayClose { chan } => {
                let rid = *st.relay_index.get(&(conn_id, chan))?;
                st.close_relay(rid, Some(conn_id), None);
                None
            }
            ClientMsg::Probe { id, port } => {
                let conn = st.conns.get(&conn_id)?;
                if port == 0 || !self.probing.lock().unwrap().insert(conn_id) {
                    let why = "one probe at a time, to a non-zero port";
                    return Some(refused(Some(id), "busy", why));
                }
                let target = SocketAddr::new(conn.addr.ip(), port);
                let (ctl_tx, probing) = (conn.ctl_tx.clone(), self.probing.clone());
                let waiting = conn.waiting.clone();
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
                        waiting.send_modify(|n| *n += json.len());
                        let _ = ctl_tx.send(HubFrame::Text(json)).await;
                    }
                });
                None
            }
            ClientMsg::TurnCredentials { id } => {
                let turn = self.turn_for(st, &peer, now);
                Some(ServerMsg::TurnCredentials { id, turn })
            }
            ClientMsg::RelayUsage { id } => {
                let u = st.usage.get_mut(&peer).map(|u| {
                    u.roll(now);
                    *u
                });
                let u = u.unwrap_or_default();
                let g = st.grants.get(&peer)?;
                let usage = RelayUsage {
                    authorized: self.config.relay_enabled && g.authorized_at(now),
                    bytes_per_sec: g.bytes_per_sec,
                    max_channels: g.max_channels,
                    day_bytes: u.day_bytes,
                    day_limit: g.daily,
                    month_bytes: u.month_bytes,
                    month_limit: g.monthly,
                    pass_expires: g.pass_expires,
                };
                Some(ServerMsg::RelayUsage { id, usage })
            }
            ClientMsg::MailboxPut { id, .. }
            | ClientMsg::MailboxList { id }
            | ClientMsg::MailboxGet { id, .. }
            | ClientMsg::MailboxDelete { id, .. }
                if !self.config.mailbox_enabled =>
            {
                let why = "mailbox is disabled on this server";
                Some(refused(Some(id), "mailbox_disabled", why))
            }
            // See `handle_client_msg`.
            ClientMsg::MailboxPut { .. }
            | ClientMsg::MailboxGet { .. }
            | ClientMsg::MailboxDelete { .. } => None,
            ClientMsg::MailboxList { id } => {
                st.purge_expired(now);
                let items = st.mail.of(&peer, now).map(|it| MailboxEntry {
                    mid: it.mid.clone(),
                    from: it.from,
                    size: it.len,
                    expires: it.expires,
                });
                let items = items.collect();
                Some(ServerMsg::Mailbox { id, items })
            }
        }
    }

    /// Open a channel from `peer` to `to`, which still has to accept it.
    fn open_relay(
        &self,
        st: &mut HubState,
        conn_id: u64,
        peer: PeerId,
        chan: u32,
        to: PeerId,
        now: u64,
    ) -> Result<(), Why> {
        if !self.config.relay_enabled || self.config.limits.relay_bytes_per_sec == 0 {
            return Err(("relay_disabled", "relay is disabled on this server"));
        }
        if chan % 2 == 0 {
            return Err(("invalid_channel", "opener channel id must be odd"));
        }
        let max_total = self.config.relay.max_total_channels;
        if max_total > 0 && st.relays.len() >= max_total {
            return Err(("relay_limit", "server relay channel limit reached"));
        }
        // Nobody needs a relay to themselves.
        let target = st.peer_conns.get(&to).filter(|_| to != peer);
        let Some(&target_conn) = target.and_then(|conns| conns.last()) else {
            return Err(("peer_offline", "target peer is not connected"));
        };
        let require = self.config.relay.require;
        let payers = (
            st.payer(peer, to, require, now),
            st.payer(to, peer, require, now),
        );
        let (Some(for_opener), Some(for_target)) = payers else {
            let why = "neither peer is authorized to use this relay";
            return Err(("relay_forbidden", why));
        };
        if [for_opener, for_target].iter().any(|p| st.over(p, now)) {
            return Err(("relay_quota", "relay quota exhausted for this period"));
        }
        let full = Err(("relay_limit", "target peer relay channel limit exceeded"));
        if !(st.conns.get(&target_conn)).is_some_and(ConnHandle::has_room) {
            return full;
        }
        if !st.may_open(conn_id, &peer, &to) {
            return Err(("relay_limit", "per-peer relay channel limit exceeded"));
        }
        if !st.make_room(conn_id, &to) {
            return full;
        }
        let Some(target_chan) = st.alloc_even_chan(target_conn) else {
            return Err(("relay_limit", "target peer has no channel number left"));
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
                unasked: Some(0),
            },
        );
        st.relay_index.insert((conn_id, chan), rid);
        st.relay_index.insert((target_conn, target_chan), rid);
        let incoming = ServerMsg::RelayIncoming {
            from: peer,
            chan: target_chan,
        };
        st.send_ctl(target_conn, incoming);
        Ok(())
    }

    async fn handle_binary_frame(
        &self,
        conn_id: u64,
        frame: &[u8],
        close_rx: &mut watch::Receiver<bool>,
    ) {
        let Ok((chan, payload)) = decode_relay_frame(frame) else {
            return;
        };

        let (rid, other_chan, data_tx, bucket) = {
            let now = now_secs();
            let mut st = self.state.lock().unwrap();
            let Some(&rid) = st.relay_index.get(&(conn_id, chan)) else {
                return;
            };
            let Some(pair) = st.relays.get(&rid) else {
                return;
            };
            if pair.state != RelayState::Active {
                return;
            }
            let opener = (pair.opener_peer, pair.opener_conn, pair.opener_chan);
            let target = (pair.target_peer, pair.target_conn, pair.target_chan);
            let (from, (to, other_conn, other_chan)) = if pair.opener_conn == conn_id {
                (opener.0, target)
            } else {
                (target.0, opener)
            };
            // A channel that nobody pays for any more is closed.
            let Some(payer) = st.payer(from, to, self.config.relay.require, now) else {
                let why = "neither peer is authorized to use this relay any more";
                return st.close_relay(rid, None, Some(("relay_forbidden", why)));
            };
            if st.over(&payer, now) {
                let why = "relay quota exhausted for this period";
                return st.close_relay(rid, None, Some(("relay_quota", why)));
            }
            if let Some(pair) = st.relays.get_mut(&rid) {
                let unasked = pair.unasked.map(|n| n + payload.len());
                pair.unasked = unasked.filter(|_| payer != from);
                if pair.unasked > Some(MAX_UNASKED) {
                    let why = "the other device has to answer first";
                    return st.close_relay(rid, None, Some(("relay_limit", why)));
                }
            }
            let other = st.conns.get(&other_conn).map(|c| c.data_tx.clone());
            let bucket = st.buckets.get(&payer).cloned();
            let (Some(data_tx), Some(bucket)) = (other, bucket) else {
                return;
            };
            // `over` has begun its period.
            let u = st.usage.entry(payer).or_default();
            u.day_bytes += payload.len() as u64;
            u.month_bytes += payload.len() as u64;
            st.relayed += payload.len() as u64;
            (rid, other_chan, data_tx, bucket)
        };

        let mut wait = bucket.lock().unwrap().reserve(payload.len());
        if let Some(all) = &self.global_bucket {
            wait = wait.max(all.lock().unwrap().reserve(payload.len()));
        }
        if !wait.is_zero() {
            let mut shut_rx = self.shutdown.subscribe();
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = close_rx.changed() => return,
                _ = shut_rx.changed() => return,
            }
            // Its number may mean another channel by now.
            if !self.state.lock().unwrap().relays.contains_key(&rid) {
                return;
            }
        }

        let Ok(out_frame) = encode_relay_frame(other_chan, payload) else {
            return;
        };
        let sent = data_tx.send(HubFrame::Binary(out_frame));
        if !matches!(
            tokio::time::timeout(RELAY_FORWARD_TIMEOUT, sent).await,
            Ok(Ok(()))
        ) {
            self.state.lock().unwrap().close_relay(rid, None, None);
        }
    }
}

/// Why a channel isn't there: a code, and that in words.
type Why = (&'static str, &'static str);

fn closed(chan: u32, why: Option<Why>) -> ServerMsg {
    ServerMsg::RelayClose {
        chan,
        code: why.map(|(code, _)| code.into()),
        message: why.map(|(_, message)| message.into()),
    }
}

/// The error a client gets, for its request `id` if it numbered it.
fn refused(id: Option<u64>, code: &str, message: &str) -> ServerMsg {
    ServerMsg::Error {
        id,
        code: code.into(),
        message: message.into(),
    }
}

/// What `peer` publishes about itself, or why it can't.
fn check_record(wire: &[u8], peer: &PeerId) -> Result<(), (&'static str, String)> {
    let signed: SignedPeerRecord = postcard::from_bytes(wire).map_err(|_| {
        let why = "invalid SignedPeerRecord postcard";
        ("malformed_record", why.into())
    })?;
    let record = signed.verify(0);
    let record = record.map_err(|e| ("invalid_record", e.to_string()))?;
    if record.peer != *peer {
        let why = "record peer does not match authenticated peer";
        return Err(("forbidden", why.into()));
    }
    Ok(())
}

/// Whether `used` is more than one address may have of the `max` there is for
/// everyone. Unspecified ones come from transports without peer info.
fn beyond_share(ip: IpAddr, used: usize, max: usize) -> bool {
    !ip.is_unspecified() && used > max.div_ceil(4)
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

/// The client's address as the reverse proxy next to this server saw it: the
/// last entry of `X-Forwarded-For`, or else `X-Real-IP`. The entries before it
/// came with the request, so the client can write what it likes there.
pub fn forwarded_ip(headers: &HeaderMap) -> Option<IpAddr> {
    let name = ["x-forwarded-for", "x-real-ip"]
        .into_iter()
        .find(|name| headers.contains_key(*name))?;
    let last = headers.get_all(name).iter().next_back()?.to_str().ok()?;
    last.rsplit(',').next()?.trim().parse().ok()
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
                    if forwarded_ip(&headers).is_some() {
                        static ONCE: std::sync::Once = std::sync::Once::new();
                        ONCE.call_once(|| {
                            tracing::warn!("a proxy says where devices connect from, but trust_proxy_headers is off: they all share the limits of the address {}", addr.ip());
                        });
                    }
                    addr
                };
                ws.read_buffer_size(READ_BUFFER)
                    .max_message_size(MAX_TEXT_FRAME_BYTES)
                    .max_frame_size(MAX_TEXT_FRAME_BYTES)
                    .on_upgrade(move |socket| handle_axum_ws(socket, hub, addr, host))
            }
        },
    )
}

/// Handle an already-upgraded `axum::extract::ws::WebSocket` with [`Hub`].
pub async fn handle_axum_ws(socket: WebSocket, hub: Arc<Hub>, peer_addr: SocketAddr, host: String) {
    let adapted = AxumWsAdapter {
        inner: socket,
        pulse: Pulse::default(),
    };
    hub.serve_stream(adapted, peer_addr, host).await;
}

struct AxumWsAdapter {
    inner: WebSocket,
    pulse: Pulse,
}

impl Stream for AxumWsAdapter {
    type Item = Result<HubFrame, HubTransportError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            let next = Pin::new(&mut self.inner).poll_next(cx);
            if next.is_ready() {
                self.pulse.heard();
            }
            match next {
                Poll::Pending => return self.pulse.poll(cx),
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
            HubFrame::Ping => Message::Ping(Vec::new().into()),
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
        assert_eq!(network(a), network(b));
        assert_ne!(network(a), network(c));
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(network(mapped), "192.0.2.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn clients_cannot_choose_their_address() {
        let ip = |headers: &[(&'static str, &str)]| {
            let headers = headers.iter().map(|(k, v)| {
                let name = axum::http::HeaderName::from_static(k);
                (name, v.parse().unwrap())
            });
            let mut all = HeaderMap::new();
            headers.for_each(|(k, v)| {
                all.append(k, v);
            });
            forwarded_ip(&all).map(|ip| ip.to_string())
        };
        let (xff, real) = ("x-forwarded-for", "x-real-ip");
        let one = Some("192.0.2.1".to_string());
        assert_eq!(ip(&[(xff, "192.0.2.1")]), one);
        assert_eq!(ip(&[(xff, "10.0.0.1, 192.0.2.1")]), one);
        assert_eq!(ip(&[(xff, "10.0.0.1"), (xff, "192.0.2.1")]), one);
        assert_eq!(ip(&[(real, "192.0.2.1")]), one);
        assert_eq!(ip(&[(real, "10.0.0.1"), (xff, "192.0.2.1")]), one);
        assert_eq!(ip(&[(real, "10.0.0.1"), (xff, "nonsense")]), None);
        assert_eq!(ip(&[]), None);
    }
}
